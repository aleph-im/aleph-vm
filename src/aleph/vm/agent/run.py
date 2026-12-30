import asyncio
import enum
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Any

import msgpack
from aiohttp import ClientResponseError, web
from aiohttp.web_exceptions import (
    HTTPBadGateway,
    HTTPBadRequest,
    HTTPGatewayTimeout,
    HTTPInternalServerError,
    HTTPServiceUnavailable,
)
from aleph_message.models import (
    InstanceContent,
    ItemHash,
    ProgramContent,
    VerifiableProgramContent,
)
from msgpack import UnpackValueError
from multidict import CIMultiDict

from aleph.vm.agent.aggregate import get_user_settings
from aleph.vm.agent.capacity import (
    CapacityManager,
    UnsupportedWorkloadError,
    requested_gpu_ids,
    unsupported_message,
)
from aleph.vm.agent.create_lock import vm_create_lock
from aleph.vm.agent.expiry import ExpiryManager
from aleph.vm.agent.guest_ipv6 import create_vm_with_ipv6, lacks_usable_ipv6, stale_ipv6
from aleph.vm.agent.snp_instance_launch import (
    build_snp_instance_spec,
    confidential_gpu,
    is_snp_instance,
    resolve_instance_attestation_port,
)
from aleph.vm.agent.translate import build_create_vm_spec, build_program_create_vm_spec
from aleph.vm.agent.update_watcher import UpdateWatcher
from aleph.vm.agent.vm.program_client import ProgramGuestClient
from aleph.vm.agent.vm.purge import vm_has_volumes
from aleph.vm.agent.vm.reconciler import creating
from aleph.vm.agent.vm.retire import RetireReason, retire_vm
from aleph.vm.agent.vm_registry import AgentVmRegistry, persist_record
from aleph.vm.agent.vprogram_launch import (
    build_vprogram_spec,
    resolve_vprogram_attestation_port,
)
from aleph.vm.conf import settings
from aleph.vm.resources import InsufficientResourcesError
from aleph.vm.supervisor_interface import errors as supervisor_errors
from aleph.vm.supervisor_interface.abc import Supervisor
from aleph.vm.supervisor_interface.errors import (
    FileTooLargeError,
    ResourceDownloadError,
    VmAlreadyExistsError,
    VmNotFoundError,
    VmSetupError,
)
from aleph.vm.supervisor_interface.types import (
    GuestPort,
    HostPort,
    PortForwardSpec,
    Protocol,
    VmId,
    VmInfo,
    VmStatus,
)
from aleph.vm.utils import HostNotFoundError

from .messages import load_updated_message
from .pubsub import PubSub

logger = logging.getLogger(__name__)

# Readiness poll for the spec create path (replaces execution.becomes_ready()).
_START_POLL_TIMEOUT_SECONDS = 120.0
_START_POLL_INTERVAL_SECONDS = 0.5


async def build_asgi_scope(path: str, request: web.Request, *, timeout: float | None = None) -> dict[str, Any]:
    # ASGI mandates lowercase header names
    headers = tuple((name.lower(), value) for name, value in request.raw_headers)
    scope: dict[str, Any] = {
        "type": "http",
        "path": path,
        "method": request.method,
        "query_string": request.query_string,
        "headers": headers,
        "body": await request.read(),
    }
    if timeout is not None:
        scope["aleph.timeout"] = timeout
    return scope


async def build_event_scope(event, *, timeout: float | None = None) -> dict[str, Any]:
    """Build an ASGI scope for an event."""
    scope: dict[str, Any] = {
        "type": "aleph.message",
        "body": event,
    }
    if timeout is not None:
        scope["aleph.timeout"] = timeout
    return scope


def _is_spec_eligible(content) -> bool:
    """True when the supervisor's message-free create path can handle this message.

    Instances are QEMU-only, so every instance reaches build_create_vm_spec.
    That includes GPU instances (the agent resolves a concrete host card
    through its CapacityManager before create_vm) and confidential instances
    (the spec carries spec.tee and the engine takes the confidential launch
    path, leaving the VM awaiting its owner's session). An InstanceContent that
    explicitly requests a Firecracker hypervisor is rejected by
    build_create_vm_spec with InvalidBackendError: instances do not run on
    Firecracker.
    """
    return isinstance(content, InstanceContent)


async def resolve_port_forwards(vm_id: VmId, content, *, strict: bool = False) -> list[PortForwardSpec]:
    """Agent-side policy: translate the user's port-forwarding aggregate settings
    into the set of forwards the hypervisor should apply.

    This is the agent half of the old VmExecution.fetch_port_redirect_config_and_setup.
    Nothing here touches nftables; the caller applies each spec through
    supervisor.add_port_forward. host_port is left 0; the hypervisor assigns it.

    ``strict=True`` turns an aggregate-fetch failure into an exception instead
    of the SSH-only fallback. The fallback is right on create (worst case the
    VM starts with SSH only), but a convergence caller reconciling an already
    forwarded VM must not treat "could not fetch" as "the user removed every
    port": converging on the fallback set would tear the user's forwards down
    on a transient CCN error. Strict callers skip reconciling instead.
    """
    ports_requests: dict[int, dict[str, bool]] = {}
    try:
        settings_for_user = await get_user_settings(content.address, "port-forwarding")
        vm_port_forwarding = settings_for_user.get(str(vm_id), {}) or {}
        fetched = vm_port_forwarding.get("ports", {})
        ports_requests = {int(port): flags for port, flags in fetched.items()}
    except Exception:
        if strict:
            raise
        logger.info("Could not fetch port redirect settings for %s", content.address, exc_info=True)

    # Always forward SSH.
    ports_requests.setdefault(22, {"tcp": True, "udp": False})

    forwards: list[PortForwardSpec] = []
    for vm_port, flags in ports_requests.items():
        for protocol in (Protocol.TCP, Protocol.UDP):
            if flags.get(protocol.value):
                forwards.append(
                    PortForwardSpec(
                        vm_id=vm_id,
                        host_port=HostPort(0),
                        vm_port=GuestPort(int(vm_port)),
                        protocol=protocol,
                    )
                )
    return forwards


async def resolve_instance_desired_forwards(vm_id: VmId, content, *, strict: bool = False) -> list[PortForwardSpec]:
    """The full desired forward set for an instance: the user's aggregate
    settings plus always-SSH (``resolve_port_forwards``), and, for a SEV-SNP
    confidential instance, the runtime manifest's RA-TLS attestation port.

    Every instance forward computation must go through here: a reconciler
    that diffs against a set missing the attestation port tears its host
    mapping down (this is how SNP instances lost their 8443 mapping in the
    field: the aggregate watcher and the re-adoption healing path converged
    on the aggregate+SSH set). The CLI discovers the guest's attestation
    endpoint through that mapping.

    A manifest fetch failure raises (VmSetupError) instead of returning the
    reduced set, for the same reason ``strict=`` exists on the aggregate
    fetch: a convergence caller must skip healing rather than converge onto
    a set that strips the attestation mapping.
    """
    forwards = await resolve_port_forwards(vm_id, content, strict=strict)
    if is_snp_instance(content):
        attest_port = await resolve_instance_attestation_port(content)
        if not any(int(f.vm_port) == attest_port and f.protocol is Protocol.TCP for f in forwards):
            forwards.append(
                PortForwardSpec(
                    vm_id=vm_id,
                    host_port=HostPort(0),
                    vm_port=GuestPort(attest_port),
                    protocol=Protocol.TCP,
                )
            )
    return forwards


async def _reconcile_forwards(supervisor: Supervisor, vm_id: VmId, desired_specs: list[PortForwardSpec]) -> None:
    """Diff `desired_specs` against what the hypervisor currently reports for
    `vm_id` and issue add/remove calls so the two converge. The hypervisor
    owns application and persistence; this is pure agent policy, and it is
    idempotent: calling it again with the same desired set (e.g. on
    re-adoption) issues no calls at all.
    """
    desired = {(int(spec.vm_port), spec.protocol): spec for spec in desired_specs}
    current = {(int(info.vm_port), info.protocol): info for info in await supervisor.list_port_forwards(vm_id)}
    for key, info in current.items():
        if key not in desired:
            await supervisor.remove_port_forward(vm_id, info.host_port, info.protocol)
    for key, spec in desired.items():
        if key not in current:
            await supervisor.add_port_forward(spec)


async def reconcile_port_forwards(supervisor: Supervisor, vm_id: VmId, content, *, strict: bool = False) -> None:
    """Drive the hypervisor's forwards to match the workload's desired set.

    Agent policy half of the old fetch_port_redirect_config_and_setup: compute
    the desired set, then converge through ``_reconcile_forwards``.

    A V-PROGRAM's desired set is its manifest's attestation port alone: the
    aggregate and always-SSH policy of instances must never apply to it. A
    manifest fetch failure always raises (VmSetupError), whatever ``strict=``.

    ``strict=`` follows ``resolve_port_forwards``' contract and the caller's
    situation: a caller reconciling a VM that already has forwards (the
    aggregate watcher, the user-triggered refresh endpoint) must pass
    ``strict=True``, because converging onto the SSH-only fallback after a
    transient aggregate-fetch failure would tear the user's own forwards
    down. A caller establishing a VM's FIRST forwards (the legacy-SEV
    post-init setup in the operator API) keeps the lenient default: there is
    nothing to tear down yet, and the SSH-only fallback at least makes the
    VM reachable, mirroring the create path.
    """
    if isinstance(content, VerifiableProgramContent):
        attest_port = await resolve_vprogram_attestation_port(content)
        await reconcile_vprogram_port_forwards(supervisor, vm_id, attest_port)
        return
    await _reconcile_forwards(supervisor, vm_id, await resolve_instance_desired_forwards(vm_id, content, strict=strict))


def resolve_vprogram_port_forwards(vm_id: VmId, attest_port: int | None) -> list[PortForwardSpec]:
    """The only forward a V-PROGRAM gets: the manifest's RA-TLS attestation
    port (tcp), mapped to a host IPv4 port so an external client (the aleph
    CLI) can reach the guest's RA-TLS endpoint. Host-only DNAT,
    measurement-neutral: unlike instances, no user aggregate is consulted and
    SSH is never force-added. `attest_port` is None when the manifest
    declared no aleph.ra-tls tcp transport; that V-PROGRAM gets no mapping.
    """
    if attest_port is None:
        return []
    return [
        PortForwardSpec(
            vm_id=vm_id,
            host_port=HostPort(0),
            vm_port=GuestPort(int(attest_port)),
            protocol=Protocol.TCP,
        )
    ]


async def reconcile_vprogram_port_forwards(supervisor: Supervisor, vm_id: VmId, attest_port: int | None) -> None:
    """Drive the hypervisor's forwards to match the V-PROGRAM's single
    attestation-port mapping. Reuses ``_reconcile_forwards``, so it is
    idempotent by construction: both the create path and the re-adoption
    path (``reconcile_adopted_port_forwards``) call it safely.
    """
    await _reconcile_forwards(supervisor, vm_id, resolve_vprogram_port_forwards(vm_id, attest_port))


async def reconcile_adopted_port_forwards(supervisor: Supervisor, registry: AgentVmRegistry, vm_hash: ItemHash) -> None:
    """Best-effort port-forward healing for a VM adopted already-created.

    The create path applies forwards right after the VM first reaches RUNNING;
    a VM re-adopted on a later allocation (typically after an agent restart)
    skipped that step in this agent's lifetime. If the previous life crashed
    in the window between RUNNING and the forward setup, the VM is up but
    unreachable (no SSH for an instance, no attestation endpoint for a
    V-PROGRAM); for instances, the port-forwarding aggregate may also have
    changed while the agent was down, past the live aggregate watcher.
    Converge the hypervisor state here.

    Best-effort by design, unlike the create path (which fails loudly and
    tears the VM down): the adopted VM is already up and possibly serving, so
    a healing failure must never fail the allocation and invite scheduler
    churn. Skipping leaves exactly the state we found.
    """
    record = registry.get(vm_hash)
    if record is None:
        # Nothing to derive the desired forward set from (agent DB loss).
        logger.warning("No agent record for adopted VM %s; port forwards left as found", vm_hash)
        return
    vm_id = VmId(str(vm_hash))
    content = record.message
    try:
        if isinstance(content, VerifiableProgramContent) or _is_spec_eligible(content):
            # strict: a failed aggregate fetch must skip healing, not converge
            # the VM onto the SSH-only fallback set (which would remove the
            # user's aggregate-declared forwards on a transient CCN error).
            # A failed runtime-manifest fetch (SNP instances, V-PROGRAMs)
            # skips the same way, so healing never strips the attestation
            # mapping either.
            await reconcile_port_forwards(supervisor, vm_id, content, strict=True)
        # Programs get no agent-side forwards: nothing to heal.
    except Exception:
        logger.warning("Could not reconcile port forwards for adopted VM %s; left as found", vm_hash, exc_info=True)


class VmStartupError(Exception):
    """A VM was created but never reached the running state: it entered a
    terminal status (FAILED/STOPPED) or timed out before RUNNING.

    Agent-internal (raised by ``_wait_until_running``, never crosses the
    Supervisor boundary), so it is not part of the SupervisorError vocabulary.
    ``_raise_http_for_program_error`` maps it to a clear HTTP reason instead of
    the generic "unhandled error" bucket, for every VM type."""


async def _wait_until_running(
    supervisor: Supervisor,
    vm_id: VmId,
    *,
    timeout: float | None = None,
    interval: float | None = None,
) -> VmInfo:
    """Poll get_vm until the VM reports RUNNING.

    In-process the first poll already reports RUNNING (create_vm blocked until
    boot); across a future gRPC boundary this does real work. Raises
    VmStartupError on a terminal status or after `timeout` seconds.

    `timeout`/`interval` default to the module constants, resolved at call time
    so tests (and operators) can override them by patching the constants.
    """
    if timeout is None:
        timeout = _START_POLL_TIMEOUT_SECONDS
    if interval is None:
        interval = _START_POLL_INTERVAL_SECONDS
    deadline = asyncio.get_running_loop().time() + timeout
    while True:
        info = await supervisor.get_vm(vm_id)
        if info.status is VmStatus.RUNNING:
            return info
        if info.status in (VmStatus.STOPPED, VmStatus.FAILED):
            msg = f"VM {vm_id} entered status {info.status.value} while waiting to start"
            raise VmStartupError(msg)
        if asyncio.get_running_loop().time() >= deadline:
            msg = f"VM {vm_id} did not reach RUNNING within {timeout}s"
            raise VmStartupError(msg)
        await asyncio.sleep(interval)


_ATTEST_READY_TIMEOUT_SECONDS = 90.0
_ATTEST_READY_POLL_INTERVAL_SECONDS = 2.0


async def _wait_until_attest_endpoint_listens(
    supervisor: Supervisor,
    vm_id: VmId,
    attest_port: int,
    *,
    timeout: float | None = None,
    interval: float | None = None,
) -> None:
    """Gate a confidential create on the guest's RA-TLS attestation service
    accepting a TCP connection.

    RUNNING only proves the controller unit is active: an SNP launch can wedge
    inside firmware while QEMU lives on, and the attestation endpoint is the
    guest's sole consumer-facing contract. A guest that never listens is a
    failed launch and must fail the create loudly (the caller tears down and
    the scheduler retries), not survive as a zombie the owner can only watch.
    """
    if timeout is None:
        timeout = _ATTEST_READY_TIMEOUT_SECONDS
    if interval is None:
        interval = _ATTEST_READY_POLL_INTERVAL_SECONDS
    info = await supervisor.get_vm(vm_id)
    address = info.ipv4.address
    if not address:
        msg = f"VM {vm_id} has no IPv4 assignment to reach its attestation endpoint"
        raise VmStartupError(msg)
    deadline = asyncio.get_running_loop().time() + timeout
    while True:
        try:
            _reader, writer = await asyncio.wait_for(asyncio.open_connection(address, attest_port), timeout=5.0)
        except (OSError, asyncio.TimeoutError):
            if asyncio.get_running_loop().time() >= deadline:
                msg = (
                    f"VM {vm_id} guest attestation endpoint {address}:{attest_port} did not "
                    f"accept a TCP connection within {timeout}s: the guest likely failed to boot"
                )
                raise VmStartupError(msg) from None
            await asyncio.sleep(interval)
        else:
            # The gate's success condition (TCP accept) is already met here:
            # if the RA-TLS server RSTs this probe connection right after
            # accept, that is a close-time detail, not a launch failure.
            try:
                writer.close()
                await writer.wait_closed()
            except OSError:
                pass
            return


async def finish_instance_create(supervisor: Supervisor, vm_id: VmId, content) -> None:
    """Post-create completion shared by the normal create path and the migration
    import runner: wait until the instance reports RUNNING, then apply the
    agent's resolved port forwards (always-22 plus the user's port-forwarding
    aggregate, plus the attestation port for SNP instances) through
    supervisor.add_port_forward.

    create_vm_from_spec only reloads *persisted* host port mappings, so a fresh
    destination (migration) would otherwise come up with no port forward at all
    - no SSH, and mapped_ports empty. Running the same tail here keeps a migrated
    instance identical to a freshly created one.
    """
    await _wait_until_running(supervisor, vm_id)
    for forward in await resolve_instance_desired_forwards(vm_id, content):
        await supervisor.add_port_forward(forward)


async def _wait_until_gone(
    supervisor: Supervisor,
    vm_id: VmId,
    *,
    timeout: float | None = None,
    interval: float | None = None,
) -> None:
    """Poll get_vm until the VM is gone (VmNotFoundError)."""
    if timeout is None:
        timeout = _START_POLL_TIMEOUT_SECONDS
    if interval is None:
        interval = _START_POLL_INTERVAL_SECONDS
    deadline = asyncio.get_running_loop().time() + timeout
    while True:
        try:
            await supervisor.get_vm(vm_id)
        except VmNotFoundError:
            return
        if asyncio.get_running_loop().time() >= deadline:
            msg = f"VM {vm_id} did not stop within {timeout}s"
            raise asyncio.TimeoutError(msg)
        await asyncio.sleep(interval)


async def _retire_after_create_failure(
    vm_hash: ItemHash,
    *,
    supervisor: Supervisor,
    registry: AgentVmRegistry,
    had_volumes: bool,
    what: str,
) -> None:
    """Retire a VM whose create attempt failed.

    The reason depends on whether its volumes already existed before this
    attempt started (``had_volumes``, snapshotted before any allocation, e.g.
    before build_*_spec runs). A create that allocated fresh disks retires
    FAILED_CREATE: nothing worth keeping, purge everything. A create that
    failed against volumes that already existed is the re-create path for a
    host-persistent VM (downloader._make_writable_volume returns early when
    the destination already exists), and must not wipe them: it retires
    RECREATE instead, which keeps the record and the disks. Dropping the
    record while keeping the disks would make the reconciler treat the
    directory as an orphan and purge it after VOLUME_CREATE_GUARD, which is
    why this is RECREATE and not a records-only teardown.

    For a persistent record the kept record is a known phantom: it describes
    a VM that is not running, and it keeps counting in CapacityManager's
    committed memory and vCPU sums (see ``_committed_resources``) until the
    next allocation cycle replaces or retires it. For a non-persistent record
    RECREATE releases the reservation while keeping the record and disks, so
    the stopped VM does not count against the program bucket. Either way the
    record never blocks the retry of its own create, which admits through
    ``check_message`` with ``exclude_vm_hash`` set; a persistent phantom does
    hold capacity against other VMs in the meantime. Straightening that out
    means a record lifecycle that separates "allocated" from "running",
    which is not this work.

    Never lets a teardown error mask the original failure: logs and
    swallows.
    """
    reason = RetireReason.RECREATE if had_volumes else RetireReason.FAILED_CREATE
    try:
        await retire_vm(vm_hash, reason, supervisor=supervisor, registry=registry)
    except Exception:
        logger.exception("Teardown of half-started %s %s failed", what, vm_hash)


def _log_lost_create_race(vm_hash: ItemHash, what: str) -> None:
    """Say that this create found the VM already there.

    The supervisor refuses a create for an id it already holds, which means
    another start path built this VM while this one was downloading. Treating
    that as a failure would tear down the VM the other caller just brought up.
    """
    logger.info("%s %s already exists: another start built it, leaving it alone", what, vm_hash)


def _admit_create(content, vm_hash: ItemHash, *, capacity: CapacityManager, rebuild: bool) -> None:
    """Run the admission this create is to be judged by.

    A rebuild of a VM this node already holds a record for is not new load:
    its memory and vCPUs were reserved when it was first admitted and nothing
    gave them back when the guest died, so only the disk it does not already
    hold is judged. A first create, and any create whose caller cannot vouch
    that this is a rebuild, goes through the full check.
    """
    if rebuild:
        capacity.check_recreate(content, vm_hash=vm_hash)
    else:
        capacity.check_message(content, exclude_vm_hash=vm_hash)


async def create_vm_execution(
    vm_hash: ItemHash,
    *,
    supervisor: Supervisor,
    registry: AgentVmRegistry,
    capacity: CapacityManager,
    recreate: bool = False,
) -> None:
    """Create a VM for the given message.

    Whether the VM is persistent is the message's business, not the caller's:
    a program says so in ``on.persistent`` and everything else this path
    creates is persistent by construction.

    Every supported content type is created through the Supervisor abstraction:
    programs through the spec program path, instances (QEMU-only, including
    confidential and GPU instances) through the spec path. Capacity admission
    (the memory buckets, vCPU overcommit) and GPU resolution are agent policy,
    run through ``capacity`` before create_vm; the supervisor only enforces its
    mechanism backstops. The agent records and persists its own knowledge of
    the VM and returns None; the hypervisor object lives behind the supervisor.
    The agent never touches a VmPool: there is no legacy pool fallback anymore.
    An unsupported content type is rejected with a clear error.

    ``recreate`` says the caller is building again a VM this node already
    holds, so admission may skip the memory and vCPU checks when the registry
    holds the hash and its record still holds a reservation. Only a caller
    that knows this (the convergence loop, the operator's reboot and reinstall)
    sets it.
    """
    # Read before the branches below record anything. Each of them records the
    # VM before it admits it, so by admission time the registry always holds
    # the hash and could no longer tell a rebuild from a first create. An
    # on-demand program whose idle retirement released its reservation is not a
    # rebuild that still holds capacity: it must pass the full admission.
    existing_record = registry.get(vm_hash)
    rebuild = recreate and existing_record is not None and existing_record.reserved
    message, original_message = await load_updated_message(vm_hash)

    logger.debug(f"Message: {json.dumps(message.model_dump(exclude_none=True), indent=4, sort_keys=True, default=str)}")

    content = message.content
    if isinstance(content, ProgramContent):
        # Programs go through the spec path. Persistent programs boot under
        # systemd now; their guest configuration (code push) is applied lazily
        # on the first request through _ensure_program_vm. On-demand programs
        # are created and configured per request there too, so this branch only
        # does eager work for the persistent (scheduled) case.
        # Everything from admission to the registry commit runs under the
        # create guard: it adopts any retained volumes for this hash and keeps
        # the storage reconciler off a VM that is still being built.
        with creating(str(vm_hash)):
            # Snapshot before any allocation: a persistent program's volumes may
            # already exist (host persistence), and a failed create must not
            # wipe them (see _retire_after_create_failure).
            had_volumes = await asyncio.to_thread(vm_has_volumes, vm_hash)
            # Recorded before admission, like the instance path. The record is
            # what a concurrent create's admission counts, so recording after
            # create_vm returned let two programs that only fit once both pass
            # against a sum that saw neither; the record's own hash is left
            # out of its own check.
            record = registry.record(
                vm_hash, message=content, original=original_message.content, persistent=bool(content.on.persistent)
            )
            try:
                _admit_create(content, vm_hash, capacity=capacity, rebuild=rebuild)
                spec, _resources = await build_program_create_vm_spec(vm_hash, content)
                info = await create_vm_with_ipv6(supervisor, spec)
                await _wait_until_running(supervisor, info.vm_id)
            except VmAlreadyExistsError:
                _log_lost_create_race(vm_hash, "Program VM")
                return None
            except Exception:
                # Admission, build, create or readiness failed: retire the
                # record and whatever was started, but never let a teardown
                # error mask the original failure.
                await _retire_after_create_failure(
                    vm_hash, supervisor=supervisor, registry=registry, had_volumes=had_volumes, what="program VM"
                )
                raise
            await persist_record(vm_hash, record)
        return None

    if _is_spec_eligible(content):
        # Record the owner identity up front — BEFORE build_create_vm_spec (which
        # downloads the confidential rootfs/firmware, several seconds) and before
        # create_vm (~20s). The scheduler exposes placement earlier, so a
        # confidential owner's one-shot init-session call can land anywhere in that
        # download+create window. Recording here lets the operator API answer
        # owner-auth immediately via get_agent_record_or_404; otherwise that lookup
        # 404s before the awaiting-init wait can even run, the owner's single call
        # is lost, and the test forgets the instance (which the reconcile then
        # reaps). The endpoint still waits for the VM to reach the awaiting-init
        # state before initializing it; the supervisor machinery never reads this
        # record. Spec-eligible VMs are QEMU instances, always persistent.
        record = registry.record(vm_hash, message=content, original=original_message.content, persistent=True)
        # Everything from admission to the registry commit runs under the
        # create guard: it adopts any retained volumes for this hash and keeps
        # the storage reconciler off a VM that is still being built.
        with creating(str(vm_hash)):
            snp_instance = is_snp_instance(content)
            attest_port: int | None = None
            # Snapshot before any allocation: a persistent instance's volumes may
            # already exist (host persistence, e.g. a crash-recovery re-create),
            # and a failed create must not wipe them (see
            # _retire_after_create_failure). Reused by both except blocks below:
            # they cover the same create attempt.
            had_volumes = await asyncio.to_thread(vm_has_volumes, vm_hash)
            try:
                _admit_create(content, vm_hash, capacity=capacity, rebuild=rebuild)
                if snp_instance:
                    # SEV-SNP confidential instances build through the dedicated
                    # LUKS-rootfs SNP launch path, not build_create_vm_spec (which
                    # would build a SEV spec with no firmware, since these
                    # messages carry no trusted_execution.firmware). A
                    # confidential instance declares its GPUs in
                    # trusted_execution.gpu (they ride the measured cmdline);
                    # requirements.gpu is the unmeasured pass-through route and
                    # is rejected before any staging I/O runs.
                    if requested_gpu_ids(content):
                        msg = (
                            "plain GPU passthrough is not supported on SEV-SNP instances; "
                            "declare confidential GPUs in trusted_execution.gpu"
                        )
                        raise VmSetupError(msg)
                    spec, attest_port = await build_snp_instance_spec(vm_hash, content, str(message.sender))
                    # The measured requirement is already in the spec's cmdline;
                    # the concrete CC-mode cards are picked here, after staging,
                    # mirroring the V-PROGRAM branch below.
                    snp_gpu = confidential_gpu(content)
                    if snp_gpu is not None:
                        resolved_confidential = await capacity.resolve_confidential_gpus(
                            arch=snp_gpu.arch, count=snp_gpu.count, models=snp_gpu.models, owner=content.address
                        )
                        spec = replace(spec, gpus=resolved_confidential)
                else:
                    spec = await build_create_vm_spec(vm_hash, content)
                # GPU holds are still taken after the download, so a failed
                # download never consumes one: the requested device_ids are
                # resolved to concrete host cards here (owner = message.address,
                # consuming this owner's own holds). Disk, memory and vCPUs were
                # judged before the download, by check_message above.
                if not snp_instance:
                    # Pass-through GPU resolution only applies to the legacy
                    # spec path: an SNP instance's confidential cards are
                    # resolved above, and requirements.gpu is refused there.
                    requested_gpus = requested_gpu_ids(content)
                    if requested_gpus:
                        resolved_gpus = await capacity.resolve_gpus(requested_gpus, owner=content.address)
                        spec = replace(spec, gpus=resolved_gpus)
                info = await create_vm_with_ipv6(supervisor, spec)
            except VmAlreadyExistsError:
                _log_lost_create_race(vm_hash, "Instance")
                return None
            except Exception:
                # build, GPU resolution or create failed: retire the early
                # record so a failed create never leaves a dangling
                # owner-identity entry behind (a record with no VM the
                # supervisor knows about), and drop any runtime bundle
                # build_snp_instance_spec may have already extracted before
                # the failure.
                await _retire_after_create_failure(
                    vm_hash, supervisor=supervisor, registry=registry, had_volumes=had_volumes, what="instance"
                )
                raise
            if info.awaiting_confidential_init:
                # A confidential VM is created but not started: only the owner can
                # start it, by uploading the session certificates via
                # /confidential/initialize. Waiting for RUNNING would block forever,
                # and there are no port forwards to apply on a VM that is not up.
                # This mirrors the message path, which never waits on a confidential
                # VM either. SNP instances never set this: the daemon boots them
                # immediately, so this branch is SEV-only.
                await persist_record(vm_hash, record)
                return None
            try:
                await finish_instance_create(supervisor, info.vm_id, content)
                if attest_port is not None:
                    # finish_instance_create mapped the attestation port already
                    # (it is part of the instance's desired forward set); wait
                    # until the guest service (aleph.ra-tls) behind it listens
                    # before declaring the create done.
                    await _wait_until_attest_endpoint_listens(supervisor, info.vm_id, attest_port)
            except Exception:
                # Readiness or port-forward setup failed: retire the half-started
                # VM, but never let a teardown error mask the original failure.
                await _retire_after_create_failure(
                    vm_hash, supervisor=supervisor, registry=registry, had_volumes=had_volumes, what="VM"
                )
                raise
            # Agent persists its own knowledge; the hypervisor object is not
            # touched. Registry rehydration and past-logs owner-auth read the
            # message back from the agent DB.
            await persist_record(vm_hash, record)
        return None

    if isinstance(content, VerifiableProgramContent):
        # V-PROGRAM: an auto-booting confidential VM. build_vprogram_spec
        # fetches the runtime manifest, integrity-checks and stages the
        # measured bundle, and returns a spec whose TeeConfig takes the
        # measured launch path the manifest's platform names (SEV-SNP or
        # TDX). Mirrors the instance path above: record early, build spec,
        # create, wait, persist; forget (and tear down) on failure. Unlike
        # SEV instances there is no owner session to wait for: the daemon
        # boots a measured VM immediately (awaiting_confidential_init is
        # never set), so the plain readiness wait applies.
        record = registry.record(vm_hash, message=content, original=original_message.content, persistent=True)
        # Everything from admission to the registry commit runs under the
        # create guard: it adopts any retained volumes for this hash and keeps
        # the storage reconciler off a VM that is still being built.
        with creating(str(vm_hash)):
            # Snapshot before any allocation, same reasoning as the instance path
            # above; reused by both except blocks below, which cover the same
            # create attempt.
            had_volumes = await asyncio.to_thread(vm_has_volumes, vm_hash)
            try:
                _admit_create(content, vm_hash, capacity=capacity, rebuild=rebuild)
                spec, attest_port = await build_vprogram_spec(vm_hash, content)
                # A confidential GPU is resolved against the host's CC-mode
                # cards here, after staging, through the same
                # resolve_confidential_gpus call the instance path makes. The
                # message names a family and a count; the CRN picks the cards.
                # A TDX runtime never gets here with a GPU: the build refuses it.
                gpu = content.gpu
                if gpu is not None:
                    resolved = await capacity.resolve_confidential_gpus(
                        arch=gpu.arch, count=gpu.count, models=gpu.models, owner=content.address
                    )
                    spec = replace(spec, gpus=resolved)
                info = await create_vm_with_ipv6(supervisor, spec)
            except VmAlreadyExistsError:
                _log_lost_create_race(vm_hash, "V-PROGRAM")
                return None
            except Exception:
                # build, GPU resolution or create failed: retire the early
                # record, and drop any bundle build_vprogram_spec may have
                # already extracted before the failure (e.g. capacity
                # admission fails after staging).
                await _retire_after_create_failure(
                    vm_hash, supervisor=supervisor, registry=registry, had_volumes=had_volumes, what="V-PROGRAM"
                )
                raise
            try:
                await _wait_until_running(supervisor, info.vm_id)
                # Host-only DNAT so an external client (the aleph CLI) can reach
                # the guest's RA-TLS attestation endpoint; measurement-neutral
                # (no guest image/cmdline change) and idempotent via the same
                # reconcile machinery the instance path uses.
                #
                # A reconcile failure lands in the teardown branch below on
                # purpose, mirroring the instance path: a V-PROGRAM whose
                # attestation endpoint cannot be mapped is unreachable for its
                # sole consumer, so failing the create loudly (and letting the
                # scheduler retry) beats keeping an unusable VM alive.
                await reconcile_vprogram_port_forwards(supervisor, info.vm_id, attest_port)
                if attest_port is not None:
                    await _wait_until_attest_endpoint_listens(supervisor, info.vm_id, attest_port)
            except Exception:
                # Readiness or port-forward setup failed: retire the half-started
                # V-PROGRAM, but never let a teardown error mask the original
                # failure.
                await _retire_after_create_failure(
                    vm_hash, supervisor=supervisor, registry=registry, had_volumes=had_volumes, what="V-PROGRAM"
                )
                raise
            await persist_record(vm_hash, record)
        return None

    # Every supported content type is handled above: programs through the spec
    # program path, instances (plain, GPU, confidential) through the spec path.
    # There is no pool fallback anymore. Anything else is genuinely unsupported.
    raise HTTPBadRequest(
        reason="Unsupported message type",
        text=f"VM {vm_hash} has content type {type(content).__name__}, which this CRN cannot run.",
    )


# create_vm_execution and its HTTP-mapping wrapper, which callers pick between.
CreateVmExecution = Callable[..., Awaitable[None]]


async def create_vm_execution_or_raise_http_error(
    vm_hash: ItemHash,
    *,
    supervisor: Supervisor,
    registry: AgentVmRegistry,
    capacity: CapacityManager,
    recreate: bool = False,
) -> None:
    # The spec path retires a half-started VM as FAILED_CREATE inside
    # create_vm_execution, so this wrapper only translates failures to HTTP
    # responses. The agent holds no pool to clean up.
    try:
        return await create_vm_execution(
            vm_hash=vm_hash, supervisor=supervisor, registry=registry, capacity=capacity, recreate=recreate
        )
    except Exception as error:
        _raise_http_for_program_error(error, vm_hash)
        raise  # pragma: no cover - _raise_http_for_program_error always raises


async def _resolve_program_content(vm_hash: ItemHash, registry: AgentVmRegistry):
    """The (message, original) contents for a program, from the agent's own
    registry when known, else loaded from the network."""
    record = registry.get(vm_hash)
    if record is not None:
        return record.message, record.original
    message, original_message = await load_updated_message(vm_hash)
    return message.content, original_message.content


def _raise_http_for_program_error(error: Exception, vm_hash: ItemHash) -> None:
    """Map create/setup failures to HTTP responses, for every VM type.

    Both the agent-side download phase and the supervisor boundary now raise the
    closed ``supervisor_interface.errors.SupervisorError`` vocabulary, so the
    branches below match a single error hierarchy.
    """
    if isinstance(error, ResourceDownloadError):
        logger.exception(error)
        raise HTTPBadRequest(reason="Code, runtime or data not available") from error
    if isinstance(error, UnsupportedWorkloadError):
        # Before its parent: not a matter of room or of time on this node.
        logger.warning("Refusing %s: %s", vm_hash, error)
        raise HTTPBadRequest(reason="Unsupported workload", text=unsupported_message(error.feature)) from error
    if isinstance(error, (InsufficientResourcesError, supervisor_errors.InsufficientResourcesError)):
        logger.warning("Refusing %s: %s", vm_hash, error)
        raise HTTPServiceUnavailable(
            reason="Insufficient capacity",
            text="This CRN cannot host the requested workload at this time.",
        ) from error
    if isinstance(error, FileTooLargeError):
        # An oversized resource is the message's fault, not the node's.
        raise HTTPBadRequest(reason=str(error) or "File too large") from error
    if isinstance(error, VmStartupError):
        # Created but never reached RUNNING (terminal status or start timeout):
        # a distinct, expected outcome, not the generic "unhandled error".
        logger.warning("VM %s failed to start: %s", vm_hash, error)
        raise HTTPInternalServerError(reason="VM failed to start") from error
    if isinstance(error, VmSetupError):
        logger.exception(error)
        raise HTTPInternalServerError(reason="Error during vm initialisation") from error
    if isinstance(error, supervisor_errors.MicroVMInitError):
        logger.exception(error)
        raise HTTPInternalServerError(reason="Error during runtime initialisation") from error
    if isinstance(error, (HostNotFoundError, supervisor_errors.HostNotFoundError)):
        logger.exception(error)
        raise HTTPInternalServerError(reason="Host did not respond to ping") from error
    if isinstance(error, ClientResponseError):
        logger.exception(error)
        if error.status == 404:
            raise HTTPInternalServerError(reason=f"Item hash {vm_hash} not found") from error
        raise HTTPInternalServerError(reason=f"Error downloading {vm_hash}") from error
    logger.exception(error)
    raise HTTPInternalServerError(reason="Unhandled error during initialisation") from error


async def _ensure_program_vm(
    vm_hash: ItemHash,
    content: ProgramContent,
    original,
    *,
    supervisor: Supervisor,
    registry: AgentVmRegistry,
    capacity: CapacityManager,
    program_client: ProgramGuestClient,
) -> VmInfo:
    """Get-or-create a serving-ready program VM through the supervisor.

    A VM this agent process did not configure is recreated rather than
    reused: the runtime accepts exactly one configuration push per boot, so
    "unknown" and "already configured" are indistinguishable from outside.

    Serialised per VM: two concurrent cold requests must not both
    create-and-configure (the second would push a second configuration to a
    booted runtime). The first holds the lock through setup; followers then
    take the fast path on re-check.
    """
    vm_id = VmId(str(vm_hash))
    async with program_client.creation_lock(vm_id):
        try:
            info: VmInfo | None = await supervisor.get_vm(vm_id)
        except VmNotFoundError:
            info = None

        if info is not None:
            if info.status is VmStatus.RUNNING and program_client.is_ready(vm_id):
                return info
            logger.info("Program VM %s is %s/unconfigured; recreating", vm_hash, info.status.value)
            await program_client.forget(vm_id)
            await retire_vm(vm_hash, RetireReason.RECREATE, supervisor=supervisor, registry=registry)
            await _wait_until_gone(supervisor, vm_id)

        try:
            # Everything from the snapshot to the registry commit runs under
            # the create guard: it adopts any retained volumes for this hash
            # and keeps the storage reconciler off a VM still being built.
            with creating(str(vm_hash)):
                # Snapshot before any allocation: a persistent program's volumes
                # may already exist (host persistence, or the recreate just
                # above), and a failed create must not wipe them.
                had_volumes = await asyncio.to_thread(vm_has_volumes, vm_hash)
                previous_record = registry.get(vm_hash)
                # Reserve before admission, with no await between the record and
                # the check: a concurrent request for another program must see
                # this pending VM in the committed sums, or both pass against
                # the same headroom.
                registry.record(vm_hash, message=content, original=original, persistent=bool(content.on.persistent))
                try:
                    capacity.check_message(content, exclude_vm_hash=vm_hash)
                    spec, resources = await build_program_create_vm_spec(vm_hash, content)
                    await create_vm_with_ipv6(supervisor, spec)
                except BaseException:
                    # No VM is running yet (including client-disconnect
                    # cancellation): restore the record this attempt replaced,
                    # or drop the freshly reserved one.
                    if previous_record is None:
                        registry.forget(vm_hash)
                    else:
                        restored = registry.record(
                            vm_hash,
                            message=previous_record.message,
                            original=previous_record.original,
                            persistent=previous_record.persistent,
                        )
                        restored.reserved = previous_record.reserved
                    raise
                try:
                    info = await _wait_until_running(supervisor, vm_id)
                    await program_client.setup_program(info, content, resources)
                except Exception:
                    await program_client.forget(vm_id)
                    await _retire_after_create_failure(
                        vm_hash, supervisor=supervisor, registry=registry, had_volumes=had_volumes, what="program VM"
                    )
                    raise
                record = registry.record(
                    vm_hash, message=content, original=original, persistent=bool(content.on.persistent)
                )
                await persist_record(vm_hash, record)
            return info
        except web.HTTPException:
            raise
        except Exception as error:
            _raise_http_for_program_error(error, vm_hash)
            raise  # pragma: no cover - _raise_http_for_program_error always raises


def _program_result_response(result_raw: bytes, *, vm_hash: ItemHash, code_ref: str) -> web.Response:
    """Translate the runtime's msgpack reply into the HTTP response."""
    result = msgpack.loads(result_raw, raw=False)

    logger.debug(f"Result from VM: <<<\n\n{str(result)[:1000]}\n\n>>>")

    if "traceback" in result:
        # An error took place, the stacktrace of the error will be returned.
        # TODO: Add an option for VM developers to prevent stacktraces from being exposed.

        # The Diagnostics VM checks for the proper handling of exceptions.
        # This fills the logs with noisy stack traces, so we ignore this specific error.
        ignored_errors = ['raise CustomError("Whoops")', "main.CustomError: Whoops"]

        if settings.IGNORE_TRACEBACK_FROM_DIAGNOSTICS and any(
            ignored_error in result["traceback"] for ignored_error in ignored_errors
        ):
            logger.debug('Ignored traceback from CustomError("Whoops")')
        else:
            logger.warning(result["traceback"])

        return web.Response(
            status=HTTPInternalServerError.status_code,
            reason="Error in VM execution",
            body=result["traceback"],
            content_type="text/plain",
        )

    # HTTP Headers require specific data structure
    headers = CIMultiDict([(key.decode().lower(), value.decode()) for key, value in result["headers"]["headers"]])
    if "content-length" not in headers:
        headers["Content-Length".lower()] = str(len(result["body"]["body"]))
    for header in ["Content-Encoding", "Transfer-Encoding", "Vary"]:
        if header in headers:
            del headers[header]

    headers.update(
        {
            "Aleph-Program-ItemHash": str(vm_hash),
            "Aleph-Program-Code-Ref": code_ref,
        }
    )

    return web.Response(
        status=result["headers"]["status"],
        body=result["body"]["body"],
        headers=headers,
    )


async def run_code_on_request(vm_hash: ItemHash, path: str, request: web.Request) -> web.Response:
    """
    Execute the code corresponding to the 'code id' in the path.
    """
    supervisor: Supervisor = request.app["supervisor"]
    expiry: ExpiryManager = request.app["expiry"]
    update_watcher: UpdateWatcher = request.app["update_watcher"]
    registry: AgentVmRegistry = request.app["vm_registry"]
    capacity: CapacityManager = request.app["capacity"]
    program_client: ProgramGuestClient = request.app["program_client"]
    vm_id = VmId(str(vm_hash))
    expiry.cancel(vm_id)  # do not reap a VM we are about to serve

    content, original = await _resolve_program_content(vm_hash, registry)
    if isinstance(content, VerifiableProgramContent):
        raise HTTPBadRequest(reason=f"VM {vm_hash} is a V-PROGRAM: executions are scheduler-controlled")
    if not isinstance(content, ProgramContent):
        raise HTTPBadRequest(reason=f"VM {vm_hash} is an instance, not a program")

    persistent = bool(content.on.persistent)
    info = await _ensure_program_vm(
        vm_hash,
        content,
        original,
        supervisor=supervisor,
        registry=registry,
        capacity=capacity,
        program_client=program_client,
    )

    timeout = content.resources.seconds
    scope: dict = await build_asgi_scope(path, request, timeout=timeout)

    try:
        # On-demand programs are recreated per request; the agent reaches their
        # guest channel directly. A persistent program is long-lived behind the
        # supervisor, which runs the code over the channel on its side.
        if persistent:
            result_raw = await supervisor.run_program_code(vm_id, scope, timeout=timeout)
        else:
            result_raw = await program_client.run_code(info, scope, timeout=timeout)

        if result_raw == b"":
            # Missing result from the init process of the virtual machine, not
            # even an error message. It may have completely crashed. Tear an
            # on-demand VM down (it is recreated on a future request); a
            # persistent VM is left for the scheduler to restart.
            if not persistent:
                # An on-demand VM comes back on the next request: RECREATE
                # keeps its host-port forwards and disks.
                await retire_vm(vm_hash, RetireReason.RECREATE, supervisor=supervisor, registry=registry)
                await program_client.forget(vm_id)

            return web.Response(
                status=HTTPBadGateway.status_code,
                reason="No response from VM",
                text="VM did not respond and was shut down",
            )

        return _program_result_response(result_raw, vm_hash=vm_hash, code_ref=content.code.ref)
    except asyncio.TimeoutError:
        logger.warning(f"VM {vm_hash} did not respond within `resource.seconds`")
        return HTTPGatewayTimeout(body="Program did not respond within `resource.seconds`")
    except UnpackValueError as error:
        logger.exception(error)
        return web.Response(status=HTTPBadGateway.status_code, reason="Invalid response from VM")
    finally:
        if settings.REUSE_TIMEOUT > 0:
            if settings.WATCH_FOR_UPDATES:
                update_watcher.watch(vm_id, vm_hash, request.app["pubsub"])
            # Persistent programs are long-running by design: never idle-reap them.
            if not persistent:
                expiry.schedule(vm_id, settings.REUSE_TIMEOUT)
        elif not persistent:
            update_watcher.cancel(vm_id)
            # REUSE_TIMEOUT == 0: tear down after every request, but the same
            # VM comes back on the next one, so RECREATE keeps its forwards
            # and disks.
            await retire_vm(vm_hash, RetireReason.RECREATE, supervisor=supervisor, registry=registry)
            await program_client.forget(vm_id)


async def run_code_on_event(
    vm_hash: ItemHash,
    event,
    pubsub: PubSub,
    *,
    supervisor: Supervisor,
    expiry: ExpiryManager,
    update_watcher: UpdateWatcher,
    registry: AgentVmRegistry,
    capacity: CapacityManager,
    program_client: ProgramGuestClient,
):
    """
    Execute code in response to an event.
    """
    vm_id = VmId(str(vm_hash))
    expiry.cancel(vm_id)  # do not reap a VM we are about to serve

    content, original = await _resolve_program_content(vm_hash, registry)
    if isinstance(content, VerifiableProgramContent):
        raise HTTPBadRequest(reason=f"VM {vm_hash} is a V-PROGRAM: executions are scheduler-controlled")
    if not isinstance(content, ProgramContent):
        raise HTTPBadRequest(reason=f"VM {vm_hash} is an instance, not a program")

    persistent = bool(content.on.persistent)
    info = await _ensure_program_vm(
        vm_hash,
        content,
        original,
        supervisor=supervisor,
        registry=registry,
        capacity=capacity,
        program_client=program_client,
    )

    scope: dict = await build_event_scope(event, timeout=content.resources.seconds)

    try:
        if persistent:
            result_raw = await supervisor.run_program_code(vm_id, scope, timeout=content.resources.seconds)
        else:
            result_raw = await program_client.run_code(info, scope, timeout=content.resources.seconds)
    except UnpackValueError as error:
        logger.exception(error)
        return web.Response(status=HTTPBadGateway.status_code, reason="Invalid response from VM")

    try:
        result = msgpack.loads(result_raw, raw=False)

        logger.debug(f"Result from VM: <<<\n\n{str(result)[:1000]}\n\n>>>")

        if "traceback" in result:
            logger.warning(result["traceback"])
            return web.Response(
                status=HTTPInternalServerError.status_code,
                reason="Error in VM execution",
                body=result["traceback"],
                content_type="text/plain",
            )

        logger.info(f"Result: {result['body']}")
        return result["body"]

    except UnpackValueError as error:
        logger.exception(error)
        return web.Response(status=HTTPBadGateway.status_code, reason="Invalid response from VM")
    finally:
        if settings.REUSE_TIMEOUT > 0:
            if settings.WATCH_FOR_UPDATES:
                update_watcher.watch(vm_id, vm_hash, pubsub)
            # Persistent programs are long-running by design: never idle-reap them.
            if not persistent:
                expiry.schedule(vm_id, settings.REUSE_TIMEOUT)
        elif not persistent:
            update_watcher.cancel(vm_id)
            # REUSE_TIMEOUT == 0: tear down after every event, but the same
            # VM comes back on the next one, so RECREATE keeps its forwards
            # and disks.
            await retire_vm(vm_hash, RetireReason.RECREATE, supervisor=supervisor, registry=registry)
            await program_client.forget(vm_id)


async def _create_persistent(
    vm_hash: ItemHash,
    *,
    supervisor: Supervisor,
    registry: AgentVmRegistry,
    capacity: CapacityManager,
    recreate: bool,
    create: CreateVmExecution | None = None,
) -> bool:
    """Create a persistent VM and wait for RUNNING, unless it ends awaiting its
    owner's confidential session. True in that last case."""
    vm_id = VmId(str(vm_hash))
    logger.info(f"Starting persistent virtual machine with id: {vm_hash}")
    # Resolved here, not as a default argument: a default would bind the
    # function object at import time, past any patch of the module name.
    await (create or create_vm_execution)(
        vm_hash=vm_hash, supervisor=supervisor, registry=registry, capacity=capacity, recreate=recreate
    )
    # A confidential VM is created but left awaiting its owner's session
    # (only the owner can start it via /confidential/initialize). Waiting
    # for RUNNING would block forever, so re-read the status and skip the
    # readiness barrier when it is awaiting init.
    try:
        info: VmInfo | None = await supervisor.get_vm(vm_id)
    except VmNotFoundError:
        info = None
    if info is not None and info.awaiting_confidential_init:
        logger.info(f"{vm_hash} is waiting for its owner to initialize the confidential session")
        return True
    # create_vm_execution blocks until RUNNING in-process today; this
    # re-poll is the explicit readiness barrier (and stays correct if a
    # future out-of-process create returns before the VM is RUNNING).
    await _wait_until_running(supervisor, vm_id)
    return False


async def start_persistent_vm(
    vm_hash: ItemHash,
    pubsub: PubSub | None,
    *,
    supervisor: Supervisor,
    registry: AgentVmRegistry,
    capacity: CapacityManager,
    expiry: ExpiryManager,
    update_watcher: UpdateWatcher,
    recreate: bool = False,
    create: CreateVmExecution | None = None,
) -> None:
    """Bring a scheduled VM up, whatever state this node holds it in.

    ``recreate`` says the caller is rebuilding a VM this node already holds a
    record for, so admission judges only the disk it does not hold yet.

    ``create`` performs the rebuild, defaulting to ``create_vm_execution``: a
    view passes the HTTP-mapping wrapper so a failed rebuild answers a mapped
    status rather than a bare 500.

    Serialised per hash: the download sits between the read and the create, so
    two concurrent starts would both read "this node does not have it" and
    build it. The lock lives here so a new caller cannot forget it.
    """
    async with vm_create_lock(str(vm_hash)):
        vm_id = VmId(str(vm_hash))
        try:
            info: VmInfo | None = await supervisor.get_vm(vm_id)
        except VmNotFoundError:
            info = None

        if info is not None:
            if info.awaiting_confidential_init:
                # Only the owner can start it, by uploading the session certificates
                # via /confidential/initialize. Waiting for RUNNING or recreating it
                # would loop forever, so leave it untouched.
                logger.info(f"{vm_hash} is waiting for its owner to initialize the confidential session")
            elif info.status == VmStatus.RUNNING and stale_ipv6(info.ipv6.network_cidr):
                # The pool changed under it: the guest holds an address this
                # node no longer routes. Rebuild it like a FAILED VM.
                logger.info(
                    f"{vm_hash} runs on IPv6 network {info.ipv6.network_cidr}, "
                    f"outside the pool {settings.IPV6_ADDRESS_POOL}: recreating"
                )
                await retire_vm(vm_hash, RetireReason.RECREATE, supervisor=supervisor, registry=registry)
                info = None
            elif info.status == VmStatus.RUNNING:
                logger.info(f"{vm_hash} is already running")
            elif info.status in (VmStatus.DEFINED, VmStatus.BOOTING):
                logger.info(f"{vm_hash} is already starting")
                await _wait_until_running(supervisor, vm_id)
            elif info.status == VmStatus.STOPPING:
                logger.info(f"{vm_hash} is stopping, waiting before restart")
                await _wait_until_gone(supervisor, vm_id)
                info = None
            elif info.status == VmStatus.STOPPED and await lacks_usable_ipv6(supervisor, vm_id):
                # A stopped VM with no usable guest IPv6: the config predates
                # the persisted address, or the pool changed since. Rebuild it
                # through a fresh create that carries an in-pool address.
                logger.info(f"{vm_hash} is stopped with no usable guest IPv6, recreating")
                await retire_vm(vm_hash, RetireReason.RECREATE, supervisor=supervisor, registry=registry)
                info = None
            elif info.status == VmStatus.STOPPED:
                # A cleanly stopped VM is resumed in place: stop/start is a
                # pause/resume that preserves the definition and disks, not a
                # delete + recreate.
                logger.info(f"{vm_hash} is stopped, starting it")
                await supervisor.start_vm(vm_id)
                await _wait_until_running(supervisor, vm_id)
            else:  # FAILED
                logger.info(f"{vm_hash} in terminal state {info.status}, recreating")
                # Crash recovery is a delete+recreate cycle, not a dealloc:
                # RECREATE keeps the persisted host-port forwards (the owner's
                # SSH forward among them) and the disks.
                await retire_vm(vm_hash, RetireReason.RECREATE, supervisor=supervisor, registry=registry)
                info = None
            if info is not None and not info.awaiting_confidential_init:
                # Every branch that kept `info` ends with a RUNNING VM this agent
                # did not create in its own lifetime. Only the create path applies
                # forwards, so heal them here: a previous life crashing between
                # RUNNING and the forward setup leaves the VM up but unreachable
                # forever otherwise. Best-effort; never fails the allocation.
                # The recreate branches (info = None) reconcile in the create path.
                await reconcile_adopted_port_forwards(supervisor, registry, vm_hash)

        if info is None:
            await _create_persistent(
                vm_hash, supervisor=supervisor, registry=registry, capacity=capacity, recreate=recreate, create=create
            )

        # Scheduled long-running: it must not idle-expire.
        expiry.cancel(vm_id)

        if pubsub and settings.WATCH_FOR_UPDATES:
            update_watcher.watch(vm_id, vm_hash, pubsub)


class StaleRebuild(enum.Enum):
    MOVED = "moved"
    MOVED_AWAITING_INIT = "moved_awaiting_init"
    SKIPPED = "skipped"


async def rebuild_if_stale(
    vm_hash: ItemHash,
    pubsub: PubSub | None,
    *,
    supervisor: Supervisor,
    registry: AgentVmRegistry,
    capacity: CapacityManager,
    expiry: ExpiryManager,
    update_watcher: UpdateWatcher,
) -> StaleRebuild:
    """Rebuild a persistent VM still running on an address outside the pool.

    Judged afresh under the create lock: between a listing and this call the
    owner may have stopped the VM, which must then stay stopped.
    """
    async with vm_create_lock(str(vm_hash)):
        vm_id = VmId(str(vm_hash))
        try:
            info = await supervisor.get_vm(vm_id)
        except VmNotFoundError:
            logger.debug(f"{vm_hash} is gone, no IPv6 move needed")
            return StaleRebuild.SKIPPED
        if info.status != VmStatus.RUNNING or info.awaiting_confidential_init or not stale_ipv6(info.ipv6.network_cidr):
            logger.debug(f"{vm_hash} is {info.status.name} on IPv6 network {info.ipv6.network_cidr!r}, not moving it")
            return StaleRebuild.SKIPPED
        await retire_vm(vm_hash, RetireReason.RECREATE, supervisor=supervisor, registry=registry)
        awaiting_init = await _create_persistent(
            vm_hash, supervisor=supervisor, registry=registry, capacity=capacity, recreate=True
        )
        expiry.cancel(vm_id)
        if pubsub and settings.WATCH_FOR_UPDATES:
            update_watcher.watch(vm_id, vm_hash, pubsub)
        if awaiting_init:
            return StaleRebuild.MOVED_AWAITING_INIT
        return StaleRebuild.MOVED
