"""run._ensure_program_vm: the supervisor-driven program get-or-create."""

import asyncio
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aleph_message.models import ItemHash, ProgramContent

from aleph.vm.agent import run as run_module
from aleph.vm.agent.vm_registry import AgentVmRegistry
from aleph.vm.supervisor_interface.errors import (
    InsufficientResourcesError,
    VmNotFoundError,
)
from aleph.vm.supervisor_interface.types import (
    Backend,
    CreateVmSpec,
    GuestChannelSpec,
    IpAssignment,
    NetworkConfig,
    VmId,
    VmInfo,
    VmStatus,
)

VM_HASH = ItemHash("feed" * 16)
VM_ID = VmId(str(VM_HASH))


def _content() -> MagicMock:
    content = MagicMock()
    content.__class__ = ProgramContent
    content.on.persistent = False
    return content


def _fake_capacity(*, refuse: bool = False) -> SimpleNamespace:
    """Agent-side admission stub: capacity passes unless ``refuse``.

    Only ``check_message`` is exposed: run.py must reach capacity through the
    single message-driven admission path, so a stray ``check_capacity`` call
    would AttributeError here rather than pass silently.
    """
    error = InsufficientResourcesError("full")
    return SimpleNamespace(
        check_message=MagicMock(side_effect=error if refuse else None),
        resolve_gpus=AsyncMock(return_value=[]),
    )


def _info(status: VmStatus) -> VmInfo:
    return VmInfo(
        vm_id=VM_ID,
        status=status,
        ipv4=IpAssignment(),
        ipv6=IpAssignment(),
        uptime_secs=0,
        backend=Backend.FIRECRACKER,
        numa_node=None,
        status_message="",
        guest_channel_path="/tmp/v.sock",
        guest_ready_payload=b"",
    )


def _spec() -> CreateVmSpec:
    return CreateVmSpec(
        vm_id=VM_ID,
        backend=Backend.FIRECRACKER,
        kernel_path=Path("/opt/vmlinux.bin"),
        initrd_path=Path(""),
        disks=[],
        vcpus=1,
        memory_mib=128,
        tee=None,
        network=NetworkConfig(internet_access=False, requested_ipv6="", ipv6_prefix_len=0),
        gpus=[],
        numa_node=None,
        persistent=False,
        guest_channel=GuestChannelSpec(ready_port=52),
    )


class FakeProgramClient:
    def __init__(self, ready: bool = False):
        self._ready = ready
        self.setups: list[VmId] = []
        self.forgotten: list[VmId] = []
        self._locks: dict[VmId, asyncio.Lock] = {}

    def creation_lock(self, vm_id: VmId) -> asyncio.Lock:
        return self._locks.setdefault(vm_id, asyncio.Lock())

    def is_ready(self, vm_id: VmId) -> bool:
        return self._ready

    async def setup_program(self, info, message, resources) -> None:
        self.setups.append(info.vm_id)
        self._ready = True

    async def forget(self, vm_id: VmId) -> None:
        self.forgotten.append(vm_id)


@pytest.fixture
def patched_build(monkeypatch):
    resources = SimpleNamespace()
    build = AsyncMock(return_value=(_spec(), resources))
    monkeypatch.setattr(run_module, "build_program_create_vm_spec", build)
    monkeypatch.setattr(run_module, "persist_record", AsyncMock())
    return build


@pytest.mark.asyncio
async def test_creates_when_absent(patched_build):
    supervisor = SimpleNamespace(
        get_vm=AsyncMock(side_effect=[VmNotFoundError(VM_ID), _info(VmStatus.RUNNING)]),
        create_vm=AsyncMock(return_value=_info(VmStatus.RUNNING)),
        delete_vm=AsyncMock(),
    )
    registry = AgentVmRegistry()
    program_client = FakeProgramClient()

    info = await run_module._ensure_program_vm(
        VM_HASH,
        _content(),
        _content(),
        supervisor=supervisor,
        registry=registry,
        capacity=_fake_capacity(),
        program_client=program_client,
    )

    assert info.status is VmStatus.RUNNING
    supervisor.create_vm.assert_awaited_once()
    created_spec = supervisor.create_vm.await_args.args[0]
    assert created_spec.guest_channel is not None and created_spec.backend is Backend.FIRECRACKER
    assert program_client.setups == [VM_ID]
    assert registry.get(VM_HASH) is not None
    run_module.persist_record.assert_awaited_once()


@pytest.mark.asyncio
async def test_reuses_running_configured_vm(patched_build):
    supervisor = SimpleNamespace(
        get_vm=AsyncMock(return_value=_info(VmStatus.RUNNING)),
        create_vm=AsyncMock(),
        delete_vm=AsyncMock(),
    )
    program_client = FakeProgramClient(ready=True)

    info = await run_module._ensure_program_vm(
        VM_HASH,
        _content(),
        _content(),
        supervisor=supervisor,
        registry=AgentVmRegistry(),
        capacity=_fake_capacity(),
        program_client=program_client,
    )

    assert info.status is VmStatus.RUNNING
    supervisor.create_vm.assert_not_awaited()
    assert program_client.setups == []


@pytest.mark.asyncio
async def test_recreates_unconfigured_running_vm(patched_build, monkeypatch):
    """A running VM this agent process never configured cannot be trusted to
    accept run_code (the runtime takes one config push per boot): recreate.
    retire_vm(RECREATE) is what tears the old instance down, not a plain
    delete_vm."""
    from aleph.vm.agent.vm.retire import RetireReason

    supervisor = SimpleNamespace(
        get_vm=AsyncMock(side_effect=[_info(VmStatus.RUNNING), VmNotFoundError(VM_ID), _info(VmStatus.RUNNING)]),
        create_vm=AsyncMock(return_value=_info(VmStatus.RUNNING)),
        delete_vm=AsyncMock(),
    )
    program_client = FakeProgramClient(ready=False)
    retire = AsyncMock()
    monkeypatch.setattr(run_module, "retire_vm", retire)
    registry = AgentVmRegistry()

    await run_module._ensure_program_vm(
        VM_HASH,
        _content(),
        _content(),
        supervisor=supervisor,
        registry=registry,
        capacity=_fake_capacity(),
        program_client=program_client,
    )

    retire.assert_awaited_once_with(VM_HASH, RetireReason.RECREATE, supervisor=supervisor, registry=registry)
    supervisor.delete_vm.assert_not_awaited()
    supervisor.create_vm.assert_awaited_once()
    assert program_client.setups == [VM_ID]


@pytest.mark.asyncio
async def test_setup_failure_tears_down(patched_build, monkeypatch):
    """A config-push failure retires the half-started VM as FAILED_CREATE
    (no pre-existing volumes here, so not RECREATE)."""
    from aleph.vm.agent.vm.retire import RetireReason

    supervisor = SimpleNamespace(
        get_vm=AsyncMock(side_effect=[VmNotFoundError(VM_ID), _info(VmStatus.RUNNING)]),
        create_vm=AsyncMock(return_value=_info(VmStatus.RUNNING)),
        delete_vm=AsyncMock(),
    )
    registry = AgentVmRegistry()
    program_client = FakeProgramClient()
    program_client.setup_program = AsyncMock(side_effect=RuntimeError("config push failed"))  # type: ignore[method-assign]
    retire = AsyncMock()
    monkeypatch.setattr(run_module, "retire_vm", retire)

    with pytest.raises(web.HTTPInternalServerError):
        await run_module._ensure_program_vm(
            VM_HASH,
            _content(),
            _content(),
            supervisor=supervisor,
            registry=registry,
            capacity=_fake_capacity(),
            program_client=program_client,
        )

    retire.assert_awaited_once_with(VM_HASH, RetireReason.FAILED_CREATE, supervisor=supervisor, registry=registry)
    supervisor.delete_vm.assert_not_awaited()
    run_module.persist_record.assert_not_awaited()


@pytest.mark.asyncio
async def test_concurrent_cold_requests_create_once(patched_build):
    """Two concurrent requests to a cold program must yield ONE create and ONE
    configuration push — the runtime accepts a single config per boot."""
    state = {"created": False}

    async def get_vm(vm_id):
        if state["created"]:
            return _info(VmStatus.RUNNING)
        raise VmNotFoundError(vm_id)

    async def create_vm(spec):
        await asyncio.sleep(0)  # yield so the other request can race
        state["created"] = True
        return _info(VmStatus.RUNNING)

    supervisor = SimpleNamespace(get_vm=get_vm, create_vm=AsyncMock(side_effect=create_vm), delete_vm=AsyncMock())
    program_client = FakeProgramClient()
    registry = AgentVmRegistry()

    results = await asyncio.gather(
        *(
            run_module._ensure_program_vm(
                VM_HASH,
                _content(),
                _content(),
                supervisor=supervisor,
                registry=registry,
                capacity=_fake_capacity(),
                program_client=program_client,
            )
            for _ in range(2)
        )
    )

    assert all(info.status is VmStatus.RUNNING for info in results)
    supervisor.create_vm.assert_awaited_once()
    assert program_client.setups == [VM_ID]


@pytest.mark.asyncio
async def test_insufficient_resources_maps_to_503(patched_build):
    supervisor = SimpleNamespace(
        get_vm=AsyncMock(side_effect=VmNotFoundError(VM_ID)),
        create_vm=AsyncMock(side_effect=InsufficientResourcesError("full")),
        delete_vm=AsyncMock(),
    )

    with pytest.raises(web.HTTPServiceUnavailable):
        await run_module._ensure_program_vm(
            VM_HASH,
            _content(),
            _content(),
            supervisor=supervisor,
            registry=AgentVmRegistry(),
            capacity=_fake_capacity(),
            program_client=FakeProgramClient(),
        )


@pytest.mark.asyncio
async def test_admission_runs_before_the_download(patched_build):
    """The on-demand program path admits from the message too: a host with no
    room refuses before build_program_create_vm_spec fetches the runtime and
    the code, and before create_vm."""
    supervisor = SimpleNamespace(
        get_vm=AsyncMock(side_effect=VmNotFoundError(VM_ID)),
        create_vm=AsyncMock(),
        delete_vm=AsyncMock(),
    )
    content = _content()
    capacity = _fake_capacity(refuse=True)
    registry = AgentVmRegistry()

    with pytest.raises(web.HTTPServiceUnavailable):
        await run_module._ensure_program_vm(
            VM_HASH,
            content,
            _content(),
            supervisor=supervisor,
            registry=registry,
            capacity=capacity,
            program_client=FakeProgramClient(),
        )

    capacity.check_message.assert_called_once_with(content, exclude_vm_hash=VM_HASH)
    patched_build.assert_not_awaited()
    supervisor.create_vm.assert_not_awaited()
    assert registry.get(VM_HASH) is None


@pytest.mark.asyncio
async def test_refused_recreate_restores_the_unreserved_record(patched_build):
    """An idle-released on-demand record is kept for its owner, ports and
    storage. A refused re-admission must restore it unreserved instead of
    dropping it or leaving it committed."""
    supervisor = SimpleNamespace(
        get_vm=AsyncMock(side_effect=VmNotFoundError(VM_ID)),
        create_vm=AsyncMock(),
        delete_vm=AsyncMock(),
    )
    content = _content()
    original = _content()
    registry = AgentVmRegistry()
    previous = registry.record(VM_HASH, message=content, original=original, persistent=False)
    registry.release_reservation(VM_HASH)
    capacity = _fake_capacity(refuse=True)

    with pytest.raises(web.HTTPServiceUnavailable):
        await run_module._ensure_program_vm(
            VM_HASH,
            content,
            original,
            supervisor=supervisor,
            registry=registry,
            capacity=capacity,
            program_client=FakeProgramClient(),
        )

    restored = registry.get(VM_HASH)
    assert restored == previous
    assert restored is not None and restored.persistent is False and restored.reserved is False


@pytest.mark.asyncio
async def test_concurrent_different_programs_cannot_both_pass_admission(patched_build):
    """Two requests for different on-demand programs race through separate
    hashes; their shared reservation must be recorded before admission so the
    second check sees the first's pending VM and cannot overcommit."""
    hash_a = ItemHash("aa" * 32)
    hash_b = ItemHash("bb" * 32)
    content_a = _content()
    content_b = _content()
    content_a.resources.memory = 128
    content_b.resources.memory = 128
    content_a.resources.vcpus = 1
    content_b.resources.vcpus = 1

    registry = AgentVmRegistry()

    class RegistryCapacity:
        def __init__(self) -> None:
            self.seen: list[int] = []

        def check_message(self, content, *, exclude_vm_hash=None) -> None:
            committed = sum(
                record.message.resources.memory
                for vm_hash, record in registry.items()
                if vm_hash != exclude_vm_hash and record.reserved
            )
            self.seen.append(committed)
            if committed + content.resources.memory > 128:
                msg = "program bucket full"
                raise InsufficientResourcesError(msg)

        async def resolve_gpus(self, *_args, **_kwargs):
            return []

    capacity = RegistryCapacity()
    created: dict[str, bool] = {}

    async def get_vm(vm_id: VmId):
        if str(vm_id) in created:
            return replace(_info(VmStatus.RUNNING), vm_id=vm_id)
        raise VmNotFoundError(vm_id)

    async def create_vm(spec: CreateVmSpec):
        await asyncio.sleep(0)
        created[str(spec.vm_id)] = True
        return replace(_info(VmStatus.RUNNING), vm_id=spec.vm_id)

    supervisor = SimpleNamespace(get_vm=get_vm, create_vm=create_vm, delete_vm=AsyncMock())

    async def slow_build(vm_hash, content):
        await asyncio.sleep(0)
        return replace(_spec(), vm_id=VmId(str(vm_hash)), memory_mib=content.resources.memory), SimpleNamespace()

    patched_build.side_effect = slow_build

    results = await asyncio.gather(
        *(
            run_module._ensure_program_vm(
                vm_hash,
                content,
                content,
                supervisor=supervisor,
                registry=registry,
                capacity=capacity,
                program_client=FakeProgramClient(),
            )
            for vm_hash, content in ((hash_a, content_a), (hash_b, content_b))
        ),
        return_exceptions=True,
    )

    assert sum(isinstance(result, VmInfo) for result in results) == 1
    assert sum(isinstance(result, web.HTTPServiceUnavailable) for result in results) == 1
    assert len(registry) == 1
    assert all(record.reserved for _, record in registry.items())
    assert len(created) == 1
    assert sorted(capacity.seen) == [0, 128]
