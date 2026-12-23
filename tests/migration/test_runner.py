"""Tests for the export and import background runners."""

import asyncio
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aleph_message.models import ItemHash, MessageType
from aleph_message.models.execution.environment import HypervisorType

from aleph.vm.agent.migration.jobs import (
    ExportJob,
    MigrationState,
    _reset_migration_semaphore_for_tests,
)
from aleph.vm.agent.migration.runner import run_export
from aleph.vm.agent.vm_registry import AgentVmRegistry
from aleph.vm.conf import settings
from aleph.vm.supervisor_interface.errors import VmNotFoundError


def _fake_capacity():
    """Agent-side admission stub: capacity always passes, no GPUs requested.

    Only ``check_message`` is exposed: the import admits from the message
    like every create path, and a reintroduced direct ``check_capacity`` call
    fails loudly here rather than silently skipping disk admission."""
    from types import SimpleNamespace

    return SimpleNamespace(check_message=MagicMock(), resolve_gpus=AsyncMock(return_value=[]))


@pytest.fixture(autouse=True)
def _stub_persist_record(monkeypatch):
    """The import now records the migrated VM in the agent registry and its
    DB; the DB write needs an app-level session these unit tests do not set
    up."""
    monkeypatch.setattr("aleph.vm.agent.migration.runner.persist_record", AsyncMock())


@pytest.fixture(autouse=True)
def _reset_semaphore():
    _reset_migration_semaphore_for_tests()
    yield
    _reset_migration_semaphore_for_tests()


@pytest.fixture(autouse=True)
def stub_finish_instance_create(monkeypatch):
    """run_import runs the shared post-create tail finish_instance_create
    (wait-until-running + apply the agent's port forwards). Stub it by default so
    the import tests don't need a fully wired supervisor; the success test takes
    this fixture to assert run_import invokes it. Returns the mock."""
    mock = AsyncMock()
    monkeypatch.setattr("aleph.vm.agent.migration.runner.finish_instance_create", mock)
    return mock


def _export_supervisor(volumes_dir: Path, *, missing: bool = False):
    """A fake supervisor for the export runner: stop_vm gracefully powers the VM
    down (the runner then derives the volumes dir from settings), start_vm
    records the restart call on the failure path.

    volumes_dir is unused now that the runner computes the path itself; kept so
    callers can keep documenting which dir the test stages disks into."""
    sup = MagicMock()
    if missing:
        sup.stop_vm = AsyncMock(side_effect=VmNotFoundError("nope"))
    else:
        sup.stop_vm = AsyncMock()
    sup.start_vm = AsyncMock()
    return sup


def _import_supervisor(*, has_vm: bool = False, create_side_effect=None):
    """A fake supervisor for the import runner.

    Import builds a spec from the fetched message and creates the VM through
    the standard create_vm RPC.
    """
    sup = MagicMock()
    sup.create_vm = AsyncMock(side_effect=create_side_effect, return_value=MagicMock())
    if has_vm:
        sup.get_vm = AsyncMock(return_value=MagicMock())
    else:
        sup.get_vm = AsyncMock(side_effect=VmNotFoundError("absent"))
    return sup


@pytest.mark.asyncio
async def testrun_export_success(tmp_path, monkeypatch):
    """Happy path: graceful shutdown succeeds, two qcow2 disks compress, state ends in EXPORTED."""
    vm_hash = ItemHash(settings.FAKE_INSTANCE_ID)
    volumes_dir = tmp_path / str(vm_hash)
    volumes_dir.mkdir(parents=True)
    (volumes_dir / "rootfs.qcow2").write_bytes(b"x" * 1024)
    (volumes_dir / "data.qcow2").write_bytes(b"y" * 2048)

    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)

    async def fake_compress(src: Path, dst: Path):
        dst.write_bytes(b"compressed")

    monkeypatch.setattr("aleph.vm.agent.migration.runner.compress_disk", fake_compress)

    supervisor = _export_supervisor(volumes_dir)
    job = ExportJob(
        vm_hash=vm_hash,
        state=MigrationState.EXPORTING,
        started_at=datetime.now(timezone.utc),
    )
    await run_export(job, supervisor)

    supervisor.stop_vm.assert_awaited_once_with(vm_hash)
    assert job.state == MigrationState.EXPORTED
    assert job.finished_at is not None
    assert job.error is None
    assert job.token is not None and len(job.token) > 16
    assert job.disk_files is not None and len(job.disk_files) == 2
    assert {df.name for df in job.disk_files} == {"rootfs.qcow2", "data.qcow2"}
    assert all(Path(p).exists() for p in job.export_paths)
    # Each disk file carries a SHA-256 of the compressed export.
    expected = hashlib.sha256(b"compressed").hexdigest()
    assert all(df.sha256 == expected for df in job.disk_files)


@pytest.mark.asyncio
async def testrun_export_compression_failure(tmp_path, monkeypatch):
    """If compress_disk raises on any file, state goes to EXPORT_FAILED and partial exports are deleted."""
    vm_hash = ItemHash(settings.FAKE_INSTANCE_ID)
    volumes_dir = tmp_path / str(vm_hash)
    volumes_dir.mkdir(parents=True)
    (volumes_dir / "rootfs.qcow2").write_bytes(b"x")
    (volumes_dir / "data.qcow2").write_bytes(b"y")

    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)

    calls = {"n": 0}

    async def flaky_compress(src: Path, dst: Path):
        calls["n"] += 1
        if calls["n"] == 1:
            dst.write_bytes(b"first")
        else:
            raise RuntimeError("boom")

    monkeypatch.setattr("aleph.vm.agent.migration.runner.compress_disk", flaky_compress)

    supervisor = _export_supervisor(volumes_dir)
    job = ExportJob(
        vm_hash=vm_hash,
        state=MigrationState.EXPORTING,
        started_at=datetime.now(timezone.utc),
    )
    await run_export(job, supervisor)

    assert job.state == MigrationState.EXPORT_FAILED
    assert "boom" in job.error
    # No partial export files should remain.
    assert list(volumes_dir.glob("*.export.qcow2")) == []
    # VM restart attempted through the standard start_vm RPC.
    supervisor.start_vm.assert_awaited_once_with(vm_hash)


from aleph.vm.agent.migration.jobs import ImportJob


@pytest.mark.asyncio
async def testrun_import_success(tmp_path, monkeypatch, stub_finish_instance_create):
    vm_hash = ItemHash(settings.FAKE_INSTANCE_ID)
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)

    # Simulate a parent image already cached.
    parent_path = tmp_path / "parent.qcow2"
    parent_path.write_bytes(b"parent")

    fake_message = MagicMock()
    fake_message.type = MessageType.instance
    fake_message.content.environment.hypervisor = HypervisorType.qemu
    fake_message.content.environment.trusted_execution = None
    fake_message.content.rootfs.parent.ref = "parentref"
    fake_message.content.requirements = None

    async def fake_load_message(_hash):
        return (fake_message, fake_message)

    async def fake_get_rootfs_base_path(_ref):
        return parent_path

    async def fake_detect_format(_path):
        return "qcow2"

    async def fake_download(session, url, dest_path, token, *, expected_sha256, on_chunk=None):
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(b"downloaded")
        if on_chunk is not None:
            on_chunk(10)
        return 10

    async def fake_rebase(overlay, parent, fmt):
        return None

    supervisor = _import_supervisor()

    async def fake_build_spec(vm_hash, content, *, gpus=()):
        return MagicMock(vm_id=vm_hash)

    monkeypatch.setattr("aleph.vm.agent.migration.runner.load_updated_message", fake_load_message)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.get_rootfs_base_path", fake_get_rootfs_base_path)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.detect_parent_format", fake_detect_format)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.download_disk_from_source", fake_download)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.rebase_overlay", fake_rebase)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.build_create_vm_spec", fake_build_spec)

    from aleph.vm.agent.migration.jobs import DiskFileInfo
    from aleph.vm.agent.migration.runner import run_import

    job = ImportJob(
        vm_hash=vm_hash,
        state=MigrationState.IMPORTING,
        started_at=datetime.now(timezone.utc),
        source_host="src.example",
        source_port=443,
    )
    disk_files = [
        DiskFileInfo(
            name="rootfs.qcow2",
            size_bytes=10,
            sha256="0" * 64,
            download_path=f"/control/machine/{vm_hash}/migration/disk/rootfs.qcow2",
        )
    ]

    await run_import(
        job,
        supervisor,
        capacity=_fake_capacity(),
        registry=AgentVmRegistry(),
        disk_files=disk_files,
        export_token="t0k3n",
    )

    assert job.state == MigrationState.IMPORTED
    assert job.error is None
    assert job.bytes_downloaded == 10
    assert job.transfer_time_ms is not None
    # Import creates the VM through the standard create_vm RPC, passing the
    # spec built from the fetched message.
    supervisor.create_vm.assert_awaited_once()
    (created_spec,), _ = supervisor.create_vm.await_args
    assert created_spec.vm_id == vm_hash
    # Import runs the same post-create tail as a normal create so the migrated
    # instance gets its host port forwards (SSH/22) on the destination; without
    # it mapped_ports stays empty and the VM is unreachable on the new CRN.
    stub_finish_instance_create.assert_awaited_once()
    (fsup, fvm_id, fcontent), _ = stub_finish_instance_create.await_args
    assert fsup is supervisor
    assert fvm_id == vm_hash
    assert fcontent is fake_message.content


@pytest.mark.asyncio
async def testrun_import_accepts_message_without_explicit_hypervisor(tmp_path, monkeypatch):
    """An instance message that omits environment.hypervisor (the CLI never sets
    it) must import: the runner resolves the default the same way the create path
    does (INSTANCE_DEFAULT_HYPERVISOR == QEMU), not via a hardcoded Firecracker
    fallback that rejected every default instance before create_vm ran."""
    vm_hash = ItemHash(settings.FAKE_INSTANCE_ID)
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)
    monkeypatch.setattr(settings, "INSTANCE_DEFAULT_HYPERVISOR", HypervisorType.qemu)

    parent_path = tmp_path / "parent.qcow2"
    parent_path.write_bytes(b"parent")

    fake_message = MagicMock()
    fake_message.type = MessageType.instance
    fake_message.content.environment.hypervisor = None  # CLI omits it
    fake_message.content.environment.trusted_execution = None
    fake_message.content.rootfs.parent.ref = "parentref"
    fake_message.content.requirements = None

    async def fake_load_message(_hash):
        return (fake_message, fake_message)

    async def fake_get_rootfs_base_path(_ref):
        return parent_path

    async def fake_detect_format(_path):
        return "qcow2"

    async def fake_download(session, url, dest_path, token, *, expected_sha256, on_chunk=None):
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(b"downloaded")
        if on_chunk is not None:
            on_chunk(10)
        return 10

    async def fake_rebase(overlay, parent, fmt):
        return None

    supervisor = _import_supervisor()

    async def fake_build_spec(vm_hash, content, *, gpus=()):
        return MagicMock(vm_id=vm_hash)

    monkeypatch.setattr("aleph.vm.agent.migration.runner.load_updated_message", fake_load_message)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.get_rootfs_base_path", fake_get_rootfs_base_path)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.detect_parent_format", fake_detect_format)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.download_disk_from_source", fake_download)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.rebase_overlay", fake_rebase)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.build_create_vm_spec", fake_build_spec)

    from aleph.vm.agent.migration.jobs import DiskFileInfo
    from aleph.vm.agent.migration.runner import run_import

    job = ImportJob(
        vm_hash=vm_hash,
        state=MigrationState.IMPORTING,
        started_at=datetime.now(timezone.utc),
        source_host="src.example",
        source_port=443,
    )
    disk_files = [
        DiskFileInfo(
            name="rootfs.qcow2",
            size_bytes=10,
            sha256="0" * 64,
            download_path=f"/control/machine/{vm_hash}/migration/disk/rootfs.qcow2",
        )
    ]

    await run_import(
        job,
        supervisor,
        capacity=_fake_capacity(),
        registry=AgentVmRegistry(),
        disk_files=disk_files,
        export_token="t0k3n",
    )

    assert job.state == MigrationState.IMPORTED
    assert job.error is None
    supervisor.create_vm.assert_awaited_once()


@pytest.mark.asyncio
async def testrun_import_aborts_when_message_not_instance(tmp_path, monkeypatch):
    """If the fetched message isn't an instance, state ends in IMPORT_FAILED."""
    from aleph.vm.agent.migration.jobs import DiskFileInfo, ImportJob
    from aleph.vm.agent.migration.runner import run_import

    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)

    fake_message = MagicMock()
    fake_message.type = MessageType.program  # NOT instance
    fake_message.content.environment.hypervisor = HypervisorType.qemu
    fake_message.content.environment.trusted_execution = None

    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.load_updated_message",
        AsyncMock(return_value=(fake_message, fake_message)),
    )

    supervisor = _import_supervisor()
    job = ImportJob(
        vm_hash=ItemHash(settings.FAKE_INSTANCE_ID),
        state=MigrationState.IMPORTING,
        started_at=datetime.now(timezone.utc),
        source_host="src",
        source_port=443,
    )
    await run_import(
        job,
        supervisor,
        capacity=_fake_capacity(),
        registry=AgentVmRegistry(),
        disk_files=[DiskFileInfo(name="rootfs.qcow2", size_bytes=1, sha256="0" * 64, download_path="/x")],
        export_token="t",
    )

    assert job.state == MigrationState.IMPORT_FAILED
    assert "not an instance" in job.error.lower()


@pytest.mark.asyncio
async def testrun_import_cleans_dest_dir_on_download_failure(tmp_path, monkeypatch):
    """If download_disk_from_source raises, dest_dir is rmtree'd."""
    from aleph.vm.agent.migration.jobs import DiskFileInfo, ImportJob
    from aleph.vm.agent.migration.runner import run_import

    parent_path = tmp_path / "parent.qcow2"
    parent_path.write_bytes(b"parent")
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)

    fake_message = MagicMock()
    fake_message.type = MessageType.instance
    fake_message.content.environment.hypervisor = HypervisorType.qemu
    fake_message.content.environment.trusted_execution = None
    fake_message.content.rootfs.parent.ref = "p"

    async def boom_download(*args, **kwargs):
        raise RuntimeError("network exploded")

    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.load_updated_message",
        AsyncMock(return_value=(fake_message, fake_message)),
    )
    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.get_rootfs_base_path",
        AsyncMock(return_value=parent_path),
    )
    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.detect_parent_format",
        AsyncMock(return_value="qcow2"),
    )
    monkeypatch.setattr("aleph.vm.agent.migration.runner.download_disk_from_source", boom_download)

    supervisor = _import_supervisor(has_vm=False)
    vm_hash = ItemHash(settings.FAKE_INSTANCE_ID)
    job = ImportJob(
        vm_hash=vm_hash,
        state=MigrationState.IMPORTING,
        started_at=datetime.now(timezone.utc),
        source_host="src",
        source_port=443,
    )
    await run_import(
        job,
        supervisor,
        capacity=_fake_capacity(),
        registry=AgentVmRegistry(),
        disk_files=[DiskFileInfo(name="rootfs.qcow2", size_bytes=1, sha256="0" * 64, download_path="/x")],
        export_token="t",
    )

    assert job.state == MigrationState.IMPORT_FAILED
    assert "network exploded" in job.error
    # dest_dir should have been rmtree'd
    assert not (tmp_path / str(vm_hash)).exists()


@pytest.mark.asyncio
async def testrun_import_cleans_dest_dir_on_create_vm_failure(tmp_path, monkeypatch):
    """If create_vm raises, dest_dir is rmtree'd."""
    from aleph.vm.agent.migration.jobs import DiskFileInfo, ImportJob
    from aleph.vm.agent.migration.runner import run_import

    parent_path = tmp_path / "parent.qcow2"
    parent_path.write_bytes(b"parent")
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)

    fake_message = MagicMock()
    fake_message.type = MessageType.instance
    fake_message.content.environment.hypervisor = HypervisorType.qemu
    fake_message.content.environment.trusted_execution = None
    fake_message.content.rootfs.parent.ref = "p"

    async def fake_download(session, url, dest_path, token, *, expected_sha256, on_chunk=None):
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(b"x")
        return 1

    async def fake_build_spec(vm_hash, content, *, gpus=()):
        return MagicMock(vm_id=vm_hash)

    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.load_updated_message",
        AsyncMock(return_value=(fake_message, fake_message)),
    )
    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.get_rootfs_base_path",
        AsyncMock(return_value=parent_path),
    )
    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.detect_parent_format",
        AsyncMock(return_value="qcow2"),
    )
    monkeypatch.setattr("aleph.vm.agent.migration.runner.download_disk_from_source", fake_download)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.rebase_overlay", AsyncMock())
    monkeypatch.setattr("aleph.vm.agent.migration.runner.build_create_vm_spec", fake_build_spec)

    supervisor = _import_supervisor(has_vm=False, create_side_effect=RuntimeError("pool kaboom"))

    vm_hash = ItemHash(settings.FAKE_INSTANCE_ID)
    job = ImportJob(
        vm_hash=vm_hash,
        state=MigrationState.IMPORTING,
        started_at=datetime.now(timezone.utc),
        source_host="src",
        source_port=443,
    )
    await run_import(
        job,
        supervisor,
        capacity=_fake_capacity(),
        registry=AgentVmRegistry(),
        disk_files=[DiskFileInfo(name="rootfs.qcow2", size_bytes=1, sha256="0" * 64, download_path="/x")],
        export_token="t",
    )

    assert job.state == MigrationState.IMPORT_FAILED
    assert "pool kaboom" in job.error
    assert not (tmp_path / str(vm_hash)).exists()


@pytest.mark.asyncio
async def testrun_import_keeps_dest_dir_when_supervisor_already_has_vm(tmp_path, monkeypatch):
    """Defence-in-depth: if the supervisor already reports a VM for this hash,
    do NOT rmtree the dest dir on failure."""
    from aleph.vm.agent.migration.jobs import DiskFileInfo, ImportJob
    from aleph.vm.agent.migration.runner import run_import

    parent_path = tmp_path / "parent.qcow2"
    parent_path.write_bytes(b"parent")
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)

    fake_message = MagicMock()
    fake_message.type = MessageType.instance
    fake_message.content.environment.hypervisor = HypervisorType.qemu
    fake_message.content.environment.trusted_execution = None
    fake_message.content.rootfs.parent.ref = "p"

    async def fake_download(session, url, dest_path, token, *, expected_sha256, on_chunk=None):
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(b"x")
        return 1

    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.load_updated_message",
        AsyncMock(return_value=(fake_message, fake_message)),
    )
    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.get_rootfs_base_path",
        AsyncMock(return_value=parent_path),
    )
    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.detect_parent_format",
        AsyncMock(return_value="qcow2"),
    )
    monkeypatch.setattr("aleph.vm.agent.migration.runner.download_disk_from_source", fake_download)
    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.rebase_overlay",
        AsyncMock(side_effect=RuntimeError("rebase failed")),
    )

    vm_hash = ItemHash(settings.FAKE_INSTANCE_ID)
    supervisor = _import_supervisor(has_vm=True)  # supervisor ALREADY reports it

    job = ImportJob(
        vm_hash=vm_hash,
        state=MigrationState.IMPORTING,
        started_at=datetime.now(timezone.utc),
        source_host="src",
        source_port=443,
    )
    await run_import(
        job,
        supervisor,
        capacity=_fake_capacity(),
        registry=AgentVmRegistry(),
        disk_files=[DiskFileInfo(name="rootfs.qcow2", size_bytes=1, sha256="0" * 64, download_path="/x")],
        export_token="t",
    )

    assert job.state == MigrationState.IMPORT_FAILED
    # Dest dir survives because the supervisor already reports a VM for this hash
    assert (tmp_path / str(vm_hash)).exists()


@pytest.mark.asyncio
async def test_semaphore_serialises_two_exports(tmp_path, monkeypatch):
    """With MAX_CONCURRENT_MIGRATIONS=1, two concurrent run_export calls must run sequentially."""
    from aleph.vm.agent.migration.jobs import (
        ExportJob,
        _reset_migration_semaphore_for_tests,
    )
    from aleph.vm.agent.migration.runner import run_export

    monkeypatch.setattr(settings, "MAX_CONCURRENT_MIGRATIONS", 1)
    _reset_migration_semaphore_for_tests()

    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)

    # Use two distinct vm_hashes by simulating different content
    hash_a = ItemHash(settings.FAKE_INSTANCE_ID)
    # Construct a different valid hash by toggling a hex char
    hex_b = settings.FAKE_INSTANCE_ID
    hash_b = ItemHash(hex_b[:-1] + ("0" if hex_b[-1] != "0" else "1"))

    for h in (hash_a, hash_b):
        d = tmp_path / str(h)
        d.mkdir()
        (d / "rootfs.qcow2").write_bytes(b"x")

    in_flight = 0
    max_in_flight = 0

    async def slow_compress(src, dst):
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.05)  # let the other coro try to enter
        dst.write_bytes(b"c")
        in_flight -= 1

    monkeypatch.setattr("aleph.vm.agent.migration.runner.compress_disk", slow_compress)

    sup_a = _export_supervisor(tmp_path / str(hash_a))
    sup_b = _export_supervisor(tmp_path / str(hash_b))

    job_a = ExportJob(vm_hash=hash_a, state=MigrationState.EXPORTING, started_at=datetime.now(timezone.utc))
    job_b = ExportJob(vm_hash=hash_b, state=MigrationState.EXPORTING, started_at=datetime.now(timezone.utc))

    await asyncio.gather(run_export(job_a, sup_a), run_export(job_b, sup_b))

    assert max_in_flight == 1, f"Expected serial execution, but {max_in_flight} ran in parallel"
    assert job_a.state == MigrationState.EXPORTED
    assert job_b.state == MigrationState.EXPORTED


def _blocking_compress(monkeypatch):
    """A compress_disk that writes a partial file, then blocks until released.
    Returns (entered, release) events."""
    entered = asyncio.Event()
    release = asyncio.Event()

    async def compress(src, dst):
        dst.write_bytes(b"partial")
        entered.set()
        await release.wait()
        dst.write_bytes(b"c")

    monkeypatch.setattr("aleph.vm.agent.migration.runner.compress_disk", compress)
    return entered, release


@pytest.mark.asyncio
async def test_cancel_export_frees_the_slot_and_drops_the_partial_file(tmp_path, monkeypatch):
    """A cancelled export releases the host-wide slot at once, leaves no
    partial file, marks the job as failed and restarts the VM when asked."""
    from aleph.vm.agent.migration.jobs import export_jobs
    from aleph.vm.agent.migration.runner import cancel_export
    from aleph.vm.utils import create_task_log_exceptions

    monkeypatch.setattr(settings, "MAX_CONCURRENT_MIGRATIONS", 1)
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)
    vm_hash = ItemHash(settings.FAKE_INSTANCE_ID)
    volumes_dir = tmp_path / str(vm_hash)
    volumes_dir.mkdir()
    (volumes_dir / "rootfs.qcow2").write_bytes(b"x")
    entered, release = _blocking_compress(monkeypatch)
    supervisor = _export_supervisor(volumes_dir)

    job = ExportJob(vm_hash=vm_hash, state=MigrationState.EXPORTING, started_at=datetime.now(timezone.utc))
    export_jobs[vm_hash] = job
    job.task = create_task_log_exceptions(run_export(job, supervisor))
    await asyncio.wait_for(entered.wait(), 1)

    await cancel_export(job, supervisor, restart=True)

    assert job.task.cancelled()
    assert job.state == MigrationState.EXPORT_FAILED
    assert job.error == "export cancelled"
    assert not (volumes_dir / "rootfs.qcow2.export.qcow2").exists()
    assert vm_hash not in export_jobs
    supervisor.start_vm.assert_awaited_once_with(vm_hash)

    # The slot is free: a fresh export goes straight through.
    release.set()
    again = ExportJob(vm_hash=vm_hash, state=MigrationState.EXPORTING, started_at=datetime.now(timezone.utc))
    await asyncio.wait_for(run_export(again, supervisor), 1)
    assert again.state == MigrationState.EXPORTED


@pytest.mark.asyncio
async def test_cancel_export_still_queued_for_the_slot(tmp_path, monkeypatch):
    """An export cancelled while waiting for the slot never stopped the VM:
    the job is marked, nothing is restarted when the caller retires the VM."""
    from aleph.vm.agent.migration.jobs import export_jobs
    from aleph.vm.agent.migration.runner import cancel_export
    from aleph.vm.utils import create_task_log_exceptions

    monkeypatch.setattr(settings, "MAX_CONCURRENT_MIGRATIONS", 1)
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)
    hash_a = ItemHash(settings.FAKE_INSTANCE_ID)
    hash_b = ItemHash(hash_a[:-1] + ("0" if hash_a[-1] != "0" else "1"))
    for h in (hash_a, hash_b):
        (tmp_path / str(h)).mkdir()
        (tmp_path / str(h) / "rootfs.qcow2").write_bytes(b"x")
    entered, release = _blocking_compress(monkeypatch)
    sup_a = _export_supervisor(tmp_path / str(hash_a))
    sup_b = _export_supervisor(tmp_path / str(hash_b))

    job_a = ExportJob(vm_hash=hash_a, state=MigrationState.EXPORTING, started_at=datetime.now(timezone.utc))
    job_b = ExportJob(vm_hash=hash_b, state=MigrationState.EXPORTING, started_at=datetime.now(timezone.utc))
    export_jobs[hash_a], export_jobs[hash_b] = job_a, job_b
    job_a.task = create_task_log_exceptions(run_export(job_a, sup_a))
    await asyncio.wait_for(entered.wait(), 1)
    job_b.task = create_task_log_exceptions(run_export(job_b, sup_b))
    await asyncio.sleep(0)  # job_b parks on the semaphore
    sup_b.stop_vm.assert_not_awaited()

    await cancel_export(job_b, sup_b, restart=False)

    assert job_b.state == MigrationState.EXPORT_FAILED
    assert job_b.error == "export cancelled"
    assert hash_b not in export_jobs
    sup_b.start_vm.assert_not_awaited()

    release.set()
    await asyncio.wait_for(job_a.task, 1)
    assert job_a.state == MigrationState.EXPORTED
    export_jobs.clear()


@pytest.mark.asyncio
async def test_compress_disk_kills_qemu_img_when_cancelled(tmp_path, monkeypatch):
    """Cancelling the export mid-compress must not leave qemu-img running on
    files the caller is about to remove."""
    import os

    from aleph.vm.agent.migration import helpers

    pid_file = tmp_path / "pid"
    fake_qemu_img = tmp_path / "qemu-img"
    fake_qemu_img.write_text(f"#!/bin/sh\necho $$ > {pid_file}\nexec sleep 30\n")
    fake_qemu_img.chmod(0o755)
    monkeypatch.setattr(helpers.shutil, "which", lambda _name: str(fake_qemu_img))

    task = asyncio.create_task(helpers.compress_disk(tmp_path / "src.qcow2", tmp_path / "dst.qcow2"))
    for _ in range(100):
        if pid_file.exists() and pid_file.read_text().strip():
            break
        await asyncio.sleep(0.02)
    pid = int(pid_file.read_text())

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


@pytest.mark.asyncio
async def test_download_disk_verifies_sha256(tmp_path):
    """download_disk_from_source raises and unlinks the partial file when sha256 mismatches."""
    from aleph.vm.agent.migration.helpers import download_disk_from_source

    payload = b"hello world"
    correct = hashlib.sha256(payload).hexdigest()

    class FakeResponse:
        status = 200

        def __init__(self, body):
            self._body = body

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        @property
        def content(self):
            class _Content:
                @staticmethod
                async def iter_chunked(_size):
                    for chunk in (b"hello ", b"world"):
                        yield chunk

            return _Content()

        async def text(self):
            return ""

    class FakeSession:
        def get(self, _url, params=None):
            return FakeResponse(payload)

    dest = tmp_path / "rootfs.qcow2"

    # Happy path: matching hash, file lands at dest_path.
    n = await download_disk_from_source(FakeSession(), "http://x", dest, "tok", expected_sha256=correct)
    assert n == len(payload)
    assert dest.read_bytes() == payload

    # Bad hash: file is unlinked, RuntimeError raised, dest is gone.
    dest.unlink()
    with pytest.raises(RuntimeError, match="sha256 mismatch"):
        await download_disk_from_source(FakeSession(), "http://x", dest, "tok", expected_sha256="f" * 64)
    assert not dest.exists()
    assert not dest.with_suffix(dest.suffix + ".part").exists()


@pytest.mark.asyncio
async def test_export_ttl_removes_files_and_forgets_job(tmp_path, monkeypatch):
    """After TTL expires, export files are deleted and the job is removed from the registry."""
    from aleph.vm.agent.migration.jobs import ExportJob, export_jobs
    from aleph.vm.agent.migration.runner import schedule_export_ttl

    vm_hash = ItemHash(settings.FAKE_INSTANCE_ID)
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)

    export_paths = [tmp_path / "fake.export.qcow2"]
    export_paths[0].write_bytes(b"orphan")

    job = ExportJob(
        vm_hash=vm_hash,
        state=MigrationState.EXPORTED,
        started_at=datetime.now(timezone.utc),
        export_paths=export_paths,
    )
    export_jobs[vm_hash] = job

    schedule_export_ttl(job, timeout=0)  # fire immediately
    await asyncio.sleep(0.05)  # let the task run

    assert vm_hash not in export_jobs
    assert not export_paths[0].exists()

    export_jobs.clear()


@pytest.mark.asyncio
async def test_import_spec_build_reuses_staged_overlay(tmp_path, monkeypatch):
    """The staged migration overlay is adopted by the create spec, not
    re-created.

    build_create_vm_spec runs download_runtime -> make_writable_volume; for a
    host-persistence rootfs whose overlay is already on disk (the migration
    runner staged it under PERSISTENT_VOLUMES_DIR/<vm_hash>/rootfs.qcow2),
    make_writable_volume returns that path without running `qemu-img create`.
    This is what lets import reuse the downloaded disk instead of starting from
    a blank overlay.
    """
    from aleph_message.models.execution.volume import VolumePersistence

    from aleph.vm.agent.vm.downloader import QemuDownloader

    namespace = str(ItemHash(settings.FAKE_INSTANCE_ID))
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)

    parent_path = tmp_path / "parent.qcow2"
    parent_path.write_bytes(b"parent")

    # The runner already staged (downloaded + rebased) the overlay here.
    staged = tmp_path / namespace / "rootfs.qcow2"
    staged.parent.mkdir(parents=True, exist_ok=True)
    backing_file = str(parent_path).encode()
    staged_overlay = (
        _qcow2_header(backing_offset=0x200, backing_size=len(backing_file)).ljust(0x200, b"\0") + backing_file
    )
    staged.write_bytes(staged_overlay)

    create_calls = []

    async def fake_run_in_subprocess(cmd, *args, **kwargs):
        create_calls.append(cmd)
        return b""

    monkeypatch.setattr(
        "aleph.vm.agent.vm.downloader.run_in_subprocess",
        fake_run_in_subprocess,
    )
    monkeypatch.setattr("aleph.vm.agent.vm.downloader.shutil.which", lambda _: "/usr/bin/qemu-img")

    # RootfsVolume is not a PersistentVolume, so volume_name resolves to "rootfs".
    from aleph_message.models.execution.instance import RootfsVolume

    resources = QemuDownloader(message_content=None, namespace=namespace)
    rootfs_volume = MagicMock(spec=RootfsVolume)
    rootfs_volume.persistence = VolumePersistence.host
    rootfs_volume.size_mib = 2048

    result = await resources.make_writable_volume(parent_path, rootfs_volume)

    assert result == staged
    assert result.read_bytes() == staged_overlay  # untouched
    assert create_calls == []  # no qemu-img command: the staged overlay was adopted


@pytest.mark.asyncio
async def test_import_holds_the_create_guard_and_records_the_vm(tmp_path, monkeypatch, stub_finish_instance_create):
    """The import stages disks into a namespace nothing owns yet.

    Until the registry record exists, only the create guard stands between a
    multi-GB transfer and the storage reconciler, which would otherwise see an
    unowned directory older than VOLUME_CREATE_GUARD and reap it. And once the
    guard is released, the record is what keeps the disks: a migrated VM with
    no registry entry is an orphan on the next pass.
    """
    from aleph.vm.agent.migration.jobs import DiskFileInfo, ImportJob
    from aleph.vm.agent.migration.runner import run_import
    from aleph.vm.agent.vm.reconciler import is_creating

    vm_hash = ItemHash(settings.FAKE_INSTANCE_ID)
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)
    monkeypatch.setattr(settings, "INSTANCE_DEFAULT_HYPERVISOR", HypervisorType.qemu)

    parent_path = tmp_path / "parent.qcow2"
    parent_path.write_bytes(b"parent")

    fake_message = MagicMock()
    fake_message.type = MessageType.instance
    fake_message.content.environment.hypervisor = HypervisorType.qemu
    fake_message.content.environment.trusted_execution = None
    fake_message.content.rootfs.parent.ref = "parentref"
    fake_message.content.requirements = None

    guard_while_downloading = []

    async def fake_download(session, url, dest_path, token, *, expected_sha256, on_chunk=None):
        guard_while_downloading.append(is_creating(str(vm_hash)))
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(b"downloaded")
        return 10

    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.load_updated_message",
        AsyncMock(return_value=(fake_message, fake_message)),
    )
    monkeypatch.setattr("aleph.vm.agent.migration.runner.get_rootfs_base_path", AsyncMock(return_value=parent_path))
    monkeypatch.setattr("aleph.vm.agent.migration.runner.detect_parent_format", AsyncMock(return_value="qcow2"))
    monkeypatch.setattr("aleph.vm.agent.migration.runner.download_disk_from_source", fake_download)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.rebase_overlay", AsyncMock())
    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.build_create_vm_spec",
        AsyncMock(return_value=MagicMock(vm_id=vm_hash)),
    )

    registry = AgentVmRegistry()
    job = ImportJob(
        vm_hash=vm_hash,
        state=MigrationState.IMPORTING,
        started_at=datetime.now(timezone.utc),
        source_host="src",
        source_port=443,
    )
    await run_import(
        job,
        _import_supervisor(),
        capacity=_fake_capacity(),
        registry=registry,
        disk_files=[DiskFileInfo(name="rootfs.qcow2", size_bytes=10, sha256="0" * 64, download_path="/x")],
        export_token="t",
    )

    assert job.state == MigrationState.IMPORTED
    assert guard_while_downloading == [True]
    assert registry.get(vm_hash) is not None
    assert not is_creating(str(vm_hash))


@pytest.mark.asyncio
async def test_a_failure_after_create_vm_retires_the_half_imported_vm(
    tmp_path, monkeypatch, stub_finish_instance_create
):
    """finish_instance_create failing leaves a VM that is up, registered and
    unreachable (no port forwards). The import tears it down the way a fresh
    create does when it fails after create_vm: FAILED_CREATE, since a failed
    import discards its staged disks anyway, so a kept record would describe
    disks that are gone."""
    from aleph.vm.agent.migration.jobs import DiskFileInfo, ImportJob
    from aleph.vm.agent.migration.runner import run_import
    from aleph.vm.agent.vm.retire import RetireReason

    vm_hash = ItemHash(settings.FAKE_INSTANCE_ID)
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)
    monkeypatch.setattr(settings, "INSTANCE_DEFAULT_HYPERVISOR", HypervisorType.qemu)

    parent_path = tmp_path / "parent.qcow2"
    parent_path.write_bytes(b"parent")

    fake_message = MagicMock()
    fake_message.type = MessageType.instance
    fake_message.content.environment.hypervisor = HypervisorType.qemu
    fake_message.content.environment.trusted_execution = None
    fake_message.content.rootfs.parent.ref = "parentref"
    fake_message.content.requirements = None

    async def fake_download(session, url, dest_path, token, *, expected_sha256, on_chunk=None):
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(b"downloaded")
        return 10

    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.load_updated_message",
        AsyncMock(return_value=(fake_message, fake_message)),
    )
    monkeypatch.setattr("aleph.vm.agent.migration.runner.get_rootfs_base_path", AsyncMock(return_value=parent_path))
    monkeypatch.setattr("aleph.vm.agent.migration.runner.detect_parent_format", AsyncMock(return_value="qcow2"))
    monkeypatch.setattr("aleph.vm.agent.migration.runner.download_disk_from_source", fake_download)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.rebase_overlay", AsyncMock())
    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.build_create_vm_spec",
        AsyncMock(return_value=MagicMock(vm_id=vm_hash)),
    )
    retire = AsyncMock()
    monkeypatch.setattr("aleph.vm.agent.migration.runner.retire_vm", retire)
    stub_finish_instance_create.side_effect = RuntimeError("port forwards failed")

    registry = AgentVmRegistry()
    supervisor = _import_supervisor()
    job = ImportJob(
        vm_hash=vm_hash,
        state=MigrationState.IMPORTING,
        started_at=datetime.now(timezone.utc),
        source_host="src",
        source_port=443,
    )
    await run_import(
        job,
        supervisor,
        capacity=_fake_capacity(),
        registry=registry,
        disk_files=[DiskFileInfo(name="rootfs.qcow2", size_bytes=10, sha256="0" * 64, download_path="/x")],
        export_token="t",
    )

    assert job.state == MigrationState.IMPORT_FAILED
    retire.assert_awaited_once_with(vm_hash, RetireReason.FAILED_CREATE, supervisor=supervisor, registry=registry)


@pytest.mark.asyncio
async def test_import_admits_from_the_message_before_any_download(tmp_path, monkeypatch):
    """The import admits like every create path: from the message, before a
    byte of the overlay is streamed. A destination without room refuses
    before the transfer, so nothing is staged and nothing needs cleaning."""
    from aleph.vm.agent.migration.jobs import DiskFileInfo, ImportJob
    from aleph.vm.agent.migration.runner import run_import

    vm_hash = ItemHash(settings.FAKE_INSTANCE_ID)
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", tmp_path)
    monkeypatch.setattr(settings, "INSTANCE_DEFAULT_HYPERVISOR", HypervisorType.qemu)

    fake_message = MagicMock()
    fake_message.type = MessageType.instance
    fake_message.content.environment.hypervisor = HypervisorType.qemu
    fake_message.content.environment.trusted_execution = None
    fake_message.content.rootfs.parent.ref = "parentref"

    download = AsyncMock()
    monkeypatch.setattr(
        "aleph.vm.agent.migration.runner.load_updated_message",
        AsyncMock(return_value=(fake_message, fake_message)),
    )
    get_parent = AsyncMock(return_value=tmp_path / "parent.qcow2")
    monkeypatch.setattr("aleph.vm.agent.migration.runner.get_rootfs_base_path", get_parent)
    monkeypatch.setattr("aleph.vm.agent.migration.runner.download_disk_from_source", download)

    capacity = _fake_capacity()
    capacity.check_message.side_effect = RuntimeError("no room for 20 GiB")
    job = ImportJob(
        vm_hash=vm_hash,
        state=MigrationState.IMPORTING,
        started_at=datetime.now(timezone.utc),
        source_host="src",
        source_port=443,
    )
    await run_import(
        job,
        _import_supervisor(has_vm=False),
        capacity=capacity,
        registry=AgentVmRegistry(),
        disk_files=[DiskFileInfo(name="rootfs.qcow2", size_bytes=10, sha256="0" * 64, download_path="/x")],
        export_token="t",
    )

    capacity.check_message.assert_called_once_with(fake_message.content, exclude_vm_hash=vm_hash)
    assert job.state == MigrationState.IMPORT_FAILED
    assert "no room" in job.error
    get_parent.assert_not_awaited()
    download.assert_not_awaited()
    assert not (tmp_path / str(vm_hash)).exists()


def _qcow2_header(*, backing_offset: int = 0, backing_size: int = 0, incompatible: int = 0) -> bytes:
    import struct

    raw = struct.pack(">4sIQI", b"QFI\xfb", 3, backing_offset, backing_size).ljust(72, b"\0")
    return (raw + struct.pack(">Q", incompatible)).ljust(104, b"\0")


@pytest.mark.parametrize(
    "content",
    [_qcow2_header(incompatible=1 << 2), b"not-a-qcow2-image"],
    ids=["external-data-file", "not-qcow2"],
)
@pytest.mark.asyncio
async def test_rebase_overlay_refuses_unsafe_overlay(tmp_path, monkeypatch, content):
    """An overlay received from another node is refused before qemu-img
    opens it when it stores its data elsewhere or is not a QCOW2."""
    from aleph.vm.agent.migration import helpers

    ran = tmp_path / "ran"
    fake_qemu_img = tmp_path / "qemu-img"
    fake_qemu_img.write_text(f"#!/bin/sh\ntouch {ran}\n")
    fake_qemu_img.chmod(0o755)
    monkeypatch.setattr(helpers.shutil, "which", lambda _name: str(fake_qemu_img))
    overlay = tmp_path / "rootfs.qcow2"
    overlay.write_bytes(content)

    with pytest.raises(RuntimeError):
        await helpers.rebase_overlay(overlay, tmp_path / "parent.qcow2", "qcow2")

    assert not ran.exists()


@pytest.mark.asyncio
async def test_rebase_overlay_accepts_overlay_with_backing_file(tmp_path, monkeypatch):
    """The source's backing path is expected: the rebase rewrites it."""
    from aleph.vm.agent.migration import helpers

    args_file = tmp_path / "args"
    fake_qemu_img = tmp_path / "qemu-img"
    fake_qemu_img.write_text(f'#!/bin/sh\necho "$@" > {args_file}\n')
    fake_qemu_img.chmod(0o755)
    monkeypatch.setattr(helpers.shutil, "which", lambda _name: str(fake_qemu_img))
    overlay = tmp_path / "rootfs.qcow2"
    source_parent = b"/src/parent"
    header = _qcow2_header(backing_offset=0x200, backing_size=len(source_parent))
    overlay.write_bytes(header.ljust(0x200, b"\0") + source_parent)
    parent = tmp_path / "parent.qcow2"

    await helpers.rebase_overlay(overlay, parent, "raw")

    assert args_file.read_text().split() == [
        "rebase",
        "-f",
        "qcow2",
        "-u",
        "-b",
        str(parent),
        "-F",
        "raw",
        str(overlay),
    ]


@pytest.mark.asyncio
async def test_detect_parent_format_refuses_parent_with_backing_file(tmp_path):
    from aleph.vm.agent.migration import helpers

    parent = tmp_path / "parent.qcow2"
    parent.write_bytes(_qcow2_header(backing_size=11))

    with pytest.raises(RuntimeError, match="backing file"):
        await helpers.detect_parent_format(parent)


@pytest.mark.parametrize(
    "content, expected",
    [(_qcow2_header(), "qcow2"), (b"# Disk DescriptorFile\nversion=1\n", "raw")],
    ids=["qcow2", "vmdk-descriptor"],
)
@pytest.mark.asyncio
async def test_detect_parent_format_never_runs_qemu_img(tmp_path, monkeypatch, content, expected):
    """qemu-img's probe would open the extents a VMDK descriptor names."""
    from aleph.vm.agent.migration import helpers

    monkeypatch.setattr(helpers.shutil, "which", lambda _name: pytest.fail("qemu-img looked up"))
    parent = tmp_path / "parent.qcow2"
    parent.write_bytes(content)

    assert await helpers.detect_parent_format(parent) == expected


@pytest.mark.asyncio
async def test_compress_disk_pins_the_source_format(tmp_path, monkeypatch):
    from aleph.vm.agent.migration import helpers

    args_file = tmp_path / "args"
    fake_qemu_img = tmp_path / "qemu-img"
    fake_qemu_img.write_text(f'#!/bin/sh\necho "$@" > {args_file}\n')
    fake_qemu_img.chmod(0o755)
    monkeypatch.setattr(helpers.shutil, "which", lambda _name: str(fake_qemu_img))

    await helpers.compress_disk(tmp_path / "src.qcow2", tmp_path / "dst.qcow2")

    assert args_file.read_text().split()[:6] == ["convert", "-c", "-f", "qcow2", "-O", "qcow2"]
