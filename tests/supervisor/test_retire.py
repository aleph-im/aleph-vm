"""retire_vm: the one agent-side deletion function and its reasons."""

from __future__ import annotations

import json
import os
import time
from unittest.mock import AsyncMock, MagicMock

import pytest
from aleph_message.models import InstanceContent, ItemHash
from reclaim_fixtures import OTHER_HASH, VM_HASH, pools, volume  # noqa: F401

import aleph.vm.agent.vm.cache as cache_module
import aleph.vm.agent.vm.reconciler as reconciler_module
import aleph.vm.agent.vm.retire as retire_module
import aleph.vm.storage as storage_module
from aleph.vm.agent.vm.cache import admit_download
from aleph.vm.agent.vm.reclaimable import MARKER_NAME, read_marker
from aleph.vm.agent.vm.retire import RetireReason, retire_vm
from aleph.vm.agent.vm_registry import AgentVmRegistry
from aleph.vm.conf import settings
from aleph.vm.hooks import AgentHooks, installed_hooks
from aleph.vm.supervisor_interface.errors import VmNotFoundError
from aleph.vm.supervisor_interface.types import VmId

OWNER = "0x1234567890123456789012345678901234567890"


@pytest.fixture(autouse=True)
def _clean_module_state(monkeypatch):
    """The live-set snapshot and the reserved downloads are module state: no
    test inherits another's."""
    monkeypatch.setattr(cache_module, "_live_snapshot", None)
    monkeypatch.setattr(storage_module, "_reserved_downloads", {})


@pytest.fixture
def env(pools, mocker):  # noqa: F811
    """A registry with one recorded VM, its files on disk, and every side
    effect that leaves the filesystem mocked."""
    registry = AgentVmRegistry()
    rootfs = MagicMock()
    rootfs.parent.ref = "parent-ref"
    content = MagicMock(spec=InstanceContent, volumes=[], rootfs=rootfs)
    content.address = OWNER
    registry.record(ItemHash(VM_HASH), message=content, original=content, persistent=True)
    rootfs = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=4096)
    data = volume(pools["pool1"], VM_HASH, "data.ext4", size=4096)
    session = pools["sessions"] / VM_HASH
    session.mkdir()
    (session / "vm_session.b64").write_bytes(b"s")
    staging = pools["execution_root"] / "vprogram" / VM_HASH
    staging.mkdir(parents=True)
    (staging / "bundle").write_bytes(b"b")
    delete_records = mocker.patch.object(retire_module, "delete_records_for_vm", new_callable=AsyncMock)
    purge_backups = mocker.patch.object(retire_module, "purge_vm_backups")
    supervisor = MagicMock(delete_vm=AsyncMock())
    return {
        "registry": registry,
        "supervisor": supervisor,
        "rootfs": rootfs,
        "data": data,
        "session": session,
        "staging": staging,
        "delete_records": delete_records,
        "purge_backups": purge_backups,
    }


def _all_present(env) -> bool:
    return all(env[k].exists() for k in ("rootfs", "data", "session", "staging"))


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", [RetireReason.RECREATE, RetireReason.GONE])
async def test_retire_ends_the_vm_export_first(env, monkeypatch, reason):
    """A VM retired mid-export (forgotten, unpaid, rebooted) must not leave
    the export compressing the files the retire removes, nor holding the
    host's migration slot. The VM is leaving, so it is not restarted."""
    import asyncio
    from datetime import datetime, timezone

    from aleph.vm.agent.migration.jobs import ExportJob, MigrationState, export_jobs

    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    staged = env["rootfs"].with_suffix(".qcow2.export.qcow2")
    staged.write_bytes(b"partial")
    job = ExportJob(
        vm_hash=ItemHash(VM_HASH),
        state=MigrationState.EXPORTING,
        started_at=datetime.now(timezone.utc),
        export_paths=[staged],
    )
    job.task = asyncio.create_task(asyncio.Event().wait())
    export_jobs[ItemHash(VM_HASH)] = job
    env["supervisor"].start_vm = AsyncMock()
    try:
        await retire_vm(VM_HASH, reason, supervisor=env["supervisor"], registry=env["registry"])
    finally:
        export_jobs.clear()

    assert job.task.cancelled()
    assert job.state is MigrationState.EXPORT_FAILED
    assert not staged.exists()
    env["supervisor"].start_vm.assert_not_awaited()
    env["supervisor"].delete_vm.assert_awaited_once()


@pytest.mark.asyncio
async def test_recreate_only_quiesces(env):
    await retire_vm(VM_HASH, RetireReason.RECREATE, supervisor=env["supervisor"], registry=env["registry"])

    env["supervisor"].delete_vm.assert_awaited_once_with(VmId(VM_HASH), keep_port_mappings=True)
    assert _all_present(env)
    record = env["registry"].get(ItemHash(VM_HASH))
    assert record is not None and record.reserved is True  # persistent reservation kept
    env["delete_records"].assert_not_awaited()
    env["purge_backups"].assert_not_called()


@pytest.mark.asyncio
async def test_recreate_releases_a_non_persistent_reservation(env):
    """An on-demand program retired as RECREATE keeps its record, disks and
    ports, but its stopped VM no longer occupies the program bucket."""
    vm_hash = ItemHash("cd" * 32)
    message = MagicMock(spec=InstanceContent)
    env["registry"].record(vm_hash, message=message, original=message, persistent=False)
    record = env["registry"].get(vm_hash)
    assert record is not None and record.reserved is True

    await retire_vm(vm_hash, RetireReason.RECREATE, supervisor=env["supervisor"], registry=env["registry"])

    assert env["registry"].get(vm_hash) is record
    assert record.reserved is False
    env["delete_records"].assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", [RetireReason.ERASE, RetireReason.FAILED_CREATE])
async def test_purging_reasons_under_reap(env, monkeypatch, reason):
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")

    await retire_vm(VM_HASH, reason, supervisor=env["supervisor"], registry=env["registry"])

    env["supervisor"].delete_vm.assert_awaited_once_with(VmId(VM_HASH), keep_port_mappings=False)
    assert not env["rootfs"].exists()
    assert not env["data"].exists()
    assert not env["session"].exists()
    assert not env["staging"].exists()
    assert ItemHash(VM_HASH) not in env["registry"]
    env["delete_records"].assert_awaited_once_with(VM_HASH)
    env["purge_backups"].assert_called_once_with(VM_HASH)


@pytest.mark.asyncio
async def test_gone_under_reap_marks_volumes_for_delayed_reap(env, monkeypatch, pools):  # noqa: F811
    """Reap no longer wipes a gone VM at once: the volumes are marked and the
    reconciler deletes them only after VOLUME_REAP_GRACE (72h by default)."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")

    await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    assert env["rootfs"].exists()
    assert env["data"].exists()
    marker = read_marker(pools["pool0"] / VM_HASH)
    assert marker is not None and marker.reason == "gone"
    assert marker.depends_on == ("parent-ref",)
    assert marker.owner == OWNER
    assert read_marker(pools["pool1"] / VM_HASH) is not None
    assert not env["session"].exists()
    assert not env["staging"].exists()
    assert ItemHash(VM_HASH) not in env["registry"]
    env["purge_backups"].assert_called_once_with(VM_HASH)


@pytest.mark.asyncio
async def test_gone_under_keep_marks_volumes_and_removes_the_rest(env, monkeypatch, pools):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")

    await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    assert env["rootfs"].exists()
    assert env["data"].exists()
    marker = read_marker(pools["pool0"] / VM_HASH)
    assert marker is not None and marker.reason == "gone"
    assert marker.depends_on == ("parent-ref",)
    assert read_marker(pools["pool1"] / VM_HASH) is not None
    assert not env["session"].exists()
    assert not env["staging"].exists()
    assert ItemHash(VM_HASH) not in env["registry"]
    env["purge_backups"].assert_called_once_with(VM_HASH)


@pytest.mark.asyncio
async def test_gone_under_keep_records_the_owner_in_the_marker(env, monkeypatch, pools):  # noqa: F811
    """The marker is the only thing left that says whose disks these are: the
    registry record is forgotten and delete_records_for_vm drops the DB rows
    at GONE. Without the owner in the marker, nobody can ever be authorized
    to ask for the retained data to be erased."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")

    await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    written = json.loads((pools["pool0"] / VM_HASH / MARKER_NAME).read_text())
    assert written["owner"] == OWNER
    assert written["version"] == 1
    assert read_marker(pools["pool1"] / VM_HASH).owner == OWNER


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", [RetireReason.ERASE, RetireReason.FAILED_CREATE])
async def test_erase_and_failed_create_ignore_keep(env, monkeypatch, reason):
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")

    await retire_vm(VM_HASH, reason, supervisor=env["supervisor"], registry=env["registry"])

    assert not env["rootfs"].exists()
    assert not env["data"].exists()


@pytest.mark.asyncio
async def test_vm_unknown_to_the_supervisor_is_still_retired(env, monkeypatch):
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    env["supervisor"].delete_vm.side_effect = VmNotFoundError(VM_HASH)

    await retire_vm(VM_HASH, RetireReason.FAILED_CREATE, supervisor=env["supervisor"], registry=env["registry"])

    assert not env["rootfs"].exists()
    assert not env["staging"].exists()


@pytest.mark.asyncio
async def test_non_recreate_requires_a_registry(env):
    with pytest.raises(ValueError):
        await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"])


@pytest.mark.asyncio
async def test_retire_is_idempotent(env, monkeypatch):
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])
    await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])
    assert env["supervisor"].delete_vm.await_count == 2


@pytest.mark.asyncio
async def test_gone_under_keep_runs_the_after_gone_hook(env, monkeypatch):
    """Retention is a budget, so it is enforced the moment a VM becomes
    reclaimable, not only at the next periodic pass."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    hook = AsyncMock()
    with installed_hooks(AgentHooks(after_gone=hook)):
        await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    hook.assert_awaited_once()


@pytest.mark.asyncio
async def test_gone_under_reap_does_not_run_the_after_gone_hook(env, monkeypatch):
    """Nothing is retained under reap: the disks are already gone, so there is
    no budget to enforce."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    hook = AsyncMock()
    with installed_hooks(AgentHooks(after_gone=hook)):
        await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    hook.assert_not_awaited()


@pytest.mark.asyncio
async def test_erase_does_not_run_the_after_gone_hook(env, monkeypatch):
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    hook = AsyncMock()
    with installed_hooks(AgentHooks(after_gone=hook)):
        await retire_vm(VM_HASH, RetireReason.ERASE, supervisor=env["supervisor"], registry=env["registry"])

    hook.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_failing_storage_release_does_not_break_the_retire(env, monkeypatch, caplog):
    """A marker or purge that fails (ENOSPC, EACCES) must not raise out of
    retire_vm: the VM is already gone and its records dropped, and the
    callers sweep in loops. The next reconcile pass finds the directory."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")

    def refuse(*args):
        raise OSError("no space left on device")

    monkeypatch.setattr(retire_module, "_release_storage", refuse)

    await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    assert env["registry"].get(ItemHash(VM_HASH)) is None
    env["purge_backups"].assert_called_once()
    assert "Storage release of" in caplog.text


@pytest.mark.asyncio
async def test_a_failing_after_gone_hook_does_not_break_the_retire(env, monkeypatch, caplog):
    """The GONE call sites sweep in a loop (terminal messages, unpaid VMs)
    without a local try: a reconcile pass that raises must not take the rest
    of the sweep down with it."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    with installed_hooks(AgentHooks(after_gone=AsyncMock(side_effect=RuntimeError("pool on fire")))):
        with caplog.at_level("WARNING"):
            await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    # The retire itself completed: the volumes are marked, not lost.
    assert read_marker(env["rootfs"].parent) is not None
    assert "pool on fire" in caplog.text


def _parent_backed_volumes(record) -> None:
    """One parent-backed volume named "data" and one plain volume."""
    # `name` and `parent` are both MagicMock constructor keywords, so they
    # have to be assigned after the fact to land on the mock as attributes.
    parent_backed = MagicMock()
    parent_backed.name = "data"
    parent_backed.parent = MagicMock(ref="parent-ref")
    plain = MagicMock()
    plain.name = "plain"
    plain.parent = None
    record.message.volumes = [parent_backed, plain]


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", [RetireReason.GONE, RetireReason.ERASE, RetireReason.FAILED_CREATE])
async def test_purging_reasons_tear_down_parent_backed_volume_devices(env, monkeypatch, mocker, reason):
    """A parent-backed volume is a loop device under a dm snapshot: its file
    cannot be reclaimed while those are live."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    remove = mocker.patch.object(retire_module, "remove_devmapper", new_callable=AsyncMock)
    _parent_backed_volumes(env["registry"].get(ItemHash(VM_HASH)))

    await retire_vm(VM_HASH, reason, supervisor=env["supervisor"], registry=env["registry"])

    remove.assert_awaited_once_with(VM_HASH, "data")


@pytest.mark.asyncio
async def test_teardown_covers_the_sanitized_and_the_raw_device_name(env, monkeypatch, mocker):
    """A device created before names were sanitized carries the raw name. A
    raw name that is a path never named a device and is skipped."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    remove = mocker.patch.object(retire_module, "remove_devmapper", new_callable=AsyncMock)
    record = env["registry"].get(ItemHash(VM_HASH))
    _parent_backed_volumes(record)
    record.message.volumes[0].name = "data.1"
    record.message.volumes[1].name = "/mnt/data"
    record.message.volumes[1].parent = MagicMock(ref="parent-ref")

    await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    assert [call.args for call in remove.await_args_list] == [
        (VM_HASH, "data_1"),
        (VM_HASH, "data.1"),
        (VM_HASH, "_mnt_data"),
    ]


@pytest.mark.asyncio
async def test_recreate_leaves_devices_in_place(env, mocker):
    remove = mocker.patch.object(retire_module, "remove_devmapper", new_callable=AsyncMock)

    await retire_vm(VM_HASH, RetireReason.RECREATE, supervisor=env["supervisor"])

    remove.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_failing_device_teardown_does_not_abort_the_retire(env, monkeypatch, mocker, caplog):
    """dmsetup can refuse (device busy); the volume file then stays behind for
    the next reconcile pass, but the rest of the retire still happens."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    mocker.patch.object(
        retire_module, "remove_devmapper", new_callable=AsyncMock, side_effect=RuntimeError("device busy")
    )
    _parent_backed_volumes(env["registry"].get(ItemHash(VM_HASH)))

    with caplog.at_level("ERROR"):
        await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    assert "device busy" in caplog.text
    assert ItemHash(VM_HASH) not in env["registry"]
    # GONE retains the volumes for the reap grace period even when a device
    # teardown failed; the marker lets the reconciler retry the purge later.
    assert env["rootfs"].exists()
    assert read_marker(env["rootfs"].parent) is not None


@pytest.mark.asyncio
async def test_devices_are_torn_down_after_the_quiesce_and_before_the_storage_pass(env, monkeypatch, mocker):
    """The order is the point: the supervisor must have released the VM
    before its devices go, and the devices must be gone before the storage
    pass, which cannot usefully unlink a file a loop device still pins."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    order: list[str] = []
    env["supervisor"].delete_vm.side_effect = lambda *args, **kwargs: order.append("delete_vm")
    mocker.patch.object(
        retire_module,
        "remove_devmapper",
        new_callable=AsyncMock,
        side_effect=lambda *args: order.append("teardown"),
    )
    mocker.patch.object(retire_module, "_release_storage", side_effect=lambda *args: order.append("release_storage"))
    _parent_backed_volumes(env["registry"].get(ItemHash(VM_HASH)))

    await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    assert order == ["delete_vm", "teardown", "release_storage"]


@pytest.mark.asyncio
async def test_device_teardown_of_an_implausible_hash_is_skipped_not_raised(mocker, caplog):
    """The namespace check is part of the best-effort contract: it logs and
    returns like a failed dmsetup, instead of raising out of the retire."""
    from aleph.vm.agent.vm.retire import teardown_vm_devices

    remove = mocker.patch.object(retire_module, "remove_devmapper", new_callable=AsyncMock)
    record = MagicMock()
    _parent_backed_volumes(record)

    with caplog.at_level("ERROR"):
        await teardown_vm_devices("../../etc", record)

    remove.assert_not_awaited()
    assert "skipped" in caplog.text


@pytest.mark.asyncio
async def test_a_retire_without_a_record_asks_device_mapper_instead(env, monkeypatch, mocker):
    """FAILED_CREATE fires before the registry commit and a GONE can name a VM
    the registry never knew: there is no message to read the volumes from, and
    a dm target left standing makes purge_vm_storage refuse the directory for
    good."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    fallback = mocker.patch.object(retire_module, "teardown_namespace_devices", new_callable=AsyncMock)
    env["registry"].forget(ItemHash(VM_HASH))

    await retire_vm(VM_HASH, RetireReason.FAILED_CREATE, supervisor=env["supervisor"], registry=env["registry"])

    fallback.assert_awaited_once_with(VM_HASH)


@pytest.mark.asyncio
async def test_a_retire_with_a_record_reads_the_volumes_from_the_message(env, monkeypatch, mocker):
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    fallback = mocker.patch.object(retire_module, "teardown_namespace_devices", new_callable=AsyncMock)
    remove = mocker.patch.object(retire_module, "remove_devmapper", new_callable=AsyncMock)
    _parent_backed_volumes(env["registry"].get(ItemHash(VM_HASH)))

    await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    fallback.assert_not_awaited()
    remove.assert_awaited_once_with(VM_HASH, "data")


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", [RetireReason.GONE, RetireReason.ERASE, RetireReason.FAILED_CREATE])
async def test_a_record_dropping_retire_drops_the_vm_from_the_live_snapshot(env, monkeypatch, reason):
    """The snapshot is what admission checks the registry against: a hash left
    in it after its record is forgotten reads as a live VM the agent knows
    nothing about."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    cache_module.record_live_snapshot({VM_HASH, OTHER_HASH})

    await retire_vm(VM_HASH, reason, supervisor=env["supervisor"], registry=env["registry"])

    assert cache_module.live_snapshot() == frozenset({OTHER_HASH})


@pytest.mark.asyncio
async def test_a_record_dropping_retire_drops_the_vm_from_the_last_listing(env, monkeypatch):
    """The other half of the same staleness: the room maker runs on the
    placement path and cannot ask the supervisor, so it protects whatever the
    last pass heard it was running. A hash left there protects a VM that is
    gone, and the create that made room could not have it."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    monkeypatch.setattr(reconciler_module, "_last_supervisor_hashes", {VM_HASH, OTHER_HASH})

    await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    assert reconciler_module._last_supervisor_hashes == {OTHER_HASH}
    assert VM_HASH not in reconciler_module.known_live_hashes(env["registry"])


@pytest.mark.asyncio
async def test_a_recreate_keeps_the_vm_in_the_last_listing(env, monkeypatch):
    """RECREATE means the same VM comes straight back, so nothing about it is
    stale."""
    monkeypatch.setattr(reconciler_module, "_last_supervisor_hashes", {VM_HASH})

    await retire_vm(VM_HASH, RetireReason.RECREATE, supervisor=env["supervisor"], registry=env["registry"])

    assert reconciler_module._last_supervisor_hashes == {VM_HASH}


@pytest.mark.asyncio
async def test_recreate_leaves_the_live_snapshot_alone(env):
    """RECREATE keeps the record and the VM comes straight back."""
    cache_module.record_live_snapshot({VM_HASH})

    await retire_vm(VM_HASH, RetireReason.RECREATE, supervisor=env["supervisor"], registry=env["registry"])

    assert cache_module.live_snapshot() == frozenset({VM_HASH})


@pytest.mark.asyncio
async def test_a_retire_before_the_first_pass_leaves_the_snapshot_unset(env, monkeypatch):
    """No pass has run, so nothing is known about the live set: that is not
    the same answer as "nothing is live", and admission must keep refusing to
    evict."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")

    await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    assert cache_module.live_snapshot() is None


@pytest.mark.asyncio
async def test_a_download_after_a_reaping_retire_may_still_evict(env, monkeypatch, pools, caplog):  # noqa: F811
    """The failure this pins: under reap nothing re-runs a pass after a
    retire, so the retired hash sat in the snapshot without a record for up to
    a whole reconcile interval, and every download in between was admitted
    without evicting, or refused outright with the cache full of evictable
    entries."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    monkeypatch.setattr(settings, "CACHE_BUDGET", "8192")
    cache_module.record_live_snapshot({VM_HASH})
    old = pools["code"] / "old"
    old.write_bytes(b"x" * 4096)
    stamp = time.time() - 1000
    os.utime(old, (stamp, stamp))

    await retire_vm(VM_HASH, RetireReason.GONE, supervisor=env["supervisor"], registry=env["registry"])

    with caplog.at_level("ERROR"):
        admit_download(env["registry"], pools["code"] / "new.part", 8000)

    assert not old.exists()
    assert "no registry record" not in caplog.text
