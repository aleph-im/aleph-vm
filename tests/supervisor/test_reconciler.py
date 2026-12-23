from __future__ import annotations

import asyncio
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aleph_message.models import ItemHash
from reclaim_fixtures import OTHER_HASH, VM_HASH, pools, volume  # noqa: F401

import aleph.vm.agent.vm.cache as cache_module
import aleph.vm.agent.vm.reconciler as reconciler_module
from aleph.vm.agent.vm.reclaimable import mark_reclaimable, read_marker
from aleph.vm.agent.vm.reconciler import (
    creating,
    is_creating,
    make_room,
    reconcile_at_startup,
    reconcile_now,
    reconcile_storage,
    start_storage_reconcile_task,
    stop_storage_reconcile_task,
)
from aleph.vm.agent.vm_registry import AgentVmRegistry
from aleph.vm.conf import settings
from aleph.vm.storage_pools import get_pools
from aleph.vm.supervisor_interface.errors import SupervisorError

LIVE = "dead" * 16
OWNER = "0x1234567890123456789012345678901234567890"
OTHER_OWNER = "0x9999999999999999999999999999999999999999"
NOW = datetime(2026, 8, 24, 12, 0, tzinfo=timezone.utc)
GIB = 1024**3


def _fake_disk_usage(monkeypatch, free_bytes, *, total: int = 10 * GIB, unreadable: tuple[Path, ...] = ()):
    """Pin the disk usage every pool reports. ``free_bytes`` is either a
    number or a callable, so a test can let evictions give space back.
    A path at or under one of ``unreadable`` raises instead, the way a pool
    whose filesystem cannot be interrogated does."""

    def usage(path):
        path = Path(path)
        for gone in unreadable:
            if path == gone or gone in path.parents:
                raise OSError(5, "Input/output error", str(path))
        free = free_bytes(path) if callable(free_bytes) else free_bytes
        return SimpleNamespace(total=total, used=total - free, free=free)

    monkeypatch.setattr(reconciler_module.shutil, "disk_usage", usage)


def _age(path, seconds: int) -> None:
    """Set the mtime ``seconds`` before NOW: the reconciler threads one ``now``
    through the whole pass, so ages are relative to it and not to the clock."""
    stamp = NOW.timestamp() - seconds
    os.utime(path, (stamp, stamp))


@pytest.fixture
def registry():
    reg = AgentVmRegistry()
    content = MagicMock(volumes=[], rootfs=None)
    reg.record(ItemHash(LIVE), message=content, original=content, persistent=True)
    return reg


def _supervisor(*vm_ids: str, fails: bool = False):
    """A supervisor handle that lists ``vm_ids``, or refuses to answer."""
    if fails:
        return SimpleNamespace(list_vms=AsyncMock(side_effect=SupervisorError("no answer")))
    return SimpleNamespace(list_vms=AsyncMock(return_value=[SimpleNamespace(vm_id=vm_id) for vm_id in vm_ids]))


def _app(registry, supervisor=None):
    return {"vm_registry": registry, "supervisor": supervisor if supervisor is not None else _supervisor()}


@pytest.fixture(autouse=True)
def _no_live_snapshot(monkeypatch):
    """The live-set snapshot the admission hook reads is module state."""
    monkeypatch.setattr(cache_module, "_live_snapshot", None)


@pytest.fixture(autouse=True)
def _no_backups(mocker):
    mocker.patch.object(reconciler_module, "sweep_expired_backups", return_value=0)


@pytest.fixture(autouse=True)
def _mount_root(tmp_path, monkeypatch):
    """Never let a test walk the host's real /mnt."""
    monkeypatch.setattr(reconciler_module, "MOUNT_ROOT", tmp_path / "unused-mnt")


@pytest.fixture(autouse=True)
def _no_device_mapper(tmp_path, monkeypatch):
    """Nor its real /dev/mapper: the orphan device pass reads it."""
    empty = tmp_path / "empty-mapper"
    empty.mkdir()
    monkeypatch.setattr(reconciler_module, "DEVICE_MAPPER_DIRECTORY", str(empty))


def test_live_dirs_are_left_alone(pools, registry):  # noqa: F811
    live = volume(pools["pool0"], LIVE, "rootfs.qcow2")
    _age(live.parent, 10_000)

    report = reconcile_storage(registry, now=NOW)

    assert live.exists()
    assert report.marked_orphans == [] and report.evicted == []


def test_young_orphan_is_inside_the_create_guard(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    young = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(young.parent, 10)

    reconcile_storage(registry, now=NOW)

    assert young.exists()


def test_in_flight_create_is_never_an_orphan(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    old = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(old.parent, 10_000)

    with creating(VM_HASH):
        assert is_creating(VM_HASH)
        reconcile_storage(registry, now=NOW)
        assert old.exists()
    assert not is_creating(VM_HASH)


def test_a_create_that_lands_mid_walk_keeps_its_directory(pools, registry, monkeypatch):  # noqa: F811
    """The pass runs in a worker thread while creates land on the event loop,
    so the liveness question has to be asked again immediately before the
    directory is marked and not only when the directory was judged an
    orphan."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    old = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(old.parent, 10_000)
    real_has_dirs = reconciler_module.has_namespace_dirs

    def has_dirs_then_create(namespace: str) -> bool:
        result = real_has_dirs(namespace)
        reconciler_module._creating[namespace] = reconciler_module._CreateState(creates=1)
        return result

    monkeypatch.setattr(reconciler_module, "has_namespace_dirs", has_dirs_then_create)

    report = reconcile_storage(registry, now=NOW)

    assert old.exists()
    assert report.marked_orphans == []
    reconciler_module._creating.clear()


def test_creating_adopts_retained_dirs(pools, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    mark_reclaimable(VM_HASH, "gone", now=NOW)

    with creating(VM_HASH):
        assert read_marker(pools["pool0"] / VM_HASH) is None


def test_a_failed_create_puts_the_retained_marker_back(pools, monkeypatch):  # noqa: F811
    """A create that does not commit leaves the directory as it found it.

    The allocation reconciler retries a failed create, so a persistently
    failing one adopts and fails over and over. Left unmarked, the next pass
    re-marks the directory as an orphan with no owner (the operator API can
    no longer authorize its owner's erase) and no depends_on (the cache may
    evict the parent image the retained volumes are built on)."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    mark_reclaimable(VM_HASH, "gone", (OTHER_HASH,), now=NOW, owner=OWNER)

    with pytest.raises(RuntimeError), creating(VM_HASH):
        raise RuntimeError("the create failed after adoption")

    restored = read_marker(pools["pool0"] / VM_HASH)
    assert restored is not None
    assert restored.owner == OWNER
    assert restored.depends_on == (OTHER_HASH,)
    assert restored.reason == "gone"
    assert restored.reclaimable_since == NOW


def test_a_failed_create_keeps_the_eviction_order_of_what_it_adopted(pools, monkeypatch):  # noqa: F811
    """The restored marker is the one that was there, not a fresh one: a VM
    whose create keeps failing must not keep moving to the back of the
    eviction queue."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    since = NOW - timedelta(days=3)
    mark_reclaimable(VM_HASH, "orphan", now=since)

    for _attempt in range(2):
        with pytest.raises(RuntimeError), creating(VM_HASH):
            raise RuntimeError("the create failed again")

    restored = read_marker(pools["pool0"] / VM_HASH)
    assert restored is not None and restored.reclaimable_since == since


@pytest.mark.asyncio
async def test_a_cancelled_create_puts_the_retained_marker_back(pools, monkeypatch):  # noqa: F811
    """A cancellation is the other way out of the context, and it is not an
    ``Exception``: an agent shutting down or a create hitting its timeout
    cancels the task, and the directory has to be left as the create found it
    just the same. Only ``BaseException`` catches this half."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    mark_reclaimable(VM_HASH, "gone", (OTHER_HASH,), now=NOW, owner=OWNER)
    adopted = asyncio.Event()

    async def create():
        with creating(VM_HASH):
            adopted.set()
            await asyncio.sleep(3600)

    task = asyncio.create_task(create())
    await adopted.wait()
    assert read_marker(pools["pool0"] / VM_HASH) is None
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    restored = read_marker(pools["pool0"] / VM_HASH)
    assert restored is not None
    assert restored.owner == OWNER
    assert restored.depends_on == (OTHER_HASH,)
    assert restored.reclaimable_since == NOW
    assert not is_creating(VM_HASH)


def test_a_create_that_commits_leaves_the_directory_adopted(pools, monkeypatch):  # noqa: F811
    """The guard against over-restoring: a create that returns normally owns
    the directory, and a marker put back under a live VM would offer its
    disks to the evictor."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    mark_reclaimable(VM_HASH, "gone", now=NOW, owner=OWNER)

    with creating(VM_HASH):
        pass

    assert read_marker(pools["pool0"] / VM_HASH) is None


def test_a_failed_create_does_not_re_mark_a_directory_it_purged(pools, monkeypatch):  # noqa: F811
    """A create that allocated fresh disks retires FAILED_CREATE, which purges
    the whole directory before the failure leaves the guard. Nothing is put
    back into a directory that is gone."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    disk = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    mark_reclaimable(VM_HASH, "gone", now=NOW, owner=OWNER)

    with pytest.raises(RuntimeError), creating(VM_HASH):
        disk.unlink()
        disk.parent.rmdir()
        raise RuntimeError("the create failed and its teardown purged the directory")

    assert not (pools["pool0"] / VM_HASH).exists()


def test_a_marker_written_during_a_failed_create_survives_the_restore(pools, monkeypatch):  # noqa: F811
    """A retire of the same hash while the create ran wrote a newer marker.
    That one is the current record and the restore must not replace it."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    mark_reclaimable(VM_HASH, "gone", now=NOW, owner=OWNER)
    newer = NOW + timedelta(hours=1)

    with pytest.raises(RuntimeError), creating(VM_HASH):
        mark_reclaimable(VM_HASH, "gone", now=newer, owner=OTHER_OWNER)
        raise RuntimeError("the create failed after the retire re-marked it")

    restored = read_marker(pools["pool0"] / VM_HASH)
    assert restored is not None
    assert restored.reclaimable_since == newer and restored.owner == OTHER_OWNER


def test_a_restore_that_fails_does_not_mask_the_create_failure(pools, monkeypatch):  # noqa: F811
    """The caller has to see why its create failed, not why the marker could
    not be put back."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    mark_reclaimable(VM_HASH, "gone", now=NOW, owner=OWNER)

    def refuse(_adopted):
        raise PermissionError("the pool is read-only")

    monkeypatch.setattr(reconciler_module, "restore_markers", refuse)

    with pytest.raises(RuntimeError, match="the create failed"), creating(VM_HASH):
        raise RuntimeError("the create failed")

    assert not is_creating(VM_HASH)


def test_a_failed_inner_create_does_not_re_mark_a_directory_the_outer_holds(pools, monkeypatch):  # noqa: F811
    """Two creates of one hash can overlap. The inner one adopted nothing (the
    outer already cleared the marker), so its failure must leave the directory
    the outer create is still writing unmarked."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    mark_reclaimable(VM_HASH, "gone", now=NOW, owner=OWNER)

    with creating(VM_HASH):
        with pytest.raises(RuntimeError), creating(VM_HASH):
            raise RuntimeError("the second create failed")
        assert read_marker(pools["pool0"] / VM_HASH) is None


def test_a_failed_create_leaves_the_marker_to_the_create_still_running(pools, monkeypatch):  # noqa: F811
    """The same overlap, with something for the inner create to adopt: a GONE
    retire of this hash lands while the outer create runs. The inner failure
    must still not put the marker back, because the directory now belongs to
    the create that is still writing it, and a marker on it counts its disks
    as reclaimable capacity the node would sell twice. The create that holds
    it restores what it adopted if it fails in its turn."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    volume(pools["pool0"], VM_HASH, "rootfs.qcow2")

    with creating(VM_HASH):
        mark_reclaimable(VM_HASH, "gone", now=NOW, owner=OWNER)
        with pytest.raises(RuntimeError), creating(VM_HASH):
            raise RuntimeError("the inner create failed")
        assert read_marker(pools["pool0"] / VM_HASH) is None
    assert read_marker(pools["pool0"] / VM_HASH) is None


@pytest.mark.asyncio
async def test_the_last_of_two_overlapping_creates_restores_what_either_adopted(pools, monkeypatch):  # noqa: F811
    """The overlap that is not nested: two creates of one hash in two tasks,
    as a scheduler push and an operator reinstall arrive together.

    The first adopted the marker and fails while the second still runs, so it
    leaves the restore to the second, and the second adopted nothing because
    the first had already cleared it. Unless the two share what was adopted,
    nobody puts the marker back: the next pass then re-marks the directory as
    an orphan with no owner and no depends_on, which is exactly the loss the
    restore exists to prevent."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    mark_reclaimable(VM_HASH, "gone", (OTHER_HASH,), now=NOW, owner=OWNER)
    first_adopted = asyncio.Event()
    second_started = asyncio.Event()
    first_finished = asyncio.Event()

    async def push():
        with creating(VM_HASH):
            first_adopted.set()
            await second_started.wait()
            raise RuntimeError("the first create failed")

    async def reinstall():
        await first_adopted.wait()
        with creating(VM_HASH):
            second_started.set()
            await first_finished.wait()
            raise RuntimeError("the second create failed too")

    first = asyncio.create_task(push())
    second = asyncio.create_task(reinstall())
    with pytest.raises(RuntimeError, match="the first create failed"):
        await first
    # The second create is still writing the directory, so nothing is back yet.
    assert read_marker(pools["pool0"] / VM_HASH) is None
    first_finished.set()
    with pytest.raises(RuntimeError, match="the second create failed too"):
        await second

    restored = read_marker(pools["pool0"] / VM_HASH)
    assert restored is not None
    assert restored.owner == OWNER
    assert restored.depends_on == (OTHER_HASH,)
    assert restored.reclaimable_since == NOW
    assert not is_creating(VM_HASH)


def test_old_orphan_is_marked_under_reap(pools, registry, monkeypatch):  # noqa: F811
    """Reap also retains an orphan for the 72h grace period instead of
    deleting it as soon as the create guard expires."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    old = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(old.parent, 10_000)

    report = reconcile_storage(registry, now=NOW)

    assert old.exists()
    marker = read_marker(old.parent)
    assert marker is not None and marker.reason == "orphan"
    assert marker.reclaimable_since == NOW
    assert report.marked_orphans == [VM_HASH]
    assert report.evicted == []


def test_marked_orphan_older_than_reap_grace_is_purged(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    old = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    mark_reclaimable(VM_HASH, "orphan", now=NOW - timedelta(hours=73))

    report = reconcile_storage(registry, now=NOW)

    assert not old.parent.exists()
    assert report.evicted == [VM_HASH]


def test_old_orphan_is_marked_under_keep(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    old = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(old.parent, 10_000)

    report = reconcile_storage(registry, now=NOW)

    assert old.exists()
    assert read_marker(old.parent).reason == "orphan"
    assert report.marked_orphans == [VM_HASH]


def test_marked_dir_whose_vm_is_live_again_is_adopted(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    volume(pools["pool0"], LIVE, "rootfs.qcow2")
    mark_reclaimable(LIVE, "gone", now=NOW)

    reconcile_storage(registry, now=NOW)

    assert read_marker(pools["pool0"] / LIVE) is None


def test_implausible_dir_names_are_skipped(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    weird = pools["pool0"] / "lost+found"
    weird.mkdir()
    _age(weird, 10_000)

    reconcile_storage(registry, now=NOW)

    assert weird.exists()


def test_a_directory_an_operator_named_is_never_reaped(pools, registry, monkeypatch):  # noqa: F811
    """Alphanumeric is not a VM hash.

    An operator who drops his own directory on a volume pool keeps it: the
    pass only owns directories named after a VM. Which names are VM
    namespaces is settled in test_storage.py; this pins that the pass asks.
    """
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    theirs = pools["pool0"] / "backupsfromjanuary"
    theirs.mkdir()
    kept = theirs / "january.tar.gz"
    kept.write_bytes(b"x")
    _age(theirs, 10_000)

    report = reconcile_storage(registry, now=NOW)

    assert kept.exists()
    assert report.marked_orphans == [] and report.evicted == []


def test_an_ipfs_cid_namespace_still_reconciles(pools, registry, monkeypatch):  # noqa: F811
    """A CID is a VM namespace too, and the reap pass owns it like a hash."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    name = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco"
    old = volume(pools["pool0"], name, "rootfs.qcow2")
    mark_reclaimable(name, "orphan", now=NOW - timedelta(hours=73))

    report = reconcile_storage(registry, now=NOW)

    assert not old.parent.exists()
    assert report.evicted == [name]


def test_dry_run_changes_nothing(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    old = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(old.parent, 10_000)

    report = reconcile_storage(registry, now=NOW, dry_run=True)

    assert old.exists()
    assert report.marked_orphans == [VM_HASH]
    assert report.evicted == []


def test_old_part_files_are_removed_young_ones_kept(pools, registry):  # noqa: F811
    old_part = pools["runtime"] / "abc.part"
    old_part.write_bytes(b"x")
    _age(old_part, 10_000)
    young_part = pools["code"] / "def.part"
    young_part.write_bytes(b"x")
    _age(young_part, 10)
    pool_part = volume(pools["pool0"], LIVE, "rootfs.qcow2.part")
    _age(pool_part, 10_000)

    report = reconcile_storage(registry, now=NOW)

    assert not old_part.exists()
    assert young_part.exists()
    assert not pool_part.exists()
    assert report.parts_removed == 2


def test_side_dirs_of_unknown_hashes_are_removed(pools, registry):  # noqa: F811
    stale_session = pools["sessions"] / VM_HASH
    stale_session.mkdir()
    live_session = pools["sessions"] / LIVE
    live_session.mkdir()
    stale_staging = pools["execution_root"] / "snp-instance" / VM_HASH
    stale_staging.mkdir(parents=True)
    stale_mount = pools["execution_root"] / "mnt" / f"{VM_HASH}_data"
    stale_mount.mkdir(parents=True)
    for stale in (stale_session, stale_staging, stale_mount):
        _age(stale, 10_000)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(reconciler_module, "MOUNT_ROOT", pools["execution_root"] / "mnt")
        report = reconcile_storage(registry, now=NOW)

    assert not stale_session.exists()
    assert live_session.exists()
    assert not stale_staging.exists()
    assert not stale_mount.exists()
    assert report.side_dirs_removed == 3


def test_a_non_empty_mnt_directory_is_never_removed(pools, registry):  # noqa: F811
    """/mnt is the operator's directory. An agent mount point there is empty
    once unmounted (create_devmapper only mkdirs it), so anything with content
    under a name that merely matches the pattern is somebody else's disk."""
    mnt = pools["execution_root"] / "mnt"
    operator_disk = mnt / f"{VM_HASH}_1"
    operator_disk.mkdir(parents=True)
    (operator_disk / "customer-data.img").write_bytes(b"x")
    stale_mount = mnt / f"{OTHER_HASH}_data"
    stale_mount.mkdir()
    for path in (operator_disk, stale_mount):
        _age(path, 10_000)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(reconciler_module, "MOUNT_ROOT", mnt)
        report = reconcile_storage(registry, now=NOW)

    assert (operator_disk / "customer-data.img").exists()
    assert not stale_mount.exists()
    assert report.side_dirs_removed == 1


def test_a_hash_claimed_mid_pass_is_not_purged(pools, registry, monkeypatch):  # noqa: F811
    """The live set is snapshotted on the loop and the walk runs in a thread:
    a create that commits in between must not be purged. The directory's mtime
    is no help, it does not move while a file inside it grows."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    content = MagicMock(volumes=[], rootfs=None)
    for namespace in (VM_HASH, OTHER_HASH):
        _age(volume(pools["pool0"], namespace, "rootfs.qcow2").parent, 10_000)
        mark_reclaimable(namespace, "orphan", now=NOW - timedelta(hours=73))
    real_purge = reconciler_module.purge_vm_storage

    def purge_and_commit_the_other(namespace):
        # The create for the namespace this pass has not reached yet commits
        # while the pass is busy with the first one.
        other = OTHER_HASH if namespace == VM_HASH else VM_HASH
        registry.record(ItemHash(other), message=content, original=content, persistent=True)
        return real_purge(namespace)

    monkeypatch.setattr(reconciler_module, "purge_vm_storage", purge_and_commit_the_other)
    live = reconciler_module.live_hashes(registry)

    report = reconcile_storage(registry, now=NOW, live=live, is_live=reconciler_module.registry_is_live(registry, live))

    assert len(report.evicted) == 1
    survivor = OTHER_HASH if report.evicted == [VM_HASH] else VM_HASH
    assert (pools["pool0"] / survivor).is_dir()


def test_a_hash_entering_creating_mid_pass_is_not_purged(pools, registry, monkeypatch):  # noqa: F811
    """The creating() twin of the registry race above: a create that enters
    the guard after _is_orphan judged the directory unowned must keep its
    disks (the re-check runs immediately before the purge decision)."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    disk = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(disk.parent, 10_000)
    real_is_orphan = reconciler_module._is_orphan

    def orphan_then_claim(directory, is_live, now, guard, *, dry_run):
        result = real_is_orphan(directory, is_live, now, guard, dry_run=dry_run)
        if result:
            reconciler_module._creating[directory.name] = reconciler_module._CreateState(creates=1)
        return result

    monkeypatch.setattr(reconciler_module, "_is_orphan", orphan_then_claim)

    try:
        report = reconcile_storage(registry, now=NOW)
    finally:
        reconciler_module._creating.pop(VM_HASH, None)

    assert disk.exists()
    assert report.marked_orphans == []


def test_overlapping_creates_of_one_hash_stay_guarded_until_the_last_exits(pools):  # noqa: F811
    """A scheduler push and an operator reinstall take no common per-hash
    lock, so two creating() spans for one hash can overlap: the first exit
    must not unguard the second."""
    with creating(VM_HASH):
        with creating(VM_HASH):
            assert is_creating(VM_HASH)
        assert is_creating(VM_HASH)
    assert not is_creating(VM_HASH)


def test_creating_registers_before_it_adopts(pools, monkeypatch):  # noqa: F811
    """Between clear_marker and the registration there must be no instant
    where a directory is neither marked nor creating: adopt runs with the
    guard already up."""
    guarded = []
    real_adopt = reconciler_module.adopt

    def adopt_and_record(namespace):
        guarded.append(is_creating(namespace))
        return real_adopt(namespace)

    monkeypatch.setattr(reconciler_module, "adopt", adopt_and_record)

    with creating(VM_HASH):
        pass

    assert guarded == [True]
    assert not is_creating(VM_HASH)


def test_a_side_dir_claimed_mid_pass_is_not_removed(pools, registry):  # noqa: F811
    """The live snapshot is stale by the time the sweep removes: a VM that
    came alive in between keeps its side directories, the same re-check the
    namespace pass and the evictor make."""
    session = pools["sessions"] / VM_HASH
    session.mkdir()
    _age(session, 10_000)

    report = reconcile_storage(registry, now=NOW, live=set(), is_live=lambda namespace: namespace == VM_HASH)

    assert session.exists()
    assert report.side_dirs_removed == 0


def test_young_side_dirs_are_inside_the_create_guard(pools, registry):  # noqa: F811
    young = pools["sessions"] / VM_HASH
    young.mkdir()
    _age(young, 10)
    old = pools["sessions"] / OTHER_HASH
    old.mkdir()
    _age(old, 10_000)

    report = reconcile_storage(registry, now=NOW)

    assert young.exists()
    assert not old.exists()
    assert report.side_dirs_removed == 1


def test_budget_evicts_oldest_first(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    monkeypatch.setattr(settings, "VOLUME_RETENTION_BUDGET", "8192")
    oldest = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    newest = volume(pools["pool0"], OTHER_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=NOW - timedelta(days=2))
    mark_reclaimable(OTHER_HASH, "gone", now=NOW - timedelta(days=1))

    report = reconcile_storage(registry, now=NOW)

    assert not oldest.exists()
    assert newest.exists()
    assert report.evicted == [VM_HASH]


def test_switching_to_reap_evicts_expired_markers_and_keeps_recent_ones(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    expired = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    recent = volume(pools["pool0"], OTHER_HASH, "rootfs.qcow2")
    mark_reclaimable(VM_HASH, "gone", now=NOW - timedelta(hours=73))
    mark_reclaimable(OTHER_HASH, "gone", now=NOW)

    report = reconcile_storage(registry, now=NOW)

    assert not expired.exists()
    assert recent.exists()
    assert report.evicted == [VM_HASH]


def test_make_room_under_reap_evicts_only_markers_past_the_grace_period(pools, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    now = datetime.now(tz=timezone.utc)
    expired = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    recent = volume(pools["pool0"], OTHER_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=now - timedelta(hours=73))
    mark_reclaimable(OTHER_HASH, "gone", now=now - timedelta(hours=1))
    # A full pool that gets 8 KiB back for every evicted VM.
    _fake_disk_usage(monkeypatch, lambda path: 8192 * sum(not (path / h).exists() for h in (VM_HASH, OTHER_HASH)))

    freed = make_room(get_pools()[0], needed_bytes=8192)

    assert freed == 8192
    assert not expired.exists()
    assert recent.exists()


def test_make_room_under_reap_refuses_to_evict_recent_markers(pools, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    retained = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=datetime.now(tz=timezone.utc) - timedelta(hours=1))
    _fake_disk_usage(monkeypatch, 0)

    freed = make_room(get_pools()[0], needed_bytes=8192)

    assert freed == 0
    assert retained.exists()


def test_a_pool_whose_size_cannot_be_read_keeps_what_it_retains(pools, registry, monkeypatch):  # noqa: F811
    """The budget is a share of the pool's size, so a size nobody can read
    makes it zero, and a zero budget evicts every marked directory on the
    pool. The pool is skipped instead, and the other pools still enforced."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    monkeypatch.setattr(settings, "VOLUME_RETENTION_BUDGET", "10%")
    unmeasurable = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    over_budget = volume(pools["pool1"], OTHER_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=NOW - timedelta(days=2))
    mark_reclaimable(OTHER_HASH, "gone", now=NOW - timedelta(days=1))
    # 10% of 64 KiB is well under the 8 KiB each pool holds for the reclaimer.
    _fake_disk_usage(monkeypatch, 0, total=64 * 1024, unreadable=(pools["pool0"],))

    report = reconcile_storage(registry, now=NOW)

    assert unmeasurable.exists()
    assert not over_budget.exists()
    assert report.evicted == [OTHER_HASH]


def test_reap_still_reclaims_expired_markers_on_a_pool_whose_size_cannot_be_read(pools, registry, monkeypatch):  # noqa: F811
    """Reap's expiry needs no pool size, so an unreadable pool must not turn
    into one that holds on to its expired marked directories."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    marked = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    mark_reclaimable(VM_HASH, "gone", now=NOW - timedelta(hours=73))
    _fake_disk_usage(monkeypatch, 0, unreadable=(pools["pool0"],))

    reconcile_storage(registry, now=NOW)

    assert not marked.exists()


def test_make_room_evicts_oldest_first_until_the_create_fits(pools, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    oldest = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    newest = volume(pools["pool0"], OTHER_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=NOW - timedelta(days=2))
    mark_reclaimable(OTHER_HASH, "gone", now=NOW - timedelta(days=1))
    # A full pool that gets 8 KiB back for every evicted VM.
    _fake_disk_usage(monkeypatch, lambda path: 8192 * sum(not (path / h).exists() for h in (VM_HASH, OTHER_HASH)))

    freed = make_room(get_pools()[0], needed_bytes=8192)

    assert freed == 8192
    assert not oldest.exists()
    assert newest.exists()


def test_make_room_evicts_nothing_when_the_pool_already_fits(pools, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    retained = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=NOW - timedelta(days=2))
    _fake_disk_usage(monkeypatch, 90 * GIB)

    freed = make_room(get_pools()[0], needed_bytes=8192)

    assert freed == 0
    assert retained.exists()


def test_make_room_counts_only_the_bytes_it_frees_on_that_pool(pools, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    on_pool0 = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    on_pool1 = volume(pools["pool1"], VM_HASH, "data.ext4", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=NOW - timedelta(days=2))
    _fake_disk_usage(monkeypatch, 0)

    freed = make_room(get_pools()[0], needed_bytes=8192)

    # The VM is purged whole, but only pool 0's 8 KiB help a pool 0 create.
    assert freed == 8192
    assert not on_pool0.exists() and not on_pool1.exists()


def test_make_room_evicts_nothing_when_the_create_could_never_fit(pools, monkeypatch):  # noqa: F811
    """The largest-volume admission check can pass a create that no single
    pool fits even with every retained directory gone (it looks at the sum).
    Placement then asks the room maker on each pool in turn: without this
    bound each of them would evict every retained VM it has and still refuse,
    wiping retained data across the node for a create that fails anyway."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    retained = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    other = volume(pools["pool0"], OTHER_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=NOW - timedelta(days=2))
    mark_reclaimable(OTHER_HASH, "gone", now=NOW - timedelta(days=1))
    _fake_disk_usage(monkeypatch, 0)

    freed = make_room(get_pools()[0], needed_bytes=GIB)

    assert freed == 0
    assert retained.exists() and other.exists()


def test_make_room_evicts_nothing_on_a_pool_it_cannot_measure(pools, monkeypatch):  # noqa: F811
    """Free space is what has to reach needed_bytes, so a pool that cannot be
    measured cannot be told apart from one that already fits the create."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    retained = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=NOW - timedelta(days=2))
    _fake_disk_usage(monkeypatch, 0, unreadable=(pools["pool0"],))

    freed = make_room(get_pools()[0], needed_bytes=8192)

    assert freed == 0
    assert retained.exists()


def test_make_room_stops_when_the_pool_stops_answering(pools, monkeypatch):  # noqa: F811
    """The re-check between two evictions is the same measurement as the
    entry one, and gets the same answer when it fails: stop deleting."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    oldest = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    newest = volume(pools["pool0"], OTHER_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=NOW - timedelta(days=2))
    mark_reclaimable(OTHER_HASH, "gone", now=NOW - timedelta(days=1))

    def free(path):
        if not (path / VM_HASH).is_dir():
            # The pool goes away once the first eviction has run.
            msg = "Input/output error"
            raise OSError(5, msg, str(path))
        return 0

    _fake_disk_usage(monkeypatch, free)

    freed = make_room(get_pools()[0], needed_bytes=16384)

    assert freed == 8192
    assert not oldest.exists()
    assert newest.exists()


def test_make_room_never_evicts_a_live_namespace(pools, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    running = volume(pools["pool0"], LIVE, "rootfs.qcow2", size=8192)
    mark_reclaimable(LIVE, "gone", now=NOW - timedelta(days=2))
    _fake_disk_usage(monkeypatch, 0)

    freed = make_room(get_pools()[0], needed_bytes=8192, live={LIVE})

    assert freed == 0
    assert running.exists()


@pytest.mark.asyncio
async def test_a_vm_the_supervisor_runs_is_live_even_without_a_record(pools, registry, monkeypatch):  # noqa: F811
    """The registry is refilled at boot from the agent DB alone, and that
    rehydration skips records with an empty or unparseable message. A VM the
    supervisor is still running is live whatever the registry remembers."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    running = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(running.parent, 10_000)

    report = await reconcile_now(_app(registry, _supervisor(VM_HASH)))

    assert running.exists()
    assert report.marked_orphans == []


@pytest.mark.asyncio
async def test_the_room_maker_protects_what_the_supervisor_listed_last(pools, registry, monkeypatch):  # noqa: F811
    """Placement-pressure eviction runs off a synchronous hook that cannot
    ask the supervisor; it protects the supervisor's VMs as of the last
    pass, so a running VM whose registry record was lost is still safe."""
    monkeypatch.setattr(reconciler_module, "_last_supervisor_hashes", set())
    assert OTHER_HASH not in reconciler_module.known_live_hashes(registry)

    await reconciler_module._live_set(_app(registry, _supervisor(OTHER_HASH)))

    assert reconciler_module.known_live_hashes(registry) >= {LIVE, OTHER_HASH}


@pytest.mark.asyncio
async def test_startup_purges_nothing_when_the_supervisor_cannot_be_listed(pools, registry, monkeypatch, caplog):  # noqa: F811
    """No answer from the supervisor is not "it runs nothing": without the
    second opinion the live set is unknown, so the startup pass runs dry."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    old = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(old.parent, 10_000)

    with caplog.at_level("WARNING"):
        await reconcile_at_startup(_app(registry, _supervisor(fails=True)))

    assert old.exists()
    assert "running dry" in caplog.text


@pytest.mark.asyncio
async def test_startup_purges_nothing_when_the_registry_is_empty_but_vms_run(pools, monkeypatch, caplog):  # noqa: F811
    """A fresh or lost agent DB rehydrates zero records while the supervisor
    still runs VMs: every directory would look like an orphan."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    old = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(old.parent, 10_000)
    other = volume(pools["pool0"], OTHER_HASH, "rootfs.qcow2")
    _age(other.parent, 10_000)

    with caplog.at_level("WARNING"):
        await reconcile_at_startup(_app(AgentVmRegistry(), _supervisor(LIVE)))

    assert old.exists() and other.exists()
    assert "registry is empty" in caplog.text


@pytest.mark.asyncio
async def test_a_refusing_startup_never_promises_a_purge(pools, registry, monkeypatch, caplog):  # noqa: F811
    """The preview and the pass behind it share one live set and one refusal
    decision, so the log cannot announce marks or evictions above a pass that
    makes none, and the supervisor is asked once."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    old = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(old.parent, 10_000)
    supervisor = _supervisor(fails=True)

    with caplog.at_level("WARNING"):
        await reconcile_at_startup(_app(registry, supervisor))

    assert "will mark" not in caplog.text
    assert "would have marked 1 orphan(s), evicted 0" in caplog.text
    assert supervisor.list_vms.await_count == 1
    assert old.exists()


@pytest.mark.asyncio
async def test_startup_hook_logs_a_preview_then_reconciles(pools, registry, monkeypatch, caplog):  # noqa: F811
    """What the first pass will do is announced before it runs, so an operator
    reading the log can explain why a directory became reclaimable."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    old = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(old.parent, 10_000)

    with caplog.at_level("WARNING"):
        await reconcile_at_startup(_app(registry))

    assert "will mark 1 orphan(s) reclaimable, evict 0" in caplog.text
    # A line per pool, so the operator sees which disk holds the directory,
    # and the wording says it is marked rather than already given back.
    assert f"pool 0 ({pools['pool0']})" in caplog.text
    assert "marks 1 directory(ies) reclaimable" in caplog.text
    assert "gives back" not in caplog.text
    assert old.exists()
    assert read_marker(old.parent) is not None


@pytest.mark.asyncio
async def test_startup_hook_is_quiet_when_there_is_nothing_to_reclaim(pools, registry, caplog):  # noqa: F811
    live = volume(pools["pool0"], LIVE, "rootfs.qcow2")
    _age(live.parent, 10_000)

    with caplog.at_level("WARNING"):
        await reconcile_at_startup(_app(registry))

    assert "Startup storage reconcile" not in caplog.text
    assert live.exists()


@pytest.mark.asyncio
async def test_the_periodic_task_starts_and_is_cancelled_on_shutdown(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RECONCILE_INTERVAL", 3600)
    app = _app(registry)

    await start_storage_reconcile_task(app)
    task = app["storage_reconcile"]
    await asyncio.sleep(0)  # let the task reach its first (long) sleep
    assert not task.done()
    await stop_storage_reconcile_task(app)

    assert task.done()


def test_a_create_in_flight_keeps_its_directory_and_its_part_files(pools, registry, monkeypatch):  # noqa: F811
    """A migration import streams multi-GB disks into a namespace no registry
    record covers yet, for far longer than VOLUME_CREATE_GUARD, and the
    directory's own mtime does not advance while a file inside it grows. Only
    ``creating()`` stands between that transfer and the reaper."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    staged = volume(pools["pool0"], VM_HASH, "rootfs.qcow2.part")
    _age(staged, 10_000)
    _age(staged.parent, 10_000)

    with creating(VM_HASH):
        report = reconcile_storage(registry, now=NOW)

    assert staged.exists()
    assert report.marked_orphans == [] and report.parts_removed == 0


def test_evicting_a_directory_that_already_vanished_counts_nothing(pools, monkeypatch):  # noqa: F811
    """Passes can overlap (a GONE-triggered pass, the periodic one, make_room),
    so a directory can disappear between being listed and being acted on. That
    is not an error, and it is not freed space this pass may claim."""
    report = reconciler_module.ReconcileReport()

    freed = reconciler_module._evict(VM_HASH, report, dry_run=False)

    assert freed == 0
    assert report.evicted == [] and report.bytes_freed == 0


def test_budget_keeps_evicting_past_a_refused_purge(pools, registry, monkeypatch):  # noqa: F811
    """A dm-held directory's bytes never left the disk, so the budget pass
    must not spend them: doing so would stop every pass early at the same
    entry (the marker survives, the next pass recomputes the same total) and
    the pool would sit over budget forever. Younger entries are evicted to
    make up for the held one."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    monkeypatch.setattr(settings, "VOLUME_RETENTION_BUDGET", "8192")
    held = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    evictable = volume(pools["pool0"], OTHER_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=NOW - timedelta(days=2))
    mark_reclaimable(OTHER_HASH, "gone", now=NOW - timedelta(days=1))
    real_purge = reconciler_module.purge_vm_storage
    monkeypatch.setattr(
        reconciler_module,
        "purge_vm_storage",
        lambda namespace: 0 if namespace == VM_HASH else real_purge(namespace),
    )

    report = reconcile_storage(registry, now=NOW)

    assert held.exists()
    assert not evictable.exists()
    assert report.evicted == [OTHER_HASH]


def test_evict_declines_a_namespace_whose_create_started_mid_pass(pools, monkeypatch):  # noqa: F811
    """The budget pass lists a retained VM; its owner then re-creates it.
    creating() adopts the directory (clearing the marker) before the evictor
    reaches the stale listing entry, and the registry record only lands when
    the create commits, so neither the marker nor is_live protects the disks
    the create is writing. The creating() guard must."""
    disk = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    report = reconciler_module.ReconcileReport()

    with creating(VM_HASH):
        freed = reconciler_module._evict(VM_HASH, report, dry_run=False)

    assert freed == 0
    assert disk.exists()
    assert report.evicted == [] and report.bytes_freed == 0


def test_a_refused_purge_is_not_counted_as_an_eviction(pools, monkeypatch):  # noqa: F811
    """purge_vm_storage refuses a directory a device-mapper target still
    holds. make_room must not then report room it did not make."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    retained = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=NOW)
    monkeypatch.setattr(reconciler_module, "purge_vm_storage", lambda _namespace: 0)
    _fake_disk_usage(monkeypatch, 0)

    freed = make_room(get_pools()[0], needed_bytes=8192)

    assert freed == 0
    assert retained.exists()


@pytest.mark.asyncio
async def test_two_reconcile_passes_do_not_overlap(pools, registry, monkeypatch):  # noqa: F811
    """A GONE fires a pass while the periodic one may be running: without a
    lock the two threads evict the same directories and double-count."""
    order = []

    def slow_pass(_registry, **_kwargs):
        order.append("enter")
        time.sleep(0.05)
        order.append("exit")
        return reconciler_module.ReconcileReport()

    monkeypatch.setattr(reconciler_module, "reconcile_storage", slow_pass)
    app = _app(registry)

    await asyncio.gather(reconcile_now(app), reconcile_now(app))

    assert order == ["enter", "exit", "enter", "exit"]


def test_an_adopt_that_raises_does_not_leave_the_guard_up(pools, monkeypatch):  # noqa: F811
    """adopt() runs inside creating()'s try: a marker that cannot be unlinked
    must not leave the namespace exempt from every future pass."""

    def refuse(namespace):
        raise PermissionError("marker is read-only")

    monkeypatch.setattr(reconciler_module, "adopt", refuse)

    with pytest.raises(PermissionError), creating(VM_HASH):
        pass

    assert not is_creating(VM_HASH)


def test_a_directory_that_fails_does_not_abort_the_pass(pools, registry, monkeypatch, caplog):  # noqa: F811
    """One namespace whose marking raises is logged and skipped; the next one
    is still handled, like a failing item in the parts and side-dir sweeps."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    first = volume(pools["pool0"], "aaaa" * 16, "rootfs.qcow2")
    second = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(first.parent, 10_000)
    _age(second.parent, 10_000)
    real_mark = reconciler_module.mark_reclaimable

    def mark_unless_first(namespace, *args, **kwargs):
        if namespace == "aaaa" * 16:
            raise OSError("no space left on device")
        return real_mark(namespace, *args, **kwargs)

    monkeypatch.setattr(reconciler_module, "mark_reclaimable", mark_unless_first)

    report = reconcile_storage(registry, now=NOW)

    assert report.marked_orphans == [VM_HASH]
    assert read_marker(second.parent) is not None
    assert read_marker(first.parent) is None
    assert "Reconcile of aaaa" in caplog.text


@pytest.mark.asyncio
async def test_a_failing_startup_pass_does_not_stop_the_boot(pools, registry, monkeypatch, caplog):  # noqa: F811
    """reconcile_at_startup is an on_startup hook: a raise there stops the
    agent, and a full pool (the condition the pass exists to relieve) would
    become a boot loop."""

    def broken_pass(*args, **kwargs):
        raise OSError("no space left on device")

    monkeypatch.setattr(reconciler_module, "reconcile_storage", broken_pass)

    await reconcile_at_startup(_app(registry))

    assert "Startup storage reconcile failed" in caplog.text


def test_reconcile_runs_the_cache_pass(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "CACHE_BUDGET", "1024")
    stale = pools["runtime"] / "stale"
    stale.write_bytes(b"x" * 4096)

    report = reconcile_storage(registry, now=NOW)

    assert report.cache_evicted == [stale]
    assert not stale.exists()


def test_a_vm_the_cache_pass_reclaims_is_counted_in_the_report(pools, registry, monkeypatch):  # noqa: F811
    """The cache pass gives back retained volumes to free the parent images
    they pin, which is an eviction like any other: it has to reach the pass's
    own figures, or the log says the pass freed a few kilobytes of cache
    entries on a run that also deleted a VM's disks."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    monkeypatch.setattr(settings, "CACHE_BUDGET", "1024")
    _fake_disk_usage(monkeypatch, 8 * GIB)
    parent = pools["runtime"] / "parent"
    parent.write_bytes(b"x" * 4096)
    retained = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", ("parent",), now=NOW)

    report = reconcile_storage(registry, now=NOW)

    assert not retained.exists()
    assert report.cache_evicted == [parent]
    assert report.evicted == [VM_HASH]
    assert report.bytes_freed >= 8192


def test_the_cache_pass_is_skipped_when_a_live_vm_has_no_record(pools, registry, monkeypatch, caplog):  # noqa: F811
    """Cache references are read from the registry's messages alone, so a VM
    the supervisor runs but the registry does not know makes the referenced
    set incomplete. Fail closed rather than evict a running VM's runtime."""
    monkeypatch.setattr(settings, "CACHE_BUDGET", "1024")
    stale = pools["runtime"] / "stale"
    stale.write_bytes(b"x" * 4096)

    report = reconcile_storage(registry, now=NOW, live={LIVE, VM_HASH})

    assert report.cache_evicted == []
    assert stale.exists()
    assert any(record.levelname == "ERROR" and "cache pass" in record.message for record in caplog.records)


@pytest.mark.asyncio
async def test_the_cache_pass_is_skipped_when_the_supervisor_cannot_be_listed(pools, registry, monkeypatch, caplog):  # noqa: F811
    """No answer from list_vms leaves the live set as the registry alone, and
    the cache pass reads what is referenced from the registry's messages: a VM
    the registry does not know would then look like nothing at all, and its
    runtime would be evicted under it. Same doubt, same refusal as the startup
    pass and the admission hook."""
    monkeypatch.setattr(settings, "CACHE_BUDGET", "1024")
    stale = pools["runtime"] / "stale"
    stale.write_bytes(b"x" * 4096)

    report = await reconcile_now(_app(registry, _supervisor(fails=True)))

    assert report.cache_evicted == []
    assert stale.exists()
    assert any(record.levelname == "ERROR" and "unbounded" in record.message for record in caplog.records)


@pytest.mark.asyncio
async def test_the_rest_of_the_pass_still_runs_without_the_supervisor(pools, registry, monkeypatch):  # noqa: F811
    """Only the cache pass depends on the messages of every live VM; the
    namespace pass has the registry's own answer plus the create guard."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    old = volume(pools["pool0"], VM_HASH, "rootfs.qcow2")
    _age(old.parent, 10_000)

    report = await reconcile_now(_app(registry, _supervisor(fails=True)))

    assert report.marked_orphans == [VM_HASH]
    assert old.exists()


@pytest.mark.asyncio
async def test_reconcile_now_removes_the_devices_of_evicted_parents(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "CACHE_BUDGET", "1024")
    (pools["runtime"] / "stale").write_bytes(b"x" * 4096)
    removed: list[str] = []
    monkeypatch.setattr(reconciler_module, "remove_parent_device", AsyncMock(side_effect=removed.append))

    report = await reconcile_now(_app(registry))

    assert [path.name for path in report.cache_evicted] == ["stale"]
    assert removed == ["stale"]


def test_old_tmp_files_are_removed_alongside_the_parts(pools, registry):  # noqa: F811
    """get_message writes <ref>.json.tmp before renaming, create_ext4 and the
    marker writer do the same: an interrupted one leaks exactly like a .part."""
    old_tmp = pools["message"] / "abc.json.tmp"
    old_tmp.write_bytes(b"x")
    _age(old_tmp, 10_000)
    young_tmp = pools["code"] / "def.tmp"
    young_tmp.write_bytes(b"x")
    _age(young_tmp, 10)

    report = reconcile_storage(registry, now=NOW)

    assert not old_tmp.exists()
    assert young_tmp.exists()
    assert report.parts_removed == 1


@pytest.mark.asyncio
async def test_the_pass_records_the_live_set_for_the_admission_hook(pools, registry):  # noqa: F811
    await reconcile_now(_app(registry, _supervisor(VM_HASH)))

    assert cache_module.live_snapshot() == frozenset({LIVE, VM_HASH})


@pytest.mark.asyncio
async def test_a_half_known_live_set_is_never_published(pools, registry):  # noqa: F811
    """Admission evicts against this set; a set missing whatever the
    supervisor would have listed is not one it may use."""
    await reconcile_now(_app(registry, _supervisor(fails=True)))

    assert cache_module.live_snapshot() is None


@pytest.mark.asyncio
async def test_a_dry_run_never_touches_a_device(pools, registry, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "CACHE_BUDGET", "1024")
    stale = pools["runtime"] / "stale"
    stale.write_bytes(b"x" * 4096)
    removed: list[str] = []
    monkeypatch.setattr(reconciler_module, "remove_parent_device", AsyncMock(side_effect=removed.append))
    swept = AsyncMock(return_value=[])
    monkeypatch.setattr(reconciler_module, "sweep_leaked_cache_loops", swept)

    report = await reconcile_now(_app(registry), dry_run=True)

    assert [path.name for path in report.cache_evicted] == ["stale"]
    assert stale.exists()
    assert removed == []
    swept.assert_not_awaited()


def _fake_mapper(monkeypatch, tmp_path, *names: str) -> Path:
    """A /dev/mapper holding ``names``, for the pass to read."""
    mapper = tmp_path / "mapper"
    mapper.mkdir(exist_ok=True)
    for name in names:
        (mapper / name).touch()
    monkeypatch.setattr(reconciler_module, "DEVICE_MAPPER_DIRECTORY", str(mapper))
    return mapper


@pytest.mark.asyncio
async def test_the_pass_tears_down_the_devices_of_a_vm_nothing_owns(pools, registry, monkeypatch, tmp_path):  # noqa: F811
    """A create that failed before its registry commit leaves a dm snapshot
    holding the volume file. purge_vm_storage refuses such a directory, so
    without a teardown the orphan is refused on every pass, forever."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    _age(volume(pools["pool0"], VM_HASH, "rootfs.btrfs").parent, 10_000)
    _fake_mapper(monkeypatch, tmp_path, f"{VM_HASH}_rootfs", f"{LIVE}_rootfs", "control", "lost+found_1")
    torn: list[str] = []
    monkeypatch.setattr(reconciler_module, "teardown_namespace_devices", AsyncMock(side_effect=torn.append))

    await reconcile_now(_app(registry, _supervisor()))

    assert torn == [VM_HASH]


@pytest.mark.asyncio
async def test_a_create_in_flight_keeps_its_devices(pools, registry, monkeypatch, tmp_path):  # noqa: F811
    _fake_mapper(monkeypatch, tmp_path, f"{VM_HASH}_rootfs")
    torn: list[str] = []
    monkeypatch.setattr(reconciler_module, "teardown_namespace_devices", AsyncMock(side_effect=torn.append))

    with creating(VM_HASH):
        await reconcile_now(_app(registry, _supervisor()))

    assert torn == []


@pytest.mark.asyncio
async def test_a_young_directory_keeps_its_devices_without_the_in_process_guard(pools, registry, monkeypatch, tmp_path):  # noqa: F811
    """What a pass from another process sees of a create in flight: no
    creating() entry, no registry record yet, no list_vms answer, only a
    directory younger than VOLUME_CREATE_GUARD. The devices get the same
    guard the directory purge gives the directory."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    young = volume(pools["pool0"], VM_HASH, "rootfs.btrfs").parent
    _fake_mapper(monkeypatch, tmp_path, f"{VM_HASH}_rootfs")
    torn: list[str] = []
    monkeypatch.setattr(reconciler_module, "teardown_namespace_devices", AsyncMock(side_effect=torn.append))

    await reconcile_now(_app(registry, _supervisor()))
    assert torn == []
    assert young.exists()

    # Aged against the clock, not NOW: orphan_device_namespaces reads the
    # clock itself (reconcile_now threads no `now`), and the young case above
    # already relies on the directory's real mtime being recent.
    stamp = time.time() - 10_000
    os.utime(young, (stamp, stamp))
    await reconcile_now(_app(registry, _supervisor()))
    assert torn == [VM_HASH]


@pytest.mark.asyncio
async def test_a_marker_write_does_not_re_age_a_directory(pools, registry, monkeypatch, tmp_path):  # noqa: F811
    """Writing a marker into a directory bumps that directory's mtime, so a
    VM retired minutes ago read as a create in flight and kept its
    device-mapper devices for a whole VOLUME_CREATE_GUARD, which is the one
    thing that stops its volumes being reclaimed. A directory carrying a
    marker is not one a create is building, whatever its mtime says: a
    create adopts the namespace, which clears the marker, first."""
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    old = volume(pools["pool0"], VM_HASH, "rootfs.btrfs")
    stamp = time.time() - 10_000
    os.utime(old.parent, (stamp, stamp))
    _fake_mapper(monkeypatch, tmp_path, f"{VM_HASH}_rootfs")
    torn: list[str] = []
    monkeypatch.setattr(reconciler_module, "teardown_namespace_devices", AsyncMock(side_effect=torn.append))

    mark_reclaimable(VM_HASH, "gone", now=NOW)
    assert old.parent.stat().st_mtime > stamp  # the marker moved the directory

    await reconcile_now(_app(registry, _supervisor()))

    assert torn == [VM_HASH]


@pytest.mark.asyncio
async def test_no_device_is_torn_down_when_the_supervisor_cannot_be_listed(pools, registry, monkeypatch, tmp_path):  # noqa: F811
    """A VM the supervisor would have listed is live; removing its dm device
    takes its disk with it."""
    _fake_mapper(monkeypatch, tmp_path, f"{VM_HASH}_rootfs")
    torn: list[str] = []
    monkeypatch.setattr(reconciler_module, "teardown_namespace_devices", AsyncMock(side_effect=torn.append))

    await reconcile_now(_app(registry, _supervisor(fails=True)))
    await reconcile_at_startup(_app(registry, _supervisor(fails=True)))

    assert torn == []


@pytest.mark.asyncio
async def test_a_dry_run_tears_down_no_device(pools, registry, monkeypatch, tmp_path):  # noqa: F811
    _fake_mapper(monkeypatch, tmp_path, f"{VM_HASH}_rootfs")
    torn: list[str] = []
    monkeypatch.setattr(reconciler_module, "teardown_namespace_devices", AsyncMock(side_effect=torn.append))

    await reconcile_now(_app(registry, _supervisor()), dry_run=True)

    assert torn == []


@pytest.mark.asyncio
async def test_a_failing_device_teardown_does_not_stop_the_pass(pools, registry, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "reap")
    old = volume(pools["pool0"], OTHER_HASH, "rootfs.qcow2")
    _age(old.parent, 10_000)
    _fake_mapper(monkeypatch, tmp_path, f"{VM_HASH}_rootfs")
    monkeypatch.setattr(
        reconciler_module, "teardown_namespace_devices", AsyncMock(side_effect=RuntimeError("device busy"))
    )

    report = await reconcile_now(_app(registry, _supervisor()))

    assert report.marked_orphans == [OTHER_HASH]
    assert old.exists()


def test_make_room_never_evicts_a_directory_a_create_is_using(pools, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "VOLUME_RETENTION", "keep")
    retained = volume(pools["pool0"], VM_HASH, "rootfs.qcow2", size=8192)
    mark_reclaimable(VM_HASH, "gone", now=NOW - timedelta(days=2))
    monkeypatch.setattr(reconciler_module, "_creating", {VM_HASH: reconciler_module._CreateState(creates=1)})
    _fake_disk_usage(monkeypatch, 0)

    freed = make_room(get_pools()[0], needed_bytes=8192)

    assert freed == 0
    assert retained.exists()
