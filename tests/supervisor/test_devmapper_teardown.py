"""remove_devmapper: the inverse of create_devmapper for one volume."""

from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aleph_message.models.execution.volume import PersistentVolume
from reclaim_fixtures import OTHER_HASH, VM_HASH, pools, volume  # noqa: F401

import aleph.vm.storage as storage_module
from aleph.vm.agent.vm.retire import teardown_namespace_devices, teardown_vm_devices
from aleph.vm.storage import (
    DEVICE_MAPPER_DIRECTORY,
    create_devmapper,
    detach_loop_devices,
    remove_devmapper,
)
from aleph.vm.supervisor_interface.errors import VmSetupError

real_glob = Path.glob


@pytest.fixture
def commands(mocker):
    """Record every subprocess call; losetup -j answers with two loop devices."""
    calls: list[list[str]] = []

    async def fake_run(command, check=True, stdin_input=None):
        calls.append([str(c) for c in command])
        if command[:2] == ["losetup", "-j"]:
            return b"/dev/loop7: []: (/some/file)\n/dev/loop9: []: (/some/file)\n"
        return b""

    mocker.patch.object(storage_module, "run_in_subprocess", side_effect=fake_run)
    return calls


def _present_devices(monkeypatch, present: set[Path], siblings: list[Path]) -> None:
    """Pretend ``present`` are the live /dev/mapper block devices."""
    real_is_block_device = Path.is_block_device
    monkeypatch.setattr(Path, "is_block_device", lambda self: self in present or real_is_block_device(self))
    monkeypatch.setattr(
        Path,
        "glob",
        lambda self, pattern: iter(siblings) if str(self) == "/dev/mapper" else real_glob(self, pattern),
    )


@pytest.mark.asyncio
async def test_detach_loop_devices_detaches_every_loop_of_the_file(commands):
    detached = await detach_loop_devices(Path("/some/file"))

    assert detached == ["/dev/loop7", "/dev/loop9"]
    assert ["losetup", "-d", "/dev/loop7"] in commands
    assert ["losetup", "-d", "/dev/loop9"] in commands


@pytest.mark.asyncio
async def test_remove_devmapper_tears_down_in_order(pools, commands, monkeypatch, tmp_path):  # noqa: F811
    backing = volume(pools["pool0"], VM_HASH, "data.btrfs")
    mapped = Path("/dev/mapper") / f"{VM_HASH}_data"
    base = Path("/dev/mapper") / f"{VM_HASH}_base"
    _present_devices(monkeypatch, {mapped, base}, [])
    mount_root = tmp_path / "mnt"
    (mount_root / f"{VM_HASH}_data").mkdir(parents=True)
    monkeypatch.setattr(storage_module, "MOUNT_ROOT", mount_root)

    await remove_devmapper(VM_HASH, "data")

    dm_removes = [c for c in commands if c[:2] == ["dmsetup", "remove"]]
    assert dm_removes == [
        ["dmsetup", "remove", "--retry", f"{VM_HASH}_data"],
        ["dmsetup", "remove", "--retry", f"{VM_HASH}_base"],
    ]
    assert ["losetup", "-j", str(backing)] in commands
    assert not (mount_root / f"{VM_HASH}_data").exists()


@pytest.mark.asyncio
async def test_remove_devmapper_keeps_base_while_a_sibling_snapshot_exists(pools, commands, monkeypatch):  # noqa: F811
    volume(pools["pool0"], VM_HASH, "data.btrfs")
    mapped = Path("/dev/mapper") / f"{VM_HASH}_data"
    sibling = Path("/dev/mapper") / f"{VM_HASH}_other"
    base = Path("/dev/mapper") / f"{VM_HASH}_base"
    _present_devices(monkeypatch, {mapped, sibling, base}, [sibling])

    await remove_devmapper(VM_HASH, "data")

    dm_removes = [c for c in commands if c[:2] == ["dmsetup", "remove"]]
    assert dm_removes == [["dmsetup", "remove", "--retry", f"{VM_HASH}_data"]]


@pytest.mark.asyncio
async def test_remove_devmapper_never_touches_the_shared_parent_device(pools, commands, monkeypatch):  # noqa: F811
    """The parent image's dm device is shared across VMs: only the cache
    eviction pass may remove it."""
    volume(pools["pool0"], VM_HASH, "data.btrfs")
    mapped = Path("/dev/mapper") / f"{VM_HASH}_data"
    parent = Path("/dev/mapper") / "parent-image-ref"
    _present_devices(monkeypatch, {mapped, parent}, [])

    await remove_devmapper(VM_HASH, "data")

    assert ["dmsetup", "remove", "--retry", "parent-image-ref"] not in commands


@pytest.mark.asyncio
async def test_remove_devmapper_runs_nothing_without_a_device_or_a_file(pools, commands):  # noqa: F811
    await remove_devmapper(VM_HASH, "data")

    assert commands == []


@pytest.mark.asyncio
async def test_remove_devmapper_detaches_a_stale_loop_without_a_dm_device(pools, commands):  # noqa: F811
    """A create interrupted between the losetup and the dmsetup create leaves
    a loop device on the volume file and no dm target above it."""
    backing = volume(pools["pool0"], VM_HASH, "data.btrfs")

    await remove_devmapper(VM_HASH, "data")

    assert commands == [
        ["losetup", "-j", str(backing)],
        ["losetup", "-d", "/dev/loop7"],
        ["losetup", "-d", "/dev/loop9"],
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("volume_name", ["data.1", "my data"])
async def test_remove_devmapper_tears_down_an_awkward_but_valid_name(
    pools,  # noqa: F811
    commands,
    monkeypatch,
    volume_name,
):
    """dmsetup only rejects "/", "." and ".."; a volume named "data.1" or
    "my data" creates fine, so it has to tear down fine too."""
    backing = volume(pools["pool0"], VM_HASH, f"{volume_name}.btrfs")  # noqa: F811
    mapped = Path("/dev/mapper") / f"{VM_HASH}_{volume_name}"
    _present_devices(monkeypatch, {mapped}, [])

    await remove_devmapper(VM_HASH, volume_name)

    assert ["dmsetup", "remove", "--retry", f"{VM_HASH}_{volume_name}"] in commands
    assert ["losetup", "-j", str(backing)] in commands


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "namespace, volume_name",
    [
        ("../../etc", "data"),  # not an item hash
        (VM_HASH, "a/b"),  # dmsetup rejects "/"
        (VM_HASH, "."),
        (VM_HASH, ".."),
        (VM_HASH, ""),
        (VM_HASH, "d" * 128),  # over the 127 byte device-mapper name limit
    ],
)
async def test_remove_devmapper_refuses_a_name_dmsetup_could_not_have_created(
    commands, monkeypatch, namespace, volume_name
):
    """A name that could never have been created is never composed into a
    dmsetup argument."""
    _present_devices(monkeypatch, set(), [])

    await remove_devmapper(namespace, volume_name)

    assert commands == []


@pytest.mark.asyncio
async def test_remove_devmapper_unmounts_a_leftover_resize_mount_first(pools, mocker, monkeypatch, tmp_path):  # noqa: F811
    """An agent that died between the resize mount and its umount leaves the
    snapshot mounted; dmsetup remove would then fail busy on every attempt."""
    volume(pools["pool0"], VM_HASH, "data.btrfs")
    mapped = Path("/dev/mapper") / f"{VM_HASH}_data"
    _present_devices(monkeypatch, {mapped}, [])
    mount_root = tmp_path / "mnt"
    mount_path = mount_root / f"{VM_HASH}_data"
    mount_path.mkdir(parents=True)
    monkeypatch.setattr(storage_module, "MOUNT_ROOT", mount_root)
    mounted = {mount_path}
    monkeypatch.setattr(Path, "is_mount", lambda self: self in mounted)
    calls: list[list[str]] = []

    async def fake_run(command, check=True, stdin_input=None):
        calls.append([str(c) for c in command])
        if command[0] == "umount":
            mounted.discard(Path(command[1]))
        return b""

    mocker.patch.object(storage_module, "run_in_subprocess", side_effect=fake_run)

    await remove_devmapper(VM_HASH, "data")

    assert calls[:2] == [["umount", str(mount_path)], ["dmsetup", "remove", "--retry", f"{VM_HASH}_data"]]
    assert not mount_path.exists()


@pytest.mark.asyncio
async def test_remove_devmapper_does_not_unmount_what_is_not_mounted(pools, commands, monkeypatch, tmp_path):  # noqa: F811
    volume(pools["pool0"], VM_HASH, "data.btrfs")
    mapped = Path("/dev/mapper") / f"{VM_HASH}_data"
    _present_devices(monkeypatch, {mapped}, [])
    monkeypatch.setattr(storage_module, "MOUNT_ROOT", tmp_path / "mnt")

    await remove_devmapper(VM_HASH, "data")

    assert not any(c[0] == "umount" for c in commands)


@pytest.fixture
def live_mapper(mocker, monkeypatch):
    """A /dev/mapper whose contents `dmsetup remove` actually changes.

    The teardown decides what to remove from what is there and
    ``remove_devmapper`` decides whether the base device may go from what is
    left, so a static listing would not exercise either.
    """
    present: set[str] = set()
    commands: list[list[str]] = []
    mapper = Path(DEVICE_MAPPER_DIRECTORY)

    async def fake_run(command, check=True, stdin_input=None):
        command = [str(argument) for argument in command]
        commands.append(command)
        if command[:3] == ["dmsetup", "remove", "--retry"]:
            present.discard(command[3])
        return b""

    real_is_block_device = Path.is_block_device
    monkeypatch.setattr(storage_module, "run_in_subprocess", fake_run)
    monkeypatch.setattr(
        Path,
        "is_block_device",
        lambda self: self.name in present if self.parent == mapper else real_is_block_device(self),
    )
    monkeypatch.setattr(
        Path,
        "glob",
        lambda self, pattern: (
            iter([mapper / name for name in sorted(present) if fnmatch(name, pattern)])
            if self == mapper
            else real_glob(self, pattern)
        ),
    )
    return {"present": present, "commands": commands}


@pytest.mark.asyncio
async def test_teardown_namespace_devices_removes_every_snapshot_then_the_base(pools, live_mapper):  # noqa: F811
    """The record-less inverse: a create that failed before its registry
    commit leaves these behind and no message names the volumes any more."""
    volume(pools["pool0"], VM_HASH, "rootfs.btrfs")
    volume(pools["pool0"], VM_HASH, "data.btrfs")
    live_mapper["present"].update({f"{VM_HASH}_rootfs", f"{VM_HASH}_data", f"{VM_HASH}_base"})

    await teardown_namespace_devices(VM_HASH)

    removed = [command[3] for command in live_mapper["commands"] if command[:2] == ["dmsetup", "remove"]]
    assert removed == [f"{VM_HASH}_data", f"{VM_HASH}_rootfs", f"{VM_HASH}_base"]
    assert live_mapper["present"] == set()


@pytest.mark.asyncio
async def test_teardown_namespace_devices_never_touches_another_vm(pools, live_mapper):  # noqa: F811
    live_mapper["present"].update({f"{VM_HASH}_rootfs", f"{OTHER_HASH}_rootfs", f"{OTHER_HASH}_base"})

    await teardown_namespace_devices(VM_HASH)

    assert live_mapper["present"] == {f"{OTHER_HASH}_rootfs", f"{OTHER_HASH}_base"}


@pytest.mark.asyncio
async def test_teardown_namespace_devices_refuses_an_implausible_namespace(live_mapper):
    with pytest.raises(ValueError):
        await teardown_namespace_devices("../../etc")

    assert live_mapper["commands"] == []


@pytest.mark.asyncio
async def test_a_failing_snapshot_removal_does_not_stop_the_others(pools, live_mapper, mocker):  # noqa: F811
    """Best effort, one volume at a time: a dm target that refuses to go must
    not strand the volumes that would have."""
    live_mapper["present"].update({f"{VM_HASH}_data", f"{VM_HASH}_rootfs"})
    calls: list[str] = []

    async def refuse_one(namespace, volume_name):
        calls.append(volume_name)
        if volume_name == "data":
            msg = "device busy"
            raise RuntimeError(msg)

    mocker.patch("aleph.vm.agent.vm.retire.remove_devmapper", side_effect=refuse_one)

    await teardown_namespace_devices(VM_HASH)

    assert calls == ["data", "rootfs"]


@pytest.mark.asyncio
async def test_teardown_namespace_devices_removes_a_lone_base(pools, live_mapper):  # noqa: F811
    """create_devmapper builds the base before the snapshot on top of it, so a
    create that died between the two leaves a base holding the parent image,
    and with it the runtime cache entry, for good."""
    live_mapper["present"].add(f"{VM_HASH}_base")

    await teardown_namespace_devices(VM_HASH)

    assert live_mapper["commands"] == [["dmsetup", "remove", "--retry", f"{VM_HASH}_base"]]
    assert live_mapper["present"] == set()


@pytest.mark.asyncio
async def test_a_base_is_kept_while_a_snapshot_of_its_vm_survives(pools, live_mapper, mocker):  # noqa: F811
    """A snapshot whose removal failed still needs its base."""
    live_mapper["present"].update({f"{VM_HASH}_data", f"{VM_HASH}_base"})
    mocker.patch("aleph.vm.agent.vm.retire.remove_devmapper", side_effect=AsyncMock())

    await teardown_namespace_devices(VM_HASH)

    assert live_mapper["present"] == {f"{VM_HASH}_data", f"{VM_HASH}_base"}


@pytest.mark.asyncio
async def test_teardown_vm_devices_without_a_record_never_raises(live_mapper, caplog):
    """The record-less branch runs from retire_vm, which must still drop the
    records and the storage when the teardown cannot even start."""
    with caplog.at_level("ERROR"):
        await teardown_vm_devices("../../etc", None)

    assert live_mapper["commands"] == []
    assert "Device teardown" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "volume_name",
    [
        "base",  # the name of this VM's own base device
        "d" * 63,  # one byte over the device-mapper name limit once prefixed
    ],
)
async def test_create_devmapper_refuses_a_name_before_building_anything(commands, mocker, volume_name):
    """Such a name can only fail once the volume file exists and its loop
    device is attached, which nothing detaches afterwards."""
    base_path = mocker.patch.object(storage_module, "get_rootfs_base_path", new=AsyncMock())
    persistent = MagicMock()
    persistent.__class__ = PersistentVolume
    persistent.name = volume_name

    with pytest.raises(VmSetupError):
        await create_devmapper(persistent, VM_HASH)

    assert commands == []
    base_path.assert_not_awaited()
