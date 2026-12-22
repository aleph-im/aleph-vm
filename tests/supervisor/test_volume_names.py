"""A persistent volume's name comes from the message and becomes a file name
under the VM's namespace directory: it must not resolve anywhere else."""

from collections.abc import Iterator
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aleph_message.models.execution.volume import PersistentVolume, VolumePersistence

from aleph.vm import storage
from aleph.vm import storage_pools as storage_pools_module
from aleph.vm.agent.vm import downloader
from aleph.vm.conf import settings
from aleph.vm.storage import checked_volume_name, create_volume_file, get_volume_path
from aleph.vm.storage_pools import (
    MediaClass,
    StoragePool,
    find_existing_volume,
    reset_pools,
    volume_path_for,
)
from aleph.vm.supervisor_interface.errors import VmSetupError

VM_HASH = "cafe" * 16
VICTIM_HASH = "beef" * 16


@pytest.fixture
def pool(tmp_path, monkeypatch) -> Iterator[Path]:
    path = tmp_path / "volumes" / "persistent"
    path.mkdir(parents=True)
    monkeypatch.setattr(settings, "PERSISTENT_VOLUMES_DIR", path)
    monkeypatch.setattr(
        storage_pools_module,
        "_pools",
        [StoragePool(path=path, media_class=MediaClass.SSD, index=0)],
    )
    yield path
    reset_pools()


@pytest.fixture
def victim_volume(pool) -> Path:
    volume = pool / VICTIM_HASH / "data.ext4"
    volume.parent.mkdir()
    volume.write_bytes(b"victim")
    return volume


def _volume(name, *, parent=None):
    volume = MagicMock()
    volume.__class__ = PersistentVolume
    volume.name = name
    volume.size_mib = 1
    volume.persistence = VolumePersistence.host
    volume.parent = parent
    return volume


def _escaping_names(victim_volume: Path) -> list[str]:
    absolute = str(victim_volume.with_suffix(""))
    return [absolute, f"../{VICTIM_HASH}/data", "a/b", "..", ".", "", "x\0y"]


@pytest.mark.parametrize("name", ["data", "data.1", "my data", "..data", "unamed_volume_0"])
def test_single_component_names_are_kept(name):
    assert checked_volume_name(_volume(name)) == name


def test_a_rootfs_volume_is_always_named_rootfs():
    assert checked_volume_name(MagicMock()) == "rootfs"


@pytest.mark.asyncio
async def test_get_volume_path_refuses_names_that_leave_the_namespace(pool, victim_volume, monkeypatch):
    run = AsyncMock()
    monkeypatch.setattr(storage, "run_in_subprocess", run)
    for name in _escaping_names(victim_volume):
        with pytest.raises(VmSetupError, match="Invalid persistent volume name"):
            await get_volume_path(_volume(name), VM_HASH)
    run.assert_not_awaited()
    assert not (pool / VM_HASH).exists()
    assert victim_volume.read_bytes() == b"victim"


@pytest.mark.asyncio
async def test_parent_backed_volume_refuses_names_that_leave_the_namespace(pool, victim_volume, monkeypatch):
    run = AsyncMock()
    monkeypatch.setattr(storage, "run_in_subprocess", run)
    get_parent = AsyncMock()
    monkeypatch.setattr(storage, "get_rootfs_base_path", get_parent)
    for name in _escaping_names(victim_volume):
        volume = _volume(name, parent=MagicMock())
        with pytest.raises(VmSetupError, match="Invalid persistent volume name"):
            await get_volume_path(volume, VM_HASH)
        with pytest.raises(VmSetupError, match="Invalid persistent volume name"):
            await create_volume_file(volume, VM_HASH)
    run.assert_not_awaited()
    get_parent.assert_not_awaited()
    assert not (pool / VM_HASH).exists()


@pytest.mark.asyncio
async def test_writable_overlay_refuses_names_that_leave_the_namespace(pool, victim_volume, monkeypatch, tmp_path):
    monkeypatch.setattr(downloader.shutil, "which", lambda _: "/usr/bin/qemu-img")
    run = AsyncMock()
    monkeypatch.setattr(downloader, "run_in_subprocess", run)
    for name in _escaping_names(victim_volume):
        with pytest.raises(VmSetupError, match="Invalid persistent volume name"):
            await downloader._make_writable_volume(tmp_path / "parent.qcow2", _volume(name), VM_HASH)
    run.assert_not_awaited()


def test_pool_lookup_refuses_filenames_that_leave_the_namespace(pool, victim_volume):
    for filename in (str(victim_volume), f"../{VICTIM_HASH}/data.ext4", "a/b.ext4", "..", ".", ""):
        with pytest.raises(ValueError, match="Not a volume filename"):
            find_existing_volume(VM_HASH, filename)
        with pytest.raises(ValueError, match="Not a volume filename"):
            volume_path_for(VM_HASH, filename, size_mib=1)
    assert not (pool / VM_HASH).exists()


def test_pool_lookup_still_resolves_plain_filenames(pool):
    assert find_existing_volume(VM_HASH, "data.ext4") is None
    assert volume_path_for(VM_HASH, "data.1.ext4", size_mib=1) == pool / VM_HASH / "data.1.ext4"
