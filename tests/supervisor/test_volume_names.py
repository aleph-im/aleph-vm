"""A persistent volume's name comes from the message and becomes a file name
under the VM's namespace directory: it must not resolve anywhere else."""

from collections.abc import Iterator
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aleph_message.models.execution.volume import PersistentVolume, VolumePersistence

from aleph.vm import storage
from aleph.vm import storage_pools as storage_pools_module
from aleph.vm.conf import settings
from aleph.vm.storage import (
    create_volume_file,
    get_volume_path,
    sanitized_volume_name,
    volume_file_stem,
)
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
    return [absolute, f"../{VICTIM_HASH}/data", "/mnt/data", "a/b", "..", ".", "x\0y"]


@pytest.mark.parametrize(
    "name, stem",
    [
        ("data", "data"),
        ("unamed_volume_0", "unamed_volume_0"),
        ("my-data", "my-data"),
        ("data.1", "data_1"),
        ("my data", "my_data"),
        ("/mnt/data", "_mnt_data"),
        ("/var/lib/my-app.data", "_var_lib_my-app_data"),
        ("../other/data", "___other_data"),
        ("..", "__"),
        (".", "_"),
        ("a,b", "a_b"),
        ("x\0y", "x_y"),
    ],
)
def test_a_volume_name_becomes_a_single_path_component(name, stem):
    assert volume_file_stem(_volume(name)) == stem


@pytest.mark.parametrize("name", ["", None])
def test_a_volume_without_a_name_is_refused(name):
    with pytest.raises(VmSetupError, match="needs a name"):
        volume_file_stem(_volume(name))


def test_a_rootfs_volume_is_always_named_rootfs():
    assert volume_file_stem(MagicMock()) == "rootfs"


@pytest.mark.asyncio
async def test_an_ext4_volume_stays_inside_the_namespace(pool, victim_volume, monkeypatch):
    monkeypatch.setattr(storage, "create_ext4", AsyncMock())
    for name in _escaping_names(victim_volume):
        path = await get_volume_path(_volume(name), VM_HASH)
        assert path.parent == pool / VM_HASH
        assert path.name == f"{sanitized_volume_name(name)}.ext4"
    assert victim_volume.read_bytes() == b"victim"


@pytest.mark.asyncio
async def test_a_parent_backed_volume_stays_inside_the_namespace(pool, victim_volume, monkeypatch):
    monkeypatch.setattr(storage, "run_in_subprocess", AsyncMock())
    monkeypatch.setattr(storage, "chown_to_jailman", AsyncMock())
    for name in _escaping_names(victim_volume):
        path = await create_volume_file(_volume(name, parent=MagicMock()), VM_HASH)
        assert path.parent == pool / VM_HASH
        assert path.name == f"{sanitized_volume_name(name)}.btrfs"


@pytest.mark.asyncio
async def test_a_parent_backed_device_is_named_after_the_sanitized_name(pool, monkeypatch):
    """The device already exists, so create_devmapper returns its path."""
    monkeypatch.setattr(Path, "is_block_device", lambda self: True)
    device = await get_volume_path(_volume("/mnt/data.1", parent=MagicMock()), VM_HASH)
    assert device == Path("/dev/mapper") / f"{VM_HASH}__mnt_data_1"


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
