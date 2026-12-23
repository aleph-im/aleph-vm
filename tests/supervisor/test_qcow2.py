"""QCOW2 header checks: images that make QEMU open other files are refused."""

import struct
from pathlib import Path

import pytest

from aleph.vm.qcow2 import (
    UnsafeDiskImageError,
    image_format,
    read_qcow2_header,
    reject_external_references,
    require_overlay_of,
    require_standalone_qcow2,
)

EXTERNAL_DATA_FILE = 1 << 2


def qcow2_header(*, version: int = 3, backing_offset: int = 0, backing_size: int = 0, incompatible: int = 0) -> bytes:
    raw = struct.pack(">4sIQI", b"QFI\xfb", version, backing_offset, backing_size).ljust(72, b"\0")
    if version >= 3:
        raw += struct.pack(">Q", incompatible)
    return raw.ljust(104, b"\0")


def _image(tmp_path: Path, content: bytes) -> Path:
    path = tmp_path / "image.qcow2"
    path.write_bytes(content)
    return path


def test_standalone_image_is_accepted(tmp_path):
    image = _image(tmp_path, qcow2_header())
    header = read_qcow2_header(image)
    assert header is not None
    assert not header.has_backing_file
    assert not header.has_external_data_file
    require_standalone_qcow2(image)


def test_version_2_image_is_accepted(tmp_path):
    require_standalone_qcow2(_image(tmp_path, qcow2_header(version=2)))


@pytest.mark.parametrize(
    "fields",
    [
        {"backing_offset": 0x200, "backing_size": 11},
        {"backing_offset": 0x200},
        {"backing_size": 11},
        {"version": 2, "backing_offset": 0x200, "backing_size": 11},
    ],
)
def test_backing_file_is_refused(tmp_path, fields):
    image = _image(tmp_path, qcow2_header(**fields))
    with pytest.raises(UnsafeDiskImageError, match="backing file"):
        reject_external_references(image)
    with pytest.raises(UnsafeDiskImageError, match="backing file"):
        require_standalone_qcow2(image)


def test_external_data_file_is_refused(tmp_path):
    image = _image(tmp_path, qcow2_header(incompatible=EXTERNAL_DATA_FILE))
    with pytest.raises(UnsafeDiskImageError, match="external data file"):
        reject_external_references(image)


def test_other_incompatible_features_are_not_refused(tmp_path):
    # Dirty, compression type and extended L2 name no other file.
    image = _image(tmp_path, qcow2_header(incompatible=(1 << 0) | (1 << 3) | (1 << 4)))
    require_standalone_qcow2(image)


def test_non_qcow2_passes_the_reference_check_only(tmp_path):
    image = _image(tmp_path, b"\x00" * 512)
    assert reject_external_references(image) is None
    with pytest.raises(UnsafeDiskImageError, match="not a QCOW2"):
        require_standalone_qcow2(image)


def test_unknown_version_is_refused(tmp_path):
    image = _image(tmp_path, qcow2_header(version=4))
    with pytest.raises(UnsafeDiskImageError, match="unsupported QCOW2 version"):
        reject_external_references(image)


@pytest.mark.parametrize("length", [4, 19, 72, 79])
def test_truncated_header_is_refused(tmp_path, length):
    image = _image(tmp_path, qcow2_header()[:length])
    with pytest.raises(UnsafeDiskImageError, match="truncated"):
        reject_external_references(image)


def overlay_header(backing_file: str, *, incompatible: int = 0) -> bytes:
    """A header followed by the backing file name it points at."""
    name = backing_file.encode()
    return (
        qcow2_header(backing_offset=0x200, backing_size=len(name), incompatible=incompatible).ljust(0x200, b"\0") + name
    )


def test_backing_file_name_is_read(tmp_path):
    header = read_qcow2_header(_image(tmp_path, overlay_header("/cache/parent")))
    assert header is not None
    assert header.backing_file == "/cache/parent"


def test_backing_file_name_past_the_end_of_the_image_is_refused(tmp_path):
    image = _image(tmp_path, qcow2_header(backing_offset=0x200, backing_size=11))
    with pytest.raises(UnsafeDiskImageError, match="truncated QCOW2 backing file name"):
        read_qcow2_header(image)


def test_overlong_backing_file_name_is_refused(tmp_path):
    image = _image(tmp_path, qcow2_header(backing_offset=0x200, backing_size=1024))
    with pytest.raises(UnsafeDiskImageError, match="too long"):
        read_qcow2_header(image)


def test_image_format_comes_from_the_magic(tmp_path):
    assert image_format(_image(tmp_path, qcow2_header())) == "qcow2"
    # A VMDK descriptor: qemu-img would probe it as vmdk and open its extents.
    assert image_format(_image(tmp_path, b"# Disk DescriptorFile\nversion=1\n")) == "raw"


def test_overlay_of_its_parent_is_accepted(tmp_path):
    parent = tmp_path / "cache" / "parent"
    parent.parent.mkdir()
    parent.write_bytes(qcow2_header())
    require_overlay_of(_image(tmp_path, overlay_header(str(parent))), parent)
    # A relative name resolves against the overlay's directory, as in QEMU.
    require_overlay_of(_image(tmp_path, overlay_header("cache/parent")), parent)
    # A restored rootfs has no backing file.
    require_overlay_of(_image(tmp_path, qcow2_header()), parent)


@pytest.mark.parametrize(
    "content, reason",
    [
        (overlay_header("/etc/shadow"), "not by its parent image"),
        (overlay_header("json:{}"), "not by its parent image"),
        (qcow2_header(backing_size=11), "not by its parent image"),
        (overlay_header("/cache/parent", incompatible=EXTERNAL_DATA_FILE), "external data file"),
        (b"\x00" * 512, "not a QCOW2"),
    ],
)
def test_overlay_of_anything_else_is_refused(tmp_path, content, reason):
    with pytest.raises(UnsafeDiskImageError, match=reason):
        require_overlay_of(_image(tmp_path, content), Path("/cache/parent"))
