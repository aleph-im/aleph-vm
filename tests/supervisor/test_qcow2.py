"""QCOW2 header checks: images that make QEMU open other files are refused."""

import struct
from pathlib import Path

import pytest

from aleph.vm.qcow2 import (
    UnsafeDiskImageError,
    read_qcow2_header,
    reject_external_references,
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
