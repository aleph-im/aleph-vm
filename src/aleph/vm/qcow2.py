"""QCOW2 header checks for images the host did not produce.

A QCOW2 can name a backing file and an external data file, and QEMU opens
both along with the image. The header is read here directly, so an image is
judged before any QEMU tool opens it.
"""

import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

QCOW2_MAGIC = b"QFI\xfb"
# magic, version, backing_file_offset, backing_file_size (big-endian).
_HEADER_START = struct.Struct(">4sIQI")
# Version 3 only: the incompatible_features bitmap.
_INCOMPATIBLE_FEATURES = struct.Struct(">Q")
_INCOMPATIBLE_FEATURES_OFFSET = 72
_INCOMPAT_EXTERNAL_DATA_FILE = 1 << 2
_HEADER_READ_BYTES = _INCOMPATIBLE_FEATURES_OFFSET + _INCOMPATIBLE_FEATURES.size
# QEMU refuses a longer backing file name.
_BACKING_FILE_NAME_MAX = 1023


class UnsafeDiskImageError(Exception):
    """A disk image that must not be handed to QEMU."""


@dataclass(frozen=True)
class Qcow2Header:
    version: int
    has_backing_file: bool
    has_external_data_file: bool
    # The name as stored, None without a backing file.
    backing_file: str | None = None


def read_qcow2_header(path: Path) -> Qcow2Header | None:
    """The header fields that make QEMU open other files, or None when
    ``path`` does not start with the QCOW2 magic."""
    with open(path, "rb") as image:
        raw = image.read(_HEADER_READ_BYTES)
        if raw[: len(QCOW2_MAGIC)] != QCOW2_MAGIC:
            return None
        return _parse_header(path, raw, image)


def _parse_header(path: Path, raw: bytes, image: BinaryIO) -> Qcow2Header:
    if len(raw) < _HEADER_START.size:
        msg = f"{path.name}: truncated QCOW2 header"
        raise UnsafeDiskImageError(msg)
    _magic, version, backing_file_offset, backing_file_size = _HEADER_START.unpack_from(raw)
    if version == 2:
        incompatible_features = 0
    elif version == 3:
        if len(raw) < _HEADER_READ_BYTES:
            msg = f"{path.name}: truncated QCOW2 header"
            raise UnsafeDiskImageError(msg)
        (incompatible_features,) = _INCOMPATIBLE_FEATURES.unpack_from(raw, _INCOMPATIBLE_FEATURES_OFFSET)
    else:
        msg = f"{path.name}: unsupported QCOW2 version {version}"
        raise UnsafeDiskImageError(msg)
    backing_file = None
    if backing_file_offset != 0:
        if backing_file_size > _BACKING_FILE_NAME_MAX:
            msg = f"{path.name}: QCOW2 backing file name too long"
            raise UnsafeDiskImageError(msg)
        image.seek(backing_file_offset)
        name = image.read(backing_file_size)
        if len(name) < backing_file_size:
            msg = f"{path.name}: truncated QCOW2 backing file name"
            raise UnsafeDiskImageError(msg)
        backing_file = os.fsdecode(name)
    return Qcow2Header(
        version=version,
        has_backing_file=backing_file_offset != 0 or backing_file_size != 0,
        has_external_data_file=bool(incompatible_features & _INCOMPAT_EXTERNAL_DATA_FILE),
        backing_file=backing_file,
    )


def image_format(path: Path) -> str:
    """How to open an image the host did not produce: "qcow2" or "raw".

    Read from the magic and never probed by qemu-img, whose probe also
    recognises formats that open other files (a VMDK descriptor's extents).
    """
    return "raw" if read_qcow2_header(path) is None else "qcow2"


def reject_external_data_file(path: Path) -> Qcow2Header | None:
    """Refuse a QCOW2 that stores its data in another file."""
    header = read_qcow2_header(path)
    if header is not None and header.has_external_data_file:
        msg = f"{path.name}: QCOW2 images with an external data file are not accepted"
        raise UnsafeDiskImageError(msg)
    return header


def reject_external_references(path: Path) -> Qcow2Header | None:
    """Refuse a QCOW2 that names a backing file or an external data file.

    An image without the QCOW2 magic passes: it is only safe to use with an
    explicit format.
    """
    header = reject_external_data_file(path)
    if header is not None and header.has_backing_file:
        msg = f"{path.name}: QCOW2 images with a backing file are not accepted"
        raise UnsafeDiskImageError(msg)
    return header


def require_overlay_of(path: Path, parent: Path) -> None:
    """Refuse an overlay that is not a QCOW2 backed by ``parent`` or by
    nothing (a restored rootfs is standalone)."""
    header = reject_external_data_file(path)
    if header is None:
        msg = f"{path.name}: not a QCOW2 image"
        raise UnsafeDiskImageError(msg)
    if not header.has_backing_file:
        return
    backing_file = header.backing_file or ""
    # QEMU resolves a relative name against the overlay's directory.
    if os.path.realpath(path.parent / backing_file) != os.path.realpath(parent):
        msg = f"{path.name}: backed by {backing_file!r}, not by its parent image"
        raise UnsafeDiskImageError(msg)


def require_standalone_qcow2(path: Path) -> None:
    """Refuse anything but a QCOW2 with no backing file and no data file."""
    if reject_external_references(path) is None:
        msg = f"{path.name}: not a QCOW2 image"
        raise UnsafeDiskImageError(msg)
