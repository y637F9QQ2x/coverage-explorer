"""The few PE header fields that identify a Windows module build.

drcov logs of Windows processes carry each module's ``CheckSum`` and
``TimeDateStamp`` from its PE header.  Reading the same fields (and
``SizeOfImage``) from the analysed file lets Coverage Explorer verify a match
exactly instead of guessing from names.
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import ParseError
from .reader import ByteReader

__all__ = ["PE32_MAGIC", "PE32_PLUS_MAGIC", "PeHeader", "parse_pe_header"]

PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B
_MAX_HEADER_OFFSET = 1 << 16


@dataclass(frozen=True)
class PeHeader:
    machine: int
    timestamp: int
    checksum: int
    size_of_image: int
    image_base: int


def parse_pe_header(data: bytes | bytearray | memoryview) -> PeHeader:
    """Read the identifying fields of a PE image; raises :class:`ParseError` when ``data`` is not one."""
    reader = ByteReader(data)
    if reader.read(2) != b"MZ":
        raise ParseError("not a PE file: no MZ signature")
    reader.seek(0x3C)
    offset = reader.u32()
    if offset > _MAX_HEADER_OFFSET:
        raise ParseError(f"PE header offset {offset:#x} is implausible")
    reader.seek(offset)
    if reader.read(4) != b"PE\x00\x00":
        raise ParseError("not a PE file: no PE signature", offset=offset)
    machine = reader.u16()
    reader.skip(2)  # NumberOfSections
    timestamp = reader.u32()
    reader.skip(8)  # PointerToSymbolTable, NumberOfSymbols
    optional_size = reader.u16()
    reader.skip(2)  # Characteristics
    optional = reader.pos
    magic = reader.u16()
    if magic not in (PE32_MAGIC, PE32_PLUS_MAGIC):
        raise ParseError(f"unknown PE optional header magic {magic:#x}", offset=optional)
    if optional_size < 68:
        raise ParseError("PE optional header too small", offset=optional)
    if magic == PE32_MAGIC:
        reader.seek(optional + 28)
        image_base = reader.u32()
    else:
        reader.seek(optional + 24)
        image_base = reader.u64()
    reader.seek(optional + 56)
    size_of_image = reader.u32()
    reader.seek(optional + 64)
    checksum = reader.u32()
    return PeHeader(machine, timestamp, checksum, size_of_image, image_base)
