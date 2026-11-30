"""Reading the identifying fields of a PE header."""

from __future__ import annotations

import pytest
from samples import pe_image

from coverage_explorer.core.errors import ParseError
from coverage_explorer.core.pe import PE32_MAGIC, PeHeader, parse_pe_header


def test_pe32_plus():
    assert parse_pe_header(pe_image()) == PeHeader(0x8664, 0x5E0F1A2B, 0x1F00D, 0x10000, 0x140000000)


def test_pe32():
    header = parse_pe_header(pe_image(magic=PE32_MAGIC, image_base=0x400000, size_of_image=0x2A000))
    assert (header.image_base, header.size_of_image) == (0x400000, 0x2A000)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"ELF",
        b"MZ" + bytes(10),
        pe_image(lfanew=0x20000),
        pe_image()[:0x90],
        pe_image().replace(b"PE\x00\x00", b"PX\x00\x00"),
        pe_image(magic=0x107),
        pe_image(optional_size=10),
    ],
)
def test_invalid_headers_raise_parse_error(data):
    with pytest.raises(ParseError):
        parse_pe_header(data)


def test_bytearray_and_memoryview_inputs():
    image = pe_image()
    assert parse_pe_header(bytearray(image)) == parse_pe_header(memoryview(image)) == parse_pe_header(image)
