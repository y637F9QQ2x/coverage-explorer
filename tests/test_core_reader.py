"""ByteReader: bounds-checked reads that only ever raise ParseError."""

from __future__ import annotations

import pytest

from coverage_explorer.core.errors import LimitError, ParseError
from coverage_explorer.core.reader import ByteReader


def test_little_endian_integers_and_position():
    reader = ByteReader(bytes.fromhex("01 0201 04030201 0807060504030201"))
    assert reader.u8() == 0x01
    assert reader.u16() == 0x0102
    assert reader.u32() == 0x01020304
    assert reader.u64() == 0x0102030405060708
    assert reader.at_end() and reader.remaining == 0 and reader.pos == reader.size == 15


def test_reads_past_the_end_raise_parse_error():
    reader = ByteReader(b"\x01\x02\x03")
    with pytest.raises(ParseError, match="truncated"):
        reader.u32()
    assert reader.pos == 0  # a failed read does not move
    assert reader.read(3) == b"\x01\x02\x03"
    for method in (reader.u8, reader.u16, reader.u64):
        with pytest.raises(ParseError):
            method()
    with pytest.raises(ParseError):
        reader.skip(1)


@pytest.mark.parametrize("bad", [-1, True, 1.5, "2"])
def test_invalid_sizes_raise_parse_error(bad):
    reader = ByteReader(b"abc")
    for method in (reader.read, reader.skip, reader.view, reader.peek):
        with pytest.raises(ParseError):
            method(bad)


def test_seek_skip_peek_and_view():
    reader = ByteReader(bytearray(b"hello world"))
    reader.seek(6)
    assert reader.peek(100) == b"world" and reader.pos == 6
    assert reader.startswith(b"wor") and not reader.startswith(b"hello")
    view = reader.view(5)
    assert isinstance(view, memoryview) and bytes(view) == b"world"
    reader.seek(0)
    reader.skip(6)
    assert reader.read(0) == b"" and reader.pos == 6
    for position in (-1, 12, "1", None):
        with pytest.raises(ParseError):
            reader.seek(position)  # type: ignore[arg-type]


def test_input_is_copied_and_type_checked():
    data = bytearray(b"abcd")
    reader = ByteReader(data)
    data[0] = 0x7A
    assert reader.read(1) == b"a"
    assert ByteReader(memoryview(b"xyz")).read(3) == b"xyz"
    with pytest.raises(TypeError):
        ByteReader("text")  # type: ignore[arg-type]


def test_read_line_terminators():
    reader = ByteReader(b"one\ntwo\r\n\nlast")
    assert reader.read_line(16) == b"one"
    assert reader.read_line(16) == b"two"
    assert reader.read_line(16) == b""
    assert reader.read_line(16) == b"last"
    assert reader.read_line(16) is None
    assert ByteReader(b"").read_line(4) is None
    assert ByteReader(b"\r\n").read_line(0) == b""


def test_read_line_length_limit_is_exact():
    assert ByteReader(b"abcd\n").read_line(4) == b"abcd"
    assert ByteReader(b"abcd\r\n").read_line(4) == b"abcd"
    assert ByteReader(b"abcd").read_line(4) == b"abcd"
    for data in (b"abcde\n", b"abcde", b"abcde\r\n", b"abcdef" * 1000):
        with pytest.raises(LimitError):
            ByteReader(data).read_line(4)
    with pytest.raises(ParseError):
        ByteReader(b"x").read_line(-1)
