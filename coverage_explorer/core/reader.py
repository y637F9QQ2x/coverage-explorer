"""Bounds-checked byte reader used by the binary parsers."""

from __future__ import annotations

from .errors import LimitError, ParseError

__all__ = ["ByteReader"]


class ByteReader:
    """Sequential little-endian reader over an immutable copy of ``data``.

    Every read is bounds-checked: running past the end, negative sizes and
    overlong lines raise :class:`ParseError` (or :class:`LimitError`), never
    ``IndexError`` or ``struct.error``.
    """

    __slots__ = ("_data", "_pos")

    def __init__(self, data: bytes | bytearray | memoryview) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"expected a bytes-like object, got {type(data).__name__}")
        # bytes(bytes) returns the same object; anything mutable is copied so the
        # input cannot change while it is being parsed.
        self._data = bytes(data)
        self._pos = 0

    @property
    def data(self) -> bytes:
        return self._data

    @property
    def pos(self) -> int:
        return self._pos

    @property
    def size(self) -> int:
        return len(self._data)

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def at_end(self) -> bool:
        return self._pos >= len(self._data)

    def seek(self, pos: int) -> None:
        if not isinstance(pos, int) or not 0 <= pos <= len(self._data):
            raise ParseError(f"position {pos!r} is outside the {len(self._data)}-byte input")
        self._pos = pos

    def _check(self, count: int) -> None:
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ParseError(f"invalid read size {count!r}", offset=self._pos)
        if count > len(self._data) - self._pos:
            raise ParseError(
                f"input truncated: {count} bytes needed, {len(self._data) - self._pos} available",
                offset=self._pos,
            )

    def skip(self, count: int) -> None:
        self._check(count)
        self._pos += count

    def peek(self, count: int) -> bytes:
        """Up to ``count`` bytes at the current position (fewer at the end)."""
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ParseError(f"invalid peek size {count!r}", offset=self._pos)
        return self._data[self._pos : self._pos + count]

    def startswith(self, prefix: bytes) -> bool:
        return self._data.startswith(prefix, self._pos)

    def read(self, count: int) -> bytes:
        """Exactly ``count`` bytes."""
        self._check(count)
        start = self._pos
        self._pos += count
        return self._data[start : self._pos]

    def view(self, count: int) -> memoryview:
        """Exactly ``count`` bytes as a zero-copy view."""
        self._check(count)
        start = self._pos
        self._pos += count
        return memoryview(self._data)[start : self._pos]

    def _uint(self, size: int) -> int:
        return int.from_bytes(self.read(size), "little")

    def u8(self) -> int:
        return self._uint(1)

    def u16(self) -> int:
        return self._uint(2)

    def u32(self) -> int:
        return self._uint(4)

    def u64(self) -> int:
        return self._uint(8)

    def read_line(self, max_length: int) -> bytes | None:
        """The bytes up to the next line feed, or ``None`` at the end of the input.

        The line feed is consumed and a carriage return before it is dropped.  A
        final line without a terminator is returned as is.  A line longer than
        ``max_length`` bytes raises :class:`LimitError` without scanning past the
        limit.
        """
        if not isinstance(max_length, int) or isinstance(max_length, bool) or max_length < 0:
            raise ParseError(f"invalid line length limit {max_length!r}", offset=self._pos)
        data = self._data
        start = self._pos
        if start >= len(data):
            return None
        window_end = start + max_length + 2  # room for CR LF after a maximal line
        newline = data.find(b"\n", start, window_end)
        if newline < 0:
            if window_end < len(data):
                raise LimitError(f"line longer than {max_length} bytes", offset=start)
            line = data[start:]
            self._pos = len(data)
        else:
            line = data[start:newline]
            self._pos = newline + 1
        if line.endswith(b"\r"):
            line = line[:-1]
        if len(line) > max_length:
            raise LimitError(f"line longer than {max_length} bytes", offset=start)
        return line
