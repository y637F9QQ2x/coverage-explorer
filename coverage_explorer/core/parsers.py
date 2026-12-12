"""Readers and writers for coverage files.

drcov
    The log written by DynamoRIO's drcov client and by other tools that write
    the same format (Lighthouse's Frida and Pin tools, QEMU's drcov plugin,
    ...).  Header versions 2 and 3, module table versions 1 to 5 and both
    binary and text basic-block tables are read.  A binary entry is
    DynamoRIO's ``bb_entry_t`` record: ``uint32 start``, ``uint16 size``,
    ``uint16 mod_id``, little-endian, 8 bytes.  A 12-byte variant (``uint32 mod_id``,
    ``uint32 start``, ``uint16 size``, ``uint16`` zero padding) is recognised
    when the table length is exactly 12 bytes per declared entry and every
    padding field is zero.

    In header version 2 an entry's ``start`` is relative to the base of the
    whole module; in version 3 it is relative to the start of the module
    segment named by ``mod_id``.  The segments of one module (module table
    version 3 and later, linked by ``containing_id``) are folded into a single
    :class:`~.models.Module`, and every block offset is converted to be
    relative to that module's base.

module+offset
    Lighthouse's text format: one ``module+hex_offset`` record per line; lines
    starting with ``#`` or ``;`` are comments.

address list
    Absolute hexadecimal addresses separated by whitespace or commas; ``#`` or
    ``;`` start a comment that runs to the end of the line.  WinDbg's
    ``00007ff6`12345678`` spelling and a trailing ``:`` (``401000:`` as
    objdump prints it) are accepted.  A file in which *every* line that holds
    coverage is ``address, size`` - two numbers separated by a comma, the
    second at most :data:`MAX_LISTED_SIZE` and written with fewer digits than
    the address - is a list of sized records; the size is decimal unless
    written with ``0x``.  In every other file each number is an address, so
    a list of plain addresses is never misread as sizes.

Every parser accepts untrusted input: sizes and counts are capped by
:class:`ParseLimits`, numbers are matched by strict patterns before
conversion, and every failure is a :class:`~.errors.ParseError`.
"""

from __future__ import annotations

import codecs
import re
import struct
from dataclasses import dataclass, fields
from typing import Callable, Iterable, Iterator

from .errors import LimitError, ParseError, check_cancelled
from .models import (
    FORMAT_ADDRESS_LIST,
    FORMAT_DRCOV,
    FORMAT_MODULE_OFFSET,
    FORMATS,
    MAX_U32,
    MAX_U64,
    Block,
    CoverageData,
    Module,
    is_uint,
    module_basename,
)
from .reader import ByteReader

__all__ = [
    "DEFAULT_LIMITS",
    "DRCOV_ENTRY",
    "DRCOV_VERSIONS",
    "LAYOUT_STANDARD",
    "LAYOUT_WIDE",
    "MAX_LISTED_SIZE",
    "MODULE_TABLE_VERSIONS",
    "ParseLimits",
    "UNKNOWN_MODULE_ID",
    "WIDE_DRCOV_ENTRY",
    "decode_text",
    "detect_format",
    "parse_address_list",
    "parse_coverage",
    "parse_drcov",
    "parse_module_offset_text",
    "write_address_list",
    "write_drcov",
    "write_module_offset_text",
]


@dataclass(frozen=True)
class ParseLimits:
    """Hard caps applied while parsing untrusted input."""

    max_input_size: int = 1 << 30
    max_modules: int = 1 << 16
    max_blocks: int = 1 << 24
    max_line_length: int = 1 << 16
    max_header_lines: int = 64
    max_warnings: int = 32

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            if not is_uint(value) or value < 1:
                raise ValueError(f"{item.name} must be a positive integer, got {value!r}")


DEFAULT_LIMITS = ParseLimits()

DRCOV_ENTRY = struct.Struct("<IHH")  # bb_entry_t: start, size, mod_id
WIDE_DRCOV_ENTRY = struct.Struct("<IIHH")  # mod_id, start, size, padding
LAYOUT_STANDARD = "standard"
LAYOUT_WIDE = "wide"
UNKNOWN_MODULE_ID = 0xFFFF  # drcov's mod_id for code outside every module
DRCOV_VERSIONS = (2, 3)
MODULE_TABLE_VERSIONS = (1, 2, 3, 4, 5)

_HEX = re.compile(r"(?:0[xX])?([0-9a-fA-F]{1,16})")
_DEC = re.compile(r"[0-9]{1,20}")
_VERSION_LINE = re.compile(r"DRCOV VERSION:[ \t]*([0-9]{1,9})")
_FLAVOR_PREFIX = "DRCOV FLAVOR:"
_TABLE = re.compile(r"Module Table:[ \t]*version[ \t]+([0-9]{1,9})[ \t]*,[ \t]*count[ \t]+([0-9]{1,9})")
_TABLE_LEGACY = re.compile(r"Module Table:[ \t]*([0-9]{1,9})")
_BB_TABLE = re.compile(r"BB Table:[ \t]*([0-9]{1,10})(?:[ \t]+bbs)?")
_TEXT_ENTRY = re.compile(r"module\[[ \t]*([0-9]{1,10})\]:[ \t]*(?:0[xX])?([0-9a-fA-F]{1,16})[ \t]*,[ \t]*([0-9]{1,10})")
_TEXT_TABLE_HEADER = "module id, start, size:"
_NON_SPACE = re.compile(rb"\S")
_TOKEN_SEPARATORS = re.compile(r"[\s,]+")
_WINDBG_ADDRESS = re.compile(r"(?:0[xX])?([0-9a-fA-F]{1,8})`([0-9a-fA-F]{8})")
_SIZE_TOKEN = re.compile(r"0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10}")
_PAIR = re.compile(r"([^\s,]+)[ \t]*,[ \t]*([^\s,]+)")
MAX_LISTED_SIZE = 0xFFFF
"""Largest size of an ``address, size`` record (drcov's block sizes are 16-bit too)."""
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

_ID_COLUMNS = frozenset({"id", "containing_id"})
_HEX_COLUMNS = frozenset({"base", "start", "end", "entry", "offset", "preferred_base", "checksum", "timestamp"})
_V1_COLUMNS = ("id", "size", "path")
_MAX_COLUMNS = 32


# ---------------------------------------------------------------- helpers


class _Warnings:
    """Collects recoverable problems, keeping at most ``limit`` messages."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._items: list[str] = []
        self._omitted = 0

    def add(self, message: str) -> None:
        if len(self._items) < self._limit:
            self._items.append(message)
        else:
            self._omitted += 1

    def result(self) -> list[str]:
        items = list(self._items)
        if self._omitted:
            items.append(f"{self._omitted} further warnings were omitted")
        return items


_SHOWN_LINES = 5


class _Malformed:
    """Counts skipped records and keeps only the first few distinct line numbers.

    A file of junk lines must not cost memory per line: only the count grows.
    """

    __slots__ = ("count", "lines")

    def __init__(self) -> None:
        self.count = 0
        self.lines: list[int] = []

    def add(self, line: int) -> None:
        self.count += 1
        if len(self.lines) < _SHOWN_LINES and (not self.lines or self.lines[-1] != line):
            self.lines.append(line)

    def shown(self) -> str:
        return ", ".join(str(line) for line in self.lines)


def _clip(text: str, limit: int = 48) -> str:
    return text if len(text) <= limit else text[:limit] + "..."


def _parse_hex(text: str, what: str, line: int | None) -> int:
    match = _HEX.fullmatch(text)
    if match is None:
        raise ParseError(f"invalid hexadecimal {what} {_clip(text)!r}", line=line)
    return int(match.group(1), 16)


def _parse_dec(text: str, what: str, line: int | None, limit: int = MAX_U64) -> int:
    if _DEC.fullmatch(text) is None:
        raise ParseError(f"invalid decimal {what} {_clip(text)!r}", line=line)
    value = int(text)
    if value > limit:
        raise ParseError(f"{what} {value} is too large", line=line)
    return value


def _input_size(data: object) -> int:
    if isinstance(data, memoryview):
        return data.nbytes
    if isinstance(data, (bytes, bytearray)):
        return len(data)
    raise TypeError(f"expected a bytes-like object, got {type(data).__name__}")


def _check_text_input(text: object, limits: ParseLimits) -> None:
    if not isinstance(text, str):
        raise TypeError(f"expected a str, got {type(text).__name__}")
    if len(text) > limits.max_input_size:
        raise LimitError(f"input of {len(text)} characters exceeds the limit of {limits.max_input_size}")


def _iter_text_lines(text: str, max_length: int) -> Iterator[tuple[int, str]]:
    """``(line_number, line)`` pairs without terminators; overlong lines raise."""
    position = 0
    length = len(text)
    number = 0
    while position < length:
        number += 1
        window_end = position + max_length + 2  # room for CR LF after a maximal line
        end = text.find("\n", position, window_end)
        if end < 0:
            if window_end < length:
                raise LimitError(f"line longer than {max_length} characters", line=number)
            end = length
        line = text[position:end]
        if line.endswith("\r"):
            line = line[:-1]
        if len(line) > max_length:
            raise LimitError(f"line longer than {max_length} characters", line=number)
        yield number, line
        position = end + 1


_DECODE_WINDOW = 1 << 20
"""Bytes decoded per call, so that decoding a large file never holds the GIL for long."""
_SCAN_WINDOW = 1 << 20
"""Bytes searched per regular expression call for data after the text basic block table."""


def decode_text(data: bytes | bytearray | memoryview) -> str:
    """Decode a text coverage file: UTF-8 (BOM optional) or UTF-16 with a BOM.

    Undecodable bytes become U+FFFD, so decoding never fails.  The file is
    decoded in windows of :data:`_DECODE_WINDOW` bytes by an incremental
    decoder, which carries a character split by a window boundary over to
    the next window: the result equals decoding the whole file at once.
    """
    view = memoryview(data)
    if view.ndim != 1 or view.itemsize != 1 or not view.c_contiguous:
        view = memoryview(view.tobytes())
    head = bytes(view[: len(codecs.BOM_UTF8)])
    if head.startswith(codecs.BOM_UTF8):
        encoding, start = "utf-8", len(codecs.BOM_UTF8)
    elif head.startswith(codecs.BOM_UTF16_LE) or head.startswith(codecs.BOM_UTF16_BE):
        encoding, start = "utf-16", 0  # the utf-16 decoder consumes the BOM and picks the byte order
    else:
        encoding, start = "utf-8", 0
    decoder = codecs.getincrementaldecoder(encoding)("replace")
    window = _DECODE_WINDOW
    parts = [decoder.decode(view[position : position + window]) for position in range(start, len(view), window)]
    parts.append(decoder.decode(b"", final=True))
    return "".join(parts)


def _non_space_after(data: bytes, position: int) -> bool:
    """Whether ``data`` holds a non-whitespace byte at or after ``position``.

    Searched in windows of :data:`_SCAN_WINDOW` bytes; the pattern matches a
    single byte, so the windows need no overlap and the answer equals one
    search over the whole remainder.
    """
    size = len(data)
    window = _SCAN_WINDOW
    while position < size:
        end = min(position + window, size)
        if _NON_SPACE.search(data, position, end) is not None:
            return True
        position = end
    return False


# ------------------------------------------------------------------ drcov


@dataclass(frozen=True)
class _Entry:
    id: int
    containing_id: int
    base: int
    end: int
    entry: int
    checksum: int
    timestamp: int
    path: str
    line: int


class _Lines:
    __slots__ = ("_limit", "_reader", "number")

    def __init__(self, reader: ByteReader, limit: int) -> None:
        self._reader = reader
        self._limit = limit
        self.number = 0

    def next(self) -> str | None:
        raw = self._reader.read_line(self._limit)
        if raw is None:
            return None
        self.number += 1
        return raw.decode("utf-8", "replace")


class _DrcovParser:
    def __init__(
        self,
        data: bytes | bytearray | memoryview,
        limits: ParseLimits,
        strict: bool,
        cancelled: Callable[[], bool] | None = None,
    ) -> None:
        self.limits = limits
        self.strict = strict
        self.cancelled = cancelled
        self.warnings = _Warnings(limits.max_warnings)
        self.reader = ByteReader(data)
        if self.reader.startswith(codecs.BOM_UTF8):
            self.reader.skip(len(codecs.BOM_UTF8))
        self.lines = _Lines(self.reader, limits.max_line_length)

    # -- structure

    def parse(self) -> CoverageData:
        version = self._version()
        flavor, table_header = self._preamble()
        table_version, count = self._table_header(table_header)
        columns = _V1_COLUMNS if table_version == 1 else self._columns()
        entries = [self._module_entry(columns, table_version) for _ in range(count)]
        modules, targets = self._fold(entries)
        block_count = self._bb_header()
        if self.reader.startswith(b"module id"):
            raw = self._text_entries(block_count)
        else:
            raw = self._binary_entries(block_count)
        blocks = self._blocks(raw, version, modules, targets)
        return CoverageData(
            modules=modules,
            blocks=blocks,
            source_format=FORMAT_DRCOV,
            version=version,
            flavor=flavor,
            module_table_version=table_version,
            warnings=self.warnings.result(),
        )

    def _line(self, what: str) -> str:
        text = self.lines.next()
        if text is None:
            raise ParseError(f"input truncated: expected {what}", line=self.lines.number + 1)
        return text

    def _version(self) -> int:
        first = self.lines.next()
        if first is None:
            raise ParseError("empty input: not a drcov file")
        match = _VERSION_LINE.fullmatch(first.strip())
        if match is None:
            raise ParseError("not a drcov file: the first line must be 'DRCOV VERSION: <n>'", line=1)
        version = int(match.group(1))
        if version not in DRCOV_VERSIONS:
            raise ParseError(f"unsupported drcov version {version} (supported: 2 and 3)", line=1)
        return version

    def _preamble(self) -> tuple[str, str]:
        flavor = ""
        for _ in range(self.limits.max_header_lines + 1):
            stripped = self._line("the module table").strip()
            if stripped.startswith("Module Table:"):
                return flavor, stripped
            if not stripped:
                continue
            if stripped.startswith(_FLAVOR_PREFIX):
                flavor = stripped[len(_FLAVOR_PREFIX) :].strip()
            elif stripped.startswith("DRCOV "):
                self.warnings.add(f"ignored unknown header line {_clip(stripped)!r}")
            else:
                raise ParseError(
                    f"unexpected line before the module table: {_clip(stripped)!r}", line=self.lines.number
                )
        raise LimitError(f"no module table within {self.limits.max_header_lines} header lines", line=self.lines.number)

    def _table_header(self, text: str) -> tuple[int, int]:
        line = self.lines.number
        match = _TABLE.fullmatch(text)
        if match is not None:
            version, count = int(match.group(1)), int(match.group(2))
        else:
            legacy = _TABLE_LEGACY.fullmatch(text)
            if legacy is None:
                raise ParseError(f"malformed module table header {_clip(text)!r}", line=line)
            version, count = 1, int(legacy.group(1))
        if version not in MODULE_TABLE_VERSIONS:
            raise ParseError(f"unsupported module table version {version} (supported: 1 to 5)", line=line)
        if count > self.limits.max_modules:
            raise LimitError(
                f"the module table declares {count} modules; the limit is {self.limits.max_modules}", line=line
            )
        return version, count

    def _columns(self) -> tuple[str, ...]:
        text = self._line("the module table 'Columns' line").strip()
        line = self.lines.number
        if not text.startswith("Columns:"):
            raise ParseError(f"expected the module table 'Columns:' line, found {_clip(text)!r}", line=line)
        names = tuple(part.strip() for part in text[len("Columns:") :].split(","))
        if len(names) > _MAX_COLUMNS:
            raise LimitError(f"more than {_MAX_COLUMNS} module table columns", line=line)
        if any(not name for name in names):
            raise ParseError("empty module table column name", line=line)
        if len(set(names)) != len(names):
            raise ParseError("duplicate module table column name", line=line)
        if names[-1] != "path":
            raise ParseError("the last module table column must be 'path'", line=line)
        if "id" not in names or "end" not in names or ("base" not in names and "start" not in names):
            raise ParseError("the module table needs the columns id, base (or start), end and path", line=line)
        unknown = [name for name in names[:-1] if name not in _ID_COLUMNS and name not in _HEX_COLUMNS]
        if unknown:
            self.warnings.add(f"ignored module table columns: {', '.join(unknown)}")
        return names

    def _module_entry(self, columns: tuple[str, ...], table_version: int) -> _Entry:
        text = self._line("a module table entry")
        line = self.lines.number
        parts = text.split(",", len(columns) - 1)
        if len(parts) != len(columns):
            raise ParseError(f"module entry has {len(parts)} fields, expected {len(columns)}", line=line)
        values: dict[str, int] = {}
        for name, raw in zip(columns, parts, strict=True):
            value = raw.strip()
            if name in _ID_COLUMNS:
                values[name] = _parse_dec(value, f"module {name}", line, MAX_U32)
            elif name in _HEX_COLUMNS:
                values[name] = _parse_hex(value, f"module {name}", line)
            elif name == "size" and table_version == 1:
                values[name] = _parse_dec(value, "module size", line)
        module_id = values["id"]
        if table_version == 1:
            base, end = 0, values["size"]
        else:
            base = values["base"] if "base" in values else values["start"]
            end = values["end"]
            if end < base:
                raise ParseError(f"module {module_id} ends at {end:#x}, before its start {base:#x}", line=line)
        return _Entry(
            id=module_id,
            containing_id=values.get("containing_id", module_id),
            base=base,
            end=end,
            entry=values.get("entry", 0),
            checksum=values.get("checksum", 0),
            timestamp=values.get("timestamp", 0),
            path=parts[-1].strip(),
            line=line,
        )

    def _fold(self, entries: list[_Entry]) -> tuple[list[Module], dict[int, tuple[int, int]]]:
        """Merge module segments; returns the modules and ``id -> (module id, segment delta)``."""
        by_id: dict[int, _Entry] = {}
        for entry in entries:
            if entry.id in by_id:
                raise ParseError(f"duplicate module id {entry.id}", line=entry.line)
            by_id[entry.id] = entry
        root_of: dict[int, int] = {}
        inconsistent = 0
        for entry in entries:
            parent = by_id.get(entry.containing_id)
            if entry.containing_id == entry.id:
                root_of[entry.id] = entry.id
            elif parent is not None and parent.containing_id == parent.id and parent.base <= entry.base:
                root_of[entry.id] = parent.id
            else:
                root_of[entry.id] = entry.id
                inconsistent += 1
        if inconsistent:
            self.warnings.add(
                f"{inconsistent} module entries name an invalid containing module and were kept as separate modules"
            )
        ends: dict[int, int] = {}
        for entry in entries:
            root = root_of[entry.id]
            ends[root] = max(ends.get(root, entry.end), entry.end)
        modules = [
            Module(
                id=entry.id,
                name=module_basename(entry.path),
                base=entry.base,
                size=ends[entry.id] - entry.base,
                path=entry.path,
                entry=entry.entry,
                checksum=entry.checksum,
                timestamp=entry.timestamp,
            )
            for entry in entries
            if root_of[entry.id] == entry.id
        ]
        targets = {entry.id: (root_of[entry.id], entry.base - by_id[root_of[entry.id]].base) for entry in entries}
        return modules, targets

    def _bb_header(self) -> int:
        for _ in range(self.limits.max_header_lines + 1):
            stripped = self._line("the 'BB Table' header").strip()
            if not stripped:
                continue
            match = _BB_TABLE.fullmatch(stripped)
            if match is None:
                raise ParseError(f"expected the 'BB Table' header, found {_clip(stripped)!r}", line=self.lines.number)
            count = int(match.group(1))
            if count > self.limits.max_blocks:
                raise LimitError(
                    f"the basic block table declares {count} entries; the limit is {self.limits.max_blocks}",
                    line=self.lines.number,
                )
            return count
        raise LimitError(f"no 'BB Table' header within {self.limits.max_header_lines} lines", line=self.lines.number)

    # -- basic block tables

    def _problem(self, message: str, *, offset: int | None = None, line: int | None = None) -> None:
        if self.strict:
            raise ParseError(message, offset=offset, line=line)
        self.warnings.add(message)

    def _binary_entries(self, count: int) -> Iterator[tuple[int, int, int]]:
        reader = self.reader
        remaining = reader.remaining
        table = memoryview(reader.data)[reader.pos :]
        if count and remaining == WIDE_DRCOV_ENTRY.size * count and _wide_padding_is_zero(table):
            reader.skip(remaining)
            return ((mod_id, start, size) for mod_id, start, size, _ in WIDE_DRCOV_ENTRY.iter_unpack(table))
        complete = min(count, remaining // DRCOV_ENTRY.size)
        used = complete * DRCOV_ENTRY.size
        if complete < count:
            # QEMU's drcov plugin declares every translated block but writes only the executed ones.
            self._problem(
                f"basic block table truncated: {count} entries declared, {complete} present "
                "(QEMU's drcov plugin also declares blocks it does not write)",
                offset=reader.pos,
            )
        elif remaining > used:
            self._problem(
                f"{remaining - used} bytes of trailing data after the basic block table", offset=reader.pos + used
            )
        entries = reader.view(used)
        reader.skip(reader.remaining)
        return ((mod_id, start, size) for start, size, mod_id in DRCOV_ENTRY.iter_unpack(entries))

    def _text_entries(self, count: int) -> Iterator[tuple[int, int, int]]:
        header = self._line("the text basic block table header").strip()
        if header != _TEXT_TABLE_HEADER:
            self.warnings.add(f"unexpected text basic block table header {_clip(header)!r}")
        return self._text_entry_lines(count)

    def _text_entry_lines(self, count: int) -> Iterator[tuple[int, int, int]]:
        malformed = 0
        for index in range(count):
            text = self.lines.next()
            if text is None:
                self._problem(
                    f"text basic block table truncated: {count} entries declared, {index} present",
                    line=self.lines.number + 1,
                )
                break
            stripped = text.strip()
            match = _TEXT_ENTRY.fullmatch(stripped)
            if match is not None:
                mod_id, start, size = int(match.group(1)), int(match.group(2), 16), int(match.group(3))
                if mod_id <= MAX_U32 and size <= MAX_U32:
                    yield mod_id, start, size
                    continue
            if self.strict:
                raise ParseError(f"malformed text basic block entry {_clip(stripped)!r}", line=self.lines.number)
            malformed += 1
        if malformed:
            self.warnings.add(f"skipped {malformed} malformed text basic block entries")
        reader = self.reader
        if _non_space_after(reader.data, reader.pos):
            self._problem("trailing data after the text basic block table", offset=reader.pos)
        reader.skip(reader.remaining)

    def _blocks(
        self,
        entries: Iterable[tuple[int, int, int]],
        version: int,
        modules: list[Module],
        targets: dict[int, tuple[int, int]],
    ) -> list[Block]:
        sizes = {module.id: module.size for module in modules}
        segment_relative = version == 3
        blocks: list[Block] = []
        append = blocks.append
        unknown = outside = overflow = 0
        cancelled = self.cancelled
        for count, (mod_id, start, size) in enumerate(entries):
            check_cancelled(cancelled, count, "reading the coverage records")
            target = targets.get(mod_id)
            if target is None:
                unknown += 1
                continue
            module_id, delta = target
            offset = start + delta if segment_relative else start
            if offset > MAX_U64:
                overflow += 1
                continue
            if offset >= sizes[module_id]:
                outside += 1
            append(Block(module_id, offset, size))
        if unknown:
            self.warnings.add(
                f"skipped {unknown} basic blocks of unknown modules "
                f"(drcov uses id {UNKNOWN_MODULE_ID} for code outside every module)"
            )
        if overflow:
            self.warnings.add(f"skipped {overflow} basic blocks whose offset overflows 64 bits")
        if outside:
            self.warnings.add(f"{outside} basic blocks start beyond the end of their module")
        return blocks


def _wide_padding_is_zero(table: memoryview) -> bool:
    return all(padding == 0 for _, _, _, padding in WIDE_DRCOV_ENTRY.iter_unpack(table))


def parse_drcov(
    data: bytes | bytearray | memoryview,
    *,
    limits: ParseLimits = DEFAULT_LIMITS,
    strict: bool = False,
    cancelled: Callable[[], bool] | None = None,
) -> CoverageData:
    """Parse a drcov log.

    With ``strict=False`` (the default) a truncated or over-long basic block
    table and malformed text-table entries are reported in
    :attr:`CoverageData.warnings` and the readable part is returned; with
    ``strict=True`` they raise :class:`ParseError`.  Structural damage before
    the basic block table always raises.  ``cancelled`` is asked while the
    records are read (see :func:`~.errors.check_cancelled`).
    """
    size = _input_size(data)
    if size > limits.max_input_size:
        raise LimitError(f"input of {size} bytes exceeds the limit of {limits.max_input_size} bytes")
    return _DrcovParser(data, limits, strict, cancelled).parse()


def _columns_for(table_version: int, windows: bool) -> list[str]:
    if table_version == 2:
        columns = ["id", "base", "end", "entry"]
    else:
        columns = ["id", "containing_id", "start", "end", "entry"]
        if table_version >= 4:
            columns.append("offset")
        if table_version >= 5:
            columns.append("preferred_base")
    if windows:
        columns += ["checksum", "timestamp"]
    return columns + ["path"]


def _check_line_text(value: str, what: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{what} must be a str")
    if _CONTROL.search(value) or value != value.strip():
        raise ValueError(f"{what} {value!r} contains control characters or surrounding whitespace")
    return value


def _module_line(module: Module, table_version: int, windows: bool) -> str:
    if module.end > MAX_U64:
        raise ValueError(f"module {module.id} ends past the last 64-bit address")
    fields_out = [f"{module.id:3d}"]
    if table_version >= 3:
        fields_out.append(f"{module.id:3d}")
    fields_out += [f"0x{module.base:016x}", f"0x{module.end:016x}", f"0x{module.entry:016x}"]
    if table_version >= 4:
        fields_out.append(f"{0:016x}")
    if table_version >= 5:
        fields_out.append(f"0x{module.base:016x}")
    if windows:
        fields_out += [f"0x{module.checksum:08x}", f"0x{module.timestamp:08x}"]
    # In DynamoRIO's logs the fixed fields end with ", " and one more space precedes the path.
    return ", ".join(fields_out) + ",  " + _check_line_text(module.path, "module path") + "\n"


def write_drcov(
    coverage: CoverageData,
    *,
    version: int = 2,
    module_table_version: int = 2,
    flavor: str = "drcov",
    windows: bool | None = None,
    text_table: bool = False,
    layout: str = LAYOUT_STANDARD,
) -> bytes:
    """Serialise ``coverage`` as a drcov log that :func:`parse_drcov` reads back.

    Every module is written as a single segment, so block offsets are the same
    for header versions 2 and 3.  ``windows`` adds the checksum and timestamp
    columns (by default when any module has one).  Module table version 1 has
    no base address column, so module bases are not preserved by it.

    Raises ``ValueError`` for values the format cannot represent.
    """
    if version not in DRCOV_VERSIONS:
        raise ValueError(f"unsupported drcov version {version!r}")
    if module_table_version not in MODULE_TABLE_VERSIONS:
        raise ValueError(f"unsupported module table version {module_table_version!r}")
    if layout not in (LAYOUT_STANDARD, LAYOUT_WIDE):
        raise ValueError(f"unknown basic block layout {layout!r}")
    if text_table and layout != LAYOUT_STANDARD:
        raise ValueError("the text basic block table has a single layout")
    _check_line_text(flavor, "flavor")
    modules = list(coverage.modules)
    known: set[int] = set()
    for module in modules:
        if module.id in known:
            raise ValueError(f"duplicate module id {module.id}")
        if module.id > MAX_U32:
            raise ValueError(f"module id {module.id} does not fit the drcov module table")
        known.add(module.id)
    if windows is None:
        windows = any(module.checksum or module.timestamp for module in modules)
    out = [f"DRCOV VERSION: {version}\n", f"DRCOV FLAVOR: {flavor}\n"]
    if module_table_version == 1:
        out.append(f"Module Table: {len(modules)}\n")
        out += [f"{m.id:3d}, {m.size}, {_check_line_text(m.path, 'module path')}\n" for m in modules]
    else:
        out.append(f"Module Table: version {module_table_version}, count {len(modules)}\n")
        out.append("Columns: " + ", ".join(_columns_for(module_table_version, windows)) + "\n")
        out += [_module_line(module, module_table_version, windows) for module in modules]
    out.append(f"BB Table: {len(coverage.blocks)} bbs\n")
    header = "".join(out).encode("utf-8")
    if text_table:
        lines = [_TEXT_TABLE_HEADER + "\n"]
        for block in coverage.blocks:
            _check_block(block, known, MAX_U32, MAX_U64, MAX_U32)
            lines.append(f"module[{block.module_id:3d}]: 0x{block.offset:016x}, {block.size:3d}\n")
        return header + "".join(lines).encode("ascii")
    packed = bytearray()
    if layout == LAYOUT_WIDE:
        for block in coverage.blocks:
            _check_block(block, known, MAX_U32, MAX_U32, 0xFFFF)
            packed += WIDE_DRCOV_ENTRY.pack(block.module_id, block.offset, block.size, 0)
    else:
        for block in coverage.blocks:
            _check_block(block, known, 0xFFFF, MAX_U32, 0xFFFF)
            packed += DRCOV_ENTRY.pack(block.offset, block.size, block.module_id)
    return header + bytes(packed)


def _check_block(block: Block, known: set[int], max_id: int, max_offset: int, max_size: int) -> None:
    module_id, offset, size = block
    if module_id not in known:
        raise ValueError(f"block refers to unknown module id {module_id!r}")
    if not is_uint(module_id, max_id) or not is_uint(offset, max_offset) or not is_uint(size, max_size):
        raise ValueError(f"block {tuple(block)!r} cannot be represented in this drcov layout")


# ---------------------------------------------------------- module+offset


def parse_module_offset_text(
    text: str,
    *,
    limits: ParseLimits = DEFAULT_LIMITS,
    strict: bool = False,
    cancelled: Callable[[], bool] | None = None,
) -> CoverageData:
    """Parse Lighthouse's ``module+offset`` text format.

    Each record is ``<module>+<hex offset>`` (split at the last ``+``); the
    module may be a name or a path.  Records get ``size`` 0.  Modules are
    numbered in order of first appearance and have base and size 0.  Malformed
    lines are skipped with a warning (``strict=False``) or raise.
    """
    _check_text_input(text, limits)
    ids: dict[str, int] = {}
    names: list[str] = []
    blocks: list[Block] = []
    malformed = _Malformed()
    for number, raw in _iter_text_lines(text, limits.max_line_length):
        check_cancelled(cancelled, number - 1, "reading the coverage records")
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        module, plus, offset_text = line.rpartition("+")
        module = module.strip()
        match = _HEX.fullmatch(offset_text.strip()) if plus else None
        if match is None or not module:
            if strict:
                raise ParseError(f"malformed module+offset record {_clip(line)!r}", line=number)
            malformed.add(number)
            continue
        module_id = ids.get(module)
        if module_id is None:
            if len(names) >= limits.max_modules:
                raise LimitError(f"more than {limits.max_modules} modules", line=number)
            module_id = ids[module] = len(names)
            names.append(module)
        if len(blocks) >= limits.max_blocks:
            raise LimitError(f"more than {limits.max_blocks} records", line=number)
        blocks.append(Block(module_id, int(match.group(1), 16), 0))
    if malformed.count and not blocks:
        raise ParseError("no valid module+offset records", line=malformed.lines[0])
    warnings = _Warnings(limits.max_warnings)
    if malformed.count:
        warnings.add(f"skipped {malformed.count} malformed lines (first: {malformed.shown()})")
    modules = [Module(index, module_basename(name), 0, 0, name) for index, name in enumerate(names)]
    return CoverageData(modules, blocks, FORMAT_MODULE_OFFSET, warnings=warnings.result())


def write_module_offset_text(coverage: CoverageData) -> str:
    """Serialise ``coverage`` as ``module+offset`` lines using each module's name.

    Raises ``ValueError`` when a module name cannot be written unambiguously.
    """
    names: dict[int, str] = {}
    for module in coverage.modules:
        name = module.name or module_basename(module.path)
        if not name or name[0] in "#;":
            raise ValueError(f"module name {name!r} cannot be written as a module+offset record")
        names[module.id] = _check_line_text(name, "module name")
    lines = []
    for block in coverage.blocks:
        name = names.get(block.module_id)
        if name is None:
            raise ValueError(f"block refers to unknown module id {block.module_id!r}")
        if not is_uint(block.offset):
            raise ValueError(f"invalid block offset {block.offset!r}")
        lines.append(f"{name}+{block.offset:#x}\n")
    return "".join(lines)


# ----------------------------------------------------------- address list


def _address_value(token: str) -> int | None:
    """The address written as ``token`` (``0x401000``, ``401000``, ``401000:``, ``00007ff6`12345678``)."""
    if token.endswith(":"):
        token = token[:-1]
    windbg = _WINDBG_ADDRESS.fullmatch(token)
    if windbg is not None:
        return int(windbg.group(1) + windbg.group(2), 16)
    match = _HEX.fullmatch(token)
    return int(match.group(1), 16) if match is not None else None


def _size_value(token: str, address: int) -> int | None:
    """``token`` read as the size of the record at ``address``, when it can only be a size.

    A size is at most :data:`MAX_LISTED_SIZE` and written with fewer
    significant digits than the address: a number as wide as the address is
    another address (``401000, 401009``), whatever digits it happens to use.
    """
    if _SIZE_TOKEN.fullmatch(token) is None:
        return None
    hexadecimal = token[:2] in ("0x", "0X")
    digits = (token[2:] if hexadecimal else token).lstrip("0")
    if len(digits) >= len(f"{address:x}"):
        return None
    size = int(digits, 16 if hexadecimal else 10) if digits else 0
    return size if size <= MAX_LISTED_SIZE else None


def _address_line(raw: str) -> tuple[str, list[str]]:
    """The line without its comment, and its tokens."""
    line = raw.split("#", 1)[0].split(";", 1)[0].strip()
    return line, [token for token in _TOKEN_SEPARATORS.split(line) if token]


def _pair_record(line: str) -> tuple[int, int] | None:
    """``(address, size)`` when the uncommented ``line`` is an ``address, size`` pair."""
    match = _PAIR.fullmatch(line)
    if match is None:
        return None
    address = _address_value(match.group(1))
    if address is None:
        return None
    size = _size_value(match.group(2), address)
    return None if size is None else (address, size)


def _pair_lines(text: str, max_length: int, cancelled: Callable[[], bool] | None = None) -> tuple[int, int]:
    """``(pair lines, other lines with an address)``; lines without any address are not counted."""
    pairs = others = 0
    for number, raw in _iter_text_lines(text, max_length):
        check_cancelled(cancelled, number - 1, "reading the coverage records")
        line, tokens = _address_line(raw)
        if _pair_record(line) is not None:
            pairs += 1
        elif any(_address_value(token) is not None for token in tokens):
            others += 1
    return pairs, others


def parse_address_list(
    text: str,
    base: int,
    *,
    name: str = "",
    limits: ParseLimits = DEFAULT_LIMITS,
    strict: bool = False,
    cancelled: Callable[[], bool] | None = None,
) -> CoverageData:
    """Parse absolute hexadecimal addresses into records of one module at ``base``.

    Tokens are separated by whitespace or commas; ``#`` and ``;`` start a
    comment.  Every address becomes a record of size 0, except in a file in
    which every line that holds an address is an ``address, size`` pair (see
    the module documentation): there each line is a record of that size, and
    a warning says how many lines were read so.  Addresses below ``base``
    cannot belong to the module and are skipped with a warning.  The module is
    named ``name`` and sized to end after its highest record.
    """
    _check_text_input(text, limits)
    if not is_uint(base):
        raise ValueError(f"base must be an unsigned 64-bit integer, got {base!r}")
    if not isinstance(name, str):
        raise TypeError("name must be a str")
    pair_lines, other_lines = _pair_lines(text, limits.max_line_length, cancelled)
    sized = pair_lines > 0 and other_lines == 0
    blocks: list[Block] = []
    malformed = _Malformed()
    below = 0
    for number, raw in _iter_text_lines(text, limits.max_line_length):
        check_cancelled(cancelled, number - 1, "reading the coverage records")
        line, tokens = _address_line(raw)
        records: list[tuple[int, int]] = []
        pair = _pair_record(line) if sized else None
        if pair is not None:
            records.append(pair)
        else:
            for token in tokens:
                address = _address_value(token)
                if address is None:
                    if strict:
                        raise ParseError(f"malformed address {_clip(token)!r}", line=number)
                    malformed.add(number)
                    continue
                records.append((address, 0))
        for address, record_size in records:
            if address < base:
                below += 1
                continue
            if len(blocks) >= limits.max_blocks:
                raise LimitError(f"more than {limits.max_blocks} addresses", line=number)
            blocks.append(Block(0, address - base, record_size))
    if malformed.count and not blocks and not below:
        raise ParseError("no valid addresses", line=malformed.lines[0])
    warnings = _Warnings(limits.max_warnings)
    if sized:
        warnings.add(
            f"read {pair_lines} lines as 'address, size' records (the size is decimal unless written with 0x)"
        )
    elif pair_lines:
        warnings.add(
            f"{pair_lines} lines look like 'address, size' records, but {other_lines} other lines hold plain "
            "addresses, so every number was read as an address"
        )
    if malformed.count:
        warnings.add(f"skipped {malformed.count} malformed addresses (first on lines {malformed.shown()})")
    if below:
        warnings.add(f"skipped {below} addresses below the base address {base:#x}")
    size = max(block.offset + max(block.size, 1) for block in blocks) if blocks else 0
    size = min(size, MAX_U64 + 1 - base)
    module = Module(0, module_basename(name), base, size, name)
    return CoverageData([module], blocks, FORMAT_ADDRESS_LIST, warnings=warnings.result())


def write_address_list(coverage: CoverageData) -> str:
    """Serialise every record as an absolute address (module base + offset), one per line."""
    bases = {module.id: module.base for module in coverage.modules}
    lines = []
    for block in coverage.blocks:
        base = bases.get(block.module_id)
        if base is None:
            raise ValueError(f"block refers to unknown module id {block.module_id!r}")
        address = base + block.offset
        if not is_uint(address):
            raise ValueError(f"address {address!r} is outside the 64-bit address space")
        lines.append(f"{address:#x}\n")
    return "".join(lines)


# ---------------------------------------------------------- auto-detection


_DETECTION_WINDOW = 1 << 20


def detect_format(data: bytes | bytearray | memoryview) -> str:
    """Guess the format of a coverage file from its first record.

    Only the first MiB is examined.  Raises :class:`ParseError` when no record
    is found there or the first record matches no supported format.
    """
    _input_size(data)
    head = bytes(data[:_DETECTION_WINDOW])
    if head.startswith(codecs.BOM_UTF8):
        head = head[len(codecs.BOM_UTF8) :]
    if head.startswith(b"DRCOV VERSION"):
        return FORMAT_DRCOV
    text = decode_text(head)
    for _, raw in _iter_text_lines(text, len(text) + 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        uncommented = line.split("#", 1)[0].split(";", 1)[0]
        if "+" not in uncommented:
            # An address may carry a trailing comment that itself contains '+' ("0x401000 ; main+0x10").
            tokens = [token for token in _TOKEN_SEPARATORS.split(uncommented) if token]
            if tokens and _address_value(tokens[0]) is not None:
                return FORMAT_ADDRESS_LIST
        if "+" in line:
            module, _, offset = line.rpartition("+")
            if module.strip() and _HEX.fullmatch(offset.strip()):
                return FORMAT_MODULE_OFFSET
        break
    else:
        raise ParseError("no coverage records found")
    raise ParseError("unrecognised coverage format (expected drcov, module+offset or an address list)")


def parse_coverage(
    data: bytes | bytearray | memoryview,
    *,
    base: int = 0,
    name: str = "",
    source_format: str | None = None,
    limits: ParseLimits = DEFAULT_LIMITS,
    strict: bool = False,
    cancelled: Callable[[], bool] | None = None,
) -> CoverageData:
    """Parse a coverage file of any supported format (detected when not given).

    ``base`` and ``name`` describe the module of an address list.  ``cancelled``
    is asked while the records are read; when it returns true,
    :class:`~.errors.OperationCancelled` is raised (see :func:`~.errors.check_cancelled`).
    """
    size = _input_size(data)
    if size > limits.max_input_size:
        raise LimitError(f"input of {size} bytes exceeds the limit of {limits.max_input_size} bytes")
    if source_format is None:
        source_format = detect_format(data)
    if source_format not in FORMATS:
        raise ValueError(f"unknown coverage format {source_format!r}")
    if source_format == FORMAT_DRCOV:
        return parse_drcov(data, limits=limits, strict=strict, cancelled=cancelled)
    text = decode_text(data)
    if source_format == FORMAT_MODULE_OFFSET:
        return parse_module_offset_text(text, limits=limits, strict=strict, cancelled=cancelled)
    return parse_address_list(text, base, name=name, limits=limits, strict=strict, cancelled=cancelled)
