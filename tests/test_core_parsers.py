"""Coverage file readers and writers: known-answer vectors, edge cases, round trips."""

from __future__ import annotations

import codecs
import os
import random
import struct
import threading
import time
import tracemalloc

import pytest
from samples import (
    bb_entry,
    dr_bb_table,
    dr_header,
    dr_module_table_v5,
    dr_text_bb_table,
    frida_drcov,
    linux_segments_sample,
    qemu_drcov,
    windows_sample,
)

from coverage_explorer.core import parsers
from coverage_explorer.core.errors import LimitError, ParseError
from coverage_explorer.core.models import (
    FORMAT_ADDRESS_LIST,
    FORMAT_DRCOV,
    FORMAT_MODULE_OFFSET,
    MAX_U64,
    Block,
    CoverageData,
    Module,
)
from coverage_explorer.core.parsers import (
    DEFAULT_LIMITS,
    LAYOUT_WIDE,
    MAX_LISTED_SIZE,
    ParseLimits,
    decode_text,
    detect_format,
    parse_address_list,
    parse_coverage,
    parse_drcov,
    parse_module_offset_text,
    write_address_list,
    write_drcov,
    write_module_offset_text,
)

V2_COLUMNS = "Columns: id, base, end, entry, path\n"


def drcov(table: str, entries: bytes = b"BB Table: 0 bbs\n", version: int = 2) -> bytes:
    return dr_header(version).encode() + table.encode() + entries


# ------------------------------------------------------- known-answer drcov


def test_dynamorio_windows_log():
    data = parse_drcov(windows_sample())
    assert (data.version, data.flavor, data.module_table_version, data.source_format) == (2, "drcov", 5, FORMAT_DRCOV)
    assert data.modules == [
        Module(0, "target.exe", 0x400000, 0x10000, r"C:\work\target.exe", 0x401000, 0x0001F00D, 0x5E0F1A2B),
        Module(1, "ntdll.dll", 0x7FFB12340000, 0x1F0000, r"C:\Windows\System32\ntdll.dll", 0, 0x001F7A11, 0x2A3B4C5D),
    ]
    assert data.blocks == [Block(0, 0x1000, 16), Block(0, 0x1010, 16), Block(1, 0x9A20, 12), Block(0, 0x3000, 32)]
    assert len(data.warnings) == 1 and "unknown modules" in data.warnings[0] and "65535" in data.warnings[0]


def test_dynamorio_version_3_offsets_are_segment_relative():
    data = parse_drcov(linux_segments_sample(version=3))
    assert data.version == 3 and data.flavor == "drcov-64"
    assert data.modules == [
        Module(0, "target", 0x555555554000, 0x5000, "/opt/demo/target", 0x555555555040),
        Module(3, "libc.so.6", 0x7FFFF7DC3000, 0x195000, "/usr/lib/x86_64-linux-gnu/libc.so.6", 0x7FFFF7DE9F50),
    ]
    # Segment 1 starts 0x2000 and segment 2 0x4000 above the module base.
    assert data.blocks == [Block(0, 0x1040, 10), Block(0, 0x2010, 6), Block(0, 0x4020, 4), Block(3, 0x2A000, 8)]
    assert data.warnings == []


def test_dynamorio_version_2_offsets_are_module_relative():
    data = parse_drcov(linux_segments_sample(version=2))
    assert data.blocks == [Block(0, 0x1040, 10), Block(0, 0x10, 6), Block(0, 0x20, 4), Block(3, 0x2A000, 8)]


def test_dynamorio_text_table():
    modules = [(0, 0, 0x10000, 0x20000, 0x10100, 0, 0x10000, "/bin/true")]
    data = parse_drcov(
        dr_header(2).encode()
        + dr_module_table_v5(modules).encode()
        + dr_text_bb_table([(0, 0x100, 7), (0, 0x2000, 300)])
    )
    assert data.blocks == [Block(0, 0x100, 7), Block(0, 0x2000, 300)]
    assert data.warnings == []


def test_lighthouse_frida_log():
    modules = [
        {"id": 0, "base": 0x7FF6A1B20000, "end": 0x7FF6A1B4B000, "path": r"C:\work\player.exe"},
        {"id": 1, "base": 0x7FFB00000000, "end": 0x7FFB00010000, "path": r"C:\Windows\System32\KERNEL32.DLL"},
    ]
    data = parse_drcov(frida_drcov(modules, [(0, 0x1A30, 5), (1, 0x20, 9), (0, 0x1A40, 2)]))
    assert data.flavor == "frida" and data.module_table_version == 2
    assert [(m.id, m.name, m.base, m.size) for m in data.modules] == [
        (0, "player.exe", 0x7FF6A1B20000, 0x2B000),
        (1, "KERNEL32.DLL", 0x7FFB00000000, 0x10000),
    ]
    assert data.blocks == [Block(0, 0x1A30, 5), Block(1, 0x20, 9), Block(0, 0x1A40, 2)]


def test_qemu_plugin_log():
    data = parse_drcov(qemu_drcov(0x4000000000, 0x4000090000, 0x4000001234, "/tmp/prog", [(0x1234, 8), (0x2000, 20)]))
    assert data.flavor == "drcov-64"
    assert data.modules == [Module(0, "prog", 0x4000000000, 0x90000, "/tmp/prog", 0x4000001234)]
    assert data.blocks == [Block(0, 0x1234, 8), Block(0, 0x2000, 20)]


def test_qemu_plugin_declares_unexecuted_blocks():
    data = qemu_drcov(0x10000, 0x20000, 0x10100, "/tmp/prog", [(0x100, 4), (0x200, 8)], translated=5)
    parsed = parse_drcov(data)
    assert parsed.blocks == [Block(0, 0x100, 4), Block(0, 0x200, 8)]
    assert parsed.warnings == [
        "basic block table truncated: 5 entries declared, 2 present "
        "(QEMU's drcov plugin also declares blocks it does not write)"
    ]
    with pytest.raises(ParseError, match="truncated"):
        parse_drcov(data, strict=True)


def test_legacy_module_table_version_1():
    text = "Module Table: 2\n  0, 4096, /bin/a\n  1, 8192, /lib/b.so, with comma\n"
    data = parse_drcov(drcov(text, dr_bb_table([(1, 0x10, 4)])))
    assert data.module_table_version == 1
    assert data.modules == [
        Module(0, "a", 0, 4096, "/bin/a"),
        Module(1, "b.so, with comma", 0, 8192, "/lib/b.so, with comma"),
    ]
    assert data.blocks == [Block(1, 0x10, 4)]


@pytest.mark.parametrize(
    "table",
    [
        "Module Table: version 2, count 1\nColumns: id, base, end, entry, checksum, timestamp, path\n"
        "  0, 0x0000000000400000, 0x0000000000401000, 0x0000000000400100, 0x00001234, 0x5f5e0f00,  C:\\a b\\x.exe\n",
        "Module Table: version 3, count 1\nColumns: id, containing_id, start, end, entry, path\n"
        "  0,   0, 0x0000000000400000, 0x0000000000401000, 0x0000000000400100,  C:\\a b\\x.exe\n",
        "Module Table: version 4, count 1\n"
        "Columns: id, containing_id, start, end, entry, offset, checksum, timestamp, path\n"
        "  0,   0, 0x0000000000400000, 0x0000000000401000, 0x0000000000400100, 0000000000000000, 0x00001234, "
        "0x5f5e0f00,  C:\\a b\\x.exe\n",
    ],
    ids=["v2-windows", "v3-linux", "v4-windows"],
)
def test_module_table_versions_2_to_4(table):
    data = parse_drcov(drcov(table, dr_bb_table([(0, 0x20, 3)])))
    (module,) = data.modules
    assert (module.id, module.name, module.base, module.size, module.entry, module.path) == (
        0,
        "x.exe",
        0x400000,
        0x1000,
        0x400100,
        "C:\\a b\\x.exe",
    )
    assert data.blocks == [Block(0, 0x20, 3)]


def test_paths_with_commas_survive():
    table = (
        "Module Table: version 2, count 1\n" + V2_COLUMNS + "0, 0x1000, 0x2000, 0x0, C:\\Program Files, Inc\\a, b.dll\n"
    )
    (module,) = parse_drcov(drcov(table)).modules
    assert module.path == "C:\\Program Files, Inc\\a, b.dll" and module.name == "a, b.dll"


def test_header_variants():
    table = "Module Table: version 2, count 1\n" + V2_COLUMNS + "0, 0x1000, 0x2000, 0x0, /a\n"
    body = dr_bb_table([(0, 1, 1)])
    crlf = (dr_header(2) + table).replace("\n", "\r\n").encode() + body
    assert parse_drcov(crlf).blocks == [Block(0, 1, 1)]
    with_bom = codecs.BOM_UTF8 + drcov(table, body)
    assert parse_drcov(with_bom).modules[0].path == "/a"
    no_flavor = ("DRCOV VERSION: 3\n" + table).encode() + body
    assert parse_drcov(no_flavor).flavor == ""
    extra = ("DRCOV VERSION: 2\n\nDRCOV FLAVOR: x\nDRCOV CMDLINE: a b c\n" + table).encode() + body
    parsed = parse_drcov(extra)
    assert parsed.flavor == "x" and any("CMDLINE" in warning for warning in parsed.warnings)
    spaced = (
        "DRCOV VERSION: 2\nModule Table: version 2 , count 1\n"
        + V2_COLUMNS
        + "0,0x1000,0x2000,0x0,/a\n\nBB Table: 1 bbs\n"
    ).encode()
    assert parse_drcov(spaced + bb_entry(1, 1, 0)).blocks == [Block(0, 1, 1)]


def test_unknown_columns_are_ignored_with_a_warning():
    table = "Module Table: version 5, count 1\nColumns: id, containing_id, start, end, entry, (custom fields), path\n"
    table += "  0,   0, 0x1000, 0x2000, 0x1000, custom, /x\n"
    data = parse_drcov(drcov(table, dr_bb_table([(0, 4, 4)])))
    assert data.modules[0].path == "/x" and data.blocks == [Block(0, 4, 4)]
    assert any("(custom fields)" in warning for warning in data.warnings)


# -------------------------------------------------------- structural errors


def _table(count: int = 1, line: str = "0, 0x1000, 0x2000, 0x0, /a\n") -> str:
    return f"Module Table: version 2, count {count}\n" + V2_COLUMNS + line * count


@pytest.mark.parametrize(
    "data, message",
    [
        (b"", "empty input"),
        (b"\n", "not a drcov file"),
        (b"DRCOV VERSION 2\n", "not a drcov file"),
        (b"DRCOV VERSION: two\n", "not a drcov file"),
        (b"DRCOV VERSION: 1\n", "unsupported drcov version 1"),
        (b"DRCOV VERSION: 4\n", "unsupported drcov version 4"),
        (b"DRCOV VERSION: 2\n", "expected the module table"),
        (b"DRCOV VERSION: 2\nhello\n", "unexpected line"),
        (b"DRCOV VERSION: 2\nModule Table: many\n", "malformed module table header"),
        (b"DRCOV VERSION: 2\nModule Table: version 6, count 0\n", "unsupported module table version 6"),
        (b"DRCOV VERSION: 2\nModule Table: version 0, count 0\n", "unsupported module table version 0"),
        (b"DRCOV VERSION: 2\nModule Table: version 2, count 1\n", "'Columns' line"),
        (
            b"DRCOV VERSION: 2\nModule Table: version 2, count 1\n0, 0x1, 0x2, 0x0, /a\n",
            "expected the module table 'Columns:'",
        ),
        (
            drcov("Module Table: version 2, count 1\nColumns: id, base, end, entry\n"),
            "last module table column must be 'path'",
        ),
        (drcov("Module Table: version 2, count 1\nColumns: id, base, , path\n"), "empty module table column"),
        (drcov("Module Table: version 2, count 1\nColumns: id, id, end, path\n"), "duplicate module table column"),
        (drcov("Module Table: version 2, count 1\nColumns: id, entry, end, path\n"), "needs the columns"),
        (drcov("Module Table: version 2, count 0\nColumns: " + "c, " * 40 + "path\n"), "more than 32"),
        (drcov(_table(2)[: -len("0, 0x1000, 0x2000, 0x0, /a\n")], b""), "expected a module table entry"),
        (drcov(_table(1, "0, 0x1000, 0x2000, /a\n")), "module entry has 4 fields, expected 5"),
        (drcov(_table(1, "0, 0x1000, 0x2000\n")), "module entry has 3 fields"),
        (drcov(_table(1, "x, 0x1000, 0x2000, 0x0, /a\n")), "invalid decimal module id"),
        (drcov(_table(1, "-1, 0x1000, 0x2000, 0x0, /a\n")), "invalid decimal module id"),
        (drcov(_table(1, "4294967296, 0x1000, 0x2000, 0x0, /a\n")), "module id 4294967296 is too large"),
        (drcov(_table(1, "0, 0x1_000, 0x2000, 0x0, /a\n")), "invalid hexadecimal module base"),
        (drcov(_table(1, "0, 0x10000000000000000, 0x2000, 0x0, /a\n")), "invalid hexadecimal module base"),
        (drcov(_table(1, "0, -0x1000, 0x2000, 0x0, /a\n")), "invalid hexadecimal module base"),
        (drcov(_table(1, "\u0661, 0x1000, 0x2000, 0x0, /a\n")), "invalid decimal module id"),
        (drcov(_table(1, "0, 0x3000, 0x2000, 0x0, /a\n")), "ends at 0x2000, before its start 0x3000"),
        (drcov(_table(2), b""), "duplicate module id 0"),
        (drcov(_table(1), b""), "'BB Table' header"),
        (drcov(_table(1), b"BB Table: lots\n"), "expected the 'BB Table' header"),
        (drcov(_table(1), b"0, 0x1000, 0x2000, 0x0, /b\n"), "expected the 'BB Table' header"),
    ],
)
def test_structural_errors(data, message):
    with pytest.raises(ParseError) as caught:
        parse_drcov(data)
    assert message in str(caught.value)


def test_errors_carry_line_numbers():
    with pytest.raises(ParseError) as caught:
        parse_drcov(drcov(_table(1, "0, 0x1000, 0x2000, zz, /a\n")))
    assert caught.value.line == 5 and "line 5" in str(caught.value)


def test_limits():
    small = ParseLimits(max_modules=1, max_blocks=2, max_line_length=40, max_header_lines=2, max_input_size=400)
    with pytest.raises(LimitError):
        parse_drcov(drcov(_table(2)), limits=small)
    with pytest.raises(LimitError):
        parse_drcov(drcov(_table(1), dr_bb_table([(0, 0, 1)] * 3)), limits=small)
    with pytest.raises(LimitError):
        parse_drcov(drcov(_table(1, "0, 0x1000, 0x2000, 0x0, /" + "a" * 50 + "\n")), limits=small)
    with pytest.raises(LimitError):
        parse_drcov(b"DRCOV VERSION: 2\n" + b"DRCOV X: y\n" * 3 + _table(1).encode(), limits=small)
    with pytest.raises(LimitError):
        parse_drcov(drcov(_table(1), b"\n" * 3 + b"BB Table: 0 bbs\n"), limits=small)
    with pytest.raises(LimitError):
        parse_drcov(drcov(_table(1), dr_bb_table([(0, 0, 1)] * 60)), limits=small)
    assert parse_drcov(drcov(_table(1), dr_bb_table([(0, 0, 1)] * 2)), limits=small).blocks == [Block(0, 0, 1)] * 2
    with pytest.raises(TypeError):
        parse_drcov("DRCOV VERSION: 2")  # type: ignore[arg-type]


def test_parse_limits_validation():
    assert DEFAULT_LIMITS.max_blocks == 1 << 24
    for kwargs in ({"max_blocks": 0}, {"max_modules": -1}, {"max_line_length": True}, {"max_input_size": 1.0}):
        with pytest.raises(ValueError):
            ParseLimits(**kwargs)


# ---------------------------------------------------- basic block tables


def test_truncated_binary_table_is_partial_when_lenient():
    data = drcov(_table(1), b"BB Table: 3 bbs\n" + bb_entry(1, 2, 0) + bb_entry(3, 4, 0) + b"\x05\x00")
    parsed = parse_drcov(data)
    assert parsed.blocks == [Block(0, 1, 2), Block(0, 3, 4)]
    assert any("3 entries declared, 2 present" in warning for warning in parsed.warnings)
    with pytest.raises(ParseError, match="truncated"):
        parse_drcov(data, strict=True)


def test_trailing_bytes_after_binary_table():
    data = drcov(_table(1), dr_bb_table([(0, 1, 2)]) + b"\n")
    parsed = parse_drcov(data)
    assert parsed.blocks == [Block(0, 1, 2)] and any("1 bytes of trailing data" in w for w in parsed.warnings)
    with pytest.raises(ParseError, match="trailing"):
        parse_drcov(data, strict=True)
    empty_table = parse_drcov(drcov(_table(1), b"BB Table: 0 bbs\n" + b"junk"))
    assert empty_table.blocks == [] and empty_table.warnings


def test_blocks_outside_their_module_are_kept_with_a_warning():
    parsed = parse_drcov(drcov(_table(1), dr_bb_table([(0, 0xFFF, 1), (0, 0x1000, 1)])))
    assert parsed.blocks == [Block(0, 0xFFF, 1), Block(0, 0x1000, 1)]
    assert any("1 basic blocks start beyond the end" in warning for warning in parsed.warnings)


def test_wide_entry_layout_is_detected():
    body = b"BB Table: 2 bbs\n" + struct.pack("<IIHH", 0, 0x10, 4, 0) + struct.pack("<IIHH", 0, 0x20, 6, 0)
    parsed = parse_drcov(drcov(_table(1), body), strict=True)
    assert parsed.blocks == [Block(0, 0x10, 4), Block(0, 0x20, 6)]


def test_wide_layout_needs_zero_padding():
    # 24 bytes for 2 declared entries but non-zero padding: read as standard entries plus trailing data.
    body = b"BB Table: 2 bbs\n" + struct.pack("<IIHH", 0, 0x10, 4, 1) + struct.pack("<IIHH", 0, 0x20, 6, 0)
    parsed = parse_drcov(drcov(_table(1), body))
    assert len(parsed.blocks) == 2 and any("trailing" in warning for warning in parsed.warnings)


def test_text_table_problems():
    header = drcov(_table(1), b"BB Table: 3 bbs\nmodule id, start, size:\n")
    truncated = header + b"module[  0]: 0x10, 4\n"
    parsed = parse_drcov(truncated)
    assert parsed.blocks == [Block(0, 0x10, 4)] and any("3 entries declared, 1 present" in w for w in parsed.warnings)
    with pytest.raises(ParseError):
        parse_drcov(truncated, strict=True)
    malformed = header + b"module[  0]: 0x10, 4\nmodule[x]: 0x20, 1\nmodule[  0]: 0x30, 99999999999\n"
    parsed = parse_drcov(malformed)
    assert parsed.blocks == [Block(0, 0x10, 4)] and any("skipped 2 malformed" in w for w in parsed.warnings)
    with pytest.raises(ParseError, match="malformed text"):
        parse_drcov(malformed, strict=True)
    trailing = drcov(_table(1), b"BB Table: 1 bbs\nmodule id, start, size:\nmodule[0]: 10, 1\nmore\n")
    parsed = parse_drcov(trailing)
    assert parsed.blocks == [Block(0, 0x10, 1)] and any("trailing data" in w for w in parsed.warnings)
    odd_header = parse_drcov(drcov(_table(1), b"BB Table: 1 bbs\nmodule id start size\nmodule[0]: 10, 1\n"))
    assert odd_header.blocks == [Block(0, 0x10, 1)] and any("unexpected text" in w for w in odd_header.warnings)


def test_containing_id_problems_keep_entries_as_modules():
    def table(*lines: str) -> str:
        columns = "Columns: id, containing_id, start, end, entry, path\n"
        return f"Module Table: version 3, count {len(lines)}\n" + columns + "".join(lines)

    missing = parse_drcov(drcov(table("0, 0, 0x1000, 0x2000, 0, /a\n", "1, 9, 0x3000, 0x4000, 0, /b\n"), version=3))
    assert [m.id for m in missing.modules] == [0, 1] and "invalid containing module" in missing.warnings[0]
    chain = parse_drcov(
        drcov(
            table("0, 0, 0x1000, 0x2000, 0, /a\n", "1, 0, 0x2000, 0x3000, 0, /a\n", "2, 1, 0x3000, 0x4000, 0, /a\n"),
            version=3,
        )
    )
    assert [m.id for m in chain.modules] == [0, 2] and chain.modules[0].size == 0x2000
    below = parse_drcov(drcov(table("0, 0, 0x5000, 0x6000, 0, /a\n", "1, 0, 0x1000, 0x2000, 0, /a\n"), version=3))
    assert [m.id for m in below.modules] == [0, 1]


def test_segment_offsets_that_overflow_are_dropped():
    columns = "Columns: id, containing_id, start, end, entry, path\n"
    table = "Module Table: version 3, count 2\n" + columns
    table += "0, 0, 0x0, 0x1000, 0, /a\n1, 0, 0xffffffffffffff00, 0xffffffffffffffff, 0, /a\n"
    parsed = parse_drcov(drcov(table, dr_bb_table([(1, 0x200, 1), (1, 0x10, 1)]), version=3))
    assert parsed.blocks == [Block(0, 0xFFFFFFFFFFFFFF10, 1)]
    assert any("overflows" in warning for warning in parsed.warnings)


def test_many_warnings_are_capped():
    entries = dr_bb_table([(5, 0, 1)])
    limits = ParseLimits(max_warnings=1)
    header = b"DRCOV VERSION: 2\n" + b"DRCOV A: 1\nDRCOV B: 2\nDRCOV C: 3\n" + _table(1).encode()
    parsed = parse_drcov(header + entries, limits=limits)
    assert len(parsed.warnings) == 2 and parsed.warnings[-1] == "3 further warnings were omitted"


# ------------------------------------------------------------ drcov writer


def _model() -> CoverageData:
    modules = [
        Module(0, "target.exe", 0x400000, 0x10000, r"C:\work\target.exe", 0x401000),
        Module(1, "lib.so", 0x7F0000000000, 1 << 32, "/usr/lib/lib.so"),
    ]
    blocks = [Block(0, 0x1000, 16), Block(1, 0x10, 0), Block(0, 0x1000, 16), Block(1, 0xFFFFFFFF, 0xFFFF)]
    return CoverageData(modules, blocks)


def test_writer_known_answer():
    data = CoverageData([Module(0, "a.exe", 0x400000, 0x1000, "C:\\a.exe", 0x400010)], [Block(0, 0x20, 5)])
    expected = (
        b"DRCOV VERSION: 2\n"
        b"DRCOV FLAVOR: drcov\n"
        b"Module Table: version 2, count 1\n"
        b"Columns: id, base, end, entry, path\n"
        b"  0, 0x0000000000400000, 0x0000000000401000, 0x0000000000400010,  C:\\a.exe\n"
        b"BB Table: 1 bbs\n"
        b"\x20\x00\x00\x00\x05\x00\x00\x00"
    )
    assert write_drcov(data) == expected
    text = write_drcov(data, module_table_version=5, version=3, text_table=True, windows=True)
    assert text.splitlines()[3:] == [
        b"Columns: id, containing_id, start, end, entry, offset, preferred_base, checksum, timestamp, path",
        b"  0,   0, 0x0000000000400000, 0x0000000000401000, 0x0000000000400010, 0000000000000000, "
        b"0x0000000000400000, 0x00000000, 0x00000000,  C:\\a.exe",
        b"BB Table: 1 bbs",
        b"module id, start, size:",
        b"module[  0]: 0x0000000000000020,   5",
    ]


@pytest.mark.parametrize("table_version", [2, 3, 4, 5])
@pytest.mark.parametrize("version", [2, 3])
@pytest.mark.parametrize("text_table", [False, True])
@pytest.mark.parametrize("windows", [False, True])
def test_drcov_round_trip(table_version, version, text_table, windows):
    model = _model()
    parsed = parse_drcov(
        write_drcov(model, version=version, module_table_version=table_version, text_table=text_table, windows=windows),
        strict=True,
    )
    assert parsed.modules == model.modules
    assert parsed.blocks == model.blocks
    assert (parsed.version, parsed.module_table_version, parsed.flavor, parsed.warnings) == (
        version,
        table_version,
        "drcov",
        [],
    )


def test_drcov_round_trip_of_windows_fields_and_wide_layout():
    model = parse_drcov(windows_sample())
    again = parse_drcov(write_drcov(model, module_table_version=5), strict=True)
    assert again.modules == model.modules and again.blocks == model.blocks
    wide = parse_drcov(write_drcov(model, layout=LAYOUT_WIDE), strict=True)
    assert wide.blocks == model.blocks


def test_drcov_round_trip_of_folded_segments():
    model = parse_drcov(linux_segments_sample(version=3))
    for version in (2, 3):
        again = parse_drcov(write_drcov(model, version=version, module_table_version=5), strict=True)
        assert again.modules == model.modules and again.blocks == model.blocks


def test_table_version_1_round_trip_loses_only_bases():
    model = _model()
    parsed = parse_drcov(write_drcov(model, module_table_version=1), strict=True)
    assert [(m.id, m.size, m.path) for m in parsed.modules] == [(m.id, m.size, m.path) for m in model.modules]
    assert all(m.base == 0 for m in parsed.modules) and parsed.blocks == model.blocks


def test_writer_rejects_unrepresentable_values():
    module = Module(0, "a", 0, 0x10, "/a")
    cases = [
        ({"version": 4}, [Block(0, 0, 0)]),
        ({"module_table_version": 6}, [Block(0, 0, 0)]),
        ({"layout": "other"}, [Block(0, 0, 0)]),
        ({"layout": LAYOUT_WIDE, "text_table": True}, [Block(0, 0, 0)]),
        ({"flavor": "a\nb"}, [Block(0, 0, 0)]),
        ({}, [Block(1, 0, 0)]),
        ({}, [Block(0, 1 << 32, 0)]),
        ({}, [Block(0, 0, 0x10000)]),
        ({"layout": LAYOUT_WIDE}, [Block(0, 0, 0x10000)]),
        ({"text_table": True}, [Block(0, 0, 1 << 32)]),
    ]
    for kwargs, blocks in cases:
        with pytest.raises(ValueError):
            write_drcov(CoverageData([module], blocks), **kwargs)
    big = Module(0x10000, "big", 0, 0x10, "/big")
    with pytest.raises(ValueError):
        write_drcov(CoverageData([big], [Block(0x10000, 0, 0)]))
    assert parse_drcov(write_drcov(CoverageData([big], [Block(0x10000, 0, 0)]), layout=LAYOUT_WIDE)).blocks == [
        Block(0x10000, 0, 0)
    ]
    for bad_module in (Module(0, "a", 0, 0, "/a\nb"), Module(0, "a", 0, 0, " /a"), Module(1 << 32, "a", 0, 0, "/a")):
        with pytest.raises(ValueError):
            write_drcov(CoverageData([bad_module], []))
    with pytest.raises(ValueError):
        write_drcov(CoverageData([module, module], []))
    with pytest.raises(ValueError):
        write_drcov(CoverageData([Module(0, "a", MAX_U64, 1, "/a")], []))


# ------------------------------------------------------------ module+offset


def test_module_offset_known_answer():
    text = (
        "; Lighthouse module+offset coverage\n"
        "# exported by a tracer\n"
        "player+1c20\n"
        "player+1c24\n"
        "\n"
        "  player + 0x1C2A  \n"
        "C:\\Windows\\System32\\ntdll.dll+0x1000\n"
        "lib+x.dll+10\n"
        "player+1c20\n"
    )
    data = parse_module_offset_text(text)
    assert data.source_format == FORMAT_MODULE_OFFSET and data.warnings == []
    assert data.modules == [
        Module(0, "player", 0, 0, "player"),
        Module(1, "ntdll.dll", 0, 0, "C:\\Windows\\System32\\ntdll.dll"),
        Module(2, "lib+x.dll", 0, 0, "lib+x.dll"),
    ]
    assert data.blocks == [
        Block(0, 0x1C20),
        Block(0, 0x1C24),
        Block(0, 0x1C2A),
        Block(1, 0x1000),
        Block(2, 0x10),
        Block(0, 0x1C20),
    ]


def test_module_offset_malformed_lines():
    text = "a.dll+10\nno offset here\n+10\na.dll+\na.dll+0xZZ\na.dll+20\n"
    data = parse_module_offset_text(text)
    assert data.blocks == [Block(0, 0x10), Block(0, 0x20)]
    assert data.warnings == ["skipped 4 malformed lines (first: 2, 3, 4, 5)"]
    with pytest.raises(ParseError) as caught:
        parse_module_offset_text(text, strict=True)
    assert caught.value.line == 2
    with pytest.raises(ParseError, match="no valid"):
        parse_module_offset_text("garbage\nmore garbage\n")
    assert parse_module_offset_text("").blocks == [] and parse_module_offset_text("# only\n").modules == []


def test_module_offset_limits():
    with pytest.raises(LimitError):
        parse_module_offset_text("a+1\nb+2\n", limits=ParseLimits(max_modules=1))
    with pytest.raises(LimitError):
        parse_module_offset_text("a+1\na+2\n", limits=ParseLimits(max_blocks=1))
    with pytest.raises(LimitError):
        parse_module_offset_text("a" * 20 + "+1\n", limits=ParseLimits(max_line_length=10))
    with pytest.raises(LimitError):
        parse_module_offset_text("a+1\n" * 10, limits=ParseLimits(max_input_size=8))
    with pytest.raises(TypeError):
        parse_module_offset_text(b"a+1")  # type: ignore[arg-type]


def test_module_offset_round_trip():
    original = parse_module_offset_text("a.dll+10\nb.exe+0\na.dll+ffffffffffffffff\n")
    again = parse_module_offset_text(write_module_offset_text(original), strict=True)
    assert again.modules == original.modules and again.blocks == original.blocks
    assert write_module_offset_text(original) == "a.dll+0x10\nb.exe+0x0\na.dll+0xffffffffffffffff\n"


def test_module_offset_writer_uses_names_and_validates_them():
    data = CoverageData([Module(0, "", 0, 0, r"C:\x\app.exe")], [Block(0, 0x10, 4)])
    assert write_module_offset_text(data) == "app.exe+0x10\n"
    for name in ("", "#hash", ";semi", "new\nline", " padded"):
        with pytest.raises(ValueError):
            write_module_offset_text(CoverageData([Module(0, name, 0, 0, "")], [Block(0, 0, 0)]))
    with pytest.raises(ValueError):
        write_module_offset_text(CoverageData([Module(0, "a", 0, 0)], [Block(1, 0, 0)]))
    with pytest.raises(ValueError):
        write_module_offset_text(CoverageData([Module(0, "a", 0, 0)], [Block(0, -1, 0)]))


# ------------------------------------------------------------- address list


def test_address_list_known_answer():
    text = "# trace of target\n0x401000\n401010 0X401020,0x401030\n0x10 ; below the base\n\n0x401040 # inline comment\n"
    data = parse_address_list(text, 0x400000, name=r"C:\work\target.exe")
    assert data.source_format == FORMAT_ADDRESS_LIST
    assert data.modules == [Module(0, "target.exe", 0x400000, 0x1041, r"C:\work\target.exe")]
    assert data.blocks == [Block(0, 0x1000), Block(0, 0x1010), Block(0, 0x1020), Block(0, 0x1030), Block(0, 0x1040)]
    assert data.warnings == ["skipped 1 addresses below the base address 0x400000"]


def test_address_list_malformed_tokens():
    data = parse_address_list("0x10 zz 0x20\nqq\n", 0)
    assert data.blocks == [Block(0, 0x10), Block(0, 0x20)]
    assert data.warnings == ["skipped 2 malformed addresses (first on lines 1, 2)"]
    with pytest.raises(ParseError) as caught:
        parse_address_list("0x10 zz\n", 0, strict=True)
    assert caught.value.line == 1
    with pytest.raises(ParseError, match="no valid addresses"):
        parse_address_list("nope\n", 0)
    below_only = parse_address_list("0x1 nope\n", 0x100)
    assert below_only.blocks == [] and below_only.modules[0].size == 0
    for bad_base in (-1, 1 << 64, True):
        with pytest.raises(ValueError):
            parse_address_list("0x1\n", bad_base)
    with pytest.raises(TypeError):
        parse_address_list("0x1\n", 0, name=None)  # type: ignore[arg-type]
    with pytest.raises(LimitError):
        parse_address_list("1 2 3\n", 0, limits=ParseLimits(max_blocks=2))


def _peak_traced_bytes(func, *args):
    """``(result, peak bytes newly allocated while func ran)``, measured with tracemalloc."""
    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        baseline = tracemalloc.get_traced_memory()[0]
        result = func(*args)
        peak = tracemalloc.get_traced_memory()[1] - baseline
    finally:
        if not was_tracing:
            tracemalloc.stop()
    return result, peak


def test_malformed_records_are_counted_in_bounded_memory():
    # Untrusted files of junk lines must not cost memory per skipped record (a per-line list of line
    # numbers needed about 40-90 bytes per record: 4 MB and more here, gigabytes for a large file).
    count = 100_000
    cases = [
        (
            parse_module_offset_text,
            "a.dll+10\n" + "junk\n" * count,
            f"skipped {count} malformed lines (first: 2, 3, 4, 5, 6)",
        ),
        (
            lambda text: parse_address_list(text, 0),
            "0x10\n" + "zz\n" * count,
            f"skipped {count} malformed addresses (first on lines 2, 3, 4, 5, 6)",
        ),
    ]
    for parse, text, warning in cases:
        data, peak = _peak_traced_bytes(parse, text)
        assert data.warnings == [warning] and data.blocks == [Block(0, 0x10)]
        assert peak < 1 << 20, f"{peak} bytes allocated while skipping {count} malformed records"
    # The first lines shown are distinct, in file order, even with several bad tokens on one line.
    data = parse_address_list("zz yy\n0x10\nqq\nqq rr\nss\ntt\nuu\n", 0)
    assert data.warnings == ["skipped 8 malformed addresses (first on lines 1, 3, 4, 5, 6)"]


def test_address_list_top_of_address_space():
    data = parse_address_list("0xffffffffffffffff\n", 0xFFFFFFFFFFFFF000)
    assert data.blocks == [Block(0, 0xFFF)] and data.modules[0].end == 1 << 64


def test_address_list_round_trip():
    original = parse_address_list("0x401000\n0x401010\n0x401000\n", 0x400000, name="t.exe")
    text = write_address_list(original)
    assert text == "0x401000\n0x401010\n0x401000\n"
    again = parse_address_list(text, 0x400000, name="t.exe", strict=True)
    assert again.modules == original.modules and again.blocks == original.blocks
    with pytest.raises(ValueError):
        write_address_list(CoverageData([Module(0, "a", 0, 0)], [Block(1, 0, 0)]))
    with pytest.raises(ValueError):
        write_address_list(CoverageData([Module(0, "a", MAX_U64, 1)], [Block(0, 1, 0)]))


# ------------------------------------------------------- detection, decoding


@pytest.mark.parametrize(
    "data, expected",
    [
        (windows_sample(), FORMAT_DRCOV),
        (codecs.BOM_UTF8 + windows_sample(), FORMAT_DRCOV),
        (b"# comment\n\nplayer+1c20\n", FORMAT_MODULE_OFFSET),
        (b"; c\n0x401000\n", FORMAT_ADDRESS_LIST),
        (b"401000, 401010 # x\n", FORMAT_ADDRESS_LIST),
        ("0x401000\n".encode("utf-16"), FORMAT_ADDRESS_LIST),
        (codecs.BOM_UTF16_BE + "x.dll+10\n".encode("utf-16-be"), FORMAT_MODULE_OFFSET),
        # A trailing comment may contain '+' (a symbolised trace); it does not make the line module+offset.
        (b"0x401000 ; main+0x10\n0x401010 ; main+0x20\n", FORMAT_ADDRESS_LIST),
        (b"401000 # entry+4\n", FORMAT_ADDRESS_LIST),
        (b"0x10 # c+zz\n", FORMAT_ADDRESS_LIST),
        # ... while a module path that contains a comment character is still module+offset.
        (b"C:\\builds;1\\x.dll+0x10\n", FORMAT_MODULE_OFFSET),
        (b"/srv/run#2/lib.so+ff\n", FORMAT_MODULE_OFFSET),
    ],
)
def test_detect_format(data, expected):
    assert detect_format(data) == expected


def test_symbolised_address_lists_load_as_address_lists():
    data = parse_coverage(b"0x401000 ; main+0x10\n0x401010 ; main+0x20\n", base=0x400000, name="t.exe")
    assert data.source_format == FORMAT_ADDRESS_LIST and data.warnings == []
    assert data.modules[0].name == "t.exe" and data.blocks == [Block(0, 0x1000), Block(0, 0x1010)]


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\n# only a comment\n",
        b"hello world\n",
        b"x+\n",
        b"\x00\x01\x02binary",
        "a.dll+0x10\n".encode("utf-16-be"),  # UTF-16 needs a byte order mark
    ],
)
def test_detect_format_rejects_unknown_input(data):
    with pytest.raises(ParseError):
        detect_format(data)


def test_detect_format_scans_past_long_comments():
    assert detect_format(b"#" + b"x" * 20000 + b"\nmod+0x1\n") == FORMAT_MODULE_OFFSET


def test_decode_text():
    assert decode_text(codecs.BOM_UTF8 + "é".encode()) == "é"
    assert decode_text("é\n".encode("utf-16")) == "é\n"
    assert decode_text(codecs.BOM_UTF16_BE + "ab".encode("utf-16-be")) == "ab"
    assert decode_text(b"\xff\xfe\x41") == "\ufffd"
    assert decode_text(bytearray(b"a\xffb")) == "a\ufffdb"


def _decode_at_once(raw: bytes) -> str:
    """The whole file decoded in one call: what the windowed decoder must reproduce."""
    if raw.startswith(codecs.BOM_UTF8):
        return raw[len(codecs.BOM_UTF8) :].decode("utf-8", "replace")
    if raw.startswith(codecs.BOM_UTF16_LE) or raw.startswith(codecs.BOM_UTF16_BE):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8", "replace")


@pytest.mark.parametrize("window", [1, 2, 3, 7])
def test_windowed_decoding_equals_decoding_at_once(monkeypatch, window):
    monkeypatch.setattr(parsers, "_DECODE_WINDOW", window)
    rng = random.Random(window)
    pieces = [
        "a".encode(), "\u00e9".encode(), "\u20ac".encode(), "\U0001f600".encode(), b"\xff", b"\xc3", b"\xe2\x82", b"\xf0\x9f",
        b"\xed\xa0\x80", b"\x00", b"\n", "\u00e9".encode("utf-16-le"), "\u00e9".encode("utf-16-be"), b"\xd8\x00",
    ]
    for _ in range(1500):
        body = b"".join(rng.choice(pieces) for _ in range(rng.randint(0, 12)))
        for prefix in (b"", codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE):
            raw = prefix + body + bytes(rng.randrange(256) for _ in range(rng.randint(0, 3)))
            assert decode_text(raw) == _decode_at_once(raw), raw
            assert decode_text(bytearray(raw)) == decode_text(memoryview(raw)) == _decode_at_once(raw)
    assert decode_text(memoryview(b"a\x00b\x00c\x00")[::2]) == "abc"  # a strided view is read as its bytes


def _text_table(entries: int) -> bytes:
    return drcov(_table(1), b"BB Table: %d bbs\nmodule id, start, size:\n" % entries) + b"".join(
        b"module[  0]: 0x%x, 4\n" % (0x10 + 4 * number) for number in range(entries)
    )


@pytest.mark.parametrize("gap", [0, 1, 6, 7, 8, 13, 14, 15, 20, 21, 22])
def test_trailing_data_is_found_at_any_window_boundary(monkeypatch, gap):
    monkeypatch.setattr(parsers, "_SCAN_WINDOW", 7)
    table = _text_table(2)
    whitespace = (b" \t\r\n\x0b\x0c" * gap)[:gap]  # every byte that is not data, ``gap`` of them
    found = parse_drcov(table + whitespace + b"x\n")  # the data starts exactly ``gap`` bytes after the table
    assert found.blocks == [Block(0, 0x10, 4), Block(0, 0x14, 4)]
    assert any("trailing data after the text basic block table" in warning for warning in found.warnings), gap
    with pytest.raises(ParseError, match="trailing data"):
        parse_drcov(table + b" " * gap + b"x", strict=True)
    clean = parse_drcov(table + b" \n\t\r\n" * gap)
    assert not any("trailing" in warning for warning in clean.warnings)


@pytest.mark.skipif(not os.environ.get("COVERAGE_EXPLORER_PERF"), reason="set COVERAGE_EXPLORER_PERF=1 to run")
def test_large_text_files_never_hold_the_gil_for_long():
    def longest_pause(work) -> float:
        ticks: list[float] = []
        done = threading.Event()

        def tick() -> None:
            while not done.is_set():
                ticks.append(time.perf_counter())
                time.sleep(0.001)

        ticker = threading.Thread(target=tick)
        ticker.start()
        try:
            work()
        finally:
            done.set()
            ticker.join()
        return max((later - earlier for earlier, later in zip(ticks, ticks[1:])), default=0.0)

    invalid = b"\xff" * (64 << 20)  # 64 MiB of invalid UTF-8: every byte becomes U+FFFD
    assert longest_pause(lambda: decode_text(invalid)) < 0.25
    spaces = _text_table(1) + b" " * (64 << 20)
    assert longest_pause(lambda: parse_drcov(spaces)) < 0.25


def test_parse_coverage_dispatches_on_the_detected_format():
    assert parse_coverage(windows_sample()).source_format == FORMAT_DRCOV
    assert parse_coverage(b"a.dll+10\n").blocks == [Block(0, 0x10)]
    listed = parse_coverage("0x401000\r\n".encode("utf-16"), base=0x400000, name="t.exe")
    assert listed.blocks == [Block(0, 0x1000)] and listed.modules[0].name == "t.exe"
    with pytest.raises(ParseError, match="no valid module"):
        parse_coverage(b"10\n", source_format=FORMAT_MODULE_OFFSET)
    with pytest.raises(ValueError):
        parse_coverage(b"10\n", source_format="lcov")
    with pytest.raises(LimitError):
        parse_coverage(b"0x1\n" * 10, limits=ParseLimits(max_input_size=4))
    with pytest.raises(ParseError):
        parse_coverage(b"not coverage")


# ------------------------------------------------ address-list spellings


def test_address_list_accepts_windbg_and_objdump_spellings():
    text = "00007ff6`12345678\n0x00007FF6`1234567C\n401000:\n0x401004: ; objdump-like\n"
    coverage = parse_address_list(text, 0)
    assert [block.offset for block in coverage.blocks] == [0x7FF612345678, 0x7FF61234567C, 0x401000, 0x401004]
    assert coverage.warnings == []
    assert detect_format(b"00007ff6`12345678\n") == FORMAT_ADDRESS_LIST
    assert detect_format(b"401000:\n") == FORMAT_ADDRESS_LIST
    malformed = parse_address_list("123`45\n0x401000\n", 0)  # a backtick needs eight digits after it
    assert [block.offset for block in malformed.blocks] == [0x401000] and "malformed" in malformed.warnings[0]


PAIRS_READ = "read {} lines as 'address, size' records (the size is decimal unless written with 0x)"


def _records(coverage):
    return [(block.offset, block.size) for block in coverage.blocks]


def test_address_and_size_pairs_become_sized_records():
    text = "# address, size\n0x401000,16\n0x401010 , 0x8 ; comment\n0x401020, 0\n\n401030,65535\n"
    coverage = parse_address_list(text, 0x400000)
    assert _records(coverage) == [(0x1000, 16), (0x1010, 8), (0x1020, 0), (0x1030, 0xFFFF)]
    assert coverage.modules[0].size == 0x1030 + 0xFFFF and coverage.warnings == [PAIRS_READ.format(4)]
    # A size is written with fewer digits than its address; leading zeros do not count.
    padded = parse_address_list("0x00401000,0010\n00401000:,0x0000a\n0x0,0\n", 0)
    assert _records(padded) == [(0x401000, 10), (0x401000, 10), (0, 0)]
    # WinDbg's spelling of the address works too.
    windbg = parse_address_list("00007ff6`12345678, 32\n", 0)
    assert _records(windbg) == [(0x7FF612345678, 32)]


def test_plain_address_lists_are_never_read_as_sizes():
    # Bare hexadecimal addresses are a documented input: "401009" is an address, not 401009 bytes.
    for text in ("401000 401009\n", "401000,401009\n", "401000, 40100a\n", "0x401000,0x401010\n", "0x1000,0x1010\n"):
        coverage = parse_coverage(text.encode())
        assert all(block.size == 0 for block in coverage.blocks) and len(coverage.blocks) == 2, text
        assert coverage.warnings == [], text
    assert _records(parse_coverage(b"401000 401009")) == [(0x401000, 0), (0x401009, 0)]
    # Pairs need a comma: whitespace separates addresses.
    spaced = parse_address_list("0x401000 16\n0x401010 0x8\n", 0)
    assert _records(spaced) == [(0x401000, 0), (0x16, 0), (0x401010, 0), (0x8, 0)]
    # A size must stay below MAX_LISTED_SIZE (0xFFFF) and below the address's width.
    big = parse_address_list(f"0x401000,{MAX_LISTED_SIZE + 1}\n", 0)
    assert _records(big) == [(0x401000, 0), (0x65536, 0)] and big.warnings == []
    assert [block.size for block in parse_address_list("0x401000,0x10000\n", 0).blocks] == [0, 0]
    wide = parse_address_list("0x1000,1000\n0x10,0x20\n0x5,5\n", 0)  # as wide as the address: an address
    assert all(block.size == 0 for block in wide.blocks) and len(wide.blocks) == 6 and wide.warnings == []
    three = parse_address_list("0x401000, 4, 8\n", 0)
    assert [block.offset for block in three.blocks] == [0x401000, 4, 8]


def test_pairs_count_only_when_every_line_is_a_pair():
    mixed = parse_address_list("0x401000,16\n0x401010,8\n0x401020\n", 0)
    assert _records(mixed) == [(0x401000, 0), (0x16, 0), (0x401010, 0), (0x8, 0), (0x401020, 0)]
    assert mixed.warnings == [
        "2 lines look like 'address, size' records, but 1 other lines hold plain addresses, so every number "
        "was read as an address"
    ]
    two_addresses = parse_address_list("0x401000,16\n401000 401009\n", 0)
    assert all(block.size == 0 for block in two_addresses.blocks) and len(two_addresses.blocks) == 4
    # Lines without any address (a CSV header) do not decide the format; they are skipped as malformed.
    headed = parse_address_list("address,size\n0x401000,16\n", 0)
    assert _records(headed) == [(0x401000, 16)]
    assert headed.warnings == [PAIRS_READ.format(1), "skipped 2 malformed addresses (first on lines 1)"]
    with pytest.raises(ParseError) as caught:
        parse_address_list("address,size\n0x401000,16\n", 0, strict=True)
    assert caught.value.line == 1
    strict = parse_address_list("0x401000,16\n0x401010,8\n", 0, strict=True)
    assert _records(strict) == [(0x401000, 16), (0x401010, 8)]


def test_sized_records_below_the_base_are_counted_once():
    coverage = parse_address_list("0x1000,16\n0x401000,4\n", 0x400000)
    assert _records(coverage) == [(0x1000, 4)]
    assert coverage.warnings == [PAIRS_READ.format(2), "skipped 1 addresses below the base address 0x400000"]
