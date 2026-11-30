"""Data model validation and helpers."""

from __future__ import annotations

import pytest

from coverage_explorer.core.models import (
    FORMAT_ADDRESS_LIST,
    MAX_U64,
    Block,
    CoverageData,
    FrontierEntry,
    FuncCoverage,
    Module,
    RowDetail,
    is_uint,
    module_basename,
)


@pytest.mark.parametrize(
    "path, expected",
    [
        (r"C:\Windows\System32\ntdll.dll", "ntdll.dll"),
        ("/usr/lib/libc.so.6", "libc.so.6"),
        ("C:/mixed\\sep/name.exe", "name.exe"),
        ("  spaced.dll  ", "spaced.dll"),
        ("plain", "plain"),
        ("", ""),
        ("/trailing/", ""),
    ],
)
def test_module_basename(path, expected):
    assert module_basename(path) == expected


def test_module_basename_rejects_non_strings():
    with pytest.raises(TypeError):
        module_basename(None)  # type: ignore[arg-type]


def test_is_uint():
    assert is_uint(0) and is_uint(MAX_U64) and is_uint(5, 5)
    assert not is_uint(-1) and not is_uint(MAX_U64 + 1) and not is_uint(6, 5)
    assert not is_uint(True) and not is_uint(1.0) and not is_uint("1")


def test_module_validation():
    module = Module(3, "a.dll", 0x1000, 0x200, "C:/a.dll")
    assert module.end == 0x1200 and module.entry == 0
    assert Module(0, "", MAX_U64, 1).end == MAX_U64 + 1
    for kwargs in ({"id": -1}, {"base": MAX_U64 + 1}, {"size": True}, {"checksum": 1.5}, {"timestamp": -2}):
        values = {"id": 0, "name": "x", "base": 0, "size": 0, **kwargs}
        with pytest.raises(ValueError):
            Module(**values)
    with pytest.raises(ValueError):
        Module(0, "x", MAX_U64, 2)
    with pytest.raises(TypeError):
        Module(0, None, 0, 0)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Module(0, "x", 0, 0, path=b"x")  # type: ignore[arg-type]


def test_block_is_a_plain_tuple():
    block = Block(1, 0x10)
    assert block == (1, 0x10, 0) and block.size == 0
    assert sorted([Block(1, 5, 1), Block(0, 9, 1)]) == [Block(0, 9, 1), Block(1, 5, 1)]


def test_coverage_data_helpers():
    modules = [Module(0, "a", 0, 0x100), Module(7, "b", 0x1000, 0x100)]
    blocks = [Block(0, 1, 1), Block(7, 2, 2), Block(0, 3, 3), Block(9, 0, 0)]
    data = CoverageData(modules, blocks)
    assert data.module_by_id(7) is modules[1] and data.module_by_id(1) is None
    assert data.block_counts() == {0: 2, 7: 1, 9: 1}
    assert data.blocks_for(0) == [Block(0, 1, 1), Block(0, 3, 3)]
    assert data.describe() == "drcov version 0, module table version 0"
    data.version, data.module_table_version, data.flavor = 2, 5, "drcov-64"
    assert data.describe() == "drcov version 2, module table version 5, flavor 'drcov-64'"
    assert CoverageData(source_format=FORMAT_ADDRESS_LIST).describe() == FORMAT_ADDRESS_LIST
    assert CoverageData().modules == [] and CoverageData().warnings == []


def test_func_coverage():
    stats = FuncCoverage.from_counts(4, 1)
    assert stats.pct == 25.0 and stats.uncovered_blocks == 3
    assert FuncCoverage.from_counts(0, 0).pct == 0.0
    assert FuncCoverage.from_counts(3, 3).pct == 100.0
    for total, covered in ((1, 2), (-1, 0), (1, True)):
        with pytest.raises(ValueError):
            FuncCoverage.from_counts(total, covered)
    with pytest.raises(ValueError):
        FuncCoverage(1, 0, 101.0)
    with pytest.raises(ValueError):
        FuncCoverage(1, 2, 50.0)
    with pytest.raises(ValueError):
        FuncCoverage(1, 1, 1)  # type: ignore[arg-type]


def test_row_detail_validation():
    detail = RowDetail(64, 20, 16, 5, 1, 3)
    assert (detail.bytes_total, detail.instructions_covered, detail.hits) == (64, 5, 3)
    assert RowDetail().instructions_total is None and RowDetail().hits is None
    for kwargs in (
        {"bytes_total": -1},
        {"bytes_total": 1, "bytes_covered": 2},
        {"partial_blocks": -1},
        {"instructions_total": 3},
        {"instructions_covered": 3},
        {"instructions_total": 2, "instructions_covered": 3},
        {"instructions_total": -1, "instructions_covered": 0},
        {"hits": -2},
        {"hits": 1.5},
    ):
        with pytest.raises(ValueError):
            RowDetail(**kwargs)


def test_frontier_entry_defaults():
    entry = FrontierEntry(1, 1, "f", (2,))
    assert entry.reachable == () and entry.behind is None and entry.branch is None
