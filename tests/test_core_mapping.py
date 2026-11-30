"""BlockMap lookups (inside, outside, boundaries) and coverage statistics."""

from __future__ import annotations

import random
from dataclasses import dataclass

import pytest

from coverage_explorer.core.mapping import BlockInfo, BlockMap, FuncCoverage, coverage_stats
from coverage_explorer.core.models import MAX_U64


def test_lookup_inside_outside_and_boundaries():
    block_map = BlockMap([(0x1000, 0x1010), (0x2000, 0x2004)])
    assert block_map.lookup(0x1000) == BlockInfo(0x1000, 0x1010, 1)  # start is inclusive
    assert block_map.lookup(0x100F) == BlockInfo(0x1000, 0x1010, 1)
    assert block_map.lookup(0x1010) is None  # end is exclusive
    assert block_map.lookup(0x0FFF) is None
    assert block_map.lookup(0x1800) is None
    assert block_map.lookup(0x2003).start == 0x2000
    assert block_map.lookup(0x2004) is None
    assert block_map.lookup(0) is None and block_map.lookup(MAX_U64) is None
    assert 0x1005 in block_map and 0x1010 not in block_map and "x" not in block_map and True not in block_map


def test_overlapping_intervals_are_merged_and_counted():
    block_map = BlockMap([(0x30, 0x40), (0x10, 0x20), (0x18, 0x28), (0x12, 0x14), (0x28, 0x30)])
    assert list(block_map) == [BlockInfo(0x10, 0x28, 3), BlockInfo(0x28, 0x30, 1), BlockInfo(0x30, 0x40, 1)]
    merged = BlockMap([(0x10, 0x20), (0x20, 0x30), (0x31, 0x32)], merge_adjacent=True)
    assert merged.intervals == [(0x10, 0x30), (0x31, 0x32)] and merged.lookup(0x20).hits == 2
    assert len(block_map) == 3 and block_map.total_bytes() == 0x30
    assert repr(block_map) == "BlockMap(3 intervals, 48 bytes)"


def test_empty_intervals_cover_one_byte():
    block_map = BlockMap([(5, 5), (MAX_U64, MAX_U64)])
    assert block_map.intervals == [(5, 6), (MAX_U64, MAX_U64 + 1)]
    assert block_map.lookup(5) == BlockInfo(5, 6, 1) and block_map.lookup(6) is None
    assert block_map.lookup(MAX_U64).end == MAX_U64 + 1


def test_empty_map():
    block_map = BlockMap()
    assert not block_map and len(block_map) == 0 and list(block_map) == []
    assert block_map.lookup(0) is None and not block_map.overlaps(0, 10) and block_map.overlapping(0, 10) == []


@dataclass
class Span:
    start: int
    end: int


def test_accepts_objects_and_lists():
    block_map = BlockMap([Span(1, 3), [10, 12], BlockInfo(20, 21)])
    assert block_map.intervals == [(1, 3), (10, 12), (20, 21)]


@pytest.mark.parametrize("bad", [(5, 4), (-1, 2), (1, MAX_U64 + 2), (1,), (1, 2, 3), "ab", (True, 2), (1.0, 2.0), None])
def test_invalid_intervals_are_rejected(bad):
    with pytest.raises(ValueError):
        BlockMap([bad])


def test_lookup_rejects_non_integers():
    with pytest.raises(TypeError):
        BlockMap([(1, 2)]).lookup("1")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        BlockMap([(1, 2)]).lookup(True)


def test_overlaps_and_overlapping():
    block_map = BlockMap([(10, 20), (30, 40)])
    assert block_map.overlaps(15, 16) and block_map.overlaps(0, 11) and block_map.overlaps(19, 31)
    assert not block_map.overlaps(20, 30) and not block_map.overlaps(0, 10) and not block_map.overlaps(40, 50)
    assert block_map.overlaps(10, 10) and not block_map.overlaps(20, 20)  # empty = one byte
    assert [info.start for info in block_map.overlapping(0, 100)] == [10, 30]
    assert block_map.overlapping(19, 31) == [BlockInfo(10, 20, 1), BlockInfo(30, 40, 1)]
    assert block_map.overlapping(20, 30) == []
    info = block_map.lookup(12)
    assert info.size == 10 and info.contains(19) and not info.contains(20)


def _brute_force(intervals, start, end):
    end = end if end > start else start + 1
    return any(a < end and start < (b if b > a else a + 1) for a, b in intervals)


def test_random_queries_agree_with_brute_force():
    rng = random.Random(42)
    for _ in range(300):
        intervals = []
        for _ in range(rng.randint(0, 12)):
            start = rng.randint(0, 200)
            intervals.append((start, start + rng.randint(0, 15)))
        block_map = BlockMap(intervals)
        starts = [info.start for info in block_map]
        assert starts == sorted(starts)
        assert all(
            a.end < b.start or a.end == b.start for a, b in zip(list(block_map), list(block_map)[1:], strict=False)
        )
        for _ in range(20):
            address = rng.randint(0, 230)
            expected = _brute_force(intervals, address, address + 1)
            assert (block_map.lookup(address) is not None) == expected
            query_start = rng.randint(0, 230)
            query_end = query_start + rng.randint(0, 20)
            assert block_map.overlaps(query_start, query_end) == _brute_force(intervals, query_start, query_end)


def test_coverage_stats_with_a_block_map():
    covered = BlockMap([(0x1004, 0x1005), (0x1030, 0x1034)])
    blocks = [(0x1000, 0x1010), (0x1010, 0x1020), (0x1020, 0x1030), (0x1030, 0x1040)]
    stats = coverage_stats(covered, blocks)
    assert stats == FuncCoverage(4, 2, 50.0) and stats.uncovered_blocks == 2


def test_coverage_stats_with_a_set_of_block_starts():
    blocks = [(0x10, 0x20), (0x20, 0x30), (0x30, 0x40)]
    assert coverage_stats({0x10}, blocks) == FuncCoverage(3, 1, 100.0 / 3)
    assert coverage_stats(frozenset({0x10, 0x20, 0x30, 0x99}), blocks).pct == 100.0
    assert coverage_stats(set(), blocks) == FuncCoverage(3, 0, 0.0)


def test_coverage_stats_edge_cases():
    assert coverage_stats(BlockMap(), []) == FuncCoverage(0, 0, 0.0)
    assert coverage_stats(BlockMap([(0, 1)]), [(0, 1), (0, 1), Span(0, 1)]) == FuncCoverage(1, 1, 100.0)
    assert coverage_stats(BlockMap([(7, 8)]), [(7, 7)]).covered_blocks == 1  # empty block = its first byte
    with pytest.raises(TypeError):
        coverage_stats([0x10], [(0x10, 0x20)])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        coverage_stats(set(), [(2, 1)])
