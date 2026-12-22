"""ViewIndex: mapping coverage onto basic blocks, per-function rows and the frontier."""

from __future__ import annotations

import pytest

from coverage_explorer.core.index import LONG_BLOCK, FunctionInfo, ViewIndex
from coverage_explorer.core.mapping import BlockMap
from coverage_explorer.core.models import FrontierEntry, FuncCoverage, RowDetail
from coverage_explorer.core.profile import CoverageProfile


def sample_index() -> ViewIndex:
    index = ViewIndex()
    index.add_function(
        0x1000,
        "main",
        [(0x1000, 0x1010), (0x1010, 0x1020), (0x1020, 0x1030), (0x1030, 0x1040)],
        [(0x1000, 0x1010), (0x1000, 0x1020), (0x1010, 0x1030), (0x1020, 0x1030)],
    )
    index.add_function(0x2000, "loop", [(0x2000, 0x2008), (0x2008, 0x2010)], [(0x2000, 0x2008), (0x2008, 0x2008)])
    return index


def test_building_and_queries():
    index = sample_index()
    assert [info.name for info in index.functions] == ["main", "loop"]
    assert index.function(0x2000) == FunctionInfo(0x2000, "loop", ((0x2000, 0x2008), (0x2008, 0x2010)))
    assert index.function(0x3000) is None
    assert index.block_count == 6 and index.block_end(0x1010) == 0x1020 and index.block_end(5) is None
    assert index.owners(0x1020) == [0x1000] and index.owners(0x9999) == []
    assert index.edges() == {
        0x1000: [0x1010, 0x1020],
        0x1010: [0x1030],
        0x1020: [0x1030],
        0x2000: [0x2008],
        0x2008: [0x2008],
    }
    # Touching blocks stay separate intervals (BlockMap merges only overlaps by default).
    assert index.blocks_map().intervals == [
        (0x1000, 0x1010),
        (0x1010, 0x1020),
        (0x1020, 0x1030),
        (0x1030, 0x1040),
        (0x2000, 0x2008),
        (0x2008, 0x2010),
    ]
    assert index.blocks_map() is index.blocks_map()  # cached until the next add_function


def test_shared_blocks_and_merged_functions():
    index = ViewIndex()
    index.add_function(0x10, "a", [(0x10, 0x20), (0x40, 0x48)])
    index.add_function(0x30, "b", [(0x30, 0x40), (0x40, 0x50)])  # shares the tail at 0x40
    assert index.owners(0x40) == [0x10, 0x30] and index.block_end(0x40) == 0x50
    merged = index.add_function(0x10, "renamed", [(0x20, 0x28)])
    assert merged.name == "a" and merged.blocks == ((0x10, 0x20), (0x20, 0x28), (0x40, 0x48))
    assert index.block_count == 4
    assert index.add_function(0x90, "", [(0x90, 0x90)]).blocks == ((0x90, 0x90),)


def test_invalid_input_is_rejected():
    index = ViewIndex()
    for args in ((-1, "x", []), (0, "x", [(5, 4)]), (0, "x", [(-1, 4)]), (0, "x", [(0, 1)], [(0, -1)])):
        with pytest.raises(ValueError):
            index.add_function(*args)
    with pytest.raises(TypeError):
        index.add_function(0, None, [])  # type: ignore[arg-type]


def test_rejected_input_leaves_the_index_unchanged():
    index = ViewIndex()
    index.add_function(0x10, "f", [(0x10, 0x20)], [(0x10, 0x10)])
    cached = index.blocks_map()
    for edges in ([(0x100, -1)], [(0x100,)], [(0x100, 0x110, 0x120)], [(0x100, 0x110), ("x", 0x120)]):
        with pytest.raises(ValueError):
            index.add_function(0x100, "bad", [(0x100, 0x140)], edges)
    # Nothing of the rejected function was stored, and the cached address map is still accurate.
    assert index.function(0x100) is None and index.block_count == 1 and index.owners(0x100) == []
    assert index.edges() == {0x10: [0x10]} and index.blocks_map() is cached
    assert index.count_outside([(0x100, 0x101)]) == 1 and index.covered_by(BlockMap([(0x100, 0x101)])) == set()


def test_covered_by_uses_overlap():
    index = sample_index()
    # A drcov block that starts inside 0x1000 and runs into 0x1010 covers both BN blocks.
    covered = index.covered_by(BlockMap([(0x1008, 0x1012), (0x2009, 0x2009)]))
    assert covered == {0x1000, 0x1010, 0x2008}
    assert index.count_outside([(0x1008, 0x1012), (0x5000, 0x5004), (0x1040, 0x1041)]) == 2
    assert index.covered_by(BlockMap()) == set()


def test_known_and_interval_map():
    index = sample_index()
    assert index.known({0x1000, 0x1234}) == {0x1000}
    assert index.interval_map({0x1010, 0x1020, 0x9999}).intervals == [(0x1010, 0x1020), (0x1020, 0x1030)]


def test_function_rows():
    rows = sample_index().function_rows({0x1000, 0x1030, 0x2000})
    assert [(row.address, row.name, row.coverage) for row in rows] == [
        (0x1000, "main", FuncCoverage(4, 2, 50.0)),
        (0x2000, "loop", FuncCoverage(2, 1, 50.0)),
    ]


def test_frontier_entries():
    index = sample_index()
    assert index.frontier({0x1000, 0x1010, 0x1030}) == [FrontierEntry(0x1000, 0x1000, "main", (0x1020,))]
    assert index.frontier({0x2000, 0x2008}) == []  # the self-loop is covered and there is no exit edge
    assert index.frontier({0x2000}) == [FrontierEntry(0x2000, 0x2000, "loop", (0x2008,))]
    orphan = ViewIndex()
    orphan.add_function(0x10, "f", [(0x10, 0x20)])
    orphan.add_function(0x20, "g", [], [(0x30, 0x40)])  # an edge whose source block is unknown
    assert orphan.frontier({0x30}) == [FrontierEntry(0x30, 0x30, "", (0x40,))]


# ------------------------------------------------------ profiles and detail


def test_covered_by_profile_and_outside():
    index = sample_index()
    profile = CoverageProfile.from_records([(0x1008, 0x1012), (0x2009, 0x2009), (0x5000, 0x5004), (0x1040, 0x1040)])
    assert index.covered_by_profile(profile) == {0x1000, 0x1010, 0x2008}
    assert index.outside(profile) == [(0x1040, 0x1041), (0x5000, 0x5004)]
    assert index.covered_by_profile(CoverageProfile()) == set()
    # A profile larger than the analysis takes the scan over all blocks; both give the same answer.
    large = CoverageProfile.from_records([(address, address) for address in range(0x1000, 0x1040, 4)])
    assert index.covered_by_profile(large) == {0x1000, 0x1010, 0x1020, 0x1030}


def test_blocks_overlapping_handles_long_and_empty_blocks():
    index = ViewIndex()
    index.add_function(0x100, "big", [(0x100, 0x900)])
    index.add_function(0x880, "inner", [(0x880, 0x890), (0x895, 0x895)])
    assert index.blocks_overlapping(0x885, 0x886) == [0x100, 0x880]
    assert index.blocks_overlapping(0x895, 0x895) == [0x100, 0x895]
    assert index.blocks_overlapping(0x900, 0x910) == []
    assert index.covered_by_profile(CoverageProfile.from_records([(0x8FF, 0x8FF)])) == {0x100}


def test_universe_and_touched():
    index = sample_index()
    assert index.universe() == frozenset(index.block_starts())
    assert index.touched({0x1010}) == {0x1000, 0x1010, 0x1020, 0x1030}
    assert index.touched({0x2008, 0x9999}) == {0x2000, 0x2008} and index.touched(set()) == set()


def test_partial_blocks_and_block_detail():
    index = sample_index()
    profile = CoverageProfile.from_records([(0x1000, 0x1010), (0x1010, 0x1014), (0x1020, 0x1020), (0x2000, 0x2004)])
    covered = index.covered_by_profile(profile)
    assert covered == {0x1000, 0x1010, 0x1020, 0x2000}
    assert index.partial_blocks(covered | {0x7777}, profile) == [(0x1010, 0x1020), (0x2000, 0x2008)]

    def lister(start, end):
        return [(address, 4) for address in range(start, end, 4)]

    assert index.block_detail(0x1000, 0x1010, True, profile, lister) == (16, 4, 4, False, 1)
    assert index.block_detail(0x1010, 0x1020, True, profile, lister) == (4, 1, 4, True, 1)
    assert index.block_detail(0x1020, 0x1030, True, profile, lister) == (16, 4, 4, False, 1)  # an address record
    assert index.block_detail(0x1030, 0x1040, False, profile, lister) == (0, 0, 4, False, 0)
    assert index.block_detail(0x1030, 0x1040, False, profile, None) == (0, None, None, False, 0)
    assert index.block_detail(0x1030, 0x1040, True, None, lister) == (16, 4, 4, False, 0)  # an expression set
    assert index.block_detail(0x1010, 0x1020, True, profile, None) == (4, None, None, True, 1)


def test_function_rows_with_detail():
    index = sample_index()
    profile = CoverageProfile.from_records([(0x1000, 0x1010), (0x1010, 0x1014), (0x1010, 0x1014)])
    covered = index.covered_by_profile(profile)
    calls = []

    def lister(start, end):
        calls.append(start)
        return [(address, 4) for address in range(start, end, 4)]

    rows = index.function_rows(covered, profile=profile, instructions=lister)
    main, loop = rows
    assert main.detail == RowDetail(64, 20, 16, 5, 1, 2)
    assert loop.detail == RowDetail(16, 0, None, None, 0, 0)  # untouched: instructions are not listed
    assert 0x2000 not in calls
    plain = index.function_rows(covered, detail=True)
    assert plain[0].detail == RowDetail(64, 32, None, None, 0, None)
    assert index.function_rows(covered)[0].detail is None

    def broken(start, end):
        return [] if start == 0x1030 else lister(start, end)

    assert index.function_rows(covered, profile=profile, instructions=broken)[0].detail.instructions_total == 12


def test_frontier_with_reach_and_unresolved_branches():
    index = ViewIndex()
    # 0 -> {1, 2}; 1 -> 3 -> 4; 2 -> 4; 4 returns.  Covered: 0, 2, 4.
    index.add_function(
        0x10,
        "f",
        [(0x10, 0x14), (0x14, 0x18), (0x18, 0x1C), (0x1C, 0x20), (0x20, 0x24)],
        [(0x10, 0x14), (0x10, 0x18), (0x14, 0x1C), (0x1C, 0x20), (0x18, 0x20)],
        unresolved=[0x18],
    )
    covered = {0x10, 0x18, 0x20}
    (entry,) = index.frontier(covered, reach=True)
    assert entry.uncovered_successors == (0x14,) and entry.reachable == (2,) and entry.behind == 2
    assert index.frontier(covered) == [FrontierEntry(0x10, 0x10, "f", (0x14,))]
    assert index.unresolved() == {0x18}
    assert index.unresolved_covered(covered) == [(0x18, 0x10, "f")]
    assert index.unresolved_covered({0x10}) == []
    with pytest.raises(ValueError):
        index.add_function(0x40, "g", [], unresolved=[-1])


def test_frontier_reach_stops_when_the_budget_runs_out(monkeypatch):
    from coverage_explorer.core import index as index_module

    index = ViewIndex()
    index.add_function(0x10, "f", [(0x10, 0x14), (0x14, 0x18), (0x18, 0x1C)], [(0x10, 0x14), (0x14, 0x18)])
    monkeypatch.setattr(index_module, "FRONTIER_BUDGET", 1)
    (entry,) = index.frontier({0x10}, reach=True)
    assert entry.reachable == () and entry.behind is None


def test_very_long_blocks_are_looked_up_separately():
    index = ViewIndex()
    index.add_function(0x10000, "data_as_code", [(0x10000, 0x10000 + LONG_BLOCK * 8)])
    index.add_function(0x20000, "f", [(0x20000, 0x20010), (0x20010, 0x20020)])
    assert index.blocks_overlapping(0x17000, 0x17001) == [0x10000]
    assert index.blocks_overlapping(0x20008, 0x20012) == [0x20000, 0x20010]
    profile = CoverageProfile.from_records([(0x17000, 0x17004), (0x20010, 0x20010)])
    assert index.covered_by_profile(profile) == {0x10000, 0x20010}


def test_both_lookup_strategies_agree():
    index = ViewIndex()
    blocks = [(start, start + 8) for start in range(0x1000, 0x1000 + 8 * 200, 8)]
    index.add_function(0x1000, "f", blocks)
    for start in range(0x5000, 0x5000 + 0x2000 * 400, 0x2000):
        index.add_function(start, "long", [(start, start + LONG_BLOCK + 1)])  # many long blocks
    profile = CoverageProfile.from_records([(0x1004, 0x1014), (0x1100, 0x1100), (0x5010, 0x5011)])
    expected = {start for start, end in index._block_ends.items() if profile.covers(start, end)}
    assert index.covered_by_profile(profile) == expected  # the cost estimate picks the full scan
    small = ViewIndex()
    small.add_function(0x1000, "f", blocks)
    assert small.covered_by_profile(profile) == {0x1000, 0x1008, 0x1010, 0x1100}


def test_fingerprint_follows_blocks_and_functions():
    first, second = sample_index(), sample_index()
    assert first.fingerprint() == second.fingerprint()
    second.add_function(0x3000, "new", [(0x3000, 0x3004)])
    assert first.fingerprint() != second.fingerprint()
    moved = ViewIndex()
    moved.add_function(0x1000, "main", [(0x1000, 0x1011)])
    other = ViewIndex()
    other.add_function(0x1000, "main", [(0x1000, 0x1010)])
    assert moved.fingerprint() != other.fingerprint() and ViewIndex().fingerprint().startswith("0:0:")


def test_sorted_starts_publishes_the_order_only_after_the_lookup_tables():
    """Another thread that sees ``_ordered`` set must never read the tables of a half-built index."""
    index = ViewIndex()
    index.add_function(0x1000, "f", [(0x1000, 0x1010), (0x2000, 0x2000 + LONG_BLOCK + 1)])
    seen = []

    class Spy(dict):
        def items(self):
            seen.append(index._ordered)
            return super().items()

    index._block_ends = Spy(index._block_ends)
    index._ordered = None
    assert index.blocks_overlapping(0x2100, 0x2101) == [0x2000]
    assert seen and all(value is None for value in seen)
    assert index._long == [(0x2000, 0x2000 + LONG_BLOCK + 1)] and index._longest == 0x10


def test_frontier_marks_the_entries_an_exhausted_reach_budget_left_unestimated(monkeypatch):
    from coverage_explorer.core import index as index_module

    index = ViewIndex()
    # Two frontier blocks: 0x10 -> 0x14 and 0x20 -> 0x24, each with one uncovered block behind.
    index.add_function(0x10, "f", [(0x10, 0x14), (0x14, 0x18)], [(0x10, 0x14)])
    index.add_function(0x20, "g", [(0x20, 0x24), (0x24, 0x28)], [(0x20, 0x24)])
    covered = {0x10, 0x20}
    full = index.frontier(covered, reach=True)
    assert [entry.unestimated for entry in full] == [False, False] and [entry.behind for entry in full] == [1, 1]
    assert not any(entry.unestimated for entry in index.frontier(covered))  # no estimate asked for
    # Each estimate visits a block twice (per successor and in total): the budget lasts for the first block only.
    monkeypatch.setattr(index_module, "FRONTIER_BUDGET", 2)
    first, second = index.frontier(covered, reach=True)
    assert (first.behind, first.unestimated) == (1, False)
    assert (second.behind, second.reachable, second.unestimated) == (None, (), True)
