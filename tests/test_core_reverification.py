"""Core behaviour added for the re-verification: exact file counts, local evaluation, enclosing functions."""

from __future__ import annotations

import json

import pytest

from coverage_explorer.core import algebra
from coverage_explorer.core.errors import ExpressionError, LimitError, ParseError
from coverage_explorer.core.exporters import INSIDE_FUNCTIONS_NOTE, inside_functions_to_markdown
from coverage_explorer.core.index import ViewIndex
from coverage_explorer.core.models import MAX_U64
from coverage_explorer.core.profile import CoverageProfile
from coverage_explorer.core.registry import (
    KIND_EXPRESSION,
    MAX_SET_BLOCKS,
    CoverageRegistry,
    CoverageSet,
    make_set,
)


def sample_index() -> ViewIndex:
    index = ViewIndex()
    index.add_function(0x1000, "main", [(0x1000, 0x1010), (0x1040, 0x1050)], [(0x1000, 0x1040)])
    index.add_function(0x2000, "other", [(0x2000, 0x2010)])
    index.add_function(0x3000, "split", [(0x3000, 0x3010), (0x5000, 0x5010)])  # hot and cold parts
    index.add_function(0x4000, "between", [(0x4000, 0x4010)])  # inside the span of "split"
    return index


# ------------------------------------------------------------ algebra


def test_touched_depth_counts_nested_calls():
    assert algebra.touched_depth("A | B") == 0
    assert algebra.touched_depth("TOUCHED(A) - A") == 1
    assert algebra.touched_depth("TOUCHED(TOUCHED(A)) | TOUCHED(B)") == 2
    assert algebra.touched_depth("~(TOUCHED(A - TOUCHED(B)) & C)") == 2
    assert algebra.touched_depth(algebra.parse("touched(A)")) == 1
    with pytest.raises(ExpressionError):
        algebra.touched_depth("TOUCHED(")


# -------------------------------------------------------------- index


def test_fingerprint_is_computed_once_per_state():
    index = sample_index()
    first = index.fingerprint()
    assert index.fingerprint() is first  # remembered, not recomputed
    index.add_function(0x6000, "late", [(0x6000, 0x6004)])
    second = index.fingerprint()
    assert second != first and index.fingerprint() is second
    index.add_function(0x6000, "late", [(0x6000, 0x6004)])  # adding the same again still invalidates
    assert index.fingerprint() == second


def test_enclosing_function_finds_gaps_between_the_blocks_of_one_function():
    index = sample_index()
    assert index.enclosing_function(0x1010).name == "main"  # first byte after a block of main
    assert index.enclosing_function(0x1020).name == "main"  # a jump-table case between main's blocks
    assert index.enclosing_function(0x103F).name == "main"
    assert index.enclosing_function(0x1050) is None  # after main, before "other": two different functions
    assert index.enclosing_function(0x1800) is None
    assert index.enclosing_function(0x3800) is None  # "split" spans it, but "between" lies in the way
    assert index.enclosing_function(0x4800) is None
    assert index.enclosing_function(0x0FFF) is None  # below every block
    assert index.enclosing_function(0x5010) is None  # above every block
    assert index.enclosing_function(0x1004) is None  # inside a block
    assert index.enclosing_function(-1) is None and index.enclosing_function(1 << 64) is None
    assert ViewIndex().enclosing_function(0x10) is None
    # A block shared by two functions borders a gap of either; the lower function start is reported.
    shared = ViewIndex()
    shared.add_function(0x100, "b", [(0x100, 0x110), (0x200, 0x210)])
    shared.add_function(0x080, "a", [(0x080, 0x090), (0x100, 0x110), (0x200, 0x210)])
    assert shared.enclosing_function(0x150).name == "a"
    # The answer follows functions added later.
    index.add_function(0x1020, "case", [(0x1020, 0x1030)])
    assert index.enclosing_function(0x1018) is None  # now between main and "case"


def test_function_rows_use_exact_block_hits():
    index = ViewIndex()
    index.add_function(0x100, "f", [(0x100, 0x110), (0x110, 0x120)])
    # Two files recorded different addresses of the first block: the profile can only say 1.
    profile = CoverageProfile([], [(0x100, 1), (0x104, 1), (0x110, 2)])
    covered = index.covered_by_profile(profile)
    (row,) = index.function_rows(covered, profile=profile)
    assert row.detail.hits == 2  # the second block: two files recorded 0x110
    hits = {(0x100, 0x110): 3}
    (row,) = index.function_rows(covered, profile=profile, block_hits=hits)
    assert row.detail.hits == 3
    assert index.block_detail(0x100, 0x110, True, profile, None, hits)[4] == 3
    assert index.block_detail(0x110, 0x120, True, profile, None, hits)[4] == 2  # not named: the profile
    assert index.block_detail(0x100, 0x110, False, profile, None, hits)[4] == 0  # not covered
    assert index.block_detail(0x100, 0x110, True, profile, None, {})[4] == 1


# ------------------------------------------------------------ registry


def test_coverage_set_hits_prefer_exact_counts_for_unchanged_blocks():
    profile = CoverageProfile([(0x100, 0x108, 1), (0x108, 0x110, 2)], [(0x200, 1)])
    item = CoverageSet("A", frozenset({0x100}), profile=profile, files=3, block_hits={(0x100, 0x110): 3})
    assert item.hits(0x100, 0x110) == 3
    assert item.hits(0x100, 0x108) == 1  # the block was split by a reanalysis: the profile decides
    assert item.hits(0x108, 0x110) == 2
    assert item.hits(0x200, 0x210) == 1 and item.hits(0x300, 0x310) == 0
    assert CoverageSet("B", frozenset({0x100})).hits(0x100, 0x110) == 0  # no profile
    assert hash(item) == hash(CoverageSet("A", frozenset({0x100}), profile=profile, files=3))


@pytest.mark.parametrize(
    "hits, error",
    [
        ({(0x100,): 1}, ValueError),
        ({(0x100, 0x0F0): 1}, ValueError),
        ({(0x100, 0x110): 0}, ValueError),
        ({(0x100, 0x110): True}, ValueError),
        ({(-1, 0x110): 1}, ValueError),
        ({(0x100, (1 << 64) + 1): 1}, ValueError),
        ({"x": 1}, ValueError),
        ({(0x100, 0x110): 2, (0x100, 0x120): 2}, ValueError),
        ([((0x100, 0x110), 2)], TypeError),
    ],
)
def test_coverage_set_rejects_invalid_block_hits(hits, error):
    with pytest.raises(error):
        CoverageSet("A", frozenset(), profile=CoverageProfile(), block_hits=hits)


def test_block_hits_need_a_profile_and_a_bounded_size(monkeypatch):
    with pytest.raises(ValueError, match="need a coverage profile"):
        CoverageSet("A", frozenset(), block_hits={(0x100, 0x110): 2})
    import coverage_explorer.core.registry as registry_module

    monkeypatch.setattr(registry_module, "MAX_SET_BLOCKS", 1)
    with pytest.raises(ValueError, match="at most 1 hit counts"):
        CoverageSet("A", frozenset(), profile=CoverageProfile(), block_hits={(1, 2): 2, (3, 4): 2})


def _registry_with_hits(base: int = 0x400000) -> CoverageRegistry:
    registry = CoverageRegistry(base)
    profile = CoverageProfile([(0x401000, 0x401010, 1)], [(0x402000, 1), (0x402004, 1)])
    registry.add(
        make_set(
            registry,
            {0x401000, 0x402000},
            kind="file",
            profile=profile,
            files=2,
            block_hits={(0x402000, 0x402010): 2, (0x401000, 0x401010): 2, (0x7FF000, 0x800000): 3},
        )
    )
    return registry


def test_block_hits_survive_the_stored_state_and_a_rebase():
    registry = _registry_with_hits()
    text = registry.to_json()
    entry = json.loads(text)["sets"][0]
    assert entry["block_hits"] == [0x401000, 0x10, 2, 0x1000, 0x10, 2, 0x3FD000, 0x1000, 3]
    again = CoverageRegistry.from_json(text, image_base=0x400000)
    assert again.get("A").block_hits == registry.get("A").block_hits
    moved = CoverageRegistry.from_json(text, image_base=0x10400000)
    assert moved.get("A").block_hits == {
        (0x10401000, 0x10401010): 2,
        (0x10402000, 0x10402010): 2,
        (0x107FF000, 0x10800000): 3,
    }
    assert moved.get("A").hits(0x10402000, 0x10402010) == 2
    # Moving down drops what would leave the address space.
    low = CoverageRegistry.from_json(text, image_base=0)
    assert low.get("A").block_hits == {(0x1000, 0x1010): 2, (0x2000, 0x2010): 2, (0x3FF000, 0x400000): 3}
    lowest = CoverageRegistry(0x401000)
    lowest.add(CoverageSet("A", frozenset(), profile=CoverageProfile(), block_hits={(0x400000, 0x400010): 2}))
    assert CoverageRegistry.from_json(lowest.to_json(), image_base=0).get("A").block_hits == {}
    top = CoverageRegistry(0)
    top.add(CoverageSet("A", frozenset(), profile=CoverageProfile(), block_hits={(MAX_U64 - 0xF, 1 << 64): 2}))
    assert CoverageRegistry.from_json(top.to_json(), image_base=0x10).get("A").block_hits == {}
    # Sets without exact counts store nothing extra.
    plain = CoverageRegistry(0)
    plain.add(CoverageSet("P", frozenset({1}), profile=CoverageProfile([], [(1, 1)])))
    assert "block_hits" not in json.loads(plain.to_json())["sets"][0]


@pytest.mark.parametrize(
    "value, error",
    [
        ({}, ParseError),
        ([1, 2], ParseError),
        ([1, 2, -1], ParseError),
        ([1, 2, 0], ParseError),
        ([1, 2, 3, 0, 4, 2], ParseError),  # two counts for one block start
        ([MAX_U64, 0, 1, 1, 0, 1], ParseError),  # the start leaves the address space
        ([MAX_U64, 2, 1], ParseError),  # the end does
        ([1, 2, True], ParseError),
    ],
)
def test_invalid_stored_block_hits_are_refused(value, error):
    document = json.loads(_registry_with_hits().to_json())
    document["sets"][0]["block_hits"] = value
    with pytest.raises(error):
        CoverageRegistry.from_json(json.dumps(document), image_base=0x400000)


def test_stored_block_hits_without_a_profile_are_refused():
    registry = CoverageRegistry(0)
    registry.add(CoverageSet("A", frozenset({1})))
    document = json.loads(registry.to_json())
    document["sets"][0]["block_hits"] = [0x10, 0x10, 2]
    with pytest.raises(ParseError, match="need a coverage profile"):
        CoverageRegistry.from_json(json.dumps(document), image_base=0)


def test_too_many_stored_block_hits_are_refused(monkeypatch):
    import coverage_explorer.core.registry as registry_module

    document = json.loads(_registry_with_hits().to_json())
    monkeypatch.setattr(registry_module, "MAX_SET_BLOCKS", 2)
    with pytest.raises(LimitError):
        CoverageRegistry.from_json(json.dumps(document), image_base=0x400000)
    assert MAX_SET_BLOCKS == 1 << 24


def _expression_registry(index: ViewIndex) -> CoverageRegistry:
    registry = CoverageRegistry(0)
    a = registry.add(CoverageSet("A", frozenset(), profile=CoverageProfile([(0x1000, 0x1004, 1)], [(0x2004, 1)])))
    b = registry.add(CoverageSet("B", frozenset(), profile=CoverageProfile([], [(0x3000, 1)])))
    expressions = [
        ("T", "TOUCHED(A) - A", (("A", a.uid),)),
        ("U", "~(A | B)", (("A", a.uid), ("B", b.uid))),
        ("V", "TOUCHED(T) & ALL", (("T", 3),)),
    ]
    for name, expression, bindings in expressions:
        registry.add(CoverageSet(name, frozenset(), KIND_EXPRESSION, expression, expression=expression,
                                 bindings=bindings))
    registry.add(CoverageSet("OLD", frozenset({0x1040, 0x9999})))  # basic blocks only (state format 1)
    registry.add(CoverageSet("GONE", frozenset({0x2000}), KIND_EXPRESSION, "Z", expression="Z", bindings=(("Z", 99),)))
    return registry


def test_evaluate_matches_refresh_and_changes_nothing():
    index = sample_index()
    registry = _expression_registry(index)
    stored = registry.to_json()
    evaluated = registry.evaluate(index)
    assert registry.to_json() == stored  # evaluate is read-only
    assert registry.refresh(index) is True
    assert evaluated == registry.mapping()
    assert evaluated["A"] == {0x1000, 0x2000} and evaluated["T"] == {0x1040}
    assert evaluated["V"] == {0x1000, 0x1040}
    assert evaluated["U"] == index.universe() - {0x1000, 0x2000, 0x3000}
    assert evaluated["OLD"] == {0x1040, 0x9999} and evaluated["GONE"] == {0x2000}


def test_evaluate_on_part_of_the_analysis_is_exact_for_its_blocks():
    full = sample_index()
    registry = _expression_registry(full)
    expected = registry.evaluate(full)
    assert registry.touched_depth() == 2  # V = TOUCHED(T) and T = TOUCHED(A) - A
    part = ViewIndex()
    part.add_function(0x1000, "main", [(0x1000, 0x1010), (0x1040, 0x1050)])
    local = registry.evaluate(part)
    for name, blocks in expected.items():
        if registry.get(name).profile is None and not registry.get(name).expression:
            assert local[name] == blocks  # kept as stored
            continue
        assert local[name] & part.universe() == blocks & part.universe(), name


def test_touched_depth_follows_operand_sets():
    registry = CoverageRegistry(0)
    assert registry.touched_depth() == 0
    a = registry.add(CoverageSet("A", frozenset({1})))
    t = registry.add(CoverageSet("T", frozenset(), KIND_EXPRESSION, "x", expression="TOUCHED(A)",
                                 bindings=(("A", a.uid),)))
    registry.add(CoverageSet("U", frozenset(), KIND_EXPRESSION, "x", expression="T | A", bindings=(("T", t.uid),)))
    assert registry.touched_depth() == 1
    registry.add(CoverageSet("W", frozenset(), KIND_EXPRESSION, "x", expression="TOUCHED(U)",
                             bindings=(("U", t.uid + 1),)))
    assert registry.touched_depth() == 2


def test_touched_depth_ignores_unparsable_expressions():
    registry = CoverageRegistry(0)
    item = CoverageSet("E", frozenset(), KIND_EXPRESSION, "x", expression="A")
    object.__setattr__(item, "expression", "TOUCHED(")  # only reachable by tampering
    registry.add(item)
    assert registry.touched_depth() == 0


# ----------------------------------------------------------- exporters


def test_inside_functions_report():
    entries = [(0x1020, 0x1024, 0x1000, "main_*"), (0x1030, 0x1031, 0x1000, "")]
    text = inside_functions_to_markdown(entries, title="Inside A", links=True)
    assert text.startswith("# Inside A (2)\n\n" + INSIDE_FUNCTIONS_NOTE)
    assert "| [`0x1020`](binaryninja://?expr=0x1020) | 4 | [main\\_\\*](binaryninja://?expr=0x1000) |" in text
    assert "| [`0x1030`](binaryninja://?expr=0x1030) | 1 | [`0x1000`](binaryninja://?expr=0x1000) |" in text
    plain = inside_functions_to_markdown(entries, limit=1)
    assert "| `0x1020` | 4 | main\\_\\* |" in plain and "1 more range is not shown." in plain
    assert "0x1030" not in plain
    assert inside_functions_to_markdown([]).endswith("None.\n\n")
    assert "set_user_indirect_branches" in INSIDE_FUNCTIONS_NOTE
    with pytest.raises(ValueError):
        inside_functions_to_markdown(entries, limit=-1)
