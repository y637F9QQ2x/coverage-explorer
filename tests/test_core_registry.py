"""Coverage set registry: naming, editing and strict JSON persistence."""

from __future__ import annotations

import json
import os
import random
import time

import pytest

from coverage_explorer.core.algebra import format_expression, parse
from coverage_explorer.core.errors import LimitError, NewerStateError, OperationCancelled, ParseError, UnknownSetError
from coverage_explorer.core.index import ViewIndex
from coverage_explorer.core.models import MAX_U64
from coverage_explorer.core.profile import CoverageProfile
from coverage_explorer.core.registry import (
    HIGHLIGHT_HEAT,
    KIND_EXPRESSION,
    KIND_FILE,
    MAX_SETS,
    STATE_FORMAT,
    STATE_VERSION,
    CoverageRegistry,
    CoverageSet,
    HighlightState,
    decode_blocks,
    encode_blocks,
    make_set,
    name_sequence_index,
)


def filled() -> CoverageRegistry:
    registry = CoverageRegistry()
    registry.add(
        CoverageSet("A", frozenset({0x401000, 0x401010}), KIND_FILE, "C:/t/a.drcov", "drcov", "target.exe", 9, 2)
    )
    registry.add(CoverageSet("B", frozenset({0x401000}), KIND_EXPRESSION, "A - C"))
    registry.highlight = HighlightState("A", "Green", frozenset({0x401000, 0x401010}))
    return registry


def test_names_follow_the_spreadsheet_sequence():
    registry = CoverageRegistry()
    names = []
    for _ in range(30):
        item = registry.add(make_set(registry, set(), kind=KIND_FILE))
        names.append(item.name)
    assert names[:3] == ["A", "B", "C"] and names[25] == "Z" and names[26:] == ["AA", "AB", "AC", "AD"]
    registry.remove("B")
    assert registry.next_name() == "AE"  # a removed name is not handed out again


def test_add_get_remove_rename():
    registry = filled()
    assert len(registry) == 2 and bool(registry) and "A" in registry and "Z" not in registry
    assert registry.names() == ["A", "B"] and [item.name for item in registry] == ["A", "B"]
    assert registry.get("B").source == "A - C"
    with pytest.raises(UnknownSetError, match="no coverage set named 'Q'"):
        registry.get("Q")
    with pytest.raises(ValueError, match="already exists"):
        registry.add(CoverageSet("A", frozenset()))
    with pytest.raises(TypeError):
        registry.add("A")  # type: ignore[arg-type]
    renamed = registry.rename("A", "trace1")
    assert renamed.blocks == frozenset({0x401000, 0x401010}) and registry.names() == ["trace1", "B"]
    assert registry.highlight is not None and registry.highlight.set_name == "trace1"
    assert registry.rename("B", "B").name == "B"
    with pytest.raises(ValueError):
        registry.rename("B", "trace1")
    with pytest.raises(ValueError):
        registry.rename("B", "not valid")
    assert registry.remove("B").name == "B" and registry.names() == ["trace1"]
    assert registry.mapping() == {"trace1": frozenset({0x401000, 0x401010})}


def test_set_count_is_capped():
    registry = CoverageRegistry()
    for _ in range(MAX_SETS):
        registry.add(make_set(registry, set(), kind=KIND_FILE))
    with pytest.raises(ValueError, match="at most"):
        registry.add(CoverageSet("ZZZ", frozenset()))


def test_coverage_set_validation():
    with pytest.raises(ValueError):
        CoverageSet("bad name", frozenset())
    with pytest.raises(ValueError):
        CoverageSet("A", frozenset(), kind="other")
    with pytest.raises(ValueError):
        CoverageSet("A", frozenset({-1}))
    with pytest.raises(ValueError):
        CoverageSet("A", frozenset({True}))
    with pytest.raises(ValueError):
        CoverageSet("A", frozenset(), records=-1)
    with pytest.raises(ValueError):
        CoverageSet("A", frozenset(), source="x" * 5000)
    with pytest.raises(ValueError):
        CoverageSet("A", frozenset(), module=None)  # type: ignore[arg-type]
    assert CoverageSet("A", {1, 2}).blocks == frozenset({1, 2})  # type: ignore[arg-type]
    clipped = make_set(CoverageRegistry(), {1}, kind=KIND_EXPRESSION, source="A|" * 3000, module="m" * 5000)
    assert len(clipped.source) == 4096 and clipped.source.endswith("...") and len(clipped.module) == 4096


def test_block_delta_encoding():
    assert encode_blocks([]) == [] and decode_blocks([]) == frozenset()
    assert encode_blocks([30, 10, 20, 10]) == [10, 10, 10]
    assert decode_blocks([10, 10, 10]) == frozenset({10, 20, 30})
    assert decode_blocks(encode_blocks({0, MAX_U64})) == frozenset({0, MAX_U64})
    for bad in ([1, 0], [-1], [1.5], [True], ["1"], [MAX_U64, 1], "1,2", None):
        with pytest.raises(ParseError):
            decode_blocks(bad)


def test_json_round_trip():
    registry = filled()
    text = registry.to_json()
    again = CoverageRegistry.from_json(text)
    assert list(again) == list(registry)
    assert again.highlight == registry.highlight
    assert again.to_json() == text
    document = json.loads(text)
    assert document["format"] == STATE_FORMAT and document["sets"][0]["blocks"] == [0x401000, 0x10]
    empty = CoverageRegistry.from_json(CoverageRegistry().to_json())
    assert len(empty) == 0 and empty.highlight is None


def _document(**changes) -> str:
    document = json.loads(filled().to_json())
    document.update(changes)
    return json.dumps(document)


def _with_set(**changes) -> str:
    document = json.loads(filled().to_json())
    document["sets"][0].update(changes)
    return json.dumps(document)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[]",
        "null",
        '{"format": "other", "version": 1, "sets": []}',
        _document(version=3),
        _document(version=True),
        _document(sets={}),
        _document(sets=[1]),
        _document(highlight=[]),
        _document(highlight={"set": 1, "color": "Green", "blocks": []}),
        _document(highlight={"set": "A", "color": "Green", "blocks": [1, 0]}),
        _with_set(name="no spaces"),
        _with_set(name=None),
        _with_set(kind="weird"),
        _with_set(blocks=[5, 0]),
        _with_set(blocks="5"),
        _with_set(records=-1),
        _with_set(records=1.5),
        _with_set(unmapped=True),
        _with_set(source=7),
        _with_set(module="m" * 5000),
        json.dumps({"format": STATE_FORMAT, "version": 1, "sets": [{"name": "A", "kind": "file", "blocks": []}] * 2}),
        "[" * 100 + "]" * 100,
        '{"format": "' + STATE_FORMAT + '", "version": 1, "sets": [], "x": ' + "[" * 20 + "]" * 20 + "}",
        '{"format": "'
        + STATE_FORMAT
        + '", "version": 1, "sets": [{"name": "A", "kind": "file", "blocks": [1'
        + "0" * 5000
        + "]}]}",
    ],
)
def test_corrupt_state_raises_parse_error(text):
    with pytest.raises(ParseError):
        CoverageRegistry.from_json(text)


def test_state_limits():
    too_many = json.dumps({"format": STATE_FORMAT, "version": 1, "sets": [{}] * (MAX_SETS + 1)})
    with pytest.raises(LimitError):
        CoverageRegistry.from_json(too_many)
    with pytest.raises(ParseError):
        CoverageRegistry.from_json(None)  # type: ignore[arg-type]


def test_brackets_inside_strings_do_not_count_as_nesting():
    registry = CoverageRegistry()
    registry.add(CoverageSet("A", frozenset({1}), KIND_EXPRESSION, "[" * 50 + '"\\' + "{" * 50))
    assert CoverageRegistry.from_json(registry.to_json()).get("A").source == "[" * 50 + '"\\' + "{" * 50


def _depth(value: object) -> int:
    if isinstance(value, list):
        return 1 + max((_depth(item) for item in value), default=0)
    if isinstance(value, dict):
        return 1 + max((_depth(item) for item in value.values()), default=0)
    return 0


_TRICKY_TEXT = ["[", "]", "{", "}", '"', "\\", '\\"', '"\\', "\\\\", "\\n", "é", "\u2028", "x", " ", ",", ":"]


def _random_json(rng: random.Random, depth: int = 0) -> object:
    choice = rng.randrange(6 if depth < 7 else 3)
    if choice == 0:
        return "".join(rng.choice(_TRICKY_TEXT) for _ in range(rng.randint(0, 8)))
    if choice == 1:
        return rng.choice([0, -1, 1.5, True, None, 10**20])
    if choice == 2:
        return ""
    if choice == 3:
        return [_random_json(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    keys = ["".join(rng.choice(_TRICKY_TEXT) for _ in range(rng.randint(0, 4))) for _ in range(rng.randint(0, 3))]
    return {key: _random_json(rng, depth + 1) for key in keys}


def test_the_nesting_check_agrees_with_the_parsed_depth():
    from coverage_explorer.core.registry import _json_depth_ok

    rng = random.Random(5)
    for _ in range(3000):
        document = _random_json(rng)
        text = json.dumps(document, ensure_ascii=rng.random() < 0.5, indent=rng.choice([None, 1]))
        depth = _depth(json.loads(text))
        for limit in range(10):
            assert _json_depth_ok(text, limit) == (depth <= limit), (text, limit)
    # Escapes next to quotes and brackets: an escaped quote never ends a string, an escaped backslash does not
    # escape the closing quote.
    assert _json_depth_ok(json.dumps(['\\', '"[[[', "\\\\\\", '\\"{{']), 1)
    assert not _json_depth_ok(json.dumps([['\\'], '"']), 1)


@pytest.mark.skipif(not os.environ.get("COVERAGE_EXPLORER_PERF"), reason="set COVERAGE_EXPLORER_PERF=1 to run")
@pytest.mark.parametrize("body", ["a" * (64 << 20), '\\"' * (32 << 20)])
def test_large_crafted_states_are_refused_quickly(body):
    text = '"' + body + '"'  # one huge string: a valid JSON document, but not a stored state
    started = time.perf_counter()
    with pytest.raises(ParseError):
        CoverageRegistry.from_json(text)
    assert time.perf_counter() - started < 3


def test_a_state_of_a_newer_version_is_told_apart_from_a_corrupt_one():
    newer = json.dumps({"format": STATE_FORMAT, "version": STATE_VERSION + 1, "sets": []})
    with pytest.raises(NewerStateError, match="newer than") as raised:
        CoverageRegistry.from_json(newer)
    assert isinstance(raised.value, ParseError)  # callers that only know ParseError still refuse it
    for version in (0, "2", True, None, 1.5, -3):
        with pytest.raises(ParseError) as raised:
            CoverageRegistry.from_json(json.dumps({"format": STATE_FORMAT, "version": version, "sets": []}))
        assert not isinstance(raised.value, NewerStateError), version


def test_state_that_could_not_be_read_back_is_never_written(monkeypatch):
    from coverage_explorer.core import registry as registry_module

    registry = filled()
    monkeypatch.setattr(registry_module, "MAX_STATE_SIZE", len(registry.to_json()) - 1)
    with pytest.raises(LimitError, match="the limit is"):
        registry.to_json()


# ------------------------------------------------------------ version 2


def test_names_are_never_handed_out_twice():
    registry = CoverageRegistry()
    for _ in range(3):
        registry.add(make_set(registry, set(), kind=KIND_FILE))
    registry.remove("C")
    registry.remove("A")
    assert registry.next_name() == "D"  # neither A nor C comes back
    registry.add(CoverageSet("custom", frozenset()))
    assert registry.next_name() == "D"
    again = CoverageRegistry.from_json(registry.to_json())
    assert again.next_name() == "D"  # the counter is stored


def test_reserved_words_are_skipped_and_refused():
    registry = CoverageRegistry()
    registry.add(CoverageSet("ALK", frozenset()))
    assert registry.next_name() == "ALM"  # never "ALL"
    with pytest.raises(ValueError, match="reserved"):
        registry.add(CoverageSet("all", frozenset()))
    with pytest.raises(ValueError, match="reserved"):
        registry.rename("ALK", "Touched")


def test_name_sequence_index():
    assert [name_sequence_index(name) for name in ("A", "Z", "AA", "AZ", "BA", "ZZ", "AAA")] == [
        0, 25, 26, 51, 52, 701, 702
    ]
    assert name_sequence_index("a") is None and name_sequence_index("A1") is None
    assert name_sequence_index("") is None and name_sequence_index(5) is None  # type: ignore[arg-type]


def test_uids_are_assigned_and_kept_unique():
    registry = CoverageRegistry()
    first = registry.add(CoverageSet("A", frozenset()))
    second = registry.add(CoverageSet("B", frozenset(), uid=first.uid))  # a used id is replaced
    third = registry.add(CoverageSet("C", frozenset(), uid=40))
    assert (first.uid, second.uid, third.uid) == (1, 2, 40) and registry.next_uid() == 41
    assert registry.by_uid(40) is third and registry.by_uid(99) is None
    with pytest.raises(ValueError):
        CoverageSet("D", frozenset(), uid=-1)


def test_new_set_fields_are_validated():
    with pytest.raises(TypeError):
        CoverageSet("A", frozenset(), profile="ranges")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        CoverageSet("A", frozenset(), bindings=(("bad name", 1),))
    with pytest.raises(ValueError):
        CoverageSet("A", frozenset(), bindings=(("A",),))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        CoverageSet("A", frozenset(), files=-1)
    with pytest.raises(ValueError):
        CoverageSet("A", frozenset(), expression=7)  # type: ignore[arg-type]
    assert CoverageSet("A", frozenset(), bindings=[["B", 2]]).bindings == (("B", 2),)  # type: ignore[arg-type]
    assert CoverageSet("A", frozenset(), source="C:\\cov\\run.drcov").source_name == "run.drcov"
    assert CoverageSet("A", frozenset(), kind=KIND_EXPRESSION, source="B - C").source_name == "B - C"


def _index() -> ViewIndex:
    index = ViewIndex()
    index.add_function(0x1000, "f", [(0x1000, 0x1010), (0x1010, 0x1020)])
    index.add_function(0x2000, "g", [(0x2000, 0x2010)])
    return index


def _expression_registry() -> CoverageRegistry:
    registry = CoverageRegistry()
    profile = CoverageProfile.from_records([(0x1000, 0x1004), (0x1018, 0x1018)])
    registry.add(CoverageSet("A", frozenset({0x1000}), profile=profile, records=2))
    registry.add(CoverageSet("B", frozenset({0x2000}), profile=CoverageProfile.from_records([(0x2000, 0x2001)])))
    node = parse("a | B")
    registry.add(
        CoverageSet(
            "C",
            frozenset({0x1000, 0x2000}),
            KIND_EXPRESSION,
            "A | B",
            expression=format_expression(node),
            bindings=registry.bindings_for(node),
        )
    )
    return registry


def test_bindings_follow_the_sets_not_their_names():
    registry = _expression_registry()
    assert registry.get("C").bindings == (("a", 1), ("B", 2))
    with pytest.raises(UnknownSetError):
        registry.bindings_for(parse("A | Q"))
    assert registry.bindings_for(parse("ALL - A")) == (("A", 1),)
    assert registry.dependents("A") == ["C"] and registry.dependents("C") == []
    registry.rename("A", "run1")
    assert registry.get("C").source == "run1 | B" and registry.get("C").expression == "a | B"
    assert registry.missing_operands(registry.get("C")) == []
    registry.remove("B")
    assert registry.missing_operands(registry.get("C")) == ["B"]
    assert registry.summaries()[-1] == {
        "name": "C",
        "kind": KIND_EXPRESSION,
        "blocks": 2,
        "source": "run1 | B",
        "operands": ["run1"],
    }


def test_refresh_maps_sets_onto_a_new_analysis():
    registry = _expression_registry()
    index = _index()
    assert registry.refresh(index) is True  # A also covers 0x1010 through the address 0x1018
    assert registry.get("A").blocks == frozenset({0x1000, 0x1010}) and registry.get("A").unmapped == 0
    assert registry.get("C").blocks == frozenset({0x1000, 0x1010, 0x2000})
    assert registry.refresh(index) is False  # nothing changed the second time
    split = ViewIndex()  # reanalysis split 0x1000 and lost g
    split.add_function(0x1000, "f", [(0x1000, 0x1002), (0x1002, 0x1010), (0x1010, 0x1020)])
    assert registry.refresh(split) is True
    assert registry.get("A").blocks == frozenset({0x1000, 0x1002, 0x1010})
    assert registry.get("B").blocks == frozenset() and registry.get("B").unmapped == 1
    assert registry.get("C").blocks == frozenset({0x1000, 0x1002, 0x1010})


def test_refresh_keeps_sets_it_cannot_recompute():
    registry = _expression_registry()
    registry.add(CoverageSet("D", frozenset({0x9999})))  # basic blocks only (state format 1): no profile
    registry.add(CoverageSet("E", frozenset({0x1000}), KIND_EXPRESSION, "A - Q", expression="A - Q",
                             bindings=(("A", 1), ("Q", 77))))
    registry.add(CoverageSet("F", frozenset({5}), KIND_EXPRESSION, "~A", expression="~A", bindings=(("A", 1),)))
    registry.add(CoverageSet("G", frozenset({6}), KIND_EXPRESSION, "A", expression="TOUCHED(", bindings=(("A", 1),)))
    registry.refresh(_index())
    assert registry.get("D").blocks == frozenset({0x9999})
    assert registry.get("E").blocks == frozenset({0x1000})  # operand 77 does not exist
    assert registry.get("F").blocks == frozenset({0x2000})  # ALL minus A, recomputed
    assert registry.get("G").blocks == frozenset({6})  # a broken expression keeps its blocks


def test_version_2_round_trip_with_profiles_expressions_and_highlight():
    registry = _expression_registry()
    registry.image_base = 0x1000
    registry.highlight = HighlightState(
        "A",
        "Red",
        frozenset({0x1000, 0x1010}),
        HIGHLIGHT_HEAT,
        {0x1010: 200},
        {0x1000: (0, 4, 0, 0, 0, 0, 0, 255)},
        {0x2004: 0x2000},
        {0x2004: (2, 0, 0, 0, 1, 2, 3, 255)},
    )
    text = registry.to_json()
    again = CoverageRegistry.from_json(text)
    assert list(again) == list(registry) and again.highlight == registry.highlight
    assert again.to_json() == text and again.image_base == 0x1000
    document = json.loads(text)
    assert document["version"] == STATE_VERSION and document["image_base"] == 0x1000
    assert document["sets"][0]["profile"] == {"ranges": [0x1000, 4, 1], "points": [0x1018, 1]}
    assert document["sets"][2]["bindings"] == [["a", 1], ["B", 2]]
    assert document["highlight"]["heat"] == [0, 200]


def test_a_rebased_view_moves_every_address():
    registry = _expression_registry()
    registry.image_base = 0x1000
    registry.highlight = HighlightState(
        "A", "Green", frozenset({0x1000}), previous={0x1000: (0, 1, 0, 0, 0, 0, 0, 255)},
        instructions={0x2004: 0x2000}, instruction_previous={0x2004: (0, 3, 0, 0, 0, 0, 0, 255)},
        mixes={0x1000: 9}, style=HIGHLIGHT_HEAT,
    )
    moved = CoverageRegistry.from_json(registry.to_json(), image_base=0x7FF000001000)
    delta = 0x7FF000000000
    assert moved.image_base == 0x7FF000001000
    assert moved.get("A").blocks == frozenset({0x1000 + delta})
    assert moved.get("A").profile == registry.get("A").profile.shifted(delta)
    assert moved.highlight.blocks == frozenset({0x1000 + delta})
    assert moved.highlight.previous == {0x1000 + delta: (0, 1, 0, 0, 0, 0, 0, 255)}
    assert moved.highlight.instructions == {0x2004 + delta: 0x2000 + delta}
    assert moved.highlight.instruction_previous == {0x2004 + delta: (0, 3, 0, 0, 0, 0, 0, 255)}
    assert moved.highlight.mixes == {0x1000 + delta: 9}
    back = CoverageRegistry.from_json(moved.to_json(), image_base=0x1000)
    assert back.get("A") == registry.get("A") and back.highlight == registry.highlight
    lower = CoverageRegistry.from_json(registry.to_json(), image_base=0)  # addresses below 0 are dropped
    assert lower.get("A").blocks == frozenset({0}) and lower.get("B").blocks == frozenset({0x1000})


def test_version_1_documents_are_migrated():
    document = {
        "format": STATE_FORMAT,
        "version": 1,
        "sets": [
            {"name": "A", "kind": "file", "source": "a.drcov", "records": 3, "unmapped": 1, "blocks": [0x401000]},
            {"name": "C", "kind": "expression", "source": "A - A", "blocks": []},
        ],
        "highlight": {"set": "A", "color": "Green", "blocks": [0x401000]},
    }
    registry = CoverageRegistry.from_json(json.dumps(document), image_base=0x400000)
    assert registry.names() == ["A", "C"] and registry.image_base == 0x400000
    assert registry.get("A").blocks == frozenset({0x401000}) and registry.get("A").profile is None
    assert [item.uid for item in registry] == [1, 2] and registry.next_name() == "D"
    assert registry.highlight == HighlightState("A", "Green", frozenset({0x401000}))
    assert json.loads(registry.to_json())["version"] == STATE_VERSION
    assert CoverageRegistry.from_json(json.dumps(document)).image_base == 0


def _v2(**changes) -> str:
    document = json.loads(_expression_registry().to_json())
    for key, value in changes.items():
        if key.startswith("set_"):
            document["sets"][0][key[4:]] = value
        else:
            document[key] = value
    return json.dumps(document)


_HIGHLIGHT = {"set": "A", "color": "Green", "blocks": [1, 1]}


@pytest.mark.parametrize(
    "text",
    [
        _v2(version=3),
        _v2(image_base=None),
        _v2(image_base=-1),
        _v2(next_uid="1"),
        _v2(name_counter=-2),
        _v2(set_profile=[]),
        _v2(set_profile={"ranges": [1, 2]}),
        _v2(set_profile={"ranges": [1, 0, 1]}),
        _v2(set_profile={"points": [1, 0]}),
        _v2(set_bindings={}),
        _v2(set_bindings=[["A"]]),
        _v2(set_bindings=[["bad name", 1]]),
        _v2(set_bindings=[["A", -1]]),
        _v2(set_expression=5),
        _v2(set_expression="A |"),
        _v2(set_files=-1),
        _v2(highlight=dict(_HIGHLIGHT, style="sparkly")),
        _v2(highlight=dict(_HIGHLIGHT, heat=[1])),
        _v2(highlight=dict(_HIGHLIGHT, heat=[1, 300])),
        _v2(highlight=dict(_HIGHLIGHT, heat={})),
        _v2(highlight=dict(_HIGHLIGHT, instructions=[5], functions=[])),
        _v2(highlight=dict(_HIGHLIGHT, instructions=[5], functions=[-1])),
        _v2(highlight=dict(_HIGHLIGHT, functions={})),
        _v2(highlight=dict(_HIGHLIGHT, previous=[[1, 0, 0]])),
        _v2(highlight=dict(_HIGHLIGHT, previous=[[9, 0, 1, 0, 0, 0, 0, 0, 255]])),
        _v2(highlight=dict(_HIGHLIGHT, previous=[[1, 0, 1, 0, 0, 0, 0, 0, 70000]])),
        _v2(highlight=dict(_HIGHLIGHT, previous={})),
        _v2(highlight=dict(_HIGHLIGHT, previous=["x"])),
        _v2(highlight=dict(_HIGHLIGHT, instructions=[5], functions=[1],
                           instruction_previous=[[6, 0, 1, 0, 0, 0, 0, 0, 255]])),
    ],
)
def test_corrupt_version_2_state_raises_parse_error(text):
    with pytest.raises(ParseError):
        CoverageRegistry.from_json(text)


def test_highlight_state_validation_and_painted_count():
    state = HighlightState("A", "Green", frozenset({1, 2}), instructions={7: 0})
    assert state.painted == 3
    for kwargs in (
        {"style": "x"},
        {"mixes": {3: 1}},
        {"mixes": {1: 256}},
        {"previous": {3: (0,) * 8}},
        {"previous": {1: (0,) * 7}},
        {"previous": {1: [0] * 8}},
        {"instructions": {-1: 0}},
        {"instruction_previous": {8: (0,) * 8}},
    ):
        with pytest.raises(ValueError):
            HighlightState("A", "Green", frozenset({1, 2}), **kwargs)
    assert HighlightState("A", "Green", frozenset({MAX_U64})).shifted(1).blocks == frozenset()
    assert state.shifted(-1).instructions == {}  # its function would start below 0


def test_registry_rejects_an_invalid_image_base():
    with pytest.raises(ValueError):
        CoverageRegistry(-1)


def test_replace_keeps_the_position():
    registry = filled()
    registry.replace(CoverageSet("A", frozenset({5}), uid=registry.get("A").uid))
    assert registry.names() == ["A", "B"] and registry.get("A").blocks == frozenset({5})
    with pytest.raises(UnknownSetError):
        registry.replace(CoverageSet("Q", frozenset()))


def test_display_falls_back_to_the_stored_source():
    registry = CoverageRegistry()
    registry.add(CoverageSet("A", frozenset()))
    item = registry.add(
        CoverageSet("B", frozenset(), KIND_EXPRESSION, "kept", expression="A |", bindings=(("A", 1),))
    )
    assert registry._display(item) == "kept"


# -- uids at the 64-bit limit; cancelling a refresh


def test_a_uid_sequence_at_the_64_bit_limit_keeps_the_state_loadable():
    for text in (_document(next_uid=MAX_U64), _with_set(uid=MAX_U64)):
        registry = CoverageRegistry.from_json(text)
        for name in ("N1", "N2", "N3"):
            registry.add(CoverageSet(name, frozenset({1})))
        uids = [item.uid for item in registry]
        assert len(set(uids)) == len(uids) and all(0 < uid <= MAX_U64 for uid in uids)
        again = CoverageRegistry.from_json(registry.to_json())  # never writes a next_uid from_json refuses
        assert [item.uid for item in again] == uids
        again.add(CoverageSet("N4", frozenset()))
        assert len({item.uid for item in again}) == len(again)


def test_an_exhausted_uid_sequence_never_reuses_a_uid_an_expression_still_names():
    registry = _expression_registry()
    removed = registry.get("A").uid
    registry.remove("A")
    registry._next_uid = MAX_U64
    added = registry.add(CoverageSet("N", frozenset()))
    assert added.uid != removed and added.uid not in {item.uid for item in registry if item is not added}
    assert registry.missing_operands(registry.get("C")) == ["a"]


def test_a_cancelled_refresh_changes_nothing():
    registry = _expression_registry()
    index = _index()
    with pytest.raises(OperationCancelled):
        registry.refresh(index, cancelled=lambda: True)
    assert registry.analysis != index.fingerprint()
    with pytest.raises(OperationCancelled):
        registry.evaluate(index, cancelled=lambda: True)
    assert registry.refresh(index, cancelled=lambda: False) and registry.analysis == index.fingerprint()


def test_from_json_counts_what_a_rebase_drops():
    top = MAX_U64 + 1
    registry = CoverageRegistry(0)
    profile = CoverageProfile([(0x1000, 0x1010, 1), (top - 0x10, top, 1)], [(top - 4, 1)])
    registry.add(
        CoverageSet(
            "A",
            frozenset({0x1000, top - 0x10}),
            profile=profile,
            block_hits={(0x1000, 0x1010): 2, (top - 0x10, top): 3},
        )
    )
    registry.highlight = HighlightState("A", "Green", frozenset({0x1000, top - 0x10}))
    text = registry.to_json()
    assert CoverageRegistry.from_json(text, image_base=0).rebase_dropped == 0
    moved = CoverageRegistry.from_json(text, image_base=0x100)
    item = moved.get("A")
    assert item.blocks == frozenset({0x1100}) and item.block_hits == {(0x1100, 0x1110): 2}
    assert moved.highlight.blocks == frozenset({0x1100})
    # One block, one hit count, one range, one point and one highlighted block.
    assert moved.rebase_dropped == 5
    assert CoverageRegistry(0).rebase_dropped == 0


def test_refresh_reports_expression_sets_it_could_not_evaluate_again():
    index = ViewIndex()
    index.add_function(0x1000, "f", [(0x1000, 0x1010), (0x1010, 0x1020)])
    registry = CoverageRegistry(0)
    a = registry.add(CoverageSet("A", frozenset({0x1000}), profile=CoverageProfile([(0x1000, 0x1004, 1)])))
    # The bindings do not cover B, so evaluating the expression again fails.
    registry.add(
        CoverageSet("C", frozenset({0x1010}), kind=KIND_EXPRESSION, expression="A | B", bindings=(("A", a.uid),))
    )
    assert registry.evaluation_failures == {}
    assert registry.refresh(index) is True
    assert registry.get("C").blocks == frozenset({0x1010})  # kept as stored
    assert set(registry.evaluation_failures) == {"C"} and "B" in registry.evaluation_failures["C"]
    assert registry.evaluate(index)["C"] == frozenset({0x1010}) and set(registry.evaluation_failures) == {"C"}
    registry.remove("C")
    registry.evaluate(index)
    assert registry.evaluation_failures == {}


@pytest.mark.parametrize("uids", [(1, 1), (0, 2), (3, 0)])
def test_from_json_refuses_zero_or_duplicate_uids(uids):
    registry = CoverageRegistry(0)
    registry.add(CoverageSet("A", frozenset({0x10})))
    registry.add(CoverageSet("B", frozenset({0x20})))
    document = json.loads(registry.to_json())
    for item, uid in zip(document["sets"], uids):
        item["uid"] = uid
    with pytest.raises(ParseError, match="uid"):
        CoverageRegistry.from_json(json.dumps(document))
    # Version 1 documents have no uids: their sets are numbered when read.
    document["version"] = 1
    for item in document["sets"]:
        item.pop("uid")
    assert [item.uid for item in CoverageRegistry.from_json(json.dumps(document))] == [1, 2]
