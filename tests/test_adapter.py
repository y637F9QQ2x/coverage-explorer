"""bn_adapter against the fake Binary Ninja API."""

from __future__ import annotations

import gc
import json
import os
import threading

import binaryninja as bn
import pytest
from samples import ALL_BLOCKS, LOOP_BLOCKS, MAIN_BLOCKS, VIEW_BASE, VIEW_SIZE, view_drcov

from coverage_explorer import bn_adapter as adapter
from coverage_explorer.core.errors import LimitError, ParseError
from coverage_explorer.core.index import ViewIndex
from coverage_explorer.core.models import FORMAT_ADDRESS_LIST, FORMAT_DRCOV, FORMAT_MODULE_OFFSET, FrontierEntry, Module
from coverage_explorer.core.parsers import ParseLimits, parse_address_list, parse_drcov, parse_module_offset_text
from coverage_explorer.core.registry import (
    KIND_EXPRESSION,
    MAX_SETS,
    CoverageRegistry,
    CoverageSet,
    HighlightState,
    make_set,
)

GREEN = bn.HighlightStandardColor.GreenHighlightColor
NONE = bn.HighlightStandardColor.NoHighlightColor


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def colors(view) -> dict[int, object]:
    return {block.start: block.highlight.color for block in view.all_blocks() if block.highlight.color != NONE}


# ------------------------------------------------------------------- views


def test_highlight_color_names():
    assert adapter.highlight_color("Green") == GREEN
    assert adapter.highlight_color("Orange") == bn.HighlightStandardColor.OrangeHighlightColor
    assert adapter.highlight_color("NoHighlight") == GREEN and adapter.highlight_color("") == GREEN
    assert all(
        isinstance(adapter.highlight_color(name), bn.HighlightStandardColor) for name in adapter.HIGHLIGHT_COLORS
    )


def test_view_path_and_binary_module(view, tmp_path):
    assert adapter.view_path(view) == str(tmp_path / "target.exe")
    assert adapter.binary_module(view) == Module(0, "target.exe", VIEW_BASE, VIEW_SIZE, str(tmp_path / "target.exe"))
    database = bn.FakeBinaryView(b"\x00" * 16, start=0x1000, file=bn.FakeFileMetadata("C:/db/x.bndb", "C:/bin/x.exe"))
    assert adapter.view_path(database) == "C:/bin/x.exe" and adapter.binary_module(database).name == "x.exe"
    unnamed = bn.FakeBinaryView(b"", file=bn.FakeFileMetadata(""))
    assert adapter.view_path(unnamed) == "" and adapter.binary_module(unnamed) == Module(0, "", 0, 0, "")

    class Broken:
        @property
        def original_filename(self):
            raise RuntimeError("closed")

        filename = "  /fallback/name  "

    broken = bn.FakeBinaryView(b"")
    broken.file = Broken()
    assert adapter.view_path(broken) == "/fallback/name"


def test_function_names_and_blocks(view):
    main = view.get_function_at(0x401000)
    assert adapter.function_name(main) == "main"
    assert adapter.function_name(view.add_function(0x404000, None)) == "sub_404000"

    class Nameless:
        start = 0x10

        @property
        def name(self):
            raise RuntimeError("no name")

    assert adapter.function_name(Nameless()) == "sub_10"
    assert adapter.function_blocks(main) == [
        (0x401000, 0x401010),
        (0x401010, 0x401020),
        (0x401020, 0x401030),
        (0x401030, 0x401040),
    ]


def test_build_index(view):
    index = adapter.build_index(view)
    assert [(info.start, info.name, len(info.blocks)) for info in index.functions] == [
        (0x401000, "main", 4),
        (0x402000, "loop", 3),
        (0x403000, "leaf", 1),
    ]
    assert index.block_starts() == set(ALL_BLOCKS)
    assert index.edges()[0x401000] == [0x401010, 0x401020] and index.edges()[0x402008] == [0x402008, 0x402010]
    with pytest.raises(adapter.OperationCancelled):
        adapter.build_index(view, cancelled=lambda: True)


# ------------------------------------------------------------------- files


def test_read_file(tmp_path):
    path = write(tmp_path, "a.bin", b"12345")
    assert adapter.read_file(path, 5) == b"12345"
    with pytest.raises(LimitError, match="a.bin is 5 bytes; the limit is 4 bytes"):
        adapter.read_file(path, 4)
    with pytest.raises(adapter.AdapterError, match="cannot read"):
        adapter.read_file(str(tmp_path / "missing.bin"), 10)


def test_read_file_rechecks_the_size_while_reading(tmp_path, monkeypatch):
    path = write(tmp_path, "grows.bin", b"x" * 10)
    monkeypatch.setattr(adapter.os.path, "getsize", lambda _: 1)  # the file grew after the check
    with pytest.raises(LimitError):
        adapter.read_file(path, 5)


def test_write_file_is_atomic(tmp_path, monkeypatch):
    target = tmp_path / "out.txt"
    target.write_bytes(b"old")
    adapter.write_file(str(target), b"new contents")
    assert target.read_bytes() == b"new contents"
    assert [entry.name for entry in tmp_path.iterdir()] == ["out.txt"]

    def failing_replace(source, destination):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(adapter.os, "replace", failing_replace)
    with pytest.raises(adapter.AdapterError, match="Permission denied"):
        adapter.write_file(str(target), b"lost")
    assert target.read_bytes() == b"new contents"
    assert [entry.name for entry in tmp_path.iterdir()] == ["out.txt"]  # the temporary file was removed
    with pytest.raises(adapter.AdapterError, match="cannot write"):
        adapter.write_file(str(tmp_path / "no" / "such" / "dir.txt"), b"x")


# ------------------------------------------------------------- persistence


def test_state_lock_is_per_session(view):
    lock = adapter.state_lock(view)
    assert isinstance(lock, type(threading.RLock())) and adapter.state_lock(view) is lock
    other = bn.FakeBinaryView(b"")
    assert adapter.state_lock(other) is not lock
    with lock:
        with adapter.state_lock(view):  # re-entrant
            pass


def test_state_locks_are_forgotten_once_nobody_holds_them(view):
    key = view.file.session_id
    lock = adapter.state_lock(view)
    gc.collect()
    assert adapter.state_lock(view) is lock and key in adapter._LOCKS  # stable while it is referenced
    with adapter.state_lock(view):
        del lock
        gc.collect()
        assert key in adapter._LOCKS  # a ``with`` block keeps its lock alive
    gc.collect()
    assert key not in adapter._LOCKS


def test_registry_round_trip_through_metadata(view):
    assert len(adapter.load_registry(view)) == 0 and adapter.set_count(view) == 0
    registry = CoverageRegistry()
    registry.add(CoverageSet("A", frozenset({0x401000})))
    adapter.save_registry(view, registry)
    assert adapter.set_count(view) == 1
    assert adapter.load_registry(view).mapping() == {"A": frozenset({0x401000})}
    assert view.metadata[adapter.COUNT_KEY] == 1 and isinstance(view.metadata[adapter.STATE_KEY], str)


@pytest.mark.parametrize("stored", ["{not json", 12345, ["list"]])
def test_corrupt_state_is_quarantined(view, stored):
    view.store_metadata(adapter.STATE_KEY, stored)
    view.store_metadata(adapter.COUNT_KEY, 3)
    registry = adapter.load_registry(view)
    assert len(registry) == 0
    kept = view.query_metadata(adapter.CORRUPT_KEY)
    assert kept == (stored if isinstance(stored, str) else repr(stored))
    assert adapter.STATE_KEY not in view.metadata and adapter.set_count(view) == 0
    assert any("could not be read" in message for message in bn.find_logs("error"))


def test_newer_state_is_refused_and_kept(view):
    newer = '{"format": "coverage-explorer-state", "version": 9, "sets": []}'
    view.store_metadata(adapter.STATE_KEY, newer)
    view.store_metadata(adapter.COUNT_KEY, 3)
    view.store_metadata(adapter.SUMMARY_KEY, '[{"name": "A", "kind": "file", "blocks": 1, "source": "a"}]')
    view.store_metadata(adapter.HIGHLIGHT_KEY, "A")
    before = view.metadata
    with pytest.raises(adapter.AdapterError, match="stored by a newer version of Coverage Explorer"):
        adapter.load_registry(view)
    # Nothing is quarantined, reset or written: an older build must not destroy the newer build's sets.
    assert view.metadata == before
    assert view.query_metadata(adapter.STATE_KEY) == newer
    assert adapter.CORRUPT_KEY not in view.metadata
    with pytest.raises(adapter.AdapterError):
        adapter.open_state(view)  # the commands stop before they could save anything
    assert view.metadata == before and not bn.find_logs("error")


def test_large_corrupt_state_is_kept_in_full(view):
    broken = "{broken" + "x" * (2 << 20)
    view.store_metadata(adapter.STATE_KEY, broken)
    assert len(adapter.load_registry(view)) == 0
    assert view.query_metadata(adapter.CORRUPT_KEY) == broken
    assert any("a copy was kept" in message for message in bn.find_logs("error"))


def test_a_huge_non_string_state_is_kept_truncated(view, monkeypatch):
    monkeypatch.setattr(adapter, "_CORRUPT_COPY_LIMIT", 10)
    view.store_metadata(adapter.STATE_KEY, list(range(100)))
    assert len(adapter.load_registry(view)) == 0
    assert view.query_metadata(adapter.CORRUPT_KEY) == repr(list(range(100)))[:10]
    assert any("a truncated copy was kept" in message for message in bn.find_logs("error"))


@pytest.mark.parametrize(
    "failure",
    [
        TypeError("unknown metadata type"),
        RecursionError("nested too deeply"),
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
        ValueError("undecodable"),
    ],
)
def test_unreadable_state_metadata_is_refused_and_kept(view, monkeypatch, failure):
    stored = CoverageRegistry()
    stored.add(CoverageSet("A", frozenset({0x401000})))
    adapter.save_registry(view, stored)
    before = view.metadata
    original = view.query_metadata

    def query(key):
        if key == adapter.STATE_KEY:
            raise failure
        return original(key)

    monkeypatch.setattr(view, "query_metadata", query)
    with pytest.raises(adapter.AdapterError, match="cannot be read from the database") as raised:
        adapter.load_registry(view)
    assert adapter.STATE_KEY in str(raised.value) and "Nothing was changed" in str(raised.value)
    with pytest.raises(adapter.AdapterError, match="cannot be read from the database"):
        adapter.open_state(view)  # the commands stop before they could save an empty state over the sets
    # Nothing is quarantined (nothing could be copied), reset or written: the stored sets survive.
    assert view.metadata == before and adapter.CORRUPT_KEY not in view.metadata
    monkeypatch.setattr(view, "query_metadata", original)
    registry, index = adapter.open_state(view)  # once the state can be read again, the sets are all there
    assert registry.mapping() == {"A": frozenset({0x401000})} and index.block_count == len(ALL_BLOCKS)


def test_other_state_metadata_failures_propagate_and_keep_the_sets(view, monkeypatch):
    stored = CoverageRegistry()
    stored.add(CoverageSet("A", frozenset({0x401000})))
    adapter.save_registry(view, stored)
    before = view.metadata
    original = view.query_metadata

    def query(key):
        if key == adapter.STATE_KEY:
            raise RuntimeError("the view is closed")
        return original(key)

    monkeypatch.setattr(view, "query_metadata", query)
    for read in (adapter.load_registry, adapter.open_state):
        with pytest.raises(RuntimeError, match="the view is closed"):
            read(view)  # not taken for an empty state that the next save would store
    assert view.metadata == before
    monkeypatch.setattr(view, "query_metadata", original)
    assert adapter.load_registry(view).mapping() == {"A": frozenset({0x401000})}


# ---------------------------------------------------------- decoded state cache


@pytest.fixture
def parses(monkeypatch):
    """Counts the decodes of the stored state (``CoverageRegistry.from_json`` calls)."""
    calls: list[str] = []
    original = CoverageRegistry.from_json

    def counting(cls, text, image_base=None):
        calls.append(text)
        return original(text, image_base=image_base)

    monkeypatch.setattr(CoverageRegistry, "from_json", classmethod(counting))
    return calls


def _stored_registry(view) -> CoverageRegistry:
    registry = CoverageRegistry(VIEW_BASE)
    registry.add(CoverageSet("A", frozenset({0x401000})))
    registry.add(CoverageSet("B", frozenset({0x402000}), KIND_EXPRESSION, "A"))
    return registry


def test_unchanged_state_is_decoded_once(view, parses):
    view.store_metadata(adapter.STATE_KEY, _stored_registry(view).to_json())
    first = adapter.load_registry(view)
    second = adapter.load_registry(view)
    assert len(parses) == 1
    assert first is not second and first.to_json() == second.to_json()
    assert second.mapping() == {"A": frozenset({0x401000}), "B": frozenset({0x402000})}


def test_a_saved_state_is_not_decoded_again(view, parses):
    registry = _stored_registry(view)
    adapter.save_registry(view, registry)
    loaded = adapter.load_registry(view)
    assert parses == [] and loaded.to_json() == view.query_metadata(adapter.STATE_KEY)
    assert loaded is not registry


def test_a_changed_state_or_base_is_decoded_again(view, parses):
    adapter.save_registry(view, _stored_registry(view))
    other = CoverageRegistry(VIEW_BASE)
    other.add(CoverageSet("Z", frozenset({0x403000})))
    view.store_metadata(adapter.STATE_KEY, other.to_json())  # written by something else
    assert adapter.load_registry(view).names() == ["Z"] and len(parses) == 1
    view._image_base = VIEW_BASE + 0x10000  # File > Rebase
    moved = adapter.load_registry(view)
    assert len(parses) == 2 and moved.get("Z").blocks == frozenset({0x413000})
    view._image_base = None
    assert adapter.load_registry(view).get("Z").blocks == frozenset({0x403000}) and len(parses) == 3


def test_changing_a_loaded_registry_does_not_change_the_next_load(view, parses):
    adapter.save_registry(view, _stored_registry(view))
    expected = adapter.load_registry(view).to_json()
    changed = adapter.load_registry(view)
    changed.add(CoverageSet("C", frozenset({0x403000})))
    changed.rename("A", "renamed")
    changed.remove("B")
    changed.highlight = HighlightState("renamed", "Red", frozenset({0x401000}))
    changed.image_base = 0
    again = adapter.load_registry(view)
    assert again.to_json() == expected and again.names() == ["A", "B"] and again.highlight is None
    assert parses == []


def test_releasing_the_session_drops_the_decoded_state(view, parses):
    adapter.save_registry(view, _stored_registry(view))
    session = view.file.session_id
    assert session in adapter._REGISTRY_CACHE
    adapter.release_session(session)
    assert session not in adapter._REGISTRY_CACHE
    assert adapter.load_registry(view).names() == ["A", "B"] and len(parses) == 1


def test_a_refused_or_corrupt_state_is_never_cached(view, parses):
    view.store_metadata(adapter.STATE_KEY, "{broken")
    adapter.load_registry(view)
    assert view.file.session_id not in adapter._REGISTRY_CACHE
    view.store_metadata(adapter.STATE_KEY, '{"format": "coverage-explorer-state", "version": 3, "sets": []}')
    with pytest.raises(adapter.AdapterError):
        adapter.load_registry(view)
    with pytest.raises(adapter.AdapterError):
        adapter.load_registry(view)  # refused again: decoded again, never served from a cache
    assert view.file.session_id not in adapter._REGISTRY_CACHE and len(parses) == 3


# ------------------------------------------------------------- set summaries


def test_an_oversized_summary_is_ignored_without_reading_the_state(view, monkeypatch):
    assert adapter._MAX_SUMMARY_SIZE == MAX_SETS * 64 * 1024
    adapter.save_registry(view, _stored_registry(view))

    def refuse(bv):
        raise AssertionError("the full state must not be read on the UI thread")

    monkeypatch.setattr(adapter, "load_registry", refuse)
    view.store_metadata(adapter.SUMMARY_KEY, " " * (adapter._MAX_SUMMARY_SIZE + 1))
    assert adapter.set_summaries(view) == []
    assert any("was ignored" in message for message in bn.find_logs("warn"))
    item = {"name": "A", "kind": "file", "blocks": 1, "source": "a", "operands": []}
    view.store_metadata(adapter.SUMMARY_KEY, json.dumps([item] * (MAX_SETS + 1)))
    assert adapter.set_summaries(view) == []
    assert len(bn.find_logs("warn")) == 2
    view.store_metadata(adapter.SUMMARY_KEY, json.dumps([item] * MAX_SETS))
    assert adapter.set_summaries(view) == [item] * MAX_SETS  # a valid summary is returned as it is
    assert len(bn.find_logs("warn")) == 2


def test_quarantine_survives_a_failing_view(view, monkeypatch):
    view.store_metadata(adapter.STATE_KEY, "{broken")

    def refuse(key, value, *args):
        raise RuntimeError("read-only")

    monkeypatch.setattr(view, "store_metadata", refuse)
    assert len(adapter.load_registry(view)) == 0
    assert any("no copy could be kept" in message for message in bn.find_logs("error"))


def test_set_count_tolerates_bad_values(view):
    for value in (True, -1, "3", 2.0):
        view.store_metadata(adapter.COUNT_KEY, value)
        assert adapter.set_count(view) == 0
    view.broken = True
    assert adapter.set_count(view) == 0


# ----------------------------------------------------------------- loading


def test_load_drcov_matched_by_name(view, tmp_path):
    # Two records in main's first block, one spanning into loop's second block, one outside any block.
    path = write(tmp_path, "run.drcov", view_drcov([(0x1000, 4), (0x1004, 2), (0x2006, 4), (0x5000, 8)]))
    result = adapter.load_coverage(view, path, CoverageRegistry())
    item = result.coverage_set
    assert item.name == "A" and item.kind == "file" and item.source == path
    assert item.blocks == frozenset({0x401000, 0x402000, 0x402008})
    assert (item.source_format, item.module, item.records, item.unmapped) == (FORMAT_DRCOV, "target.exe", 4, 1)
    assert result.match is not None and result.match.reasons == {0: "name"}
    assert result.total_blocks == len(ALL_BLOCKS) and result.outside == [(0x405000, 0x405008, "")]
    assert result.records == 4
    assert [(row.name, row.coverage.covered_blocks) for row in result.rows] == [("main", 1), ("loop", 2), ("leaf", 0)]
    assert result.warnings == []
    # The recorded bytes are kept, so the set can be mapped again and exported without loss.
    assert item.profile.ranges() == [(0x401000, 0x401006, 1), (0x402006, 0x40200A, 1), (0x405000, 0x405008, 1)]
    main = result.rows[0].detail
    assert (main.bytes_covered, main.bytes_total, main.instructions_covered, main.instructions_total) == (6, 64, 2, 16)


def test_load_drcov_matched_by_size(view, tmp_path):
    path = write(tmp_path, "renamed.drcov", view_drcov([(0x3000, 1)], name="renamed_build.exe"))
    result = adapter.load_coverage(view, path, CoverageRegistry())
    assert result.match.reasons == {0: "size"} and result.coverage_set.blocks == frozenset({0x403000})


def test_load_with_a_chosen_module(view, tmp_path):
    data = view_drcov([(0x1010, 4)], name="other.exe").replace(b"0x0000000000410000", b"0x0000000000420000")
    path = write(tmp_path, "other.drcov", data)
    seen = {}

    def choose(coverage, candidates, match):
        seen["candidates"] = [module.name for module in candidates]
        seen["rejected"] = match.rejected
        return candidates[0]

    result = adapter.load_coverage(view, path, CoverageRegistry(), choose_module=choose)
    assert seen["candidates"] == ["other.exe"] and result.coverage_set.blocks == frozenset({0x401010})
    assert seen["rejected"] == {}
    assert "chosen" in adapter.describe_load(result)
    with pytest.raises(adapter.OperationCancelled):
        adapter.load_coverage(view, path, CoverageRegistry(), choose_module=lambda coverage, candidates, match: None)
    with pytest.raises(adapter.AdapterError, match="none of the 1 modules"):
        adapter.load_coverage(view, path, CoverageRegistry())


def test_load_module_offset_and_address_list(view, tmp_path):
    modoff = write(tmp_path, "trace.txt", b"# lighthouse\nTARGET.EXE+1010\ntarget.exe+0x2010\nntdll.dll+10\n")
    result = adapter.load_coverage(view, modoff, CoverageRegistry())
    assert result.coverage_set.blocks == frozenset({0x401010, 0x402010})
    assert result.coverage_set.source_format == FORMAT_MODULE_OFFSET and result.records == 2
    listed = write(tmp_path, "addresses.log", b"0x401020\n0x403010 0x403014\n0x900000\n")
    result = adapter.load_coverage(view, listed, CoverageRegistry())
    # Two numbers on a line are two addresses, also when the second could be read as a size.
    assert result.coverage_set.blocks == frozenset({0x401020, 0x403000})
    assert result.coverage_set.source_format == FORMAT_ADDRESS_LIST and result.outside == [(0x900000, 0x900001, "")]
    assert result.coverage_set.profile.ranges() == [] and result.records == 4
    assert result.slide is None and result.warnings == []
    assert "address list" in adapter.describe_load(result)
    sized = write(tmp_path, "sized.log", b"# address, size\n0x401020, 0\n0x403010, 0x10\n0x900000,1\n")
    result = adapter.load_coverage(view, sized, CoverageRegistry())
    assert result.coverage_set.blocks == frozenset({0x401020, 0x403000})
    assert result.coverage_set.profile.ranges() == [(0x403010, 0x403020, 1), (0x900000, 0x900001, 1)]
    assert result.outside == [(0x900000, 0x900001, "")]
    assert result.warnings[0].startswith("read 3 lines as 'address, size' records")


def test_load_failures(view, tmp_path):
    empty = write(tmp_path, "empty.drcov", view_drcov([]))
    with pytest.raises(adapter.AdapterError, match="no usable coverage records"):
        adapter.load_coverage(view, empty, CoverageRegistry())
    unknown_only = write(
        tmp_path,
        "unknown.drcov",
        view_drcov([]).replace(b"BB Table: 0 bbs\n", b"BB Table: 1 bbs\n") + b"\x00\x00\x00\x00\x01\x00\xff\xff",
    )
    with pytest.raises(adapter.AdapterError, match="unknown modules"):
        adapter.load_coverage(view, unknown_only, CoverageRegistry())
    garbage = write(tmp_path, "garbage.bin", b"\x7fELF\x02\x01\x01")
    with pytest.raises(ParseError):
        adapter.load_coverage(view, garbage, CoverageRegistry())
    big = write(tmp_path, "big.drcov", view_drcov([(0x1000, 4)] * 100))
    with pytest.raises(LimitError):
        adapter.load_coverage(view, big, CoverageRegistry(), limits=ParseLimits(max_input_size=64))
    full = CoverageRegistry()
    for _ in range(MAX_SETS):
        full.add(make_set(full, set(), kind=KIND_EXPRESSION))
    with pytest.raises(adapter.AdapterError, match="at most"):
        adapter.load_coverage(view, big, full)


def test_load_size_mismatch_is_reported(view, tmp_path):
    data = view_drcov([(0x1000, 4)]).replace(b"0x0000000000410000", b"0x0000000000420000")
    result = adapter.load_coverage(view, write(tmp_path, "m.drcov", data), CoverageRegistry())
    assert any("may differ" in warning for warning in result.warnings)
    assert "## Warnings" in adapter.describe_load(result)


# -------------------------------------------------------------- highlights


def test_apply_and_clear_highlight(view):
    registry = CoverageRegistry()
    registry.add(CoverageSet("A", frozenset({0x401000, 0x402000})))
    registry.add(CoverageSet("B", frozenset({0x402000, 0x403000, 0x999999})))
    assert adapter.apply_highlight(view, registry, "A", "Green") == (2, 0, 0)
    assert colors(view) == {0x401000: GREEN, 0x402000: GREEN}
    assert registry.highlight.set_name == "A" and registry.highlight.color == "Green"
    painted_before = {block.start: block.highlight_calls for block in view.all_blocks()}
    assert adapter.apply_highlight(view, registry, "B", "Cyan") == (2, 0, 1)  # 0x999999 is not a block any more
    cyan = bn.HighlightStandardColor.CyanHighlightColor
    assert colors(view) == {0x402000: cyan, 0x403000: cyan}
    calls = {block.start: block.highlight_calls - painted_before[block.start] for block in view.all_blocks()}
    assert calls[0x401000] == 1 and calls[0x402000] == 1  # a shared block is repainted, not cleared first
    assert adapter.apply_highlight(view, registry, "A", "NotAColor").blocks == 2
    assert registry.highlight.color == "Green"
    assert adapter.clear_highlight(view, registry) == 2 and colors(view) == {} and registry.highlight is None
    assert adapter.clear_highlight(view, registry) == 0
    assert view.transactions == ["commit"] * 4  # one undo step per operation


def test_highlight_failure_is_rolled_back(view, monkeypatch):
    registry = CoverageRegistry()
    registry.add(CoverageSet("A", frozenset(MAIN_BLOCKS)))
    original = bn.FakeBasicBlock.set_user_highlight
    calls = []

    def flaky(block, color):
        calls.append(block.start)
        if len(calls) == 3:
            raise RuntimeError("UI went away")
        original(block, color)

    monkeypatch.setattr(bn.FakeBasicBlock, "set_user_highlight", flaky)
    with pytest.raises(RuntimeError):
        adapter.apply_highlight(view, registry, "A", "Red")
    assert colors(view) == {} and view.transactions[-1] == "revert" and registry.highlight is None


def test_undo_group_variants():
    class Legacy:
        def __init__(self):
            self.log = []

        def begin_undo_actions(self):
            self.log.append("begin")
            return "state"

        def commit_undo_actions(self, state):
            self.log.append(("commit", state))

        def revert_undo_actions(self, state):
            self.log.append(("revert", state))

    legacy = Legacy()
    with adapter.undo_group(legacy):
        pass
    with pytest.raises(ValueError):
        with adapter.undo_group(legacy):
            raise ValueError("boom")
    assert legacy.log == ["begin", ("commit", "state"), "begin", ("revert", "state")]
    with adapter.undo_group(object()):  # no undo support at all
        pass


# --------------------------------------------------------------- frontier


def test_annotate_frontier(view):
    view.set_comment_at(0x402008, "my own note")
    view.set_comment_at(0x403000, adapter.FRONTIER_MARKER + " stale")
    entries = [
        FrontierEntry(0x401000, 0x401000, "main", (0x401020,)),
        FrontierEntry(0x402008, 0x402000, "loop", (0x402010,)),
        FrontierEntry(0x403000, 0x403000, "leaf", (0x403010, 0x403020)),
    ]
    assert adapter.annotate_frontier(view, entries, "A") == adapter.FrontierAnnotation(2, 1, 0)
    assert view.get_comment_at(0x401000) == "[coverage frontier: A] uncovered successors: 0x401020"
    assert view.get_comment_at(0x402008) == "my own note"
    assert view.get_comment_at(0x403000) == "[coverage frontier: A] uncovered successors: 0x403010, 0x403020"
    assert view.transactions == ["commit"]


# ----------------------------------------------------------------- exports


def test_export_set_in_every_format(view):
    index = adapter.build_index(view)
    item = CoverageSet("A", frozenset({0x401000, 0x402008, 0x500000}))
    result = adapter.export_set(view, item, index, FORMAT_DRCOV)
    data = result.data
    assert result.skipped == {"not a basic block of the current analysis": 1} and result.records == 2
    parsed = parse_drcov(data, strict=True)
    assert [(m.name, m.base, m.size) for m in parsed.modules] == [("target.exe", VIEW_BASE, VIEW_SIZE)]
    assert [(b.offset, b.size) for b in parsed.blocks] == [(0x1000, 0x10), (0x2008, 8)]
    text = adapter.export_set(view, item, index, FORMAT_MODULE_OFFSET).data
    assert parse_module_offset_text(text.decode()).blocks[0].offset == 0x1000
    assert text.decode() == "target.exe+0x1000\ntarget.exe+0x2008\n"
    listed = adapter.export_set(view, item, index, FORMAT_ADDRESS_LIST).data
    assert listed == b"0x401000\n0x402008\n"
    assert [b.offset for b in parse_address_list(listed.decode(), VIEW_BASE).blocks] == [0x1000, 0x2008]
    with pytest.raises(adapter.AdapterError, match="unknown export format"):
        adapter.export_set(view, item, index, "lcov")


def test_export_edge_cases():
    view = bn.FakeBinaryView(bytes(16), start=0x1000, file=bn.FakeFileMetadata(""))
    index = ViewIndex()
    index.add_function(0x800, "below", [(0x800, 0x810)])
    index.add_function(0x1000, "big", [(0x1000, 0x1000 + 0x20000)])
    index.add_function(0x200001000, "far", [(0x200001000, 0x200001010)])
    item = CoverageSet("A", frozenset({0x800, 0x1000, 0x200001000}))
    result = adapter.export_set(view, item, index, FORMAT_DRCOV)
    parsed = parse_drcov(result.data, strict=True)
    assert result.skipped_total == 2 and result.skipped == {
        "below the image base": 1,
        "more than 4 GiB above the image base (drcov offsets are 32-bit)": 1,
    }
    assert [(b.offset, b.size) for b in parsed.blocks] == [(0, 0xFFFF), (0xFFFF, 0xFFFF), (0x1FFFE, 2)]
    assert parsed.modules[0].name == "binary"
    result = adapter.export_set(view, item, index, FORMAT_MODULE_OFFSET)
    assert result.skipped_total == 1 and result.data.decode().splitlines()[-1] == "binary+0x200000000"
    view.file = bn.FakeFileMetadata("/bin/\x01odd")
    with pytest.raises(adapter.AdapterError, match="cannot be written"):
        adapter.export_set(view, item, index, FORMAT_DRCOV)


# ----------------------------------------------------------------- queries


def test_coverage_at_and_function_coverage(view):
    registry = CoverageRegistry()
    registry.add(CoverageSet("A", frozenset({0x401000, 0x402008})))
    registry.add(CoverageSet("B", frozenset({0x402008})))
    found = adapter.coverage_at(view, registry, 0x401004)
    assert found.blocks == [(0x401000, 0x401010, "main")] and found.covering == ["A"] and found.missing == ["B"]
    assert found.sets == [("A", adapter.STATE_BLOCK, 0), ("B", adapter.STATE_NOT_COVERED, 0)]
    nested = adapter.coverage_at(view, registry, 0x402009)
    assert (nested.covering, nested.missing) == (["A", "B"], [])
    nowhere = adapter.coverage_at(view, registry, 0x500000)
    assert (nowhere.blocks, nowhere.covering, nowhere.missing) == ([], [], ["A", "B"])
    stats = adapter.function_coverage(view, registry, view.get_function_at(0x402000))
    assert [(item.name, row.coverage.covered_blocks, row.coverage.total_blocks) for item, row in stats] == [
        ("A", 1, 3),
        ("B", 1, 3),
    ]
    assert stats[0][1].detail.instructions_total == 6


def test_rendering_helpers(view, tmp_path):
    registry = CoverageRegistry()
    registry.add(
        CoverageSet(
            "A",
            frozenset(LOOP_BLOCKS),
            source=str(tmp_path / "run|1.drcov"),
            source_format="drcov",
            module="target.exe",
            records=5,
            unmapped=1,
        )
    )
    registry.add(CoverageSet("B", frozenset(), kind=KIND_EXPRESSION, source="A - A"))
    assert adapter.describe_set(registry.get("A")) == "A: 3 blocks (file: run|1.drcov)"
    assert adapter.describe_set(registry.get("B")) == "B: 0 blocks (expression: A - A)"
    assert adapter.set_metadata(registry.get("A"))["Coverage ranges outside analysed code"] == 1
    assert "Format" not in adapter.set_metadata(registry.get("B"))
    text = adapter.sets_markdown(registry, 8)
    assert "| A | file | 3 | 37.50% | 5 | run\\|1.drcov |" in text
    assert "| B | expression | 0 | 0.00% |  | A \\- A |" in text and "The view has 8 analysed basic blocks." in text
    assert "Highlighted" not in text
    assert "| A | file | 3 |  | 5 |" in adapter.sets_markdown(registry)
    registry.highlight = HighlightState("A", "Red", frozenset(LOOP_BLOCKS))
    assert "Highlighted: set A (Red)." in adapter.sets_markdown(registry)
    assert "No coverage sets are loaded." in adapter.sets_markdown(CoverageRegistry())


def test_logging_prefix():
    adapter.log_info("hello")
    adapter.log_warn("careful")
    adapter.log_error("broken")
    assert bn.logs == [
        ("info", "[Coverage Explorer] hello"),
        ("warn", "[Coverage Explorer] careful"),
        ("error", "[Coverage Explorer] broken"),
    ]


def test_paths_are_resolved_relative_to_nothing(tmp_path):
    # read_file and write_file take the path exactly as given by the file dialogs.
    path = os.path.join(str(tmp_path), "x.txt")
    adapter.write_file(path, b"abc")
    assert adapter.read_file(path, 3) == b"abc"


def test_load_into_a_view_without_analysis(tmp_path):
    binary = tmp_path / "target.exe"
    binary.write_bytes(b"MZ")
    view = bn.FakeBinaryView(bytes(VIEW_SIZE), start=VIEW_BASE, filename=str(binary))
    with pytest.raises(adapter.AdapterError, match="no analysed basic blocks yet"):
        adapter.load_coverage(view, write(tmp_path, "run.drcov", view_drcov([(0x1000, 4)])), CoverageRegistry())


def test_build_index_ignores_edges_without_a_target(view):
    block = view.get_function_at(0x403000).basic_blocks[0]
    block._outgoing.append(bn.FakeBasicBlockEdge(bn.BranchType.UnresolvedBranch, block, None))
    assert 0x403000 not in adapter.build_index(view).edges()


def test_read_file_accepts_growth_within_the_limit(tmp_path, monkeypatch):
    path = write(tmp_path, "grows.bin", b"x" * 10)
    monkeypatch.setattr(adapter.os.path, "getsize", lambda _: 4)  # measured before the file grew
    assert adapter.read_file(path, 100) == b"x" * 10
