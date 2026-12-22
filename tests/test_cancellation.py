"""Cancel stops long work: every long loop asks the task, and a cancelled step leaves nothing half done."""

from __future__ import annotations

import binaryninja as bn
import pytest
from samples import ALL_BLOCKS, VIEW_BASE, build_sample_view, dr_text_bb_table, linux_segments_sample, view_drcov

from coverage_explorer import bn_adapter as adapter
from coverage_explorer import plugin
from coverage_explorer.core import errors
from coverage_explorer.core.errors import CoverageExplorerError, OperationCancelled, check_cancelled
from coverage_explorer.core.frontier import reachable_uncovered
from coverage_explorer.core.index import ViewIndex
from coverage_explorer.core.models import FORMAT_ADDRESS_LIST, FORMAT_DRCOV, FORMAT_MODULE_OFFSET, FrontierEntry
from coverage_explorer.core.parsers import parse_coverage
from coverage_explorer.core.profile import CoverageProfile
from coverage_explorer.core.registry import CoverageRegistry, CoverageSet

RED = bn.HighlightStandardColor.RedHighlightColor


class After:
    """A ``cancelled`` callable that turns true once it was asked more than ``polls`` times."""

    def __init__(self, polls: int) -> None:
        self.polls = polls
        self.calls = 0

    def __call__(self) -> bool:
        self.calls += 1
        return self.calls > self.polls


NEVER = 10**9


@pytest.fixture
def every_item(monkeypatch):
    """Ask on every item, so that the small inputs of these tests reach every poll."""
    monkeypatch.setattr(errors, "CANCEL_CHECK_INTERVAL", 1)


# ------------------------------------------------------------------ helper


def test_check_cancelled_asks_on_the_first_item_and_then_once_per_interval():
    asked = After(NEVER)
    for count in range(errors.CANCEL_CHECK_INTERVAL * 2 + 1):
        check_cancelled(asked, count, "testing")
    assert asked.calls == 3  # items 0, 256 and 512
    check_cancelled(None, 0, "testing")  # no callable: never cancelled
    with pytest.raises(OperationCancelled, match="cancelled while testing"):
        check_cancelled(lambda: True, 0, "testing")
    check_cancelled(lambda: True, 1, "testing")  # not asked between the intervals
    assert issubclass(OperationCancelled, CoverageExplorerError)
    assert adapter.OperationCancelled is OperationCancelled  # the adapter re-exports the core's class


# -------------------------------------------------------------------- core


def _module_offset_text(lines: int) -> bytes:
    return "".join(f"target.exe+{0x1000 + 4 * number:x}\n" for number in range(lines)).encode()


@pytest.mark.parametrize(
    "data, source_format",
    [
        (_module_offset_text(20), FORMAT_MODULE_OFFSET),
        ("".join(f"{0x401000 + 4 * number:#x}\n" for number in range(20)).encode(), FORMAT_ADDRESS_LIST),
        (view_drcov([(0x1000 + 4 * number, 4) for number in range(20)]), FORMAT_DRCOV),
        (
            linux_segments_sample(2).split(b"BB Table")[0]
            + dr_text_bb_table([(0, 0x10 + 4 * number, 4) for number in range(20)]),
            FORMAT_DRCOV,
        ),
    ],
)
def test_parsing_can_be_cancelled(every_item, data, source_format):
    complete = After(NEVER)
    parsed = parse_coverage(data, cancelled=complete)
    assert parsed.source_format == source_format and len(parsed.blocks) == 20
    assert complete.calls >= 20  # asked for every record
    for polls in (0, 1, complete.calls // 2, complete.calls - 1):
        with pytest.raises(OperationCancelled, match="reading the coverage records"):
            parse_coverage(data, cancelled=After(polls))
    assert parse_coverage(data, cancelled=After(complete.calls)) == parsed


def _index() -> ViewIndex:
    index = ViewIndex()
    for function in range(6):
        base = 0x1000 * (function + 1)
        index.add_function(base, f"f{function}", [(base, base + 4), (base + 4, base + 8), (base + 8, base + 12)],
                           [(base, base + 4), (base + 4, base + 8)])
    return index


def test_function_rows_can_be_cancelled(every_item):
    index = _index()
    covered = {0x1000, 0x2004}
    profile = CoverageProfile.from_records([(0x1000, 0x1002), (0x2004, 0x2008)])
    expected = index.function_rows(covered, profile=profile, detail=True)
    assert index.function_rows(covered, profile=profile, detail=True, cancelled=After(len(expected))) == expected
    for polls in range(len(expected)):
        with pytest.raises(OperationCancelled, match="counting the coverage"):
            index.function_rows(covered, profile=profile, detail=True, cancelled=After(polls))


def test_the_frontier_reach_walk_can_be_cancelled(every_item):
    index = _index()
    covered = {0x1000, 0x2000, 0x3000}
    expected = index.frontier(covered, reach=True)
    complete = After(NEVER)
    assert index.frontier(covered, reach=True, cancelled=complete) == expected and len(expected) == 3
    for polls in range(complete.calls):
        with pytest.raises(OperationCancelled):
            index.frontier(covered, reach=True, cancelled=After(polls))
    edges = index.edges()
    assert reachable_uncovered([0x1004], covered, edges, cancelled=After(NEVER)) == 2
    with pytest.raises(OperationCancelled, match="uncovered code behind the frontier"):
        reachable_uncovered([0x1004], covered, edges, cancelled=After(1))


# ----------------------------------------------------------------- adapter


def _paint(view) -> tuple[dict[int, tuple[int, ...]], dict[tuple[int, int], tuple[int, ...]]]:
    """Every block colour and every instruction colour of the view."""
    blocks = {block.start: adapter.color_spec(block.highlight) for block in view.all_blocks()}
    instructions = {
        (function.start, address): adapter.color_spec(color)
        for function in view.functions
        for address, color in function.instr_highlights.items()
        if adapter.color_spec(color) != adapter._NO_SPEC
    }
    return blocks, instructions


def _highlighted(tmp_path, name: str):
    """The sample view with set A highlighted (one partly executed block) and a user colour on 0x403000."""
    view = build_sample_view(str(tmp_path / f"{name}.exe"))
    view.get_basic_blocks_starting_at(0x403000)[0].set_user_highlight(RED)
    index = adapter.build_index(view)
    registry = CoverageRegistry(VIEW_BASE)
    for set_name, records in (
        ("A", [(0x401000, 0x401006), (0x402000, 0x402018)]),
        ("B", [(0x401000, 0x401010), (0x403000, 0x403020)]),
    ):
        registry.add(CoverageSet(set_name, frozenset(), profile=CoverageProfile.from_records(records)))
    registry.refresh(index)
    adapter.apply_highlight(view, registry, "A", "Green", index=index, lister=adapter.instruction_lister(view))
    return view, registry, index


def test_a_cancelled_highlight_changes_no_colour(every_item, tmp_path):
    view, registry, index = _highlighted(tmp_path, "complete")
    complete = After(NEVER)
    adapter.apply_highlight(view, registry, "B", "Blue", index=index, lister=adapter.instruction_lister(view),
                            cancelled=complete)
    assert registry.highlight.set_name == "B" and complete.calls > 8
    for polls in range(complete.calls):
        view, registry, index = _highlighted(tmp_path, f"cancel{polls}")
        before, highlight = _paint(view), registry.highlight
        with pytest.raises(OperationCancelled, match="highlighting|checking|restoring"):
            adapter.apply_highlight(view, registry, "B", "Blue", index=index, lister=adapter.instruction_lister(view),
                                    cancelled=After(polls))
        assert _paint(view) == before, polls  # also when the cancellation came while painting: reverted
        assert registry.highlight == highlight and registry.highlight.set_name == "A"


def test_a_cancelled_clear_changes_no_colour(every_item, tmp_path):
    view, registry, _ = _highlighted(tmp_path, "complete")
    complete = After(NEVER)
    assert adapter.clear_highlight(view, registry, complete) == 5 and registry.highlight is None
    for polls in range(complete.calls):
        view, registry, _ = _highlighted(tmp_path, f"cancel{polls}")
        before, highlight = _paint(view), registry.highlight
        with pytest.raises(OperationCancelled):
            adapter.clear_highlight(view, registry, After(polls))
        assert _paint(view) == before and registry.highlight == highlight


def test_a_cancelled_frontier_annotation_changes_no_comment(every_item, view):
    view.set_comment_at(0x402008, "my own note")
    view.set_comment_at(0x401020, adapter.FRONTIER_MARKER + "] stale")
    entries = [
        FrontierEntry(0x401000, 0x401000, "main", (0x401020,)),
        FrontierEntry(0x402008, 0x402000, "loop", (0x402010,)),
        FrontierEntry(0x403000, 0x403000, "leaf", (0x403010,)),
    ]
    before = view.address_comments
    for polls in range(4):  # three entries and one stale comment
        with pytest.raises(OperationCancelled, match="commenting the frontier"):
            adapter.annotate_frontier(view, entries, "A", After(polls))
        assert view.address_comments == before and adapter.FRONTIER_KEY not in view.metadata
    assert adapter.annotate_frontier(view, entries, "A", After(4)) == adapter.FrontierAnnotation(2, 1, 1)


def test_cancelled_function_creation_creates_nothing(every_item):
    segments = [bn.FakeSegment(0x400000, 0x10000, executable=True)]
    for polls in range(3):
        view = bn.FakeBinaryView(bytes(0x10000), start=0x400000, segments=segments)
        with pytest.raises(OperationCancelled, match="creating functions"):
            adapter.create_functions(view, [0x401000, 0x402000, 0x403000], cancelled=After(polls))
        assert view.functions == [] and view.transactions == ["revert"]
    view = bn.FakeBinaryView(bytes(0x10000), start=0x400000, segments=segments)
    assert adapter.create_functions(view, [0x401000, 0x402000, 0x403000], cancelled=After(3)) == (3, 0)


def test_frontier_entries_and_unanalysed_coverage_can_be_cancelled(every_item, view):
    index = adapter.build_index(view)
    covered = frozenset({0x401000, 0x402000})
    expected = adapter.frontier_entries(view, index, covered)
    complete = After(NEVER)
    assert adapter.frontier_entries(view, index, covered, complete) == expected and len(expected) == 2
    with pytest.raises(OperationCancelled, match="listing the coverage frontier"):
        adapter.frontier_entries(view, index, covered, After(0))
    with pytest.raises(OperationCancelled, match="uncovered code behind the frontier"):
        adapter.frontier_entries(view, index, covered, After(1))
    with pytest.raises(OperationCancelled, match="finding the branches"):
        adapter.frontier_entries(view, index, covered, After(complete.calls - 1))  # after the reach estimate
    profile = CoverageProfile.from_records([(0x405000, 0x405004), (0x406000, 0x406004), (0x500000, 0x500004)])
    found = adapter.unanalysed_coverage(view, index, profile, After(3))
    assert found.total == 3
    with pytest.raises(OperationCancelled, match="outside analysed code"):
        adapter.unanalysed_coverage(view, index, profile, After(2))


@pytest.mark.parametrize("source_format", [FORMAT_DRCOV, FORMAT_MODULE_OFFSET, FORMAT_ADDRESS_LIST])
@pytest.mark.parametrize("with_profile", [True, False])
def test_exports_can_be_cancelled(every_item, view, source_format, with_profile):
    index = adapter.build_index(view)
    records = [(0x401000, 0x401030), (0x402008, 0x402008), (0x403000, 0x403004)]
    profile = CoverageProfile.from_records(records) if with_profile else None
    item = CoverageSet("A", frozenset(ALL_BLOCKS[:5]), profile=profile)
    expected = adapter.export_set(view, item, index, source_format)
    complete = After(NEVER)
    assert adapter.export_set(view, item, index, source_format, complete) == expected
    for polls in range(complete.calls):
        with pytest.raises(OperationCancelled, match="exporting the coverage set"):
            adapter.export_set(view, item, index, source_format, After(polls))


def test_loading_stops_while_a_file_is_parsed(every_item, view, tmp_path):
    path = tmp_path / "trace.txt"
    path.write_bytes(_module_offset_text(50))
    with pytest.raises(OperationCancelled, match="reading the coverage records"):
        adapter.load_coverage(view, str(path), CoverageRegistry(VIEW_BASE), cancelled=After(10))
    directory = tmp_path / "corpus"
    directory.mkdir()
    (directory / "a.txt").write_bytes(_module_offset_text(50))
    # A cancellation inside a file stops the whole load; it is not reported as a problem of that file.
    with pytest.raises(OperationCancelled, match="reading the coverage records"):
        adapter.load_directory(view, str(directory), CoverageRegistry(VIEW_BASE), combine=True, cancelled=After(12))


# ------------------------------------------------------------------ plugin


@pytest.fixture
def registered():
    plugin._REGISTERED = False
    assert plugin.register() is True
    yield
    plugin._REGISTERED = False


def _run(name: str, *args) -> None:
    bn.PluginCommand.find("Coverage Explorer\\" + name)["action"](*args)


def test_a_cancelled_export_writes_no_file_and_shows_no_error(registered, view, tmp_path):
    coverage = tmp_path / "a.drcov"
    coverage.write_bytes(view_drcov([(0x1000, 0x10), (0x3000, 4)]))
    bn.queue_answers("get_open_filename_input", str(coverage))
    _run("Load Coverage File...", view)
    boxes = len(bn.message_boxes)
    target = tmp_path / "exported.drcov"
    bn.queue_answers("get_choice_input", 0, 0)
    bn.queue_answers("get_save_filename_input", str(target))
    bn.BackgroundTaskThread.cancel_after_updates = 2  # reading the analysis, then exporting: cancelled there
    _run("Export Coverage Set...", view)
    task = bn.BackgroundTaskThread.started[-1]
    assert task.progress_history[-1].endswith("exporting set A") and task.finished
    assert not target.exists() and not list(tmp_path.glob(".coverage-explorer-*"))
    assert len(bn.message_boxes) == boxes  # neither an error nor a "saved" message
    assert any("cancelled while exporting the coverage set" in message for message in bn.find_logs("info"))
    assert not bn.find_logs("error")


def test_a_cancelled_frontier_comment_removal_changes_no_comment(every_item, view):
    for address in (0x401000, 0x402000, 0x403000):
        view.set_comment_at(address, adapter.FRONTIER_MARKER + ": A] uncovered successors: 0x1")
    adapter.annotate_frontier(view, [], "A")  # nothing on the frontier: the comments are stale
    for address in (0x401000, 0x402000, 0x403000):
        view.set_comment_at(address, adapter.FRONTIER_MARKER + ": A] uncovered successors: 0x1")
    before = view.address_comments
    for polls in range(3):
        with pytest.raises(OperationCancelled, match="removing frontier comments"):
            adapter.remove_frontier_comments(view, After(polls))
        assert view.address_comments == before
    assert adapter.remove_frontier_comments(view, After(3)) == 3 and adapter.frontier_comment_count(view) == 0


def test_the_remove_frontier_comments_command_can_be_cancelled(registered, view, monkeypatch):
    view.set_comment_at(0x401000, adapter.FRONTIER_MARKER + ": A] uncovered successors: 0x1")
    monkeypatch.setattr(plugin, "_cancelled", lambda task: lambda: True)  # Cancel pressed at once
    _run("Remove Frontier Comments", view)
    assert view.get_comment_at(0x401000).startswith(adapter.FRONTIER_MARKER)
    assert any("cancelled while removing frontier comments" in message for message in bn.find_logs("info"))
