"""The new and changed commands end to end: directories, prompts, renaming, feedback and the frontier tools."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest
from samples import ALL_BLOCKS, LOOP_BLOCKS, VIEW_BASE, view_drcov

from coverage_explorer import bn_adapter as adapter
from coverage_explorer import plugin
from coverage_explorer.core.errors import LimitError
from coverage_explorer.core.registry import KIND_EXPRESSION, CoverageRegistry, CoverageSet

GREEN = bn.HighlightStandardColor.GreenHighlightColor
RED = bn.HighlightStandardColor.RedHighlightColor
NONE = bn.HighlightStandardColor.NoHighlightColor
YES = bn.MessageBoxButtonResult.YesButton
NO = bn.MessageBoxButtonResult.NoButton
CANCEL = bn.MessageBoxButtonResult.CancelButton


@pytest.fixture(autouse=True)
def registered():
    plugin._REGISTERED = False
    assert plugin.register() is True
    yield
    plugin._REGISTERED = False


def run(name: str, *args) -> None:
    bn.PluginCommand.find("Coverage Explorer\\" + name)["action"](*args)


def colors(view) -> dict[int, object]:
    return {block.start: block.highlight.color for block in view.all_blocks() if block.highlight.color != NONE}


def sets(view) -> dict[str, frozenset[int]]:
    return adapter.load_registry(view).mapping()


def load(view, tmp_path, name: str, entries, module: str = "target.exe") -> None:
    path = tmp_path / name
    path.write_bytes(view_drcov(entries, name=module))
    bn.queue_answers("get_open_filename_input", str(path))
    run("Load Coverage File...", view)


def errors() -> list[str]:
    return [box["text"] for box in bn.message_boxes if box["icon"] == bn.MessageBoxIcon.ErrorIcon]


def last_text() -> str:
    return bn.message_boxes[-1]["text"]


def corpus(tmp_path) -> str:
    directory = tmp_path / "corpus"
    directory.mkdir()
    (directory / "a.drcov").write_bytes(view_drcov([(0x1000, 0x10)]))
    (directory / "b.drcov").write_bytes(view_drcov([(0x1000, 0x10), (0x3000, 0x20)]))
    (directory / "junk.bin").write_bytes(b"\x00junk")
    return str(directory)


# -------------------------------------------------------------- directories


def test_load_directory_as_one_combined_set(view, tmp_path):
    bn.queue_answers("get_directory_name_input", corpus(tmp_path))
    bn.queue_answers("get_choice_input", 0)
    run("Load Coverage Directory...", view)
    registry = adapter.load_registry(view)
    (item,) = list(registry)
    assert item.files == 2 and item.blocks == frozenset({0x401000, 0x403000})
    assert registry.highlight.set_name == "A" and colors(view) == {0x401000: GREEN, 0x403000: GREEN}
    report = bn.reports[-1]
    assert report["title"] == "Coverage directory" and "**Loaded 2 of 3 files**" in report["contents"]
    choice = [call for call in bn.interaction_calls if call[0] == "get_choice_input"][-1]
    assert choice[1][2] == list(plugin.DIRECTORY_MODES)


def test_load_directory_as_one_set_per_file(view, tmp_path):
    bn.queue_answers("get_directory_name_input", corpus(tmp_path).encode())  # some versions return bytes
    bn.queue_answers("get_choice_input", 1)
    run("Load Coverage Directory...", view)
    assert sets(view) == {"A": frozenset({0x401000}), "B": frozenset({0x401000, 0x403000})}
    assert colors(view) == {}  # several sets: none is highlighted on its own


def test_load_directory_can_be_cancelled(view, tmp_path):
    bn.queue_answers("get_directory_name_input", None)
    run("Load Coverage Directory...", view)
    bn.queue_answers("get_directory_name_input", corpus(tmp_path))
    bn.queue_answers("get_choice_input", None)
    run("Load Coverage Directory...", view)
    assert sets(view) == {} and bn.BackgroundTaskThread.started == []


def test_load_directory_waits_for_the_analysis_when_asked(view, tmp_path):
    view.analysis_state = bn.AnalysisState.AnalyzeState
    bn.queue_answers("get_directory_name_input", corpus(tmp_path), corpus(tmp_path / ".."))
    bn.queue_answers("get_choice_input", 0, 0)
    bn.queue_answers("show_message_box", CANCEL)
    run("Load Coverage Directory...", view)
    assert sets(view) == {}
    view.analysis_state = bn.AnalysisState.AnalyzeState
    bn.queue_answers("show_message_box", YES)
    run("Load Coverage Directory...", view)
    assert view.analysis_waits == 1


# ---------------------------------------------------------------- loading


def test_loading_a_file_twice_asks_first(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    bn.queue_answers("get_open_filename_input", str(tmp_path / "a.drcov"))
    run("Load Coverage File...", view)  # answered No by default
    assert list(sets(view)) == ["A"] and "already loaded as set A" in bn.message_boxes[-1]["text"]
    bn.queue_answers("get_open_filename_input", str(tmp_path / "a.drcov"))
    bn.queue_answers("show_message_box", YES)
    run("Load Coverage File...", view)
    assert list(sets(view)) == ["A", "B"]


def test_loading_during_analysis_offers_to_wait(view, tmp_path):
    view.analysis_state = bn.AnalysisState.AnalyzeState
    bn.queue_answers("show_message_box", CANCEL)
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    assert sets(view) == {} and "still analysing" in bn.message_boxes[-1]["text"]
    bn.queue_answers("show_message_box", YES)
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    assert view.analysis_waits == 1 and list(sets(view)) == ["A"]
    assert "analysis was still running" not in bn.reports[-1]["contents"]
    view.analysis_state = bn.AnalysisState.DisassembleState
    bn.queue_answers("show_message_box", NO)
    load(view, tmp_path, "b.drcov", [(0x3000, 0x20)])
    assert list(sets(view)) == ["A", "B"] and view.analysis_waits == 1
    assert "analysis was still running" in bn.reports[-1]["contents"]


def test_an_address_list_recorded_elsewhere_asks_for_the_base(view, tmp_path):
    trace = tmp_path / "trace.log"
    trace.write_text("".join(f"{start + 0x800:#x}\n" for start in ALL_BLOCKS))
    bn.queue_answers("get_open_filename_input", str(trace))
    bn.queue_answers("get_address_input", VIEW_BASE + 0x800)
    run("Load Coverage File...", view)
    assert sets(view) == {"A": frozenset(ALL_BLOCKS)}
    name, (prompt, title) = [call for call in bn.interaction_calls if call[0] == "get_address_input"][-1]
    assert "base address" in prompt and title == "Coverage Explorer: Base Address"
    bn.queue_answers("get_open_filename_input", str(trace))
    bn.queue_answers("show_message_box", YES)
    bn.queue_answers("get_address_input", None)
    run("Load Coverage File...", view)
    assert "another base address" in errors()[-1] and list(sets(view)) == ["A"]


def test_ask_base_helper(monkeypatch):
    for answer, expected in ((0x1000, 0x1000), (None, None), (True, None), (-5, None), ("0x10", None)):
        monkeypatch.setattr(bn, "get_address_input", lambda prompt, title, value=answer: value)
        assert plugin._ask_base("prompt") == expected


def test_partly_executed_blocks_are_highlighted_per_instruction_on_load(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 6), (0x2000, 0x18)])
    assert colors(view) == {block: GREEN for block in LOOP_BLOCKS}
    main = view.get_function_at(0x401000)
    assert {address: color.color for address, color in main.instr_highlights.items()} == {
        0x401000: GREEN,
        0x401004: GREEN,
    }


# ---------------------------------------------------------------- renaming


def test_rename_coverage_set(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    load(view, tmp_path, "b.drcov", [(0x3000, 0x20)])
    bn.queue_answers("get_text_line_input", "A | B")
    run("Combine Coverage Sets...", view)
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("get_text_line_input", " run1 ")
    run("Rename Coverage Set...", view)
    assert last_text() == "Renamed coverage set A to run1."
    registry = adapter.load_registry(view)
    assert registry.names() == ["run1", "B", "C"] and registry.get("C").source == "run1 | B"
    assert registry.highlight.set_name == "C"
    for answer, message in (("bad name", "not a valid set name"), ("all", "reserved word"), ("B", "already exists")):
        bn.queue_answers("get_choice_input", 0)
        bn.queue_answers("get_text_line_input", answer)
        run("Rename Coverage Set...", view)
        assert message in errors()[-1]
    for answer in (None, "  ", "run1"):
        bn.queue_answers("get_choice_input", 0)
        bn.queue_answers("get_text_line_input", answer)
        run("Rename Coverage Set...", view)
    assert adapter.load_registry(view).names() == ["run1", "B", "C"] and len(errors()) == 3


# ----------------------------------------------------------- highlighting


def test_highlight_and_clear_report_what_they_did(view, tmp_path):
    view.get_basic_blocks_starting_at(0x402000)[0].set_user_highlight(RED)
    bn.Settings().set_bool(plugin.SETTING_AUTO_HIGHLIGHT, False)
    load(view, tmp_path, "a.drcov", [(0x2000, 0x18)])
    bn.queue_answers("get_choice_input", 0)
    run("Highlight Coverage Set...", view)
    assert last_text() == "Highlighted 3 basic blocks of set A. Edit > Undo reverts it."
    run("Clear Highlight", view)
    assert "Removed the highlight of set A from 3 blocks" in last_text()
    assert colors(view) == {0x402000: RED}  # the user's own colour is back
    run("Clear Highlight", view)
    assert last_text() == "Nothing is highlighted by Coverage Explorer any more."


def test_highlight_reports_partial_blocks_replacements_and_empty_sets(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 6), (0x3000, 0x20)])
    load(view, tmp_path, "b.drcov", [(0x2000, 0x18)])
    bn.queue_answers("get_choice_input", 0)
    run("Highlight Coverage Set...", view)
    assert last_text().startswith(
        "Highlighted 1 basic blocks of set A and 2 executed instructions of partly executed blocks. "
        "The previous highlight was removed from 3 blocks."
    )
    registry = adapter.load_registry(view)
    registry.add(CoverageSet("E", frozenset(), KIND_EXPRESSION, "A - A"))
    adapter.save_registry(view, registry)
    bn.queue_answers("get_choice_input", 2)
    run("Highlight Coverage Set...", view)
    assert "Set E covers no basic block" in last_text() and adapter.load_registry(view).highlight.set_name == "A"


def _paint(view) -> tuple[dict[int, object], dict[tuple[int, int], object]]:
    """Every block colour and every instruction colour of the view."""
    blocks = {block.start: adapter.color_spec(block.highlight) for block in view.all_blocks()}
    instructions = {
        (function.start, address): adapter.color_spec(color)
        for function in view.functions
        for address, color in function.instr_highlights.items()
        if adapter.color_spec(color) != adapter._NO_SPEC
    }
    return blocks, instructions


def _saving_fails(monkeypatch) -> None:
    def full(bv, registry):
        raise LimitError("the coverage sets need 300000000 characters; the limit is 268435456")

    monkeypatch.setattr(adapter, "save_registry", full)


def test_a_failed_save_removes_the_highlight_it_would_have_recorded(view, tmp_path, monkeypatch):
    view.get_basic_blocks_starting_at(0x402000)[0].set_user_highlight(RED)
    view.get_function_at(0x401000).set_user_instr_highlight(0x401004, bn.HighlightStandardColor.BlueHighlightColor)
    adapter.open_state(view)  # the (empty) state already matches the analysis: only the new set needs saving
    before, stored = _paint(view), view.metadata
    _saving_fails(monkeypatch)
    # A partly executed block (instruction highlights) and whole blocks, highlighted on load.
    load(view, tmp_path, "a.drcov", [(0x1000, 6), (0x2000, 0x18)])
    assert "the limit is 268435456" in errors()[-1]
    assert _paint(view) == before  # no orphan paint: every block and instruction has its colour from before
    assert view.metadata == stored and len(adapter.load_registry(view)) == 0  # the stored state is unchanged
    assert view.transactions == ["commit", "commit"]  # painted, then removed again: two undo steps


def test_a_command_without_a_highlight_keeps_the_older_highlight_when_its_save_fails(view, tmp_path, monkeypatch):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    painted = _paint(view)
    _saving_fails(monkeypatch)
    bn.Settings().set_bool(plugin.SETTING_AUTO_HIGHLIGHT, False)
    load(view, tmp_path, "b.drcov", [(0x3000, 0x20)])  # nothing painted by this command
    assert "the limit is" in errors()[-1] and _paint(view) == painted  # set A's highlight is not touched


def test_heat_map_setting(view, tmp_path):
    bn.Settings().set_string(plugin.SETTING_STYLE, plugin.STYLE_HEAT)
    assert plugin._style(view) == "heat"
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)] * 3 + [(0x3000, 0x20)])
    hot = view.get_basic_blocks_starting_at(0x401000)[0].highlight
    assert hot.style == bn.HighlightColorStyle.MixedHighlightColor and hot.mix == 255
    bn.Settings().set_string(plugin.SETTING_STYLE, "Something else")
    assert plugin._style(view) == "solid"
    schema = bn.Settings.schema[plugin.SETTING_STYLE]
    assert schema["enum"] == ["Solid", "Heat map"] and schema["default"] == "Solid"


def test_list_sets_drops_an_undone_highlight(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    view.undo()  # Edit > Undo of the highlight
    run("List Coverage Sets", view)
    assert "Highlighted" not in bn.reports[-1]["contents"]
    assert adapter.load_registry(view).highlight is None and adapter.highlighted_set(view) == ""
    assert plugin._has_highlight(view) is False


# ------------------------------------------------------------- the frontier


def test_frontier_comments_are_replaced_and_removed(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10), (0x1020, 0x20)])
    load(view, tmp_path, "b.drcov", [(0x2000, 0x8)])
    view.set_comment_at(0x402004, "keep me")
    bn.queue_answers("get_choice_input", 0)
    run("Comment Coverage Frontier...", view)
    assert view.get_comment_at(0x40100C).startswith("[coverage frontier: A]")
    bn.queue_answers("get_choice_input", 1)
    run("Comment Coverage Frontier...", view)
    assert last_text().startswith("Commented 0 frontier branches of set B. Removed 1 frontier comments")
    assert "1 branches that already had another comment were left alone." in last_text()
    assert view.get_comment_at(0x40100C) == "" and view.get_comment_at(0x402004) == "keep me"
    bn.queue_answers("get_choice_input", 0)
    run("Comment Coverage Frontier...", view)
    run("Remove Frontier Comments", view)
    assert last_text() == "Removed 1 frontier comments." and view.get_comment_at(0x40100C) == ""
    run("Remove Frontier Comments", view)
    assert last_text() == "There are no frontier comments."


def test_frontier_report_lists_unresolved_branches(view, tmp_path):
    view.get_basic_blocks_starting_at(0x403000)[0].undetermined = True
    load(view, tmp_path, "a.drcov", [(0x3000, 0x20)])
    bn.queue_answers("get_choice_input", 0)
    run("Show Coverage Frontier...", view)
    contents = bn.reports[-1]["contents"]
    assert "## Covered blocks ending in an unresolved branch (1)" in contents
    assert "[leaf](binaryninja://?expr=0x403000)" in contents


@pytest.mark.parametrize("choice, extension", [(0, "csv"), (1, "json"), (2, "md")])
def test_export_frontier(view, tmp_path, choice, extension):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10), (0x1020, 0x20)])
    target = tmp_path / f"frontier.{extension}"
    bn.queue_answers("get_choice_input", 0, choice)
    bn.queue_answers("get_save_filename_input", str(target))
    run("Export Coverage Frontier...", view)
    text = target.read_text(encoding="utf-8")
    assert f"Saved the frontier of set A (1 blocks) to {target}." == last_text()
    if extension == "csv":
        assert text.splitlines()[1] == "0x401000,0x40100c,0x401000,main,0x401010,1,1"
    elif extension == "json":
        assert json.loads(text)["frontier"][0]["branch"] == "0x40100c"
    else:
        assert text.startswith("# Coverage frontier: A") and "binaryninja://" not in text


def test_export_frontier_can_be_cancelled(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    bn.queue_answers("get_choice_input", 0, None, 0, 0)
    bn.queue_answers("get_save_filename_input", None)
    run("Export Coverage Frontier...", view)
    run("Export Coverage Frontier...", view)
    assert errors() == [] and not list(tmp_path.glob("frontier-*"))


# ------------------------------------------------- unanalysed coverage


def test_create_functions_at_unanalysed_coverage(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10), (0x4000, 0x4)])
    assert sets(view)["A"] == frozenset({0x401000})
    bn.queue_answers("get_choice_input", 0)
    run("Create Functions at Unanalysed Coverage...", view)  # answered No by default
    assert view.get_function_at(0x404000) is None and "1 coverage ranges of set A" in last_text()
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("show_message_box", YES)
    run("Create Functions at Unanalysed Coverage...", view)
    assert view.get_function_at(0x404000) is not None and view.analysis_waits == 1
    assert sets(view)["A"] == frozenset({0x401000, 0x404000})
    assert last_text().startswith("Created 1 functions. Set A now covers 2 basic blocks (before: 1).")
    bn.queue_answers("get_choice_input", 0)
    run("Create Functions at Unanalysed Coverage...", view)
    assert last_text() == "All coverage of set A lies in analysed code."


def test_create_functions_needs_executable_code_and_ranges(view, tmp_path, monkeypatch):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10), (0x4000, 0x4)])
    monkeypatch.setattr(adapter, "is_executable", lambda bv, address: False)
    bn.queue_answers("get_choice_input", 0)
    run("Create Functions at Unanalysed Coverage...", view)
    assert "are not in executable segments; no function was created" in last_text()
    registry = adapter.load_registry(view)
    registry.add(CoverageSet("old", frozenset({0x401000})))  # basic blocks only (state format 1)
    adapter.save_registry(view, registry)
    bn.queue_answers("get_choice_input", 1)
    run("Create Functions at Unanalysed Coverage...", view)
    assert "without its coverage ranges" in errors()[-1]


def test_create_functions_needs_a_file_set(view):
    registry = CoverageRegistry(VIEW_BASE)
    registry.add(CoverageSet("E", frozenset(), KIND_EXPRESSION, "x"))
    adapter.save_registry(view, registry)
    run("Create Functions at Unanalysed Coverage...", view)
    assert last_text() == "No file coverage sets are loaded."


# ------------------------------------------------------------- exports


def test_export_coverage_set_reports_what_was_left_out(view, tmp_path):
    registry = CoverageRegistry(VIEW_BASE)
    registry.add(CoverageSet("old", frozenset({0x401000, 0x999999})))  # 0x999999 is no block any more
    adapter.save_registry(view, registry)
    target = tmp_path / "out.drcov"
    bn.queue_answers("get_choice_input", 0, 0)
    bn.queue_answers("get_save_filename_input", str(target))
    run("Export Coverage Set...", view)
    assert last_text() == (
        f"Saved 1 records of set old as drcov to {target}.\n\n"
        "1 records were left out: 1 not a basic block of the current analysis."
    )


# ---------------------------------------------------------- set management


def test_combine_with_all_complement_touched_and_an_empty_result(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    bn.queue_answers("get_text_line_input", "TOUCHED(A) - A")
    run("Combine Coverage Sets...", view)
    assert sets(view)["B"] == frozenset({0x401010, 0x401020, 0x401030})
    assert "| Grouping | TOUCHED\\(A\\) \\- A |" in bn.reports[-1]["contents"]
    bn.queue_answers("get_text_line_input", "~A & ALL")
    run("Combine Coverage Sets...", view)
    assert sets(view)["C"] == frozenset(ALL_BLOCKS) - {0x401000}
    bn.queue_answers("get_text_line_input", "A - A")
    run("Combine Coverage Sets...", view)
    assert sets(view)["D"] == frozenset() and "the result is empty" in bn.reports[-1]["contents"]
    assert adapter.load_registry(view).highlight.set_name == "C"  # an empty result is not highlighted
    prompt = [call for call in bn.interaction_calls if call[0] == "get_text_line_input"][-1][1][0]
    assert "  A: 1 blocks (file: a.drcov)" in prompt and "ALL" in prompt
    # The prompt states the precedence the parser implements: the unary ~ first, then the binary operators.
    assert "As in Python, ~ binds tightest, then -, &, ^ and |." in prompt


def test_combine_prompt_abbreviates_long_legends(view):
    registry = CoverageRegistry(VIEW_BASE)
    for number in range(12):
        registry.add(CoverageSet(f"S{number}", frozenset(), KIND_EXPRESSION, "x"))
    adapter.save_registry(view, registry)
    bn.queue_answers("get_text_line_input", None)
    run("Combine Coverage Sets...", view)
    prompt = bn.interaction_calls[-1][1][0]
    assert "S9:" in prompt and "S10:" not in prompt and "... and 2 more (see List Coverage Sets)" in prompt


def test_sets_follow_reanalysis(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x40), (0x5000, 0x10)])  # 0x405000 is not analysed yet
    bn.queue_answers("get_text_line_input", "A")
    run("Combine Coverage Sets...", view)
    assert sets(view)["A"] == sets(view)["B"] == frozenset({0x401000, 0x401010, 0x401020, 0x401030})
    view.add_function(0x405000, "found_later", [(0x405000, 0x405010, [])])  # a later analysis finds the code
    run("List Coverage Sets", view)
    assert 0x405000 in sets(view)["A"] and 0x405000 in sets(view)["B"]
    assert "| A | file | 5 | 55.56% |" in bn.reports[-1]["contents"]


def test_remove_names_the_sets_computed_from_it(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    bn.queue_answers("get_text_line_input", "A | A")
    run("Combine Coverage Sets...", view)
    bn.queue_answers("get_choice_input", 0)
    run("Remove Coverage Set...", view)  # answered No
    question = [box["text"] for box in bn.message_boxes if box["buttons"] == bn.MessageBoxButtonSet.YesNoButtonSet]
    assert "Sets B were computed from it" in question[-1] and list(sets(view)) == ["A", "B"]


def test_coverage_at_an_address_without_a_block(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    run("Show Coverage at Address", view, 0x500000)
    assert last_text() == "No basic block contains 0x500000."


def test_module_chooser_explains_rejections_and_truncation(monkeypatch):
    from coverage_explorer.core.matching import MatchResult
    from coverage_explorer.core.models import Block, CoverageData, Module

    modules = [Module(index, f"m{index}.dll", 0, 0x1000, f"m{index}.dll") for index in range(250)]
    coverage = CoverageData(modules, [Block(index, 0, 1) for index in range(250)])
    match = MatchResult({}, {}, tuple(range(250)), (), {7: "size 0x1000 differs from the binary's 0x9000"})
    seen = {}

    def choose(prompt, title, choices):
        seen["prompt"], seen["choices"] = prompt, choices
        return 3

    monkeypatch.setattr(bn, "get_choice_input", choose)
    assert plugin._choose_module(coverage, modules, match) is modules[3]
    assert "Rejected: size 0x1000 differs from the binary's 0x9000." in seen["prompt"]
    assert "Showing the 200 modules with the most records of 250." in seen["prompt"]
    assert len(seen["choices"]) == 200 and seen["choices"][0] == "m0.dll (1 records)"


def test_create_functions_says_how_many_addresses_were_not_tried(view, tmp_path, monkeypatch):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10), (0x4000, 0x4), (0x4100, 0x4)])
    monkeypatch.setattr(adapter, "MAX_CREATED_FUNCTIONS", 1)
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("show_message_box", YES)
    run("Create Functions at Unanalysed Coverage...", view)
    assert view.get_function_at(0x404000) is not None and view.get_function_at(0x404100) is None
    assert "Created 1 functions. 1 addresses were not tried (at most 1 at once)." in last_text()


@pytest.mark.parametrize("choice, extension", [(0, "csv"), (1, "json"), (2, "md")])
def test_export_frontier_says_when_the_reach_budget_ran_out(view, tmp_path, monkeypatch, choice, extension):
    from coverage_explorer.core import index as index_module

    load(view, tmp_path, "a.drcov", [(0x1000, 0x10), (0x1020, 0x20)])
    monkeypatch.setattr(index_module, "FRONTIER_BUDGET", 0)
    target = tmp_path / f"frontier.{extension}"
    bn.queue_answers("get_choice_input", 0, choice)
    bn.queue_answers("get_save_filename_input", str(target))
    run("Export Coverage Frontier...", view)
    assert errors() == [] and "Reach was not estimated for at least 1 frontier block " in last_text()
    text = target.read_text(encoding="utf-8")
    if extension == "json":
        assert json.loads(text)["reach_not_estimated"] == 1
    elif extension == "md":
        assert "Reach was not estimated for at least 1 frontier block " in text
