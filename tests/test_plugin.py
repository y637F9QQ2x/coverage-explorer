"""The registered commands, end to end against the fake Binary Ninja API."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest
from samples import LOOP_BLOCKS, MAIN_BLOCKS, view_drcov

from coverage_explorer import bn_adapter as adapter
from coverage_explorer import plugin
from coverage_explorer.core.matching import MatchResult
from coverage_explorer.core.models import CoverageData
from coverage_explorer.core.parsers import parse_drcov, parse_module_offset_text
from coverage_explorer.core.registry import KIND_EXPRESSION, MAX_SETS, CoverageRegistry, make_set

GREEN = bn.HighlightStandardColor.GreenHighlightColor
RED = bn.HighlightStandardColor.RedHighlightColor
NONE = bn.HighlightStandardColor.NoHighlightColor


@pytest.fixture(autouse=True)
def registered():
    plugin._REGISTERED = False
    assert plugin.register() is True
    yield
    plugin._REGISTERED = False


def command(name: str) -> dict:
    return bn.PluginCommand.find("Coverage Explorer\\" + name)


def run(name: str, *args) -> None:
    command(name)["action"](*args)


def colors(view) -> dict[int, object]:
    return {block.start: block.highlight.color for block in view.all_blocks() if block.highlight.color != NONE}


def load(view, tmp_path, name: str, entries: list[tuple[int, int]], module: str = "target.exe") -> None:
    path = tmp_path / name
    path.write_bytes(view_drcov(entries, name=module))
    bn.queue_answers("get_open_filename_input", str(path))
    run("Load Coverage File...", view)


def sets(view) -> dict[str, frozenset[int]]:
    return adapter.load_registry(view).mapping()


def last_report() -> dict:
    assert bn.reports, "no report was shown"
    return bn.reports[-1]


def errors() -> list[str]:
    return [box["text"] for box in bn.message_boxes if box["icon"] == bn.MessageBoxIcon.ErrorIcon]


# -------------------------------------------------------------------- load


def test_load_creates_a_highlighted_set_and_shows_a_summary(view, tmp_path):
    load(view, tmp_path, "run1.drcov", [(0x1000, 0x10), (0x2000, 0x10)])
    assert sets(view) == {"A": frozenset({0x401000, 0x402000, 0x402008})}
    assert colors(view) == {0x401000: GREEN, 0x402000: GREEN, 0x402008: GREEN}
    report = last_report()
    assert report["title"] == "Coverage set A" and "| Coverage records | 2 |" in report["contents"]
    assert "3 of 8 \\(37.50%\\)" in report["contents"] and report["plaintext"] == report["contents"]
    assert report["view"] is view  # shown in the view, so that its links navigate
    assert adapter.set_count(view) == 1 and errors() == []
    assert bn.BackgroundTaskThread.started and bn.BackgroundTaskThread.started[-1].finished
    assert any("loaded" in message for message in bn.find_logs("info"))


def test_load_respects_the_auto_highlight_setting(view, tmp_path):
    bn.Settings().set_bool(plugin.SETTING_AUTO_HIGHLIGHT, False)
    load(view, tmp_path, "run1.drcov", [(0x1000, 4)])
    assert sets(view) == {"A": frozenset({0x401000})} and colors(view) == {}


def test_load_cancelled_at_the_file_dialog(view):
    bn.queue_answers("get_open_filename_input", None)
    run("Load Coverage File...", view)
    assert sets(view) == {} and bn.reports == [] and bn.BackgroundTaskThread.started == []


def test_load_asks_for_the_module_when_nothing_matches(view, tmp_path):
    path = tmp_path / "other.drcov"
    path.write_bytes(view_drcov([(0x1010, 4)], name="other.exe").replace(b"0x0000000000410000", b"0x0000000000420000"))
    bn.queue_answers("get_open_filename_input", str(path), str(path))
    bn.queue_answers("get_choice_input", 0, None)
    run("Load Coverage File...", view)
    assert sets(view) == {"A": frozenset({0x401010})}
    name, (prompt, title, choices) = bn.interaction_calls[1]
    assert name == "get_choice_input" and choices == ["other.exe (1 records)"]
    assert prompt.startswith("No module in the coverage file matches this binary")
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)  # load the same file again
    run("Load Coverage File...", view)  # the second time the user cancels the choice
    assert list(sets(view)) == ["A"] and errors() == []
    assert any("no coverage module was chosen" in message for message in bn.find_logs("info"))


def test_load_errors_are_shown_not_raised(view, tmp_path):
    garbage = tmp_path / "garbage.bin"
    garbage.write_bytes(b"\x00\x01binary junk")
    bn.queue_answers("get_open_filename_input", str(garbage))
    run("Load Coverage File...", view)
    assert sets(view) == {} and len(errors()) == 1 and "unrecognised coverage format" in errors()[0]
    bn.queue_answers("get_open_filename_input", str(tmp_path / "missing.drcov"))
    run("Load Coverage File...", view)
    assert "cannot read" in errors()[-1]


def test_load_size_limit_setting(view, tmp_path):
    bn.Settings().set_integer(plugin.SETTING_MAX_FILE_MIB, 0)  # clamped to 1 MiB
    big = tmp_path / "big.drcov"
    big.write_bytes(view_drcov([(0x1000, 4)] * ((1 << 20) // 8 + 1)))
    bn.queue_answers("get_open_filename_input", str(big))
    run("Load Coverage File...", view)
    assert sets(view) == {} and "the limit is 1048576 bytes" in errors()[-1]


def test_load_can_be_cancelled_in_the_background(view, tmp_path):
    bn.BackgroundTaskThread.cancel_after_updates = 1
    load(view, tmp_path, "run.drcov", [(0x1000, 4)])
    assert sets(view) == {} and errors() == []
    assert any("cancelled" in message for message in bn.find_logs("info"))


def test_non_latin1_names_are_sanitised_for_choice_dialogs(view, tmp_path):
    load(view, tmp_path, "\u30ab\u30d0\u30ec\u30c3\u30b8.drcov", [(0x1000, 4)])
    bn.queue_answers("get_choice_input", 0)
    run("Highlight Coverage Set...", view)
    _, (_, _, choices) = [call for call in bn.interaction_calls if call[0] == "get_choice_input"][-1]
    assert choices == ["A: 1 blocks (file: ?????.drcov)"] and errors() == []


# ---------------------------------------------------------------- algebra


def test_combine_sets(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x40)])  # all of main
    load(view, tmp_path, "b.drcov", [(0x1010, 4), (0x3000, 1)])  # one block of main and leaf
    bn.queue_answers("get_text_line_input", "(A | B) - (a & b)")
    run("Combine Coverage Sets...", view)
    current = sets(view)
    assert current["C"] == frozenset(set(MAIN_BLOCKS) - {0x401010} | {0x403000})
    assert colors(view) == {block: GREEN for block in current["C"]}
    report = last_report()
    assert report["title"] == "Coverage set C" and "\\(A \\| B\\) \\- \\(A &amp; B\\)" in report["contents"]
    stored = adapter.load_registry(view).get("C")
    assert stored.source == "(A | B) - (A & B)" and stored.expression == "(A | B) - (a & b)"
    assert stored.bindings == (("A", 1), ("B", 2), ("a", 1), ("b", 2))


@pytest.mark.parametrize(
    "text, message",
    [("A |", "end of the expression"), ("A + B", "unexpected character '+'"), ("A | Q", "unknown coverage set 'Q'")],
)
def test_combine_reports_bad_expressions(view, tmp_path, text, message):
    load(view, tmp_path, "a.drcov", [(0x1000, 4)])
    bn.queue_answers("get_text_line_input", text)
    run("Combine Coverage Sets...", view)
    assert list(sets(view)) == ["A"] and message in errors()[-1]


def _fill_registry(view, count: int) -> None:
    registry = CoverageRegistry()
    for _ in range(count):
        registry.add(make_set(registry, set(), kind=KIND_EXPRESSION))
    adapter.save_registry(view, registry)


def test_combine_reports_the_set_limit_as_a_normal_error(view, monkeypatch):
    _fill_registry(view, MAX_SETS)
    bn.queue_answers("get_text_line_input", "A | B")
    run("Combine Coverage Sets...", view)
    assert "at most 256 coverage sets" in errors()[-1] and "Unexpected" not in errors()[-1]
    assert bn.pending_answers() == {"get_text_line_input": ["A | B"]}  # refused before asking for an expression
    # The limit is checked again in the background: another command may fill the registry meanwhile.
    _fill_registry(view, MAX_SETS - 1)
    start = plugin._start

    def start_after_another_set_was_added(title, work):
        registry = adapter.load_registry(view)
        registry.add(make_set(registry, set(), kind=KIND_EXPRESSION))
        adapter.save_registry(view, registry)
        start(title, work)

    monkeypatch.setattr(plugin, "_start", start_after_another_set_was_added)
    run("Combine Coverage Sets...", view)
    assert len(errors()) == 2 and "at most 256 coverage sets" in errors()[-1]
    assert len(adapter.load_registry(view)) == MAX_SETS
    assert not any("Traceback" in message for message in bn.find_logs("error"))


def test_combine_without_input_or_sets(view, tmp_path):
    run("Combine Coverage Sets...", view)
    assert "No coverage sets are loaded" in bn.message_boxes[-1]["text"]
    load(view, tmp_path, "a.drcov", [(0x1000, 4)])
    for answer in (None, "   "):
        bn.queue_answers("get_text_line_input", answer)
        run("Combine Coverage Sets...", view)
    assert list(sets(view)) == ["A"] and errors() == []


# -------------------------------------------------------------- highlights


def test_highlight_and_clear(view, tmp_path):
    bn.Settings().set_bool(plugin.SETTING_AUTO_HIGHLIGHT, False)
    load(view, tmp_path, "a.drcov", [(0x2000, 0x18)])
    bn.Settings().set_string(plugin.SETTING_COLOR, "Red")
    bn.queue_answers("get_choice_input", 0)
    run("Highlight Coverage Set...", view)
    assert colors(view) == {block: RED for block in LOOP_BLOCKS}
    run("Clear Highlight", view)
    assert colors(view) == {} and adapter.load_registry(view).highlight is None


def test_invalid_color_setting_falls_back_to_green(view, tmp_path):
    bn.Settings.values[plugin.SETTING_COLOR] = "Ultraviolet"
    load(view, tmp_path, "a.drcov", [(0x3000, 0x20)])
    assert colors(view) == {0x403000: GREEN}


def test_set_selection_can_be_cancelled(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x3000, 4)])
    for name in (
        "Highlight Coverage Set...",
        "Rename Coverage Set...",
        "Show Coverage Report...",
        "Show Coverage Frontier...",
        "Comment Coverage Frontier...",
        "Create Functions at Unanalysed Coverage...",
        "Export Coverage Report...",
        "Export Coverage Frontier...",
        "Export Coverage Set...",
        "Remove Coverage Set...",
    ):
        bn.queue_answers("get_choice_input", None)
        run(name, view)
    assert list(sets(view)) == ["A"] and errors() == [] and len(bn.reports) == 1


# ----------------------------------------------------------------- reports


def test_coverage_report(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10), (0x2008, 8)])
    bn.queue_answers("get_choice_input", 0)
    run("Show Coverage Report...", view)
    contents = last_report()["contents"]
    assert last_report()["title"] == "Coverage report A"
    assert (
        "| [`0x401000`](binaryninja://?expr=0x401000) | [main](binaryninja://?expr=0x401000) | 1 | 4 | 25.00% | "
        "4/16 | 16/64 | 1 |" in contents
    )
    assert "| [loop](binaryninja://?expr=0x402000) | 1 | 3 | 33.33% | 2/6 | 8/24 | 1 |" in contents
    assert "## Touched functions (2)" in contents and "## Untouched functions (1)" in contents
    assert "## Coverage outside analysed code (0)" in contents


@pytest.mark.parametrize("name", ["Show Coverage Report...", "List Coverage Sets"])
def test_unreadable_stored_sets_are_not_overwritten_by_a_command(view, tmp_path, monkeypatch, name):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    loaded = sets(view)
    before = view.metadata
    original = view.query_metadata

    def query(key):
        if key == adapter.STATE_KEY:
            raise TypeError("unknown metadata type")
        return original(key)

    monkeypatch.setattr(view, "query_metadata", query)
    bn.queue_answers("get_choice_input", 0)
    run(name, view)
    assert any("cannot be read from the database" in text for text in errors())
    assert view.metadata == before  # the stored sets were not replaced with an empty state
    monkeypatch.setattr(view, "query_metadata", original)
    assert sets(view) == loaded and adapter.set_count(view) == 1


def test_report_row_limit_setting(view, tmp_path):
    bn.Settings().set_integer(plugin.SETTING_REPORT_ROWS, 1)  # clamped to 10 rows; the view has 3 functions
    load(view, tmp_path, "a.drcov", [(0x1000, 4)])
    assert "not shown" not in last_report()["contents"]
    assert plugin._row_limit(view) == 10


def test_frontier_report_and_comments(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10), (0x1020, 0x20)])  # main without the 0x401010 arm
    bn.queue_answers("get_choice_input", 0)
    run("Show Coverage Frontier...", view)
    contents = last_report()["contents"]
    assert (
        "| [`0x401000`](binaryninja://?expr=0x401000) | [main](binaryninja://?expr=0x401000) | "
        "[`0x401010`](binaryninja://?expr=0x401010) (1) | 1 |" in contents
    )
    assert "1 covered block has 1 edge" in contents
    bn.queue_answers("get_choice_input", 0)
    run("Comment Coverage Frontier...", view)
    # The comment goes on the branch: the last instruction of the block.
    assert view.get_comment_at(0x40100C) == (
        "[coverage frontier: A] uncovered successors: 0x401010 (1 uncovered block behind)"
    )
    assert "Commented 1 frontier branches of set A." in bn.message_boxes[-1]["text"]


@pytest.mark.parametrize("choice, extension", [(0, "csv"), (1, "json"), (2, "md")])
def test_export_report(view, tmp_path, choice, extension):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    target = tmp_path / f"report.{extension}"
    bn.queue_answers("get_choice_input", 0, choice)
    bn.queue_answers("get_save_filename_input", str(target))
    run("Export Coverage Report...", view)
    text = target.read_text(encoding="utf-8")
    save_call = [call for call in bn.interaction_calls if call[0] == "get_save_filename_input"][-1]
    assert save_call[1][1:] == (f"*.{extension}", f"coverage-A.{extension}")
    assert f"Saved the coverage report of set A (3 functions) to {target}." in bn.message_boxes[-1]["text"]
    if extension == "csv":
        assert text.splitlines()[1] == "0x401000,main,1,4,25.00,4,16,16,64,0,1"
    elif extension == "json":
        assert json.loads(text)["summary"]["blocks_covered"] == 1
    else:
        assert text.startswith("# Coverage report: A") and "| `0x403000` | leaf | 0 | 1 | 0.00% |" in text


def test_export_report_cancelled_at_format_or_file(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    bn.queue_answers("get_choice_input", 0, None, 0, 0)
    bn.queue_answers("get_save_filename_input", None)
    run("Export Coverage Report...", view)
    run("Export Coverage Report...", view)
    assert errors() == [] and not list(tmp_path.glob("coverage-*"))


@pytest.mark.parametrize("choice", [0, 1, 2])
def test_export_coverage_set(view, tmp_path, choice):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10), (0x3000, 4)])
    target = tmp_path / "exported.out"
    bn.queue_answers("get_choice_input", 0, choice)
    bn.queue_answers("get_save_filename_input", str(target))
    run("Export Coverage Set...", view)
    data = target.read_bytes()
    assert "Saved 2 records of set A" in bn.message_boxes[-1]["text"]
    if choice == 0:
        # The recorded byte ranges are written, not the whole Binary Ninja blocks.
        assert [(b.offset, b.size) for b in parse_drcov(data, strict=True).blocks] == [(0x1000, 0x10), (0x3000, 4)]
        # The exported file loads back as an identical set.
        bn.queue_answers("get_open_filename_input", str(target))
        run("Load Coverage File...", view)
        assert sets(view)["B"] == sets(view)["A"]
    elif choice == 1:
        assert [b.offset for b in parse_module_offset_text(data.decode()).blocks] == [0x1000, 0x3000]
    else:
        assert data == b"0x401000\n0x403000\n"
    assert errors() == []


def test_export_set_cancelled(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    bn.queue_answers("get_choice_input", 0, None, 0, 1)
    bn.queue_answers("get_save_filename_input", "")
    run("Export Coverage Set...", view)
    run("Export Coverage Set...", view)
    assert errors() == []


# --------------------------------------------------------- set management


def test_remove_set_asks_first_and_clears_its_highlight(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    bn.queue_answers("get_choice_input", 0, 0)
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.NoButton, bn.MessageBoxButtonResult.YesButton)
    run("Remove Coverage Set...", view)
    assert list(sets(view)) == ["A"] and colors(view) == {0x401000: GREEN}
    run("Remove Coverage Set...", view)
    assert sets(view) == {} and colors(view) == {} and adapter.set_count(view) == 0
    assert bn.message_boxes[-1]["text"] == "Removed coverage set A and its highlight (1 blocks)."


def test_remove_keeps_the_highlight_of_another_set(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 0x10)])
    load(view, tmp_path, "b.drcov", [(0x3000, 0x20)])
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("show_message_box", bn.MessageBoxButtonResult.YesButton)
    run("Remove Coverage Set...", view)
    assert list(sets(view)) == ["B"] and colors(view) == {0x403000: GREEN}


def test_list_sets(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 4)])
    run("List Coverage Sets", view)
    contents = last_report()["contents"]
    assert last_report()["title"] == "Coverage sets" and "| A | file | 1 | 12.50% | 1 | a.drcov |" in contents


# ---------------------------------------------------- address and function


def test_coverage_at_address(view, tmp_path):
    run("Show Coverage at Address", view, 0x401004)
    assert bn.message_boxes[-1]["text"] == plugin.NO_SETS
    load(view, tmp_path, "a.drcov", [(0x1000, 4), (0x1000, 4)])
    load(view, tmp_path, "b.drcov", [(0x3000, 4)])
    run("Show Coverage at Address", view, 0x401004)
    assert bn.message_boxes[-1]["text"] == (
        "0x401004 is in the basic block 0x401000-0x401010 in main.\n\n"
        "A: its block ran only in part; this instruction did not run\nB: not covered"
    )
    run("Show Coverage at Address", view, 0x401000)
    assert bn.message_boxes[-1]["text"].endswith("A: this instruction ran (2 hits)\nB: not covered")
    run("Show Coverage at Address", view, 0x500000)
    assert bn.message_boxes[-1]["text"] == "No basic block contains 0x500000."


def test_function_coverage(view, tmp_path):
    function = view.get_function_at(0x401000)
    run("Show Function Coverage", view, function)
    assert bn.message_boxes[-1]["text"] == plugin.NO_SETS
    load(view, tmp_path, "a.drcov", [(0x1000, 0x20)])
    run("Show Function Coverage", view, function)
    report = last_report()
    assert report["title"] == "Coverage of main"
    assert "| A | 2 | 4 | 50.00% | 8/16 | 32/64 | 1 | a.drcov |" in report["contents"]


# ------------------------------------------------------------ robustness


def test_is_valid_callbacks(view, tmp_path):
    validity = {entry["name"]: entry["is_valid"] for entry in bn.PluginCommand.registered}
    assert validity["Coverage Explorer\\Load Coverage File..."] is None
    assert validity["Coverage Explorer\\Load Coverage Directory..."] is None
    kinds = {entry["name"]: entry["kind"] for entry in bn.PluginCommand.registered}
    checks = [(name, check) for name, check in validity.items() if check is not None]
    assert len(checks) == 16

    def arguments(name):
        if kinds[name] == "address":
            return (view, 0x401000)
        if kinds[name] == "function":
            return (view, view.get_function_at(0x401000))
        return (view,)

    for name, check in checks:
        assert check(*arguments(name)) is False, name
    load(view, tmp_path, "a.drcov", [(0x1000, 4)])
    for name, check in checks:
        assert check(*arguments(name)) is True, name
    assert all(check(object()) is False for name, check in checks if kinds[name] == "global")


def test_unexpected_errors_are_logged_and_shown(view, tmp_path, monkeypatch):
    load(view, tmp_path, "a.drcov", [(0x1000, 4)])
    view.broken = True  # the analysis can no longer be read
    monkeypatch.setattr(adapter, "set_summaries", lambda bv: [{"name": "A", "kind": "file", "blocks": 1, "source": ""}])
    bn.queue_answers("get_choice_input", 0)
    run("Show Coverage Report...", view)
    assert any("Traceback" in message for message in bn.find_logs("error"))
    assert "Unexpected error" in errors()[-1]
    run("Show Coverage at Address", object(), 0)  # not even a view: it has no sets
    assert len(errors()) == 1 and bn.message_boxes[-1]["text"] == plugin.NO_SETS


def test_message_box_failures_fall_back_to_the_log(view, monkeypatch):
    def broken_box(*args):
        raise RuntimeError("no UI")

    monkeypatch.setattr(bn, "show_message_box", broken_box)
    run("Show Coverage at Address", view, 0x401000)
    assert any("could not show a message box" in message for message in bn.find_logs("warn"))


def test_settings_schema():
    schema = bn.Settings.schema
    assert set(schema) == {key for key, _ in plugin.SETTINGS}
    assert schema[plugin.SETTING_COLOR]["enum"] == list(adapter.HIGHLIGHT_COLORS)
    assert schema[plugin.SETTING_COLOR]["default"] == "Green"
    assert schema[plugin.SETTING_AUTO_HIGHLIGHT]["default"] is True
    assert schema[plugin.SETTING_MAX_FILE_MIB]["default"] == 512
    assert all(entry["ignore"] == ["SettingsProjectScope", "SettingsResourceScope"] for entry in schema.values())


def test_settings_helpers_tolerate_bad_values(view, monkeypatch):
    assert plugin._clamp("12", (1, 5), 3) == 3 and plugin._clamp(float("nan"), (1, 5), 3) == 3
    assert plugin._clamp(True, (1, 5), 3) == 3 and plugin._clamp(99.5, (1, 5), 3) == 5
    assert plugin._limits(view).max_input_size == 512 << 20

    class Exploding:
        def __init__(self, *args):
            raise RuntimeError("settings are unavailable")

    monkeypatch.setattr(bn, "Settings", Exploding)
    assert plugin._color_name(view) == "Green" and plugin._auto_highlight(view) is True
    assert plugin._row_limit(view) == 2000


def test_registering_settings_twice_is_harmless(monkeypatch):
    plugin._register_settings()  # every key already exists: nothing is re-registered
    assert not bn.find_logs("warn")
    bn.Settings.reset()
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert len(bn.find_logs("warn")) == len(plugin.SETTINGS)


def test_combine_without_auto_highlight(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 4)])
    bn.Settings().set_bool(plugin.SETTING_AUTO_HIGHLIGHT, False)
    bn.queue_answers("get_text_line_input", "A | A")
    run("Combine Coverage Sets...", view)
    registry = adapter.load_registry(view)
    assert registry.names() == ["A", "B"] and registry.highlight.set_name == "A"


def test_dialog_helpers_tolerate_unusual_answers(monkeypatch):
    monkeypatch.setattr(bn, "get_text_line_input", lambda prompt, title: "already text")
    assert plugin._text_input("prompt", "title") == "already text"
    monkeypatch.setattr(bn, "get_choice_input", lambda prompt, title, choices: 7)
    assert plugin._choose("prompt", ["a", "b"]) is None
    assert plugin._choose_module(CoverageData(), [], MatchResult({}, {}, (), ())) is None


def test_is_valid_callbacks_swallow_errors(view, monkeypatch):
    def explode(bv):
        raise RuntimeError("metadata unavailable")

    monkeypatch.setattr(adapter, "set_count", explode)
    for entry in bn.PluginCommand.registered:
        if entry["is_valid"] is not None:
            args = (view,) if entry["kind"] == "global" else (view, 0)
            assert entry["is_valid"](*args) is False


def test_combine_refuses_an_expression_whose_stored_form_is_too_long(view, tmp_path, monkeypatch):
    load(view, tmp_path, "a.drcov", [(0x1000, 4)])
    evaluated = []
    original = plugin.algebra.evaluate
    monkeypatch.setattr(
        plugin.algebra, "evaluate", lambda *args, **kwargs: evaluated.append(1) or original(*args, **kwargs)
    )
    bn.queue_answers("get_text_line_input", "|".join(["A"] * 2048))  # 4095 characters, 8189 once written out
    run("Combine Coverage Sets...", view)
    assert list(sets(view)) == ["A"] and evaluated == []
    assert "once written out in full" in errors()[-1] and "Unexpected" not in errors()[-1]


def test_list_coverage_sets_rebuilds_a_missing_summary(view, tmp_path):
    load(view, tmp_path, "a.drcov", [(0x1000, 4)])
    view.remove_metadata(adapter.SUMMARY_KEY)
    assert adapter.stored_summaries(view) is None
    run("List Coverage Sets", view)
    assert [item["name"] for item in adapter.stored_summaries(view)] == ["A"]
