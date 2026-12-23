"""Prompts and messages outside the state lock, frontier comments under it, and the cancellable analysis wait."""

from __future__ import annotations

import os
import threading

import binaryninja as bn
import pytest
from samples import ALL_BLOCKS, VIEW_BASE, view_drcov

from coverage_explorer import bn_adapter as adapter
from coverage_explorer import plugin
from coverage_explorer.core.registry import (
    KIND_EXPRESSION,
    KIND_FILE,
    MAX_SETS,
    CoverageRegistry,
    CoverageSet,
    make_set,
)

YES = bn.MessageBoxButtonResult.YesButton
README = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "README.md")


@pytest.fixture(autouse=True)
def registered():
    plugin._REGISTERED = False
    assert plugin.register() is True
    yield
    plugin._REGISTERED = False
    bn.BackgroundTaskThread.cancel_after_updates = None


def run(name: str, *args) -> None:
    bn.PluginCommand.find("Coverage Explorer\\" + name)["action"](*args)


def sets(view) -> dict[str, frozenset[int]]:
    return adapter.load_registry(view).mapping()


def lock_free(view) -> bool:
    """Whether another thread could take the state lock of ``view`` now."""
    lock = adapter.state_lock(view)
    taken: list[bool] = []

    def probe() -> None:
        got = lock.acquire(blocking=False)
        taken.append(got)
        if got:
            lock.release()

    thread = threading.Thread(target=probe)
    thread.start()
    thread.join()
    return taken[0]


def other_module_file(tmp_path) -> str:
    path = tmp_path / "other.drcov"
    path.write_bytes(view_drcov([(0x1010, 4)], name="other.exe").replace(b"0x0000000000410000", b"0x0000000000420000"))
    return str(path)


# ------------------------------------------------------------ prompts without the lock


def test_the_module_prompt_is_asked_without_the_state_lock(view, tmp_path, monkeypatch):
    original = bn.get_choice_input
    free: list[bool] = []

    def choice(prompt, title, choices):
        free.append(lock_free(view))
        return original(prompt, title, choices)

    monkeypatch.setattr(bn, "get_choice_input", choice)
    bn.queue_answers("get_open_filename_input", other_module_file(tmp_path))
    bn.queue_answers("get_choice_input", 0)
    run("Load Coverage File...", view)
    assert free == [True] and sets(view) == {"A": frozenset({0x401010})}


def test_the_base_prompt_is_asked_without_the_state_lock(view, tmp_path, monkeypatch):
    trace = tmp_path / "trace.log"
    trace.write_text("".join(f"{start + 0x800:#x}\n" for start in ALL_BLOCKS))
    free: list[bool] = []

    def address(prompt, title):
        free.append(lock_free(view))
        return VIEW_BASE + 0x800

    monkeypatch.setattr(bn, "get_address_input", address)
    bn.queue_answers("get_open_filename_input", str(trace))
    run("Load Coverage File...", view)
    assert free == [True] and sets(view) == {"A": frozenset(ALL_BLOCKS)}


def test_a_set_added_while_the_prompt_is_open_keeps_its_name(view, tmp_path, monkeypatch):
    original = bn.get_choice_input

    def choice(prompt, title, choices):
        # Another command adds set A while the dialog is open.
        with adapter.state_lock(view):
            registry = adapter.load_registry(view)
            registry.add(CoverageSet("A", frozenset({0x403000}), KIND_EXPRESSION, "other"))
            adapter.save_registry(view, registry)
        return original(prompt, title, choices)

    monkeypatch.setattr(bn, "get_choice_input", choice)
    bn.queue_answers("get_open_filename_input", other_module_file(tmp_path))
    bn.queue_answers("get_choice_input", 0)
    run("Load Coverage File...", view)
    assert sets(view) == {"A": frozenset({0x403000}), "B": frozenset({0x401010})}
    assert adapter.load_registry(view).highlight.set_name == "B"
    assert "Coverage set B" in bn.reports[-1]["title"]


def test_the_set_limit_is_checked_again_after_the_prompt(view, tmp_path, monkeypatch):
    original = bn.get_choice_input

    def choice(prompt, title, choices):
        with adapter.state_lock(view):
            registry = adapter.load_registry(view)
            for number in range(MAX_SETS - len(registry)):
                registry.add(CoverageSet(f"s{number}", frozenset(), KIND_EXPRESSION, "x"))
            adapter.save_registry(view, registry)
        return original(prompt, title, choices)

    monkeypatch.setattr(bn, "get_choice_input", choice)
    bn.queue_answers("get_open_filename_input", other_module_file(tmp_path))
    bn.queue_answers("get_choice_input", 0)
    run("Load Coverage File...", view)
    assert len(sets(view)) == MAX_SETS
    assert any(f"at most {MAX_SETS} coverage sets" in box["text"] for box in bn.message_boxes)


def test_the_empty_set_message_is_shown_without_the_state_lock(view, tmp_path, monkeypatch):
    registry = adapter.load_registry(view)
    registry.add(CoverageSet("E", frozenset(), KIND_EXPRESSION, "nothing"))
    adapter.save_registry(view, registry)
    original = plugin._message
    free: list[bool] = []

    def message(text, *, error=False):
        free.append(lock_free(view))
        original(text, error=error)

    monkeypatch.setattr(plugin, "_message", message)
    bn.queue_answers("get_choice_input", 0)
    run("Highlight Coverage Set...", view)
    assert free == [True] and "Set E covers no basic block" in bn.message_boxes[-1]["text"]


def test_frontier_comments_are_written_under_the_state_lock(view, tmp_path, monkeypatch):
    path = tmp_path / "a.drcov"
    path.write_bytes(view_drcov([(0x1000, 0x10), (0x1020, 0x20)]))
    bn.queue_answers("get_open_filename_input", str(path))
    run("Load Coverage File...", view)
    original = adapter.annotate_frontier
    free: list[bool] = []

    def annotate(*args, **kwargs):
        free.append(lock_free(view))
        return original(*args, **kwargs)

    monkeypatch.setattr(adapter, "annotate_frontier", annotate)
    bn.queue_answers("get_choice_input", 0)
    run("Comment Coverage Frontier...", view)
    assert free == [False] and view.get_comment_at(0x40100C).startswith("[coverage frontier: A]")


# ------------------------------------------------------------ adding a set made outside the lock


def test_add_new_set_renames_and_remaps(view):
    index = adapter.build_index(view)
    registry = CoverageRegistry()
    item = CoverageSet("A", frozenset({0x401000}), KIND_FILE, "a")
    registry.add(CoverageSet("A", frozenset(), KIND_EXPRESSION, "x"))
    added = adapter.add_new_set(registry, item, index, mapped_on=index)
    assert added.name == "B" and added.blocks == frozenset({0x401000}) and registry.names() == ["A", "B"]
    full = CoverageRegistry()
    for number in range(MAX_SETS):
        full.add(CoverageSet(f"s{number}", frozenset(), KIND_EXPRESSION, "x"))
    with pytest.raises(adapter.AdapterError, match="at most"):
        adapter.add_new_set(full, item, index)


def test_add_new_set_maps_a_profile_onto_a_changed_analysis(view, tmp_path):
    path = tmp_path / "a.drcov"
    path.write_bytes(view_drcov([(0x1000, 0x10)]))
    before = adapter.build_index(view)
    result = adapter.load_coverage(view, str(path), CoverageRegistry(), index=before)
    stale = CoverageSet(
        result.coverage_set.name, frozenset({0x403000}), KIND_FILE, "a", profile=result.coverage_set.profile,
        unmapped=7,
    )
    same = adapter.add_new_set(CoverageRegistry(), stale, before, mapped_on=before)
    assert same.blocks == frozenset({0x403000}) and same.unmapped == 7  # same analysis: kept as it is
    view.add_function(0x404000, None, [(0x404000, 0x404004, [])])
    after = adapter.build_index(view)
    assert after.fingerprint() != before.fingerprint()
    moved = adapter.add_new_set(CoverageRegistry(), stale, after, mapped_on=before)
    assert moved.blocks == frozenset(after.covered_by_profile(stale.profile)) == result.coverage_set.blocks
    assert moved.unmapped == len(after.outside(stale.profile))


def test_add_new_set_never_reuses_the_uid_of_a_set_removed_meanwhile(view):
    index = adapter.build_index(view)
    snapshot = CoverageRegistry()
    item = make_set(snapshot, {0x401000}, kind=KIND_FILE, source="a")  # stamped with the snapshot's next uid
    live = CoverageRegistry()
    operand = live.add(CoverageSet("X", frozenset({0x401010}), KIND_FILE, "x"))
    assert operand.uid == item.uid  # the live registry gave that uid away while the prompt was open
    live.add(
        CoverageSet("E", operand.blocks, KIND_EXPRESSION, "X", expression="X", bindings=(("X", operand.uid),))
    )
    live.remove("X")
    issued = live.next_uid()
    added = adapter.add_new_set(live, item, index)
    assert added.uid >= issued and added.uid != operand.uid
    assert live.missing_operands(live.get("E")) == ["X"]
    assert live.next_uid() > added.uid


def test_add_loaded_set_reports_the_analysis_the_set_was_mapped_onto(view, tmp_path):
    path = tmp_path / "a.drcov"
    path.write_bytes(view_drcov([(0x1010, 4), (0x4000, 4)]))
    before = adapter.build_index(view)
    view.add_function(0x404000, None, [(0x404000, 0x404004, [])])
    after = adapter.build_index(view)
    old = adapter.load_coverage(view, str(path), CoverageRegistry(), index=before)
    assert len(old.outside) == 1 and any("outside analysed code" in warning for warning in old.warnings)
    old.warnings.append("later warning")
    new = adapter.add_loaded_set(view, CoverageRegistry(), old, after, before)
    assert new.coverage_set.blocks == frozenset({0x401010, 0x404000}) and new.coverage_set.unmapped == 0
    assert new.outside == [] and new.total_blocks == after.block_count == before.block_count + 1
    assert not any("outside analysed code" in warning for warning in new.warnings)
    assert new.warnings[-1] == "later warning"
    assert [row.address for row in new.rows] == [row.address for row in after.function_rows(frozenset())]
    assert 0x404000 in {row.address for row in new.rows} and 0x404000 not in {row.address for row in old.rows}
    # The other way round: a set mapped with every range inside code is added after that code went away.
    inside = adapter.load_coverage(view, str(path), CoverageRegistry(), index=after)
    assert inside.outside == [] and not any("outside analysed code" in warning for warning in inside.warnings)
    back = adapter.add_loaded_set(view, CoverageRegistry(), inside, before, after)
    assert [start for start, _, _ in back.outside] == [0x404000] and back.total_blocks == before.block_count
    assert any("1 covered ranges lie outside analysed code" in warning for warning in back.warnings)
    # Same analysis: only the set changes (renamed and given a fresh uid), the report fields stay.
    registry = CoverageRegistry()
    registry.add(CoverageSet("A", frozenset(), KIND_EXPRESSION, "x"))
    kept = adapter.add_loaded_set(view, registry, old, before, before)
    assert kept.coverage_set.name == "B" and kept.outside == old.outside and kept.rows == old.rows
    assert kept.warnings == old.warnings and kept.total_blocks == old.total_blocks


def test_the_load_report_describes_the_set_remapped_after_the_prompt(view, tmp_path, monkeypatch):
    original = bn.get_choice_input
    path = tmp_path / "other.drcov"
    path.write_bytes(
        view_drcov([(0x1010, 4), (0x4000, 4)], name="other.exe").replace(b"0x0000000000410000", b"0x0000000000420000")
    )

    def choice(prompt, title, choices):
        # The analysis finds a function at the second covered range while the dialog is open.
        view.add_function(0x404000, None, [(0x404000, 0x404004, [])])
        return original(prompt, title, choices)

    monkeypatch.setattr(bn, "get_choice_input", choice)
    bn.queue_answers("get_open_filename_input", str(path))
    bn.queue_answers("get_choice_input", 0)
    run("Load Coverage File...", view)
    assert sets(view) == {"A": frozenset({0x401010, 0x404000})}
    total = adapter.build_index(view).block_count
    text = bn.reports[-1]["contents"]
    assert "Coverage ranges outside analysed code | 0" in text
    assert f"2 of {total} " in text
    assert "covered ranges lie outside analysed code" not in text
    assert "## Coverage outside analysed code (0)" in text and "sub\\_404000" in text


# ------------------------------------------------------------ the cancellable analysis wait


def test_wait_for_analysis_polls_and_can_be_cancelled(view, monkeypatch):
    sleeps: list[float] = []
    view.analysis_state = bn.AnalysisState.AnalyzeState
    view.on_analysis_update = lambda: None  # the analysis keeps running after it was started

    def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 3:
            view.analysis_state = bn.AnalysisState.IdleState

    monkeypatch.setattr(adapter.time, "sleep", sleep)
    adapter.wait_for_analysis(view, lambda: False)
    assert view.analysis_updates == 1 and view.analysis_waits == 0
    assert sleeps == [adapter.ANALYSIS_POLL_SECONDS] * 3
    view.analysis_state = bn.AnalysisState.ExtendedAnalyzeState
    answers = iter([False, True])
    with pytest.raises(adapter.OperationCancelled, match="waiting for the analysis"):
        adapter.wait_for_analysis(view, lambda: next(answers))
    assert view.analysis_updates == 2 and adapter.analysis_busy(view) is True


def test_wait_for_analysis_without_update_analysis_blocks(view):
    class Blocking:
        waits = 0

        def update_analysis_and_wait(self):
            self.waits += 1

    blocking = Blocking()
    adapter.wait_for_analysis(blocking, lambda: True)  # cannot poll: falls back to the blocking wait
    assert blocking.waits == 1
    view.analysis_state = bn.AnalysisState.AnalyzeState
    adapter.wait_for_analysis(view, lambda: True)  # the fake finishes at once: nothing left to cancel
    assert view.analysis_updates == 1 and view.analysis_waits == 1


def test_loading_can_be_cancelled_while_waiting_for_the_analysis(view, tmp_path, monkeypatch):
    path = tmp_path / "a.drcov"
    path.write_bytes(view_drcov([(0x1000, 0x10)]))
    view.analysis_state = bn.AnalysisState.AnalyzeState
    view.on_analysis_update = lambda: None

    def sleep(seconds):
        bn.BackgroundTaskThread.started[-1].cancel()

    monkeypatch.setattr(adapter.time, "sleep", sleep)
    bn.queue_answers("show_message_box", YES)
    bn.queue_answers("get_open_filename_input", str(path))
    run("Load Coverage File...", view)
    assert sets(view) == {} and view.analysis_updates == 1 and view.analysis_waits == 0
    assert any("cancelled while waiting for the analysis" in text for text in bn.find_logs("info"))


# ------------------------------------------------------------ the directory cap


def test_the_directory_cap_is_logged(view, tmp_path, monkeypatch):
    directory = tmp_path / "corpus"
    directory.mkdir()
    for number in range(3):
        (directory / f"{number}.drcov").write_bytes(view_drcov([(0x1000, 4)]))
    monkeypatch.setattr(adapter, "MAX_DIRECTORY_FILES", 2)
    result = adapter.load_directory(view, str(directory), CoverageRegistry(), combine=True)
    assert result.warnings == ["only the first 2 of 3 files were read"] and len(result.files) == 2
    assert any("only the first 2 of 3 files were read" in text for text in bn.find_logs("warn"))


def test_readme_states_the_directory_and_function_limits():
    with open(README, encoding="utf-8") as handle:
        text = handle.read()
    limitations = text.split("## Limitations", 1)[1].split("\n## ", 1)[0]
    assert f"{adapter.MAX_DIRECTORY_FILES} files" in limitations
    assert "not its subdirectories" in limitations and "hidden files" in limitations and "empty files" in limitations
    assert f"{adapter.MAX_CREATED_FUNCTIONS} functions per run" in limitations
