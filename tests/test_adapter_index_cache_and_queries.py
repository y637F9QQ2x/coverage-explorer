"""Index cache, single-address and single-function queries, directory hit counts and function creation.

* the index of the analysis is cached per view and dropped when Binary Ninja reports a change;
  in the UI it is kept from one command to the next (each gets a new view wrapper) until the file closes;
* questions about one address or function read only the functions involved;
* a combined directory set counts the files that reached each block;
* no function is created between the blocks of an existing function.
"""

from __future__ import annotations

import gc
import sys
import weakref

import binaryninja as bn
import pytest
from samples import ALL_BLOCKS, MAIN_BLOCKS, VIEW_BASE, build_sample_view, view_drcov

from coverage_explorer import bn_adapter as adapter
from coverage_explorer import plugin
from coverage_explorer.core.profile import CoverageProfile
from coverage_explorer.core.registry import HIGHLIGHT_HEAT, KIND_EXPRESSION, CoverageRegistry, CoverageSet

YES = bn.MessageBoxButtonResult.YesButton


@pytest.fixture(autouse=True)
def registered():
    plugin._REGISTERED = False
    assert plugin.register() is True
    yield
    plugin._REGISTERED = False


@pytest.fixture
def walks(monkeypatch):
    """Counts the full walks of the analysis (``build_index`` calls)."""
    calls: list[object] = []
    original = adapter.build_index

    def counting(bv, cancelled=None):
        calls.append(bv)
        return original(bv, cancelled)

    monkeypatch.setattr(adapter, "build_index", counting)
    return calls


@pytest.fixture
def watched(view):
    view.notifications_enabled = True
    return view


def run(name: str, *args) -> None:
    bn.PluginCommand.find("Coverage Explorer\\" + name)["action"](*args)


def last_text() -> str:
    return bn.message_boxes[-1]["text"]


def store(view, *items: CoverageSet) -> CoverageRegistry:
    registry = CoverageRegistry(VIEW_BASE)
    for item in items:
        registry.add(item)
    adapter.save_registry(view, registry)
    return registry


def file_set(name: str, records) -> CoverageSet:
    return CoverageSet(name, frozenset(), profile=CoverageProfile.from_records(records))


# -------------------------------------------------------------- the index cache


def test_the_index_is_read_once_while_the_analysis_does_not_change(watched, walks):
    store(watched, file_set("A", [(0x401000, 0x401004)]))
    first = adapter.current_index(watched)
    assert adapter.current_index(watched) is first and adapter.cached_index(watched) is first
    registry, index = adapter.open_state(watched)
    assert index is first and len(walks) == 1 and registry.get("A").blocks == {0x401000}
    assert len(watched._notifications) == 1  # one watch per view wrapper


@pytest.mark.parametrize(
    "change",
    [
        lambda view: view.add_function(0x404000, "new", [(0x404000, 0x404004, [])]),  # function added
        lambda view: view.notify("function_updated", view.get_function_at(0x401000)),  # reanalysed
        lambda view: view.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 0x401000, "renamed")),
        lambda view: view.notify("function_removed", view.get_function_at(0x403000)),
    ],
    ids=["added", "updated", "renamed", "removed"],
)
def test_a_reported_change_makes_the_next_command_read_the_analysis_again(watched, walks, change):
    first = adapter.current_index(watched)
    change(watched)
    assert adapter.cached_index(watched) is None
    second = adapter.current_index(watched)
    assert second is not first and len(walks) == 2
    assert adapter.current_index(watched) is second and len(walks) == 2


def test_new_blocks_reach_the_sets_through_the_cache(watched):
    store(watched, file_set("A", [(0x401000, 0x401004), (0x404000, 0x404004)]))
    registry, _ = adapter.open_state(watched)
    assert registry.get("A").blocks == {0x401000}
    watched.add_function(0x404000, "found", [(0x404000, 0x404010, [])])
    registry, index = adapter.open_state(watched)
    assert registry.get("A").blocks == {0x401000, 0x404000} and index.function(0x404000).name == "found"


def test_a_change_during_the_walk_is_not_missed(watched, monkeypatch):
    original = adapter.build_index

    def changing(bv, cancelled=None):
        index = original(bv, cancelled)
        bv.notify("function_updated", bv.get_function_at(0x401000))  # the analysis moved on meanwhile
        return index

    monkeypatch.setattr(adapter, "build_index", changing)
    adapter.current_index(watched)
    assert adapter.cached_index(watched) is None


def test_a_rebase_invalidates_the_cache(watched, walks):
    adapter.current_index(watched)
    watched._image_base = 0x10400000
    assert adapter.cached_index(watched) is None
    adapter.current_index(watched)
    assert len(walks) == 2


def test_views_that_cannot_report_changes_are_read_every_time(view, walks):
    assert view.notifications_enabled is False
    adapter.current_index(view)
    adapter.current_index(view)
    assert len(walks) == 2 and adapter.cached_index(view) is None

    class Silent:
        def __init__(self, inner):
            self.inner = inner

        def __getattr__(self, name):
            if name == "register_notification":
                raise AttributeError(name)
            return getattr(self.inner, name)

    silent = Silent(view)
    adapter.current_index(silent)
    assert adapter.cached_index(silent) is None


def test_another_wrapper_of_the_view_uses_the_same_cache(watched, walks):
    first = adapter.current_index(watched)
    other = watched.wrapper()  # Binary Ninja made a new Python object for the same core view
    assert other is not watched and other == watched
    assert adapter.cached_index(other) is first and adapter.current_index(other) is first
    assert len(walks) == 1 and len(watched._notifications) == 1  # still the one watch, on the first wrapper
    other.notify("function_updated", other.get_function_at(0x401000))  # reaches the watch: one core view
    assert adapter.cached_index(other) is None and adapter.cached_index(watched) is None
    assert adapter.current_index(other) is not first and len(walks) == 2


def test_another_view_of_the_same_file_has_its_own_entry(watched, walks):
    adapter.current_index(watched)
    raw = bn.FakeBinaryView(file=watched.file)  # e.g. the Raw view next to the PE view: one session, two views
    raw._functions = watched._functions
    raw.notifications_enabled = True
    assert raw != watched and adapter.cached_index(raw) is None
    adapter.current_index(raw)
    assert len(walks) == 2 and len(watched._notifications) == 1 and len(raw._notifications) == 1
    assert adapter.cached_index(watched) is not None and adapter.cached_index(raw) is not None


def test_the_cache_entry_goes_away_with_its_wrapper(tmp_path):
    view = build_sample_view(str(tmp_path / "target.exe"))
    view.notifications_enabled = True
    key = adapter._view_key(view)
    adapter.current_index(view)
    assert adapter._INDEX_CACHE[key].index is not None
    del view
    gc.collect()
    assert key not in adapter._INDEX_CACHE


def test_a_replaced_entry_does_not_remove_its_successor(watched):
    adapter.current_index(watched)
    key = adapter._view_key(watched)
    entry = adapter._INDEX_CACHE[key]
    adapter._forget(key, adapter._CachedIndex(lambda: None, adapter._AnalysisWatch()))  # a stale finalizer
    assert adapter._INDEX_CACHE[key] is entry
    adapter._forget(key, entry)
    assert key not in adapter._INDEX_CACHE and entry.index is None


def test_a_disposed_wrapper_has_a_key_and_serves_nothing(watched):
    adapter.current_index(watched)
    entry = adapter._INDEX_CACHE[adapter._view_key(watched)]
    other = watched.wrapper()
    watched.dispose()
    assert adapter._view_key(watched) == (watched.file.session_id, id(watched))
    assert not entry.serves(other) and not adapter._same_view(watched, other)


# ------------------------------------------- the UI: kept from command to command until the file closes


class _FakeUI:
    """The parts of ``binaryninjaui`` the close watch uses."""

    def __init__(self, register_fails: bool = False) -> None:
        ui = self
        self.registered: list[object] = []

        class UIContextNotification:
            def __init__(self) -> None:
                pass

        class UIContext:
            @staticmethod
            def registerNotification(notification) -> None:  # noqa: N802
                if register_fails:
                    raise RuntimeError("no UI context")
                ui.registered.append(notification)

        self.UIContextNotification = UIContextNotification
        self.UIContext = UIContext


class _FileContext:
    def __init__(self, metadata) -> None:
        self.metadata = metadata

    def getMetadata(self):  # noqa: N802
        return self.metadata


@pytest.fixture
def ui(monkeypatch):
    fake_ui = _FakeUI()
    monkeypatch.setitem(sys.modules, "binaryninjaui", fake_ui)
    monkeypatch.setattr(adapter, "_CLOSE_WATCH", None)
    monkeypatch.setattr(adapter, "_INDEX_CACHE", {})
    assert adapter.watch_view_closes() is True
    return fake_ui


def _close(ui, view) -> None:
    (notification,) = ui.registered
    notification.OnAfterCloseFile(object(), _FileContext(view.file), object())


def test_in_the_ui_every_command_wrapper_reuses_the_index(ui, watched, walks, tmp_path):
    path = tmp_path / "a.drcov"
    path.write_bytes(view_drcov([(0x1000, 0x10)]))
    bn.queue_answers("get_open_filename_input", str(path))
    run("Load Coverage File...", watched.wrapper())
    for _ in range(3):
        command_view = watched.wrapper()  # what PluginCommand._default_action builds for every command
        run("List Coverage Sets", command_view)
        del command_view
        gc.collect()
    assert len(walks) == 1 and "The view has 8 analysed basic blocks." in bn.reports[-1]["contents"]
    assert len(watched._notifications) == 1
    watched.add_function(0x404000, "found", [(0x404000, 0x404010, [])])  # reported to the held wrapper's watch
    run("List Coverage Sets", watched.wrapper())
    assert len(walks) == 2 and "The view has 9 analysed basic blocks." in bn.reports[-1]["contents"]


def test_closing_the_file_releases_the_held_wrapper(ui, watched, monkeypatch):
    walks: list[int] = []  # counts only: the shared ``walks`` fixture would keep the wrappers alive
    original = adapter.build_index
    monkeypatch.setattr(adapter, "build_index", lambda bv, cancelled=None: walks.append(1) or original(bv, cancelled))
    command_view = watched.wrapper()
    adapter.current_index(command_view)
    held = weakref.ref(command_view)
    del command_view
    gc.collect()
    assert held() is not None and len(adapter._INDEX_CACHE) == 1  # kept for the next command
    other = bn.FakeBinaryView(filename="other.exe")
    other.notifications_enabled = True
    adapter.current_index(other)
    _close(ui, watched)
    gc.collect()
    assert held() is None and watched._notifications == []  # the watch is unregistered, the wrapper freed
    assert list(adapter._INDEX_CACHE) == [adapter._view_key(other)]  # other files stay cached
    assert adapter.cached_index(watched) is None
    adapter.current_index(watched.wrapper())
    assert len(walks) == 3


def test_a_disposed_held_wrapper_is_released(ui, watched, walks):
    command_view = watched.wrapper()
    adapter.current_index(command_view)
    entry = adapter._INDEX_CACHE[adapter._view_key(watched)]
    command_view.dispose()  # a script left its ``with`` block: the view is gone
    adapter.current_index(watched)
    assert entry.index is None and entry.view() is None and len(walks) == 2
    assert adapter._INDEX_CACHE[adapter._view_key(watched)].view() is watched


def test_a_close_of_an_unknown_file_or_a_broken_context_does_nothing(ui, watched):
    adapter.current_index(watched)
    _close(ui, bn.FakeBinaryView())
    ui.registered[0].OnAfterCloseFile(None, object(), None)  # no getMetadata
    assert adapter.cached_index(watched) is not None
    assert adapter.release_session(watched.file.session_id) == 1 and adapter.release_session(-1) == 0


def test_the_close_watch_is_installed_once_and_only_in_the_ui(monkeypatch):
    monkeypatch.setattr(adapter, "_CLOSE_WATCH", None)
    monkeypatch.setitem(sys.modules, "binaryninjaui", None)  # import fails: headless or a test
    assert adapter.watch_view_closes() is False
    bn.set_ui_enabled(False)
    monkeypatch.setitem(sys.modules, "binaryninjaui", _FakeUI())
    assert adapter.watch_view_closes() is False  # headless: binaryninjaui must not even be imported
    bn.set_ui_enabled(True)
    monkeypatch.setitem(sys.modules, "binaryninjaui", _FakeUI(register_fails=True))
    assert adapter.watch_view_closes() is False and adapter._CLOSE_WATCH is None
    fake_ui = _FakeUI()
    monkeypatch.setitem(sys.modules, "binaryninjaui", fake_ui)
    assert adapter.watch_view_closes() is True and adapter.watch_view_closes() is True
    assert len(fake_ui.registered) == 1 and adapter._CLOSE_WATCH is fake_ui.registered[0]


def test_registering_the_plugin_installs_the_close_watch(monkeypatch):
    fake_ui = _FakeUI()
    monkeypatch.setitem(sys.modules, "binaryninjaui", fake_ui)
    monkeypatch.setattr(adapter, "_CLOSE_WATCH", None)
    plugin._REGISTERED = False
    assert plugin.register() is True
    assert len(fake_ui.registered) == 1


def test_headless_the_wrapper_is_held_weakly(watched):
    assert adapter._CLOSE_WATCH is None
    adapter.current_index(watched)
    entry = adapter._INDEX_CACHE[adapter._view_key(watched)]
    assert isinstance(entry.view, weakref.ref) and entry.finalizer is not None


def test_the_watch_counts_only_what_it_asked_for(watched):
    watch = adapter._AnalysisWatch()
    assert watch.notifications == bn.NotificationType.FunctionUpdates | bn.NotificationType.SymbolUpdates
    watch.function_added(watched, None)
    watch.symbol_updated(watched, None)
    assert watch.changes == 2


def test_the_watch_listens_to_everything_without_notification_flags(monkeypatch):
    monkeypatch.delattr(bn, "NotificationType")
    assert adapter._watched_notifications() is None


# ----------------------------------------------------- questions about one place


def test_address_and_function_questions_do_not_walk_the_analysis(view, walks, tmp_path):
    store(view, file_set("A", [(0x401000, 0x401004), (0x402008, 0x402009)]))
    registry, blocks_of = adapter.query_state(view, adapter.functions_at(view, 0x401000))
    assert walks == [] and blocks_of["A"] == {0x401000}  # only main was read
    result = adapter.coverage_at(view, registry, 0x401000, blocks_of)
    assert result.covering == ["A"]
    registry, blocks_of = adapter.query_state(view, [view.get_function_at(0x402000)])
    assert walks == [] and blocks_of["A"] == {0x402008}
    (row,) = [row for _, row in adapter.function_coverage(view, registry, view.get_function_at(0x402000), blocks_of)]
    assert row.coverage.covered_blocks == 1 and row.coverage.total_blocks == 3


def test_local_answers_follow_the_current_analysis(view, walks):
    # The stored blocks are from an older analysis; the local answer maps the profile onto the blocks of now.
    registry = store(view, CoverageSet("A", frozenset({0x401000}), profile=CoverageProfile.from_records(
        [(0x403000, 0x403004)])))
    assert registry.get("A").blocks == {0x401000}
    _, blocks_of = adapter.query_state(view, [view.get_function_at(0x401000)])
    assert 0x401000 not in blocks_of["A"]
    _, blocks_of = adapter.query_state(view, [view.get_function_at(0x403000)])
    assert blocks_of["A"] == {0x403000} and walks == []


def test_local_answers_equal_the_full_mapping_with_shared_blocks_and_touched(tmp_path, walks):
    view = bn.FakeBinaryView(bytes(0x10000), start=VIEW_BASE, filename=str(tmp_path / "t.exe"))
    # f and g share the tail block 0x401100; h shares 0x402100 with g.
    view.add_function(0x401000, "f", [(0x401000, 0x401010, [0x401100]), (0x401100, 0x401110, [])])
    view.add_function(0x401200, "g", [(0x401200, 0x401210, [0x401100]), (0x401100, 0x401110, []),
                                      (0x402100, 0x402110, [])])
    view.add_function(0x402000, "h", [(0x402000, 0x402010, [0x402100]), (0x402100, 0x402110, [])])
    a = CoverageSet("A", frozenset(), profile=CoverageProfile.from_records([(0x402000, 0x402004)]))
    registry = CoverageRegistry(VIEW_BASE)
    a = registry.add(a)
    t = registry.add(CoverageSet("T", frozenset(), KIND_EXPRESSION, "x", expression="TOUCHED(A)",
                                 bindings=(("A", a.uid),)))
    registry.add(CoverageSet("TT", frozenset(), KIND_EXPRESSION, "x", expression="TOUCHED(T) - T",
                             bindings=(("T", t.uid),)))
    registry.add(CoverageSet("N", frozenset(), KIND_EXPRESSION, "x", expression="~T", bindings=(("T", t.uid),)))
    adapter.save_registry(view, registry)
    full, index = adapter.open_state(view)
    walks.clear()
    for function in view.functions:
        _, blocks_of = adapter.query_state(view, [function])
        for start, _ in adapter.function_blocks(function):
            for name in ("A", "T", "TT", "N"):
                assert (start in blocks_of[name]) == (start in full.get(name).blocks), (function.name, name, start)
    assert walks == []
    assert full.get("TT").blocks == {0x401200, 0x401100}  # g shares h's block, so all of g is touched


def test_a_question_about_too_many_functions_reads_everything(view, walks, monkeypatch):
    store(view, file_set("A", [(0x401000, 0x401004)]))
    monkeypatch.setattr(adapter, "MAX_LOCAL_FUNCTIONS", 0)
    _, blocks_of = adapter.query_state(view, [view.get_function_at(0x401000)])
    assert blocks_of["A"] == {0x401000} and len(walks) == 1
    assert adapter.local_index(view, [view.get_function_at(0x401000)], 0) is None


def test_a_valid_cached_index_answers_questions_too(watched, walks):
    store(watched, file_set("A", [(0x401000, 0x401004)]))
    adapter.open_state(watched)
    _, blocks_of = adapter.query_state(watched, [])
    assert blocks_of["A"] == {0x401000} and len(walks) == 1


def test_local_index_follows_shared_blocks_only_as_deep_as_needed(tmp_path):
    view = bn.FakeBinaryView(bytes(0x10000), start=VIEW_BASE, filename=str(tmp_path / "t.exe"))
    view.add_function(0x401000, "f", [(0x401000, 0x401010, [])])
    view.add_function(0x401100, "g", [(0x401100, 0x401110, [0x401000]), (0x401000, 0x401010, [])])
    view.add_function(0x401200, "h", [(0x401200, 0x401210, [0x401100]), (0x401100, 0x401110, [])])
    f = view.get_function_at(0x401000)
    assert [info.name for info in adapter.local_index(view, [f, f], 0).functions] == ["f"]
    assert [info.name for info in adapter.local_index(view, [f], 1).functions] == ["f", "g"]
    assert [info.name for info in adapter.local_index(view, [f], 2).functions] == ["f", "g", "h"]
    assert [info.name for info in adapter.local_index(view, [f], 5).functions] == ["f", "g", "h"]

    class Broken(bn.FakeBinaryView):
        def get_basic_blocks_starting_at(self, addr):
            raise RuntimeError("closed")

        def get_basic_blocks_at(self, addr):
            raise RuntimeError("closed")

    broken = Broken(bytes(0x100), start=VIEW_BASE)
    assert adapter._owners(broken, VIEW_BASE) == [] and adapter.functions_at(broken, VIEW_BASE) == []


def test_show_coverage_at_address_reads_only_the_function_there(view, walks, tmp_path):
    path = tmp_path / "a.drcov"
    path.write_bytes(view_drcov([(0x1000, 0x10)]))
    bn.queue_answers("get_open_filename_input", str(path))
    run("Load Coverage File...", view)
    walks.clear()
    run("Show Coverage at Address", view, 0x401004)
    assert walks == [] and "A: this instruction ran" in last_text()
    run("Show Function Coverage", view, view.get_function_at(0x401000))
    assert walks == [] and "| A | 1 | 4 | 25.00% |" in bn.reports[-1]["contents"]


def test_list_coverage_sets_uses_the_cached_index(watched, walks, tmp_path):
    path = tmp_path / "a.drcov"
    path.write_bytes(view_drcov([(0x1000, 0x10)]))
    bn.queue_answers("get_open_filename_input", str(path))
    run("Load Coverage File...", watched)
    run("List Coverage Sets", watched)
    assert len(walks) == 1 and "The view has 8 analysed basic blocks." in bn.reports[-1]["contents"]


# ------------------------------------------------- hits of a combined directory


def _trace_corpus(tmp_path):
    directory = tmp_path / "traces"
    directory.mkdir()
    # Three address traces reach main's first block, each at another instruction; two reach leaf.
    (directory / "1.txt").write_bytes(b"0x401000\n0x403000\n")
    (directory / "2.txt").write_bytes(b"0x401004\n0x403000\n")
    (directory / "3.txt").write_bytes(b"0x401008\n")
    return str(directory)


def test_a_combined_set_counts_the_files_that_reached_each_block(view, tmp_path):
    result = adapter.load_directory(view, _trace_corpus(tmp_path), CoverageRegistry(VIEW_BASE), combine=True)
    (item,) = result.sets
    assert item.files == 3 and item.blocks == {0x401000, 0x403000}
    assert item.profile.hits(0x401000, 0x401010) == 1  # no single address was recorded by more than one file
    assert item.hits(0x401000, 0x401010) == 3 and item.hits(0x403000, 0x403020) == 2
    assert item.block_hits == {(0x401000, 0x401010): 3}  # leaf's count is already the profile's
    main = next(row for row in result.rows if row.name == "main")
    assert main.detail.hits == 3
    # The exact counts are stored, used by reports, the heat map and Show Function Coverage.
    registry = CoverageRegistry(VIEW_BASE)
    registry.add(item)
    adapter.save_registry(view, registry)
    registry, index = adapter.open_state(view)
    assert registry.get("A").block_hits == {(0x401000, 0x401010): 3}
    adapter.apply_highlight(view, registry, "A", "Green", index=index, style=HIGHLIGHT_HEAT)
    assert registry.highlight.mixes == {0x401000: 255, 0x403000: 161}
    ((_, row),) = adapter.function_coverage(view, registry, view.get_function_at(0x401000))
    assert row.detail.hits == 3
    rows = plugin._report_rows(view, index, registry.get("A"))
    assert next(row for row in rows if row.name == "main").detail.hits == 3


def test_after_a_split_the_profile_count_is_used(view, tmp_path):
    result = adapter.load_directory(view, _trace_corpus(tmp_path), CoverageRegistry(VIEW_BASE), combine=True)
    (item,) = result.sets
    main = view.get_function_at(0x401000)
    first = main._blocks[0]
    first._end = 0x401004  # a reanalysis split main's first block
    main._blocks.insert(1, bn.FakeBasicBlock(main, 0x401004, 0x401010))
    registry = CoverageRegistry(VIEW_BASE)
    registry.add(item)
    adapter.save_registry(view, registry)
    registry, index = adapter.open_state(view)
    stored = registry.get("A")
    assert stored.blocks >= {0x401000, 0x401004}
    assert stored.hits(0x401000, 0x401004) == 1 and stored.hits(0x401004, 0x401010) == 1


def test_one_set_per_file_and_single_files_have_no_extra_counts(view, tmp_path):
    result = adapter.load_directory(view, _trace_corpus(tmp_path), CoverageRegistry(VIEW_BASE), combine=False)
    assert all(not item.block_hits for item in result.sets)


def test_directory_report_explains_the_hits(view, tmp_path):
    bn.queue_answers("get_directory_name_input", _trace_corpus(tmp_path))
    bn.queue_answers("get_choice_input", 0)
    run("Load Coverage Directory...", view)
    text = bn.reports[-1]["contents"]
    assert "the number of files that reached a block" in text
    assert plugin.DIRECTORY_MODES[0] == "One combined set (hit count = number of files that reached a block)"


# ---------------------------------------------- functions at unanalysed coverage


def _switch_view(tmp_path):
    """main with a switch whose case at 0x401020 Binary Ninja did not find; an undiscovered function at 0x404000."""
    segments = [bn.FakeSegment(VIEW_BASE, 0x10000, executable=True)]
    view = bn.FakeBinaryView(bytes(0x10000), start=VIEW_BASE, filename=str(tmp_path / "t.exe"), segments=segments)
    view.add_function(0x401000, "main", [(0x401000, 0x401010, [0x401030]), (0x401030, 0x401040, [])])
    view.add_function(0x403000, "leaf", [(0x403000, 0x403010, [])])
    view.get_basic_blocks_starting_at(0x401000)[0].undetermined = True
    return view


def test_unanalysed_coverage_is_sorted_by_where_a_function_belongs(tmp_path):
    view = _switch_view(tmp_path)
    profile = CoverageProfile.from_records([(0x401000, 0x401004), (0x401020, 0x401028), (0x404000, 0x404008)])
    profile = CoverageProfile(profile.ranges(), [(0x20000000, 1)])
    found = adapter.unanalysed_coverage(view, adapter.build_index(view), profile)
    assert found.free == [(0x404000, 0x404008)]
    assert found.inside == [(0x401020, 0x401028, 0x401000, "main")]
    assert found.elsewhere == [(0x20000000, 0x20000001)] and found.total == 3
    assert adapter.create_functions(view, [0x401020, 0x404000], adapter.build_index(view)) == (1, 1)
    assert view.get_function_at(0x401020) is None and view.get_function_at(0x404000) is not None


def test_no_function_is_created_inside_an_existing_function(tmp_path):
    view = _switch_view(tmp_path)
    path = tmp_path / "a.drcov"
    path.write_bytes(view_drcov([(0x1000, 0x4), (0x1020, 0x8), (0x4000, 0x8)], name="t.exe"))
    bn.queue_answers("get_open_filename_input", str(path))
    run("Load Coverage File...", view)
    bn.queue_answers("get_choice_input", 0)
    bn.queue_answers("show_message_box", YES)
    run("Create Functions at Unanalysed Coverage...", view)
    question = [box["text"] for box in bn.message_boxes if box["icon"] == bn.MessageBoxIcon.QuestionIcon][-1]
    assert question.startswith("1 coverage ranges of set A start in executable code")
    assert "1 further ranges lie between the blocks of existing functions" in question
    assert view.get_function_at(0x401020) is None and view.get_function_at(0x404000) is not None
    assert "1 ranges inside existing functions were left alone (see the report)." in last_text()
    report = next(item for item in bn.reports if item["title"] == "Coverage inside functions (A)")
    assert "| [`0x401020`](binaryninja://?expr=0x401020) | 8 | [main](binaryninja://?expr=0x401000) |" in (
        report["contents"]
    )


def test_only_ranges_inside_functions_create_nothing(tmp_path):
    view = _switch_view(tmp_path)
    path = tmp_path / "a.drcov"
    path.write_bytes(view_drcov([(0x1000, 0x4), (0x1020, 0x8)], name="t.exe"))
    bn.queue_answers("get_open_filename_input", str(path))
    run("Load Coverage File...", view)
    bn.queue_answers("get_choice_input", 0)
    run("Create Functions at Unanalysed Coverage...", view)
    assert last_text().startswith("No function was created for set A. 1 ranges lie between the blocks of existing")
    assert view.get_function_at(0x401020) is None and view.analysis_waits == 0
    assert any(item["title"] == "Coverage inside functions (A)" for item in bn.reports)


def test_all_blocks_constant_is_unchanged():
    assert len(ALL_BLOCKS) == 8 and MAIN_BLOCKS[0] == 0x401000
