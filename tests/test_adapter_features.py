"""bn_adapter: module identity, ASLR, directories, highlight restore, frontier comments, exports and queries."""

from __future__ import annotations

import gc
import json
import os
import random
import stat
import time
import weakref

import binaryninja as bn
import pytest
from samples import (
    ALL_BLOCKS,
    MAIN_BLOCKS,
    VIEW_BASE,
    VIEW_SIZE,
    dr_bb_table,
    dr_header,
    dr_module_table_v5,
    pe_image,
    view_drcov,
)

from coverage_explorer import bn_adapter as adapter
from coverage_explorer.core.errors import LimitError, OperationCancelled, ParseError
from coverage_explorer.core.matching import MatchResult
from coverage_explorer.core.models import (
    FORMAT_ADDRESS_LIST,
    FORMAT_DRCOV,
    FORMAT_MODULE_OFFSET,
    CoverageData,
    FrontierEntry,
    Module,
)
from coverage_explorer.core.parsers import parse_address_list, parse_drcov, parse_module_offset_text
from coverage_explorer.core.profile import CoverageProfile
from coverage_explorer.core.registry import (
    HIGHLIGHT_HEAT,
    KIND_EXPRESSION,
    MAX_SETS,
    CoverageRegistry,
    CoverageSet,
    make_set,
)

GREEN = bn.HighlightStandardColor.GreenHighlightColor
RED = bn.HighlightStandardColor.RedHighlightColor
BLUE = bn.HighlightStandardColor.BlueHighlightColor
NONE = bn.HighlightStandardColor.NoHighlightColor


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def block(view, start: int):
    return view.get_basic_blocks_starting_at(start)[0]


def colors(view) -> dict[int, object]:
    return {item.start: item.highlight.color for item in view.all_blocks() if item.highlight.color != NONE}


def file_set(name: str, records, **kwargs) -> CoverageSet:
    profile = CoverageProfile.from_records(records)
    return CoverageSet(name, frozenset(kwargs.pop("blocks", ())), profile=profile, **kwargs)


def mapped_registry(view, *items: CoverageSet) -> CoverageRegistry:
    registry = CoverageRegistry(VIEW_BASE)
    for item in items:
        registry.add(item)
    registry.refresh(adapter.build_index(view))
    return registry


# ------------------------------------------------------------ module identity


def test_binary_module_reads_the_pe_identity_from_the_raw_view(tmp_path):
    raw = bn.FakeBinaryView(pe_image(size_of_image=0x23000, timestamp=0x1234, checksum=0x99))
    view = bn.FakeBinaryView(
        bytes(0x22A10), start=0x140000000, filename=str(tmp_path / "t.exe"), view_type="PE", parent=raw
    )
    module = adapter.binary_module(view)
    assert module == Module(0, "t.exe", 0x140000000, 0x23000, str(tmp_path / "t.exe"), checksum=0x99, timestamp=0x1234)
    mapped_header = bn.FakeBinaryView(pe_image(size_of_image=0x5000), start=0x400000, view_type="PE")
    assert adapter.binary_module(mapped_header).size == 0x5000  # read from the view when there is no raw view
    garbage = bn.FakeBinaryView(b"MZ" + bytes(100), start=0x400000, view_type="PE")
    assert adapter.binary_module(garbage).size == 102 and adapter.binary_module(garbage).timestamp == 0


def test_a_failing_raw_view_falls_back_to_the_view(monkeypatch):
    view = bn.FakeBinaryView(pe_image(size_of_image=0x7000), start=0x400000, view_type="PE")
    monkeypatch.setattr(bn.FakeBinaryView, "parent_view", property(lambda self: (_ for _ in ()).throw(RuntimeError())))
    assert adapter.binary_module(view).size == 0x7000

    class Unreadable(bn.FakeBinaryView):
        def read(self, addr, length):
            raise RuntimeError("closed")

    assert adapter.binary_module(Unreadable(bytes(0x100), start=0x1000, view_type="PE")).size == 0x100


def test_synthetic_segments_do_not_count_towards_the_size():
    segments = [
        bn.FakeSegment(0x0, 0x1000, executable=True),
        bn.FakeSegment(0x1000, 0x1500, data_length=0x200),  # .bss: part of the image
        bn.FakeSegment(0x3000, 0x100, data_length=0),  # Binary Ninja's extern segment
        bn.FakeSegment(0x3100, 0x80, data_length=0),
    ]
    sections = [
        bn.FakeSection(".text", 0, 0x1000),
        bn.FakeSection(".bss", 0x1000, 0x1500),
        bn.FakeSection(".extern", 0x3000, 0x100),
        bn.FakeSection(".synthetic_builtins", 0x3100, 0x80),
    ]
    view = bn.FakeBinaryView(bytes(0x3180), segments=segments, sections=sections, view_type="ELF")
    assert adapter.image_extent(view, 0) == 0x3000  # up to the end of .bss, page-aligned
    assert adapter.binary_module(view).size == 0x3000
    assert adapter.image_extent(view, 0x4000) == 0  # a base past every segment
    plain = bn.FakeBinaryView(bytes(0x10), start=0x1000)
    assert adapter.image_extent(plain, 0x1000) == 0x10

    class Broken:
        @property
        def segments(self):
            raise RuntimeError("closed")

        @property
        def end(self):
            raise RuntimeError("closed")

    assert adapter.image_extent(Broken(), 0) == 0


def test_project_files_are_named_by_the_project_not_the_disk_id(tmp_path):
    view = bn.FakeBinaryView(bytes(16), file=bn.FakeFileMetadata(str(tmp_path / "1f2e3d4c-uuid")))
    view.file.project_file = bn.FakeProjectFile("target.exe")
    assert adapter.view_name(view) == "target.exe" and adapter.binary_module(view).name == "target.exe"
    view.file.project_file = bn.FakeProjectFile("  ")
    assert adapter.view_name(view) == "1f2e3d4c-uuid"

    class Exploding:
        @property
        def name(self):
            raise RuntimeError("closed")

    view.file.project_file = Exploding()
    assert adapter.view_name(view) == "1f2e3d4c-uuid"


def test_image_base_prefers_the_image_base():
    assert adapter.image_base(bn.FakeBinaryView(bytes(4), start=0x1000, image_base=0x800)) == 0x800
    assert adapter.image_base(bn.FakeBinaryView(bytes(4), start=0x1000)) == 0x1000

    class OnlyStart:
        start = 0x2000

        @property
        def image_base(self):
            raise RuntimeError("no base")

    assert adapter.image_base(OnlyStart()) == 0x2000
    assert adapter.image_base(object()) == 0


def test_analysis_state(view):
    assert adapter.analysis_busy(view) is False
    view.analysis_state = bn.AnalysisState.AnalyzeState
    assert adapter.analysis_busy(view) is True
    adapter.wait_for_analysis(view)
    assert view.analysis_waits == 1 and adapter.analysis_busy(view) is False
    view.analysis_state = bn.AnalysisState.HoldState
    assert adapter.analysis_busy(view) is False  # held analysis does not finish by waiting
    assert adapter.analysis_busy(object()) is False
    adapter.wait_for_analysis(object())  # nothing to wait for


def test_instruction_lister(view, monkeypatch):
    view.instruction_lengths.update({0x401000: 2, 0x401002: 6, 0x401008: 0})
    lister = adapter.instruction_lister(view)
    assert lister(0x401000, 0x401010) == [(0x401000, 2), (0x401002, 6)]  # stops at an invalid instruction
    calls = []
    monkeypatch.setattr(view, "get_instruction_length", lambda addr, arch=None: calls.append(addr) or 4)
    assert lister(0x401000, 0x401010) == [(0x401000, 2), (0x401002, 6)] and calls == []  # cached
    assert lister(0x402000, 0x402008) == [(0x402000, 4), (0x402004, 4)]

    def broken(addr, arch=None):
        raise RuntimeError("no architecture")

    monkeypatch.setattr(view, "get_instruction_length", broken)
    monkeypatch.setattr(view, "get_basic_blocks_starting_at", broken)
    assert adapter.instruction_lister(view)(0x403000, 0x403020) == []


# ------------------------------------------------------------------- files


def test_written_files_keep_or_get_the_usual_permissions(tmp_path, monkeypatch):
    target = tmp_path / "report.csv"
    mask = os.umask(0)
    os.umask(mask)

    def no_umask(*args):
        raise AssertionError("the process-wide umask must not be changed, not even briefly")

    monkeypatch.setattr(adapter.os, "umask", no_umask)
    assert adapter._new_file_mode(str(target)) is None  # a new file: os.open applies the umask itself
    adapter.write_file(str(target), b"first")
    assert target.read_bytes() == b"first"
    os.chmod(target, 0o644)
    assert adapter._new_file_mode(str(target)) == stat.S_IMODE(os.stat(target).st_mode)
    adapter.write_file(str(target), b"new")
    assert target.read_bytes() == b"new"
    if os.name == "posix":  # pragma: no cover - permission bits are not meaningful on Windows
        assert stat.S_IMODE(os.stat(target).st_mode) == 0o644
        fresh = tmp_path / "fresh.csv"
        adapter.write_file(str(fresh), b"x")
        assert stat.S_IMODE(os.stat(fresh).st_mode) == 0o666 & ~mask


def test_write_file_retries_taken_temporary_names(tmp_path, monkeypatch):
    values = iter([b"\x00" * 6, b"\x00" * 6, b"\x01" * 6])
    monkeypatch.setattr(adapter.os, "urandom", lambda count: next(values))
    foreign = tmp_path / f".coverage-explorer-{'00' * 6}.tmp"
    foreign.write_bytes(b"someone else's")
    adapter.write_file(str(tmp_path / "out.bin"), b"data")
    assert (tmp_path / "out.bin").read_bytes() == b"data"
    monkeypatch.setattr(adapter.os, "urandom", lambda count: b"\x00" * 6)
    with pytest.raises(adapter.AdapterError, match="no unused temporary file name"):
        adapter.write_file(str(tmp_path / "out2.bin"), b"data")
    assert foreign.read_bytes() == b"someone else's"  # a temporary file of the same form that this call did not create
    assert sorted(entry.name for entry in tmp_path.iterdir()) == [foreign.name, "out.bin"]


def test_failed_writes_delete_only_the_temporary_file_they_created(tmp_path, monkeypatch):
    target = tmp_path / "report.csv"
    target.write_bytes(b"old")
    foreign = tmp_path / f".coverage-explorer-{'ab' * 6}.tmp"
    foreign.write_bytes(b"someone else's")
    removed = []
    real_remove = os.remove

    def recording_remove(path):
        removed.append(os.path.basename(path))
        real_remove(path)

    def failing_replace(source, destination):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(adapter.os, "remove", recording_remove)
    monkeypatch.setattr(adapter.os, "replace", failing_replace)
    with pytest.raises(adapter.AdapterError, match="Permission denied"):
        adapter.write_file(str(target), b"new")
    assert len(removed) == 1 and adapter._is_temporary_name(removed[0]) and removed[0] != foreign.name
    assert target.read_bytes() == b"old" and foreign.read_bytes() == b"someone else's"
    assert sorted(entry.name for entry in tmp_path.iterdir()) == sorted([foreign.name, "report.csv"])


def test_remove_own_temporary_deletes_nothing_but_a_temporary_its_caller_created(tmp_path):
    user_file = tmp_path / "coverage.log"
    user_file.write_bytes(b"keep")
    foreign = tmp_path / f".coverage-explorer-{'cd' * 6}.tmp"
    foreign.write_bytes(b"keep")
    # Never a plain path, a user's file, a renamed temporary, a non-temporary name or a file twice.
    assert adapter._remove_own_temporary(str(foreign)) is False
    assert adapter._remove_own_temporary(adapter._OwnTemporary(str(user_file))) is False
    renamed = adapter._OwnTemporary(str(foreign))
    renamed.owned = False
    assert adapter._remove_own_temporary(renamed) is False
    assert user_file.read_bytes() == b"keep" and foreign.read_bytes() == b"keep"
    temporary, descriptor = adapter._create_own_temporary(str(tmp_path), 0o600)
    os.close(descriptor)
    assert adapter._is_temporary_name(os.path.basename(temporary.path)) and temporary.owned
    assert adapter._remove_own_temporary(temporary) is True and not os.path.exists(temporary.path)
    assert adapter._remove_own_temporary(temporary) is False  # at most once
    assert sorted(entry.name for entry in tmp_path.iterdir()) == sorted([foreign.name, "coverage.log"])
    for name in (".coverage-explorer-.tmp", ".coverage-explorer-ABCDEF012345.tmp", "x.coverage-explorer-00.tmp"):
        assert not adapter._is_temporary_name(name)


def test_list_directory(tmp_path):
    (tmp_path / "b.drcov").write_bytes(b"x")
    (tmp_path / "a.log").write_bytes(b"x")
    (tmp_path / ".hidden").write_bytes(b"x")
    (tmp_path / "empty.txt").write_bytes(b"")
    (tmp_path / "sub").mkdir()
    assert [os.path.basename(path) for path in adapter.list_directory(str(tmp_path))] == ["a.log", "b.drcov"]
    with pytest.raises(adapter.AdapterError, match="cannot read the directory"):
        adapter.list_directory(str(tmp_path / "missing"))


def test_list_directory_skips_files_it_cannot_inspect(tmp_path, monkeypatch):
    (tmp_path / "a.log").write_bytes(b"x")

    def failing(path):
        raise OSError("gone")

    monkeypatch.setattr(adapter.os.path, "isfile", failing)
    assert adapter.list_directory(str(tmp_path)) == []


# ------------------------------------------------------------- persistence


def test_rebasing_the_view_moves_the_stored_sets(view):
    registry = CoverageRegistry(VIEW_BASE)
    registry.add(file_set("A", [(0x401000, 0x401010)], blocks={0x401000}))
    adapter.save_registry(view, registry)
    view._image_base = 0x10400000  # File > Rebase
    moved = adapter.load_registry(view)
    assert moved.get("A").blocks == frozenset({0x10401000})
    assert moved.get("A").profile.ranges() == [(0x10401000, 0x10401010, 1)]
    assert moved.image_base == 0x10400000


def test_small_metadata_keys_mirror_the_state(view):
    registry = CoverageRegistry(VIEW_BASE)
    registry.add(file_set("A", [(0x401000, 0x401010)], blocks={0x401000}, source="C:/x/a.drcov"))
    adapter.apply_highlight(view, registry, "A", "Green")
    adapter.save_registry(view, registry)
    assert json.loads(view.query_metadata(adapter.SUMMARY_KEY)) == [
        {"name": "A", "kind": "file", "blocks": 1, "source": "C:/x/a.drcov", "operands": []}
    ]
    assert adapter.highlighted_set(view) == "A" and adapter.set_summaries(view)[0]["name"] == "A"
    view.store_metadata(adapter.HIGHLIGHT_KEY, 5)
    assert adapter.highlighted_set(view) == ""
    view.store_metadata(adapter.SUMMARY_KEY, "not json")
    assert adapter.set_summaries(view)[0]["blocks"] == 1  # falls back to the full state
    view.store_metadata(adapter.SUMMARY_KEY, json.dumps([{"name": 1}]))
    assert adapter.set_summaries(view)[0]["name"] == "A"
    view.remove_metadata(adapter.SUMMARY_KEY)
    view.remove_metadata(adapter.HIGHLIGHT_KEY)
    assert adapter.set_summaries(view)[0]["name"] == "A" and adapter.highlighted_set(view) == ""
    empty = bn.FakeBinaryView(bytes(4))
    assert adapter.set_summaries(empty) == [] and adapter.frontier_comment_count(empty) == 0
    empty.store_metadata(adapter.FRONTIER_KEY, True)
    assert adapter.frontier_comment_count(empty) == 0


def test_open_state_saves_sets_that_changed(view):
    registry = CoverageRegistry(VIEW_BASE)
    registry.add(file_set("A", [(0x401000, 0x401010)]))  # stored before analysis found the block
    adapter.save_registry(view, registry)
    view.metadata_writes.clear()
    refreshed, index = adapter.open_state(view)
    assert refreshed.get("A").blocks == frozenset({0x401000}) and index.block_count == len(ALL_BLOCKS)
    assert adapter.STATE_KEY in view.metadata_writes
    view.metadata_writes.clear()
    adapter.open_state(view)
    assert view.metadata_writes == []  # nothing changed the second time


def test_ensure_room_counts_what_is_needed():
    registry = CoverageRegistry()
    for _ in range(MAX_SETS - 1):
        registry.add(make_set(registry, set(), kind=KIND_EXPRESSION))
    adapter.ensure_room(registry)
    with pytest.raises(adapter.AdapterError):
        adapter.ensure_room(registry, 2)


def test_corrupt_state_resets_the_small_keys(view):
    view.store_metadata(adapter.STATE_KEY, "{broken")
    view.store_metadata(adapter.SUMMARY_KEY, json.dumps([{"name": "A", "kind": "file", "blocks": 1, "source": ""}]))
    view.store_metadata(adapter.HIGHLIGHT_KEY, "A")
    assert len(adapter.load_registry(view)) == 0
    assert view.query_metadata(adapter.SUMMARY_KEY) == "[]" and adapter.highlighted_set(view) == ""


# ----------------------------------------------------------------- loading


def _address_file(tmp_path, addresses, name="trace.log") -> str:
    return write(tmp_path, name, "".join(f"{address:#x}\n" for address in addresses).encode())


def test_an_address_trace_recorded_under_aslr_is_moved_onto_the_view(view, tmp_path):
    runtime = 0x7FF612340000
    trace = [start - VIEW_BASE + runtime for start in ALL_BLOCKS] + [0x401004 - VIEW_BASE + runtime]
    result = adapter.load_coverage(view, _address_file(tmp_path, trace), CoverageRegistry(VIEW_BASE))
    assert result.coverage_set.blocks == frozenset(ALL_BLOCKS)
    assert result.slide == VIEW_BASE - runtime and result.outside == []
    assert any("were moved by" in warning and f"{runtime:#x}" in warning for warning in result.warnings)
    assert "| Address shift |" in adapter.describe_load(result)


def test_an_address_list_is_sampled_once(view, tmp_path, monkeypatch):
    from coverage_explorer.core import slide

    calls = []
    original = slide.sample_addresses

    def counting(addresses, *args, **kwargs):
        calls.append(len(addresses))
        return original(addresses, *args, **kwargs)

    monkeypatch.setattr(slide, "sample_addresses", counting)
    monkeypatch.setattr(adapter, "sample_addresses", counting)
    runtime = 0x7FF612340000
    trace = [start - VIEW_BASE + runtime for start in ALL_BLOCKS]
    result = adapter.load_coverage(view, _address_file(tmp_path, trace), CoverageRegistry(VIEW_BASE))
    assert result.slide == VIEW_BASE - runtime  # both the ratio and the slide estimate ran ...
    assert calls == [len(trace)]  # ... on one sample
    calls.clear()
    path = _address_file(tmp_path, trace, "b.log")
    adapter.load_coverage(view, path, CoverageRegistry(VIEW_BASE), runtime_base=runtime)
    assert calls == []  # a given base needs no sample


def test_a_given_runtime_base_wins(view, tmp_path):
    runtime = 0x10000000
    trace = [0x401000 - VIEW_BASE + runtime]
    result = adapter.load_coverage(
        view, _address_file(tmp_path, trace), CoverageRegistry(VIEW_BASE), runtime_base=runtime
    )
    assert result.coverage_set.blocks == frozenset({0x401000}) and result.slide == VIEW_BASE - runtime


def test_the_user_is_asked_for_the_base_when_no_shift_fits(view, tmp_path):
    trace = [start + 0x800 for start in ALL_BLOCKS]  # not page-aligned: no candidate slide
    prompts = []

    def ask(prompt):
        prompts.append(prompt)
        return VIEW_BASE + 0x800

    path = _address_file(tmp_path, trace)
    result = adapter.load_coverage(view, path, CoverageRegistry(VIEW_BASE), ask_base=ask)
    assert result.coverage_set.blocks == frozenset(ALL_BLOCKS) and result.slide == -0x800
    assert "lie outside the analysed code of this view" in prompts[0] and "0x401000-0x403020" in prompts[0]
    with pytest.raises(adapter.AdapterError, match="another base address"):
        adapter.load_coverage(view, path, CoverageRegistry(VIEW_BASE), ask_base=lambda prompt: None)
    with pytest.raises(adapter.AdapterError, match="another base address or for another module. Nothing"):
        adapter.load_coverage(view, path, CoverageRegistry(VIEW_BASE))


def test_coverage_of_another_build_is_refused(view, tmp_path):
    outside = write(tmp_path, "other.drcov", view_drcov([(0x5000, 8), (0x6000, 4)]))
    with pytest.raises(adapter.AdapterError, match="none of the 2 coverage records of other.drcov falls inside"):
        adapter.load_coverage(view, outside, CoverageRegistry())
    bigger = view_drcov([(0x1000, 4)]).replace(b"0x0000000000410000", b"0x0000000000600000")
    with pytest.raises(adapter.AdapterError, match="size 0x200000 differs from the binary's 0x10000"):
        adapter.load_coverage(view, write(tmp_path, "big.drcov", bigger), CoverageRegistry())
    seen = {}

    def choose(coverage, candidates, match):
        seen["rejected"] = dict(match.rejected)
        return candidates[0]

    result = adapter.load_coverage(view, write(tmp_path, "big2.drcov", bigger), CoverageRegistry(), choose_module=choose)
    assert result.coverage_set.blocks == frozenset({0x401000}) and 0 in seen["rejected"]
    assert any("not mapped" in warning for warning in result.warnings)


def test_mostly_unanalysed_coverage_is_pointed_out(view, tmp_path):
    path = write(tmp_path, "run.drcov", view_drcov([(0x1000, 0x10), (0x5000, 4), (0x6000, 4), (0x7000, 4)]))
    result = adapter.load_coverage(view, path, CoverageRegistry())
    assert len(result.outside) == 3
    assert any("lie outside analysed code" in warning for warning in result.warnings)
    text = adapter.describe_load(result)
    assert "## Coverage outside analysed code (3)" in text and "[`0x405000`](binaryninja://?expr=0x405000)" in text


def test_outside_ranges_name_their_section(tmp_path):
    view = bn.FakeBinaryView(bytes(VIEW_SIZE), start=VIEW_BASE, sections=[bn.FakeSection(".text", 0x401000, 0x8000)])
    view.add_function(0x401000, "f", [(0x401000, 0x401010, [])])
    profile = CoverageProfile.from_records([(0x401000, 0x401010), (0x402000, 0x402004), (0x500000, 0x500004)])
    assert adapter.outside_ranges(view, adapter.build_index(view), profile) == [
        (0x402000, 0x402004, ".text"),
        (0x500000, 0x500004, ""),
    ]

    class NoSections(bn.FakeBinaryView):
        def get_sections_at(self, addr):
            raise RuntimeError("closed")

    assert adapter._section_name(NoSections(b""), 0) == ""


def _pe_drcov(name: str, timestamp: int, checksum: int, entries) -> bytes:
    modules = [(0, 0, VIEW_BASE, VIEW_BASE + VIEW_SIZE, 0, 0, VIEW_BASE, "C:\\w\\" + name, checksum, timestamp)]
    table = dr_module_table_v5(modules, windows=True)
    return dr_header(2).encode() + table.encode() + dr_bb_table([(0, offset, size) for offset, size in entries])


def test_a_renamed_pe_is_matched_by_its_header(tmp_path):
    view = bn.FakeBinaryView(
        pe_image(size_of_image=VIEW_SIZE, timestamp=0xABCD, checksum=0x77) + bytes(VIEW_SIZE),
        start=VIEW_BASE,
        filename=str(tmp_path / "target.exe"),
        view_type="PE",
    )
    view.add_function(0x401000, "f", [(0x401000, 0x401010, [])])
    path = write(tmp_path, "r.drcov", _pe_drcov("renamed.exe", 0xABCD, 0x77, [(0x1000, 0x10)]))
    result = adapter.load_coverage(view, path, CoverageRegistry())
    assert result.match.reasons == {0: "pe-header"} and result.coverage_set.blocks == frozenset({0x401000})
    other = write(tmp_path, "o.drcov", _pe_drcov("target.exe", 0xFFFF, 0x77, [(0x1000, 0x10)]))
    with pytest.raises(adapter.AdapterError, match="PE timestamp 0xffff differs"):
        adapter.load_coverage(view, other, CoverageRegistry())


@pytest.mark.parametrize("lfanew", [0x2000, 0xFF00])
def test_a_pe_header_far_into_the_file_keeps_its_identity(tmp_path, lfanew):
    # parse_pe_header accepts e_lfanew up to 0x10000, so the adapter must read that far.
    header = pe_image(size_of_image=VIEW_SIZE, timestamp=0xABCD, checksum=0x77, lfanew=lfanew)
    view = bn.FakeBinaryView(
        header + bytes(VIEW_SIZE), start=VIEW_BASE, filename=str(tmp_path / "target.exe"), view_type="PE"
    )
    view.add_function(0x401000, "f", [(0x401000, 0x401010, [])])
    module = adapter.binary_module(view)
    assert (module.timestamp, module.checksum, module.size) == (0xABCD, 0x77, VIEW_SIZE)
    path = write(tmp_path, "r.drcov", _pe_drcov("renamed.exe", 0xABCD, 0x77, [(0x1000, 0x10)]))
    result = adapter.load_coverage(view, path, CoverageRegistry())
    assert result.match.reasons == {0: "pe-header"} and result.coverage_set.blocks == frozenset({0x401000})


# ---------------------------------------------------------- directories


def _corpus(tmp_path):
    directory = tmp_path / "corpus"
    directory.mkdir()
    (directory / "a.drcov").write_bytes(view_drcov([(0x1000, 0x10), (0x2000, 0x8)]))
    (directory / "b.drcov").write_bytes(view_drcov([(0x1000, 0x10), (0x3000, 0x20)]))
    (directory / "bad.bin").write_bytes(b"\x00\x01junk")
    (directory / "empty.log").write_bytes(b"")
    (directory / ".hidden").write_bytes(view_drcov([(0x1000, 0x10)]))
    return str(directory)


def test_a_directory_becomes_one_combined_set(view, tmp_path):
    progress = []
    result = adapter.load_directory(
        view, _corpus(tmp_path), CoverageRegistry(VIEW_BASE), combine=True, progress=progress.append
    )
    (item,) = result.sets
    assert item.files == 2 and item.records == 4 and item.source.endswith("corpus")
    assert item.blocks == frozenset({0x401000, 0x402000, 0x403000})
    assert item.profile.hits(0x401000, 0x401010) == 2 and item.profile.hits(0x403000, 0x403020) == 1
    assert [os.path.basename(outcome.path) for outcome in result.files] == ["a.drcov", "b.drcov", "bad.bin"]
    assert result.loaded == 2 and "unrecognised coverage format" in result.files[2].error
    assert progress == ["loading 1/3: a.drcov", "loading 2/3: b.drcov", "loading 3/3: bad.bin"]
    assert result.rows[0].detail.hits == 2
    text = adapter.describe_directory_load(result)
    assert "**Loaded 2 of 3 files** into one combined set: A." in text
    assert "| bad.bin |  |  |  |  | unrecognised coverage format" in text
    assert "## Coverage set A \\(2 files\\)" in text and "1 files were not loaded" in text


def test_a_directory_becomes_one_set_per_file(view, tmp_path):
    result = adapter.load_directory(view, _corpus(tmp_path), CoverageRegistry(VIEW_BASE), combine=False)
    assert [item.name for item in result.sets] == ["A", "B"]
    assert [outcome.set_name for outcome in result.files] == ["A", "B", ""]
    assert result.sets[1].blocks == frozenset({0x401000, 0x403000}) and result.rows == []
    text = adapter.describe_directory_load(result, row_limit=1)
    assert "into separate sets: A, B." in text and "2 more files are not shown." in text


def test_a_directory_load_stops_at_the_set_limit(view, tmp_path):
    registry = CoverageRegistry(VIEW_BASE)
    for _ in range(MAX_SETS - 1):
        registry.add(make_set(registry, set(), kind=KIND_EXPRESSION))
    result = adapter.load_directory(view, _corpus(tmp_path), registry, combine=False)
    assert len(result.sets) == 1 and "at most 256 coverage sets" in result.files[1].error
    assert len(registry) == MAX_SETS - 1  # the sets are named but not added


@pytest.mark.parametrize("free", [1, 2])
def test_a_directory_load_reads_no_file_beyond_the_set_limit(view, tmp_path, monkeypatch, free):
    # One set per file: a corpus larger than the free set slots must not be parsed and held in full.
    directory = tmp_path / "large"
    directory.mkdir()
    (directory / "0000.bin").write_bytes(b"\x00\x01junk")  # fails, so it must not use up a slot
    runs = [f"run{number:02d}.drcov" for number in range(40)]
    for number, name in enumerate(runs):
        (directory / name).write_bytes(view_drcov([(0x1000, 0x10), (0x2000 + 8 * (number % 2), 8)]))
    registry = CoverageRegistry(VIEW_BASE)
    for _ in range(MAX_SETS - free):
        registry.add(make_set(registry, set(), kind=KIND_EXPRESSION))
    reads: list[str] = []
    read = adapter._read

    def counting_read(path, *args, **kwargs):
        reads.append(os.path.basename(path))
        return read(path, *args, **kwargs)

    monkeypatch.setattr(adapter, "_read", counting_read)
    progress: list[str] = []
    result = adapter.load_directory(view, str(directory), registry, combine=False, progress=progress.append)
    assert reads == ["0000.bin"] + runs[:free]
    assert len(progress) == 1 + free
    assert len(result.sets) == free == result.loaded
    assert [outcome.set_name for outcome in result.files[1 : 1 + free]] == [item.name for item in result.sets]
    assert len(result.files) == 41
    assert [os.path.basename(outcome.path) for outcome in result.files] == ["0000.bin"] + runs
    assert "unrecognised coverage format" in result.files[0].error
    assert all(
        outcome.error == "not loaded: at most 256 coverage sets can be kept" and not outcome.set_name
        for outcome in result.files[1 + free :]
    )
    assert len(registry) == MAX_SETS - free  # the sets are named but not added
    text = adapter.describe_directory_load(result)
    assert f"**Loaded {free} of 41 files** into separate sets" in text
    assert f"{41 - free} files were not loaded" in text
    for item in result.sets:
        registry.add(item)  # every set the load made fits
    assert len(registry) == MAX_SETS


def test_directory_failures(view, tmp_path, monkeypatch):
    empty = tmp_path / "nothing"
    empty.mkdir()
    with pytest.raises(adapter.AdapterError, match="contains no files"):
        adapter.load_directory(view, str(empty), CoverageRegistry(), combine=True)
    junk = tmp_path / "junk"
    junk.mkdir()
    (junk / "x.bin").write_bytes(b"\x00junk")
    with pytest.raises(adapter.AdapterError, match="none of the 1 files .* could be loaded; x.bin: unrecognised"):
        adapter.load_directory(view, str(junk), CoverageRegistry(), combine=True)
    calls = iter([False, True])
    with pytest.raises(adapter.OperationCancelled):
        adapter.load_directory(view, _corpus(tmp_path), CoverageRegistry(), combine=True, cancelled=lambda: next(calls))
    monkeypatch.setattr(adapter, "MAX_DIRECTORY_FILES", 1)
    result = adapter.load_directory(view, str(tmp_path / "corpus"), CoverageRegistry(), combine=True)
    assert result.warnings == ["only the first 1 of 3 files were read"] and len(result.files) == 1


def test_a_cancelled_module_choice_stops_a_directory_never(view, tmp_path):
    # Directory loads never ask: a file whose module does not match is reported instead.
    directory = tmp_path / "other"
    directory.mkdir()
    (directory / "o.drcov").write_bytes(
        view_drcov([(0x1000, 4)], name="other.exe").replace(b"0x0000000000410000", b"0x0000000000420000")
    )
    (directory / "a.drcov").write_bytes(view_drcov([(0x1000, 4)]))
    result = adapter.load_directory(view, str(directory), CoverageRegistry(), combine=True)
    assert result.loaded == 1 and "matches target.exe" in result.files[1].error


class _TrackedProfile(CoverageProfile):
    """A profile that can be referenced weakly, to tell when a directory load lets go of it."""

    __slots__ = ("__weakref__",)


def _tracked_corpus(tmp_path, count: int = 5) -> str:
    directory = tmp_path / "tracked"
    directory.mkdir()
    for number in range(count):
        (directory / f"run{number}.drcov").write_bytes(view_drcov([(0x1000, 0x10), (0x2000 + 8 * (number % 2), 8)]))
    return str(directory)


@pytest.mark.parametrize("combine", [True, False])
def test_a_directory_load_lets_go_of_every_parsed_file(view, tmp_path, monkeypatch, combine):
    parsed: list[weakref.ref] = []
    profiles: list[weakref.ref] = []
    read, map_file = adapter._read, adapter._map

    def tracking_read(*args, **kwargs):
        coverage = read(*args, **kwargs)
        parsed.append(weakref.ref(coverage))
        return coverage

    def tracking_map(coverage, *args, **kwargs):
        gc.collect()
        # Every earlier file's parsed coverage (all its modules' records) is gone by the time the next is mapped.
        assert all(reference() is None for reference in parsed[:-1])
        if combine:  # a combined load keeps only the running union, not each file's coverage
            assert all(reference() is None for reference in profiles)
        mapped = map_file(coverage, *args, **kwargs)
        tracked = _TrackedProfile(mapped.profile.ranges(), mapped.profile.points())
        profiles.append(weakref.ref(tracked))
        mapped.profile = tracked
        return mapped

    monkeypatch.setattr(adapter, "_read", tracking_read)
    monkeypatch.setattr(adapter, "_map", tracking_map)
    result = adapter.load_directory(view, _tracked_corpus(tmp_path), CoverageRegistry(VIEW_BASE), combine=combine)
    assert len(parsed) == len(profiles) == 5 and result.loaded == 5
    gc.collect()
    assert all(reference() is None for reference in parsed)
    if combine:
        (item,) = result.sets
        assert item.files == 5 and item.records == 10
        assert item.profile.hits(0x401000, 0x401010) == 5 and item.profile.hits(0x402000, 0x402008) == 3
        assert item.blocks == frozenset({0x401000, 0x402000, 0x402008}) and item.block_hits == {}
    else:
        assert [item.profile.hits(0x401000, 0x401010) for item in result.sets] == [1] * 5
        assert all(reference() is not None for reference in profiles)  # they became the sets


def test_a_combined_directory_set_is_the_union_of_its_files(view, tmp_path):
    corpus = _tracked_corpus(tmp_path)
    combined = adapter.load_directory(view, corpus, CoverageRegistry(VIEW_BASE), combine=True)
    separate = adapter.load_directory(view, corpus, CoverageRegistry(VIEW_BASE), combine=False)
    (item,) = combined.sets
    assert item.profile == CoverageProfile.union(single.profile for single in separate.sets)
    assert item.blocks == frozenset().union(*(single.blocks for single in separate.sets))
    assert item.source_format == "drcov" and item.module == "target.exe"
    assert [outcome.set_name for outcome in combined.files] == ["A"] * 5


# -------------------------------------------------------------- highlights


def test_user_highlights_are_restored(view):
    block(view, 0x401000).set_user_highlight(RED)
    registry = mapped_registry(view, file_set("A", [(0x401000, 0x401010), (0x402000, 0x402008)]))
    result = adapter.apply_highlight(view, registry, "A", "Green")
    assert result == (2, 0, 0) and colors(view) == {0x401000: GREEN, 0x402000: GREEN}
    assert registry.highlight.previous == {0x401000: (0, int(RED), 0, 0, 0, 0, 0, 255)}
    block(view, 0x402000).set_user_highlight(BLUE)  # the user recolours a block afterwards
    assert adapter.clear_highlight(view, registry) == 1
    assert colors(view) == {0x401000: RED, 0x402000: BLUE} and registry.highlight is None


def test_replacing_a_highlight_keeps_the_original_colours(view):
    block(view, 0x401000).set_user_highlight(RED)
    registry = mapped_registry(
        view, file_set("A", [(0x401000, 0x401010)]), file_set("B", [(0x401000, 0x401010), (0x403000, 0x403020)])
    )
    adapter.apply_highlight(view, registry, "A", "Green")
    assert adapter.apply_highlight(view, registry, "B", "Cyan") == (2, 0, 0)
    assert registry.highlight.previous == {0x401000: (0, int(RED), 0, 0, 0, 0, 0, 255)}
    adapter.clear_highlight(view, registry)
    assert colors(view) == {0x401000: RED}


def test_undo_leaves_no_stale_highlight_record(view):
    registry = mapped_registry(view, file_set("A", [(0x401000, 0x401010)]))
    adapter.apply_highlight(view, registry, "A", "Green")
    view.undo()  # Edit > Undo: the colours go, the metadata stays
    assert colors(view) == {} and registry.highlight is not None
    assert adapter.validate_highlight(view, registry) is True and registry.highlight is None
    assert adapter.validate_highlight(view, registry) is False
    adapter.apply_highlight(view, registry, "A", "Green")
    view.undo()
    assert adapter.clear_highlight(view, registry) == 0 and colors(view) == {}


def test_partly_executed_blocks_get_instruction_highlights(view):
    main = view.get_function_at(0x401000)
    main.set_user_instr_highlight(0x401004, BLUE)
    registry = mapped_registry(view, file_set("A", [(0x401000, 0x401006), (0x402000, 0x402008)]))
    index = adapter.build_index(view)
    lister = adapter.instruction_lister(view)
    result = adapter.apply_highlight(view, registry, "A", "Green", index=index, lister=lister)
    assert result == (1, 2, 0) and colors(view) == {0x402000: GREEN}
    assert {address: color.color for address, color in main.instr_highlights.items()} == {
        0x401000: GREEN,
        0x401004: GREEN,
    }
    assert registry.highlight.instructions == {0x401000: 0x401000, 0x401004: 0x401000}
    assert registry.highlight.instruction_previous == {0x401004: (0, int(BLUE), 0, 0, 0, 0, 0, 255)}
    # The same set again keeps the remembered colours; then clearing restores them.
    adapter.apply_highlight(view, registry, "A", "Green", index=index, lister=lister)
    assert registry.highlight.instruction_previous == {0x401004: (0, int(BLUE), 0, 0, 0, 0, 0, 255)}
    assert adapter.clear_highlight(view, registry) == 3
    assert main.instr_highlights[0x401004].color == BLUE and main.instr_highlights[0x401000].color == NONE


def test_instruction_highlights_are_checked_before_they_are_cleared(view):
    registry = mapped_registry(view, file_set("A", [(0x401000, 0x401006)]))
    index = adapter.build_index(view)
    adapter.apply_highlight(view, registry, "A", "Green", index=index, lister=adapter.instruction_lister(view))
    main = view.get_function_at(0x401000)
    main.set_user_instr_highlight(0x401000, RED)  # recoloured by the user
    assert adapter.validate_highlight(view, registry) is True
    assert registry.highlight.instructions == {0x401004: 0x401000}
    view._functions.remove(main)  # the function went away in a reanalysis
    assert adapter.validate_highlight(view, registry) is True and registry.highlight is None


def test_heat_map_mixes_by_hits(view):
    records = [(0x401000, 0x401010)] * 4 + [(0x402000, 0x402008), (0x403000, 0x403020)] + [(0x403000, 0x403020)]
    registry = mapped_registry(view, file_set("A", records))
    index = adapter.build_index(view)
    adapter.apply_highlight(view, registry, "A", "Green", index=index, style=HIGHLIGHT_HEAT)
    assert registry.highlight.style == HIGHLIGHT_HEAT and registry.highlight.mixes == {0x401000: 255, 0x403000: 128}
    hot = block(view, 0x401000).highlight
    assert hot.style == bn.HighlightColorStyle.MixedHighlightColor and hot.mix_color == RED and hot.mix == 255
    assert block(view, 0x402000).highlight.color == GREEN
    assert adapter.validate_highlight(view, registry) is False  # the mixed colours are recognised as ours
    adapter.clear_highlight(view, registry)
    assert colors(view) == {}
    red = mapped_registry(view, file_set("A", records))
    adapter.apply_highlight(view, red, "A", "Red", index=index, style=HIGHLIGHT_HEAT)
    assert block(view, 0x401000).highlight.mix_color == bn.HighlightStandardColor.YellowHighlightColor
    once = mapped_registry(view, file_set("A", [(0x401000, 0x401010)]))
    adapter.apply_highlight(view, once, "A", "Green", index=index, style=HIGHLIGHT_HEAT)
    assert once.highlight.mixes == {}  # nothing was hit more than once
    adapter.apply_highlight(view, once, "A", "Green", style="sparkly")
    assert once.highlight.style == "solid"
    expression = CoverageRegistry()
    expression.add(CoverageSet("E", frozenset({0x401000}), KIND_EXPRESSION, "x"))
    adapter.apply_highlight(view, expression, "E", "Green", index=index, style=HIGHLIGHT_HEAT)
    assert expression.highlight.mixes == {}  # expression sets have no hit counts


def test_colour_specs_round_trip():
    standard = adapter.color_spec(GREEN)
    assert standard == (0, int(GREEN), 0, 0, 0, 0, 0, 255) and adapter.color_spec(NONE) == adapter._NO_SPEC
    mixed = bn.HighlightColor(color=GREEN, mix_color=RED, mix=40, alpha=200)
    custom = bn.HighlightColor(red=1, green=2, blue=3)
    for color in (bn.HighlightColor(GREEN), mixed, custom):
        assert adapter.color_spec(adapter.color_from_spec(adapter.color_spec(color))) == adapter.color_spec(color)
    assert adapter.color_spec(bn.HighlightColor(NONE)) == adapter._NO_SPEC
    assert adapter.color_from_spec(adapter._NO_SPEC) == NONE
    assert adapter.color_from_spec((0, 99, 0, 0, 0, 0, 0, 255)) == NONE  # not a standard colour
    assert adapter.color_from_spec(("x",)) == NONE

    class Odd:
        style = "weird"
        color = None

    assert adapter.color_spec(Odd()) == adapter._NO_SPEC


def test_highlight_skips_blocks_that_vanished(view, monkeypatch):
    registry = mapped_registry(view, file_set("A", [(0x401000, 0x401006)]))
    index = adapter.build_index(view)
    original = view.get_basic_blocks_starting_at

    def without_function(start):
        blocks = original(start)
        for item in blocks:
            item.function = None
        return blocks

    monkeypatch.setattr(view, "get_basic_blocks_starting_at", without_function)
    result = adapter.apply_highlight(view, registry, "A", "Green", index=index, lister=adapter.instruction_lister(view))
    assert result == (0, 0, 0)


# ------------------------------------------------------------- frontier comments


def test_frontier_entries_point_at_the_branch(view):
    index = adapter.build_index(view)
    (entry,) = adapter.frontier_entries(view, index, frozenset({0x401000, 0x401020, 0x401030}))
    assert entry.branch == 0x40100C and entry.uncovered_successors == (0x401010,) and entry.behind == 1


def test_annotating_again_removes_outdated_comments(view):
    view.set_comment_at(0x403000, adapter.FRONTIER_MARKER + "] uncovered successors: 0x1 (from 1.0)")
    view.set_comment_at(0x402000, "user note")
    entries = [FrontierEntry(0x401000, 0x401000, "main", (0x401010,), (1,), 1, 0x40100C)]
    result = adapter.annotate_frontier(view, entries, "run1")
    assert result == adapter.FrontierAnnotation(1, 0, 1)
    assert view.get_comment_at(0x40100C).startswith("[coverage frontier: run1] uncovered successors: 0x401010")
    assert view.get_comment_at(0x403000) == "" and view.get_comment_at(0x402000) == "user note"
    assert adapter.frontier_comment_count(view) == 1
    assert adapter.remove_frontier_comments(view) == 1
    assert view.get_comment_at(0x40100C) == "" and view.get_comment_at(0x402000) == "user note"
    assert adapter.frontier_comment_count(view) == 0
    view.transactions.clear()
    assert adapter.remove_frontier_comments(view) == 0 and view.transactions == []


def test_frontier_comments_tolerate_a_view_without_comment_listing(view, monkeypatch):
    monkeypatch.setattr(bn.FakeBinaryView, "address_comments", property(lambda self: 1 / 0))
    assert adapter.remove_frontier_comments(view) == 0


# ------------------------------------------------------- creating functions


def test_create_functions():
    segments = [bn.FakeSegment(0x400000, 0x10000, executable=True), bn.FakeSegment(0x500000, 0x1000)]
    view = bn.FakeBinaryView(bytes(0x101000), start=0x400000, segments=segments)
    view.add_function(0x401000, "known", [(0x401000, 0x401010, [])])
    created, skipped = adapter.create_functions(view, [0x404000, 0x404000, 0x401000, 0x401008, 0x500010])
    assert (created, skipped) == (1, 3) and view.get_function_at(0x404000) is not None
    assert view.transactions == ["commit"]

    class Refusing(bn.FakeBinaryView):
        def create_user_function(self, addr, plat=None):
            if addr == 0x400100:
                raise RuntimeError("no platform")
            return None

    refusing = Refusing(bytes(0x1000), start=0x400000)
    assert adapter.create_functions(refusing, [0x400100, 0x400200]) == (0, 2)
    assert adapter.is_executable(object(), 0) is False

    class Broken(bn.FakeBinaryView):
        def is_offset_executable(self, addr):
            raise RuntimeError("closed")

    assert adapter.is_executable(Broken(b""), 0) is False


# ----------------------------------------------------------------- exports


def test_file_sets_export_the_recorded_ranges(view):
    index = adapter.build_index(view)
    records = [(0x401000, 0x401030), (0x403000, 0x403004), (0x402008, 0x402008), (0x450000, 0x450000)]
    item = file_set("A", records)
    drcov = adapter.export_set(view, item, index, FORMAT_DRCOV)
    blocks = [(b.offset, b.size) for b in parse_drcov(drcov.data, strict=True).blocks]
    # Ranges as recorded; an address record exports the block that contains it (or one byte).
    assert blocks == [(0x1000, 0x30), (0x2008, 8), (0x3000, 4), (0x50000, 1)] and drcov.skipped == {}
    text = adapter.export_set(view, item, index, FORMAT_MODULE_OFFSET).data.decode()
    assert [b.offset for b in parse_module_offset_text(text).blocks] == [0x1000, 0x1010, 0x1020, 0x2008, 0x3000,
                                                                         0x50000]
    listed = adapter.export_set(view, item, index, FORMAT_ADDRESS_LIST)
    assert parse_address_list(listed.data.decode(), VIEW_BASE).blocks[0].offset == 0x1000 and listed.records == 6


def test_block_containing():
    index = adapter.ViewIndex()
    index.add_function(0x1000, "f", [(0x1000, 0x1010), (0x200000, 0x200010)])
    assert adapter._block_containing(index, 0x1008) == (0x1000, 0x1010)
    assert adapter._block_containing(index, 0x1010) is None
    assert adapter._block_containing(index, 0x180000) is None  # far past the nearest block
    assert adapter._block_containing(index, 0x10) is None


def _containing_by_brute_force(index, address):
    """The highest block start whose ``[start, max(end, start + 1))`` holds ``address``."""
    holding = [
        start
        for start in index.block_starts()
        if start <= address < max(index.block_end(start), start + 1)
    ]
    if not holding:
        return None
    start = max(holding)
    return start, max(index.block_end(start), start + 1)


def test_block_containing_matches_brute_force():
    rng = random.Random(7)
    for _ in range(60):
        index = adapter.ViewIndex()
        blocks = []
        for _ in range(rng.randint(1, 25)):
            start = rng.randrange(0, 0x3000)
            length = rng.choice([0, 0, 1, 4, 16, 0x40, 0x800, 0x1001, 0x2400, 0x150000])  # empty and long blocks too
            blocks.append((start, start + length))
        index.add_function(0, "f", blocks)
        addresses = [rng.randrange(0, 0x160000) for _ in range(150)] + [start for start, _ in blocks]
        addresses += [end for _, end in blocks] + [end - 1 for start, end in blocks if end > start]
        for address in addresses:
            assert adapter._block_containing(index, address) == _containing_by_brute_force(index, address), address
    # A block longer than 1 MiB is found as well (the earlier backward walk gave up after 1 MiB).
    huge = adapter.ViewIndex()
    huge.add_function(0x1000, "f", [(0x1000, 0x1000 + (3 << 20)), (0x1000 + (2 << 20), 0x1000 + (2 << 20) + 0x10)])
    assert adapter._block_containing(huge, 0x1000 + (1 << 21) - 1) == (0x1000, 0x1000 + (3 << 20))
    assert adapter._block_containing(huge, 0x1000 + (2 << 20) + 4) == (0x1000 + (2 << 20), 0x1000 + (2 << 20) + 0x10)


def test_drcov_export_of_many_points_is_not_quadratic():
    view = bn.FakeBinaryView(bytes(16), start=0x10000, length=32 * 100_000, filename="big.exe")
    index = adapter.ViewIndex()
    # 100,000 blocks of 16 bytes with 16-byte gaps between them.
    blocks = [(0x10000 + 32 * number, 0x10000 + 32 * number + 16) for number in range(100_000)]
    index.add_function(0x10000, "big", blocks)
    rng = random.Random(11)
    points = sorted(rng.sample(range(0x10000, 0x10000 + 32 * 100_000), 20_000))
    item = CoverageSet("A", frozenset(), profile=CoverageProfile.from_records([(point, point) for point in points]))
    started = time.perf_counter()
    result = adapter.export_set(view, item, index, FORMAT_DRCOV)
    elapsed = time.perf_counter() - started
    if os.environ.get("COVERAGE_EXPLORER_PERF"):
        assert elapsed < 30  # an algorithmic bound: re-sorting per point took minutes
    expected = set()
    for point in points:
        start = 0x10000 + (point - 0x10000) // 32 * 32
        expected.add((start, start + 16) if point < start + 16 else (point, point + 1))
    parsed = parse_drcov(result.data, strict=True)
    assert [(block.offset, block.size) for block in parsed.blocks] == [
        (start - 0x10000, end - start) for start, end in sorted(expected)
    ]
    assert result.records == len(expected) and result.skipped == {}


# ------------------------------------------------------------------ queries


def test_coverage_at_tells_whether_the_instruction_ran(view):
    registry = mapped_registry(
        view,
        file_set("A", [(0x401000, 0x401004), (0x401000, 0x401004)]),
        file_set("B", [(0x401008, 0x401008)]),
    )
    ran = adapter.coverage_at(view, registry, 0x401000)
    assert ran.sets == [("A", adapter.STATE_EXECUTED, 2), ("B", adapter.STATE_BLOCK_ADDRESSES, 0)]
    other = adapter.coverage_at(view, registry, 0x401004)
    assert other.sets == [("A", adapter.STATE_PARTIAL, 0), ("B", adapter.STATE_BLOCK_ADDRESSES, 0)]
    assert adapter.coverage_at(view, registry, 0x401008).sets[1] == ("B", adapter.STATE_EXECUTED, 1)


def test_coverage_at_survives_a_failing_instruction_length(view, monkeypatch):
    registry = mapped_registry(view, file_set("A", [(0x401000, 0x401004)]))

    def broken(addr, arch=None):
        raise RuntimeError("no architecture")

    monkeypatch.setattr(view, "get_instruction_length", broken)
    assert adapter.coverage_at(view, registry, 0x401000).sets == [("A", adapter.STATE_EXECUTED, 1)]


def test_function_coverage_has_detail(view):
    registry = mapped_registry(view, file_set("A", [(0x401000, 0x401006)]))
    ((item, row),) = adapter.function_coverage(view, registry, view.get_function_at(0x401000))
    assert item.name == "A" and row.detail.instructions_covered == 2 and row.detail.bytes_covered == 6
    assert row.detail.partial_blocks == 1


# ---------------------------------------------------------------- rendering


def test_reports_are_shown_in_the_view_when_possible(view):
    adapter.show_report(view, "T", "# body")
    assert bn.reports[-1]["view"] is view

    class Headless(bn.FakeBinaryView):
        def show_markdown_report(self, title, contents, plaintext=""):
            raise RuntimeError("no UI")

    adapter.show_report(Headless(b""), "T", "# body")
    assert "view" not in bn.reports[-1] and any("could not show the report" in m for m in bn.find_logs("warn"))
    adapter.show_report(object(), "T", "# body")
    assert bn.reports[-1]["title"] == "T"


def test_set_rendering(view):
    registry = CoverageRegistry()
    registry.add(CoverageSet("A", frozenset({1}), source="C:/a.drcov"))
    registry.add(file_set("D", [(1, 2)], source="C:/corpus", files=12, blocks={1}))
    registry.add(CoverageSet("C", frozenset(), KIND_EXPRESSION, "A & D ^ A", expression="A & D ^ A",
                             bindings=(("A", 1), ("D", 99))))
    assert adapter.set_metadata(registry.get("A"))["Detail"].startswith("basic blocks only")
    assert adapter.set_metadata(registry.get("D"))["Files"] == 12
    expression = adapter.set_metadata(registry.get("C"), registry)
    assert expression["Grouping"] == "(A & D) ^ A" and "operand D was removed" in expression["Note"]
    registry.highlight = adapter.HighlightState("D", "Blue", frozenset({1}), HIGHLIGHT_HEAT)
    text = adapter.sets_markdown(registry, 4)
    assert "| D | file | 1 | 25.00% | 0 | corpus \\(12 files\\) |" in text and "(Blue heat map)" in text
    assert adapter.describe_set({"name": "Z", "kind": "file", "blocks": 3, "source": "C:\\x\\z.log"}) == (
        "Z: 3 blocks (file: z.log)"
    )
    broken = CoverageSet("E", frozenset(), KIND_EXPRESSION, "A |", expression="A")
    assert "Grouping" not in adapter.set_metadata(broken)
    assert adapter.ranges_markdown(view, adapter.build_index(view), registry.get("A")) == ""


def test_read_rejects_files_without_records(view, tmp_path):
    with pytest.raises(ParseError):
        adapter.load_coverage(view, write(tmp_path, "x.txt", b"# only a comment\n"), CoverageRegistry())
    assert MAIN_BLOCKS[0] == 0x401000


def test_directory_sets_never_reuse_a_removed_name(view, tmp_path):
    registry = CoverageRegistry(VIEW_BASE)
    for _ in range(3):
        registry.add(make_set(registry, set(), kind=KIND_EXPRESSION))
    registry.remove("C")
    result = adapter.load_directory(view, _corpus(tmp_path), registry, combine=False)
    assert [item.name for item in result.sets] == ["D", "E"]
    assert [item.uid for item in result.sets] == [4, 5]
    for item in result.sets:
        registry.add(item)
    assert registry.names() == ["A", "B", "D", "E"] and registry.next_name() == "F"


def test_registry_copy_is_independent():
    registry = CoverageRegistry(0x1000)
    registry.add(CoverageSet("A", frozenset({1})))
    registry.analysis = "fp"
    duplicate = registry.copy()
    duplicate.add(CoverageSet("B", frozenset()))
    assert registry.names() == ["A"] and duplicate.names() == ["A", "B"]
    assert (duplicate.image_base, duplicate.analysis, duplicate.next_name()) == (0x1000, "fp", "C")


# -- names that are not valid Unicode, section lookups, long reason lists, summaries on the UI thread


def test_directory_file_names_that_are_not_valid_unicode_never_reach_binary_ninja(view, tmp_path, monkeypatch):
    directory = _corpus(tmp_path)
    good = os.path.join(directory, "a.drcov")
    odd = os.path.join(directory, "run\udcff.drcov")  # undecodable byte (POSIX) or unpaired UTF-16 (Windows)
    missing = os.path.join(directory, "gone\ud800.drcov")
    monkeypatch.setattr(adapter, "list_directory", lambda path: [good, odd, missing])
    read = adapter._read
    monkeypatch.setattr(adapter, "_read", lambda path, *rest: read(good if path == odd else path, *rest))
    for combine in (False, True):
        progress: list[str] = []
        result = adapter.load_directory(
            view, directory, CoverageRegistry(VIEW_BASE), combine=combine, progress=progress.append
        )
        assert result.loaded == 2
        texts = progress + [adapter.describe_directory_load(result)]
        texts += [field for outcome in result.files for field in (outcome.path, outcome.error)]
        texts += [item.source for item in result.sets]
        for text in texts:
            text.encode("utf-8")  # Binary Ninja's strict UTF-8 encoding of every string it is given
        assert progress[1].endswith(": run\ufffd.drcov") and "gone\ufffd.drcov" in result.files[2].error
        assert os.path.basename(result.files[1].path) == "run\ufffd.drcov"
    monkeypatch.setattr(adapter, "list_directory", lambda path: [missing])
    with pytest.raises(adapter.AdapterError) as caught:
        adapter.load_directory(view, directory, CoverageRegistry(VIEW_BASE), combine=False)
    str(caught.value).encode("utf-8")


def test_read_file_turns_a_path_the_system_cannot_take_into_an_adapter_error(tmp_path):
    for path in (str(tmp_path / "nul\0name.drcov"), str(tmp_path / "gone\ud800.drcov")):
        # NUL: ValueError everywhere; lone surrogate: UnicodeEncodeError on POSIX, FileNotFoundError on Windows.
        with pytest.raises(adapter.AdapterError) as caught:
            adapter.read_file(path, 100)
        message = str(caught.value)
        message.encode("utf-8")
        assert message.startswith("cannot read ")
        assert ("nul" in message and "name.drcov" in message) or "gone\ufffd.drcov" in message
    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * 10)
    with pytest.raises(LimitError):
        adapter.read_file(str(big), 5)  # a ParseError is a ValueError, and still the limit error


def test_outside_ranges_read_the_sections_once(tmp_path):
    calls = []

    class Counting(bn.FakeBinaryView):
        def get_sections_at(self, addr):
            calls.append(addr)
            return super().get_sections_at(addr)

    sections = [
        bn.FakeSection(".text", 0x401000, 0x8000),
        bn.FakeSection(".inner", 0x402000, 0x100),
        bn.FakeSection(".empty", 0x403000, 0),
        bn.FakeSection(".data", 0x409000, 0x1000),
    ]
    view = Counting(bytes(VIEW_SIZE), start=VIEW_BASE, sections=sections)
    view.add_function(0x401000, "f", [(0x401000, 0x401010, [])])
    starts = [0x400000, 0x401800, 0x402000, 0x4020FE, 0x402100, 0x403000, 0x408FFE, 0x409000, 0x40A000]
    profile = CoverageProfile.from_records([(0x401000, 0x401010)] + [(start, start + 1) for start in starts])
    index = adapter.build_index(view)
    ranges = adapter.outside_ranges(view, index, profile)
    assert calls == []
    assert ranges == [(start, start + 1, adapter._section_name(view, start)) for start in starts]
    names = [name for _, _, name in ranges]
    assert names == ["", ".text", ".text, .inner", ".text, .inner", ".text", ".text", ".text", ".data", ""]
    with pytest.raises(OperationCancelled):
        adapter.outside_ranges(view, index, profile, cancelled=lambda: True)

    class Unreadable(Counting):
        @property
        def sections(self):
            raise RuntimeError("closed")

    calls.clear()
    view = Unreadable(bytes(VIEW_SIZE), start=VIEW_BASE, sections=sections)
    view.add_function(0x401000, "f", [(0x401000, 0x401010, [])])
    assert adapter.outside_ranges(view, adapter.build_index(view), profile) == ranges and len(calls) == len(starts)


def test_module_reasons_are_capped_in_messages(monkeypatch):
    assert adapter.limit_reasons(["a", "b"], 2) == ["a", "b"]
    assert adapter.limit_reasons(["a", "b", "c"], 2, more="+{}") == ["a", "b", "+1"]
    rejected = {number: f"reason {number}" for number in range(1000)}
    warnings = tuple(f"warning {number}" for number in range(1000))
    monkeypatch.setattr(
        adapter, "match_modules_detailed", lambda modules, targets: MatchResult({}, {}, (), warnings, rejected)
    )
    coverage = CoverageData(modules=[Module(number, "x.exe", 0, 0x1000) for number in range(1000)])
    with pytest.raises(adapter.AdapterError) as caught:
        adapter._module_intervals(coverage, Module(0, "target.exe", VIEW_BASE, VIEW_SIZE), choose_module=None)
    message = str(caught.value)
    assert "reason 4;" in message and "reason 5;" not in message and "995 more" in message
    assert len(message) < 400


def test_set_summaries_never_decode_a_large_state_on_the_ui_thread(view, monkeypatch):
    registry = CoverageRegistry(VIEW_BASE)
    registry.add(CoverageSet("A", frozenset(range(VIEW_BASE, VIEW_BASE + 4000))))
    adapter.save_registry(view, registry)
    view.remove_metadata(adapter.SUMMARY_KEY)
    assert adapter.stored_summaries(view) is None
    assert [item["name"] for item in adapter.set_summaries(view)] == ["A"]  # a small state is still read

    def refuse(bv):
        raise AssertionError("the full state was decoded on the UI thread")

    monkeypatch.setattr(adapter, "load_registry", refuse)
    monkeypatch.setattr(adapter, "_MAX_SUMMARY_SIZE", 64)
    assert adapter.set_summaries(view) == []
    view.store_metadata(adapter.SUMMARY_KEY, "x" * 65)  # an oversized summary is ignored, as before
    assert adapter.set_summaries(view) == [] and adapter.stored_summaries(view) is None


# ------------------------------------------------- reported data loss


def test_frontier_entries_warn_when_the_reach_budget_runs_out(view, monkeypatch):
    from coverage_explorer.core import index as index_module

    index = adapter.build_index(view)
    covered = frozenset({0x401000, 0x401020, 0x401030})
    adapter.frontier_entries(view, index, covered)
    assert not [text for text in bn.find_logs("warn") if "not estimated" in text]
    monkeypatch.setattr(index_module, "FRONTIER_BUDGET", 0)
    (entry,) = adapter.frontier_entries(view, index, covered)
    assert entry.unestimated and entry.behind is None and entry.branch == 0x40100C
    assert [text for text in bn.find_logs("warn") if "Reach was not estimated for at least 1 frontier block " in text]


def test_mapping_reports_records_whose_address_overflows(view):
    from coverage_explorer.core.models import MAX_U64, Block

    index = adapter.build_index(view)
    coverage = CoverageData(
        modules=[Module(0, "target.exe", 0, VIEW_SIZE)], blocks=[Block(0, 0x1000, 4), Block(0, MAX_U64, 4)]
    )
    mapped = adapter._map(coverage, Module(0, "target.exe", VIEW_BASE, VIEW_SIZE), index, "a.drcov")
    assert mapped.records == 1 and "skipped 1 records whose address exceeds 64 bits" in mapped.warnings
    assert [text for text in bn.find_logs("warn") if "a.drcov: skipped 1 coverage records" in text]


def test_a_rebase_that_drops_stored_addresses_is_logged(view):
    from coverage_explorer.core.models import MAX_U64

    registry = CoverageRegistry(VIEW_BASE)
    registry.add(CoverageSet("A", frozenset({0x401000, MAX_U64 - 0x10})))
    adapter.save_registry(view, registry)
    assert adapter.load_registry(view).get("A").blocks == frozenset({0x401000, MAX_U64 - 0x10})
    assert not [text for text in bn.find_logs("warn") if "rebased" in text]
    view._image_base = VIEW_BASE + 0x1000  # File > Rebase
    assert adapter.load_registry(view).get("A").blocks == frozenset({0x402000})
    assert [text for text in bn.find_logs("warn") if "at least 1 stored addresses" in text]


def test_sets_that_cannot_be_computed_again_are_logged(view):
    registry = CoverageRegistry(VIEW_BASE)
    a = registry.add(file_set("A", [(0x401000, 0x401010)], blocks={0x401000}))
    registry.add(
        CoverageSet("C", frozenset({0x402000}), KIND_EXPRESSION, expression="A | B", bindings=(("A", a.uid),))
    )
    adapter.save_registry(view, registry)
    with adapter.state_lock(view):
        registry, _ = adapter.open_state(view)
    assert registry.get("C").blocks == frozenset({0x402000})
    assert [text for text in bn.find_logs("warn") if text.startswith(adapter.LOG_PREFIX + "set C could not be computed")]


def test_create_functions_reports_the_addresses_beyond_the_cap(monkeypatch):
    segments = [bn.FakeSegment(0x400000, 0x10000, executable=True)]
    view = bn.FakeBinaryView(bytes(0x10000), start=0x400000, segments=segments)
    monkeypatch.setattr(adapter, "MAX_CREATED_FUNCTIONS", 2)
    starts = [0x403000, 0x401000, 0x402000, 0x401000]
    assert adapter.not_tried(starts) == 1 and adapter.not_tried(starts[:2]) == 0
    assert adapter.create_functions(view, starts) == (2, 0)
    assert view.get_function_at(0x403000) is None
    assert [text for text in bn.find_logs("warn") if "1 addresses were not tried" in text]
