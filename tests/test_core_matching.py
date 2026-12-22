"""Module matching (name, stem, size) and rebasing."""

from __future__ import annotations

import pytest

from coverage_explorer.core.matching import (
    MATCH_IDENTITY,
    MATCH_NAME,
    MATCH_SIZE,
    MATCH_STEM,
    PAGE_SIZE,
    SIZE_SLACK,
    MatchResult,
    align_up,
    compatible_sizes,
    match_modules,
    match_modules_detailed,
    normalize_name,
    rebase,
    rebase_intervals,
    split_name,
    split_range,
)
from coverage_explorer.core.models import MAX_U64, Block, Module


def cov(module_id: int, path: str, size: int = 0, name: str | None = None) -> Module:
    from coverage_explorer.core.models import module_basename

    return Module(module_id, module_basename(path) if name is None else name, 0x7F0000000000, size, path)


def binary(module_id: int, name: str, size: int = 0x10000, base: int = 0x400000) -> Module:
    return Module(module_id, name, base, size, "/analysis/" + name)


def test_normalize_name():
    assert normalize_name(r"C:\Windows\System32\NTDLL.DLL") == "ntdll.dll"
    assert normalize_name("/usr/lib/libc.so.6") == "libc.so.6"
    assert normalize_name("Straße.EXE") == "strasse.exe"  # casefold, not lower


def test_matches_by_case_insensitive_basename():
    result = match_modules_detailed(
        [cov(0, r"C:\Build\Target.EXE", 0x10000), cov(1, r"C:\Windows\System32\ntdll.dll", 0x1F0000)],
        [binary(0, "target.exe")],
    )
    assert result.mapping == {0: 0} and result.reasons == {0: MATCH_NAME}
    assert result.unmatched == (1,) and result.warnings == ()
    assert match_modules([cov(0, "/x/target.exe")], [binary(0, "TARGET.exe")]) == {0: 0}


def test_name_match_uses_the_path_when_the_name_is_empty():
    module = Module(4, "", 0, 0, r"D:\dumps\target.exe")
    assert match_modules([module], [binary(2, "target.exe")]) == {4: 2}


def test_a_module_loaded_twice_maps_both_entries():
    result = match_modules_detailed(
        [cov(0, "/lib/a.so", 0x5000), cov(7, "/lib/a.so", 0x5000)], [binary(3, "a.so", 0x5000)]
    )
    assert result.mapping == {0: 3, 7: 3} and result.warnings == ()


def test_ambiguous_names_prefer_equal_size_then_lowest_id():
    binaries = [binary(5, "a.dll", 0x2000), binary(2, "a.dll", 0x1000), binary(9, "a.dll", 0x1000)]
    assert match_modules_detailed([cov(0, "a.dll", 0x2000)], binaries).mapping == {0: 5}
    same_size = match_modules_detailed([cov(0, "a.dll", 0x1000)], binaries)
    assert same_size.mapping == {0: 2} and "matches 3 binary modules" in same_size.warnings[0]
    unknown_size = match_modules_detailed([cov(0, "a.dll", 0)], binaries)
    assert unknown_size.mapping == {0: 2} and unknown_size.warnings


def test_size_mismatch_on_a_name_match_is_reported():
    result = match_modules_detailed([cov(0, "a.exe", 0x3000)], [binary(0, "a.exe", 0x4000)])
    assert result.mapping == {0: 0} and "the binaries may differ" in result.warnings[0]


def test_stem_match():
    assert match_modules_detailed([cov(0, "target.exe")], [binary(0, "target")]).reasons == {0: MATCH_STEM}
    assert match_modules_detailed([cov(0, "target")], [binary(0, "target.bndb")]).reasons == {0: MATCH_STEM}
    ambiguous = match_modules_detailed([cov(0, "target.exe")], [binary(0, "target.dll"), binary(1, "target.sys")])
    assert ambiguous.mapping == {}
    assert match_modules_detailed([cov(0, "target.exe")], [binary(0, "target")], by_stem=False).mapping == {}
    # A leading dot does not start an extension: ".bashrc" has no stem shorter than itself.
    assert match_modules_detailed([cov(0, ".bashrc")], [binary(0, "bashrc")]).mapping == {}
    assert match_modules_detailed([cov(0, ".bashrc")], [binary(0, ".bashrc.bak")]).reasons == {0: MATCH_STEM}


def test_size_fallback_requires_a_unique_pairing():
    result = match_modules_detailed([cov(0, "renamed.exe", 0x10000)], [binary(0, "target.exe", 0x10000)])
    assert result.mapping == {0: 0} and result.reasons == {0: MATCH_SIZE}
    two_coverage = [cov(0, "x.exe", 0x10000), cov(1, "y.exe", 0x10000)]
    assert match_modules(two_coverage, [binary(0, "target.exe", 0x10000)]) == {}
    two_binaries = [binary(0, "p.exe", 0x10000), binary(1, "q.exe", 0x10000)]
    assert match_modules([cov(0, "x.exe", 0x10000)], two_binaries) == {}
    assert match_modules([cov(0, "x.exe", 0)], [binary(0, "y.exe", 0)]) == {}
    assert (
        match_modules_detailed([cov(0, "x.exe", 0x10000)], [binary(0, "t.exe", 0x10000)], by_size=False).mapping == {}
    )


def test_size_fallback_skips_binary_modules_matched_by_name():
    result = match_modules_detailed(
        [cov(0, "a.exe", 0x1000), cov(1, "other.dll", 0x1000)],
        [binary(0, "a.exe", 0x1000)],
    )
    assert result.mapping == {0: 0} and result.unmatched == (1,)


def test_no_modules():
    empty = match_modules_detailed([], [])
    assert (empty.mapping, empty.reasons, empty.unmatched, empty.warnings) == ({}, {}, (), ())
    assert match_modules([cov(0, "a")], []) == {}
    assert match_modules([], [binary(0, "a")]) == {}
    assert match_modules([Module(0, "", 0, 0, "")], [Module(0, "", 0, 0, "")]) == {}


def test_matching_is_deterministic_regardless_of_input_order():
    coverage = [cov(i, f"m{i % 3}.dll", 0x1000 * (i % 2 + 1)) for i in range(9)]
    binaries = [binary(i, f"m{i}.dll", 0x1000 * (i + 1)) for i in range(3)]
    expected = match_modules_detailed(coverage, binaries)
    assert match_modules_detailed(list(reversed(coverage)), list(reversed(binaries))) == expected


def test_rebase():
    blocks = [Block(0, 0x10, 4), Block(1, 0x20, 0), Block(0, 0x30, 2), Block(2, 0, 1)]
    assert rebase(blocks, {0: 5, 1: 6}, {5: 0x400000, 6: 0x10000000}) == [0x400010, 0x10000020, 0x400030]
    assert rebase(blocks, {}, {}) == []
    assert rebase([Block(0, MAX_U64, 1), Block(0, 1, 1)], {0: 0}, {0: 1}) == [2]


def test_rebase_intervals():
    blocks = [Block(0, 0x10, 4), Block(0, 0x20, 0), Block(9, 0, 4)]
    assert rebase_intervals(blocks, {0: 0}, {0: 0x1000}) == [(0x1010, 0x1014), (0x1020, 0x1021)]
    assert rebase_intervals([Block(0, MAX_U64 - 1, 10)], {0: 0}, {0: 0}) == [(MAX_U64 - 1, MAX_U64 + 1)]
    assert rebase_intervals([Block(0, 1, 1)], {0: 0}, {0: MAX_U64}) == []


def test_rebase_rejects_missing_or_invalid_bases():
    with pytest.raises(ValueError, match="no base address"):
        rebase([Block(0, 0, 0)], {0: 1}, {0: 0})
    with pytest.raises(ValueError, match="invalid base address"):
        rebase_intervals([Block(0, 0, 0)], {0: 0}, {0: -1})


def test_split_range():
    assert split_range(0x1000, 0x1010, 0x1000) == [Block(0, 0, 0x10)]
    assert split_range(0x1000, 0x1000, 0x800, 3) == [Block(3, 0x800, 0)]
    assert split_range(0, 0x20005, 0, max_size=0x10000) == [
        Block(0, 0, 0x10000),
        Block(0, 0x10000, 0x10000),
        Block(0, 0x20000, 5),
    ]
    assert sum(block.size for block in split_range(0x10, 0x30010, 0x10)) == 0x30000
    for args in ((0x10, 0x20, 0x20), (0x20, 0x10, 0), (-1, 1, 0), (0, 1, 0, 0, 0), (0, 1 << 65, 0)):
        with pytest.raises(ValueError):
            split_range(*args)


# -------------------------------------------- stem safety, size slack, PE identity


def test_an_exact_name_match_stops_stem_matching_for_that_binary():
    # chrome.exe and chrome.dll run in one process; only chrome.exe is the analysed binary.
    result = match_modules_detailed(
        [cov(0, r"C:\app\chrome.exe", 0x200000), cov(1, r"C:\app\chrome.dll", 0x8000000)],
        [binary(0, "chrome.exe", 0x200000)],
    )
    assert result.mapping == {0: 0} and result.reasons == {0: MATCH_NAME} and result.unmatched == (1,)
    reversed_order = match_modules_detailed(
        [cov(0, r"C:\app\chrome.dll", 0x8000000), cov(1, r"C:\app\chrome.exe", 0x200000)],
        [binary(0, "chrome.exe", 0x200000)],
    )
    assert reversed_order.mapping == {1: 0}


def test_stems_need_compatible_extensions():
    assert match_modules_detailed([cov(0, "chrome.dll")], [binary(0, "chrome.exe")]).mapping == {}
    assert match_modules_detailed([cov(0, "/lib/libfoo.so.1")], [binary(0, "libfoo.so")]).reasons == {0: MATCH_STEM}
    assert match_modules_detailed([cov(0, "/lib/libfoo.so")], [binary(0, "libfoo.so.1.2")]).reasons == {
        0: MATCH_STEM
    }
    assert match_modules_detailed([cov(0, "target.elf")], [binary(0, "target.exe")]).reasons == {0: MATCH_STEM}
    assert match_modules_detailed([cov(0, "libfoo.so.1")], [binary(0, "libfoo.dll")]).mapping == {}


def test_several_stem_candidates_are_resolved_by_size_or_refused():
    binaries = [binary(0, "game", 0x40000)]
    sized = match_modules_detailed([cov(0, "game.exe", 0x40000), cov(1, "game.so", 0x9000)], binaries)
    assert sized.mapping == {0: 0} and sized.reasons == {0: MATCH_STEM}
    ambiguous = match_modules_detailed([cov(0, "game.exe", 0x40000), cov(1, "game.so", 0x40000)], binaries)
    assert ambiguous.mapping == {} and "could be any of game.exe, game.so" in ambiguous.warnings[0]
    twice = match_modules_detailed([cov(0, "game.exe", 0x40000), cov(3, "GAME.EXE", 0x40000)], binaries)
    assert twice.mapping == {0: 0, 3: 0}  # the same module loaded twice is one candidate


def test_a_name_match_with_a_far_off_size_is_rejected():
    result = match_modules_detailed([cov(0, "a.exe", 0x100000)], [binary(0, "a.exe", 0x10000)])
    assert result.mapping == {} and result.unmatched == (0,)
    assert "size 0x100000 differs from the binary's 0x10000" in result.rejected[0]
    assert "it was not mapped" in result.warnings[0]
    # Nor can the rejected module come back through the size stage.
    assert match_modules_detailed([cov(0, "a.exe", 0x100000)], [binary(0, "a.exe", 0x100000 + 0x20000)]).mapping == {}


def test_sizes_are_compared_in_whole_pages_with_slack():
    assert align_up(0x1001) == 0x2000 and align_up(0) == 0 and align_up(0x3000) == 0x3000
    assert compatible_sizes(0x10000, 0x10000 + SIZE_SLACK) and not compatible_sizes(0x10000, 0x10001 + SIZE_SLACK)
    assert compatible_sizes(0, 0x99999999) and compatible_sizes(0x5000, 0)
    assert PAGE_SIZE == 0x1000
    # A view that ends at the last section's unaligned size still matches without a warning.
    exact = match_modules_detailed([cov(0, "a.exe", 0x23000)], [binary(0, "a.exe", 0x22A10)])
    assert exact.mapping == {0: 0} and exact.warnings == ()
    by_size = match_modules_detailed([cov(0, "renamed.exe", 0x23000)], [binary(0, "target.exe", 0x22A10)])
    assert by_size.reasons == {0: MATCH_SIZE}


def identified(module_id: int, path: str, timestamp: int, checksum: int = 0, size: int = 0x10000) -> Module:
    return Module(module_id, path.rsplit("/", 1)[-1], 0x7F0000000000, size, path, timestamp=timestamp,
                  checksum=checksum)


def test_pe_header_identity_is_the_strongest_key():
    target = Module(0, "target.exe", 0x400000, 0x10000, "/a/target.exe", timestamp=0x5E0F1A2B, checksum=0x1F00D)
    renamed = match_modules_detailed([identified(0, "/x/renamed.exe", 0x5E0F1A2B, 0x1F00D)], [target])
    assert renamed.mapping == {0: 0} and renamed.reasons == {0: MATCH_IDENTITY}
    other_build = match_modules_detailed([identified(0, "/x/target.exe", 0x11111111, 0x1F00D)], [target])
    assert other_build.mapping == {} and "PE timestamp 0x11111111 differs" in other_build.rejected[0]
    other_checksum = match_modules_detailed([identified(0, "/x/target.exe", 0, 0x2222)], [target])
    assert other_checksum.mapping == {} and "PE checksum 0x2222 differs" in other_checksum.rejected[0]
    unknown = match_modules_detailed([identified(0, "/x/target.exe", 0, 0)], [target])  # frida writes zeros
    assert unknown.reasons == {0: MATCH_NAME}
    assert match_modules_detailed([identified(0, "/x/renamed.exe", 0x5E0F1A2B, 0x1F00D)], [target],
                                  by_identity=False).reasons == {0: MATCH_SIZE}
    conflicting_size = Module(0, "x.exe", 0, 0x10000, "x.exe", timestamp=7)
    assert match_modules_detailed([identified(0, "/x/other.exe", 7, size=0x900000)], [conflicting_size]).mapping == {}
    same_size_other_build = match_modules_detailed(
        [identified(0, "/x/renamed.exe", 0x99, 0)], [Module(0, "t.exe", 0, 0x10000, "t.exe", timestamp=0x98)]
    )
    assert same_size_other_build.mapping == {}  # equal sizes cannot override a PE timestamp mismatch


def test_split_name():
    assert split_name("libc.so.6") == ("libc", "so") and split_name("libc.so") == ("libc", "so")
    assert split_name("target.exe") == ("target", "exe") and split_name("target") == ("target", "")
    assert split_name("a.dll") == ("a", "dll") and split_name(".bashrc") == (".bashrc", "")
    assert split_name(".so") == (".so", "") and split_name("x.so.bak") == ("x.so", "bak")


def test_rebase_intervals_can_keep_unsized_records():
    blocks = [Block(0, 0x10, 0), Block(0, 0x20, 4)]
    assert rebase_intervals(blocks, {0: 0}, {0: 0x1000}, keep_unsized=True) == [(0x1010, 0x1010), (0x1020, 0x1024)]


def test_match_result_defaults():
    assert MatchResult({}, {}, (), ()).rejected == {}


def test_rebase_counts_the_records_whose_address_overflows():
    blocks = [Block(0, 0x10, 4), Block(0, MAX_U64, 4), Block(1, MAX_U64, 4), Block(0, MAX_U64 - 1, 0)]
    overflow = [0]
    # Module 1 is not mapped: its record is left out but is not an overflow.
    assert rebase(blocks, {0: 0}, {0: 2}, overflow=overflow) == [0x12]
    assert overflow == [2]
    overflow = [0]
    assert rebase_intervals(blocks, {0: 0}, {0: 2}, keep_unsized=True, overflow=overflow) == [(0x12, 0x16)]
    assert overflow == [2]
    assert rebase(blocks, {0: 0}, {0: 0}, overflow=overflow) == [0x10, MAX_U64, MAX_U64 - 1] and overflow == [2]
    assert rebase_intervals(blocks, {0: 0}, {0: 2}) == [(0x12, 0x16)]  # the counter is optional
