"""CoverageProfile: byte-level coverage with depth, queries, union, shifting and strict persistence."""

from __future__ import annotations

import random

import pytest

from coverage_explorer.core.errors import LimitError, ParseError
from coverage_explorer.core.mapping import BlockMap
from coverage_explorer.core.models import MAX_U64
from coverage_explorer.core.profile import MAX_PROFILE_ITEMS, CoverageProfile, ProfileUnion, merge_intervals


def test_merge_intervals():
    assert merge_intervals([(5, 8), (1, 3), (3, 4), (7, 10), (20, 21)]) == [(1, 4), (5, 10), (20, 21)]
    assert merge_intervals([]) == []


def test_records_become_ranges_with_depth_and_points_with_counts():
    profile = CoverageProfile.from_records([(0x10, 0x20), (0x18, 0x28), (0x10, 0x20), (0x40, 0x40), (0x40, 0x40)])
    assert profile.ranges() == [(0x10, 0x18, 2), (0x18, 0x20, 3), (0x20, 0x28, 1)]
    assert profile.points() == [(0x40, 2)]
    assert profile.range_count == 3 and profile.point_count == 1 and bool(profile)
    assert profile.merged_ranges() == [(0x10, 0x28)]
    assert profile.covered_size() == 0x18 and profile.max_depth() == 3
    assert profile.extent() == (0x10, 0x41)
    assert list(profile.iter_records()) == [(0x10, 0x28), (0x40, 0x40)]
    assert repr(profile) == "CoverageProfile(3 ranges, 1 points)"


def test_adjacent_ranges_of_equal_depth_are_joined():
    profile = CoverageProfile.from_records([(0, 4), (4, 8), (8, 12)])
    assert profile.ranges() == [(0, 12, 1)]
    assert CoverageProfile([(0, 4, 1), (4, 8, 1)]).ranges() == [(0, 8, 1)]


def test_empty_profile():
    empty = CoverageProfile()
    assert not empty and empty.extent() is None and empty.max_depth() == 0
    assert not empty.covers(0, 10) and empty.hits(0, 10) == 0 and empty.outside(BlockMap([(0, 1)])) == []
    assert CoverageProfile.from_records([]) == empty and CoverageProfile.union([]) == empty


def test_queries():
    profile = CoverageProfile.from_records([(0x100, 0x108), (0x104, 0x10C), (0x200, 0x200)])
    assert profile.covers(0x100, 0x101) and profile.covers(0x10B, 0x110) and not profile.covers(0x10C, 0x110)
    assert profile.covers(0x1F0, 0x210) and not profile.covers(0x201, 0x300)
    assert profile.covers(0x200, 0x200)  # an empty range means its first byte
    assert profile.overlaps_ranges(0x107, 0x108) and not profile.overlaps_ranges(0x200, 0x201)
    assert profile.has_points(0x1FF, 0x201) and not profile.has_points(0x100, 0x110)
    assert profile.covered_bytes(0x0F0, 0x110) == 12 and profile.covered_bytes(0x102, 0x106) == 4
    assert profile.fully_covered(0x100, 0x10C) and not profile.fully_covered(0x100, 0x10D)
    assert profile.hits(0x100, 0x104) == 1 and profile.hits(0x100, 0x10C) == 2 and profile.hits(0x1F0, 0x210) == 1
    assert profile.hits(0x300, 0x400) == 0
    for bad in ((-1, 0), (5, 4), (0, MAX_U64 + 2), (1.5, 2)):
        with pytest.raises(ValueError):
            profile.covers(*bad)  # type: ignore[arg-type]


def test_union_counts_the_profiles_that_cover_each_byte():
    first = CoverageProfile.from_records([(0, 10), (0, 10), (50, 50)])  # depth 2 within the first file
    second = CoverageProfile.from_records([(5, 15), (50, 50), (60, 60)])
    combined = CoverageProfile.union([first, second])
    assert combined.ranges() == [(0, 5, 1), (5, 10, 2), (10, 15, 1)]
    assert combined.points() == [(50, 2), (60, 1)]
    assert first.flattened().ranges() == [(0, 10, 1)] and first.flattened().points() == [(50, 1)]


def _union_by_byte_map(profiles: list[CoverageProfile]) -> tuple[list[tuple[int, int, int]], list[tuple[int, int]]]:
    """Reference: how many profiles cover each byte, as maximal runs of equal depth, and the point counts."""
    depth = [0] * 128
    counts: dict[int, int] = {}
    for profile in profiles:
        for start, end in profile.merged_ranges():
            for byte in range(start, end):
                depth[byte] += 1
        for address, _ in profile.points():
            counts[address] = counts.get(address, 0) + 1
    runs: list[tuple[int, int, int]] = []
    for byte, value in enumerate(depth):
        if not value:
            continue
        if runs and runs[-1][1] == byte and runs[-1][2] == value:
            runs[-1] = (runs[-1][0], byte + 1, value)
        else:
            runs.append((byte, byte + 1, value))
    return runs, sorted(counts.items())


def test_a_running_union_equals_the_union_of_all_profiles():
    rng = random.Random(9)
    for _ in range(300):
        profiles = []
        for _ in range(rng.randint(0, 6)):
            records = []
            for _ in range(rng.randint(0, 6)):
                start = rng.randrange(0, 100)
                records.append((start, start if rng.random() < 0.3 else min(120, start + rng.randint(1, 12))))
            profiles.append(CoverageProfile.from_records(records))
        running = ProfileUnion()
        for profile in profiles:
            running.add(profile)
        result = running.result()
        assert result == CoverageProfile.union(profiles) == CoverageProfile.union(reversed(profiles))
        assert (result.ranges(), result.points()) == _union_by_byte_map(profiles)
        assert running.result() == result  # asking again changes nothing
    with pytest.raises(TypeError):
        ProfileUnion().add([(0, 4)])  # type: ignore[arg-type]
    assert ProfileUnion().result() == CoverageProfile()


def test_outside_subtracts_the_analysed_blocks():
    profile = CoverageProfile.from_records([(0x10, 0x40), (0x80, 0x80), (0x90, 0x90), (0x100, 0x104)])
    blocks = BlockMap([(0x18, 0x20), (0x30, 0x38), (0x90, 0x94), (0x100, 0x104)])
    assert profile.outside(blocks) == [(0x10, 0x18), (0x20, 0x30), (0x38, 0x40), (0x80, 0x81)]
    assert profile.outside(BlockMap()) == [(0x10, 0x40), (0x80, 0x81), (0x90, 0x91), (0x100, 0x104)]
    assert profile.outside(BlockMap([(0, 0x200)])) == []


def test_shifted():
    profile = CoverageProfile.from_records([(0x10, 0x20), (0x30, 0x30)])
    assert profile.shifted(0) is profile
    moved = profile.shifted(0x1000)
    assert moved.ranges() == [(0x1010, 0x1020, 1)] and moved.points() == [(0x1030, 1)]
    assert moved.shifted(-0x1000) == profile
    clipped = profile.shifted(-0x18)
    assert clipped.ranges() == [(0, 8, 1)] and clipped.points() == [(0x18, 1)]
    assert profile.shifted(-0x40) == CoverageProfile()
    high = CoverageProfile.from_records([(MAX_U64 - 4, MAX_U64 + 1), (MAX_U64, MAX_U64)])
    assert high.shifted(2).ranges() == [(MAX_U64 - 2, MAX_U64 + 1, 1)] and high.shifted(2).points() == []
    with pytest.raises(TypeError):
        profile.shifted(1.5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        profile.shifted(True)  # type: ignore[arg-type]


def test_equality_and_hash():
    first = CoverageProfile.from_records([(1, 3), (5, 5)])
    assert first == CoverageProfile.from_records([(5, 5), (1, 3)]) and hash(first) == hash(
        CoverageProfile([(1, 3, 1)], [(5, 1)])
    )
    assert first != CoverageProfile.from_records([(1, 3)]) and first != "profile"


def test_constructor_validation():
    for ranges, points in (
        ([(5, 5, 1)], []),
        ([(5, 4, 1)], []),
        ([(0, 4, 0)], []),
        ([(0, 4, 1), (2, 6, 1)], []),
        ([(-1, 4, 1)], []),
        ([], [(5, 0)]),
        ([], [(5, 1), (5, 1)]),
        ([], [(-5, 1)]),
    ):
        with pytest.raises(ValueError):
            CoverageProfile(ranges, points)
    with pytest.raises(ValueError):
        CoverageProfile.from_records([(4, 2)])


def test_encode_decode_round_trip():
    profile = CoverageProfile.from_records([(0x400000, 0x400010), (0x400008, 0x400020), (0x500000, 0x500000)])
    encoded = profile.encode()
    assert encoded == {"ranges": [0x400000, 8, 1, 0, 8, 2, 0, 0x10, 1], "points": [0x500000, 1]}
    assert CoverageProfile.decode(encoded) == profile
    assert CoverageProfile.decode({}) == CoverageProfile()
    extreme = CoverageProfile([(MAX_U64 - 1, MAX_U64 + 1, 3)], [(0, 1), (MAX_U64, 2)])
    assert CoverageProfile.decode(extreme.encode()) == extreme


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"ranges": "1"},
        {"ranges": [1, 2]},
        {"ranges": [1, 0, 1]},
        {"ranges": [1, 2, 0]},
        {"ranges": [1, 2, 1, 0, 2, 1]},  # not canonical: adjacent ranges of equal depth
        {"ranges": [1, 2, -1]},
        {"ranges": [MAX_U64, 2, 1]},
        {"ranges": [1, 2, True]},
        {"points": [1]},
        {"points": [1, 0]},
        {"points": [1, 1, 0, 1]},
        {"points": [MAX_U64, 1, 1, 1]},
        {"points": [1.5, 1]},
    ],
)
def test_decode_rejects_invalid_documents(document):
    with pytest.raises(ParseError):
        CoverageProfile.decode(document)


def test_decode_limits(monkeypatch):
    from coverage_explorer.core import profile as profile_module

    monkeypatch.setattr(profile_module, "MAX_PROFILE_ITEMS", 1)
    with pytest.raises(LimitError):
        CoverageProfile.decode({"points": [1, 1, 1, 1]})
    assert MAX_PROFILE_ITEMS == 1 << 24


def test_random_profiles_agree_with_a_byte_map():
    rng = random.Random(42)
    for _ in range(200):
        records = []
        for _ in range(rng.randint(0, 12)):
            start = rng.randrange(0, 64)
            records.append((start, start if rng.random() < 0.3 else min(64, start + rng.randint(1, 10))))
        profile = CoverageProfile.from_records(records)
        depth = [0] * 80
        points = [0] * 80
        for start, end in records:
            if start == end:
                points[start] += 1
            for byte in range(start, end):
                depth[byte] += 1
        for start in range(0, 64, 3):
            end = start + rng.randint(0, 8)
            span = range(start, max(end, start + 1))
            assert profile.covered_bytes(start, end) == sum(1 for byte in span if depth[byte])
            assert profile.covers(start, end) == any(depth[byte] or points[byte] for byte in span)
            assert profile.hits(start, end) == max([depth[byte] for byte in span] + [points[byte] for byte in span])
        assert CoverageProfile.decode(profile.encode()) == profile


def test_shifted_counts_what_leaves_the_address_space():
    top = MAX_U64 + 1
    ranges = [(0x10, 0x20, 1), (top - 0x30, top - 0x20, 1), (top - 0x10, top, 1)]
    profile = CoverageProfile(ranges, [(0x40, 1), (top - 1, 2)])
    dropped = [0]
    moved = profile.shifted(0x8, dropped)
    # The last range is cut at the top and the last point drops out.
    assert moved.ranges() == [(0x18, 0x28, 1), (top - 0x28, top - 0x18, 1), (top - 0x8, top, 1)]
    assert moved.points() == [(0x48, 1)] and dropped == [2]
    dropped = [0]
    # The last range leaves completely, the middle one is cut, the last point drops out.
    assert profile.shifted(0x28, dropped).ranges() == [(0x38, 0x48, 1), (top - 0x8, top, 1)] and dropped == [3]
    dropped = [0]
    assert profile.shifted(-0x18, dropped).ranges()[0] == (0, 0x8, 1) and dropped == [1]
    assert profile.shifted(0, dropped) is profile and dropped == [1]
    assert profile.shifted(0x8).points() == [(0x48, 1)]  # the counter is optional
