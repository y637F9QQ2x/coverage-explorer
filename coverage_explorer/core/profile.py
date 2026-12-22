"""Byte-level coverage: what a coverage file recorded, independent of the analysis.

A :class:`CoverageProfile` keeps the covered address ranges of a coverage set,
so the set can be mapped again after reanalysis, exported without loss and
inspected per instruction.  It has two parts:

* **ranges** - disjoint, sorted ``(start, end, depth)`` triples with an
  exclusive ``end``.  They come from records with a size (drcov).  ``depth``
  is how many records cover the bytes of the range (for a set combined from
  several files: how many files).
* **points** - sorted ``(address, depth)`` pairs from records without a size
  (module+offset text, address lists).  A point says that the instruction at
  ``address`` ran, not how long it was, so it marks its whole basic block.

Profiles serialise to compact, delta-encoded integer lists
(:meth:`CoverageProfile.encode`) and :meth:`CoverageProfile.decode` validates
untrusted input strictly.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter
from typing import Any, Iterable, Iterator, Sequence

from .errors import LimitError, ParseError
from .mapping import BlockMap
from .models import MAX_U64, is_uint

__all__ = ["MAX_PROFILE_ITEMS", "CoverageProfile", "ProfileUnion", "merge_intervals"]

MAX_PROFILE_ITEMS = 1 << 24
_END = MAX_U64 + 1


def merge_intervals(intervals: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sorted union of half-open ``(start, end)`` intervals; touching intervals are joined."""
    merged: list[list[int]] = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def _check_range(start: object, end: object) -> tuple[int, int]:
    if not is_uint(start) or not is_uint(end, _END) or end < start:  # type: ignore[operator]
        raise ValueError(f"invalid record ({start!r}, {end!r})")
    return start, end  # type: ignore[return-value]


class CoverageProfile:
    """Covered ranges (with a depth) and covered addresses (with a count); immutable."""

    __slots__ = ("_depths", "_ends", "_point_depths", "_points", "_starts")

    def __init__(self, ranges: Iterable[tuple[int, int, int]] = (), points: Iterable[tuple[int, int]] = ()) -> None:
        starts: list[int] = []
        ends: list[int] = []
        depths: list[int] = []
        for start, end, depth in ranges:
            _check_range(start, end)
            if end == start or not is_uint(depth) or depth < 1:
                raise ValueError(f"invalid range ({start!r}, {end!r}, {depth!r})")
            if ends and start < ends[-1]:
                raise ValueError("ranges must be sorted and disjoint")
            if ends and start == ends[-1] and depth == depths[-1]:
                ends[-1] = end  # keep the representation canonical
                continue
            starts.append(start)
            ends.append(end)
            depths.append(depth)
        addresses: list[int] = []
        counts: list[int] = []
        for address, count in points:
            if not is_uint(address) or not is_uint(count) or count < 1:
                raise ValueError(f"invalid point ({address!r}, {count!r})")
            if addresses and address <= addresses[-1]:
                raise ValueError("points must be sorted and distinct")
            addresses.append(address)
            counts.append(count)
        self._starts = starts
        self._ends = ends
        self._depths = depths
        self._points = addresses
        self._point_depths = counts

    # -- construction

    @classmethod
    def from_records(cls, records: Iterable[tuple[int, int]]) -> CoverageProfile:
        """Profile of ``(start, end)`` records; ``end == start`` is a record without a size."""
        events: Counter[int] = Counter()
        points: Counter[int] = Counter()
        for start, end in records:
            _check_range(start, end)
            if end == start:
                if start <= MAX_U64:
                    points[start] += 1
                continue
            events[start] += 1
            events[end] -= 1
        return cls(_sweep(events), sorted(points.items()))

    @classmethod
    def union(cls, profiles: Iterable[CoverageProfile]) -> CoverageProfile:
        """Combination of several profiles whose depth counts the profiles covering each byte."""
        combined = ProfileUnion()
        for profile in profiles:
            combined.add(profile)
        return combined.result()

    # -- basic properties

    def __bool__(self) -> bool:
        return bool(self._starts or self._points)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, CoverageProfile):
            return NotImplemented
        return (self._starts, self._ends, self._depths, self._points, self._point_depths) == (
            other._starts,
            other._ends,
            other._depths,
            other._points,
            other._point_depths,
        )

    def __hash__(self) -> int:
        return hash((tuple(self._starts), tuple(self._ends), tuple(self._points)))

    def __repr__(self) -> str:
        return f"CoverageProfile({len(self._starts)} ranges, {len(self._points)} points)"

    @property
    def range_count(self) -> int:
        return len(self._starts)

    @property
    def point_count(self) -> int:
        return len(self._points)

    def ranges(self) -> list[tuple[int, int, int]]:
        return list(zip(self._starts, self._ends, self._depths, strict=True))

    def points(self) -> list[tuple[int, int]]:
        return list(zip(self._points, self._point_depths, strict=True))

    def merged_ranges(self) -> list[tuple[int, int]]:
        """The ranges with touching ones joined and the depth dropped."""
        merged: list[tuple[int, int]] = []
        for start, end in zip(self._starts, self._ends, strict=True):
            if merged and start == merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
            else:
                merged.append((start, end))
        return merged

    def covered_size(self) -> int:
        """Bytes covered by ranges (points have no size)."""
        return sum(end - start for start, end in zip(self._starts, self._ends, strict=True))

    def extent(self) -> tuple[int, int] | None:
        """``(lowest, end)`` of everything recorded, or ``None`` for an empty profile."""
        if not self:
            return None
        low = min(self._starts[:1] + self._points[:1])
        high = max(self._ends[-1:] + [point + 1 for point in self._points[-1:]])
        return low, high

    def max_depth(self) -> int:
        return max(self._depths + self._point_depths, default=0)

    def flattened(self) -> CoverageProfile:
        """The same coverage with every depth set to 1."""
        return CoverageProfile(
            ((start, end, 1) for start, end in self.merged_ranges()), ((address, 1) for address in self._points)
        )

    # -- queries against an address range [start, end) (an empty range means its first byte)

    @staticmethod
    def _span(start: int, end: int) -> tuple[int, int]:
        _check_range(start, end)
        return start, (end if end > start else start + 1)

    def _range_indexes(self, start: int, end: int) -> range:
        first = bisect_right(self._ends, start)
        last = bisect_left(self._starts, end)
        return range(first, max(first, last))

    def _point_indexes(self, start: int, end: int) -> range:
        return range(bisect_left(self._points, start), bisect_left(self._points, end))

    def overlaps_ranges(self, start: int, end: int) -> bool:
        """Whether a sized range intersects ``[start, end)``."""
        start, end = self._span(start, end)
        return bool(self._range_indexes(start, end))

    def has_points(self, start: int, end: int) -> bool:
        """Whether a recorded address lies in ``[start, end)``."""
        start, end = self._span(start, end)
        return bool(self._point_indexes(start, end))

    def covers(self, start: int, end: int) -> bool:
        """Whether ``[start, end)`` intersects a range or contains a point."""
        start, end = self._span(start, end)
        return bool(self._range_indexes(start, end)) or bool(self._point_indexes(start, end))

    def covered_bytes(self, start: int, end: int) -> int:
        """Bytes of ``[start, end)`` covered by ranges."""
        start, end = self._span(start, end)
        return sum(
            min(end, self._ends[index]) - max(start, self._starts[index]) for index in self._range_indexes(start, end)
        )

    def fully_covered(self, start: int, end: int) -> bool:
        """Whether ranges cover every byte of ``[start, end)``."""
        low, high = self._span(start, end)
        return self.covered_bytes(low, high) == high - low

    def hits(self, start: int, end: int) -> int:
        """Largest depth of a range or point within ``[start, end)``; 0 when nothing is recorded there."""
        start, end = self._span(start, end)
        depths = [self._depths[index] for index in self._range_indexes(start, end)]
        depths += [self._point_depths[index] for index in self._point_indexes(start, end)]
        return max(depths, default=0)

    def outside(self, blocks: BlockMap) -> list[tuple[int, int]]:
        """Covered addresses that no interval of ``blocks`` contains, as merged ``(start, end)`` pairs.

        Ranges are cut where they overlap ``blocks``; a point counts as its single byte.
        """
        pieces: list[tuple[int, int]] = []
        for start, end in self.merged_ranges():
            position = start
            for block in blocks.overlapping(start, end):
                if block.start > position:
                    pieces.append((position, block.start))
                position = max(position, block.end)
            if position < end:
                pieces.append((position, end))
        pieces += [(address, address + 1) for address in self._points if address not in blocks]
        return merge_intervals(pieces)

    def shifted(self, delta: int, dropped: list[int] | None = None) -> CoverageProfile:
        """The profile moved by ``delta`` bytes; what would leave the 64-bit address space is dropped.

        ``dropped``, a one-element list, is increased by the number of ranges
        cut or dropped and of points dropped.
        """
        if not isinstance(delta, int) or isinstance(delta, bool):
            raise TypeError("delta must be an int")
        if delta == 0:
            return self
        ranges = []
        lost = 0
        for start, end, depth in self.ranges():
            low, high = max(start + delta, 0), min(end + delta, _END)
            if low < high:
                ranges.append((low, high, depth))
            if (low, high) != (start + delta, end + delta) or low >= high:
                lost += 1
        points = [(address + delta, count) for address, count in self.points() if 0 <= address + delta <= MAX_U64]
        if dropped is not None:
            dropped[0] += lost + len(self.points()) - len(points)
        return CoverageProfile(ranges, points)

    def iter_records(self) -> Iterator[tuple[int, int]]:
        """``(start, end)`` of every merged range, then ``(address, address)`` for every point."""
        yield from self.merged_ranges()
        for address in self._points:
            yield address, address

    # -- persistence

    def encode(self) -> dict[str, list[int]]:
        """The profile as two delta-encoded integer lists.

        ``{"ranges": [start, length, depth, gap, length, depth, ...],
        "points": [address, count, delta, count, ...]}``.
        """
        ranges: list[int] = []
        previous = 0
        for start, end, depth in self.ranges():
            ranges += [start - previous, end - start, depth]
            previous = end
        points: list[int] = []
        previous = 0
        for address, count in self.points():
            points += [address - previous, count]
            previous = address
        return {"ranges": ranges, "points": points}

    @classmethod
    def decode(cls, document: object) -> CoverageProfile:
        """Inverse of :meth:`encode`; raises :class:`ParseError` on invalid input."""
        if not isinstance(document, dict):
            raise ParseError("coverage profile must be a JSON object")
        encoded_ranges = _int_list(document.get("ranges", []), "ranges", 3)
        encoded_points = _int_list(document.get("points", []), "points", 2)
        ranges = []
        position = 0
        for index in range(0, len(encoded_ranges), 3):
            gap, length, depth = encoded_ranges[index : index + 3]
            start = position + gap
            end = start + length
            if length < 1 or depth < 1 or end > _END or (index and gap == 0 and depth == ranges[-1][2]):
                raise ParseError(f"invalid coverage range at index {index}")
            ranges.append((start, end, depth))
            position = end
        points = []
        position = 0
        for index in range(0, len(encoded_points), 2):
            delta, count = encoded_points[index : index + 2]
            address = position + delta
            if (index and delta == 0) or count < 1 or address > MAX_U64:
                raise ParseError(f"invalid coverage address at index {index}")
            points.append((address, count))
            position = address
        return cls(ranges, points)


class ProfileUnion:
    """:meth:`CoverageProfile.union` one profile at a time.

    Only the depth changes at range boundaries and the point counts are kept,
    not the profiles added, so many large profiles can be combined while each
    is released right after it was added.  :meth:`result` gives the same
    profile as :meth:`CoverageProfile.union` of everything added so far.
    """

    __slots__ = ("_events", "_points")

    def __init__(self) -> None:
        self._events: Counter[int] = Counter()
        self._points: Counter[int] = Counter()

    def add(self, profile: CoverageProfile) -> None:
        """Count ``profile`` once for every byte and address it covers."""
        if not isinstance(profile, CoverageProfile):
            raise TypeError("expected a CoverageProfile")
        events = self._events
        for start, end in profile.merged_ranges():
            events[start] += 1
            events[end] -= 1
        self._points.update(profile._points)

    def result(self) -> CoverageProfile:
        """The combined profile: its depth is the number of added profiles covering each byte or address."""
        return CoverageProfile(_sweep(self._events), sorted(self._points.items()))


def _sweep(events: Counter[int]) -> list[tuple[int, int, int]]:
    """Disjoint ``(start, end, depth)`` pieces from ``coordinate -> depth change`` events."""
    ranges: list[tuple[int, int, int]] = []
    depth = 0
    previous = 0
    for coordinate in sorted(events):
        if depth > 0 and coordinate > previous:
            if ranges and ranges[-1][1] == previous and ranges[-1][2] == depth:
                ranges[-1] = (ranges[-1][0], coordinate, depth)
            else:
                ranges.append((previous, coordinate, depth))
        depth += events[coordinate]
        previous = coordinate
    return ranges


def _int_list(value: Any, what: str, group: int) -> Sequence[int]:
    if not isinstance(value, list):
        raise ParseError(f"coverage {what} must be an array")
    if len(value) > group * MAX_PROFILE_ITEMS:
        raise LimitError(f"coverage {what} hold more than {MAX_PROFILE_ITEMS} entries")
    if len(value) % group:
        raise ParseError(f"coverage {what} must hold groups of {group} numbers")
    if not all(is_uint(item) for item in value):
        raise ParseError(f"coverage {what} must hold unsigned 64-bit integers")
    return value
