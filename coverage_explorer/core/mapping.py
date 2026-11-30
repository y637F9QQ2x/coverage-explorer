"""Address-interval lookups and per-function coverage statistics."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from typing import Any, Iterable, Iterator

from .models import MAX_U64, FuncCoverage, is_uint

__all__ = ["BlockInfo", "BlockMap", "FuncCoverage", "coverage_stats"]


@dataclass(frozen=True)
class BlockInfo:
    """A covered address interval ``[start, end)``.

    ``hits`` is the number of source intervals merged into it.
    """

    start: int
    end: int
    hits: int = 1

    @property
    def size(self) -> int:
        return self.end - self.start

    def contains(self, address: int) -> bool:
        return self.start <= address < self.end


def _interval(item: Any) -> tuple[int, int]:
    """``(start, end)`` of a tuple or of an object with ``start``/``end`` attributes."""
    if isinstance(item, (tuple, list)):
        if len(item) != 2:
            raise ValueError(f"expected a (start, end) pair, got {item!r}")
        start, end = item
    else:
        start, end = getattr(item, "start", None), getattr(item, "end", None)
    if not is_uint(start) or not is_uint(end, MAX_U64 + 1) or end < start:
        raise ValueError(f"invalid interval ({start!r}, {end!r})")
    return start, (end if end > start else start + 1)


class BlockMap:
    """Sorted, disjoint address intervals with ``bisect`` lookups.

    Built from ``(start, end)`` pairs with an exclusive ``end``; overlapping
    intervals are merged (and touching ones too when ``merge_adjacent`` is
    set).  An empty interval (``start == end``) stands for the single byte at
    ``start``.
    """

    __slots__ = ("_ends", "_hits", "_starts")

    def __init__(self, intervals: Iterable[Any] = (), *, merge_adjacent: bool = False) -> None:
        pairs = sorted(_interval(item) for item in intervals)
        starts: list[int] = []
        ends: list[int] = []
        hits: list[int] = []
        for start, end in pairs:
            if ends and (start < ends[-1] or (merge_adjacent and start == ends[-1])):
                if end > ends[-1]:
                    ends[-1] = end
                hits[-1] += 1
            else:
                starts.append(start)
                ends.append(end)
                hits.append(1)
        self._starts = starts
        self._ends = ends
        self._hits = hits

    def __len__(self) -> int:
        return len(self._starts)

    def __bool__(self) -> bool:
        return bool(self._starts)

    def __iter__(self) -> Iterator[BlockInfo]:
        for start, end, hits in zip(self._starts, self._ends, self._hits, strict=True):
            yield BlockInfo(start, end, hits)

    def __contains__(self, address: object) -> bool:
        return isinstance(address, int) and not isinstance(address, bool) and self._index(address) >= 0

    def __repr__(self) -> str:
        return f"BlockMap({len(self)} intervals, {self.total_bytes()} bytes)"

    @property
    def intervals(self) -> list[tuple[int, int]]:
        return list(zip(self._starts, self._ends, strict=True))

    def total_bytes(self) -> int:
        return sum(end - start for start, end in zip(self._starts, self._ends, strict=True))

    def _index(self, address: int) -> int:
        index = bisect_right(self._starts, address) - 1
        if index >= 0 and address < self._ends[index]:
            return index
        return -1

    def lookup(self, address: int) -> BlockInfo | None:
        """The interval containing ``address`` (start inclusive, end exclusive)."""
        if not isinstance(address, int) or isinstance(address, bool):
            raise TypeError(f"address must be an int, got {type(address).__name__}")
        index = self._index(address)
        if index < 0:
            return None
        return BlockInfo(self._starts[index], self._ends[index], self._hits[index])

    def overlaps(self, start: int, end: int) -> bool:
        """Whether any interval intersects ``[start, end)`` (empty means one byte)."""
        start, end = _interval((start, end))
        index = bisect_right(self._starts, start) - 1
        if index >= 0 and self._ends[index] > start:
            return True
        following = index + 1
        return following < len(self._starts) and self._starts[following] < end

    def overlapping(self, start: int, end: int) -> list[BlockInfo]:
        """Every interval that intersects ``[start, end)``, in address order."""
        start, end = _interval((start, end))
        index = max(bisect_right(self._starts, start) - 1, 0)
        result = []
        while index < len(self._starts) and self._starts[index] < end:
            if self._ends[index] > start:
                result.append(BlockInfo(self._starts[index], self._ends[index], self._hits[index]))
            index += 1
        return result


def coverage_stats(block_map: BlockMap | AbstractSet[int], func_blocks: Iterable[Any]) -> FuncCoverage:
    """Coverage of one function's basic blocks.

    ``func_blocks`` holds ``(start, end)`` pairs (or objects with ``start`` and
    ``end``); duplicates are counted once.  With a :class:`BlockMap` a block is
    covered when it overlaps a covered interval; with a set of block start
    addresses it is covered when its start is in the set.
    """
    blocks = {_interval(item) for item in func_blocks}
    if isinstance(block_map, BlockMap):
        covered = sum(1 for start, end in blocks if block_map.overlaps(start, end))
    elif isinstance(block_map, AbstractSet):
        covered = sum(1 for start, _ in blocks if start in block_map)
    else:
        raise TypeError(f"expected a BlockMap or a set of addresses, got {type(block_map).__name__}")
    return FuncCoverage.from_counts(len(blocks), covered)
