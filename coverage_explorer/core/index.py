"""Snapshot of an analysed binary's functions, basic blocks and control flow.

The Binary Ninja adapter fills a :class:`ViewIndex` from a view; everything
else (mapping coverage onto blocks, reports, the frontier) works on the index
and is therefore testable without Binary Ninja.  Coverage sets are sets of
basic-block start addresses; the byte-level coverage they come from is a
:class:`~.profile.CoverageProfile`.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping, Sequence

from .errors import check_cancelled
from .frontier import find_frontier, reachable_uncovered, uncovered_successors
from .mapping import BlockMap, coverage_stats
from .models import MAX_U64, FrontierEntry, FunctionRow, RowDetail, is_uint
from .profile import CoverageProfile

__all__ = ["FRONTIER_BUDGET", "LONG_BLOCK", "FunctionInfo", "InstructionLister", "ViewIndex"]

FRONTIER_BUDGET = 2_000_000
"""Most blocks visited while estimating what lies behind frontier edges (per report)."""

LONG_BLOCK = 0x1000
"""Blocks longer than this are looked up separately, so that one huge block cannot slow every lookup down."""
_MASK = (1 << 64) - 1

InstructionLister = Callable[[int, int], Sequence[tuple[int, int]]]
"""``(block start, block end) -> [(instruction address, length), ...]``."""

BlockHits = Mapping[tuple[int, int], int]
"""``(block start, block end) -> hits`` that replace what the profile says for exactly that block."""


@dataclass(frozen=True)
class FunctionInfo:
    """A function and its basic blocks as ``(start, end)`` pairs, sorted."""

    start: int
    name: str
    blocks: tuple[tuple[int, int], ...]


def _block(item: tuple[int, int]) -> tuple[int, int]:
    start, end = item
    if not is_uint(start) or not is_uint(end, MAX_U64 + 1) or end < start:
        raise ValueError(f"invalid basic block ({start!r}, {end!r})")
    return start, end


def _edge(item: tuple[int, int]) -> tuple[int, int]:
    source, target = item
    if not is_uint(source) or not is_uint(target):
        raise ValueError(f"invalid edge ({source!r}, {target!r})")
    return source, target


class ViewIndex:
    """Functions, basic blocks and intra-function edges of one binary."""

    def __init__(self) -> None:
        self._functions: dict[int, FunctionInfo] = {}
        self._block_ends: dict[int, int] = {}
        self._block_owners: dict[int, set[int]] = {}
        self._edges: dict[int, set[int]] = {}
        self._unresolved: set[int] = set()
        self._all_blocks: BlockMap | None = None
        self._ordered: list[int] | None = None
        self._long: list[tuple[int, int]] = []
        self._longest = 1
        self._fingerprint: str | None = None

    # -- building

    def add_function(
        self,
        start: int,
        name: str,
        blocks: Iterable[tuple[int, int]],
        edges: Iterable[tuple[int, int]] = (),
        *,
        unresolved: Iterable[int] = (),
    ) -> FunctionInfo:
        """Add a function; adding the same start again merges the blocks.

        ``unresolved`` lists blocks whose outgoing edges Binary Ninja could not
        determine (an indirect jump it did not resolve).  Invalid input raises
        before anything is stored, so the index is never left half-updated.
        """
        if not is_uint(start):
            raise ValueError(f"invalid function start {start!r}")
        if not isinstance(name, str):
            raise TypeError("function name must be a str")
        normalized = {_block(item) for item in blocks}
        checked_edges = [_edge(item) for item in edges]
        open_blocks = set(unresolved)
        if not all(is_uint(block) for block in open_blocks):
            raise ValueError("unresolved blocks must be addresses")
        previous = self._functions.get(start)
        if previous is not None:
            normalized |= set(previous.blocks)
            name = previous.name or name
        info = FunctionInfo(start, name, tuple(sorted(normalized)))
        self._functions[start] = info
        for block_start, block_end in normalized:
            self._block_ends[block_start] = max(self._block_ends.get(block_start, block_end), block_end)
            self._block_owners.setdefault(block_start, set()).add(start)
        for source, target in checked_edges:
            self._edges.setdefault(source, set()).add(target)
        self._unresolved |= open_blocks
        self._all_blocks = None
        self._ordered = None
        self._fingerprint = None
        return info

    # -- queries

    @property
    def functions(self) -> list[FunctionInfo]:
        return [self._functions[start] for start in sorted(self._functions)]

    def function(self, start: int) -> FunctionInfo | None:
        return self._functions.get(start)

    @property
    def block_count(self) -> int:
        return len(self._block_ends)

    def block_starts(self) -> set[int]:
        return set(self._block_ends)

    def universe(self) -> frozenset[int]:
        """Every analysed basic block (the ``ALL`` operand of expressions)."""
        return frozenset(self._block_ends)

    def block_end(self, start: int) -> int | None:
        return self._block_ends.get(start)

    def owners(self, block: int) -> list[int]:
        """Start addresses of the functions containing the block at ``block``."""
        return sorted(self._block_owners.get(block, ()))

    def edges(self) -> dict[int, list[int]]:
        """Copy of the control-flow graph: block start -> sorted successor starts."""
        return {source: sorted(targets) for source, targets in sorted(self._edges.items())}

    def unresolved(self) -> set[int]:
        """Blocks whose outgoing edges are not fully known."""
        return set(self._unresolved)

    def blocks_map(self) -> BlockMap:
        """Address space covered by any basic block."""
        if self._all_blocks is None:
            self._all_blocks = BlockMap(self._block_ends.items())
        return self._all_blocks

    def covered_by(self, block_map: BlockMap) -> set[int]:
        """Start addresses of the blocks that overlap ``block_map``."""
        return {start for start, end in self._block_ends.items() if block_map.overlaps(start, end)}

    def _sorted_starts(self) -> list[int]:
        ordered = self._ordered
        if ordered is None:
            # The index is shared between background tasks: publish ``_ordered``
            # only after ``_long`` and ``_longest``, so that a thread that sees
            # it set never reads the lookup tables of a half-built index.
            ordered = sorted(self._block_ends)
            self._long = sorted(
                (start, end) for start, end in self._block_ends.items() if end - start > LONG_BLOCK
            )
            self._longest = max(
                (max(end - start, 1) for start, end in self._block_ends.items() if end - start <= LONG_BLOCK),
                default=1,
            )
            self._ordered = ordered
        return ordered

    def blocks_overlapping(self, start: int, end: int) -> list[int]:
        """Starts of the blocks that intersect ``[start, end)`` (an empty block counts as its first byte)."""
        ordered = self._sorted_starts()
        end = max(end, start + 1)
        result = {block for block, block_end in self._long if block < end and block_end > start}
        position = bisect_left(ordered, max(0, start - self._longest + 1))
        while position < len(ordered) and ordered[position] < end:
            block = ordered[position]
            if max(self._block_ends[block], block + 1) > start:
                result.add(block)
            position += 1
        return sorted(result)

    def covered_by_profile(self, profile: CoverageProfile) -> set[int]:
        """Start addresses of the blocks that a range of ``profile`` overlaps or that contain one of its points.

        Each coverage record is looked up by bisection, so the work grows with
        the size of the profile, not with the size of the analysis; when the
        profile is the larger of the two (or many blocks are unusually long)
        every block is checked against the profile instead.
        """
        self._sorted_starts()
        records = profile.range_count + profile.point_count
        lookups = records * (len(self._long) + max(1, self.block_count.bit_length()))
        if lookups > self.block_count * max(1, records.bit_length()):
            return {start for start, end in self._block_ends.items() if profile.covers(start, end)}
        covered: set[int] = set()
        for start, end in profile.iter_records():
            covered.update(self.blocks_overlapping(start, end))
        return covered

    def fingerprint(self) -> str:
        """A short value that changes whenever blocks or their functions change (order-independent).

        It is computed once per state of the index: asking again is free until a function is added.
        """
        if self._fingerprint is not None:
            return self._fingerprint
        blocks = 0
        for start, end in self._block_ends.items():
            blocks = (blocks + ((start * 0x9E3779B97F4A7C15) ^ (end * 0xC2B2AE3D27D4EB4F))) & _MASK
        functions = 0
        for start, info in self._functions.items():
            functions = (functions + ((start * 0x165667B19E3779F9) ^ hash(info.blocks))) & _MASK
        self._fingerprint = f"{self.block_count}:{len(self._functions)}:{blocks:016x}:{functions:016x}"
        return self._fingerprint

    def enclosing_function(self, address: int) -> FunctionInfo | None:
        """The function on both sides of ``address``, when it lies in a gap between that function's blocks.

        The unanalysed case targets of a jump table Binary Ninja did not
        resolve lie in such a gap: the analysed blocks just below and just
        above them belong to the function with the switch.  A gap bordered
        by blocks of different functions (an undiscovered function between
        two others, or inside the span of a function split into distant
        parts) has no enclosing function.  ``None`` also for an address
        inside a basic block.
        """
        if not is_uint(address) or address in self.blocks_map():
            return None
        ordered = self._sorted_starts()
        position = bisect_right(ordered, address)
        if position == 0 or position == len(ordered):
            return None
        common = self._block_owners[ordered[position - 1]] & self._block_owners[ordered[position]]
        return self._functions[min(common)] if common else None

    def count_outside(self, intervals: Iterable[tuple[int, int]]) -> int:
        """Number of ``intervals`` that overlap no basic block."""
        blocks = self.blocks_map()
        return sum(1 for start, end in intervals if not blocks.overlaps(start, end))

    def outside(self, profile: CoverageProfile) -> list[tuple[int, int]]:
        """Covered addresses of ``profile`` that lie in no basic block, merged."""
        return profile.outside(self.blocks_map())

    def known(self, covered: AbstractSet[int]) -> set[int]:
        """The members of ``covered`` that are block starts of this index."""
        return {block for block in covered if block in self._block_ends}

    def interval_map(self, covered: AbstractSet[int]) -> BlockMap:
        """Address space of the blocks in ``covered`` (unknown starts are ignored)."""
        return BlockMap((block, self._block_ends[block]) for block in covered if block in self._block_ends)

    def touched(self, covered: AbstractSet[int]) -> set[int]:
        """Every block of the functions that own a block of ``covered`` (``TOUCHED(...)``)."""
        functions = {owner for block in covered for owner in self._block_owners.get(block, ())}
        return {start for function in functions for start, _ in self._functions[function].blocks}

    # -- coverage detail

    def partial_blocks(self, covered: AbstractSet[int], profile: CoverageProfile) -> list[tuple[int, int]]:
        """Covered blocks that ranges of ``profile`` cover only in part (and no point marks), sorted."""
        partial = []
        for start in sorted(covered):
            end = self._block_ends.get(start)
            if end is None or end <= start or profile.has_points(start, end) or profile.fully_covered(start, end):
                continue
            if profile.overlaps_ranges(start, end):
                partial.append((start, end))
        return partial

    def block_detail(
        self,
        start: int,
        end: int,
        covered: bool,
        profile: CoverageProfile | None,
        instructions: InstructionLister | None,
        block_hits: BlockHits | None = None,
    ) -> tuple[int, int | None, int | None, bool, int]:
        """``(bytes covered, instructions covered, instruction count, partial, hits)`` of one block.

        Without a profile a covered block counts as executed in full.  The
        instruction counts are ``None`` without an ``instructions`` lister.
        ``block_hits`` overrides the profile's hit count of the blocks it
        names (the number of files of a combined set that reached them).
        """
        size = end - start
        listed = list(instructions(start, end)) if instructions is not None else None
        count = len(listed) if listed is not None else None
        if not covered:
            return 0, (0 if count is not None else None), count, False, 0
        if profile is None:
            return size, count, count, False, 0
        hits = block_hits.get((start, end), 0) if block_hits else 0
        hits = max(hits, profile.hits(start, end))
        if size == 0 or profile.has_points(start, end) or profile.fully_covered(start, end):
            return size, count, count, False, hits
        executed = None
        if listed is not None:
            executed = sum(1 for address, length in listed if profile.overlaps_ranges(address, address + length))
        return profile.covered_bytes(start, end), executed, count, True, hits

    def function_rows(
        self,
        covered: AbstractSet[int],
        *,
        profile: CoverageProfile | None = None,
        instructions: InstructionLister | None = None,
        detail: bool = False,
        block_hits: BlockHits | None = None,
        cancelled: Callable[[], bool] | None = None,
    ) -> list[FunctionRow]:
        """Per-function coverage of the block set ``covered``, sorted by address.

        With ``detail`` (or a ``profile``) every row carries a
        :class:`~.models.RowDetail`.  Instructions are listed only for touched
        functions, so the instruction columns of untouched functions stay
        empty; ``profile`` adds byte-exact coverage and hit counts, and
        ``block_hits`` the exact hit counts of some blocks (see :meth:`block_detail`).
        ``cancelled`` is asked while the functions are counted (see
        :func:`~.errors.check_cancelled`).
        """
        rows = []
        for count, info in enumerate(self.functions):
            check_cancelled(cancelled, count, "counting the coverage of the functions")
            stats = coverage_stats(covered, info.blocks)
            if not (detail or profile is not None):
                rows.append(FunctionRow(info.start, info.name, stats))
                continue
            lister = instructions if stats.covered_blocks else None
            bytes_total = bytes_covered = partial = hits = 0
            instructions_total: int | None = 0 if lister is not None else None
            instructions_covered: int | None = 0 if lister is not None else None
            for start, end in info.blocks:
                done, executed, count, is_partial, hit_count = self.block_detail(
                    start, end, start in covered, profile, lister, block_hits
                )
                bytes_total += end - start
                bytes_covered += done
                partial += is_partial
                hits = max(hits, hit_count)
                if instructions_total is not None and instructions_covered is not None:
                    if count is None or executed is None:
                        instructions_total = instructions_covered = None
                    else:
                        instructions_total += count
                        instructions_covered += executed
            row_detail = RowDetail(
                bytes_total,
                bytes_covered,
                instructions_total,
                instructions_covered,
                partial,
                hits if profile is not None else None,
            )
            rows.append(FunctionRow(info.start, info.name, stats, row_detail))
        return rows

    # -- frontier

    def frontier(
        self, covered: AbstractSet[int], *, reach: bool = False, cancelled: Callable[[], bool] | None = None
    ) -> list[FrontierEntry]:
        """Covered blocks with uncovered successors, sorted by block address.

        With ``reach`` every entry tells how many uncovered blocks lie behind
        each uncovered successor (see :func:`~.frontier.reachable_uncovered`);
        the estimate stops after :data:`FRONTIER_BUDGET` visited blocks, and
        the entries left without an estimate are marked ``unestimated``.
        ``cancelled`` is asked per frontier block and during the estimate (see
        :func:`~.errors.check_cancelled`).
        """
        edges = self.edges()
        budget = [FRONTIER_BUDGET]
        entries = []
        for count, block in enumerate(sorted(find_frontier(covered, edges))):
            check_cancelled(cancelled, count, "listing the coverage frontier")
            owners = self.owners(block)
            function = owners[0] if owners else block
            info = self._functions.get(function)
            name = info.name if info is not None else ""
            successors = tuple(uncovered_successors(block, covered, edges))
            if not reach:
                entries.append(FrontierEntry(block, function, name, successors))
                continue
            counts = [
                reachable_uncovered([successor], covered, edges, budget, cancelled=cancelled) for successor in successors
            ]
            behind = reachable_uncovered(successors, covered, edges, budget, cancelled=cancelled)
            known = None not in counts and behind is not None
            reachable = tuple(count or 0 for count in counts) if known else ()
            entries.append(
                FrontierEntry(
                    block, function, name, successors, reachable, behind if known else None, unestimated=not known
                )
            )
        return entries

    def unresolved_covered(self, covered: AbstractSet[int]) -> list[tuple[int, int, str]]:
        """``(block, function, name)`` of covered blocks that end in a branch Binary Ninja did not resolve."""
        result = []
        for block in sorted(self._unresolved & set(covered)):
            owners = self.owners(block)
            function = owners[0] if owners else block
            info = self._functions.get(function)
            result.append((block, function, info.name if info is not None else ""))
        return result
