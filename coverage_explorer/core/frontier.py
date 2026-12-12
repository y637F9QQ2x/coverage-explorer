"""Coverage frontier: covered blocks from which execution could have gone further.

A block is on the frontier when it is covered and at least one of its
control-flow successors is not.  These are the branch points where new inputs
would reach new code.
"""

from __future__ import annotations

from collections.abc import Set as AbstractSet
from typing import Callable, Iterable, Mapping

from .errors import check_cancelled

__all__ = ["find_frontier", "frontier_edges", "reachable_uncovered", "uncovered_successors"]


def find_frontier(covered: AbstractSet[int], cfg_edges: Mapping[int, Iterable[int]]) -> set[int]:
    """Covered blocks with at least one uncovered successor.

    ``cfg_edges`` maps a block start address to the start addresses of its
    successors; blocks missing from it have no successors.
    """
    frontier = set()
    for block in covered:
        successors = cfg_edges.get(block)
        if successors and any(successor not in covered for successor in successors):
            frontier.add(block)
    return frontier


def uncovered_successors(block: int, covered: AbstractSet[int], cfg_edges: Mapping[int, Iterable[int]]) -> list[int]:
    """Sorted, distinct successors of ``block`` that are not covered."""
    return sorted({successor for successor in cfg_edges.get(block, ()) if successor not in covered})


def frontier_edges(covered: AbstractSet[int], cfg_edges: Mapping[int, Iterable[int]]) -> list[tuple[int, int]]:
    """Sorted, distinct ``(covered block, uncovered successor)`` pairs."""
    edges = set()
    for block in covered:
        for successor in cfg_edges.get(block, ()):
            if successor not in covered:
                edges.add((block, successor))
    return sorted(edges)


def reachable_uncovered(
    starts: Iterable[int],
    covered: AbstractSet[int],
    cfg_edges: Mapping[int, Iterable[int]],
    budget: list[int] | None = None,
    *,
    cancelled: Callable[[], bool] | None = None,
) -> int | None:
    """Number of uncovered blocks reachable from ``starts`` without passing through a covered block.

    The uncovered blocks among ``starts`` count too.  ``budget`` is a
    one-element list with the number of blocks that may still be visited; it
    is decreased, and ``None`` is returned once it runs out (so that callers
    can bound the total work over many calls).  ``cancelled`` is asked while
    the blocks are visited (see :func:`~.errors.check_cancelled`).
    """
    seen: set[int] = set()
    stack = [block for block in starts if block not in covered]
    while stack:
        block = stack.pop()
        if block in seen:
            continue
        check_cancelled(cancelled, len(seen), "estimating the uncovered code behind the frontier")
        if budget is not None:
            if budget[0] <= 0:
                return None
            budget[0] -= 1
        seen.add(block)
        stack.extend(successor for successor in cfg_edges.get(block, ()) if successor not in covered)
    return len(seen)
