"""Find the load-address difference of an address trace recorded under ASLR.

Address lists hold absolute addresses of the running process.  When the
module was loaded somewhere else than the analysed image base, every address
is off by the same page-aligned *slide*.  :func:`estimate_slide` votes on
candidate slides (a recorded address and a basic-block start with the same
offset within their page) and checks the best candidates.

A candidate is only accepted on strong evidence, because analysed code is
dense and a wrong shift of some other module's addresses would still land
many of them inside blocks: of the addresses the shift moves into the
image, at least half must fall inside basic blocks and at least a tenth
exactly on a block start (a trace of executed instructions or blocks always
hits block starts; unrelated addresses rarely do).  Addresses that the shift
does not move into the image (other modules of the same process) are
ignored, so mixed traces work.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from typing import Sequence

from .mapping import BlockMap
from .models import MAX_U64

__all__ = ["SLIDE_ALIGNMENT", "SlideEstimate", "estimate_slide", "inside_ratio", "sample_addresses"]

SLIDE_ALIGNMENT = 0x1000
MIN_INSIDE = 0.5
MIN_STARTS = 0.1
_SAMPLE = 2048
_SAMPLE_SLICE = 1 << 20
"""Addresses added to the distinct set per call, so that no single call over millions of addresses holds the GIL."""
_CANDIDATES = 8
_BUCKET_LIMIT = 256


@dataclass(frozen=True)
class SlideEstimate:
    """``delta`` to add to every address, and the share of the sampled addresses inside code with and without it."""

    delta: int
    score: float
    baseline: float


def sample_addresses(addresses: Sequence[int], limit: int = _SAMPLE) -> list[int]:
    """At most ``limit`` evenly spaced values of the sorted distinct ``addresses``.

    The distinct set is built in slices of :data:`_SAMPLE_SLICE` addresses
    and only the distinct values are sorted.  Compute it once and pass it as
    ``sample`` to :func:`inside_ratio` and :func:`estimate_slide`, which
    otherwise sample the addresses themselves.
    """
    distinct: set[int] = set()
    step = _SAMPLE_SLICE
    for position in range(0, len(addresses), step):
        distinct.update(addresses[position : position + step])
    ordered = sorted(distinct)
    if len(ordered) <= limit:
        return ordered
    spacing = len(ordered) / limit
    return [ordered[int(index * spacing)] for index in range(limit)]


def inside_ratio(
    addresses: Sequence[int], blocks: BlockMap, delta: int = 0, *, sample: Sequence[int] | None = None
) -> float:
    """Share of ``addresses`` (sampled) that lie inside ``blocks`` once moved by ``delta``.

    ``sample`` is the result of :func:`sample_addresses` for ``addresses``, when already computed.
    """
    if sample is None:
        sample = sample_addresses(addresses)
    if not sample:
        return 0.0
    inside = sum(1 for address in sample if 0 <= address + delta <= MAX_U64 and address + delta in blocks)
    return inside / len(sample)


@dataclass(frozen=True)
class _Evidence:
    inside: int
    in_image: int
    starts: int


def _evidence(
    sample: Sequence[int], blocks: BlockMap, starts: AbstractSet[int], low: int, high: int, delta: int
) -> _Evidence:
    inside = in_image = hits = 0
    for address in sample:
        moved = address + delta
        if not low <= moved < high:
            continue
        in_image += 1
        if moved in blocks:
            inside += 1
            if moved in starts:
                hits += 1
    return _Evidence(inside, in_image, hits)


def _convincing(evidence: _Evidence, sample_size: int) -> bool:
    return (
        evidence.in_image >= max(4, sample_size // 20)
        and evidence.inside >= MIN_INSIDE * evidence.in_image
        and evidence.starts >= MIN_STARTS * evidence.in_image
    )


def estimate_slide(
    addresses: Sequence[int],
    block_starts: Sequence[int],
    blocks: BlockMap,
    *,
    alignment: int = SLIDE_ALIGNMENT,
    sample: Sequence[int] | None = None,
) -> SlideEstimate | None:
    """The best page-aligned slide for ``addresses``, or ``None`` when no candidate is convincing.

    ``block_starts`` are the analysed basic-block starts and ``blocks`` their
    extents.  A candidate must also put more than twice as many addresses
    inside code as leaving the addresses where they are.  ``sample`` is the
    result of :func:`sample_addresses` for ``addresses``, when already computed.
    """
    if alignment < 1 or alignment & (alignment - 1):
        raise ValueError("alignment must be a power of two")
    if sample is None:
        sample = sample_addresses(addresses)
    intervals = blocks.intervals
    if not sample or not block_starts or not intervals:
        return None
    low, high = intervals[0][0], intervals[-1][1]
    starts = frozenset(block_starts)
    baseline = _evidence(sample, blocks, starts, low, high, 0)
    mask = alignment - 1
    buckets: dict[int, list[int]] = {}
    for start in sorted(starts):
        buckets.setdefault(start & mask, []).append(start)
    for key, bucket in buckets.items():
        if len(bucket) > _BUCKET_LIMIT:
            # Spread the kept starts over the whole image so that every region can vote.
            buckets[key] = bucket[:: -(-len(bucket) // _BUCKET_LIMIT)]
    votes: Counter[int] = Counter()
    for address in sample:
        for start in buckets.get(address & mask, ()):
            delta = start - address
            if delta:
                votes[delta] += 1
    best: tuple[int, _Evidence] | None = None
    for delta, _ in votes.most_common(_CANDIDATES):
        evidence = _evidence(sample, blocks, starts, low, high, delta)
        if not _convincing(evidence, len(sample)) or evidence.inside <= 2 * baseline.inside:
            continue
        if best is None or (evidence.inside, -abs(delta)) > (best[1].inside, -abs(best[0])):
            best = (delta, evidence)
    if best is None:
        return None
    return SlideEstimate(best[0], best[1].inside / len(sample), baseline.inside / len(sample))
