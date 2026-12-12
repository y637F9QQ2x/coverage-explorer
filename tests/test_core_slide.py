"""Detecting the load-address slide of address traces recorded under ASLR."""

from __future__ import annotations

import random

import pytest

from coverage_explorer.core.mapping import BlockMap
from coverage_explorer.core.slide import SlideEstimate, estimate_slide, inside_ratio, sample_addresses


def _image(rng: random.Random, base: int = 0x140000000, blocks: int = 400) -> list[tuple[int, int]]:
    position = base + 0x1000
    result = []
    for _ in range(blocks):
        size = rng.choice([4, 8, 12, 16, 24, 40])
        result.append((position, position + size))
        position += size + rng.choice([0, 0, 0, 4, 12])
    return result


def test_a_trace_of_an_aslr_process_is_found():
    rng = random.Random(1)
    blocks = _image(rng)
    starts = [start for start, _ in blocks]
    slide = 0x7FF6_1234_0000 - 0x140000000
    executed = rng.sample(blocks, 150)
    trace = [start + slide for start, _ in executed] + [end - 4 + slide for _, end in executed[:50]]
    estimate = estimate_slide(trace, starts, BlockMap(blocks))
    assert estimate is not None and estimate.delta == -slide
    assert estimate.score == 1.0 and estimate.baseline == 0.0


def test_a_trace_that_already_fits_is_left_alone():
    rng = random.Random(2)
    blocks = _image(rng)
    starts = [start for start, _ in blocks]
    trace = [start for start, _ in rng.sample(blocks, 100)]
    assert inside_ratio(trace, BlockMap(blocks)) == 1.0
    assert estimate_slide(trace, starts, BlockMap(blocks)) is None


def test_random_addresses_find_no_slide():
    rng = random.Random(3)
    blocks = _image(rng)
    starts = [start for start, _ in blocks]
    noise = [rng.randrange(0x10000000, 0x20000000) for _ in range(500)]
    assert estimate_slide(noise, starts, BlockMap(blocks)) is None
    assert estimate_slide([], starts, BlockMap(blocks)) is None
    assert estimate_slide(noise, [], BlockMap()) is None


def test_a_negative_slide_and_large_inputs():
    rng = random.Random(4)
    blocks = _image(rng, base=0x7FF000000000, blocks=3000)
    starts = [start for start, _ in blocks]
    slide = 0x10000000 - 0x7FF000000000  # the module ran at a lower address than the analysed base
    trace = [start + slide for start, _ in blocks] * 2
    estimate = estimate_slide(trace, starts, BlockMap(blocks))
    assert estimate == SlideEstimate(-slide, 1.0, 0.0)


def test_inside_ratio_ignores_moves_out_of_range():
    blocks = BlockMap([(0x10, 0x20)])
    assert inside_ratio([0x10, 0x30], blocks) == 0.5
    assert inside_ratio([0x10], blocks, delta=-0x100) == 0.0
    assert inside_ratio([], blocks) == 0.0


def test_alignment_must_be_a_power_of_two():
    with pytest.raises(ValueError):
        estimate_slide([1], [1], BlockMap([(1, 2)]), alignment=3)
    with pytest.raises(ValueError):
        estimate_slide([1], [1], BlockMap([(1, 2)]), alignment=0)


def test_a_mixed_trace_of_several_modules_is_shifted_by_its_main_module():
    rng = random.Random(5)
    blocks = _image(rng)
    starts = [start for start, _ in blocks]
    slide = 0x555555554000 - 0x140000000
    main = [start + slide for start, _ in rng.sample(blocks, 60)]
    libraries = [rng.randrange(0x7FFFF7000000, 0x7FFFF7F00000) for _ in range(140)]  # libc and friends
    estimate = estimate_slide(main + libraries, starts, BlockMap(blocks))
    assert estimate is not None and estimate.delta == -slide
    assert estimate.score == pytest.approx(60 / 200) and estimate.baseline == 0.0


def test_addresses_that_never_hit_a_block_start_are_not_shifted():
    rng = random.Random(6)
    blocks = _image(rng)
    starts = [start for start, _ in blocks]
    # Addresses inside blocks but never on a block start: a shifted copy of them is not a convincing trace.
    inner = [start + 2 + 0x7FF000000000 for start, end in blocks if end - start > 4]
    assert estimate_slide(inner, starts, BlockMap(blocks)) is None


def _sample_at_once(addresses, limit=2048):
    """The sample as one sorted(set()) over every address: what the sliced build must reproduce."""
    distinct = sorted(set(addresses))
    if len(distinct) <= limit:
        return distinct
    step = len(distinct) / limit
    return [distinct[int(index * step)] for index in range(limit)]


@pytest.mark.parametrize("slice_size", [1, 3, 1 << 20])
def test_the_sample_is_built_in_slices_with_the_same_result(monkeypatch, slice_size):
    from coverage_explorer.core import slide

    monkeypatch.setattr(slide, "_SAMPLE_SLICE", slice_size)
    rng = random.Random(slice_size)
    for size in (0, 1, 5, 2047, 2048, 2049, 5000):
        addresses = [rng.randrange(0, 1 << 20) for _ in range(size)] * rng.choice([1, 2])
        assert sample_addresses(addresses) == _sample_at_once(addresses)
        assert sample_addresses(addresses, limit=7) == _sample_at_once(addresses, limit=7)


def test_a_precomputed_sample_gives_the_same_answers():
    rng = random.Random(10)
    for _ in range(20):
        blocks = _image(rng, blocks=300)
        starts = [start for start, _ in blocks]
        slide = rng.choice([0, 0x10000, -0x7000, 0x7FF0_0000_0000])
        trace = [start + slide for start, _ in rng.sample(blocks, rng.randint(0, 200))]
        trace += [rng.randrange(0x10000000, 0x20000000) for _ in range(rng.randint(0, 100))]
        block_map = BlockMap(blocks)
        sample = sample_addresses(trace)
        assert inside_ratio(trace, block_map, sample=sample) == inside_ratio(trace, block_map)
        assert inside_ratio(trace, block_map, 0x1000, sample=sample) == inside_ratio(trace, block_map, 0x1000)
        assert estimate_slide(trace, starts, block_map, sample=sample) == estimate_slide(trace, starts, block_map)
    # The keyword only replaces the sampling: the positional calls of other callers keep working.
    assert inside_ratio([0x10], BlockMap([(0x10, 0x20)]), 0) == 1.0


def test_a_shift_must_beat_leaving_the_addresses_alone():
    rng = random.Random(8)
    blocks = _image(rng)
    starts = [start for start, _ in blocks]
    fitting = [start for start, _ in rng.sample(blocks, 40)]
    shifted = [start + 0x10000000 for start, _ in rng.sample(blocks, 45)]
    noise = [rng.randrange(0x10000000000, 0x20000000000) for _ in range(120)]
    # 40 addresses already fit; 45 would fit after a shift: not twice as many, so nothing is moved.
    assert estimate_slide(fitting + shifted + noise, starts, BlockMap(blocks)) is None
