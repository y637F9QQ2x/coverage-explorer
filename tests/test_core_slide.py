"""Detecting the load-address slide of address traces recorded under ASLR."""

from __future__ import annotations

import random

import pytest

from coverage_explorer.core.mapping import BlockMap
from coverage_explorer.core.slide import SlideEstimate, estimate_slide, inside_ratio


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


def test_a_shift_must_beat_leaving_the_addresses_alone():
    rng = random.Random(8)
    blocks = _image(rng)
    starts = [start for start, _ in blocks]
    fitting = [start for start, _ in rng.sample(blocks, 40)]
    shifted = [start + 0x10000000 for start, _ in rng.sample(blocks, 45)]
    noise = [rng.randrange(0x10000000000, 0x20000000000) for _ in range(120)]
    # 40 addresses already fit; 45 would fit after a shift: not twice as many, so nothing is moved.
    assert estimate_slide(fitting + shifted + noise, starts, BlockMap(blocks)) is None
