"""Coverage frontier on hand-crafted control-flow graphs."""

from __future__ import annotations

import random

from coverage_explorer.core.frontier import find_frontier, frontier_edges, reachable_uncovered, uncovered_successors

# 1 -> 2 -> 3 -> 4 (a straight line)
LINE = {1: [2], 2: [3], 3: [4], 4: []}
# if/else diamond: 1 -> {2, 3} -> 4
DIAMOND = {1: [2, 3], 2: [4], 3: [4], 4: []}
# while loop: 1 -> 2, 2 -> {2 (body), 3 (exit)}, 3 returns
LOOP = {1: [2], 2: [2, 3], 3: []}
# switch with a shared default: 1 -> {2, 3, 4, 5}; 2, 3, 4 -> 5
SWITCH = {1: [2, 3, 4, 5], 2: [5], 3: [5], 4: [5], 5: []}


def test_straight_line():
    assert find_frontier({1, 2}, LINE) == {2}
    assert find_frontier({1, 2, 3, 4}, LINE) == set()
    assert find_frontier({4}, LINE) == set()  # returns have no successors


def test_diamond_with_one_arm_taken():
    assert find_frontier({1, 2, 4}, DIAMOND) == {1}
    assert uncovered_successors(1, {1, 2, 4}, DIAMOND) == [3]
    assert frontier_edges({1, 2, 4}, DIAMOND) == [(1, 3)]
    assert find_frontier({1, 2, 3, 4}, DIAMOND) == set()
    assert find_frontier({1}, DIAMOND) == {1}
    assert uncovered_successors(1, {1}, DIAMOND) == [2, 3]


def test_loop_body_and_self_edges():
    assert find_frontier({1, 2}, LOOP) == {2}  # the exit edge 2 -> 3 was never taken
    assert uncovered_successors(2, {1, 2}, LOOP) == [3]
    assert find_frontier({1, 2, 3}, LOOP) == set()
    assert find_frontier({2}, {2: [2]}) == set()  # a covered self-loop is not a frontier


def test_switch():
    covered = {1, 3, 5}
    assert find_frontier(covered, SWITCH) == {1}
    assert uncovered_successors(1, covered, SWITCH) == [2, 4]
    assert frontier_edges(covered, SWITCH) == [(1, 2), (1, 4)]


def test_unknown_blocks_duplicates_and_empty_input():
    assert find_frontier(set(), DIAMOND) == set()
    assert find_frontier({1, 2}, {}) == set()
    assert find_frontier({99}, DIAMOND) == set()  # no outgoing edges recorded
    assert find_frontier({1}, {1: [7, 7, 7]}) == {1}
    assert uncovered_successors(1, {1}, {1: [7, 7, 3]}) == [3, 7]
    assert frontier_edges({1}, {1: [7, 7]}) == [(1, 7)]
    assert uncovered_successors(42, {1}, DIAMOND) == []
    assert find_frontier(frozenset({1}), {1: (2,)}) == {1}  # any set and any successor iterable


def test_uncovered_successor_not_in_the_graph_counts():
    # A successor can be a block that has no entry of its own in cfg_edges.
    assert find_frontier({1}, {1: [2]}) == {1}


def _brute_force(covered, edges):
    return {block for block in covered for successor in edges.get(block, []) if successor not in covered}


def test_random_graphs_agree_with_brute_force():
    rng = random.Random(42)
    for _ in range(300):
        blocks = list(range(rng.randint(1, 30)))
        edges = {block: rng.sample(blocks, rng.randint(0, min(3, len(blocks)))) for block in blocks}
        covered = {block for block in blocks if rng.random() < 0.5}
        frontier = find_frontier(covered, edges)
        assert frontier == _brute_force(covered, edges)
        assert frontier <= covered
        assert {source for source, _ in frontier_edges(covered, edges)} == frontier
        assert all(target not in covered for _, target in frontier_edges(covered, edges))


def test_reachable_uncovered_counts_what_lies_behind_an_edge():
    # 1 -> {2, 3}; 2 -> 4 -> 5; 3 -> 5; 5 -> 1 (a loop back into covered code)
    edges = {1: [2, 3], 2: [4], 4: [5], 3: [5], 5: [1]}
    covered = {1, 3}
    assert reachable_uncovered([2], covered, edges) == 3  # 2, 4 and 5
    assert reachable_uncovered([5], covered, edges) == 1  # stops at the covered block 1
    assert reachable_uncovered([2, 5], covered, edges) == 3
    assert reachable_uncovered([1, 3], covered, edges) == 0  # covered starts are not counted
    assert reachable_uncovered([], covered, edges) == 0
    assert reachable_uncovered([9], covered, edges) == 1  # a successor without edges of its own


def test_reachable_uncovered_respects_a_budget():
    edges = {block: [block + 1] for block in range(100)}
    budget = [10]
    assert reachable_uncovered([0], set(), edges, budget) is None and budget == [0]
    assert reachable_uncovered([0], set(), edges, [1000]) == 101
