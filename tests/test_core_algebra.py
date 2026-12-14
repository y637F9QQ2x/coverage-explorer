"""Set algebra: tokenizer, precedence, errors, and the laws of set algebra."""

from __future__ import annotations

import random
import tracemalloc
from collections.abc import Set as AbstractSet

import pytest

from coverage_explorer.core.algebra import (
    AND,
    END,
    LPAREN,
    MAX_EXPRESSION_LENGTH,
    MAX_NESTING_DEPTH,
    NAME,
    OR,
    RPAREN,
    RESERVED_NAMES,
    SUB,
    XOR,
    Call,
    Complement,
    Name,
    Operation,
    evaluate,
    format_expression,
    is_reserved_name,
    is_valid_name,
    names_in,
    parse,
    resolve_name,
    tokenize,
    uses_analysis,
)
from coverage_explorer.core.errors import (
    EvaluationError,
    ExpressionError,
    OperationCancelled,
    ParseError,
    UnknownSetError,
)

SETS = {"A": {1, 2, 3, 4}, "B": {3, 4, 5, 6}, "C": {1, 3, 5, 7}, "D": set(), "run_2": {9}}


# ---------------------------------------------------------------- tokens


def test_tokenizer_kinds_and_positions():
    tokens = tokenize(" A|(B &c2)- D^_x ")
    assert [(t.kind, t.text, t.position) for t in tokens] == [
        (NAME, "A", 1),
        (OR, "|", 2),
        (LPAREN, "(", 3),
        (NAME, "B", 4),
        (AND, "&", 6),
        (NAME, "c2", 7),
        (RPAREN, ")", 9),
        (SUB, "-", 10),
        (NAME, "D", 12),
        (XOR, "^", 13),
        (NAME, "_x", 14),
        (END, "", 17),
    ]
    assert [t.kind for t in tokenize("")] == [END]
    assert tokenize("Ä1")[0].text == "Ä1"  # Unicode letters are allowed in names


@pytest.mark.parametrize("text, position", [("A + B", 2), ("A|B!", 3), ("!A", 0), ("A.B", 1), ("A\x00", 1), ("A,B", 1)])
def test_tokenizer_rejects_unknown_characters(text, position):
    with pytest.raises(ExpressionError) as caught:
        tokenize(text)
    assert caught.value.position == position and f"at position {position}" in str(caught.value)


def test_tokenizer_limits():
    with pytest.raises(ExpressionError, match="longer than"):
        tokenize("A|" * (MAX_EXPRESSION_LENGTH // 2) + "A")
    with pytest.raises(ExpressionError, match="set name longer"):
        tokenize("A" * 65)
    with pytest.raises(TypeError):
        tokenize(None)  # type: ignore[arg-type]


def test_valid_names():
    assert is_valid_name("A") and is_valid_name("run_2") and is_valid_name("x" * 64)
    assert not is_valid_name("") and not is_valid_name("x" * 65) and not is_valid_name("a-b")
    assert not is_valid_name("a b") and not is_valid_name(None) and not is_valid_name(3)


# ----------------------------------------------------------------- parser


def test_precedence_follows_the_grammar():
    # Python's order: "-" binds tightest, then "&", "^" and "|".
    assert parse("A | B & C - D") == Operation(
        Name("A"), (("|", Operation(Name("B"), (("&", Operation(Name("C"), (("-", Name("D")),))),))),)
    )
    assert parse("A - B ^ C") == Operation(Operation(Name("A"), (("-", Name("B")),)), (("^", Name("C")),))
    assert parse("A & B ^ C") == Operation(Operation(Name("A"), (("&", Name("B")),)), (("^", Name("C")),))
    assert parse("A ^ B | C") == Operation(Operation(Name("A"), (("^", Name("B")),)), (("|", Name("C")),))
    assert parse("(A | B) & C") == Operation(Operation(Name("A"), (("|", Name("B")),)), (("&", Name("C")),))
    assert parse("((A))") == Name("A")
    # The unary "~" binds tighter than every binary operator, "-" included.
    assert parse("~A - B") == Operation(Complement(Name("A")), (("-", Name("B")),))
    assert parse("A - ~B & C") == Operation(Operation(Name("A"), (("-", Complement(Name("B"))),)), (("&", Name("C")),))
    assert parse("A").position == 0 and parse("  B").position == 2


def test_operators_associate_to_the_left():
    assert evaluate("A - B - C", SETS) == (SETS["A"] - SETS["B"]) - SETS["C"]
    assert evaluate("A - B ^ C", SETS) == (SETS["A"] - SETS["B"]) ^ SETS["C"]
    assert evaluate("A ^ B - C", SETS) == SETS["A"] ^ (SETS["B"] - SETS["C"])
    assert evaluate("A ^ B ^ C", SETS) == (SETS["A"] ^ SETS["B"]) ^ SETS["C"]
    assert evaluate("A - (B - C)", SETS) == SETS["A"] - (SETS["B"] - SETS["C"])


def test_evaluation_matches_python_set_operators():
    a, b, c, d = SETS["A"], SETS["B"], SETS["C"], SETS["D"]
    assert evaluate("A | B", SETS) == a | b
    assert evaluate("A & B", SETS) == a & b
    assert evaluate("A - B", SETS) == a - b
    assert evaluate("A ^ B", SETS) == a ^ b
    assert evaluate("A | B & C", SETS) == a | (b & c)
    assert evaluate("A & B | C", SETS) == (a & b) | c
    assert evaluate("A & B - C", SETS) == a & (b - c)
    assert evaluate("(A | B) & (C - D) ^ A", SETS) == ((a | b) & (c - d)) ^ a
    assert evaluate("A & B ^ C", SETS) == (a & b) ^ c
    assert evaluate("run_2 | D", SETS) == {9}


@pytest.mark.parametrize(
    "text, message",
    [
        ("", "empty expression"),
        ("   ", "empty expression"),
        ("A |", "found the end of the expression"),
        ("| A", "expected a set name or '(' but found '|'"),
        ("A B", "expected an operator but found 'B'"),
        ("(A", "expected ')' to close the '(' at position 0"),
        ("A)", "unbalanced ')'"),
        ("()", "expected a set name or '(' but found ')'"),
        ("A & & B", "found '&'"),
        ("A - ", "end of the expression"),
    ],
)
def test_syntax_errors(text, message):
    with pytest.raises(ExpressionError) as caught:
        parse(text)
    assert message in str(caught.value)
    assert isinstance(caught.value, ParseError)


def test_nesting_limit():
    ok = "(" * MAX_NESTING_DEPTH + "A" + ")" * MAX_NESTING_DEPTH
    assert parse(ok) == Name("A")
    deep = "(" * (MAX_NESTING_DEPTH + 1) + "A" + ")" * (MAX_NESTING_DEPTH + 1)
    with pytest.raises(ExpressionError, match="nested deeper"):
        parse(deep)
    with pytest.raises(ExpressionError):
        parse("(" * 2000)


def test_long_chains_do_not_recurse():
    text = "|".join(["A", "B"] * 800)
    assert len(text) < MAX_EXPRESSION_LENGTH
    assert evaluate(text, SETS) == SETS["A"] | SETS["B"]
    chain = Name("A")
    for _ in range(5000):  # a programmatic tree far deeper than any parsed one
        chain = Operation(chain, (("-", Name("D")),))
    assert evaluate(chain, SETS) == SETS["A"]
    assert names_in(chain) == ["A", "D"]
    assert len(format_expression(chain)) > 5000


# ------------------------------------------------------------- evaluation


def test_unknown_names():
    with pytest.raises(UnknownSetError) as caught:
        evaluate("A | Z", SETS)
    assert "'Z' at position 4" in str(caught.value) and "known: A, B, C, D, run_2" in str(caught.value)
    assert isinstance(caught.value, EvaluationError) and isinstance(caught.value, LookupError)
    with pytest.raises(UnknownSetError, match="known: none"):
        evaluate("A", {})


def test_case_insensitive_fallback_only_when_unambiguous():
    assert evaluate("a | b", SETS) == SETS["A"] | SETS["B"]
    assert evaluate("RUN_2", SETS) == {9}
    ambiguous = {"x": {1}, "X": {2}}
    assert evaluate("x", ambiguous) == {1} and evaluate("X", ambiguous) == {2}
    with pytest.raises(UnknownSetError):
        evaluate("xx", {"Xx": {1}, "xX": {2}})  # two case-insensitive candidates


def test_inputs_are_never_modified_and_results_are_fresh():
    sets = {"A": {1, 2}, "B": frozenset({2, 3})}
    result = evaluate("A", sets)
    result.add(99)
    assert sets["A"] == {1, 2}
    for text in ("A | B", "A & B", "A - B", "A ^ B", "B | A"):
        evaluate(text, sets)
    assert sets == {"A": {1, 2}, "B": frozenset({2, 3})}
    assert isinstance(evaluate("B", sets), set)


def test_bad_nodes_are_rejected():
    with pytest.raises(TypeError):
        evaluate(Operation("A", (("|", Name("B")),)), SETS)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        names_in(Operation(Name("A"), (("|", 5),)))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        evaluate(Operation(Name("A"), (("+", Name("B")),)), SETS)
    with pytest.raises(TypeError):
        format_expression(Operation(Name("A"), (("|", 3.5),)))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        format_expression(Operation(Name("A"), (("%", Name("B")),)))


def test_names_in():
    assert names_in("C | (A & C) - B ^ A") == ["C", "A", "B"]
    assert names_in(parse("D")) == ["D"]


# ------------------------------------------------------------- formatting


@pytest.mark.parametrize(
    "text, canonical",
    [
        ("A|B", "A | B"),
        ("A|(B|C)", "A | (B | C)"),
        ("(A|B)|C", "(A | B) | C"),
        ("A|B|C", "A | B | C"),
        ("(A|B)&C", "(A | B) & C"),
        ("A|B&C", "A | B & C"),
        ("A-(B^C)", "A - (B ^ C)"),
        ("(A-B)^C", "A - B ^ C"),
        ("A-(B^C)|D", "A - (B ^ C) | D"),
        ("~(A|B)", "~(A | B)"),
        ("~~A&touched(B|C)", "~~A & TOUCHED(B | C)"),
        ("(~A)-ALL", "~A - ALL"),
        ("((((A))))", "A"),
        ("A & (B - C)", "A & B - C"),
    ],
)
def test_format_expression(text, canonical):
    assert format_expression(text) == canonical
    assert parse(canonical) == parse(text)


def test_format_of_mixed_precedence_trees_keeps_left_to_right_meaning():
    mixed = Operation(Name("A"), (("|", Name("B")), ("&", Name("C"))))
    text = format_expression(mixed)
    assert text == "(A | B) & C"
    assert evaluate(text, SETS) == evaluate(mixed, SETS) == (SETS["A"] | SETS["B"]) & SETS["C"]
    assert format_expression(Operation(Name("A"), ())) == "A"


# ------------------------------------------------------------------- laws


def _random_sets(rng: random.Random) -> dict[str, set[int]]:
    universe = range(40)
    return {name: {x for x in universe if rng.random() < 0.4} for name in ("A", "B", "C")} | {
        "U": set(universe),
        "E": set(),
    }


def _random_expression(rng: random.Random, depth: int = 0) -> str:
    if depth > 3 or rng.random() < 0.3:
        return rng.choice(["A", "B", "C", "U", "E"])
    left = _random_expression(rng, depth + 1)
    right = _random_expression(rng, depth + 1)
    return f"({left} {rng.choice('|&-^')} {right})"


def _python(text: str, sets: dict[str, set[int]]) -> set[int]:
    # Reference semantics: fully parenthesised text maps 1:1 onto Python set operators.
    tokens = text.replace("(", " ( ").replace(")", " ) ").split()
    stack: list[list] = [[]]
    for token in tokens:
        if token == "(":
            stack.append([])
        elif token == ")":
            group = stack.pop()
            stack[-1].append(_fold(group))
        elif token in "|&-^":
            stack[-1].append(token)
        else:
            stack[-1].append(set(sets[token]))
    return _fold(stack[0])


def _fold(items: list) -> set[int]:
    value = items[0]
    for operator, operand in zip(items[1::2], items[2::2], strict=True):
        value = {"|": value | operand, "&": value & operand, "-": value - operand, "^": value ^ operand}[operator]
    return value


def test_laws_hold_on_random_sets():
    rng = random.Random(42)
    laws = [
        # De Morgan (complement relative to the universe U)
        ("U - (A | B)", "(U - A) & (U - B)"),
        ("U - (A & B)", "(U - A) | (U - B)"),
        # idempotence
        ("A | A", "A"),
        ("A & A", "A"),
        # identity and annihilation
        ("A | E", "A"),
        ("A & U", "A"),
        ("A - E", "A"),
        ("A ^ E", "A"),
        ("A & E", "E"),
        ("A | U", "U"),
        # self-inverse operations
        ("A - A", "E"),
        ("A ^ A", "E"),
        # commutativity and associativity
        ("A | B", "B | A"),
        ("A & B", "B & A"),
        ("A ^ B", "B ^ A"),
        ("(A | B) | C", "A | (B | C)"),
        ("(A & B) & C", "A & (B & C)"),
        ("(A ^ B) ^ C", "A ^ (B ^ C)"),
        # distributivity and absorption
        ("A & (B | C)", "(A & B) | (A & C)"),
        ("A | (B & C)", "(A | B) & (A | C)"),
        ("A | (A & B)", "A"),
        ("A & (A | B)", "A"),
        # difference and symmetric difference rewritten
        ("A - B", "A & (U - B)"),
        ("A ^ B", "(A - B) | (B - A)"),
        ("A ^ B", "(A | B) - (A & B)"),
        ("A - (B | C)", "(A - B) - C"),
    ]
    for _ in range(200):
        sets = _random_sets(rng)
        for left, right in laws:
            assert evaluate(left, sets) == evaluate(right, sets), (left, right)


def test_random_expressions_agree_with_python():
    rng = random.Random(42)
    for _ in range(500):
        sets = _random_sets(rng)
        text = _random_expression(rng)
        assert evaluate(text, sets) == _python(text, sets), text
        tree = parse(text)
        assert parse(format_expression(tree)) == tree
        assert evaluate(format_expression(tree), sets) == evaluate(tree, sets)


# ------------------------------------------------ complement, ALL, TOUCHED

UNIVERSE = frozenset(range(10))
FUNCTIONS = {frozenset({1, 2, 3}), frozenset({4, 5}), frozenset({9})}


def _touched(blocks):
    return {block for function in FUNCTIONS if function & blocks for block in function}


def test_complement_and_universe():
    sets = {"A": {1, 2}, "B": {2, 3}}
    assert evaluate("~A", sets, universe=UNIVERSE) == set(UNIVERSE) - {1, 2}
    assert evaluate("ALL - (A | B)", sets, universe=UNIVERSE) == {0, 4, 5, 6, 7, 8, 9}
    assert evaluate("all", sets, universe=UNIVERSE) == set(UNIVERSE)  # reserved words ignore case
    assert evaluate("~~A", sets, universe=UNIVERSE) == {1, 2}
    assert evaluate("~A & B", sets, universe=UNIVERSE) == {3}  # "~" binds tighter than any binary operator
    assert evaluate("~(A & B)", sets, universe=UNIVERSE) == set(UNIVERSE) - {2}
    with pytest.raises(EvaluationError, match="need the analysis"):
        evaluate("~A", sets)
    with pytest.raises(EvaluationError, match="need the analysis"):
        evaluate("ALL", sets)


def test_touched_function_operand():
    sets = {"A": {2}, "B": {4, 9}}
    assert evaluate("TOUCHED(A)", sets, touched=_touched) == {1, 2, 3}
    assert evaluate("touched(A | B) - A - B", sets, touched=_touched) == {1, 3, 5}
    assert evaluate("Touched(TOUCHED(A))", sets, touched=_touched) == {1, 2, 3}
    with pytest.raises(EvaluationError, match="TOUCHED"):
        evaluate("TOUCHED(A)", sets)
    assert parse("TOUCHED(A)") == Call("TOUCHED", Name("A"))
    with pytest.raises(ExpressionError, match=r"expected an operator but found '\('"):
        parse("OTHER(A)")  # only known functions take an argument
    with pytest.raises(ExpressionError, match=r"expected '\)' to close"):
        parse("TOUCHED(A")
    with pytest.raises(ExpressionError, match="expected a set name"):
        parse("TOUCHED()")


def test_nesting_limit_counts_function_calls():
    ok = "TOUCHED(" * MAX_NESTING_DEPTH + "A" + ")" * MAX_NESTING_DEPTH
    assert isinstance(parse(ok), Call)
    with pytest.raises(ExpressionError, match="nested deeper"):
        parse("TOUCHED(" * (MAX_NESTING_DEPTH + 1) + "A" + ")" * (MAX_NESTING_DEPTH + 1))


def test_long_complement_chains_do_not_recurse():
    text = "~" * 4000 + "A"
    node = parse(text)
    assert evaluate(node, {"A": {1}}, universe=UNIVERSE) == {1}  # an even number of complements
    assert evaluate("~" + text, {"A": {1}}, universe=UNIVERSE) == set(UNIVERSE) - {1}
    assert format_expression(node) == text
    deep = Name("A")
    for _ in range(5000):
        deep = Complement(deep)
    assert len(format_expression(deep)) == 5001


def test_explicit_formatting_shows_the_grouping():
    assert format_expression("A & B ^ C", explicit=True) == "(A & B) ^ C"
    assert format_expression("A | B & C - D", explicit=True) == "A | (B & (C - D))"
    assert format_expression("A - B - C", explicit=True) == "(A - B) - C"
    assert format_expression("~(A | B) & TOUCHED(C - D)", explicit=True) == "~(A | B) & TOUCHED(C - D)"
    assert format_expression("A", explicit=True) == "A"
    for text in ("A & B ^ C | D - E", "(A | B) - C ^ ~D", "TOUCHED(A ^ B) & ALL"):
        assert evaluate(format_expression(text, explicit=True), SETS | {"E": {1}}, universe=UNIVERSE,
                        touched=_touched) == evaluate(text, SETS | {"E": {1}}, universe=UNIVERSE, touched=_touched)


def test_renaming_while_formatting():
    assert format_expression("(a | B) - c", names={"a": "run1", "c": "base"}) == "(run1 | B) - base"
    assert format_expression("TOUCHED(a)", names={"a": "x"}) == "TOUCHED(x)"


def test_names_resolution_and_reserved_words():
    assert names_in("ALL - A | TOUCHED(b) | ~C") == ["A", "b", "C"]
    assert uses_analysis("A - B") is False
    assert uses_analysis("ALL - A") and uses_analysis("~A") and uses_analysis("TOUCHED(A)")
    assert uses_analysis(parse("all"))
    assert resolve_name("a", ["A", "B"]) == "A" and resolve_name("B", ["A", "B"]) == "B"
    with pytest.raises(UnknownSetError, match="known: A, B"):
        resolve_name("c", ["A", "B"], 3)
    with pytest.raises(UnknownSetError):
        resolve_name("xx", ["Xx", "xX"])  # two case-insensitive candidates
    assert is_reserved_name("ALL") and is_reserved_name("touched") and is_reserved_name("All")
    assert not is_reserved_name("ALLX") and not is_reserved_name(None) and not is_reserved_name("A")
    assert set(RESERVED_NAMES) == {"ALL", "TOUCHED"}


def test_a_set_named_like_a_reserved_word_in_the_mapping_wins():
    # The registry never creates such a set, but evaluate() must not silently ignore one it is given.
    assert evaluate("ALL", {"ALL": {7}}, universe=UNIVERSE) == {7}


def _reference(tokens: list[str], sets: dict[str, set[int]]) -> set[int]:
    """Precedence climbing with Python's levels for flat expressions (no parentheses)."""
    levels = {"|": 1, "^": 2, "&": 3, "-": 4}
    position = 0

    def operand() -> set[int]:
        nonlocal position
        value = set(sets[tokens[position]])
        position += 1
        return value

    def climb(minimum: int) -> set[int]:
        nonlocal position
        left = operand()
        while position < len(tokens) and levels[tokens[position]] >= minimum:
            operator = tokens[position]
            position += 1
            right = climb(levels[operator] + 1)
            left = {"|": left | right, "&": left & right, "-": left - right, "^": left ^ right}[operator]
        return left

    return climb(1)


def test_flat_expressions_follow_python_precedence():
    rng = random.Random(7)
    for _ in range(400):
        sets = _random_sets(rng)
        tokens = [rng.choice("ABCUE")]
        for _ in range(rng.randint(1, 6)):
            tokens += [rng.choice("|&-^"), rng.choice("ABCUE")]
        assert evaluate(" ".join(tokens), sets) == _reference(tokens, sets), tokens


# -- streaming evaluation (memory, '~' runs, cancellation)


class _CountingSet(AbstractSet):
    """A read-only set that counts how often it is iterated (each iteration is one copy of it)."""

    iterations = 0

    def __init__(self, items) -> None:
        self._items = frozenset(items)

    def __contains__(self, item) -> bool:
        return item in self._items

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self):
        type(self).iterations += 1
        return iter(self._items)


def test_a_long_union_does_not_keep_a_copy_of_every_operand():
    big = frozenset(range(0, 20000 * 16, 16))
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        set(big)
        one_copy = tracemalloc.get_traced_memory()[1]
        tracemalloc.reset_peak()
        result = evaluate(" | ".join(["A"] * 200), {"A": big})
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert result == big
    assert peak < 8 * one_copy  # one accumulator, not 200 live copies


def test_a_run_of_complements_reads_the_universe_once():
    universe = _CountingSet(range(100))
    operand = {1, 2, 3, 200}
    for count in (1, 2, 3, 1001, 1002):
        _CountingSet.iterations = 0
        result = evaluate("~" * count + "A", {"A": operand}, universe=universe)
        expected = set(range(100)) - operand if count % 2 else {1, 2, 3}
        assert result == expected, count
        assert _CountingSet.iterations <= 1, count
    assert evaluate("~(~A | B) | ~~B", {"A": {1, 2}, "B": {2, 3, 9}}, universe=frozenset(range(5))) == {1, 2, 3}


def test_evaluation_polls_cancellation_for_every_operand():
    calls = []

    def cancelled() -> bool:
        calls.append(1)
        return len(calls) > 3

    with pytest.raises(OperationCancelled, match="evaluating a set expression"):
        evaluate(" | ".join(["A"] * 50), {"A": {1}}, cancelled=cancelled)
    assert len(calls) == 4
    assert evaluate("A | ~B", {"A": {1}, "B": {2}}, universe={1, 2, 3}, cancelled=lambda: False) == {1, 3}


def test_evaluation_never_changes_or_returns_its_inputs():
    a, b = frozenset({1, 2}), {2, 3}
    for text in ("A", "B", "ALL", "~~B", "A | B", "B - A", "TOUCHED(B)"):
        result = evaluate(text, {"A": a, "B": b}, universe=b, touched=lambda blocks: blocks)
        assert type(result) is set and result is not a and result is not b
    assert a == {1, 2} and b == {2, 3}
    with pytest.raises(TypeError, match="not an expression node"):
        evaluate(object(), {})  # type: ignore[arg-type]
