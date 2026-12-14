"""Set algebra over named coverage sets.

Grammar, from the lowest to the highest precedence (the same order as
Python's set operators)::

    expr   = xor    ( "|" xor )*
    xor    = and    ( "^" and )*
    and    = diff   ( "&" diff )*
    diff   = unary  ( "-" unary )*
    unary  = "~" unary | atom
    atom   = NAME | FUNCTION "(" expr ")" | "(" expr ")"

``|`` is union, ``&`` intersection, ``-`` difference, ``^`` symmetric
difference and ``~`` the complement (every analysed block not in the
operand).  Binary operators associate to the left, so ``A - B - C`` means
``(A - B) - C``.  A NAME is a run of letters, digits and underscores.

Two words are reserved (in any letter case): ``ALL`` names every analysed
basic block, and ``TOUCHED(x)`` is every block of the functions that ``x``
touches.  Both need the analysis, which the caller passes to
:func:`evaluate`.

Expressions are limited to :data:`MAX_EXPRESSION_LENGTH` characters and
:data:`MAX_NESTING_DEPTH` levels of parentheses; evaluation and formatting
are iterative, so long operator chains cannot exhaust the Python stack.
"""

from __future__ import annotations

from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable, Mapping, Union

from .errors import EvaluationError, ExpressionError, OperationCancelled, UnknownSetError

__all__ = [
    "AND",
    "END",
    "FUNCTION_TOUCHED",
    "LPAREN",
    "MAX_EXPRESSION_LENGTH",
    "MAX_NAME_LENGTH",
    "MAX_NESTING_DEPTH",
    "NAME",
    "NOT",
    "OR",
    "RESERVED_NAMES",
    "RPAREN",
    "SUB",
    "UNIVERSE",
    "XOR",
    "Call",
    "Complement",
    "Name",
    "Node",
    "Operation",
    "Token",
    "evaluate",
    "format_expression",
    "is_reserved_name",
    "is_valid_name",
    "names_in",
    "parse",
    "resolve_name",
    "tokenize",
    "touched_depth",
    "uses_analysis",
]

NAME = "NAME"
AND = "AND"
OR = "OR"
SUB = "SUB"
XOR = "XOR"
NOT = "NOT"
LPAREN = "LPAREN"
RPAREN = "RPAREN"
END = "END"

MAX_EXPRESSION_LENGTH = 4096
MAX_NESTING_DEPTH = 32
MAX_NAME_LENGTH = 64

UNIVERSE = "ALL"
FUNCTION_TOUCHED = "TOUCHED"
RESERVED_NAMES = (UNIVERSE, FUNCTION_TOUCHED)
_FUNCTIONS = frozenset({FUNCTION_TOUCHED.casefold()})

_SINGLE_CHARACTER_TOKENS = MappingProxyType(
    {"&": AND, "|": OR, "-": SUB, "^": XOR, "~": NOT, "(": LPAREN, ")": RPAREN}
)
# Lowest first; every level has exactly one operator, as in Python.
_LEVELS = ((OR, "|"), (XOR, "^"), (AND, "&"), (SUB, "-"))
_PRECEDENCE = MappingProxyType({"|": 1, "^": 2, "&": 3, "-": 4})


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    position: int


@dataclass(frozen=True)
class Name:
    """Reference to a named set; ``position`` (its index in the text) is ignored by ``==``."""

    name: str
    position: int = field(default=0, compare=False)


@dataclass(frozen=True)
class Operation:
    """``first op1 x1 op2 x2 ...`` evaluated left to right; all operators share a precedence level."""

    first: Node
    rest: tuple[tuple[str, Node], ...]


@dataclass(frozen=True)
class Complement:
    """``~operand``: the analysed blocks that are not in ``operand``."""

    operand: Node


@dataclass(frozen=True)
class Call:
    """``FUNCTION(operand)``; ``function`` is the canonical (upper-case) function name."""

    function: str
    operand: Node


Node = Union[Name, Operation, Complement, Call]


def _is_name_character(character: str) -> bool:
    return character == "_" or character.isalnum()


def is_valid_name(name: object) -> bool:
    """Whether ``name`` is syntactically a set name (letters, digits and ``_``, at most 64)."""
    return (
        isinstance(name, str)
        and 0 < len(name) <= MAX_NAME_LENGTH
        and all(_is_name_character(character) for character in name)
    )


def is_reserved_name(name: object) -> bool:
    """Whether ``name`` is a reserved word (``ALL``, ``TOUCHED``) in any letter case."""
    return isinstance(name, str) and name.casefold() in {word.casefold() for word in RESERVED_NAMES}


def _is_universe(name: str) -> bool:
    return name.casefold() == UNIVERSE.casefold()


def tokenize(text: str) -> list[Token]:
    """Split ``text`` into tokens; the list always ends with an ``END`` token."""
    if not isinstance(text, str):
        raise TypeError(f"expression must be a str, got {type(text).__name__}")
    if len(text) > MAX_EXPRESSION_LENGTH:
        raise ExpressionError(f"expression is longer than {MAX_EXPRESSION_LENGTH} characters")
    tokens: list[Token] = []
    index = 0
    length = len(text)
    while index < length:
        character = text[index]
        if character.isspace():
            index += 1
            continue
        kind = _SINGLE_CHARACTER_TOKENS.get(character)
        if kind is not None:
            tokens.append(Token(kind, character, index))
            index += 1
            continue
        if _is_name_character(character):
            end = index + 1
            while end < length and _is_name_character(text[end]):
                end += 1
            if end - index > MAX_NAME_LENGTH:
                raise ExpressionError(f"set name longer than {MAX_NAME_LENGTH} characters", index)
            tokens.append(Token(NAME, text[index:end], index))
            index = end
            continue
        raise ExpressionError(f"unexpected character {character!r}", index)
    tokens.append(Token(END, "", length))
    return tokens


def _describe(token: Token) -> str:
    return "the end of the expression" if token.kind == END else repr(token.text)


class _Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self._tokens = tokens
        self._index = 0
        self._depth = 0

    def _peek(self, offset: int = 0) -> Token:
        return self._tokens[min(self._index + offset, len(self._tokens) - 1)]

    def _advance(self) -> Token:
        token = self._tokens[self._index]
        if token.kind != END:
            self._index += 1
        return token

    def parse(self) -> Node:
        if self._peek().kind == END:
            raise ExpressionError("empty expression", 0)
        node = self._binary(0)
        token = self._peek()
        if token.kind == RPAREN:
            raise ExpressionError("unbalanced ')'", token.position)
        if token.kind != END:
            raise ExpressionError(f"expected an operator but found {_describe(token)}", token.position)
        return node

    def _binary(self, level: int) -> Node:
        if level == len(_LEVELS):
            return self._unary()
        kind, _ = _LEVELS[level]
        first = self._binary(level + 1)
        rest = []
        while self._peek().kind == kind:
            operator = self._advance().text
            rest.append((operator, self._binary(level + 1)))
        return Operation(first, tuple(rest)) if rest else first

    def _unary(self) -> Node:
        count = 0
        while self._peek().kind == NOT:
            self._advance()
            count += 1
        node = self._atom()
        for _ in range(count):
            node = Complement(node)
        return node

    def _enter(self, token: Token) -> None:
        if self._depth >= MAX_NESTING_DEPTH:
            raise ExpressionError(f"parentheses nested deeper than {MAX_NESTING_DEPTH} levels", token.position)
        self._depth += 1

    def _close(self, opening: Token) -> None:
        closing = self._peek()
        if closing.kind != RPAREN:
            raise ExpressionError(
                f"expected ')' to close the '(' at position {opening.position} but found {_describe(closing)}",
                closing.position,
            )
        self._advance()
        self._depth -= 1

    def _atom(self) -> Node:
        token = self._peek()
        if token.kind == NAME:
            following = self._peek(1)
            if following.kind == LPAREN and token.text.casefold() in _FUNCTIONS:
                self._advance()
                self._enter(following)
                self._advance()
                operand = self._binary(0)
                self._close(following)
                return Call(token.text.upper(), operand)
            self._advance()
            return Name(token.text, token.position)
        if token.kind == LPAREN:
            self._enter(token)
            self._advance()
            node = self._binary(0)
            self._close(token)
            return node
        raise ExpressionError(f"expected a set name or '(' but found {_describe(token)}", token.position)


def parse(text: str) -> Node:
    """Parse ``text`` into an expression tree."""
    tokens = tokenize(text)
    try:
        return _Parser(tokens).parse()
    except RecursionError:  # pragma: no cover - the depth limit keeps this unreachable
        raise ExpressionError("expression is nested too deeply") from None


def _children(node: Node) -> list[Node]:
    if isinstance(node, Name):
        return []
    if isinstance(node, Operation):
        return [node.first] + [operand for _, operand in node.rest]
    if isinstance(node, (Complement, Call)):
        return [node.operand]
    raise TypeError(f"not an expression node: {type(node).__name__}")


def _iter_nodes(node: Node) -> list[Node]:
    """Every node of the tree in pre-order (left to right)."""
    nodes: list[Node] = []
    stack: list[Node] = [node]
    while stack:
        current = stack.pop()
        children = _children(current)
        nodes.append(current)
        stack.extend(reversed(children))
    return nodes


def names_in(expression: str | Node) -> list[str]:
    """Distinct set names referenced by ``expression`` (not ``ALL``), in order of appearance."""
    node = parse(expression) if isinstance(expression, str) else expression
    seen: dict[str, None] = {}
    for current in _iter_nodes(node):
        if isinstance(current, Name) and not _is_universe(current.name):
            seen.setdefault(current.name, None)
    return list(seen)


def uses_analysis(expression: str | Node) -> bool:
    """Whether ``expression`` needs the analysed blocks (``ALL``, ``~`` or ``TOUCHED``)."""
    node = parse(expression) if isinstance(expression, str) else expression
    return any(
        isinstance(current, (Complement, Call)) or (isinstance(current, Name) and _is_universe(current.name))
        for current in _iter_nodes(node)
    )


def touched_depth(expression: str | Node) -> int:
    """How many ``TOUCHED(...)`` calls nest inside each other at most (0 when there is none)."""
    node = parse(expression) if isinstance(expression, str) else expression
    deepest = 0
    stack: list[tuple[Node, int]] = [(node, 0)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, Call):
            depth += 1
            deepest = max(deepest, depth)
        stack.extend((child, depth) for child in _children(current))
    return deepest


def resolve_name(name: str, known: list[str] | tuple[str, ...] | AbstractSet[str], position: int = 0) -> str:
    """The known set name ``name`` refers to: an exact match, else the unique case-insensitive one."""
    if name in known:
        return name
    candidates = [candidate for candidate in known if candidate.casefold() == name.casefold()]
    if len(candidates) == 1:
        return candidates[0]
    known_names = ", ".join(sorted(known)) or "none"
    raise UnknownSetError(f"unknown coverage set {name!r} at position {position} (known: {known_names})")


class _Resolver:
    def __init__(self, sets: Mapping[str, AbstractSet[int]]) -> None:
        self._sets = sets
        self._names: tuple[str, ...] | None = None

    def get(self, name: Name) -> AbstractSet[int]:
        if name.name in self._sets:
            return self._sets[name.name]
        if self._names is None:
            self._names = tuple(self._sets)
        return self._sets[resolve_name(name.name, self._names, name.position)]


def _combine(operator: str, left: set[int], right: AbstractSet[int]) -> set[int]:
    if operator == "|":
        left.update(right)
    elif operator == "&":
        left.intersection_update(right)
    elif operator == "-":
        left.difference_update(right)
    elif operator == "^":
        left.symmetric_difference_update(right)
    else:
        raise ValueError(f"unknown operator {operator!r}")
    return left


TouchedFunction = Callable[[AbstractSet[int]], AbstractSet[int]]


def evaluate(
    expression: str | Node,
    sets: Mapping[str, AbstractSet[int]],
    *,
    universe: AbstractSet[int] | None = None,
    touched: TouchedFunction | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> set[int]:
    """Evaluate ``expression`` over ``sets`` and return a new set.

    Names are looked up exactly, then case-insensitively when that is
    unambiguous.  ``universe`` (every analysed block) is needed by ``ALL`` and
    ``~``, and ``touched`` (blocks -> blocks of the functions they touch) by
    ``TOUCHED(...)``; without them those raise :class:`EvaluationError`.  The
    input sets are never modified.  ``cancelled`` is polled before each
    operand; when it returns true :class:`OperationCancelled` is raised.
    """
    node = parse(expression) if isinstance(expression, str) else expression
    resolver = _Resolver(sets)
    # Streaming evaluation: an operation keeps one accumulator and folds every
    # further operand into it as soon as that operand is known, and a set name
    # is read in place (never copied) unless it becomes an accumulator, so the
    # memory held at once is bounded by the nesting depth rather than by the
    # number of operands.  A run of '~' is collapsed into one step.
    # A frame is [node, index of the next operand, accumulator, parity of '~'].
    frames: list[list[object]] = []
    current: Node | None = node
    value: AbstractSet[int] = frozenset()
    owned = False
    while True:
        if current is not None:
            if cancelled is not None and cancelled():
                raise OperationCancelled("cancelled while evaluating a set expression")
            if isinstance(current, Name):
                if _is_universe(current.name) and current.name not in sets:
                    value = _need_universe(universe)
                else:
                    value = resolver.get(current)
                owned = False
                current = None
            elif isinstance(current, Operation):
                frames.append([current, 0, None, 0])
                current = current.first
                continue
            elif isinstance(current, Complement):
                count = 0
                inner: Node = current
                while isinstance(inner, Complement):
                    count += 1
                    inner = inner.operand
                frames.append([current, 0, None, count % 2])
                current = inner
                continue
            else:
                if not isinstance(current, Call):
                    raise TypeError(f"not an expression node: {type(current).__name__}")
                frames.append([current, 0, None, 0])
                current = current.operand
                continue
        if not frames:
            return value if owned else set(value)  # type: ignore[return-value]
        frame = frames[-1]
        top = frame[0]
        if isinstance(top, Operation):
            position = frame[1]
            assert isinstance(position, int)
            if position == 0:
                frame[2] = value if owned else set(value)
            else:
                accumulator = frame[2]
                assert isinstance(accumulator, set)
                _combine(top.rest[position - 1][0], accumulator, value)
            value, owned = frozenset(), False  # drop the operand before evaluating the next one
            if position < len(top.rest):
                frame[1] = position + 1
                current = top.rest[position][1]
                continue
            frames.pop()
            accumulator = frame[2]
            assert isinstance(accumulator, set)
            value, owned = accumulator, True
        elif isinstance(top, Complement):
            frames.pop()
            whole = _need_universe(universe)
            if frame[3]:
                result = set(whole)
                result.difference_update(value)
            else:  # an even number of '~' leaves the analysed part of the operand
                result = value if owned else set(value)  # type: ignore[assignment]
                assert isinstance(result, set)
                result.intersection_update(whole)
            value, owned = result, True
        else:
            assert isinstance(top, Call)
            frames.pop()
            if touched is None:
                raise EvaluationError(f"{top.function}(...) needs the analysis of the binary")
            value, owned = set(touched(frozenset(value))), True


def _need_universe(universe: AbstractSet[int] | None) -> AbstractSet[int]:
    if universe is None:
        raise EvaluationError(f"{UNIVERSE} and '~' need the analysis of the binary")
    return universe


_NAME_LEVEL = 5


def _precedence(operator: str) -> int:
    level = _PRECEDENCE.get(operator)
    if level is None:
        raise ValueError(f"unknown operator {operator!r}")
    return level


def _level(node: Node) -> int:
    if isinstance(node, Operation) and node.rest:
        return _precedence(node.rest[0][0])
    return _NAME_LEVEL


def _homogeneous(node: Operation) -> Operation:
    """``node`` itself, or an equivalent left fold when its operators mix precedence levels."""
    if len({_precedence(operator) for operator, _ in node.rest}) <= 1:
        return node
    current: Node = node.first
    for operator, operand in node.rest:
        current = Operation(current, ((operator, operand),))
    assert isinstance(current, Operation)
    return current


def format_expression(
    expression: str | Node, *, names: Mapping[str, str] | None = None, explicit: bool = False
) -> str:
    """Canonical text of ``expression``.

    By default it has the minimum of parentheses, and
    ``parse(format_expression(tree)) == tree`` holds for every tree built by
    :func:`parse`.  With ``explicit`` every binary operation is parenthesised,
    which shows how the expression is grouped.  ``names`` renames set names
    (missing names are kept).
    """
    node = parse(expression) if isinstance(expression, str) else expression
    renames = names or {}
    output: list[str] = []
    # Work items: ("text", str, _) is emitted as is; ("node", Node, bare) is expanded, and in
    # explicit mode a binary operation that is not ``bare`` gets its own parentheses.
    stack: list[tuple[str, object, bool]] = [("node", node, True)]
    while stack:
        kind, item, bare = stack.pop()
        if kind == "text":
            output.append(str(item))
            continue
        if isinstance(item, Name):
            output.append(renames.get(item.name, item.name))
            continue
        if isinstance(item, Complement):
            operand = item.operand
            wrap = isinstance(operand, Operation) and bool(operand.rest)
            stack += [("text", ")", False), ("node", operand, True), ("text", "~(", False)] if wrap else [
                ("node", operand, True),
                ("text", "~", False),
            ]
            continue
        if isinstance(item, Call):
            stack += [("text", ")", False), ("node", item.operand, True), ("text", f"{item.function}(", False)]
            continue
        if not isinstance(item, Operation):
            raise TypeError(f"not an expression node: {type(item).__name__}")
        if not item.rest:
            stack.append(("node", item.first, bare))
            continue
        current = _homogeneous(item)
        if explicit and len(current.rest) > 1:
            current = Operation(Operation(current.first, current.rest[:-1]), current.rest[-1:])
        level = _level(current)
        parts: list[tuple[str, object, bool]] = []
        if explicit and not bare:
            parts.append(("text", "(", False))
        for operator, operand in [("", current.first), *current.rest]:
            if operator:
                parts.append(("text", f" {operator} ", False))
            nested = isinstance(operand, Operation) and bool(operand.rest)
            if nested and not explicit and _level(operand) <= level:
                parts += [("text", "(", False), ("node", operand, True), ("text", ")", False)]
            else:
                parts.append(("node", operand, False))
        if explicit and not bare:
            parts.append(("text", ")", False))
        stack.extend(reversed(parts))
    return "".join(output)
