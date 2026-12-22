"""Named coverage sets of one binary and their JSON persistence.

A coverage set is a set of basic-block start addresses.  A set loaded from
files also keeps the byte-level coverage it came from (a
:class:`~.profile.CoverageProfile`), and a set computed from an expression
keeps the expression and the sets it refers to, so both can be mapped again
when the analysis changes (:meth:`CoverageRegistry.refresh`).

The registry also remembers which blocks and instructions Coverage Explorer
highlighted and what they looked like before, so that the highlight can be
removed and the user's own colours restored.

The registry serialises to a compact JSON document (address lists are
delta-encoded) that records the image base the addresses belong to; reading
it into a view with another image base moves every address by the
difference.  :meth:`CoverageRegistry.from_json` validates untrusted documents
strictly and migrates documents of version 1.
"""

from __future__ import annotations

import dataclasses
import json
import re
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator, Mapping

from . import algebra
from .algebra import is_reserved_name, is_valid_name
from .errors import CoverageExplorerError, LimitError, NewerStateError, OperationCancelled, ParseError, UnknownSetError
from .index import ViewIndex
from .models import MAX_U64, is_uint, module_basename
from .profile import CoverageProfile

__all__ = [
    "COLOR_SPEC_LENGTH",
    "HIGHLIGHT_HEAT",
    "HIGHLIGHT_SOLID",
    "KIND_EXPRESSION",
    "KIND_FILE",
    "MAX_SETS",
    "MAX_SET_BLOCKS",
    "MAX_STATE_SIZE",
    "STATE_FORMAT",
    "STATE_VERSION",
    "CoverageRegistry",
    "CoverageSet",
    "HighlightState",
    "decode_blocks",
    "encode_blocks",
    "make_set",
    "name_sequence_index",
]

KIND_FILE = "file"
KIND_EXPRESSION = "expression"
KINDS = (KIND_FILE, KIND_EXPRESSION)

HIGHLIGHT_SOLID = "solid"
HIGHLIGHT_HEAT = "heat"
HIGHLIGHT_STYLES = (HIGHLIGHT_SOLID, HIGHLIGHT_HEAT)

STATE_FORMAT = "coverage-explorer-state"
STATE_VERSION = 2
MAX_SETS = 256
MAX_SET_BLOCKS = 1 << 24
MAX_STATE_SIZE = 1 << 28
MAX_TEXT = 4096
MAX_JSON_DEPTH = 8
COLOR_SPEC_LENGTH = 8
_MAX_COLOR_FIELD = 0xFFFF

ColorSpec = tuple[int, ...]
"""A highlight colour as ``(style, color, mix_color, mix, red, green, blue, alpha)``."""


def _check_text(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{what} must be a string")
    if len(value) > MAX_TEXT:
        raise ValueError(f"{what} is longer than {MAX_TEXT} characters")
    return value


def _check_blocks(blocks: Iterable[int]) -> frozenset[int]:
    result = frozenset(blocks)
    if len(result) > MAX_SET_BLOCKS:
        raise ValueError(f"a coverage set may hold at most {MAX_SET_BLOCKS} blocks")
    if not all(is_uint(block) for block in result):
        raise ValueError("block addresses must be unsigned 64-bit integers")
    return result


def _check_block_hits(value: object) -> dict[tuple[int, int], int]:
    if not isinstance(value, Mapping):
        raise TypeError("block_hits must be a mapping")
    hits = dict(value)
    if len(hits) > MAX_SET_BLOCKS:
        raise ValueError(f"a coverage set may hold at most {MAX_SET_BLOCKS} hit counts")
    for key, count in hits.items():
        if (
            not isinstance(key, tuple)
            or len(key) != 2
            or not is_uint(key[0])
            or not is_uint(key[1], MAX_U64 + 1)
            or key[1] < key[0]
            or not is_uint(count)
            or count < 1
        ):
            raise ValueError(f"invalid block hit count {key!r}: {count!r}")
    if len({start for start, _ in hits}) != len(hits):
        raise ValueError("block hit counts must name distinct blocks")
    return hits


def _check_spec(spec: object) -> ColorSpec:
    if (
        not isinstance(spec, tuple)
        or len(spec) != COLOR_SPEC_LENGTH
        or not all(is_uint(value, _MAX_COLOR_FIELD) for value in spec)
    ):
        raise ValueError(f"invalid colour {spec!r}")
    return spec


@dataclass(frozen=True)
class CoverageSet:
    """A named set of covered basic-block start addresses and its provenance.

    ``uid`` identifies the set for good (names can change).  ``records`` is
    the number of coverage records that were mapped and ``unmapped`` the
    number of covered address ranges that lie outside every analysed basic
    block.  File sets keep their byte-level ``profile`` (``None`` for sets
    stored without byte ranges, i.e. state format 1); ``files`` is how many
    files were combined into the set.  ``block_hits`` maps ``(start, end)`` of a basic block to the
    number of files of a combined set that reached it, where that is more
    than the profile's depth says (see :meth:`hits`).  Expression sets keep
    the ``expression`` (with the names it was written with) and ``bindings``
    from those names to set ids.
    """

    name: str
    blocks: frozenset[int]
    kind: str = KIND_FILE
    source: str = ""
    source_format: str = ""
    module: str = ""
    records: int = 0
    unmapped: int = 0
    uid: int = 0
    profile: CoverageProfile | None = None
    files: int = 0
    expression: str = ""
    bindings: tuple[tuple[str, int], ...] = ()
    block_hits: Mapping[tuple[int, int], int] = field(default_factory=dict, hash=False)

    def __post_init__(self) -> None:
        if not is_valid_name(self.name):
            raise ValueError(f"invalid coverage set name {self.name!r}")
        if self.kind not in KINDS:
            raise ValueError(f"invalid coverage set kind {self.kind!r}")
        for label in ("source", "source_format", "module", "expression"):
            _check_text(getattr(self, label), label)
        for label in ("records", "unmapped", "uid", "files"):
            if not is_uint(getattr(self, label)):
                raise ValueError(f"{label} must be a non-negative integer")
        if self.profile is not None and not isinstance(self.profile, CoverageProfile):
            raise TypeError("profile must be a CoverageProfile or None")
        bindings = tuple(tuple(item) for item in self.bindings)
        for binding in bindings:
            if len(binding) != 2 or not is_valid_name(binding[0]) or not is_uint(binding[1]):
                raise ValueError(f"invalid binding {binding!r}")
        object.__setattr__(self, "bindings", bindings)
        object.__setattr__(self, "blocks", _check_blocks(self.blocks))
        object.__setattr__(self, "block_hits", _check_block_hits(self.block_hits))
        if self.block_hits and self.profile is None:
            raise ValueError("block hit counts need a coverage profile")

    def hits(self, start: int, end: int) -> int:
        """Hit count of the basic block ``[start, end)``.

        For a set combined from several files that is the number of files
        that reached the block, counted when the files were combined; a
        block whose extent changed since (reanalysis split or grew it) gets
        the profile's count instead: the most records (files) that cover any
        one byte or recorded address of it.  0 without a profile.
        """
        if self.profile is None:
            return 0
        return max(self.block_hits.get((start, end), 0), self.profile.hits(start, end))

    def renamed(self, name: str) -> CoverageSet:
        return dataclasses.replace(self, name=name)

    @property
    def source_name(self) -> str:
        """The file name of a file set's source (both separators understood), else the source."""
        return module_basename(self.source) if self.kind == KIND_FILE else self.source


@dataclass(frozen=True)
class HighlightState:
    """What Coverage Explorer highlighted, so that it can be removed again.

    ``blocks`` were painted with ``color`` (or, in the heat style, with the
    colour mixed towards red by ``mixes[block]``); ``instructions`` maps
    instruction addresses painted individually (the executed part of a
    partly covered block) to their function.  ``previous`` and
    ``instruction_previous`` hold the colour each one had before, when it had
    one.
    """

    set_name: str
    color: str
    blocks: frozenset[int]
    style: str = HIGHLIGHT_SOLID
    mixes: Mapping[int, int] = field(default_factory=dict)
    previous: Mapping[int, ColorSpec] = field(default_factory=dict)
    instructions: Mapping[int, int] = field(default_factory=dict)
    instruction_previous: Mapping[int, ColorSpec] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _check_text(self.set_name, "set name")
        _check_text(self.color, "color")
        if self.style not in HIGHLIGHT_STYLES:
            raise ValueError(f"invalid highlight style {self.style!r}")
        object.__setattr__(self, "blocks", _check_blocks(self.blocks))
        mixes = dict(self.mixes)
        if not all(block in self.blocks and is_uint(mix, 255) for block, mix in mixes.items()):
            raise ValueError("heat values must be 0..255 and belong to highlighted blocks")
        previous = {block: _check_spec(spec) for block, spec in dict(self.previous).items()}
        if not set(previous) <= self.blocks:
            raise ValueError("previous colours must belong to highlighted blocks")
        instructions = dict(self.instructions)
        if len(instructions) > MAX_SET_BLOCKS or not all(
            is_uint(address) and is_uint(function) for address, function in instructions.items()
        ):
            raise ValueError("invalid highlighted instructions")
        instruction_previous = {address: _check_spec(spec) for address, spec in dict(self.instruction_previous).items()}
        if not set(instruction_previous) <= set(instructions):
            raise ValueError("previous colours must belong to highlighted instructions")
        object.__setattr__(self, "mixes", mixes)
        object.__setattr__(self, "previous", previous)
        object.__setattr__(self, "instructions", instructions)
        object.__setattr__(self, "instruction_previous", instruction_previous)

    @property
    def painted(self) -> int:
        """Number of blocks and instructions painted."""
        return len(self.blocks) + len(self.instructions)

    def shifted(self, delta: int, dropped: list[int] | None = None) -> HighlightState:
        """The state moved by ``delta`` bytes; what would leave the 64-bit address space is dropped.

        ``dropped``, a one-element list, is increased by the number of blocks
        and instructions dropped.
        """

        def move(address: int) -> int | None:
            moved = address + delta
            return moved if 0 <= moved <= MAX_U64 else None

        blocks: dict[int, int] = {}
        for block in self.blocks:
            new = move(block)
            if new is not None:
                blocks[block] = new
        instructions: dict[int, tuple[int, int]] = {}
        for address, function in self.instructions.items():
            new, owner = move(address), move(function)
            if new is not None and owner is not None:
                instructions[address] = (new, owner)
        if dropped is not None:
            dropped[0] += len(self.blocks) - len(blocks) + len(self.instructions) - len(instructions)
        return HighlightState(
            self.set_name,
            self.color,
            frozenset(blocks.values()),
            self.style,
            {blocks[block]: mix for block, mix in self.mixes.items() if block in blocks},
            {blocks[block]: spec for block, spec in self.previous.items() if block in blocks},
            dict(instructions.values()),
            {instructions[old][0]: spec for old, spec in self.instruction_previous.items() if old in instructions},
        )


def encode_blocks(blocks: Iterable[int]) -> list[int]:
    """Sorted addresses as ``[first, delta1, delta2, ...]``."""
    ordered = sorted(set(blocks))
    if not ordered:
        return []
    return [ordered[0]] + [current - previous for previous, current in zip(ordered, ordered[1:], strict=False)]


def decode_blocks(encoded: object) -> frozenset[int]:
    """Inverse of :func:`encode_blocks`; raises :class:`ParseError` on invalid input."""
    return frozenset(_decode_sorted(encoded))


def _decode_sorted(encoded: object) -> list[int]:
    if not isinstance(encoded, list):
        raise ParseError("block list must be an array")
    if len(encoded) > MAX_SET_BLOCKS:
        raise LimitError(f"block list longer than {MAX_SET_BLOCKS} entries")
    result = []
    total = 0
    for index, value in enumerate(encoded):
        if not is_uint(value) or (index and value == 0):
            raise ParseError(f"invalid block list entry {value!r} at index {index}")
        total += value
        if total > MAX_U64:
            raise ParseError("block address exceeds 64 bits")
        result.append(total)
    return result


def _name_sequence(start: int = 0) -> Iterator[str]:
    """A..Z, AA..ZZ, AAA..: bijective base-26, from position ``start``."""
    position = start
    while True:
        number = position
        letters = []
        while True:
            number, digit = divmod(number, 26)
            letters.append(chr(ord("A") + digit))
            if number == 0:
                break
            number -= 1
        yield "".join(reversed(letters))
        position += 1


_AUTO_NAME = re.compile(r"[A-Z]{1,12}")


def name_sequence_index(name: str) -> int | None:
    """Position of ``name`` in the sequence A, B, ..., Z, AA, ... (``None`` for other names)."""
    if not isinstance(name, str) or _AUTO_NAME.fullmatch(name) is None:
        return None
    position = 0
    for character in name:
        position = position * 26 + (ord(character) - ord("A") + 1)
    return position - 1


_JSON_STRING_OR_BRACKET = re.compile(r'"[^"]*"?|[\[\]{}]')


def _json_depth_ok(text: str, limit: int) -> bool:
    """Whether arrays and objects in ``text`` nest at most ``limit`` deep (strings are skipped).

    Inside a JSON string every backslash starts a two-character escape, and
    ``str.replace`` drops the pairs left to right exactly as a tokenizer reads
    them: without ``\\\\`` and ``\\"`` pairs a string is one run of characters
    other than ``"``, which the pattern matches without stepping through
    every character in Python's regular expression engine.  Valid JSON gets
    the same verdict as from a full tokenizer; invalid JSON is refused by
    ``json.loads`` afterwards either way.
    """
    if "\\" in text:
        text = text.replace("\\\\", "").replace('\\"', "")
    depth = 0
    for match in _JSON_STRING_OR_BRACKET.finditer(text):
        token = match.group()
        if token == "[" or token == "{":
            depth += 1
            if depth > limit:
                return False
        elif token == "]" or token == "}":
            depth -= 1
    return True


def _encode_specs(specs: Mapping[int, ColorSpec]) -> list[list[int]]:
    return [[address, *spec] for address, spec in sorted(specs.items())]


def _decode_specs(value: object, what: str) -> dict[int, ColorSpec]:
    if not isinstance(value, list) or len(value) > MAX_SET_BLOCKS:
        raise ParseError(f"{what} must be an array")
    result: dict[int, ColorSpec] = {}
    for item in value:
        if not isinstance(item, list) or len(item) != COLOR_SPEC_LENGTH + 1 or not is_uint(item[0]):
            raise ParseError(f"invalid entry in {what}")
        result[item[0]] = tuple(item[1:])
    return result


def _expect_uint(value: object, what: str) -> int:
    if not is_uint(value):
        raise ParseError(f"{what} must be an unsigned 64-bit integer")
    return value  # type: ignore[return-value]


class CoverageRegistry:
    """The coverage sets of one binary, in insertion order.

    ``image_base`` is the image base the addresses belong to (written to the
    stored state).
    """

    def __init__(self, image_base: int = 0) -> None:
        if not is_uint(image_base):
            raise ValueError("image_base must be an unsigned 64-bit integer")
        self._sets: dict[str, CoverageSet] = {}
        self.highlight: HighlightState | None = None
        self.image_base = image_base
        self.analysis = ""
        """Fingerprint of the analysis the sets were last mapped onto (see :meth:`refresh`)."""
        self.rebase_dropped = 0
        """Stored addresses, ranges and hit counts :meth:`from_json` dropped because the rebase moved them out of
        the 64-bit address space."""
        self.evaluation_failures: dict[str, str] = {}
        """``name -> reason`` of the expression sets the last :meth:`refresh` or :meth:`evaluate` could not evaluate
        again; they kept their stored blocks."""
        self._next_uid = 1
        self._name_counter = 0

    def __len__(self) -> int:
        return len(self._sets)

    def __bool__(self) -> bool:
        return bool(self._sets)

    def __iter__(self) -> Iterator[CoverageSet]:
        return iter(list(self._sets.values()))

    def __contains__(self, name: object) -> bool:
        return name in self._sets

    def names(self) -> list[str]:
        return list(self._sets)

    def get(self, name: str) -> CoverageSet:
        coverage_set = self._sets.get(name)
        if coverage_set is None:
            raise UnknownSetError(f"no coverage set named {name!r}")
        return coverage_set

    def by_uid(self, uid: int) -> CoverageSet | None:
        for item in self._sets.values():
            if item.uid == uid:
                return item
        return None

    def next_name(self) -> str:
        """The next name of the sequence A, B, ..., Z, AA, AB, ...; names are never handed out twice."""
        for name in _name_sequence(self._name_counter):
            if name not in self._sets and not is_reserved_name(name):
                return name
        raise AssertionError("unreachable")  # pragma: no cover

    def next_uid(self) -> int:
        return self._next_uid

    def _fresh_uid(self) -> int:
        """A uid no set has and no expression refers to.

        Normally the next one in sequence, so a removed set's uid is never given
        out again.  Once the sequence reaches :data:`MAX_U64` (a stored state may
        carry any 64-bit value) the smallest uid that no set has and no binding
        names is used instead, so a stale binding never resolves to the new set.
        """
        if self._next_uid < MAX_U64 and self.by_uid(self._next_uid) is None:
            return self._next_uid
        taken = {item.uid for item in self._sets.values()}
        taken.update(uid for item in self._sets.values() for _, uid in item.bindings)
        return next(uid for uid in range(1, len(taken) + 2) if uid not in taken)

    def add(self, coverage_set: CoverageSet) -> CoverageSet:
        """Store ``coverage_set`` (it gets a fresh ``uid`` when it has none or a used one) and return it."""
        if not isinstance(coverage_set, CoverageSet):
            raise TypeError("expected a CoverageSet")
        if coverage_set.name in self._sets:
            raise ValueError(f"a coverage set named {coverage_set.name!r} already exists")
        if is_reserved_name(coverage_set.name):
            raise ValueError(f"{coverage_set.name!r} is a reserved word")
        if len(self._sets) >= MAX_SETS:
            raise ValueError(f"at most {MAX_SETS} coverage sets can be kept; remove some first")
        if coverage_set.uid == 0 or self.by_uid(coverage_set.uid) is not None:
            coverage_set = dataclasses.replace(coverage_set, uid=self._fresh_uid())
        # Capped so that the stored state always holds a value from_json accepts.
        self._next_uid = min(MAX_U64, max(self._next_uid, coverage_set.uid + 1))
        position = name_sequence_index(coverage_set.name)
        if position is not None:
            self._name_counter = max(self._name_counter, position + 1)
        self._sets[coverage_set.name] = coverage_set
        return coverage_set

    def copy(self) -> CoverageRegistry:
        """An independent registry with the same sets, highlight and name and id counters."""
        duplicate = CoverageRegistry(self.image_base)
        duplicate._sets = dict(self._sets)
        duplicate.highlight = self.highlight
        duplicate.analysis = self.analysis
        duplicate._next_uid = self._next_uid
        duplicate._name_counter = self._name_counter
        return duplicate

    def remove(self, name: str) -> CoverageSet:
        removed = self.get(name)
        del self._sets[name]
        return removed

    def dependents(self, name: str) -> list[str]:
        """Names of the expression sets computed from the set ``name``."""
        uid = self.get(name).uid
        return [item.name for item in self._sets.values() if any(bound == uid for _, bound in item.bindings)]

    def missing_operands(self, item: CoverageSet) -> list[str]:
        """Operands of the expression set ``item`` that were removed since it was computed."""
        return [written for written, uid in item.bindings if self.by_uid(uid) is None]

    def _display(self, item: CoverageSet) -> str:
        """The expression of ``item`` written with the current names of its operands."""
        names = {}
        for written, uid in item.bindings:
            operand = self.by_uid(uid)
            if operand is not None:
                names[written] = operand.name
        try:
            return algebra.format_expression(item.expression, names=names)
        except CoverageExplorerError:
            return item.source

    def rename(self, old: str, new: str) -> CoverageSet:
        current = self.get(old)
        if new == old:
            return current
        if not is_valid_name(new):
            raise ValueError(f"{new!r} is not a valid set name (use letters, digits and '_', at most 64)")
        if is_reserved_name(new):
            raise ValueError(f"{new!r} is a reserved word")
        if new in self._sets:
            raise ValueError(f"a coverage set named {new!r} already exists")
        renamed = current.renamed(new)
        self._sets = {
            (new if key == old else key): (renamed if key == old else value) for key, value in self._sets.items()
        }
        for key, item in list(self._sets.items()):
            if item.expression and any(uid == renamed.uid for _, uid in item.bindings):
                self._sets[key] = dataclasses.replace(item, source=_clip(self._display(item)))
        if self.highlight is not None and self.highlight.set_name == old:
            self.highlight = dataclasses.replace(self.highlight, set_name=new)
        return self._sets[new]

    def replace(self, item: CoverageSet) -> None:
        """Store a changed version of the set with the same name."""
        self.get(item.name)
        self._sets[item.name] = item

    def mapping(self) -> dict[str, frozenset[int]]:
        """``name -> blocks`` for :func:`~.algebra.evaluate`."""
        return {name: coverage_set.blocks for name, coverage_set in self._sets.items()}

    def bindings_for(self, node: algebra.Node) -> tuple[tuple[str, int], ...]:
        """``(written name, set uid)`` of every set an expression refers to; unknown names raise."""
        known = self.names()
        bindings = []
        for written in algebra.names_in(node):
            bindings.append((written, self._sets[algebra.resolve_name(written, known)].uid))
        return tuple(bindings)

    def refresh(self, index: ViewIndex, cancelled: Callable[[], bool] | None = None) -> bool:
        """Map every set again onto the analysis in ``index``; returns whether anything changed.

        File sets with a profile get the blocks their coverage overlaps now;
        expression sets whose operands all still exist are evaluated again.
        Other sets keep their blocks.  Nothing is done when the analysis is the
        one the sets were last mapped onto (:attr:`analysis`), so the cost is
        only paid after the analysis changed.  ``cancelled`` is polled while
        expression sets are evaluated; a cancelled refresh changes nothing.
        """
        fingerprint = index.fingerprint()
        if fingerprint == self.analysis:
            return False
        mapped = self._map(index, cancelled)
        self.analysis = fingerprint
        for item in list(self._sets.values()):
            blocks = mapped[item.uid]
            unmapped = len(index.outside(item.profile)) if item.profile is not None else item.unmapped
            if blocks != item.blocks or unmapped != item.unmapped:
                self._sets[item.name] = dataclasses.replace(item, blocks=blocks, unmapped=unmapped)
        return True

    def _map(self, index: ViewIndex, cancelled: Callable[[], bool] | None = None) -> dict[int, frozenset[int]]:
        """``uid -> blocks`` of every set mapped onto ``index`` (see :meth:`refresh`), in insertion order."""
        current: dict[int, frozenset[int]] = {}
        universe: frozenset[int] | None = None
        failures: dict[str, str] = {}
        for item in self._sets.values():
            blocks = item.blocks
            if item.profile is not None:
                blocks = frozenset(index.covered_by_profile(item.profile))
            elif item.expression and item.bindings and all(uid in current for _, uid in item.bindings):
                if universe is None:
                    universe = index.universe()
                operands = {written: current[uid] for written, uid in item.bindings}
                try:
                    blocks = frozenset(
                        algebra.evaluate(
                            item.expression, operands, universe=universe, touched=index.touched, cancelled=cancelled
                        )
                    )
                except OperationCancelled:
                    raise
                except CoverageExplorerError as exc:
                    blocks = item.blocks
                    failures[item.name] = str(exc)
            current[item.uid] = blocks
        self.evaluation_failures = failures
        return current

    def evaluate(self, index: ViewIndex, cancelled: Callable[[], bool] | None = None) -> dict[str, frozenset[int]]:
        """``name -> blocks`` the sets would have after :meth:`refresh` with ``index``, without changing them.

        ``index`` may hold only part of the analysis, such as the functions
        around one address.  The membership of a block of ``index`` is then
        exactly what a refresh with the whole analysis gives, provided
        ``index`` also holds, :meth:`touched_depth` times over, every function
        that shares a block with the functions already in it.  Sets that a
        refresh leaves alone keep their stored blocks.
        """
        mapped = self._map(index, cancelled)
        return {item.name: mapped[item.uid] for item in self._sets.values()}

    def touched_depth(self) -> int:
        """How deeply ``TOUCHED(...)`` nests in the expression sets, counting through their operand sets.

        This is how far the functions sharing blocks must be followed to
        evaluate a set on part of the analysis (see :meth:`evaluate`).
        """
        depths: dict[int, int] = {}
        for item in self._sets.values():
            depth = 0
            if item.expression:
                try:
                    depth = algebra.touched_depth(item.expression)
                except CoverageExplorerError:
                    depth = 0
                depth += max((depths.get(uid, 0) for _, uid in item.bindings), default=0)
            depths[item.uid] = depth
        return max(depths.values(), default=0)

    def summaries(self) -> list[dict[str, Any]]:
        """Small per-set descriptions for choice dialogs (no block lists)."""
        summaries = []
        for item in self._sets.values():
            operands = [operand.name for _, uid in item.bindings if (operand := self.by_uid(uid)) is not None]
            summaries.append(
                {
                    "name": item.name,
                    "kind": item.kind,
                    "blocks": len(item.blocks),
                    "source": item.source,
                    "operands": operands,
                }
            )
        return summaries

    # -- persistence

    def to_json(self) -> str:
        sets = []
        for item in self._sets.values():
            entry: dict[str, Any] = {
                "uid": item.uid,
                "name": item.name,
                "kind": item.kind,
                "source": item.source,
                "source_format": item.source_format,
                "module": item.module,
                "records": item.records,
                "unmapped": item.unmapped,
                "files": item.files,
                "blocks": encode_blocks(item.blocks),
            }
            if item.profile is not None:
                entry["profile"] = item.profile.encode()
            if item.block_hits:
                entry["block_hits"] = _encode_block_hits(item.block_hits)
            if item.expression:
                entry["expression"] = item.expression
                entry["bindings"] = [[written, uid] for written, uid in item.bindings]
            sets.append(entry)
        document: dict[str, Any] = {
            "format": STATE_FORMAT,
            "version": STATE_VERSION,
            "image_base": self.image_base,
            "analysis": self.analysis,
            "next_uid": self._next_uid,
            "name_counter": self._name_counter,
            "sets": sets,
            "highlight": None if self.highlight is None else _encode_highlight(self.highlight),
        }
        text = json.dumps(document, separators=(",", ":"), sort_keys=True, ensure_ascii=True)
        if len(text) > MAX_STATE_SIZE:
            # from_json would refuse it, so never produce state that cannot be read back.
            raise LimitError(f"the coverage sets need {len(text)} characters; the limit is {MAX_STATE_SIZE}")
        return text

    @classmethod
    def from_json(cls, text: str, image_base: int | None = None) -> CoverageRegistry:
        """Rebuild a registry from :meth:`to_json` output; raises :class:`ParseError`.

        When ``image_base`` (the view's current image base) differs from the
        stored one, every address is moved by the difference.  Version 1
        documents (absolute addresses without a base) are taken to belong to
        ``image_base``.
        """
        if not isinstance(text, str):
            raise ParseError("stored state must be a string")
        if len(text) > MAX_STATE_SIZE:
            raise LimitError(f"stored state is larger than {MAX_STATE_SIZE} characters")
        if not _json_depth_ok(text, MAX_JSON_DEPTH):
            raise ParseError("stored state is nested too deeply")
        try:
            document = json.loads(text)
        except (ValueError, RecursionError) as exc:
            raise ParseError(f"stored state is not valid JSON: {exc}") from None
        if not isinstance(document, dict):
            raise ParseError("stored state must be a JSON object")
        if document.get("format") != STATE_FORMAT:
            raise ParseError("stored state has an unknown format")
        version = document.get("version")
        if isinstance(version, int) and not isinstance(version, bool) and version > STATE_VERSION:
            # Not corrupt: written by a newer release.  The caller must keep it, not quarantine it.
            raise NewerStateError(f"stored state version {version} is newer than {STATE_VERSION}")
        if isinstance(version, bool) or version not in (1, STATE_VERSION):
            raise ParseError(f"unsupported stored state version {version!r}")
        current = image_base if is_uint(image_base) else None
        if version == 1:
            stored_base = current if current is not None else 0
        else:
            stored_base = _expect_uint(document.get("image_base"), "image_base")
        target_base = current if current is not None else stored_base
        delta = target_base - stored_base
        sets = document.get("sets")
        if not isinstance(sets, list):
            raise ParseError("stored state lacks the list of sets")
        if len(sets) > MAX_SETS:
            raise LimitError(f"stored state holds more than {MAX_SETS} sets")
        registry = cls(target_base)
        dropped = [0]
        if version == STATE_VERSION:
            registry._next_uid = max(1, _expect_uint(document.get("next_uid", 1), "next_uid"))
            registry._name_counter = _expect_uint(document.get("name_counter", 0), "name_counter")
            analysis = document.get("analysis", "")
            if not isinstance(analysis, str) or len(analysis) > 128:
                raise ParseError("invalid analysis fingerprint")
            # Moved addresses were mapped onto another analysis: map them again.
            registry.analysis = analysis if delta == 0 else ""
        for index, item in enumerate(sets):
            if not isinstance(item, dict):
                raise ParseError(f"set {index} must be a JSON object")
            try:
                coverage_set = _decode_set(item, index, version, delta, dropped)
                if version == STATE_VERSION and (
                    coverage_set.uid == 0 or registry.by_uid(coverage_set.uid) is not None
                ):
                    # add() would give it a fresh uid, and stored bindings would then name another set.
                    raise ParseError(f"set {index} has a missing, zero or duplicate uid {coverage_set.uid!r}")
                registry.add(coverage_set)
            except ParseError:
                raise
            except (ValueError, TypeError) as exc:
                raise ParseError(f"invalid set {index}: {exc}") from None
        highlight = document.get("highlight")
        if highlight is not None:
            if not isinstance(highlight, dict):
                raise ParseError("highlight must be a JSON object or null")
            try:
                state = _decode_highlight(highlight)
            except ParseError:
                raise
            except (ValueError, TypeError) as exc:
                raise ParseError(f"invalid highlight: {exc}") from None
            registry.highlight = state.shifted(delta, dropped) if delta else state
        registry.rebase_dropped = dropped[0]
        return registry


def _clip(text: str) -> str:
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 3] + "..."


def _shift_blocks(blocks: frozenset[int], delta: int, dropped: list[int] | None = None) -> frozenset[int]:
    if not delta:
        return blocks
    moved = frozenset(block + delta for block in blocks if 0 <= block + delta <= MAX_U64)
    if dropped is not None:
        dropped[0] += len(blocks) - len(moved)
    return moved


def _encode_block_hits(hits: Mapping[tuple[int, int], int]) -> list[int]:
    """``[start gap, length, count, ...]`` in block order, delta-encoded like the block lists."""
    encoded: list[int] = []
    previous = 0
    for (start, end), count in sorted(hits.items()):
        encoded += [start - previous, end - start, count]
        previous = start
    return encoded


def _decode_block_hits(value: object, delta: int, dropped: list[int] | None = None) -> dict[tuple[int, int], int]:
    if not isinstance(value, list):
        raise ParseError("block hit counts must be an array")
    if len(value) > 3 * MAX_SET_BLOCKS:
        raise LimitError(f"more than {MAX_SET_BLOCKS} block hit counts")
    if len(value) % 3 or not all(is_uint(number) for number in value):
        raise ParseError("block hit counts must be groups of three unsigned integers")
    hits: dict[tuple[int, int], int] = {}
    start = 0
    for position in range(0, len(value), 3):
        gap, length, count = value[position : position + 3]
        start += gap
        if (position and gap == 0) or count < 1 or start > MAX_U64 or start + length > MAX_U64 + 1:
            raise ParseError(f"invalid block hit count at index {position}")
        moved = start + delta
        if 0 <= moved and moved + length <= MAX_U64 + 1:
            hits[(moved, moved + length)] = count
        elif dropped is not None:
            dropped[0] += 1
    return hits


def _decode_set(
    item: dict[str, Any], index: int, version: int, delta: int, dropped: list[int] | None = None
) -> CoverageSet:
    profile = None
    if "profile" in item:
        profile = CoverageProfile.decode(item["profile"]).shifted(delta, dropped)
    expression = item.get("expression", "")
    bindings_value = item.get("bindings", [])
    if not isinstance(bindings_value, list) or len(bindings_value) > MAX_SETS:
        raise ParseError(f"set {index} has invalid bindings")
    bindings = []
    for binding in bindings_value:
        if not isinstance(binding, list) or len(binding) != 2:
            raise ParseError(f"set {index} has invalid bindings")
        bindings.append((binding[0], binding[1]))
    if expression:
        if not isinstance(expression, str):
            raise ParseError(f"set {index} has an invalid expression")
        algebra.parse(expression)  # an ExpressionError is a ParseError
    return CoverageSet(
        name=item.get("name"),  # type: ignore[arg-type]
        blocks=_shift_blocks(decode_blocks(item.get("blocks")), delta, dropped),
        kind=item.get("kind"),  # type: ignore[arg-type]
        source=item.get("source", ""),
        source_format=item.get("source_format", ""),
        module=item.get("module", ""),
        records=item.get("records", 0),
        unmapped=item.get("unmapped", 0),
        uid=item.get("uid", 0) if version == STATE_VERSION else 0,
        profile=profile,
        files=item.get("files", 0),
        expression=expression,
        bindings=tuple(bindings),
        block_hits=_decode_block_hits(item.get("block_hits", []), delta, dropped),
    )


def _encode_highlight(state: HighlightState) -> dict[str, Any]:
    ordered = sorted(state.blocks)
    instructions = sorted(state.instructions)
    return {
        "set": state.set_name,
        "color": state.color,
        "style": state.style,
        "blocks": encode_blocks(ordered),
        "heat": [state.mixes.get(block, 0) for block in ordered] if state.mixes else [],
        "previous": _encode_specs(state.previous),
        "instructions": encode_blocks(instructions),
        "functions": [state.instructions[address] for address in instructions],
        "instruction_previous": _encode_specs(state.instruction_previous),
    }


def _decode_highlight(document: dict[str, Any]) -> HighlightState:
    blocks = _decode_sorted(document.get("blocks"))
    heat = document.get("heat", [])
    if not isinstance(heat, list) or (heat and len(heat) != len(blocks)):
        raise ParseError("highlight heat values do not match the blocks")
    instructions = _decode_sorted(document.get("instructions", []))
    functions = document.get("functions", [])
    if not isinstance(functions, list) or len(functions) != len(instructions):
        raise ParseError("highlighted instructions lack their functions")
    return HighlightState(
        document.get("set"),  # type: ignore[arg-type]
        document.get("color"),  # type: ignore[arg-type]
        frozenset(blocks),
        document.get("style", HIGHLIGHT_SOLID),
        {block: mix for block, mix in zip(blocks, heat, strict=True) if mix != 0} if heat else {},
        _decode_specs(document.get("previous", []), "previous colours"),
        dict(zip(instructions, functions, strict=True)),
        _decode_specs(document.get("instruction_previous", []), "previous instruction colours"),
    )


def make_set(
    registry: CoverageRegistry,
    blocks: AbstractSet[int],
    *,
    kind: str,
    source: str = "",
    source_format: str = "",
    module: str = "",
    records: int = 0,
    unmapped: int = 0,
    profile: CoverageProfile | None = None,
    files: int = 0,
    expression: str = "",
    bindings: tuple[tuple[str, int], ...] = (),
    block_hits: Mapping[tuple[int, int], int] | None = None,
) -> CoverageSet:
    """A new set named with :meth:`CoverageRegistry.next_name` (not yet added)."""
    return CoverageSet(
        registry.next_name(),
        frozenset(blocks),
        kind,
        _clip(source),
        source_format,
        module[:MAX_TEXT],
        records,
        unmapped,
        registry.next_uid(),
        profile,
        files,
        expression,
        bindings,
        dict(block_hits or {}),
    )
