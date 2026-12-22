"""Plain data model shared by the parsers, the matcher, the index and the exporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import NamedTuple

__all__ = [
    "FORMATS",
    "FORMAT_ADDRESS_LIST",
    "FORMAT_DRCOV",
    "FORMAT_MODULE_OFFSET",
    "MAX_U32",
    "MAX_U64",
    "Block",
    "CoverageData",
    "FrontierEntry",
    "FuncCoverage",
    "FunctionRow",
    "Module",
    "RowDetail",
    "is_uint",
    "module_basename",
]

MAX_U32 = (1 << 32) - 1
MAX_U64 = (1 << 64) - 1

FORMAT_DRCOV = "drcov"
FORMAT_MODULE_OFFSET = "module+offset"
FORMAT_ADDRESS_LIST = "address-list"
FORMATS = (FORMAT_DRCOV, FORMAT_MODULE_OFFSET, FORMAT_ADDRESS_LIST)


def is_uint(value: object, limit: int = MAX_U64) -> bool:
    """True for a non-negative ``int`` (not ``bool``) no larger than ``limit``."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= limit


def module_basename(path: str) -> str:
    """File-name part of ``path``, accepting both ``/`` and ``\\`` separators."""
    if not isinstance(path, str):
        raise TypeError(f"path must be a str, got {type(path).__name__}")
    return path.strip().replace("\\", "/").rsplit("/", 1)[-1].strip()


class Block(NamedTuple):
    """One coverage record: ``size`` bytes at ``offset`` from its module's base.

    ``size`` is 0 when the source format records only addresses (module+offset
    text and address lists); such a record covers at least the byte at
    ``offset``.
    """

    module_id: int
    offset: int
    size: int = 0


@dataclass(frozen=True)
class Module:
    """A module (executable or library) described by a coverage file or a view.

    ``base`` is the address the module was loaded at (0 when unknown) and
    ``size`` its extent in bytes (0 when unknown).  ``entry``, ``checksum`` and
    ``timestamp`` are informational drcov fields.
    """

    id: int
    name: str
    base: int
    size: int
    path: str = ""
    entry: int = 0
    checksum: int = 0
    timestamp: int = 0

    def __post_init__(self) -> None:
        for label in ("id", "base", "size", "entry", "checksum", "timestamp"):
            if not is_uint(getattr(self, label)):
                raise ValueError(f"module {label} must be an unsigned 64-bit integer, got {getattr(self, label)!r}")
        if not isinstance(self.name, str) or not isinstance(self.path, str):
            raise TypeError("module name and path must be strings")
        if self.base + self.size > MAX_U64 + 1:
            raise ValueError("module extends past the end of the 64-bit address space")

    @property
    def end(self) -> int:
        """Exclusive end address (``base + size``)."""
        return self.base + self.size


@dataclass
class CoverageData:
    """Parsed coverage: modules plus records whose offsets are module-relative.

    ``version``, ``flavor`` and ``module_table_version`` describe a drcov
    source and are 0 or empty for the text formats.  ``warnings`` lists
    recoverable problems found while parsing.
    """

    modules: list[Module] = field(default_factory=list)
    blocks: list[Block] = field(default_factory=list)
    source_format: str = FORMAT_DRCOV
    version: int = 0
    flavor: str = ""
    module_table_version: int = 0
    warnings: list[str] = field(default_factory=list)

    def module_by_id(self, module_id: int) -> Module | None:
        for module in self.modules:
            if module.id == module_id:
                return module
        return None

    def block_counts(self) -> dict[int, int]:
        """Number of records per module id (modules without records map to 0)."""
        counts = {module.id: 0 for module in self.modules}
        for block in self.blocks:
            counts[block.module_id] = counts.get(block.module_id, 0) + 1
        return counts

    def blocks_for(self, module_id: int) -> list[Block]:
        return [block for block in self.blocks if block.module_id == module_id]

    def describe(self) -> str:
        """Short human-readable description of the source format."""
        if self.source_format == FORMAT_DRCOV:
            text = f"drcov version {self.version}, module table version {self.module_table_version}"
            return f"{text}, flavor {self.flavor!r}" if self.flavor else text
        return self.source_format


@dataclass(frozen=True)
class FuncCoverage:
    """Block coverage of one function (or any group of blocks).

    ``pct`` is the covered percentage in the range 0..100 (0 when the group has
    no blocks).
    """

    total_blocks: int
    covered_blocks: int
    pct: float

    def __post_init__(self) -> None:
        if not is_uint(self.total_blocks) or not is_uint(self.covered_blocks):
            raise ValueError("block counts must be non-negative integers")
        if self.covered_blocks > self.total_blocks:
            raise ValueError("covered_blocks cannot exceed total_blocks")
        if not isinstance(self.pct, float) or not 0.0 <= self.pct <= 100.0:
            raise ValueError("pct must be a float between 0 and 100")

    @classmethod
    def from_counts(cls, total_blocks: int, covered_blocks: int) -> FuncCoverage:
        if not is_uint(total_blocks) or not is_uint(covered_blocks) or covered_blocks > total_blocks:
            raise ValueError("invalid block counts")
        pct = 100.0 * covered_blocks / total_blocks if total_blocks else 0.0
        return cls(total_blocks, covered_blocks, pct)

    @property
    def uncovered_blocks(self) -> int:
        return self.total_blocks - self.covered_blocks


def _optional_count(value: object) -> bool:
    return value is None or is_uint(value)


@dataclass(frozen=True)
class RowDetail:
    """Byte, instruction and hit detail of a report row.

    ``instructions_total`` and ``instructions_covered`` are ``None`` when the
    instructions were not counted; ``hits`` is the largest hit count of a
    block (``None`` when the set has no hit counts) and ``partial_blocks``
    the number of covered blocks of which only some instructions ran.
    """

    bytes_total: int = 0
    bytes_covered: int = 0
    instructions_total: int | None = None
    instructions_covered: int | None = None
    partial_blocks: int = 0
    hits: int | None = None

    def __post_init__(self) -> None:
        if not is_uint(self.bytes_total) or not is_uint(self.bytes_covered) or not is_uint(self.partial_blocks):
            raise ValueError("byte and block counts must be non-negative integers")
        if self.bytes_covered > self.bytes_total:
            raise ValueError("bytes_covered cannot exceed bytes_total")
        for label in ("instructions_total", "instructions_covered", "hits"):
            if not _optional_count(getattr(self, label)):
                raise ValueError(f"{label} must be a non-negative integer or None")
        total, covered = self.instructions_total, self.instructions_covered
        if (total is None) != (covered is None) or (total is not None and covered is not None and covered > total):
            raise ValueError("instructions_covered must be given with, and not exceed, instructions_total")


@dataclass(frozen=True)
class FunctionRow:
    """One row of a coverage report; ``detail`` is optional."""

    address: int
    name: str
    coverage: FuncCoverage
    detail: RowDetail | None = None


@dataclass(frozen=True)
class FrontierEntry:
    """A covered block with at least one uncovered successor.

    ``reachable`` holds, for each uncovered successor, how many uncovered
    blocks of the function can be reached through it, and ``behind`` how many
    are reachable through any of them (empty and ``None`` when not computed).
    ``branch`` is the address of the block's last instruction (the branch),
    when known.  ``unestimated`` is true when the reach estimate was asked
    for but its visit budget ran out before this block was estimated.
    """

    block: int
    function: int
    function_name: str
    uncovered_successors: tuple[int, ...]
    reachable: tuple[int, ...] = ()
    behind: int | None = None
    branch: int | None = None
    unestimated: bool = False
