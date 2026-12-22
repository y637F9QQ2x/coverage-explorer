"""Match coverage modules to the binary under analysis and rebase their records.

Matching is deterministic and runs in four stages:

1. **pe-header** - a coverage module whose PE ``TimeDateStamp`` (and
   ``CheckSum``) equal the binary's is the same build, whatever its name.
2. **name** - case-insensitive comparison of file names (the directory part
   of a path is ignored, ``/`` and ``\\`` are both separators).  Several
   coverage modules may match one binary module (a library loaded twice).
   When several binary modules share the name, the one with the same size is
   preferred, then the lowest id.
3. **stem** - the same comparison without the extension, only for binary
   modules that no coverage module matched in the stages before, and only when
   one of the two names has no extension or both extensions are equivalent
   (``target.exe`` matches ``target``, ``libfoo.so.1`` matches ``libfoo.so``,
   but ``chrome.dll`` never matches ``chrome.exe``).
4. **size** - for the modules still unmatched, equal non-zero sizes (rounded
   up to whole pages), only when the size identifies exactly one coverage
   module and one binary module.

A candidate is rejected outright (and reported in the warnings) when both
sizes are known and differ by more than :data:`SIZE_SLACK` after rounding to
pages, or when both modules carry a PE timestamp or checksum and they differ:
such a module is another build, and its offsets would land on the wrong code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Mapping, Sequence

from .models import MAX_U32, MAX_U64, Block, Module, is_uint, module_basename

__all__ = [
    "MATCH_IDENTITY",
    "MATCH_NAME",
    "MATCH_SIZE",
    "MATCH_STEM",
    "PAGE_SIZE",
    "SIZE_SLACK",
    "MatchResult",
    "align_up",
    "compatible_sizes",
    "match_modules",
    "match_modules_detailed",
    "normalize_name",
    "rebase",
    "rebase_intervals",
    "split_name",
    "split_range",
]

MATCH_IDENTITY = "pe-header"
MATCH_NAME = "name"
MATCH_STEM = "stem"
MATCH_SIZE = "size"

PAGE_SIZE = 0x1000
SIZE_SLACK = 0x10000  # 64 KiB: the largest page or section alignment a loader commonly rounds a module to

_SHARED_OBJECT = re.compile(r"(.+?)\.so(?:\.[0-9]+)*")
_EXECUTABLE_EXTENSIONS = frozenset({"exe", "elf", "out", "bin"})


@dataclass(frozen=True)
class MatchResult:
    """Outcome of :func:`match_modules_detailed`.

    ``mapping`` maps coverage module ids to binary module ids, ``reasons``
    records the stage that produced each match, ``unmatched`` lists the
    coverage module ids left over (sorted) and ``rejected`` maps coverage
    module ids whose name matched but that were refused to the reason.
    """

    mapping: dict[int, int]
    reasons: dict[int, str]
    unmatched: tuple[int, ...]
    warnings: tuple[str, ...]
    rejected: dict[int, str] = field(default_factory=dict)


def normalize_name(name: str) -> str:
    """Case-folded file name of ``name`` (directories removed)."""
    return module_basename(name).casefold()


def split_name(normalized: str) -> tuple[str, str]:
    """``(stem, extension class)`` of a normalised file name.

    ``libc.so.6`` and ``libc.so`` both give ``("libc", "so")``; executable
    extensions (``.exe``, ``.elf``, ...) give the class ``"exe"``; a name
    without an extension (a leading dot does not start one) gives ``""``.
    """
    shared = _SHARED_OBJECT.fullmatch(normalized)
    if shared is not None and not normalized.startswith(".so"):
        return shared.group(1), "so"
    stem, dot, extension = normalized.rpartition(".")
    if not dot or not stem:
        return normalized, ""
    return stem, "exe" if extension in _EXECUTABLE_EXTENSIONS else extension


def _stems_compatible(first: tuple[str, str], second: tuple[str, str]) -> bool:
    if first[0] != second[0]:
        return False
    return not first[1] or not second[1] or first[1] == second[1]


def align_up(value: int, alignment: int = PAGE_SIZE) -> int:
    return -(-value // alignment) * alignment


def compatible_sizes(first: int, second: int) -> bool:
    """Whether two module sizes may describe the same image (unknown sizes are 0 and always fit)."""
    if not first or not second:
        return True
    return abs(align_up(first) - align_up(second)) <= SIZE_SLACK


def _same_size(first: int, second: int) -> bool:
    return bool(first) and bool(second) and align_up(first) == align_up(second)


def _identity_conflict(coverage: Module, binary: Module) -> str:
    """Why two modules cannot be the same build, judged by their PE headers ("" when they may be)."""
    if coverage.timestamp and binary.timestamp and coverage.timestamp != binary.timestamp:
        return f"PE timestamp {coverage.timestamp:#x} differs from the binary's {binary.timestamp:#x}"
    if coverage.checksum and binary.checksum and coverage.checksum != binary.checksum:
        return f"PE checksum {coverage.checksum:#x} differs from the binary's {binary.checksum:#x}"
    return ""


def _conflict(coverage: Module, binary: Module) -> str:
    identity = _identity_conflict(coverage, binary)
    if identity:
        return identity
    if not compatible_sizes(coverage.size, binary.size):
        return f"size {coverage.size:#x} differs from the binary's {binary.size:#x}"
    return ""


def _same_identity(coverage: Module, binary: Module) -> bool:
    return (
        bool(coverage.timestamp)
        and coverage.timestamp == binary.timestamp
        and coverage.checksum == binary.checksum
        and compatible_sizes(coverage.size, binary.size)
    )


def _key(module: Module) -> str:
    return normalize_name(module.name or module.path)


def _label(module: Module) -> str:
    return f"coverage module {module.id} ({module.name or module.path or 'unnamed'})"


def match_modules_detailed(
    cov_modules: Sequence[Module],
    binary_modules: Sequence[Module],
    *,
    by_stem: bool = True,
    by_size: bool = True,
    by_identity: bool = True,
) -> MatchResult:
    """Map coverage module ids to binary module ids (see the module docstring)."""
    binaries = sorted(binary_modules, key=lambda module: module.id)
    coverage = sorted(cov_modules, key=lambda module: module.id)
    mapping: dict[int, int] = {}
    reasons: dict[int, str] = {}
    rejected: dict[int, str] = {}
    warnings: list[str] = []

    def assign(module: Module, chosen: Module, reason: str) -> None:
        mapping[module.id] = chosen.id
        reasons[module.id] = reason
        if module.size and chosen.size and not _same_size(module.size, chosen.size):
            warnings.append(
                f"{_label(module)} has size {module.size:#x} but binary module {chosen.id} ({chosen.name}) has "
                f"size {chosen.size:#x}; the binaries may differ"
            )

    # 1. PE header identity
    if by_identity:
        for module in coverage:
            same = [binary for binary in binaries if _same_identity(module, binary)]
            if same:
                assign(module, same[0], MATCH_IDENTITY)

    # 2. file name
    by_name: dict[str, list[Module]] = {}
    for binary in binaries:
        key = _key(binary)
        if key:
            by_name.setdefault(key, []).append(binary)
    for module in coverage:
        key = _key(module)
        if module.id in mapping or not key or key not in by_name:
            continue
        named = by_name[key]
        candidates = [binary for binary in named if not _conflict(module, binary)]
        if not candidates:
            reason = _conflict(module, named[0])
            rejected[module.id] = reason
            warnings.append(
                f"{_label(module)} has the binary's name but its {reason}; it was not mapped "
                "(the coverage was probably recorded from another build)"
            )
            continue
        same_size = [binary for binary in candidates if module.size and binary.size == module.size]
        chosen = (same_size or candidates)[0]
        if len(same_size or candidates) > 1:
            warnings.append(
                f"{_label(module)} matches {len(candidates)} binary modules; using module {chosen.id}"
            )
        assign(module, chosen, MATCH_NAME)

    # 3. file name without the extension, for binary modules nothing matched yet
    if by_stem:
        used = set(mapping.values())
        for binary in binaries:
            key = _key(binary)
            if binary.id in used or not key:
                continue
            stem = split_name(key)
            groups: dict[str, list[Module]] = {}
            for module in coverage:
                module_key = _key(module)
                if (
                    module.id in mapping
                    or module.id in rejected
                    or not module_key
                    or not _stems_compatible(split_name(module_key), stem)
                    or _conflict(module, binary)
                ):
                    continue
                groups.setdefault(module_key, []).append(module)
            if len(groups) > 1:
                sized = {name: items for name, items in groups.items() if _same_size(items[0].size, binary.size)}
                if len(sized) == 1:
                    groups = sized
                else:
                    warnings.append(
                        f"binary module {binary.id} ({binary.name}) could be any of "
                        f"{', '.join(sorted(groups))}; none was mapped by name"
                    )
                    continue
            for items in groups.values():
                for module in items:
                    assign(module, binary, MATCH_STEM)

    # 4. size, for what is still unmatched on both sides
    if by_size:
        used = set(mapping.values())
        free_by_size: dict[int, list[Module]] = {}
        for binary in binaries:
            if binary.id not in used and binary.size:
                free_by_size.setdefault(align_up(binary.size), []).append(binary)
        pending_by_size: dict[int, list[Module]] = {}
        for module in coverage:
            if module.id not in mapping and module.id not in rejected and module.size:
                pending_by_size.setdefault(align_up(module.size), []).append(module)
        for size, modules in pending_by_size.items():
            candidates = free_by_size.get(size, [])
            if len(modules) == 1 and len(candidates) == 1 and not _identity_conflict(modules[0], candidates[0]):
                assign(modules[0], candidates[0], MATCH_SIZE)

    unmatched = tuple(sorted(module.id for module in coverage if module.id not in mapping))
    return MatchResult(
        dict(sorted(mapping.items())),
        dict(sorted(reasons.items())),
        unmatched,
        tuple(warnings),
        dict(sorted(rejected.items())),
    )


def match_modules(cov_modules: Sequence[Module], binary_modules: Sequence[Module]) -> dict[int, int]:
    """Map coverage module ids to binary module ids (see :func:`match_modules_detailed`)."""
    return match_modules_detailed(cov_modules, binary_modules).mapping


def _resolve(module_map: Mapping[int, int], base_addrs: Mapping[int, int]) -> dict[int, int]:
    bases: dict[int, int] = {}
    for cov_id, binary_id in module_map.items():
        if binary_id not in base_addrs:
            raise ValueError(f"no base address for binary module {binary_id!r}")
        base = base_addrs[binary_id]
        if not is_uint(base):
            raise ValueError(f"invalid base address {base!r} for binary module {binary_id!r}")
        bases[cov_id] = base
    return bases


def rebase(
    blocks: Iterable[Block],
    module_map: Mapping[int, int],
    base_addrs: Mapping[int, int],
    *,
    overflow: list[int] | None = None,
) -> list[int]:
    """Absolute start address of every record whose module is mapped.

    ``base_addrs`` maps binary module ids to their base address.  Records of
    unmapped modules, and records whose address would not fit in 64 bits, are
    left out; the order of the remaining records is kept.  ``overflow``, a
    one-element list, is increased by the number of records left out because
    their address would not fit in 64 bits.
    """
    bases = _resolve(module_map, base_addrs)
    addresses = []
    for module_id, offset, _ in blocks:
        base = bases.get(module_id)
        if base is None:
            continue
        if base + offset <= MAX_U64:
            addresses.append(base + offset)
        elif overflow is not None:
            overflow[0] += 1
    return addresses


def rebase_intervals(
    blocks: Iterable[Block],
    module_map: Mapping[int, int],
    base_addrs: Mapping[int, int],
    *,
    keep_unsized: bool = False,
    overflow: list[int] | None = None,
) -> list[tuple[int, int]]:
    """Like :func:`rebase` (``overflow`` included) but returns ``(start, end)`` with an exclusive end.

    A record of unknown size (0) covers the single byte at its address, or,
    with ``keep_unsized``, is returned as the empty interval ``(start, start)``.
    """
    bases = _resolve(module_map, base_addrs)
    intervals = []
    for module_id, offset, size in blocks:
        base = bases.get(module_id)
        if base is None:
            continue
        start = base + offset
        if start > MAX_U64:
            if overflow is not None:
                overflow[0] += 1
            continue
        if size == 0 and keep_unsized:
            intervals.append((start, start))
            continue
        end = min(start + max(size, 1), MAX_U64 + 1)
        intervals.append((start, end))
    return intervals


def split_range(start: int, end: int, base: int, module_id: int = 0, max_size: int = 0xFFFF) -> list[Block]:
    """Records of module ``module_id`` (loaded at ``base``) covering ``[start, end)``.

    Ranges longer than ``max_size`` are split so that every record fits the
    16-bit size field of drcov.  An empty range yields one record of size 0.
    """
    for label, value in (("start", start), ("end", end), ("base", base), ("module_id", module_id)):
        if not is_uint(value, MAX_U64 + 1 if label == "end" else MAX_U64):
            raise ValueError(f"invalid {label} {value!r}")
    if not is_uint(max_size, MAX_U32) or max_size < 1:
        raise ValueError(f"invalid max_size {max_size!r}")
    if start < base or end < start:
        raise ValueError(f"range [{start:#x}, {end:#x}) does not lie above the base {base:#x}")
    if end == start:
        return [Block(module_id, start - base, 0)]
    blocks = []
    position = start
    while position < end:
        size = min(max_size, end - position)
        blocks.append(Block(module_id, position - base, size))
        position += size
    return blocks
