"""Glue between Binary Ninja and the pure core.

This module and ``plugin.py`` are the only places that import
:mod:`binaryninja` (this one also imports ``binaryninjaui`` in the UI, to
learn when a file closes).  Views are used through a small duck-typed surface:
``start``, ``end``, ``image_base``, ``file``, ``functions`` (with ``start``,
``name`` and ``basic_blocks``), ``get_basic_blocks_at``,
``get_basic_blocks_starting_at``, ``get_instruction_length``, segments,
sections, metadata, comments and undo transactions.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import stat
import threading
import time
import weakref
from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Iterable, Iterator, Mapping, NamedTuple, Optional, Sequence

import binaryninja as bn

from .core.algebra import format_expression
from .core.errors import (
    CoverageExplorerError,
    LimitError,
    NewerStateError,
    OperationCancelled,
    ParseError,
    check_cancelled,
)
from .core.exporters import frontier_reach_note, markdown_escape, ranges_to_markdown, to_markdown
from .core.index import InstructionLister, ViewIndex
from .core.matching import PAGE_SIZE, MatchResult, align_up, match_modules_detailed, rebase_intervals, split_range
from .core.models import (
    FORMAT_ADDRESS_LIST,
    FORMAT_DRCOV,
    FORMAT_MODULE_OFFSET,
    MAX_U32,
    MAX_U64,
    Block,
    CoverageData,
    FrontierEntry,
    FunctionRow,
    Module,
    module_basename,
)
from .core.parsers import (
    DEFAULT_LIMITS,
    ParseLimits,
    parse_coverage,
    write_address_list,
    write_drcov,
    write_module_offset_text,
)
from .core.pe import PeHeader, parse_pe_header
from .core.profile import CoverageProfile, ProfileUnion
from .core.registry import (
    HIGHLIGHT_HEAT,
    HIGHLIGHT_SOLID,
    KIND_FILE,
    MAX_SETS,
    CoverageRegistry,
    CoverageSet,
    HighlightState,
    make_set,
)
from .core.slide import estimate_slide, inside_ratio, sample_addresses

__all__ = [
    "COUNT_KEY",
    "CORRUPT_KEY",
    "DEFAULT_COLOR",
    "EXPORT_FORMATS",
    "FRONTIER_KEY",
    "FRONTIER_MARKER",
    "HIGHLIGHT_COLORS",
    "HIGHLIGHT_KEY",
    "STATE_KEY",
    "MAX_LISTED_REASONS",
    "SUMMARY_KEY",
    "AdapterError",
    "AddressCoverage",
    "DirectoryResult",
    "ExportResult",
    "FileOutcome",
    "FrontierAnnotation",
    "HighlightResult",
    "LoadResult",
    "OperationCancelled",
    "UnanalysedCoverage",
    "add_loaded_set",
    "add_new_set",
    "analysis_busy",
    "annotate_frontier",
    "apply_highlight",
    "binary_module",
    "build_index",
    "clear_highlight",
    "coverage_at",
    "create_functions",
    "not_tried",
    "unanalysed_coverage",
    "describe_directory_load",
    "describe_load",
    "describe_set",
    "ensure_room",
    "export_set",
    "frontier_comment_count",
    "cached_index",
    "current_index",
    "release_session",
    "watch_view_closes",
    "frontier_entries",
    "function_blocks",
    "function_coverage",
    "function_name",
    "functions_at",
    "highlight_color",
    "highlighted_set",
    "image_base",
    "instruction_lister",
    "is_executable",
    "display_path",
    "limit_reasons",
    "list_directory",
    "load_coverage",
    "local_index",
    "load_directory",
    "load_registry",
    "open_state",
    "outside_ranges",
    "query_state",
    "ranges_markdown",
    "read_file",
    "remove_frontier_comments",
    "save_registry",
    "set_count",
    "set_metadata",
    "set_summaries",
    "sets_markdown",
    "stored_summaries",
    "show_report",
    "state_lock",
    "undo_group",
    "validate_highlight",
    "view_path",
    "wait_for_analysis",
    "write_file",
]

LOG_PREFIX = "[Coverage Explorer] "
STATE_KEY = "coverage_explorer.state"
COUNT_KEY = "coverage_explorer.set_count"
SUMMARY_KEY = "coverage_explorer.summary"
HIGHLIGHT_KEY = "coverage_explorer.highlighted"
FRONTIER_KEY = "coverage_explorer.frontier_comments"
CORRUPT_KEY = "coverage_explorer.state.corrupt"
FRONTIER_MARKER = "[coverage frontier"
HIGHLIGHT_COLORS = ("Green", "Blue", "Cyan", "Red", "Magenta", "Yellow", "Orange", "White", "Black")
DEFAULT_COLOR = "Green"
EXPORT_FORMATS = (FORMAT_DRCOV, FORMAT_MODULE_OFFSET, FORMAT_ADDRESS_LIST)
SYNTHETIC_SECTIONS = frozenset({".extern", ".synthetic_builtins", "extern", ".externs"})
MAX_DIRECTORY_FILES = 10000
MAX_CREATED_FUNCTIONS = 10000
MAX_LOCAL_FUNCTIONS = 512
"""Most functions read to answer a question about one address or function before the whole analysis is read."""
OUTSIDE_RATIO_WARNING = 0.5
_CORRUPT_COPY_LIMIT = 1 << 20
"""Most characters kept of a corrupt state that is not a string (its ``repr``); string states are kept in full."""
_CANCEL_CHECK_INTERVAL = 256
_HEADER_READ = (1 << 16) + 0x100
"""Bytes read for the PE header: every ``e_lfanew`` that :func:`parse_pe_header` accepts, plus the header itself."""
_MAX_SUMMARY_SIZE = MAX_SETS * (64 << 10)
"""Longest summary read on the UI thread; a valid one of :data:`MAX_SETS` sets is far smaller."""
_BUSY_STATES = ("DiscoveryState", "DisassembleState", "AnalyzeState", "ExtendedAnalyzeState")
_NO_SPEC = (0, 0, 0, 0, 0, 0, 0, 255)

# A lock lives while a task holds it (a ``with`` block keeps it referenced); then its entry goes away.
_LOCKS: weakref.WeakValueDictionary[int, threading.RLock] = weakref.WeakValueDictionary()
_LOCKS_GUARD = threading.Lock()

# Per session: (length, hash, image base) of the stored state last decoded or saved, and a private copy of it.
_REGISTRY_CACHE: dict[int, tuple[int, int, int, CoverageRegistry]] = {}
_REGISTRY_GUARD = threading.Lock()


class AdapterError(CoverageExplorerError):
    """The view or the file system does not allow the requested operation."""


# ----------------------------------------------------------------- logging


def log_info(message: str) -> None:
    bn.log_info(LOG_PREFIX + message)


def log_warn(message: str) -> None:
    bn.log_warn(LOG_PREFIX + message)


def log_error(message: str) -> None:
    bn.log_error(LOG_PREFIX + message)


def show_report(bv: Any, title: str, markdown: str) -> None:
    """Show ``markdown`` attached to ``bv`` (so its ``binaryninja://`` links navigate), else globally."""
    show = getattr(bv, "show_markdown_report", None)
    if callable(show):
        try:
            show(title, markdown, markdown)
            return
        except Exception as exc:  # a view that cannot show reports (headless, closed)
            log_warn(f"could not show the report in the view ({exc!r}); showing it globally")
    bn.show_markdown_report(title, markdown, markdown)


# ------------------------------------------------------------------- views


def highlight_color(name: str) -> Any:
    """The ``HighlightStandardColor`` for a color name such as ``"Green"``."""
    if name not in HIGHLIGHT_COLORS:
        name = DEFAULT_COLOR
    return getattr(bn.HighlightStandardColor, f"{name}HighlightColor")


def view_path(bv: Any) -> str:
    """Path of the analysed file (the original binary when a database is open)."""
    file = getattr(bv, "file", None)
    for attribute in ("original_filename", "filename"):
        try:
            value = getattr(file, attribute, "")
        except Exception:
            value = ""
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def view_name(bv: Any) -> str:
    """File name of the analysed binary; inside a project the project file's name, not its on-disk id."""
    try:
        project_file = getattr(getattr(bv, "file", None), "project_file", None)
        name = getattr(project_file, "name", None) if project_file is not None else None
    except Exception:
        name = None
    if isinstance(name, str) and name.strip():
        return module_basename(name)
    return module_basename(view_path(bv))


def image_base(bv: Any) -> int:
    """The view's image base (``bv.start`` for views without one)."""
    for attribute in ("image_base", "start"):
        try:
            value = getattr(bv, attribute)
        except Exception:
            continue
        if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_U64:
            return value
    return 0


def _pe_header(bv: Any, base: int) -> PeHeader | None:
    if getattr(bv, "view_type", "") != "PE":
        return None
    sources: list[tuple[Any, int]] = []
    try:
        parent = bv.parent_view
    except Exception:
        parent = None
    if parent is not None:
        sources.append((parent, int(getattr(parent, "start", 0) or 0)))
    sources.append((bv, base))
    for source, offset in sources:
        try:
            data = source.read(offset, _HEADER_READ)
            return parse_pe_header(data)
        except (ParseError, TypeError, ValueError):
            continue
        except Exception:
            continue
    return None


def _segment_is_synthetic(segment: Any, sections: list[Any]) -> bool:
    start, end = int(segment.start), int(segment.end)
    inside = [section for section in sections if int(section.start) < end and int(section.end) > start]
    return bool(inside) and all(str(section.name) in SYNTHETIC_SECTIONS for section in inside)


def image_extent(bv: Any, base: int) -> int:
    """Size of the loaded image: up to the end of the last segment that is not synthetic, page-aligned.

    Binary Ninja appends segments for imported symbols (``.extern``,
    ``.synthetic_builtins``) after the image; they are not part of the module a
    tracer saw.  Without segments the view's extent is used.
    """
    try:
        segments = list(bv.segments)
        sections = list(dict(bv.sections).values())
    except Exception:
        segments, sections = [], []
    ends = [int(segment.end) for segment in segments if not _segment_is_synthetic(segment, sections)]
    if ends:
        return max(0, align_up(max(ends) - base, PAGE_SIZE)) if max(ends) > base else 0
    try:
        return max(0, int(bv.end) - base)
    except Exception:
        return 0


def binary_module(bv: Any) -> Module:
    """The view as a :class:`Module` (id 0) at its image base, with its PE identity when it is a PE file."""
    path = view_path(bv)
    base = image_base(bv)
    header = _pe_header(bv, base)
    size = header.size_of_image if header is not None and header.size_of_image else image_extent(bv, base)
    size = min(size, MAX_U64 + 1 - base)
    return Module(
        0,
        view_name(bv),
        base,
        size,
        path,
        checksum=header.checksum if header is not None else 0,
        timestamp=header.timestamp if header is not None else 0,
    )


def analysis_busy(bv: Any) -> bool:
    """Whether Binary Ninja is still analysing ``bv``."""
    try:
        state = bv.analysis_progress.state
    except Exception:
        return False
    busy = {getattr(bn.AnalysisState, name, None) for name in _BUSY_STATES}
    return state in busy


ANALYSIS_POLL_SECONDS = 0.1  # how often a cancellable wait for the analysis looks at its state


def wait_for_analysis(bv: Any, cancelled: Callable[[], bool] | None = None) -> None:
    """Block until the analysis of ``bv`` is idle (call from a background task only).

    With ``cancelled`` the analysis is started without blocking and its state
    is polled, so the wait ends with :class:`OperationCancelled` as soon as
    ``cancelled`` returns true (``update_analysis_and_wait`` cannot be
    interrupted).  Without it, or when the view cannot start its analysis
    without waiting, ``update_analysis_and_wait`` is used.
    """
    start = getattr(bv, "update_analysis", None)
    if cancelled is not None and callable(start):
        start()
        while analysis_busy(bv):
            if cancelled():
                raise OperationCancelled("cancelled while waiting for the analysis")
            time.sleep(ANALYSIS_POLL_SECONDS)
        return
    wait = getattr(bv, "update_analysis_and_wait", None)
    if callable(wait):
        wait()


def function_name(function: Any) -> str:
    try:
        name = function.name
    except Exception:
        name = None
    if isinstance(name, str) and name:
        return name
    return f"sub_{int(function.start):x}"


def function_blocks(function: Any) -> list[tuple[int, int]]:
    blocks = []
    for block in function.basic_blocks:
        start = int(block.start)
        blocks.append((start, max(start, int(block.end))))
    return blocks


def _unresolved(block: Any) -> bool:
    try:
        return bool(block.has_undetermined_outgoing_edges)
    except Exception:
        return False


def _add_function(index: ViewIndex, function: Any) -> None:
    blocks = []
    edges = []
    unresolved = []
    for block in function.basic_blocks:
        start = int(block.start)
        blocks.append((start, max(start, int(block.end))))
        for edge in block.outgoing_edges:
            target = getattr(edge, "target", None)
            if target is not None:
                edges.append((start, int(target.start)))
        if _unresolved(block):
            unresolved.append(start)
    index.add_function(int(function.start), function_name(function), blocks, edges, unresolved=unresolved)


def build_index(bv: Any, cancelled: Callable[[], bool] | None = None) -> ViewIndex:
    """Snapshot the functions, basic blocks and edges of ``bv``."""
    index = ViewIndex()
    for count, function in enumerate(list(bv.functions)):
        if cancelled is not None and count % _CANCEL_CHECK_INTERVAL == 0 and cancelled():
            raise OperationCancelled("cancelled while reading the analysis")
        _add_function(index, function)
    return index


# ------------------------------------------------------------- index cache


def _watched_notifications() -> Any:
    flags = getattr(bn, "NotificationType", None)
    try:
        return flags.FunctionUpdates | flags.SymbolUpdates  # type: ignore[union-attr]
    except AttributeError:
        return None  # every notification: more events than needed, never fewer


class _AnalysisWatch(bn.BinaryDataNotification):  # type: ignore[misc]
    """Counts the changes to the functions (and their names) of one view.

    Binary Ninja calls it from its analysis threads while holding a global
    lock, so it only increments a counter.  The count only grows, so a
    changed value always means that the analysis changed.
    """

    def __init__(self) -> None:
        bn.BinaryDataNotification.__init__(self, _watched_notifications())
        self.changes = 0

    def _changed(self, *_: Any) -> None:
        self.changes += 1

    function_added = function_removed = function_updated = _changed
    symbol_added = symbol_removed = symbol_updated = _changed


def _view_key(bv: Any) -> tuple[int, int]:
    """The cache key of a view: its session and the hash of its core object.

    One session (file) holds several views (Raw, PE, ...), so the session
    alone is not enough.  A Binary Ninja view hashes (and compares) by the
    address of its core object, so every wrapper of one view has the same key.
    """
    try:
        identity = hash(bv)
    except Exception:  # a disposed wrapper
        identity = id(bv)
    return (_session_id(bv), identity)


def _same_view(owner: Any, bv: Any) -> bool:
    """Whether two wrappers stand for one core view (Binary Ninja's ``==`` compares the core objects)."""
    if owner is bv:
        return True
    try:
        return bool(owner == bv)
    except Exception:  # a disposed wrapper
        return False


class _Strong:
    """A strong reference with the call interface of :class:`weakref.ref`."""

    __slots__ = ("target",)

    def __init__(self, target: Any) -> None:
        self.target = target

    def __call__(self) -> Any:
        return self.target


@dataclass(eq=False)
class _CachedIndex:
    """The index of one view, valid while the change count of its watch is ``changes``.

    The watch is registered on one Python wrapper of the view, ``view()``.
    Binary Ninja unregisters it when that wrapper goes away, so the entry is
    trusted while that wrapper is alive, for it and for every other wrapper of
    the same core view (Binary Ninja delivers the notifications of the core
    view whichever wrapper registered them).  When the plugin learns about
    closed files (see :func:`watch_view_closes`) the wrapper is held strongly,
    because Binary Ninja makes a new wrapper for every command, and released
    when its file closes; otherwise it is held weakly.
    """

    view: Any  # weakref.ref or _Strong to the BinaryView wrapper that owns the watch
    watch: _AnalysisWatch
    index: Optional[ViewIndex] = None
    changes: int = -1
    base: int = 0
    finalizer: Any = None

    def serves(self, bv: Any) -> bool:
        """Whether the watch of this entry reports the changes of ``bv``."""
        owner = self.view()
        return owner is not None and _same_view(owner, bv)

    def valid_for(self, bv: Any) -> bool:
        return (
            self.index is not None
            and self.serves(bv)
            and self.watch.changes == self.changes
            and self.base == image_base(bv)
        )


_INDEX_CACHE: dict[tuple[int, int], _CachedIndex] = {}
_CACHE_GUARD = threading.Lock()
_CLOSE_WATCH: Any = None  # the UI notification that releases the views of closed files, once installed


def _forget(key: tuple[int, int], entry: _CachedIndex) -> None:
    # Runs when the view wrapper is garbage collected, possibly inside another cache operation: take no lock.
    entry.index = None
    if _INDEX_CACHE.get(key) is entry:
        _INDEX_CACHE.pop(key, None)


def _retire(entry: _CachedIndex) -> None:
    entry.index = None
    if entry.finalizer is not None:
        entry.finalizer.detach()
    view = entry.view()
    if view is not None:
        with contextlib.suppress(Exception):
            view.unregister_notification(entry.watch)
    if isinstance(entry.view, _Strong):
        entry.view.target = None


def release_session(session_id: Any) -> int:
    """Drop the cached indexes of one session and the view wrappers held for them; returns how many.

    The decoded coverage sets kept for the session (see :func:`load_registry`) are dropped too.
    """
    with _REGISTRY_GUARD:
        _REGISTRY_CACHE.pop(session_id, None)
    with _CACHE_GUARD:
        keys = [key for key in _INDEX_CACHE if key[0] == session_id]
        entries = [_INDEX_CACHE.pop(key) for key in keys]
    for entry in entries:
        _retire(entry)
    return len(entries)


def _release_closed_file(file_context: Any) -> None:
    try:
        session = file_context.getMetadata().session_id
    except Exception:
        return
    release_session(session)


def watch_view_closes() -> bool:
    """Learn from the Binary Ninja UI when a file closes, so that cached views can be held until then.

    Returns whether closes are reported (``False`` headless, where views are
    held weakly).  Installing twice does nothing more.
    """
    global _CLOSE_WATCH
    if _CLOSE_WATCH is not None:
        return True
    try:
        if not bn.core_ui_enabled():
            return False
        import binaryninjaui as ui  # only present in the UI; importing it headless raises

        class _CloseWatch(ui.UIContextNotification):  # type: ignore[misc,name-defined]
            def __init__(self) -> None:
                ui.UIContextNotification.__init__(self)

            def OnAfterCloseFile(self, context: Any, file: Any, frame: Any) -> None:  # noqa: N802 (Qt naming)
                with contextlib.suppress(Exception):
                    _release_closed_file(file)

        watch = _CloseWatch()
        ui.UIContext.registerNotification(watch)
    except Exception:
        return False
    _CLOSE_WATCH = watch
    return True


def _disposed(entry: _CachedIndex) -> bool:
    owner = entry.view()
    if owner is None:
        return False
    try:
        return getattr(owner, "handle", True) is None
    except Exception:  # Binary Ninja raises ReferenceError for a disposed view
        return True


def _prune_disposed() -> None:
    """Release held wrappers that were disposed (a ``with`` block left): their view is gone."""
    with _CACHE_GUARD:
        stale = [key for key, entry in _INDEX_CACHE.items() if isinstance(entry.view, _Strong) and _disposed(entry)]
        entries = [_INDEX_CACHE.pop(key) for key in stale]
    for entry in entries:
        _retire(entry)


def _cache_entry(bv: Any) -> _CachedIndex | None:
    """The cache entry of this view, watching it first if needed; ``None`` when it cannot be watched."""
    _prune_disposed()
    key = _view_key(bv)
    with _CACHE_GUARD:
        entry = _INDEX_CACHE.get(key)
    if entry is not None and entry.serves(bv):
        return entry
    register = getattr(bv, "register_notification", None)
    if not callable(register):
        return None
    strong = _CLOSE_WATCH is not None
    try:
        reference = _Strong(bv) if strong else weakref.ref(bv)
        watch = _AnalysisWatch()
        register(watch)
    except Exception:
        return None
    created = _CachedIndex(reference, watch)
    if not strong:
        created.finalizer = weakref.finalize(bv, _forget, key, created)
    with _CACHE_GUARD:
        old = _INDEX_CACHE.get(key)
        _INDEX_CACHE[key] = created
    if old is not None:
        _retire(old)
    return created


def cached_index(bv: Any) -> ViewIndex | None:
    """The index of ``bv`` read earlier, when no function or symbol of the view changed since; else ``None``."""
    with _CACHE_GUARD:
        entry = _INDEX_CACHE.get(_view_key(bv))
    return entry.index if entry is not None and entry.valid_for(bv) else None


def current_index(bv: Any, cancelled: Callable[[], bool] | None = None) -> ViewIndex:
    """The index of the current analysis of ``bv``: the cached one while it is valid, else read anew.

    Reading the analysis walks every function, block and edge, which takes a
    while on a large binary.  The result is kept per view until Binary Ninja
    reports a change to a function or symbol of the view, or the view is
    rebased.  In the UI it is kept from one command to the next (each gets a
    new Python wrapper of the view) until the file is closed; headless, while
    the wrapper first passed in is alive.  Views that cannot report changes
    are read every time.
    """
    entry = _cache_entry(bv)
    if entry is not None and entry.valid_for(bv) and entry.index is not None:
        return entry.index
    changes = entry.watch.changes if entry is not None else 0  # read first: changes during the walk count
    base = image_base(bv)
    index = build_index(bv, cancelled)
    if entry is not None:
        entry.index, entry.changes, entry.base = index, changes, base
    return index


def _owners(bv: Any, start: int) -> list[Any]:
    try:
        blocks = bv.get_basic_blocks_starting_at(start)
    except Exception:
        return []
    return [block.function for block in blocks or [] if getattr(block, "function", None) is not None]


def functions_at(bv: Any, address: int) -> list[Any]:
    """The functions with a basic block that contains ``address``."""
    try:
        blocks = bv.get_basic_blocks_at(address)
    except Exception:
        return []
    return [block.function for block in blocks or [] if getattr(block, "function", None) is not None]


def local_index(bv: Any, functions: Iterable[Any], depth: int) -> ViewIndex | None:
    """An index of ``functions`` and, ``depth`` times over, of every function that shares a block with them.

    That is the part of the analysis that decides which sets cover the blocks
    of ``functions`` (see :meth:`CoverageRegistry.evaluate`).  ``None`` when it
    would hold more than :data:`MAX_LOCAL_FUNCTIONS` functions.
    """
    index = ViewIndex()
    seen: set[int] = set()
    layer: list[Any] = []
    for function in functions:
        start = int(function.start)
        if start not in seen:
            seen.add(start)
            layer.append(function)
    for level in range(depth + 1):
        if len(seen) > MAX_LOCAL_FUNCTIONS:
            return None
        for function in layer:
            _add_function(index, function)
        if level == depth:
            break
        following: list[Any] = []
        for function in layer:
            info = index.function(int(function.start))
            for block_start, _ in info.blocks if info is not None else ():
                for owner in _owners(bv, block_start):
                    start = int(owner.start)
                    if start not in seen:
                        seen.add(start)
                        following.append(owner)
        layer = following
    return index


def instruction_lister(bv: Any) -> InstructionLister:
    """``(block start, block end) -> [(address, length), ...]`` of the instructions of a basic block, cached."""
    cache: dict[tuple[int, int], list[tuple[int, int]]] = {}

    def instructions(start: int, end: int) -> list[tuple[int, int]]:
        key = (start, end)
        if key in cache:
            return cache[key]
        arch = None
        try:
            blocks = bv.get_basic_blocks_starting_at(start)
            arch = getattr(blocks[0], "arch", None) if blocks else None
        except Exception:
            arch = None
        listed = []
        address = start
        while address < end:
            try:
                length = int(bv.get_instruction_length(address, arch))
            except Exception:
                length = 0
            if length <= 0:
                break
            listed.append((address, length))
            address += length
        cache[key] = listed
        return listed

    return instructions


# -------------------------------------------------------------------- files


_READ_CHUNK = 1 << 20


def read_file(path: str, max_size: int) -> bytes:
    """The contents of ``path``; files larger than ``max_size`` bytes are refused unread.

    The read is sized by the file's measured length (``read(n)`` allocates
    ``n`` bytes up front); a file that grows meanwhile is read on in chunks
    until the limit.
    """
    name = os.path.basename(path) or path
    try:
        size = os.path.getsize(path)
        if size > max_size:
            raise LimitError(f"{name} is {size} bytes; the limit is {max_size} bytes")
        with open(path, "rb") as handle:
            data = handle.read(size + 1)
            if len(data) > size:
                chunks = [data]
                total = len(data)
                while total <= max_size:
                    chunk = handle.read(min(_READ_CHUNK, max_size + 1 - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                data = b"".join(chunks)
    except LimitError:
        raise
    except OSError as exc:
        raise AdapterError(f"cannot read {display_path(path)}: {exc.strerror or exc}") from None
    except ValueError as exc:
        # A path the operating system cannot take: a lone surrogate that POSIX
        # cannot encode (UnicodeEncodeError) or an embedded NUL character.
        raise AdapterError(f"cannot read {display_path(path)}: {display_path(str(exc))}") from None
    if len(data) > max_size:
        raise LimitError(f"{name} is larger than the limit of {max_size} bytes")
    return data


def _new_file_mode(path: str) -> int | None:
    """Permissions of the file a write replaces; ``None`` when there is none.

    A new file is created with ``0o666``, which :func:`os.open` reduces by the
    umask, so the umask is never read (reading it means setting it, which
    would briefly change it for every thread of the process).
    """
    try:
        return stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        return None


_TEMPORARY_PREFIX = ".coverage-explorer-"
_TEMPORARY_SUFFIX = ".tmp"
_TEMPORARY_RANDOM_BYTES = 6
_TEMPORARY_ATTEMPTS = 16


class _OwnTemporary:
    """A temporary file that one :func:`write_file` call created next to its target.

    Only :func:`_create_own_temporary` makes these, right after
    ``os.open(..., O_CREAT | O_EXCL)`` succeeded under a fresh random name, so
    the file did not exist before and belongs to that call.  ``owned`` turns
    ``False`` once the file was renamed over the target (it is the user's
    file from then on) or removed.
    """

    __slots__ = ("owned", "path")

    def __init__(self, path: str) -> None:
        self.path = path
        self.owned = True


def _is_temporary_name(name: str) -> bool:
    """Whether ``name`` has the form of the names :func:`_create_own_temporary` gives its files."""
    middle = name[len(_TEMPORARY_PREFIX) : len(name) - len(_TEMPORARY_SUFFIX)]
    return (
        name.startswith(_TEMPORARY_PREFIX)
        and name.endswith(_TEMPORARY_SUFFIX)
        and len(middle) == 2 * _TEMPORARY_RANDOM_BYTES
        and all(character in "0123456789abcdef" for character in middle)
    )


def _create_own_temporary(directory: str, mode: int) -> tuple[_OwnTemporary, int]:
    """Create a new, empty temporary file in ``directory``: the file and an open descriptor of it."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    for _ in range(_TEMPORARY_ATTEMPTS):
        name = f"{_TEMPORARY_PREFIX}{os.urandom(_TEMPORARY_RANDOM_BYTES).hex()}{_TEMPORARY_SUFFIX}"
        path = os.path.join(directory, name)
        try:
            descriptor = os.open(path, flags, mode)
        except FileExistsError:
            continue  # somebody else's file: never touched
        return _OwnTemporary(path), descriptor
    raise FileExistsError(17, "no unused temporary file name")


def _remove_own_temporary(temporary: _OwnTemporary) -> bool:
    """Delete a temporary file that the calling :func:`write_file` created itself; whether it was deleted.

    THE ONLY FILE DELETION IN COVERAGE EXPLORER.  This is the single function
    allowed to call ``os.remove`` (``DELETE_ALLOWED`` in
    tests/test_engineering_rules.py).  It deletes nothing but an
    :class:`_OwnTemporary` that its call still owns (created with ``O_EXCL``
    and not yet renamed over the target) and whose name is one of
    :func:`_create_own_temporary`'s names, and it does so at most once.  A
    user's file, a path given as a string, or a temporary file somebody else
    created is never deleted.  Failures are ignored: a left-over temporary
    file is harmless.
    """
    if not isinstance(temporary, _OwnTemporary) or not temporary.owned:
        return False
    temporary.owned = False
    if not _is_temporary_name(os.path.basename(temporary.path)):
        return False
    try:
        os.remove(temporary.path)
    except OSError:
        return False
    return True


def write_file(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically (a temporary file is renamed over it).

    The result has the permissions of the file it replaces, or the usual
    permissions of a new file (``0o666`` less the umask).  When the write
    fails, the temporary file this call created is removed again (through
    :func:`_remove_own_temporary`, the only deletion); ``path`` keeps its
    old contents.
    """
    directory = os.path.dirname(os.path.abspath(path))
    mode = _new_file_mode(path)
    try:
        temporary, descriptor = _create_own_temporary(directory, 0o666 if mode is None else mode)
    except OSError as exc:
        raise AdapterError(f"cannot write {path}: {exc.strerror or exc}") from None
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        if mode is not None:
            with contextlib.suppress(OSError):
                os.chmod(temporary.path, mode)  # os.open applies the umask; keep the replaced file's mode exactly
        os.replace(temporary.path, path)
        temporary.owned = False  # it is the target now
    except OSError as exc:
        _remove_own_temporary(temporary)
        raise AdapterError(f"cannot write {path}: {exc.strerror or exc}") from None


def display_path(text: str) -> str:
    """``text`` (a path or a message naming one) with every lone surrogate replaced by U+FFFD.

    File names from :func:`os.listdir` can hold lone surrogates (bytes that are
    not UTF-8 on POSIX, unpaired UTF-16 on Windows) and Binary Ninja encodes
    every string strictly as UTF-8, so such text must never reach it as is.
    The replacement is not a path separator, so the file name part stays intact.
    """
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return "".join("\ufffd" if "\ud800" <= character <= "\udfff" else character for character in text)
    return text


def list_directory(directory: str) -> list[str]:
    """Regular, non-hidden, non-empty files directly in ``directory``, sorted by name."""
    try:
        names = sorted(os.listdir(directory))
    except OSError as exc:
        raise AdapterError(f"cannot read the directory {directory}: {exc.strerror or exc}") from None
    paths = []
    for name in names:
        if name.startswith("."):
            continue
        path = os.path.join(directory, name)
        try:
            if os.path.isfile(path) and os.path.getsize(path) > 0:
                paths.append(path)
        except OSError:
            continue
    return paths


# ------------------------------------------------------------ persistence


def _session_id(bv: Any) -> int:
    try:
        value = bv.file.session_id
    except Exception:
        value = None
    return value if isinstance(value, int) and not isinstance(value, bool) else id(bv)


def state_lock(bv: Any) -> threading.RLock:
    """Lock serialising read-modify-write cycles of one view's coverage sets.

    The same lock is returned while any caller still holds it; once nobody
    does, it is forgotten (a session does not keep a lock for good).
    """
    key = _session_id(bv)
    with _LOCKS_GUARD:
        lock = _LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _LOCKS[key] = lock
        return lock


def _quarantine(bv: Any, stored: Any, reason: str) -> None:
    try:
        if isinstance(stored, str):
            copy, truncated = stored, False  # it fitted in the metadata already, so it fits again
        else:
            text = repr(stored)
            copy, truncated = text[:_CORRUPT_COPY_LIMIT], len(text) > _CORRUPT_COPY_LIMIT
        bv.store_metadata(CORRUPT_KEY, copy)
        kept = f"{'a truncated' if truncated else 'a'} copy was kept in the metadata key '{CORRUPT_KEY}'"
    except Exception:
        kept = "no copy could be kept"
    with contextlib.suppress(Exception):
        bv.remove_metadata(STATE_KEY)
        bv.store_metadata(COUNT_KEY, 0)
        bv.store_metadata(SUMMARY_KEY, "[]")
        bv.store_metadata(HIGHLIGHT_KEY, "")
    log_error(f"the stored coverage sets could not be read ({reason}); {kept}; starting with no sets")


def _cached_registry(bv: Any, text: str, base: int) -> CoverageRegistry | None:
    """A copy of the sets last decoded from or saved as ``text`` at image base ``base`` in this session."""
    with _REGISTRY_GUARD:
        cached = _REGISTRY_CACHE.get(_session_id(bv))
    if cached is None or cached[0] != len(text) or cached[2] != base or cached[1] != hash(text):
        return None
    return cached[3].copy()  # the cached registry is never handed out, so it never changes


def _remember_registry(bv: Any, text: str, base: int, registry: CoverageRegistry) -> None:
    entry = (len(text), hash(text), base, registry.copy())
    with _REGISTRY_GUARD:
        _REGISTRY_CACHE[_session_id(bv)] = entry


def load_registry(bv: Any) -> CoverageRegistry:
    """The coverage sets stored in ``bv``'s metadata (empty when absent or corrupt).

    Addresses are moved to the view's current image base when the view was
    rebased since they were stored.  The stored state is decoded only when
    it changed since this session last decoded or saved it; otherwise a copy
    of that result is returned (changing it changes nothing stored).  State
    written by a newer version of Coverage Explorer, and stored metadata
    Binary Ninja cannot return at all, are refused with an
    :class:`AdapterError` and left as they are.
    """
    base = image_base(bv)
    try:
        stored = bv.query_metadata(STATE_KEY)
    except KeyError:
        return CoverageRegistry(base)
    except (TypeError, ValueError, RecursionError) as exc:  # undecodable metadata (UnicodeDecodeError is a ValueError)
        # Not quarantined (a value that cannot be read cannot be copied either) and not replaced: an empty
        # registry returned here would be saved over the stored sets by the next command.  Any other failure
        # (a closed or broken view) propagates as it is, so nothing is saved either.
        raise AdapterError(
            f"the stored coverage sets cannot be read from the database ({exc!r}). Nothing was changed; to start "
            f"over without them, remove the metadata key '{STATE_KEY}' (bv.remove_metadata('{STATE_KEY}'))."
        ) from None
    if not isinstance(stored, str):
        _quarantine(bv, stored, f"unexpected {type(stored).__name__} value")
        return CoverageRegistry(base)
    cached = _cached_registry(bv, stored, base)
    if cached is not None:
        return cached
    try:
        registry = CoverageRegistry.from_json(stored, image_base=base)
    except NewerStateError:
        raise AdapterError(
            "the coverage sets of this database were stored by a newer version of Coverage Explorer; update the "
            "plugin to use them. Nothing was changed."
        ) from None
    except ParseError as exc:
        _quarantine(bv, stored, str(exc))
        return CoverageRegistry(base)
    if registry.rebase_dropped:
        log_warn(
            f"the view was rebased since the coverage sets were stored; at least {registry.rebase_dropped} stored "
            "addresses, ranges or hit counts would leave the 64-bit address space and were dropped"
        )
    _remember_registry(bv, stored, base, registry)
    return registry


def save_registry(bv: Any, registry: CoverageRegistry) -> None:
    registry.image_base = image_base(bv)
    text = registry.to_json()
    bv.store_metadata(STATE_KEY, text)
    _remember_registry(bv, text, registry.image_base, registry)
    bv.store_metadata(COUNT_KEY, len(registry))
    bv.store_metadata(SUMMARY_KEY, json.dumps(registry.summaries(), ensure_ascii=True))
    bv.store_metadata(HIGHLIGHT_KEY, registry.highlight.set_name if registry.highlight is not None else "")


def set_count(bv: Any) -> int:
    """Number of stored coverage sets, read from a small metadata key (cheap)."""
    try:
        value = bv.query_metadata(COUNT_KEY)
    except Exception:
        return 0
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def set_summaries(bv: Any) -> list[dict[str, Any]]:
    """Name, kind, block count and source of every set, without reading the stored blocks.

    Databases written before the summary existed fall back to the full state
    when it is small.  A summary no valid database holds (larger than
    :data:`_MAX_SUMMARY_SIZE` or with more than :data:`MAX_SETS` sets), and a
    missing one next to a large state, are ignored with a warning: this runs on
    the UI thread, so nothing large is parsed here.
    """
    items, oversized = _read_summaries(bv)
    if items is not None:
        return items
    if oversized or not set_count(bv):
        return []
    try:
        state = bv.query_metadata(STATE_KEY)
    except Exception:
        state = None
    if isinstance(state, str) and len(state) > _MAX_SUMMARY_SIZE:
        log_warn(
            "the stored list of coverage sets is missing or invalid; run 'List Coverage Sets' to rebuild it "
            "(the stored sets are too large to read here)"
        )
        return []
    return load_registry(bv).summaries()


def stored_summaries(bv: Any) -> list[dict[str, Any]] | None:
    """The valid stored summary of the sets (see :func:`set_summaries`), or ``None`` when it is missing or invalid."""
    return _read_summaries(bv)[0]


def _read_summaries(bv: Any) -> tuple[list[dict[str, Any]] | None, bool]:
    """``(valid stored summary or None, whether it was ignored for its size)``."""
    try:
        stored = bv.query_metadata(SUMMARY_KEY)
    except Exception:
        stored = None
    if isinstance(stored, str) and len(stored) > _MAX_SUMMARY_SIZE:
        log_warn(f"the stored list of coverage sets is {len(stored)} characters long and was ignored")
        return None, True
    try:
        items = json.loads(stored) if isinstance(stored, str) else None
    except Exception:
        items = None
    if isinstance(items, list) and len(items) > MAX_SETS:
        log_warn(f"the stored list of coverage sets names {len(items)} sets (at most {MAX_SETS}) and was ignored")
        return None, True
    if isinstance(items, list) and all(
        isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and isinstance(item.get("kind"), str)
        and isinstance(item.get("blocks"), int)
        and isinstance(item.get("source"), str)
        for item in items
    ):
        return items, False
    return None, False


def highlighted_set(bv: Any) -> str:
    """Name of the set Coverage Explorer has highlighted ("" when none), from a small metadata key."""
    try:
        value = bv.query_metadata(HIGHLIGHT_KEY)
    except Exception:
        return ""
    return value if isinstance(value, str) else ""


def frontier_comment_count(bv: Any) -> int:
    try:
        value = bv.query_metadata(FRONTIER_KEY)
    except Exception:
        return 0
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def ensure_room(registry: CoverageRegistry, needed: int = 1) -> None:
    """Raise :class:`AdapterError` (shown to the user as a normal error) when no further set can be kept."""
    if len(registry) + needed > MAX_SETS:
        raise AdapterError(f"at most {MAX_SETS} coverage sets can be kept; remove some first")


def open_state(bv: Any, cancelled: Callable[[], bool] | None = None) -> tuple[CoverageRegistry, ViewIndex]:
    """The stored sets mapped onto the current analysis, and that analysis (call with :func:`state_lock` held).

    Sets whose blocks changed since they were stored (reanalysis, a rebase) are saved again.  The
    analysis is read only when it changed since the last command (see :func:`current_index`).
    """
    registry = load_registry(bv)
    index = current_index(bv, cancelled)
    if registry.refresh(index, cancelled):
        _warn_evaluation_failures(registry)
        save_registry(bv, registry)
    return registry, index


def _warn_evaluation_failures(registry: CoverageRegistry) -> None:
    """Log the expression sets that could not be evaluated again and kept their stored blocks."""
    for name, reason in registry.evaluation_failures.items():
        log_warn(f"set {name} could not be computed again ({reason}); it keeps the blocks it had")


def query_state(
    bv: Any, functions: Iterable[Any], cancelled: Callable[[], bool] | None = None
) -> tuple[CoverageRegistry, dict[str, frozenset[int]]]:
    """The stored sets and, per set name, its blocks among those of ``functions`` (call with the lock held).

    For questions about one address or function: with a valid cached index the
    sets are mapped as by :func:`open_state`; otherwise only ``functions`` and
    the functions sharing blocks with them are read, which gives the same
    answer for their blocks without walking the whole analysis.
    """
    if cached_index(bv) is not None:
        registry, _ = open_state(bv, cancelled)
        return registry, registry.mapping()
    registry = load_registry(bv)
    index = local_index(bv, functions, registry.touched_depth())
    if index is None:
        registry, _ = open_state(bv, cancelled)
        return registry, registry.mapping()
    mapped = registry.evaluate(index, cancelled)
    _warn_evaluation_failures(registry)
    return registry, mapped


# --------------------------------------------------------------- loading


@dataclass
class LoadResult:
    """Outcome of :func:`load_coverage`.

    ``records`` counts the coverage records of the mapped modules,
    ``outside`` lists the covered ranges that lie in no analysed basic block
    (with the name of the section they are in) and ``slide`` the distance an
    address list was moved by to fit the view (``None`` when not moved).
    """

    coverage_set: CoverageSet
    coverage: CoverageData
    match: Optional[MatchResult]
    modules: list[Module]
    records: int
    outside: list[tuple[int, int, str]]
    total_blocks: int
    rows: list[FunctionRow]
    warnings: list[str]
    slide: Optional[int] = None


ModuleChooser = Callable[[CoverageData, list[Module], MatchResult], Optional[Module]]
BaseAsker = Callable[[str], Optional[int]]


@dataclass
class _Mapped:
    profile: CoverageProfile
    covered: set[int]
    match: Optional[MatchResult]
    modules: list[Module]
    records: int
    warnings: list[str]
    slide: Optional[int]


def _candidates(coverage: CoverageData) -> list[Module]:
    counts = coverage.block_counts()
    modules = [module for module in coverage.modules if counts.get(module.id, 0)]
    return sorted(modules, key=lambda module: (-counts[module.id], module.id))


def _span(intervals: Sequence[tuple[int, int]]) -> str:
    low = min(start for start, _ in intervals)
    high = max(max(end, start + 1) for start, end in intervals)
    return f"{low:#x}-{high:#x}"


def _view_span(index: ViewIndex) -> str:
    intervals = index.blocks_map().intervals
    return _span(intervals) if intervals else "no analysed code"


def _shift_intervals(intervals: list[tuple[int, int]], delta: int) -> list[tuple[int, int]]:
    moved = []
    for start, end in intervals:
        low, high = start + delta, end + delta
        if 0 <= low <= MAX_U64:
            moved.append((low, min(high, MAX_U64 + 1)))
    return moved


def _module_intervals(
    coverage: CoverageData,
    target: Module,
    *,
    choose_module: ModuleChooser | None,
    overflow: list[int] | None = None,
) -> tuple[list[tuple[int, int]], Optional[MatchResult], list[Module]]:
    match = match_modules_detailed(coverage.modules, [target])
    mapping = dict(match.mapping)
    if not mapping:
        candidates = _candidates(coverage)
        chosen = choose_module(coverage, candidates, match) if choose_module is not None and candidates else None
        if chosen is None:
            if choose_module is not None and candidates:
                raise OperationCancelled("no coverage module was chosen")
            detail = f" ({'; '.join(limit_reasons(match.rejected.values()))})" if match.rejected else ""
            raise AdapterError(
                f"none of the {len(coverage.modules)} modules in the coverage file matches "
                f"{target.name or 'the view'} by PE header, name or size{detail}"
            )
        mapping = {chosen.id: target.id}
    intervals = rebase_intervals(
        coverage.blocks, mapping, {target.id: target.base}, keep_unsized=True, overflow=overflow
    )
    modules = [module for module in coverage.modules if module.id in mapping]
    return intervals, match, modules


def _map(
    coverage: CoverageData,
    target: Module,
    index: ViewIndex,
    name: str,
    *,
    choose_module: ModuleChooser | None = None,
    runtime_base: int | None = None,
    ask_base: BaseAsker | None = None,
) -> _Mapped:
    warnings: list[str] = []
    slide: int | None = None
    match: MatchResult | None = None
    overflow = [0]
    if coverage.source_format == FORMAT_ADDRESS_LIST:
        # Parsed with base 0, so the records hold the addresses as written.
        intervals = rebase_intervals(coverage.blocks, {0: 0}, {0: 0}, keep_unsized=True, overflow=overflow)
        modules = [Module(0, target.name, target.base, target.size, target.path)]
        starts = [start for start, _ in intervals]
        blocks = index.blocks_map()
        delta = 0
        # Sampled once for both checks (sampling sorts the distinct addresses, millions of them in a long trace).
        sample = sample_addresses(starts) if runtime_base is None and intervals else []
        if runtime_base is not None:
            delta = target.base - runtime_base
        elif intervals and inside_ratio(starts, blocks, sample=sample) < 0.5:
            estimate = estimate_slide(starts, sorted(index.block_starts()), blocks, sample=sample)
            if estimate is not None:
                delta = estimate.delta
                warnings.append(
                    f"the addresses were recorded with the module at {target.base - delta:#x}, not at the image "
                    f"base {target.base:#x}; they were moved by {delta:+#x} to fit this view "
                    f"({estimate.score:.0%} of them then fall inside analysed code, {estimate.baseline:.0%} before)"
                )
            elif ask_base is not None:
                answer = ask_base(
                    f"Most addresses in {name} ({_span(intervals)}) lie outside the analysed code of this view "
                    f"({_view_span(index)}), and no base address that fits was found. Enter the base address "
                    "the module had when the addresses were recorded, or cancel to load them as they are."
                )
                if answer is not None:
                    delta = target.base - answer
        if delta:
            intervals = _shift_intervals(intervals, delta)
            slide = delta
    else:
        intervals, match, modules = _module_intervals(
            coverage, target, choose_module=choose_module, overflow=overflow
        )
        warnings += limit_reasons(match.warnings, more="{} more warnings about the coverage modules")
    if overflow[0]:
        warnings.append(f"skipped {overflow[0]} records whose address exceeds 64 bits")
        log_warn(f"{name}: skipped {overflow[0]} coverage records whose address exceeds 64 bits")
    profile = CoverageProfile.from_records(intervals)
    covered = index.covered_by_profile(profile)
    if not covered:
        if index.block_count == 0:
            raise AdapterError(
                "the view has no analysed basic blocks yet; wait for the analysis to finish and load the file again"
            )
        where = f" (records {_span(intervals)}, analysed code {_view_span(index)})" if intervals else ""
        hint = (
            "the addresses were probably recorded at another base address or for another module"
            if coverage.source_format == FORMAT_ADDRESS_LIST
            else "the coverage was probably recorded for another build of the module"
        )
        raise AdapterError(
            f"none of the {len(intervals)} coverage records of {name} falls inside an analysed basic block of this "
            f"view{where}; {hint}. Nothing was loaded."
        )
    return _Mapped(profile, covered, match, modules, len(intervals), warnings, slide)


def _read(
    path: str, target: Module, limits: ParseLimits, cancelled: Callable[[], bool] | None = None
) -> CoverageData:
    data = read_file(path, limits.max_input_size)
    coverage = parse_coverage(data, base=0, name=target.path, limits=limits, cancelled=cancelled)
    if not coverage.blocks:
        detail = f" ({coverage.warnings[0]})" if coverage.warnings else ""
        raise AdapterError(f"{os.path.basename(path) or path} contains no usable coverage records{detail}")
    return coverage


def _section_name(bv: Any, address: int) -> str:
    try:
        sections = bv.get_sections_at(address)
    except Exception:
        return ""
    return ", ".join(str(getattr(section, "name", "")) for section in sections or [])


MAX_LISTED_REASONS = 5  # module reasons and warnings listed in a message; one per coverage module otherwise


def limit_reasons(reasons: Iterable[str], limit: int = MAX_LISTED_REASONS, *, more: str = "{} more") -> list[str]:
    """The first ``limit`` of ``reasons``, then ``more`` (with the count of the others) when there are more."""
    items = list(reasons)
    if len(items) <= limit:
        return items
    return items[:limit] + [more.format(len(items) - limit)]


_MAX_SECTION_TABLE = 4096  # more sections than this: ask Binary Ninja per address instead


def _section_names(bv: Any) -> Callable[[int], str]:
    """``address -> _section_name(bv, address)``, answered from one read of ``bv.sections``.

    The sections are cut into the address intervals on which the set of
    containing sections is constant, so a lookup is one bisection instead of
    one call into Binary Ninja.  When the sections cannot be read (or there
    are very many) every address is asked for with :func:`_section_name`.
    """
    try:
        sections = list(bv.sections.values())
        table = [(int(section.start), int(section.end), str(getattr(section, "name", ""))) for section in sections]
    except Exception:
        table = None
    if table is None or len(table) > _MAX_SECTION_TABLE:
        return lambda address: _section_name(bv, address)
    bounds = sorted({point for start, end, _ in table if start < end for point in (start, end)})
    # labels[i] names the sections of [bounds[i], bounds[i + 1]); the last bound starts the uncovered tail.
    labels = [", ".join(name for start, end, name in table if start <= low < end) for low in bounds]

    def lookup(address: int) -> str:
        position = bisect_right(bounds, address) - 1
        return labels[position] if position >= 0 else ""

    return lookup


def outside_ranges(
    bv: Any, index: ViewIndex, profile: CoverageProfile, cancelled: Callable[[], bool] | None = None
) -> list[tuple[int, int, str]]:
    """``(start, end, section)`` of the covered addresses of ``profile`` that lie in no analysed basic block."""
    name_of = _section_names(bv)
    result = []
    for count, (start, end) in enumerate(index.outside(profile)):
        check_cancelled(cancelled, count, "naming the sections of the coverage outside analysed code")
        result.append((start, end, name_of(start)))
    return result


def _outside_warning(outside: int, records: int, slide_applied: bool) -> list[str]:
    if not records or outside / records < OUTSIDE_RATIO_WARNING or slide_applied:
        return []
    return [
        f"{outside} covered ranges lie outside analysed code (compared with {records} records): the coverage may "
        "belong to another build, or Binary Ninja has not found that code; see 'Coverage outside analysed code' "
        "and 'Create Functions at Unanalysed Coverage...'"
    ]


def load_coverage(
    bv: Any,
    path: str,
    registry: CoverageRegistry,
    *,
    limits: ParseLimits = DEFAULT_LIMITS,
    choose_module: ModuleChooser | None = None,
    cancelled: Callable[[], bool] | None = None,
    runtime_base: int | None = None,
    ask_base: BaseAsker | None = None,
    index: ViewIndex | None = None,
) -> LoadResult:
    """Read a coverage file and map it onto the basic blocks of ``bv``.

    Coverage modules are matched to the view by PE header, name, then size;
    when none matches, ``choose_module`` is asked to pick one (returning
    ``None`` cancels).  Address lists are moved by ``runtime_base`` (the base
    the module had when they were recorded) or by a detected slide; when that
    fails ``ask_base`` may supply the base.  A file none of whose records
    lands on analysed code is refused.  The new set is named but not added to
    ``registry``.
    """
    ensure_room(registry)
    target = binary_module(bv)
    coverage = _read(path, target, limits, cancelled)
    if index is None:
        index = build_index(bv, cancelled)
    name = os.path.basename(path) or path
    mapped = _map(
        coverage, target, index, name, choose_module=choose_module, runtime_base=runtime_base, ask_base=ask_base
    )
    outside = outside_ranges(bv, index, mapped.profile, cancelled)
    coverage_set = make_set(
        registry,
        mapped.covered,
        kind=KIND_FILE,
        source=path,
        source_format=coverage.source_format,
        module=", ".join(sorted({module.name or module.path for module in mapped.modules})),
        records=mapped.records,
        unmapped=len(outside),
        profile=mapped.profile,
        files=1,
    )
    warnings = list(coverage.warnings) + mapped.warnings
    warnings += _outside_warning(len(outside), mapped.records, mapped.slide is not None)
    lister = instruction_lister(bv)
    return LoadResult(
        coverage_set=coverage_set,
        coverage=coverage,
        match=mapped.match,
        modules=mapped.modules,
        records=mapped.records,
        outside=outside,
        total_blocks=index.block_count,
        rows=index.function_rows(mapped.covered, profile=mapped.profile, instructions=lister, cancelled=cancelled),
        warnings=warnings,
        slide=mapped.slide,
    )


def add_new_set(
    registry: CoverageRegistry, item: CoverageSet, index: ViewIndex, mapped_on: ViewIndex | None = None
) -> CoverageSet:
    """Add ``item``, a set made from a registry read earlier, to ``registry`` (call with :func:`state_lock` held).

    The set is renamed to the next free name of ``registry`` and gets a uid
    from ``registry`` (another command may have added, or added and removed,
    a set since ``item`` was named; a removed set's uid must never be reused,
    or expressions bound to the removed set would resolve to this one).
    When ``mapped_on``, the analysis ``item`` was mapped onto, differs from
    ``index``, a set with coverage ranges is mapped onto ``index`` again.
    """
    ensure_room(registry)
    changes: dict[str, Any] = {"name": registry.next_name(), "uid": 0}
    if _remapped(item, index, mapped_on):
        changes["blocks"] = frozenset(index.covered_by_profile(item.profile))
        changes["unmapped"] = len(index.outside(item.profile))
    return registry.add(replace(item, **changes))


def _remapped(item: CoverageSet, index: ViewIndex, mapped_on: ViewIndex | None) -> bool:
    """Whether :func:`add_new_set` maps ``item`` onto ``index`` again (the analysis changed since it was mapped)."""
    return item.profile is not None and mapped_on is not None and mapped_on.fingerprint() != index.fingerprint()


def add_loaded_set(
    bv: Any,
    registry: CoverageRegistry,
    result: LoadResult,
    index: ViewIndex,
    mapped_on: ViewIndex | None,
    cancelled: Callable[[], bool] | None = None,
) -> LoadResult:
    """Add the set of ``result`` with :func:`add_new_set` and return ``result`` for the set as added.

    When the set was mapped onto ``index`` again, the coverage outside
    analysed code, the block total, the function rows and the warning about
    coverage outside analysed code are taken from ``index`` too, so the
    report describes the stored set.  Call with :func:`state_lock` held.
    """
    item = add_new_set(registry, result.coverage_set, index, mapped_on)
    if not _remapped(result.coverage_set, index, mapped_on):
        return replace(result, coverage_set=item)
    profile = item.profile
    outside = outside_ranges(bv, index, profile, cancelled)
    slid = result.slide is not None
    stale = _outside_warning(len(result.outside), result.records, slid)
    fresh = _outside_warning(len(outside), result.records, slid)
    warnings: list[str] = []
    for warning in result.warnings:
        if warning in stale:
            warnings += fresh
            fresh = []
        else:
            warnings.append(warning)
    warnings += fresh
    rows = index.function_rows(item.blocks, profile=profile, instructions=instruction_lister(bv), cancelled=cancelled)
    return replace(
        result, coverage_set=item, outside=outside, total_blocks=index.block_count, rows=rows, warnings=warnings
    )


@dataclass
class FileOutcome:
    """How one file of a directory load went (``error`` is empty on success)."""

    path: str
    source_format: str = ""
    records: int = 0
    covered_blocks: int = 0
    error: str = ""
    set_name: str = ""


@dataclass
class DirectoryResult:
    """Outcome of :func:`load_directory`."""

    directory: str
    sets: list[CoverageSet]
    files: list[FileOutcome]
    combined: bool
    total_blocks: int
    rows: list[FunctionRow] = field(default_factory=list)
    outside: list[tuple[int, int, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def loaded(self) -> int:
        return sum(1 for outcome in self.files if not outcome.error)


def _file_counts(index: ViewIndex, profile: CoverageProfile, counts: Mapping[int, int]) -> dict[tuple[int, int], int]:
    """``(start, end) -> files`` of the blocks that more files reached than the combined profile can tell.

    ``counts`` maps each block start to the number of files that covered the
    block.  The profile counts the files that recorded each byte or address;
    files that reached a block at different addresses (address traces, ranges
    that end inside the block) are counted here instead.
    """
    hits: dict[tuple[int, int], int] = {}
    for block, count in counts.items():
        end = index.block_end(block)
        if end is not None and count > profile.hits(block, end):
            hits[(block, end)] = count
    return hits


def _read_and_map(
    path: str,
    target: Module,
    index: ViewIndex,
    limits: ParseLimits,
    outcome: FileOutcome,
    cancelled: Callable[[], bool] | None,
) -> _Mapped | None:
    """One file of a directory mapped onto ``index``; ``None`` (with ``outcome.error`` set) when it cannot be.

    The parsed file (every module's records) is released when this returns:
    only the mapped coverage of the target module is kept.
    """
    try:
        coverage = _read(path, target, limits, cancelled)
        outcome.source_format = coverage.source_format
        return _map(coverage, target, index, os.path.basename(outcome.path) or outcome.path)
    except OperationCancelled:
        raise
    except CoverageExplorerError as exc:
        outcome.error = display_path(str(exc))
        return None


def load_directory(
    bv: Any,
    directory: str,
    registry: CoverageRegistry,
    *,
    combine: bool,
    limits: ParseLimits = DEFAULT_LIMITS,
    cancelled: Callable[[], bool] | None = None,
    progress: Callable[[str], None] | None = None,
    index: ViewIndex | None = None,
) -> DirectoryResult:
    """Load every coverage file in ``directory``.

    With ``combine`` the files become one set whose hit count of a block is
    the number of files that reached it; otherwise every file becomes its own set (until
    the set limit is reached; the files after that are reported as not loaded
    and are not read).  Files that cannot be read or mapped are
    reported, not fatal; nothing is asked interactively.  The sets are named
    but not added to ``registry``.  No parsed file is kept after it was
    mapped, and a combined load keeps only the running union of the files,
    not each file's coverage.
    """
    ensure_room(registry)
    paths = list_directory(directory)
    warnings: list[str] = []
    if not paths:
        raise AdapterError(f"{directory} contains no files")
    if len(paths) > MAX_DIRECTORY_FILES:
        warnings.append(f"only the first {MAX_DIRECTORY_FILES} of {len(paths)} files were read")
        log_warn(f"{display_path(directory)}: only the first {MAX_DIRECTORY_FILES} of {len(paths)} files were read")
        paths = paths[:MAX_DIRECTORY_FILES]
    target = binary_module(bv)
    if index is None:
        index = build_index(bv, cancelled)
    outcomes: list[FileOutcome] = []
    loaded: list[FileOutcome] = []
    sets: list[CoverageSet] = []
    # One set per file: each mapped file becomes its set at once, and no file is read once every free slot is used.
    room = MAX_SETS - len(registry)  # at least 1 after ensure_room
    scratch = registry.copy()  # names and ids continue where the registry's left off
    union = ProfileUnion()  # combined: the running union of the files' coverage ...
    reached: Counter[int] = Counter()  # ... and how many files covered each block
    records = 0
    formats: set[str] = set()
    modules: set[str] = set()
    for position, path in enumerate(paths, 1):
        if cancelled is not None and cancelled():
            raise OperationCancelled("cancelled while loading the directory")
        if not combine and len(sets) >= room:
            for rest in paths[position - 1 :]:
                outcomes.append(
                    FileOutcome(display_path(rest), error=f"not loaded: at most {MAX_SETS} coverage sets can be kept")
                )
            break
        shown = display_path(path)  # what reports, logs and the stored set show; ``path`` is only opened
        if progress is not None:
            progress(f"loading {position}/{len(paths)}: {os.path.basename(shown) or shown}")
        outcome = FileOutcome(shown)
        outcomes.append(outcome)
        mapped = _read_and_map(path, target, index, limits, outcome, cancelled)
        if mapped is None:
            continue
        outcome.records = mapped.records
        outcome.covered_blocks = len(mapped.covered)
        loaded.append(outcome)
        if combine:
            union.add(mapped.profile)
            reached.update(mapped.covered)
            records += mapped.records
            formats.add(outcome.source_format)
            modules.update(module.name or module.path for module in mapped.modules)
        else:
            item = scratch.add(
                make_set(
                    scratch,
                    mapped.covered,
                    kind=KIND_FILE,
                    source=outcome.path,
                    source_format=outcome.source_format,
                    module=", ".join(sorted({module.name or module.path for module in mapped.modules})),
                    records=mapped.records,
                    unmapped=len(index.outside(mapped.profile)),
                    profile=mapped.profile,
                    files=1,
                )
            )
            outcome.set_name = item.name
            sets.append(item)
        mapped = None  # nothing of the file is kept but its set or the running totals
    if not loaded:
        first = next((outcome for outcome in outcomes if outcome.error), None)
        detail = f"; {os.path.basename(first.path)}: {first.error}" if first is not None else ""
        raise AdapterError(f"none of the {len(outcomes)} files in {directory} could be loaded{detail}")
    rows: list[FunctionRow] = []
    outside: list[tuple[int, int, str]] = []
    lister = instruction_lister(bv)
    if combine:
        profile = union.result()
        covered = index.covered_by_profile(profile)
        outside = outside_ranges(bv, index, profile, cancelled)
        block_hits = _file_counts(index, profile, reached)
        item = make_set(
            registry,
            covered,
            kind=KIND_FILE,
            source=directory,
            source_format=", ".join(sorted(formats)),
            module=", ".join(sorted(modules)),
            records=records,
            unmapped=len(outside),
            profile=profile,
            files=len(loaded),
            block_hits=block_hits,
        )
        sets.append(item)
        for outcome in loaded:
            outcome.set_name = item.name
        rows = index.function_rows(
            covered, profile=profile, instructions=lister, block_hits=block_hits, cancelled=cancelled
        )
    return DirectoryResult(directory, sets, outcomes, combine, index.block_count, rows, outside, warnings)


# -------------------------------------------------------------- highlights


@contextlib.contextmanager
def undo_group(bv: Any) -> Iterator[None]:
    """Group the changes into one undo step; they are reverted on an exception."""
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield
        return
    begin = getattr(bv, "begin_undo_actions", None)
    if not callable(begin):
        yield
        return
    state = begin()
    try:
        yield
    except BaseException:
        bv.revert_undo_actions(state)
        raise
    bv.commit_undo_actions(state)


def _number(value: Any, default: int = 0) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return number if 0 <= number <= 0xFFFF else default


def color_spec(color: Any) -> tuple[int, ...]:
    """A highlight colour (standard colour or ``HighlightColor``) as a comparable tuple."""
    if isinstance(color, bn.HighlightStandardColor):
        return (0, int(color), 0, 0, 0, 0, 0, 255) if int(color) else _NO_SPEC
    style = _number(getattr(color, "style", 0))
    alpha = _number(getattr(color, "alpha", 255), 255)
    if style == int(bn.HighlightColorStyle.MixedHighlightColor):
        return (style, _number(color.color), _number(color.mix_color), _number(color.mix), 0, 0, 0, alpha)
    if style == int(bn.HighlightColorStyle.CustomHighlightColor):
        return (style, 0, 0, 0, _number(color.red), _number(color.green), _number(color.blue), alpha)
    standard = _number(getattr(color, "color", 0))
    return (0, standard, 0, 0, 0, 0, 0, alpha) if standard else _NO_SPEC


def color_from_spec(spec: tuple[int, ...]) -> Any:
    """The colour a :func:`color_spec` tuple describes (no highlight when it is not a valid colour)."""
    try:
        style, color, mix_color, mix, red, green, blue, alpha = spec
        if style == int(bn.HighlightColorStyle.MixedHighlightColor):
            return bn.HighlightColor(
                color=bn.HighlightStandardColor(color),
                mix_color=bn.HighlightStandardColor(mix_color),
                mix=mix,
                alpha=alpha,
            )
        if style == int(bn.HighlightColorStyle.CustomHighlightColor):
            return bn.HighlightColor(red=red, green=green, blue=blue, alpha=alpha)
        if color:
            return bn.HighlightColor(color=bn.HighlightStandardColor(color), alpha=alpha)
    except (TypeError, ValueError):
        pass
    return bn.HighlightStandardColor.NoHighlightColor


def _heat_target(color_name: str) -> Any:
    return bn.HighlightStandardColor.YellowHighlightColor if color_name in ("Red", "Orange", "Magenta") else (
        bn.HighlightStandardColor.RedHighlightColor
    )


def _applied_spec(state: HighlightState, block: int) -> tuple[int, ...]:
    base = color_spec(highlight_color(state.color))
    mix = state.mixes.get(block)
    if not mix:
        return base
    return (1, base[1], int(_heat_target(state.color)), mix, 0, 0, 0, 255)


def _applied_color(state: HighlightState, block: int) -> Any:
    mix = state.mixes.get(block)
    if not mix:
        return highlight_color(state.color)
    return bn.HighlightColor(color=highlight_color(state.color), mix_color=_heat_target(state.color), mix=mix)


def _blocks_at(bv: Any, start: int) -> list[Any]:
    try:
        return list(bv.get_basic_blocks_starting_at(start))
    except Exception:
        return []


def _block_spec(bv: Any, start: int) -> tuple[int, ...] | None:
    blocks = _blocks_at(bv, start)
    if not blocks:
        return None
    try:
        return color_spec(blocks[0].highlight)
    except Exception:
        return None


def _function_at(bv: Any, start: int) -> Any:
    try:
        return bv.get_function_at(start)
    except Exception:
        return None


def _instruction_spec(function: Any, address: int) -> tuple[int, ...] | None:
    getter = getattr(function, "get_instr_highlight", None)
    if not callable(getter):
        return None
    try:
        return color_spec(getter(address))
    except Exception:
        return None


def _validated(
    bv: Any, state: HighlightState | None, cancelled: Callable[[], bool] | None = None
) -> HighlightState | None:
    """``state`` without the blocks and instructions that no longer show the colour Coverage Explorer applied.

    The user may have recoloured them, undone the highlight or reanalysed;
    those are left alone from now on.
    """
    if state is None:
        return None
    kept = []
    for count, block in enumerate(state.blocks):
        check_cancelled(cancelled, count, "checking the highlight")
        if _block_spec(bv, block) == _applied_spec(state, block):
            kept.append(block)
    blocks = frozenset(kept)
    base = color_spec(highlight_color(state.color))
    functions: dict[int, Any] = {}
    instructions = {}
    for count, (address, owner) in enumerate(state.instructions.items()):
        check_cancelled(cancelled, count, "checking the highlight")
        if owner not in functions:
            functions[owner] = _function_at(bv, owner)
        function = functions[owner]
        if function is not None and _instruction_spec(function, address) == base:
            instructions[address] = owner
    if not blocks and not instructions:
        return None
    return HighlightState(
        state.set_name,
        state.color,
        blocks,
        state.style,
        {block: mix for block, mix in state.mixes.items() if block in blocks},
        {block: spec for block, spec in state.previous.items() if block in blocks},
        instructions,
        {address: spec for address, spec in state.instruction_previous.items() if address in instructions},
    )


def _paint_block(bv: Any, start: int, color: Any) -> int:
    painted = 0
    for block in _blocks_at(bv, start):
        block.set_user_highlight(color)
        painted = 1
    return painted


def _paint_instruction(function: Any, address: int, color: Any) -> None:
    function.set_user_instr_highlight(address, color)


def _restore(
    bv: Any,
    state: HighlightState,
    keep_blocks: frozenset[int],
    keep_instructions: set[int],
    cancelled: Callable[[], bool] | None = None,
) -> int:
    """Give the blocks and instructions of ``state`` (but the kept ones) their previous colours.

    Call inside :func:`undo_group`, which reverts what was repainted when ``cancelled`` stops it.
    """
    restored = 0
    for count, block in enumerate(sorted(state.blocks - keep_blocks)):
        check_cancelled(cancelled, count, "restoring the previous colors")
        restored += _paint_block(bv, block, color_from_spec(state.previous.get(block, _NO_SPEC)))
    for count, address in enumerate(sorted(set(state.instructions) - keep_instructions)):
        check_cancelled(cancelled, count, "restoring the previous colors")
        function = _function_at(bv, state.instructions[address])
        if function is not None:
            _paint_instruction(function, address, color_from_spec(state.instruction_previous.get(address, _NO_SPEC)))
            restored += 1
    return restored


class HighlightResult(NamedTuple):
    blocks: int
    instructions: int
    restored: int


def validate_highlight(bv: Any, registry: CoverageRegistry) -> bool:
    """Drop from the recorded highlight what no longer shows Coverage Explorer's colour; returns whether it changed.

    After Edit > Undo, a recolouring by the user or a reanalysis the record
    would otherwise claim blocks that are not painted (any more).
    """
    validated = _validated(bv, registry.highlight)
    if validated == registry.highlight:
        return False
    registry.highlight = validated
    return True


def clear_highlight(bv: Any, registry: CoverageRegistry, cancelled: Callable[[], bool] | None = None) -> int:
    """Remove the highlight Coverage Explorer applied; returns the number of blocks and instructions reset.

    Each block and instruction gets back the colour it had before, unless the
    user has recoloured it since (it is then left as it is).  When
    ``cancelled`` stops it, every colour and ``registry.highlight`` stay as
    they were.
    """
    state = _validated(bv, registry.highlight, cancelled)
    if state is None:
        registry.highlight = None
        return 0
    with undo_group(bv):
        count = _restore(bv, state, frozenset(), set(), cancelled)
    registry.highlight = None
    return count


def _heat_mixes(item: CoverageSet, blocks: Iterable[int], index: ViewIndex | None) -> dict[int, int]:
    if item.profile is None or index is None:
        return {}
    hits = {}
    for block in blocks:
        end = index.block_end(block)
        if end is not None:
            hits[block] = item.hits(block, end)
    highest = max(hits.values(), default=0)
    if highest <= 1:
        return {}
    mixes = {}
    for block, count in hits.items():
        mix = round(255 * math.log(max(count, 1)) / math.log(highest))
        if mix > 0:
            mixes[block] = min(mix, 255)
    return mixes


def apply_highlight(
    bv: Any,
    registry: CoverageRegistry,
    name: str,
    color_name: str,
    *,
    index: ViewIndex | None = None,
    style: str = HIGHLIGHT_SOLID,
    lister: InstructionLister | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> HighlightResult:
    """Highlight the blocks of set ``name`` in one undo step, replacing the previous highlight.

    With ``index`` and ``lister``, a block of which only some instructions ran
    is not painted; its executed instructions are.  The ``heat`` style mixes
    the colour towards red by how often a block was hit.  Colours the blocks
    had before are remembered and restored when the highlight is removed.
    When ``cancelled`` stops it, the undo step is reverted: every colour and
    ``registry.highlight`` stay as they were.
    """
    what = "highlighting the coverage set"
    coverage_set = registry.get(name)
    if color_name not in HIGHLIGHT_COLORS:
        color_name = DEFAULT_COLOR
    if style not in (HIGHLIGHT_SOLID, HIGHLIGHT_HEAT):
        style = HIGHLIGHT_SOLID
    partial: dict[int, list[int]] = {}
    if coverage_set.profile is not None and index is not None and lister is not None:
        for count, (start, end) in enumerate(index.partial_blocks(coverage_set.blocks, coverage_set.profile)):
            check_cancelled(cancelled, count, what)
            executed = [
                address
                for address, length in lister(start, end)
                if coverage_set.profile.overlaps_ranges(address, address + length)
            ]
            if executed:
                partial[start] = executed
    # One lookup per block: the same Binary Ninja blocks are read, remembered and painted.
    found: dict[int, list[Any]] = {}
    for count, block in enumerate(frozenset(coverage_set.blocks) - set(partial)):
        check_cancelled(cancelled, count, what)
        found[block] = _blocks_at(bv, block)
    full = frozenset(block for block, blocks in found.items() if blocks)
    mixes = _heat_mixes(coverage_set, full, index) if style == HIGHLIGHT_HEAT else {}
    instructions: dict[int, int] = {}
    for start, executed in partial.items():
        blocks = _blocks_at(bv, start)
        function = getattr(blocks[0], "function", None) if blocks else None
        if function is None:
            continue
        for address in executed:
            instructions[address] = int(function.start)
    old = _validated(bv, registry.highlight, cancelled)
    new = HighlightState(name, color_name, full, style, mixes, {}, instructions, {})
    previous: dict[int, tuple[int, ...]] = {}
    instruction_previous: dict[int, tuple[int, ...]] = {}
    base_color = highlight_color(color_name)
    with undo_group(bv):  # a cancellation below reverts everything painted so far
        if old is not None:
            _restore(bv, old, full, set(instructions), cancelled)
        for count, block in enumerate(sorted(full)):
            check_cancelled(cancelled, count, what)
            if old is not None and block in old.blocks:
                if block in old.previous:
                    previous[block] = old.previous[block]
            else:
                try:
                    spec: tuple[int, ...] | None = color_spec(found[block][0].highlight)
                except Exception:
                    spec = None
                if spec is not None and spec != _NO_SPEC:
                    previous[block] = spec
            color = _applied_color(new, block)
            for item in found[block]:
                item.set_user_highlight(color)
        functions: dict[int, Any] = {}
        painted_instructions: dict[int, int] = {}
        for count, (address, owner) in enumerate(sorted(instructions.items())):
            check_cancelled(cancelled, count, what)
            if owner not in functions:
                functions[owner] = _function_at(bv, owner)
            function = functions[owner]
            if function is None:
                continue
            if old is not None and address in old.instructions:
                if address in old.instruction_previous:
                    instruction_previous[address] = old.instruction_previous[address]
            else:
                spec = _instruction_spec(function, address)
                if spec is not None and spec != _NO_SPEC:
                    instruction_previous[address] = spec
            _paint_instruction(function, address, base_color)
            painted_instructions[address] = owner
    registry.highlight = HighlightState(
        name, color_name, full, style, mixes, previous, painted_instructions, instruction_previous
    )
    restored = 0 if old is None else len(old.blocks - full) + len(set(old.instructions) - set(painted_instructions))
    return HighlightResult(len(full), len(painted_instructions), restored)


# -------------------------------------------------------- frontier comments


@dataclass
class FrontierAnnotation:
    written: int
    skipped: int
    removed: int


def frontier_entries(
    bv: Any, index: ViewIndex, covered: frozenset[int], cancelled: Callable[[], bool] | None = None
) -> list[FrontierEntry]:
    """The frontier of ``covered`` with reach estimates and the address of each block's last instruction."""
    lister = instruction_lister(bv)
    entries = []
    for count, entry in enumerate(index.frontier(covered, reach=True, cancelled=cancelled)):
        check_cancelled(cancelled, count, "finding the branches of the frontier")
        end = index.block_end(entry.block)
        listed = lister(entry.block, end) if end is not None else []
        branch = listed[-1][0] if listed else None
        entries.append(
            FrontierEntry(
                entry.block,
                entry.function,
                entry.function_name,
                entry.uncovered_successors,
                entry.reachable,
                entry.behind,
                branch,
                entry.unestimated,
            )
        )
    note = frontier_reach_note(entries)
    if note:
        log_warn(note)
    return entries


def _frontier_text(entry: FrontierEntry, set_name: str) -> str:
    successors = ", ".join(f"{address:#x}" for address in entry.uncovered_successors)
    text = f"{FRONTIER_MARKER}: {set_name}] uncovered successors: {successors}"
    if entry.behind is not None:
        text += f" ({entry.behind} uncovered {'block' if entry.behind == 1 else 'blocks'} behind)"
    return text


def _marker_comments(bv: Any) -> dict[int, str]:
    try:
        comments = dict(bv.address_comments)
    except Exception:
        return {}
    return {
        address: text
        for address, text in comments.items()
        if isinstance(text, str) and text.startswith(FRONTIER_MARKER)
    }


def annotate_frontier(
    bv: Any, entries: Iterable[FrontierEntry], set_name: str, cancelled: Callable[[], bool] | None = None
) -> FrontierAnnotation:
    """Comment the branch of every frontier block in one undo step.

    Frontier comments left by an earlier run that are no longer on the
    frontier are removed; comments not written by Coverage Explorer are never
    overwritten (those blocks are skipped).  When ``cancelled`` stops it, the
    undo step is reverted and no comment changes.
    """
    what = "commenting the frontier"
    written: set[int] = set()
    skipped = removed = 0
    with undo_group(bv):
        for count, entry in enumerate(entries):
            check_cancelled(cancelled, count, what)
            address = entry.branch if entry.branch is not None else entry.block
            existing = bv.get_comment_at(address) or ""
            if existing and not existing.startswith(FRONTIER_MARKER):
                skipped += 1
                continue
            bv.set_comment_at(address, _frontier_text(entry, set_name))
            written.add(address)
        for count, address in enumerate(sorted(set(_marker_comments(bv)) - written)):
            check_cancelled(cancelled, count, what)
            bv.set_comment_at(address, "")
            removed += 1
    bv.store_metadata(FRONTIER_KEY, len(written))
    return FrontierAnnotation(len(written), skipped, removed)


def remove_frontier_comments(bv: Any, cancelled: Callable[[], bool] | None = None) -> int:
    """Delete every comment Coverage Explorer wrote on the frontier, in one undo step.

    When ``cancelled`` stops it, the undo step is reverted and no comment changes.
    """
    comments = _marker_comments(bv)
    if comments:
        with undo_group(bv):
            for count, address in enumerate(sorted(comments)):
                check_cancelled(cancelled, count, "removing frontier comments")
                bv.set_comment_at(address, "")
    bv.store_metadata(FRONTIER_KEY, 0)
    return len(comments)


# ------------------------------------------------------- creating functions


def is_executable(bv: Any, address: int) -> bool:
    """Whether ``address`` lies in an executable segment of ``bv``."""
    check = getattr(bv, "is_offset_executable", None)
    if callable(check):
        try:
            return bool(check(address))
        except Exception:
            return False
    return False


@dataclass
class UnanalysedCoverage:
    """Covered ranges outside analysed code, sorted by where a function could be created.

    ``free`` start in executable code no function spans: undiscovered
    functions.  ``inside`` lie between the blocks of an existing function
    (``(start, end, function start, function name)``): typically case targets
    of an indirect jump Binary Ninja did not resolve, which belong to that
    function, so no function should be created there.  ``elsewhere`` are not
    in executable code.
    """

    free: list[tuple[int, int]]
    inside: list[tuple[int, int, int, str]]
    elsewhere: list[tuple[int, int]]

    @property
    def total(self) -> int:
        return len(self.free) + len(self.inside) + len(self.elsewhere)


def unanalysed_coverage(
    bv: Any, index: ViewIndex, profile: CoverageProfile, cancelled: Callable[[], bool] | None = None
) -> UnanalysedCoverage:
    """Classify the covered ranges of ``profile`` that lie in no analysed basic block."""
    result = UnanalysedCoverage([], [], [])
    for count, (start, end) in enumerate(index.outside(profile)):
        check_cancelled(cancelled, count, "looking at the coverage outside analysed code")
        if not is_executable(bv, start):
            result.elsewhere.append((start, end))
            continue
        owner = index.enclosing_function(start)
        if owner is not None:
            result.inside.append((start, end, owner.start, owner.name))
        else:
            result.free.append((start, end))
    return result


def not_tried(starts: Iterable[int]) -> int:
    """How many distinct ``starts`` :func:`create_functions` leaves untried because of :data:`MAX_CREATED_FUNCTIONS`."""
    return max(0, len(set(starts)) - MAX_CREATED_FUNCTIONS)


def create_functions(
    bv: Any, starts: Iterable[int], index: ViewIndex | None = None, cancelled: Callable[[], bool] | None = None
) -> tuple[int, int]:
    """Create a user function at each executable address that has none, in one undo step.

    With ``index``, addresses inside the address range of a function of the
    index are skipped too: a function there would split that function.
    Returns ``(created, skipped)``; the caller waits for the analysis afterwards.
    Addresses beyond the first :data:`MAX_CREATED_FUNCTIONS` are not tried
    (a warning is logged; see :func:`not_tried`).
    When ``cancelled`` stops it, the undo step is reverted and no function is created.
    """
    created = skipped = 0
    unique = sorted(set(starts))
    left = not_tried(unique)
    if left:
        log_warn(f"{left} addresses were not tried: at most {MAX_CREATED_FUNCTIONS} functions are created at once")
    with undo_group(bv):
        for count, address in enumerate(unique[:MAX_CREATED_FUNCTIONS]):
            check_cancelled(cancelled, count, "creating functions")
            known = _function_at(bv, address) is not None or bool(bv.get_basic_blocks_at(address))
            known = known or (index is not None and index.enclosing_function(address) is not None)
            if known or not is_executable(bv, address):
                skipped += 1
                continue
            try:
                function = bv.create_user_function(address)
            except Exception:
                function = None
            if function is None:
                skipped += 1
            else:
                created += 1
    return created, skipped


# ----------------------------------------------------------------- exports


@dataclass
class ExportResult:
    """An exported coverage file, the number of records in it and why other records were left out."""

    data: bytes
    records: int
    skipped: dict[str, int]

    @property
    def skipped_total(self) -> int:
        return sum(self.skipped.values())


_SKIP_BELOW = "below the image base"
_SKIP_FAR = "more than 4 GiB above the image base (drcov offsets are 32-bit)"
_SKIP_UNKNOWN = "not a basic block of the current analysis"


def _block_containing(index: ViewIndex, address: int) -> tuple[int, int] | None:
    """``(start, end)`` of the block holding ``address`` (the highest start when blocks overlap), else ``None``.

    An empty block counts as its first byte.  The lookup bisects the index's
    sorted block starts, so it costs ``O(log blocks)`` per address.
    """
    containing = index.blocks_overlapping(address, address + 1)
    if not containing:
        return None
    start = containing[-1]
    end = index.block_end(start) or start
    return start, max(end, start + 1)


def _export_ranges(
    coverage_set: CoverageSet,
    index: ViewIndex,
    source_format: str,
    cancelled: Callable[[], bool] | None = None,
) -> tuple[list[tuple[int, int]], int]:
    """``(start, end)`` records to export; for text formats ``end`` is ignored.  Also the unknown-block count."""
    what = "exporting the coverage set"
    profile = coverage_set.profile
    if profile is None:
        ranges = []
        unknown = 0
        for count, start in enumerate(sorted(coverage_set.blocks)):
            check_cancelled(cancelled, count, what)
            end = index.block_end(start)
            if end is None:
                unknown += 1
                continue
            ranges.append((start, end))
        return ranges, unknown
    if source_format == FORMAT_DRCOV:
        ranges = list(profile.merged_ranges())
        for count, (address, _) in enumerate(profile.points()):
            check_cancelled(cancelled, count, what)
            block = _block_containing(index, address)
            ranges.append(block if block is not None else (address, address + 1))
        return sorted(set(ranges)), 0
    starts = sorted(index.block_starts())
    addresses: set[int] = set()
    for count, (start, end) in enumerate(profile.merged_ranges()):
        check_cancelled(cancelled, count, what)
        addresses.add(start)
        position = bisect_left(starts, start + 1)
        while position < len(starts) and starts[position] < end:
            addresses.add(starts[position])
            position += 1
    addresses |= {address for address, _ in profile.points()}
    return [(address, address) for address in sorted(addresses)], 0


def export_set(
    bv: Any,
    coverage_set: CoverageSet,
    index: ViewIndex,
    source_format: str,
    cancelled: Callable[[], bool] | None = None,
) -> ExportResult:
    """A coverage file holding the coverage of ``coverage_set``.

    A set loaded from files exports the byte ranges that were recorded (drcov)
    or one address per covered range and basic block (text formats), so that
    loading the file again gives the same set.  Other sets export their basic
    blocks.  Records below the image base, records more than 4 GiB above it
    (drcov) and blocks no longer in the analysis are left out and counted.
    """
    what = "exporting the coverage set"
    if source_format not in EXPORT_FORMATS:
        raise AdapterError(f"unknown export format {source_format!r}")
    check_cancelled(cancelled, 0, what)
    module = binary_module(bv)
    if not module.name:
        # Readers identify modules by the file name in the path, so give them one.
        module = Module(module.id, "binary", module.base, module.size, "binary", checksum=module.checksum,
                        timestamp=module.timestamp)
    if not module.path or module_basename(module.path) != module.name:
        module = Module(module.id, module.name, module.base, module.size, module.name, checksum=module.checksum,
                        timestamp=module.timestamp)
    ranges, unknown = _export_ranges(coverage_set, index, source_format, cancelled)
    skipped: dict[str, int] = {}
    if unknown:
        skipped[_SKIP_UNKNOWN] = unknown
    blocks: list[Block] = []
    for count, (start, end) in enumerate(ranges):
        check_cancelled(cancelled, count, what)
        if start < module.base:
            skipped[_SKIP_BELOW] = skipped.get(_SKIP_BELOW, 0) + 1
            continue
        if source_format == FORMAT_DRCOV and end - module.base > MAX_U32 + 1:
            skipped[_SKIP_FAR] = skipped.get(_SKIP_FAR, 0) + 1
            continue
        if source_format == FORMAT_DRCOV:
            blocks.extend(split_range(start, end, module.base, module.id))
        else:
            blocks.append(Block(module.id, start - module.base, 0))
    coverage = CoverageData([module], blocks, source_format, version=2, flavor="drcov", module_table_version=2)
    try:
        if source_format == FORMAT_DRCOV:
            data = write_drcov(coverage)
        elif source_format == FORMAT_MODULE_OFFSET:
            data = write_module_offset_text(coverage).encode("utf-8")
        else:
            data = write_address_list(coverage).encode("ascii")
    except ValueError as exc:
        raise AdapterError(f"the coverage set cannot be written as {source_format}: {exc}") from None
    return ExportResult(data, len(blocks), skipped)


# ------------------------------------------------------------------ queries


@dataclass
class AddressCoverage:
    """What :func:`coverage_at` found: the blocks at the address and one ``(set, state, hits)`` row per set."""

    address: int
    blocks: list[tuple[int, int, str]]
    sets: list[tuple[str, str, int]]

    @property
    def covering(self) -> list[str]:
        return [name for name, state, _ in self.sets if state != STATE_NOT_COVERED]

    @property
    def missing(self) -> list[str]:
        return [name for name, state, _ in self.sets if state == STATE_NOT_COVERED]


STATE_NOT_COVERED = "not covered"
STATE_EXECUTED = "this instruction ran"
STATE_BLOCK = "its block is covered"
STATE_BLOCK_ADDRESSES = "its block is covered (this address was not recorded)"
STATE_PARTIAL = "its block ran only in part; this instruction did not run"


def coverage_at(
    bv: Any, registry: CoverageRegistry, address: int, blocks_of: Mapping[str, frozenset[int]] | None = None
) -> AddressCoverage:
    """The blocks containing ``address`` and, for each set, whether the instruction there ran.

    ``blocks_of`` gives the blocks of each set by name (from :func:`query_state`); without it the stored
    blocks are used.
    """
    blocks = []
    arch = None
    for block in bv.get_basic_blocks_at(address):
        function = getattr(block, "function", None)
        name = function_name(function) if function is not None else ""
        blocks.append((int(block.start), int(block.end), name))
        arch = arch or getattr(block, "arch", None)
    try:
        length = max(1, int(bv.get_instruction_length(address, arch)))
    except Exception:
        length = 1
    starts = {start for start, _, _ in blocks}
    rows = []
    for item in registry:
        covered = blocks_of.get(item.name, item.blocks) if blocks_of is not None else item.blocks
        if not starts & covered:
            rows.append((item.name, STATE_NOT_COVERED, 0))
            continue
        profile = item.profile
        if profile is None:
            rows.append((item.name, STATE_BLOCK, 0))
            continue
        hits = profile.hits(address, address + length)
        if profile.covers(address, address + length):
            rows.append((item.name, STATE_EXECUTED, hits))
        elif any(profile.has_points(start, max(end, start + 1)) for start, end, _ in blocks):
            rows.append((item.name, STATE_BLOCK_ADDRESSES, 0))
        else:
            rows.append((item.name, STATE_PARTIAL, 0))
    return AddressCoverage(address, sorted(set(blocks)), rows)


def function_coverage(
    bv: Any, registry: CoverageRegistry, function: Any, blocks_of: Mapping[str, frozenset[int]] | None = None
) -> list[tuple[CoverageSet, FunctionRow]]:
    """The coverage of ``function`` in every set, with instruction, byte and hit detail.

    ``blocks_of`` gives the blocks of each set by name (from :func:`query_state`); without it the stored
    blocks are used.
    """
    index = ViewIndex()
    _add_function(index, function)
    lister = instruction_lister(bv)
    result = []
    for item in registry:
        covered = blocks_of.get(item.name, item.blocks) if blocks_of is not None else item.blocks
        rows = index.function_rows(
            covered, profile=item.profile, instructions=lister, detail=True, block_hits=item.block_hits
        )
        result.append((item, rows[0]))
    return result


# ---------------------------------------------------------------- rendering


def describe_set(item: CoverageSet | dict[str, Any]) -> str:
    """One-line label such as ``A: 12 blocks (file: run1.drcov)``."""
    if isinstance(item, dict):
        name, kind, blocks, source = item["name"], item["kind"], item["blocks"], item["source"]
    else:
        name, kind, blocks, source = item.name, item.kind, len(item.blocks), item.source
    # module_basename understands both separators, so a database made on Windows reads well elsewhere.
    label = (module_basename(source) or source) if kind == KIND_FILE else source
    return f"{name}: {blocks} blocks ({kind}: {label})"


def set_metadata(item: CoverageSet, registry: CoverageRegistry | None = None) -> dict[str, str | int]:
    metadata: dict[str, str | int] = {"Set": item.name, "Kind": item.kind, "Source": item.source}
    if item.kind == KIND_FILE:
        metadata.update({"Format": item.source_format, "Module": item.module, "Records": item.records})
        if item.files > 1:
            metadata["Files"] = item.files
        metadata["Coverage ranges outside analysed code"] = item.unmapped
        if item.profile is None:
            metadata["Detail"] = "basic blocks only (no recorded coverage ranges)"
    elif item.expression:
        try:
            metadata["Grouping"] = format_expression(item.source, explicit=True)
        except CoverageExplorerError:
            pass
        if registry is not None:
            missing = registry.missing_operands(item)
            if missing:
                metadata["Note"] = (
                    f"operand {', '.join(missing)} was removed; the set keeps its blocks and is no longer "
                    "recomputed after reanalysis"
                )
    metadata["Covered blocks"] = len(item.blocks)
    return metadata


def sets_markdown(registry: CoverageRegistry, total_blocks: int | None = None) -> str:
    lines = ["# Coverage sets", ""]
    if not registry:
        return "\n".join(lines + ["No coverage sets are loaded.", ""])
    lines += ["| Set | Kind | Blocks | Coverage | Records | Source |", "|---|---|---:|---:|---:|---|"]
    for item in registry:
        records = str(item.records) if item.kind == KIND_FILE else ""
        percent = f"{100.0 * len(item.blocks) / total_blocks:.2f}%" if total_blocks else ""
        source = item.source_name if item.kind == KIND_FILE else item.source
        if item.kind == KIND_FILE and item.files > 1:
            source += f" ({item.files} files)"
        cells = [
            markdown_escape(item.name),
            item.kind,
            str(len(item.blocks)),
            percent,
            records,
            markdown_escape(source),
        ]
        lines.append("| " + " | ".join(cells) + " |")
    if total_blocks is not None:
        lines += ["", f"The view has {total_blocks} analysed basic blocks."]
    if registry.highlight is not None:
        style = " heat map" if registry.highlight.style == HIGHLIGHT_HEAT else ""
        lines += [
            "",
            f"Highlighted: set {markdown_escape(registry.highlight.set_name)} ({registry.highlight.color}{style}).",
        ]
    return "\n".join(lines) + "\n"


def _match_label(result: LoadResult, module: Module) -> str:
    if result.match is None:
        return "address list"
    return result.match.reasons.get(module.id, "chosen")


def ranges_markdown(
    bv: Any,
    index: ViewIndex,
    item: CoverageSet,
    row_limit: int | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> str:
    """Markdown section listing the coverage of ``item`` that lies outside analysed code."""
    if item.profile is None:
        return ""
    return ranges_to_markdown(
        outside_ranges(bv, index, item.profile, cancelled),
        title="Coverage outside analysed code",
        limit=row_limit,
        links=True,
    )


def describe_load(result: LoadResult, row_limit: int | None = None, *, links: bool = True) -> str:
    """Markdown summary of a :class:`LoadResult`: warnings, the function table and unanalysed coverage."""
    item = result.coverage_set
    covered = len(item.blocks)
    percent = 100.0 * covered / result.total_blocks if result.total_blocks else 0.0
    modules = ", ".join(f"{module.name or module.path} ({_match_label(result, module)})" for module in result.modules)
    metadata: dict[str, str | int] = {
        "File": item.source,
        "Format": result.coverage.describe(),
        "Matched modules": modules,
        "Coverage records": result.records,
        "Coverage ranges outside analysed code": len(result.outside),
        "Covered blocks": f"{covered} of {result.total_blocks} ({percent:.2f}%)",
    }
    if result.slide is not None:
        metadata["Address shift"] = f"{result.slide:+#x}"
    text = to_markdown(
        result.rows,
        title=f"Coverage set {item.name}",
        metadata=metadata,
        limit=row_limit,
        order="coverage",
        links=links,
        totals={"blocks": result.total_blocks, "blocks_covered": covered},
        notes=result.warnings,
    )
    text += "\n" + ranges_to_markdown(
        result.outside, title="Coverage outside analysed code", limit=row_limit, links=links
    )
    return text


def describe_directory_load(result: DirectoryResult, row_limit: int | None = None, *, links: bool = True) -> str:
    """Markdown summary of a directory load: per-file outcomes, then the combined set's table."""
    title = f"Coverage directory {result.directory}"
    lines = [f"# {markdown_escape(title)}", ""]
    failed = [outcome for outcome in result.files if outcome.error]
    names = ", ".join(markdown_escape(item.name) for item in result.sets) or "none"
    lines.append(
        f"**Loaded {result.loaded} of {len(result.files)} files** into "
        f"{'one combined set' if result.combined else 'separate sets'}: {names}."
    )
    lines.append("")
    if result.warnings or failed:
        lines += ["## Warnings", ""]
        lines += [f"- {markdown_escape(warning)}" for warning in result.warnings]
        if failed:
            lines.append(f"- {len(failed)} files were not loaded; see the table below.")
        lines.append("")
    lines += [
        "## Files",
        "",
        "| File | Format | Records | Covered blocks | Set | Problem |",
        "|---|---|---:|---:|---|---|",
    ]
    shown = result.files if row_limit is None else result.files[:row_limit]
    for outcome in shown:
        lines.append(
            f"| {markdown_escape(os.path.basename(outcome.path))} | {markdown_escape(outcome.source_format)} | "
            f"{outcome.records if not outcome.error else ''} | "
            f"{outcome.covered_blocks if not outcome.error else ''} | {markdown_escape(outcome.set_name)} | "
            f"{markdown_escape(outcome.error)} |"
        )
    if len(shown) < len(result.files):
        lines += ["", f"{len(result.files) - len(shown)} more files are not shown."]
    text = "\n".join(lines) + "\n"
    if result.combined and result.sets:
        item = result.sets[0]
        text += "\n" + to_markdown(
            result.rows,
            title=f"Coverage set {item.name} ({item.files} files)",
            metadata={"Hits": "the number of files that reached a block"},
            limit=row_limit,
            order="coverage",
            links=links,
            totals={"blocks": result.total_blocks, "blocks_covered": len(item.blocks)},
        ).replace("# Coverage set", "## Coverage set", 1)
        text += "\n" + ranges_to_markdown(
            result.outside, title="Coverage outside analysed code", limit=row_limit, links=links
        )
    return text
