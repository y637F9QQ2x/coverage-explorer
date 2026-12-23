"""Binary Ninja registration for Coverage Explorer: settings and plugin commands.

Commands ask for their input on the calling thread and do the heavy work in a
``BackgroundTaskThread``.  No exception escapes into Binary Ninja: expected
failures are shown in a message box, unexpected ones are logged with a
traceback.  Every command that changes something says what it did.
"""

from __future__ import annotations

import contextlib
import functools
import json
import os
import traceback
from typing import Any, Callable

import binaryninja as bn

from . import bn_adapter as adapter
from .core import algebra
from .core.errors import CoverageExplorerError, ExpressionError
from .core.exporters import (
    frontier_reach_note,
    frontier_to_csv,
    frontier_to_json,
    frontier_to_markdown,
    inside_functions_to_markdown,
    markdown_escape,
    to_csv,
    to_json,
    to_markdown,
)
from .core.matching import MatchResult
from .core.models import FORMAT_ADDRESS_LIST, FORMAT_DRCOV, FORMAT_MODULE_OFFSET, CoverageData, Module
from .core.parsers import ParseLimits
from .core.registry import HIGHLIGHT_HEAT, HIGHLIGHT_SOLID, KIND_EXPRESSION, KIND_FILE, MAX_SETS, make_set

__all__ = ["SETTINGS", "register"]

TITLE = "Coverage Explorer"
MENU = "Coverage Explorer\\"
SETTINGS_GROUP = "coverage_explorer"
SETTING_COLOR = "coverage_explorer.highlightColor"
SETTING_STYLE = "coverage_explorer.highlightStyle"
SETTING_AUTO_HIGHLIGHT = "coverage_explorer.autoHighlight"
SETTING_MAX_FILE_MIB = "coverage_explorer.maxFileSizeMiB"
SETTING_REPORT_ROWS = "coverage_explorer.reportRowLimit"

STYLE_SOLID = "Solid"
STYLE_HEAT = "Heat map"
MAX_FILE_MIB_RANGE = (1, 4096)
REPORT_ROWS_RANGE = (10, 1000000)
MODULE_CHOICES = 200
LEGEND_SETS = 10
_USER_SCOPES_ONLY = ["SettingsProjectScope", "SettingsResourceScope"]

SETTINGS: tuple[tuple[str, dict[str, Any]], ...] = (
    (
        SETTING_COLOR,
        {
            "title": "Highlight Color",
            "type": "string",
            "default": adapter.DEFAULT_COLOR,
            "enum": list(adapter.HIGHLIGHT_COLORS),
            "description": "Color used to highlight the basic blocks of a coverage set.",
            "ignore": _USER_SCOPES_ONLY,
        },
    ),
    (
        SETTING_STYLE,
        {
            "title": "Highlight Style",
            "type": "string",
            "default": STYLE_SOLID,
            "enum": [STYLE_SOLID, STYLE_HEAT],
            "enumDescriptions": [
                "Every covered block gets the highlight color.",
                "Blocks hit more often are mixed further towards red (or yellow for red-like colors). Hits are "
                "repeated records of a trace, or the number of files of a combined set.",
            ],
            "description": "How covered blocks are colored.",
            "ignore": _USER_SCOPES_ONLY,
        },
    ),
    (
        SETTING_AUTO_HIGHLIGHT,
        {
            "title": "Highlight New Coverage Sets",
            "type": "boolean",
            "default": True,
            "description": "Highlight a coverage set as soon as it is loaded from a file or computed from an "
            "expression. Highlights you set yourself are restored when the highlight is cleared.",
            "ignore": _USER_SCOPES_ONLY,
        },
    ),
    (
        SETTING_MAX_FILE_MIB,
        {
            "title": "Maximum Coverage File Size (MiB)",
            "type": "number",
            "default": 512,
            "minValue": MAX_FILE_MIB_RANGE[0],
            "maxValue": MAX_FILE_MIB_RANGE[1],
            "description": "Coverage files larger than this are refused before they are read.",
            "ignore": _USER_SCOPES_ONLY,
        },
    ),
    (
        SETTING_REPORT_ROWS,
        {
            "title": "Maximum Report Rows",
            "type": "number",
            "default": 2000,
            "minValue": REPORT_ROWS_RANGE[0],
            "maxValue": REPORT_ROWS_RANGE[1],
            "description": "Reports shown in Binary Ninja list at most this many rows (touched functions "
            "first); exported reports contain every row.",
            "ignore": _USER_SCOPES_ONLY,
        },
    ),
)

REPORT_FORMATS = (("CSV", "csv"), ("JSON", "json"), ("Markdown", "md"))
COVERAGE_FORMATS = (
    ("drcov", FORMAT_DRCOV, "drcov"),
    ("module+offset text", FORMAT_MODULE_OFFSET, "txt"),
    ("address list", FORMAT_ADDRESS_LIST, "txt"),
)
DIRECTORY_MODES = (
    "One combined set (hit count = number of files that reached a block)",
    "One set per file",
)
NO_SETS = "No coverage sets are loaded. Use 'Load Coverage File...' or 'Load Coverage Directory...' first."

_REGISTERED = False


# ------------------------------------------------------------------ helpers


def _message(text: str, *, error: bool = False) -> None:
    icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
    try:
        bn.show_message_box(TITLE, text, bn.MessageBoxButtonSet.OKButtonSet, icon)
    except Exception:
        adapter.log_warn(f"could not show a message box: {text}")


def _ask(text: str, buttons: Any = None) -> Any:
    buttons = bn.MessageBoxButtonSet.YesNoButtonSet if buttons is None else buttons
    return bn.show_message_box(TITLE, text, buttons, bn.MessageBoxIcon.QuestionIcon)


def _done(text: str) -> None:
    """Log ``text`` and show it: every command reports what it did."""
    adapter.log_info(text)
    _message(text)


def _execute(func: Callable[..., Any], *args: Any) -> None:
    """Run ``func``; report failures instead of raising them."""
    try:
        func(*args)
    except adapter.OperationCancelled as exc:
        adapter.log_info(str(exc) or "cancelled")
    except CoverageExplorerError as exc:
        adapter.log_error(str(exc))
        _message(str(exc), error=True)
    except Exception as exc:  # nothing may escape into Binary Ninja
        adapter.log_error(f"unexpected error: {exc!r}\n{traceback.format_exc()}")
        _message(f"Unexpected error: {exc!r}. The log has the details.", error=True)


def _guarded(func: Callable[..., Any]) -> Callable[..., None]:
    @functools.wraps(func)
    def wrapper(*args: Any) -> None:
        _execute(func, *args)

    return wrapper


def _valid(func: Callable[..., bool]) -> Callable[..., bool]:
    @functools.wraps(func)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(func(*args))
        except Exception:
            return False

    return wrapper


class _Task(bn.BackgroundTaskThread):
    """Runs ``work(task)`` in the background with the same error handling as commands."""

    def __init__(self, title: str, work: Callable[[Any], None]) -> None:
        bn.BackgroundTaskThread.__init__(self, title, True)
        self._work = work

    def run(self) -> None:
        _execute(self._work, self)


def _start(title: str, work: Callable[[Any], None]) -> None:
    _Task(f"{TITLE}: {title}", work).start()


def _setting(getter: str, key: str, bv: Any, fallback: Any) -> Any:
    try:
        return getattr(bn.Settings(), getter)(key, bv)
    except Exception:
        return fallback


def _clamp(value: Any, bounds: tuple[int, int], fallback: int) -> int:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value != value:
        return fallback
    return int(min(max(value, bounds[0]), bounds[1]))


def _color_name(bv: Any) -> str:
    value = _setting("get_string", SETTING_COLOR, bv, adapter.DEFAULT_COLOR)
    return value if value in adapter.HIGHLIGHT_COLORS else adapter.DEFAULT_COLOR


def _style(bv: Any) -> str:
    return HIGHLIGHT_HEAT if _setting("get_string", SETTING_STYLE, bv, STYLE_SOLID) == STYLE_HEAT else HIGHLIGHT_SOLID


def _auto_highlight(bv: Any) -> bool:
    return bool(_setting("get_bool", SETTING_AUTO_HIGHLIGHT, bv, True))


def _limits(bv: Any) -> ParseLimits:
    mib = _clamp(_setting("get_integer", SETTING_MAX_FILE_MIB, bv, 512), MAX_FILE_MIB_RANGE, 512)
    return ParseLimits(max_input_size=mib << 20)


def _row_limit(bv: Any) -> int:
    return _clamp(_setting("get_integer", SETTING_REPORT_ROWS, bv, 2000), REPORT_ROWS_RANGE, 2000)


def _choice_text(text: str) -> str:
    # The real get_choice_input encodes every choice with the 'charmap' codec.
    return text.encode("charmap", "replace").decode("charmap")


def _text_input(prompt: str, title: str) -> str | None:
    value = bn.get_text_line_input(prompt, title)
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return str(value)


def _choose(prompt: str, labels: list[str]) -> int | None:
    choice = bn.get_choice_input(_choice_text(prompt), TITLE, [_choice_text(label) for label in labels])
    if choice is None or not isinstance(choice, int) or not 0 <= choice < len(labels):
        return None
    return choice


def _choose_set(bv: Any, prompt: str, *, kind: str | None = None) -> str | None:
    """Ask for a set (from the small summary, not the stored blocks); ``None`` when cancelled or there is none."""
    items = [item for item in adapter.set_summaries(bv) if kind is None or item["kind"] == kind]
    if not items:
        _message(NO_SETS if kind is None else f"No {kind} coverage sets are loaded.")
        return None
    choice = _choose(prompt, [adapter.describe_set(item) for item in items])
    return None if choice is None else items[choice]["name"]


def _choose_module(coverage: CoverageData, candidates: list[Module], match: MatchResult) -> Module | None:
    if not candidates:
        return None
    counts = coverage.block_counts()
    shown = candidates[:MODULE_CHOICES]
    labels = [
        f"{module.name or module.path or f'module {module.id}'} ({counts.get(module.id, 0)} records)"
        for module in shown
    ]
    prompt = "No module in the coverage file matches this binary by PE header, name or size."
    if match.rejected:
        prompt += " Rejected: " + "; ".join(adapter.limit_reasons(match.rejected.values())) + "."
    if len(candidates) > len(shown):
        prompt += f" Showing the {len(shown)} modules with the most records of {len(candidates)}."
    choice = _choose(prompt + " Which module is this binary?", labels)
    return None if choice is None else shown[choice]


def _ask_base(prompt: str) -> int | None:
    value = bn.get_address_input(prompt, f"{TITLE}: Base Address")
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _has_sets(bv: Any) -> bool:
    return adapter.set_count(bv) > 0


def _has_highlight(bv: Any) -> bool:
    return bool(adapter.highlighted_set(bv))


def _analysis_choice(bv: Any) -> bool | None:
    """``True`` to wait for the analysis first, ``False`` to map now, ``None`` to cancel."""
    if not adapter.analysis_busy(bv):
        return False
    answer = _ask(
        "Binary Ninja is still analysing this binary, so not every basic block is known yet.\n\n"
        "Wait for the analysis to finish before mapping the coverage? (Recommended.)\n\n"
        "No maps it now; the set follows the analysis, so blocks found later are added the next time a "
        "command uses the set.",
        bn.MessageBoxButtonSet.YesNoCancelButtonSet,
    )
    if answer == bn.MessageBoxButtonResult.YesButton:
        return True
    if answer == bn.MessageBoxButtonResult.NoButton:
        return False
    return None


def _prepare(bv: Any, task: Any, wait: bool) -> None:
    if wait:
        task.progress = f"{TITLE}: waiting for the analysis to finish"
        adapter.wait_for_analysis(bv, _cancelled(task))


def _cancelled(task: Any) -> Callable[[], bool]:
    return lambda: bool(task.cancelled)


def _phase(task: Any, text: str) -> None:
    """Show what the task is doing now (the progress text of the background task)."""
    task.progress = f"{TITLE}: {text}"


def _save_after_highlight(bv: Any, registry: Any) -> None:
    """Save ``registry`` after this command painted a highlight; when the save fails, remove that paint.

    Otherwise the blocks would stay painted while the stored state lacks the
    record of the highlight, so Clear Highlight could not remove it.
    """
    try:
        adapter.save_registry(bv, registry)
    except Exception:
        with contextlib.suppress(Exception):
            adapter.clear_highlight(bv, registry)
        raise


def _highlight_note(result: adapter.HighlightResult, name: str) -> str:
    text = f"Highlighted {result.blocks} basic blocks of set {name}"
    if result.instructions:
        text += f" and {result.instructions} executed instructions of partly executed blocks"
    return text + "."


def _skipped_note(result: adapter.ExportResult) -> str:
    if not result.skipped:
        return ""
    reasons = "; ".join(f"{count} {reason}" for reason, count in sorted(result.skipped.items()))
    return f"\n\n{result.skipped_total} records were left out: {reasons}."


# ------------------------------------------------------------------ commands


def load_coverage_file(bv: Any) -> None:
    path = bn.get_open_filename_input(
        "Coverage file (drcov, module+offset or address list)",
        "Coverage files (*.drcov *.cov *.log *.txt *.proc);;All files (*)",
    )
    if not path:
        return
    duplicates = [
        item["name"] for item in adapter.set_summaries(bv) if item["kind"] == KIND_FILE and item["source"] == path
    ]
    if duplicates and _ask(
        f"{os.path.basename(path)} is already loaded as set {', '.join(duplicates)}. Load it again as a new set?"
    ) != bn.MessageBoxButtonResult.YesButton:
        return
    wait = _analysis_choice(bv)
    if wait is None:
        return
    limits, color, auto, rows, style = _limits(bv), _color_name(bv), _auto_highlight(bv), _row_limit(bv), _style(bv)

    def work(task: Any) -> None:
        _prepare(bv, task, wait)
        _phase(task, f"loading {os.path.basename(path)}")
        # The file is read and mapped without the state lock: the module and base prompts may stay open for
        # long, and other commands on this view must not wait for them.  The set is added under the lock.
        with adapter.state_lock(bv):
            registry, index = adapter.open_state(bv, _cancelled(task))
        result = adapter.load_coverage(
            bv,
            path,
            registry,
            limits=limits,
            choose_module=_choose_module,
            cancelled=_cancelled(task),
            ask_base=_ask_base,
            index=index,
        )
        if adapter.analysis_busy(bv):
            result.warnings.append(
                "the analysis was still running; blocks it finds later are added the next time a command "
                "uses this set"
            )
        with adapter.state_lock(bv):
            registry, current = adapter.open_state(bv, _cancelled(task))
            result = adapter.add_loaded_set(bv, registry, result, current, index, _cancelled(task))
            item = result.coverage_set
            if auto:
                _phase(task, f"highlighting set {item.name}")
                adapter.apply_highlight(
                    bv, registry, item.name, color, index=current, style=style,
                    lister=adapter.instruction_lister(bv), cancelled=_cancelled(task),
                )
                _save_after_highlight(bv, registry)
            else:
                adapter.save_registry(bv, registry)
        adapter.log_info(f"loaded {path} as set {item.name}: {len(item.blocks)} covered blocks")
        adapter.show_report(bv, f"Coverage set {item.name}", adapter.describe_load(result, rows))

    _start("loading coverage", work)


def load_coverage_directory(bv: Any) -> None:
    directory = bn.get_directory_name_input("Directory with coverage files", "")
    if not directory:
        return
    if isinstance(directory, bytes):
        directory = directory.decode("utf-8", "replace")
    choice = _choose("How should the files be loaded?", list(DIRECTORY_MODES))
    if choice is None:
        return
    wait = _analysis_choice(bv)
    if wait is None:
        return
    combine = choice == 0
    limits, color, auto, rows, style = _limits(bv), _color_name(bv), _auto_highlight(bv), _row_limit(bv), _style(bv)

    def work(task: Any) -> None:
        _prepare(bv, task, wait)

        def progress(text: str) -> None:
            _phase(task, text)

        with adapter.state_lock(bv):
            _phase(task, "reading the analysis")
            registry, index = adapter.open_state(bv, _cancelled(task))
            result = adapter.load_directory(
                bv,
                directory,
                registry,
                combine=combine,
                limits=limits,
                cancelled=_cancelled(task),
                progress=progress,
                index=index,
            )
            result.sets = [registry.add(item) for item in result.sets]
            if auto and combine and result.sets:
                _phase(task, f"highlighting set {result.sets[0].name}")
                adapter.apply_highlight(
                    bv, registry, result.sets[0].name, color, index=index, style=style,
                    lister=adapter.instruction_lister(bv), cancelled=_cancelled(task),
                )
                _save_after_highlight(bv, registry)
            else:
                adapter.save_registry(bv, registry)
        adapter.log_info(f"loaded {result.loaded} of {len(result.files)} files from {directory}")
        adapter.show_report(bv, "Coverage directory", adapter.describe_directory_load(result, rows))

    _start("loading a coverage directory", work)


def _legend(items: list[dict[str, Any]]) -> str:
    lines = [f"  {adapter.describe_set(item)}" for item in items[:LEGEND_SETS]]
    if len(items) > LEGEND_SETS:
        lines.append(f"  ... and {len(items) - LEGEND_SETS} more (see List Coverage Sets)")
    return "\n".join(lines)


def combine_coverage_sets(bv: Any) -> None:
    items = adapter.set_summaries(bv)
    if not items:
        _message(NO_SETS)
        return
    if len(items) >= MAX_SETS:  # do not ask for an expression whose result could not be kept
        raise adapter.AdapterError(f"at most {MAX_SETS} coverage sets can be kept; remove some first")
    text = _text_input(
        "Expression over the coverage sets:\n"
        f"{_legend(items)}\n"
        "Operators: | union, & intersection, - difference, ^ symmetric difference, ~ complement, "
        "( ) grouping. ALL is every analysed block; TOUCHED(x) every block of the functions x touches. "
        "As in Python, ~ binds tightest, then -, &, ^ and |. Example: B - A is the code that only B reached.",
        f"{TITLE}: Combine Coverage Sets",
    )
    if text is None or not text.strip():
        return
    node = algebra.parse(text)
    expression = algebra.format_expression(node)
    if len(expression) > algebra.MAX_EXPRESSION_LENGTH:  # the stored form must parse again later
        raise ExpressionError(
            f"the expression is longer than {algebra.MAX_EXPRESSION_LENGTH} characters once written out "
            f"in full ({len(expression)}); use fewer operands"
        )
    # Evaluating over empty sets is instant and reports unknown names before any work starts.
    algebra.evaluate(
        node, {item["name"]: frozenset() for item in items}, universe=frozenset(), touched=lambda blocks: set()
    )
    color, auto, rows, style = _color_name(bv), _auto_highlight(bv), _row_limit(bv), _style(bv)

    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            registry, index = adapter.open_state(bv, _cancelled(task))
            adapter.ensure_room(registry)  # another command may have added a set since the check above
            bindings = registry.bindings_for(node)
            blocks = algebra.evaluate(
                node,
                registry.mapping(),
                universe=index.universe(),
                touched=index.touched,
                cancelled=_cancelled(task),
            )
            names = {written: registry.by_uid(uid).name for written, uid in bindings}  # type: ignore[union-attr]
            source = algebra.format_expression(node, names=names)
            item = registry.add(
                make_set(
                    registry,
                    blocks,
                    kind=KIND_EXPRESSION,
                    source=source,
                    expression=expression,
                    bindings=bindings,
                )
            )
            if auto and item.blocks:
                _phase(task, f"highlighting set {item.name}")
                adapter.apply_highlight(
                    bv, registry, item.name, color, index=index, style=style, cancelled=_cancelled(task)
                )
                _save_after_highlight(bv, registry)
            else:
                adapter.save_registry(bv, registry)
        adapter.log_info(f"set {item.name} = {source}: {len(item.blocks)} blocks")
        notes = [] if item.blocks else [f"the result is empty: no basic block is in {source}"]
        _phase(task, f"building the report of set {item.name}")
        markdown = to_markdown(
            index.function_rows(
                item.blocks, detail=True, instructions=adapter.instruction_lister(bv), cancelled=_cancelled(task)
            ),
            title=f"Coverage set {item.name} = {source}",
            metadata=adapter.set_metadata(item, registry),
            limit=rows,
            order="coverage",
            links=True,
            totals={"blocks": index.block_count, "blocks_covered": len(index.known(item.blocks))},
            notes=notes,
        )
        adapter.show_report(bv, f"Coverage set {item.name}", markdown)

    _start("combining coverage sets", work)


def rename_coverage_set(bv: Any) -> None:
    name = _choose_set(bv, "Coverage set to rename")
    if name is None:
        return
    new = _text_input(f"New name for coverage set {name} (letters, digits and _)", f"{TITLE}: Rename Coverage Set")
    if new is None or not new.strip() or new.strip() == name:
        return
    new = new.strip()
    if not algebra.is_valid_name(new):
        raise adapter.AdapterError(f"{new!r} is not a valid set name: use letters, digits and '_' (at most 64)")
    if algebra.is_reserved_name(new):
        raise adapter.AdapterError(f"{new!r} is a reserved word in expressions; choose another name")

    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            registry = adapter.load_registry(bv)
            try:
                registry.rename(name, new)
            except ValueError as exc:
                raise adapter.AdapterError(str(exc)) from None
            adapter.save_registry(bv, registry)
        _done(f"Renamed coverage set {name} to {new}.")

    _start("renaming a coverage set", work)


def highlight_coverage_set(bv: Any) -> None:
    name = _choose_set(bv, "Coverage set to highlight")
    if name is None:
        return
    color, style = _color_name(bv), _style(bv)

    def work(task: Any) -> None:
        result = None
        with adapter.state_lock(bv):
            registry, index = adapter.open_state(bv, _cancelled(task))
            item = registry.get(name)
            if item.blocks:
                _phase(task, f"highlighting set {name}")
                result = adapter.apply_highlight(
                    bv, registry, name, color, index=index, style=style, lister=adapter.instruction_lister(bv),
                    cancelled=_cancelled(task),
                )
                _save_after_highlight(bv, registry)
        if result is None:  # the message box is shown without the state lock: other commands need not wait for it
            _done(f"Set {name} covers no basic block of the current analysis; nothing was highlighted.")
            return
        restored = f" The previous highlight was removed from {result.restored} blocks." if result.restored else ""
        _done(_highlight_note(result, name) + restored + " Edit > Undo reverts it.")

    _start("highlighting", work)


def clear_highlight(bv: Any) -> None:
    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            registry = adapter.load_registry(bv)
            name = registry.highlight.set_name if registry.highlight is not None else ""
            count = adapter.clear_highlight(bv, registry, _cancelled(task))
            adapter.save_registry(bv, registry)
        if not count:
            _done("Nothing is highlighted by Coverage Explorer any more.")
        else:
            _done(f"Removed the highlight of set {name} from {count} blocks and instructions; their previous colors "
                  "were restored.")

    _start("clearing the highlight", work)


def _report_rows(bv: Any, index: Any, item: Any, cancelled: Callable[[], bool] | None = None) -> list[Any]:
    return index.function_rows(
        item.blocks,
        profile=item.profile,
        instructions=adapter.instruction_lister(bv),
        detail=True,
        block_hits=item.block_hits,
        cancelled=cancelled,
    )


def show_coverage_report(bv: Any) -> None:
    name = _choose_set(bv, "Coverage set to report")
    if name is None:
        return
    rows = _row_limit(bv)

    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            registry, index = adapter.open_state(bv, _cancelled(task))
        item = registry.get(name)
        _phase(task, f"building the report of set {name}")
        markdown = to_markdown(
            _report_rows(bv, index, item, _cancelled(task)),
            title=f"Coverage report: {item.name}",
            metadata=adapter.set_metadata(item, registry),
            limit=rows,
            order="coverage",
            links=True,
            totals={"blocks": index.block_count, "blocks_covered": len(index.known(item.blocks))},
        )
        if item.profile is not None:
            markdown += "\n" + adapter.ranges_markdown(bv, index, item, rows, _cancelled(task))
        adapter.show_report(bv, f"Coverage report {item.name}", markdown)

    _start("building the report", work)


def show_coverage_frontier(bv: Any) -> None:
    name = _choose_set(bv, "Coverage set whose frontier to show")
    if name is None:
        return
    rows = _row_limit(bv)

    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            registry, index = adapter.open_state(bv, _cancelled(task))
        item = registry.get(name)
        _phase(task, f"computing the frontier of set {name}")
        entries = adapter.frontier_entries(bv, index, item.blocks, _cancelled(task))
        markdown = frontier_to_markdown(
            entries,
            title=f"Coverage frontier: {item.name}",
            limit=rows,
            links=True,
            unresolved=index.unresolved_covered(item.blocks),
        )
        adapter.show_report(bv, f"Coverage frontier {item.name}", markdown)

    _start("computing the frontier", work)


def comment_coverage_frontier(bv: Any) -> None:
    name = _choose_set(bv, "Coverage set whose frontier branches get comments")
    if name is None:
        return

    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            registry, index = adapter.open_state(bv, _cancelled(task))
        item = registry.get(name)
        _phase(task, f"computing the frontier of set {name}")
        entries = adapter.frontier_entries(bv, index, item.blocks, _cancelled(task))
        _phase(task, f"commenting the frontier of set {name}")
        # Under the state lock, like Remove Frontier Comments: two runs must not write the comments at once.
        with adapter.state_lock(bv):
            result = adapter.annotate_frontier(bv, entries, item.name, _cancelled(task))
        parts = [f"Commented {result.written} frontier branches of set {name}."]
        if result.removed:
            parts.append(f"Removed {result.removed} frontier comments that were out of date.")
        if result.skipped:
            parts.append(f"{result.skipped} branches that already had another comment were left alone.")
        parts.append("Edit > Undo reverts this; 'Remove Frontier Comments' deletes them later.")
        _done(" ".join(parts))

    _start("commenting the frontier", work)


def remove_frontier_comments(bv: Any) -> None:
    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            count = adapter.remove_frontier_comments(bv, _cancelled(task))
        _done(f"Removed {count} frontier comments." if count else "There are no frontier comments.")

    _start("removing frontier comments", work)


def create_functions_at_unanalysed_coverage(bv: Any) -> None:
    name = _choose_set(bv, "Coverage set whose unanalysed coverage should become functions", kind=KIND_FILE)
    if name is None:
        return
    rows = _row_limit(bv)

    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            registry, index = adapter.open_state(bv, _cancelled(task))
        item = registry.get(name)
        if item.profile is None:
            raise adapter.AdapterError(
                f"set {name} was stored without its coverage ranges (state format 1); load the file again"
            )
        _phase(task, f"looking at the coverage of set {name} outside analysed code")
        found = adapter.unanalysed_coverage(bv, index, item.profile, _cancelled(task))
        if found.inside:
            adapter.show_report(
                bv,
                f"Coverage inside functions ({name})",
                inside_functions_to_markdown(
                    found.inside, title=f"Coverage of set {name} inside existing functions", limit=rows, links=True
                ),
            )
        inside_note = (
            f" {len(found.inside)} {'further ' if found.free else ''}ranges lie between the blocks of existing "
            "functions, probably cases of a "
            "jump table Binary Ninja did not resolve; no function is created there (that would split the function). "
            "The report lists them."
            if found.inside
            else ""
        )
        if not found.free:
            if not found.total:
                _done(f"All coverage of set {name} lies in analysed code.")
            elif not found.inside:
                _done(
                    f"The {found.total} coverage ranges of set {name} outside analysed code are not in executable "
                    "segments; no function was created."
                )
            else:
                _done(f"No function was created for set {name}." + inside_note)
            return
        starts = [start for start, _ in found.free]
        if _ask(
            f"{len(starts)} coverage ranges of set {name} start in executable code that Binary Ninja has not "
            f"analysed. Create a function at the start of each (at most {adapter.MAX_CREATED_FUNCTIONS})?"
            + inside_note
        ) != bn.MessageBoxButtonResult.YesButton:
            return
        before = len(item.blocks)
        _phase(task, "creating functions")
        created, skipped = adapter.create_functions(bv, starts, index, _cancelled(task))
        task.progress = f"{TITLE}: waiting for the analysis of the new functions"
        adapter.wait_for_analysis(bv)
        with adapter.state_lock(bv):
            registry, _ = adapter.open_state(bv, _cancelled(task))
        after = len(registry.get(name).blocks)
        note = f" {skipped} addresses were skipped (not executable, or already code)." if skipped else ""
        left = adapter.not_tried(starts)
        if left:
            note += f" {left} addresses were not tried (at most {adapter.MAX_CREATED_FUNCTIONS} at once)."
        inside = (
            f" {len(found.inside)} ranges inside existing functions were left alone (see the report)."
            if found.inside
            else ""
        )
        _done(
            f"Created {created} functions.{note}{inside} Set {name} now covers {after} basic blocks (before: "
            f"{before}). Edit > Undo removes the functions."
        )

    _start("creating functions", work)


def export_coverage_report(bv: Any) -> None:
    name = _choose_set(bv, "Coverage set to export")
    if name is None:
        return
    choice = _choose("Report format", [label for label, _ in REPORT_FORMATS])
    if choice is None:
        return
    extension = REPORT_FORMATS[choice][1]
    path = bn.get_save_filename_input("Save the coverage report", f"*.{extension}", f"coverage-{name}.{extension}")
    if not path:
        return

    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            registry, index = adapter.open_state(bv, _cancelled(task))
        item = registry.get(name)
        _phase(task, f"building the report of set {name}")
        rows = _report_rows(bv, index, item, _cancelled(task))
        metadata = adapter.set_metadata(item, registry)
        totals = {"blocks": index.block_count, "blocks_covered": len(index.known(item.blocks))}
        if extension == "csv":
            text = to_csv(rows)
        elif extension == "json":
            text = to_json(rows, title=f"Coverage report: {item.name}", metadata=metadata, totals=totals)
        else:
            text = to_markdown(rows, title=f"Coverage report: {item.name}", metadata=metadata, totals=totals)
        adapter.write_file(path, text.encode("utf-8"))
        _done(f"Saved the coverage report of set {name} ({len(rows)} functions) to {path}.")

    _start("exporting the report", work)


def export_coverage_frontier(bv: Any) -> None:
    name = _choose_set(bv, "Coverage set whose frontier to export")
    if name is None:
        return
    choice = _choose("Frontier format", [label for label, _ in REPORT_FORMATS])
    if choice is None:
        return
    extension = REPORT_FORMATS[choice][1]
    path = bn.get_save_filename_input(
        "Save the coverage frontier", f"*.{extension}", f"frontier-{name}.{extension}"
    )
    if not path:
        return

    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            registry, index = adapter.open_state(bv, _cancelled(task))
        item = registry.get(name)
        _phase(task, f"computing the frontier of set {name}")
        entries = adapter.frontier_entries(bv, index, item.blocks, _cancelled(task))
        unresolved = index.unresolved_covered(item.blocks)
        if extension == "csv":
            text = frontier_to_csv(entries)
        elif extension == "json":
            text = frontier_to_json(
                entries, title=f"Coverage frontier: {item.name}", metadata=adapter.set_metadata(item, registry),
                unresolved=unresolved,
            )
        else:
            text = frontier_to_markdown(entries, title=f"Coverage frontier: {item.name}", unresolved=unresolved)
        adapter.write_file(path, text.encode("utf-8"))
        note = frontier_reach_note(entries)
        _done(f"Saved the frontier of set {name} ({len(entries)} blocks) to {path}." + (f" {note}" if note else ""))

    _start("exporting the frontier", work)


def export_coverage_set(bv: Any) -> None:
    name = _choose_set(bv, "Coverage set to save as a coverage file")
    if name is None:
        return
    choice = _choose("Coverage file format", [label for label, _, _ in COVERAGE_FORMATS])
    if choice is None:
        return
    label, source_format, extension = COVERAGE_FORMATS[choice]
    path = bn.get_save_filename_input("Save the coverage file", f"*.{extension}", f"coverage-{name}.{extension}")
    if not path:
        return

    def work(task: Any) -> None:
        _phase(task, "reading the analysis")
        with adapter.state_lock(bv):
            registry, index = adapter.open_state(bv, _cancelled(task))
        item = registry.get(name)
        _phase(task, f"exporting set {name}")
        result = adapter.export_set(bv, item, index, source_format, _cancelled(task))
        adapter.write_file(path, result.data)
        _done(f"Saved {result.records} records of set {name} as {label} to {path}.{_skipped_note(result)}")

    _start("exporting the coverage set", work)


def remove_coverage_set(bv: Any) -> None:
    name = _choose_set(bv, "Coverage set to remove")
    if name is None:
        return
    users = [item["name"] for item in adapter.set_summaries(bv) if name in item.get("operands", [])]
    question = f"Remove coverage set {name}?"
    if users:
        question += (
            f"\n\nSets {', '.join(users)} were computed from it; they keep their blocks but are no longer "
            "recomputed after reanalysis."
        )
    if _ask(question) != bn.MessageBoxButtonResult.YesButton:
        return

    def work(task: Any) -> None:
        cleared = 0
        with adapter.state_lock(bv):
            registry = adapter.load_registry(bv)
            if registry.highlight is not None and registry.highlight.set_name == name:
                cleared = adapter.clear_highlight(bv, registry, _cancelled(task))
            registry.remove(name)
            adapter.save_registry(bv, registry)
        _done(f"Removed coverage set {name}" + (f" and its highlight ({cleared} blocks)." if cleared else "."))

    _start("removing a coverage set", work)


def list_coverage_sets(bv: Any) -> None:
    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            registry, index = adapter.open_state(bv, _cancelled(task))
            # Saving also rebuilds a missing or invalid summary of the sets (see set_summaries).
            if adapter.validate_highlight(bv, registry) or (len(registry) and adapter.stored_summaries(bv) is None):
                adapter.save_registry(bv, registry)
        adapter.show_report(bv, "Coverage sets", adapter.sets_markdown(registry, index.block_count))

    _start("listing coverage sets", work)


def coverage_at_address(bv: Any, address: int) -> None:
    if not adapter.set_count(bv):
        _message(NO_SETS)
        return

    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            registry, blocks_of = adapter.query_state(bv, adapter.functions_at(bv, address), _cancelled(task))
        result = adapter.coverage_at(bv, registry, address, blocks_of)
        if not result.blocks:
            _message(f"No basic block contains {address:#x}.")
            return
        where = "; ".join(f"{start:#x}-{end:#x} in {name}" for start, end, name in result.blocks)
        lines = [f"{address:#x} is in the basic block {where}.", ""]
        for set_name, state, hits in result.sets:
            suffix = f" ({hits} hits)" if hits > 1 else ""
            lines.append(f"{set_name}: {state}{suffix}")
        _message("\n".join(lines))

    _start("looking up coverage", work)


def function_coverage(bv: Any, function: Any) -> None:
    if not adapter.set_count(bv):
        _message(NO_SETS)
        return

    def work(task: Any) -> None:
        with adapter.state_lock(bv):
            registry, blocks_of = adapter.query_state(bv, [function], _cancelled(task))
        name = adapter.function_name(function)
        lines = [
            f"# Coverage of {markdown_escape(name)}",
            "",
            "| Set | Covered | Blocks | Coverage | Instructions | Bytes | Hits | Source |",
            "|---|---:|---:|---:|---:|---:|---:|---|",
        ]
        for item, row in adapter.function_coverage(bv, registry, function, blocks_of):
            detail = row.detail
            instructions = (
                f"{detail.instructions_covered}/{detail.instructions_total}"
                if detail is not None and detail.instructions_total is not None
                else ""
            )
            size = f"{detail.bytes_covered}/{detail.bytes_total}" if detail is not None else ""
            hits = str(detail.hits) if detail is not None and detail.hits is not None else ""
            lines.append(
                f"| {markdown_escape(item.name)} | {row.coverage.covered_blocks} | {row.coverage.total_blocks} | "
                f"{row.coverage.pct:.2f}% | {instructions} | {size} | {hits} | {markdown_escape(item.source_name)} |"
            )
        adapter.show_report(bv, f"Coverage of {name}", "\n".join(lines) + "\n")

    _start("computing function coverage", work)


_GLOBAL_COMMANDS: tuple[tuple[str, str, Callable[..., Any], Callable[..., bool] | None], ...] = (
    (
        "Load Coverage File...",
        "Load a drcov, module+offset or address-list coverage file as a new coverage set",
        load_coverage_file,
        None,
    ),
    (
        "Load Coverage Directory...",
        "Load every coverage file of a directory as one combined set or one set per file",
        load_coverage_directory,
        None,
    ),
    (
        "Combine Coverage Sets...",
        "Create a coverage set from an expression such as B - A or ALL - (A | B)",
        combine_coverage_sets,
        _has_sets,
    ),
    ("Rename Coverage Set...", "Give a coverage set a new name", rename_coverage_set, _has_sets),
    ("Highlight Coverage Set...", "Highlight the basic blocks of a coverage set", highlight_coverage_set, _has_sets),
    (
        "Clear Highlight",
        "Remove the highlight applied by Coverage Explorer and restore the previous colors",
        clear_highlight,
        _has_highlight,
    ),
    (
        "Show Coverage Report...",
        "Show per-function block, instruction and byte coverage of a coverage set",
        show_coverage_report,
        _has_sets,
    ),
    (
        "Show Coverage Frontier...",
        "List covered blocks with uncovered successors, most uncovered code first",
        show_coverage_frontier,
        _has_sets,
    ),
    (
        "Comment Coverage Frontier...",
        "Comment the branch of every frontier block of a coverage set",
        comment_coverage_frontier,
        _has_sets,
    ),
    (
        "Remove Frontier Comments",
        "Delete every comment written by Comment Coverage Frontier",
        remove_frontier_comments,
        lambda bv: adapter.frontier_comment_count(bv) > 0 or _has_sets(bv),
    ),
    (
        "Create Functions at Unanalysed Coverage...",
        "Create functions where executed code lies outside the analysis",
        create_functions_at_unanalysed_coverage,
        _has_sets,
    ),
    (
        "Export Coverage Report...",
        "Save per-function coverage as CSV, JSON or Markdown",
        export_coverage_report,
        _has_sets,
    ),
    (
        "Export Coverage Frontier...",
        "Save the frontier of a coverage set as CSV, JSON or Markdown",
        export_coverage_frontier,
        _has_sets,
    ),
    (
        "Export Coverage Set...",
        "Save a coverage set as a drcov, module+offset or address-list file",
        export_coverage_set,
        _has_sets,
    ),
    ("Remove Coverage Set...", "Delete a coverage set", remove_coverage_set, _has_sets),
    ("List Coverage Sets", "Show the loaded and computed coverage sets", list_coverage_sets, _has_sets),
)

ADDRESS_COMMAND = "Show Coverage at Address"
FUNCTION_COMMAND = "Show Function Coverage"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        if settings.contains(key):
            continue
        if not settings.register_setting(key, json.dumps(properties)):
            adapter.log_warn(f"could not register the setting {key}")


def register() -> bool:
    """Register settings and commands once; later calls do nothing and return False."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    _register_settings()
    adapter.watch_view_closes()  # in the UI, keep the index of the analysis from one command to the next
    for label, description, action, is_valid in _GLOBAL_COMMANDS:
        bn.PluginCommand.register(MENU + label, description, _guarded(action), _valid(is_valid) if is_valid else None)
    bn.PluginCommand.register_for_address(
        MENU + ADDRESS_COMMAND,
        "Show whether each coverage set covers the instruction at this address",
        _guarded(coverage_at_address),
        _valid(lambda bv, address: _has_sets(bv)),
    )
    bn.PluginCommand.register_for_function(
        MENU + FUNCTION_COMMAND,
        "Show the block, instruction and byte coverage of this function in every coverage set",
        _guarded(function_coverage),
        _valid(lambda bv, function: _has_sets(bv)),
    )
    return True
