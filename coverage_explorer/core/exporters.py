"""CSV, JSON and Markdown renderings of coverage reports and of the frontier.

Exported rows are sorted by address (then name) so equal input always gives
identical output.  Reports shown inside Binary Ninja can instead list the
touched functions first (``order="coverage"``) and link addresses with
``binaryninja://?expr=`` URLs so that a click navigates there.  Function
names come from the analysed binary and are treated as untrusted: CSV cells
that a spreadsheet would run as a formula are prefixed with ``'`` and
Markdown cells are escaped.
"""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Iterable, Mapping, Sequence, Union

from .index import FRONTIER_BUDGET
from .models import FrontierEntry, FunctionRow

__all__ = [
    "CSV_COLUMNS",
    "FRONTIER_CSV_COLUMNS",
    "FRONTIER_FORMAT",
    "INSIDE_FUNCTIONS_NOTE",
    "LINK_PREFIX",
    "ORDER_ADDRESS",
    "ORDER_COVERAGE",
    "REPORT_FORMAT",
    "REPORT_VERSION",
    "address_link",
    "frontier_to_csv",
    "frontier_to_json",
    "frontier_reach_note",
    "frontier_to_markdown",
    "inside_functions_to_markdown",
    "markdown_escape",
    "ranges_to_markdown",
    "sorted_rows",
    "summarize",
    "to_csv",
    "to_json",
    "to_markdown",
]

REPORT_FORMAT = "coverage-explorer-report"
FRONTIER_FORMAT = "coverage-explorer-frontier"
REPORT_VERSION = 2
LINK_PREFIX = "binaryninja://?expr="
ORDER_ADDRESS = "address"
ORDER_COVERAGE = "coverage"

MetadataValue = Union[str, int, float, bool, None]

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]{}()#+!|~-])")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
CSV_COLUMNS = (
    "address",
    "name",
    "covered_blocks",
    "total_blocks",
    "percent",
    "covered_instructions",
    "total_instructions",
    "covered_bytes",
    "total_bytes",
    "partial_blocks",
    "max_hits",
)
FRONTIER_CSV_COLUMNS = (
    "block",
    "branch",
    "function_address",
    "function",
    "uncovered_successor",
    "uncovered_blocks_behind_successor",
    "uncovered_blocks_behind_block",
)


def _count(number: int, singular: str, plural: str) -> str:
    return f"{number} {singular if number == 1 else plural}"


def address_link(address: int, text: str | None = None) -> str:
    """A Markdown link that navigates Binary Ninja to ``address``."""
    label = f"`{address:#x}`" if text is None else text
    return f"[{label}]({LINK_PREFIX}{address:#x})"


def sorted_rows(rows: Iterable[FunctionRow], order: str = ORDER_ADDRESS) -> list[FunctionRow]:
    """Rows by address, or (``order="coverage"``) touched functions first, most covered first."""
    if order == ORDER_ADDRESS:
        return sorted(rows, key=lambda row: (row.address, row.name))
    if order == ORDER_COVERAGE:
        return sorted(
            rows,
            key=lambda row: (
                row.coverage.covered_blocks == 0,
                -row.coverage.pct,
                -row.coverage.uncovered_blocks,
                row.address,
                row.name,
            ),
        )
    raise ValueError(f"unknown row order {order!r}")


def summarize(
    rows: Iterable[FunctionRow], *, blocks: int | None = None, blocks_covered: int | None = None
) -> dict[str, int | float]:
    """Totals over ``rows``: functions, covered functions, blocks, covered blocks, percent.

    A block shared by several functions is counted once per function unless
    the unique totals ``blocks`` and ``blocks_covered`` are passed.
    """
    functions = covered_functions = block_sum = covered_sum = 0
    for row in rows:
        functions += 1
        block_sum += row.coverage.total_blocks
        covered_sum += row.coverage.covered_blocks
        if row.coverage.covered_blocks:
            covered_functions += 1
    if blocks is not None and blocks_covered is not None:
        if not 0 <= blocks_covered <= blocks:
            raise ValueError("invalid block totals")
        block_sum, covered_sum = blocks, blocks_covered
    percent = round(100.0 * covered_sum / block_sum, 2) if block_sum else 0.0
    return {
        "functions": functions,
        "functions_covered": covered_functions,
        "blocks": block_sum,
        "blocks_covered": covered_sum,
        "percent": percent,
    }


def _percent(row: FunctionRow) -> str:
    return f"{row.coverage.pct:.2f}"


def _csv_cell(text: str, sanitize: bool) -> str:
    if sanitize and text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


class _RowWriter:
    """``csv.writer`` that quotes every field of a row holding a carriage return or line feed.

    With ``lineterminator="\\n"``, Python 3.10's minimal quoting quotes only
    the line terminator's own characters, so a bare ``\\r`` in a field (a
    function name may hold one) is written unquoted and the CSV no longer
    reads back.  Python 3.11+ quotes it; quoting such rows in full gives the
    same, valid CSV on every version.
    """

    def __init__(self, stream: io.StringIO) -> None:
        self._minimal = csv.writer(stream, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
        self._quoted = csv.writer(stream, lineterminator="\n", quoting=csv.QUOTE_ALL)

    def writerow(self, row: Sequence[object]) -> None:
        breaks = any("\r" in text or "\n" in text for text in map(str, row))
        (self._quoted if breaks else self._minimal).writerow(row)


def _optional(value: int | None) -> str | int:
    return "" if value is None else value


def _detail_cells(row: FunctionRow) -> list[str | int]:
    detail = row.detail
    if detail is None:
        return ["", "", "", "", "", ""]
    return [
        _optional(detail.instructions_covered),
        _optional(detail.instructions_total),
        detail.bytes_covered,
        detail.bytes_total,
        detail.partial_blocks,
        _optional(detail.hits),
    ]


def to_csv(rows: Iterable[FunctionRow], *, sanitize: bool = True) -> str:
    """One line per function: address, name, block, instruction and byte coverage, hits.

    Detail columns are empty when unknown (for example the instructions of an
    untouched function).
    """
    buffer = io.StringIO()
    writer = _RowWriter(buffer)
    writer.writerow(CSV_COLUMNS)
    for row in sorted_rows(rows):
        writer.writerow(
            [
                f"{row.address:#x}",
                _csv_cell(row.name, sanitize),
                row.coverage.covered_blocks,
                row.coverage.total_blocks,
                _percent(row),
                *_detail_cells(row),
            ]
        )
    return buffer.getvalue()


def _check_metadata(metadata: Mapping[str, MetadataValue] | None) -> dict[str, MetadataValue]:
    result: dict[str, MetadataValue] = {}
    for key, value in (metadata or {}).items():
        if not isinstance(key, str):
            raise TypeError("metadata keys must be strings")
        if value is not None and not isinstance(value, (str, int, float, bool)):
            raise TypeError(f"metadata value for {key!r} must be a string, number, boolean or None")
        result[key] = value
    return result


def _json_row(row: FunctionRow) -> dict[str, object]:
    detail = row.detail
    return {
        "address": f"{row.address:#x}",
        "name": row.name,
        "covered_blocks": row.coverage.covered_blocks,
        "total_blocks": row.coverage.total_blocks,
        "percent": round(row.coverage.pct, 2),
        "covered_instructions": None if detail is None else detail.instructions_covered,
        "total_instructions": None if detail is None else detail.instructions_total,
        "covered_bytes": None if detail is None else detail.bytes_covered,
        "total_bytes": None if detail is None else detail.bytes_total,
        "partial_blocks": None if detail is None else detail.partial_blocks,
        "max_hits": None if detail is None else detail.hits,
    }


def to_json(
    rows: Iterable[FunctionRow],
    *,
    title: str = "",
    metadata: Mapping[str, MetadataValue] | None = None,
    totals: Mapping[str, int] | None = None,
) -> str:
    """A self-describing JSON document with a summary and one object per function.

    ``totals`` (``{"blocks": ..., "blocks_covered": ...}``) gives the unique
    block totals for the summary.
    """
    ordered = sorted_rows(rows)
    document = {
        "format": REPORT_FORMAT,
        "version": REPORT_VERSION,
        "title": title,
        "metadata": _check_metadata(metadata),
        "summary": summarize(ordered, **_totals(totals)),
        "functions": [_json_row(row) for row in ordered],
    }
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"


def _totals(totals: Mapping[str, int] | None) -> dict[str, int]:
    if totals is None:
        return {}
    return {"blocks": int(totals["blocks"]), "blocks_covered": int(totals["blocks_covered"])}


def markdown_escape(text: str) -> str:
    """Escape ``text`` for a Markdown table cell (formatting, HTML and line breaks)."""
    text = _CONTROL.sub(" ", str(text))
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MARKDOWN_SPECIAL.sub(r"\\\1", text)


def _metadata_lines(metadata: Mapping[str, MetadataValue] | None) -> list[str]:
    items = _check_metadata(metadata)
    if not items:
        return []
    lines = ["| Property | Value |", "|---|---|"]
    lines += [f"| {markdown_escape(key)} | {markdown_escape(str(value))} |" for key, value in items.items()]
    return lines + [""]


def _check_limit(limit: int | None) -> None:
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 0):
        raise ValueError(f"invalid row limit {limit!r}")


def _limit_rows(rows: Sequence[object], limit: int | None) -> tuple[Sequence[object], int]:
    _check_limit(limit)
    if limit is None:
        return rows, 0
    return rows[:limit], max(0, len(rows) - limit)


def _ratio(covered: int | None, total: int | None) -> str:
    if covered is None or total is None:
        return ""
    return f"{covered}/{total}"


def _function_cell(row: FunctionRow, links: bool) -> str:
    name = markdown_escape(row.name)
    return address_link(row.address, name) if links and name else name


def _row_line(row: FunctionRow, links: bool, with_detail: bool) -> str:
    address = address_link(row.address) if links else f"`{row.address:#x}`"
    cells = [
        address,
        _function_cell(row, links),
        str(row.coverage.covered_blocks),
        str(row.coverage.total_blocks),
        f"{_percent(row)}%",
    ]
    if with_detail:
        detail = row.detail
        if detail is None:
            cells += ["", "", ""]
        else:
            cells += [
                _ratio(detail.instructions_covered, detail.instructions_total),
                _ratio(detail.bytes_covered, detail.bytes_total),
                "" if detail.hits is None else str(detail.hits),
            ]
    return "| " + " | ".join(cells) + " |"


def _table_header(with_detail: bool) -> list[str]:
    if with_detail:
        return [
            "| Address | Function | Covered | Blocks | Coverage | Instructions | Bytes | Hits |",
            "|---|---|---:|---:|---:|---:|---:|---:|",
        ]
    return ["| Address | Function | Covered | Blocks | Coverage |", "|---|---|---:|---:|---:|"]


def to_markdown(
    rows: Iterable[FunctionRow],
    *,
    title: str = "Coverage report",
    metadata: Mapping[str, MetadataValue] | None = None,
    limit: int | None = None,
    order: str = ORDER_ADDRESS,
    links: bool = False,
    totals: Mapping[str, int] | None = None,
    notes: Sequence[str] = (),
) -> str:
    """A Markdown report: optional metadata table, summary line and function table.

    With ``order="address"`` one table lists every function by address.  With
    ``order="coverage"`` touched functions come first (most covered first) in
    their own section, followed by the untouched ones.  At most ``limit``
    function rows are listed in all (all when ``None``); the summary always
    covers every row.  ``links`` makes addresses and names navigable;
    ``totals`` gives unique block totals (see :func:`summarize`); ``notes``
    are shown as a list of warnings after the summary.
    """
    ordered = sorted_rows(rows, order)
    _check_limit(limit)
    summary = summarize(ordered, **_totals(totals))
    lines = [f"# {markdown_escape(title)}", ""]
    lines += _metadata_lines(metadata)
    lines.append(
        f"**Summary:** {summary['functions_covered']} of {summary['functions']} functions touched, "
        f"{summary['blocks_covered']} of {summary['blocks']} basic blocks covered ({summary['percent']:.2f}%)."
    )
    lines.append("")
    if notes:
        lines += ["## Warnings", ""] + [f"- {markdown_escape(note)}" for note in notes] + [""]
    if not ordered:
        lines.append("No functions.")
        return "\n".join(lines) + "\n"
    with_detail = any(row.detail is not None for row in ordered)
    if order == ORDER_ADDRESS:
        shown, omitted = _limit_rows(ordered, limit)
        lines += _table_header(with_detail)
        lines += [_row_line(row, links, with_detail) for row in shown]  # type: ignore[arg-type]
        if omitted:
            lines += [
                "",
                f"{_count(omitted, 'more function is', 'more functions are')} not shown; "
                "export the report to see every row.",
            ]
        return "\n".join(lines) + "\n"
    touched = [row for row in ordered if row.coverage.covered_blocks]
    untouched = [row for row in ordered if not row.coverage.covered_blocks]
    remaining = limit
    for heading, group in (("Touched functions", touched), ("Untouched functions", untouched)):
        if not group:
            continue
        shown, omitted = _limit_rows(group, remaining)
        if remaining is not None:
            remaining -= len(shown)
        count = f"{len(group)}" if not omitted else f"{len(shown)} of {len(group)} shown"
        lines += [f"## {heading} ({count})", ""]
        if shown:
            lines += _table_header(with_detail)
            lines += [_row_line(row, links, with_detail) for row in shown]  # type: ignore[arg-type]
            lines.append("")
        if omitted:
            lines += [
                f"{_count(omitted, 'more function is', 'more functions are')} not shown; "
                "export the report to see every row.",
                "",
            ]
    return "\n".join(lines).rstrip("\n") + "\n"


def ranges_to_markdown(
    ranges: Sequence[tuple[int, int, str]], *, title: str, limit: int | None = None, links: bool = False
) -> str:
    """A Markdown section listing ``(start, end, section name)`` address ranges."""
    lines = [f"## {markdown_escape(title)} ({len(ranges)})", ""]
    if not ranges:
        return "\n".join(lines + ["None.", ""]) + "\n"
    shown, omitted = _limit_rows(ranges, limit)
    lines += ["| Address | Size | Section |", "|---|---:|---|"]
    for start, end, section in shown:  # type: ignore[misc]
        address = address_link(start) if links else f"`{start:#x}`"
        lines.append(f"| {address} | {end - start} | {markdown_escape(section)} |")
    if omitted:
        lines += ["", f"{_count(omitted, 'more range is', 'more ranges are')} not shown."]
    return "\n".join(lines) + "\n"


INSIDE_FUNCTIONS_NOTE = (
    "These executed ranges lie between the basic blocks of an existing function. That is typical of the cases "
    "of a jump table (switch) whose indirect branch Binary Ninja did not resolve: the code belongs to that "
    "function, and creating a separate function there would split it. Make Binary Ninja follow the branch "
    "instead, for example by giving the jump table a correct type or by adding the missing targets with "
    "Function.set_user_indirect_branches; the coverage is mapped onto the new blocks the next time a command "
    "uses the set."
)


def inside_functions_to_markdown(
    entries: Sequence[tuple[int, int, int, str]],
    *,
    title: str = "Coverage inside existing functions",
    limit: int | None = None,
    links: bool = False,
) -> str:
    """A Markdown report of ``(start, end, function start, function name)`` ranges inside existing functions."""
    lines = [f"# {markdown_escape(title)} ({len(entries)})", "", INSIDE_FUNCTIONS_NOTE, ""]
    if not entries:
        return "\n".join(lines + ["None.", ""]) + "\n"
    shown, omitted = _limit_rows(entries, limit)
    lines += ["| Address | Size | Function |", "|---|---:|---|"]
    for start, end, function, name in shown:  # type: ignore[misc]
        address = address_link(start) if links else f"`{start:#x}`"
        label = markdown_escape(name) if name else f"`{function:#x}`"
        owner = address_link(function, label) if links else label
        lines.append(f"| {address} | {end - start} | {owner} |")
    if omitted:
        lines += ["", f"{_count(omitted, 'more range is', 'more ranges are')} not shown."]
    return "\n".join(lines) + "\n"


def _frontier_order(entries: Iterable[FrontierEntry], by_reach: bool) -> list[FrontierEntry]:
    if by_reach:
        return sorted(
            entries,
            key=lambda entry: (-(entry.behind if entry.behind is not None else -1), entry.block, entry.function),
        )
    return sorted(entries, key=lambda entry: (entry.block, entry.function))


def frontier_reach_note(entries: Iterable[FrontierEntry]) -> str:
    """A sentence saying for how many frontier blocks the reach estimate ran out of budget, or ``""``."""
    missing = sum(1 for entry in entries if entry.unestimated)
    if not missing:
        return ""
    return (
        f"Reach was not estimated for at least {_count(missing, 'frontier block', 'frontier blocks')} "
        f"(the budget of {FRONTIER_BUDGET} visited blocks was exhausted)."
    )


def frontier_to_markdown(
    entries: Iterable[FrontierEntry],
    *,
    title: str = "Coverage frontier",
    limit: int | None = None,
    links: bool = False,
    unresolved: Sequence[tuple[int, int, str]] = (),
) -> str:
    """A Markdown table of frontier blocks and their uncovered successors.

    When the entries carry reach estimates they are listed with the most
    uncovered code behind them first, with an extra column; ``unresolved``
    lists covered blocks that end in a branch Binary Ninja did not resolve.
    """
    entries = list(entries)
    by_reach = any(entry.behind is not None or entry.unestimated for entry in entries)
    ordered = _frontier_order(entries, by_reach)
    lines = [f"# {markdown_escape(title)}", ""]

    def link(address: int) -> str:
        return address_link(address) if links else f"`{address:#x}`"

    if not ordered:
        lines.append("No covered block has an uncovered successor.")
    else:
        edges = sum(len(entry.uncovered_successors) for entry in ordered)
        lines += [
            f"{_count(len(ordered), 'covered block has', 'covered blocks have')} "
            f"{_count(edges, 'edge', 'edges')} into uncovered blocks.",
            "",
        ]
        if by_reach:
            lines += [
                "Listed by the number of uncovered blocks that can be reached through each frontier block.",
                "",
            ]
        reach_note = frontier_reach_note(ordered)
        if reach_note:
            lines += [reach_note, ""]
        shown, omitted = _limit_rows(ordered, limit)
        if by_reach:
            lines += [
                "| Block | Function | Uncovered successors | Uncovered blocks behind |",
                "|---|---|---|---:|",
            ]
        else:
            lines += ["| Block | Function | Uncovered successors |", "|---|---|---|"]
        for entry in shown:
            assert isinstance(entry, FrontierEntry)
            if entry.reachable:
                successors = ", ".join(
                    f"{link(address)} ({count})"
                    for address, count in zip(entry.uncovered_successors, entry.reachable, strict=True)
                )
            else:
                successors = ", ".join(link(address) for address in entry.uncovered_successors)
            function = markdown_escape(entry.function_name)
            if links and function:
                function = address_link(entry.function, function)
            cells = [link(entry.block), function, successors]
            if by_reach:
                cells.append("" if entry.behind is None else str(entry.behind))
            lines.append("| " + " | ".join(cells) + " |")
        if omitted:
            lines += ["", f"{_count(omitted, 'more frontier block is', 'more frontier blocks are')} not shown."]
    if unresolved:
        lines += [
            "",
            f"## Covered blocks ending in an unresolved branch ({len(unresolved)})",
            "",
            "Binary Ninja could not determine where these branches go (for example an indirect jump), "
            "so code behind them may be missing from the analysis.",
            "",
            "| Block | Function |",
            "|---|---|",
        ]
        shown_unresolved, omitted_unresolved = _limit_rows(unresolved, limit)
        for block, function, name in shown_unresolved:  # type: ignore[misc]
            label = markdown_escape(name)
            if links and label:
                label = address_link(function, label)
            lines.append(f"| {link(block)} | {label} |")
        if omitted_unresolved:
            lines += ["", f"{_count(omitted_unresolved, 'more block is', 'more blocks are')} not shown."]
    return "\n".join(lines) + "\n"


def frontier_to_csv(entries: Iterable[FrontierEntry], *, sanitize: bool = True) -> str:
    """One line per frontier edge: block, branch, function, uncovered successor and reach estimates."""
    buffer = io.StringIO()
    writer = _RowWriter(buffer)
    writer.writerow(FRONTIER_CSV_COLUMNS)
    for entry in _frontier_order(entries, False):
        counts = entry.reachable or ("",) * len(entry.uncovered_successors)
        for successor, count in zip(entry.uncovered_successors, counts, strict=True):
            writer.writerow(
                [
                    f"{entry.block:#x}",
                    "" if entry.branch is None else f"{entry.branch:#x}",
                    f"{entry.function:#x}",
                    _csv_cell(entry.function_name, sanitize),
                    f"{successor:#x}",
                    count,
                    "" if entry.behind is None else entry.behind,
                ]
            )
    return buffer.getvalue()


def frontier_to_json(
    entries: Iterable[FrontierEntry],
    *,
    title: str = "",
    metadata: Mapping[str, MetadataValue] | None = None,
    unresolved: Sequence[tuple[int, int, str]] = (),
) -> str:
    """A self-describing JSON document with one object per frontier block."""
    ordered = _frontier_order(entries, False)
    document = {
        "format": FRONTIER_FORMAT,
        "reach_not_estimated": sum(1 for entry in ordered if entry.unestimated),
        "version": REPORT_VERSION,
        "title": title,
        "metadata": _check_metadata(metadata),
        "frontier": [
            {
                "block": f"{entry.block:#x}",
                "branch": None if entry.branch is None else f"{entry.branch:#x}",
                "function_address": f"{entry.function:#x}",
                "function": entry.function_name,
                "uncovered_successors": [
                    {
                        "address": f"{successor:#x}",
                        "uncovered_blocks_behind": entry.reachable[position] if entry.reachable else None,
                    }
                    for position, successor in enumerate(entry.uncovered_successors)
                ],
                "uncovered_blocks_behind": entry.behind,
            }
            for entry in ordered
        ],
        "unresolved_branches": [
            {"block": f"{block:#x}", "function_address": f"{function:#x}", "function": name}
            for block, function, name in unresolved
        ],
    }
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
