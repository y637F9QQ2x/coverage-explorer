"""CSV, JSON and Markdown exporters."""

from __future__ import annotations

import csv
import io
import json

import pytest

from coverage_explorer.core.exporters import (
    CSV_COLUMNS,
    FRONTIER_CSV_COLUMNS,
    FRONTIER_FORMAT,
    LINK_PREFIX,
    ORDER_COVERAGE,
    REPORT_FORMAT,
    address_link,
    frontier_to_csv,
    frontier_to_json,
    frontier_to_markdown,
    markdown_escape,
    ranges_to_markdown,
    sorted_rows,
    summarize,
    to_csv,
    to_json,
    to_markdown,
)
from coverage_explorer.core.models import FrontierEntry, FuncCoverage, FunctionRow, RowDetail


def row(address: int, name: str, total: int, covered: int) -> FunctionRow:
    return FunctionRow(address, name, FuncCoverage.from_counts(total, covered))


ROWS = [row(0x402000, "loop", 3, 0), row(0x401000, "main", 4, 3), row(0x403000, "leaf", 1, 1)]


def test_summarize():
    assert summarize(ROWS) == {
        "functions": 3,
        "functions_covered": 2,
        "blocks": 8,
        "blocks_covered": 4,
        "percent": 50.0,
    }
    assert summarize([]) == {"functions": 0, "functions_covered": 0, "blocks": 0, "blocks_covered": 0, "percent": 0.0}
    assert summarize([row(1, "a", 3, 1)])["percent"] == 33.33


def test_csv_known_answer():
    assert to_csv(ROWS) == (
        "address,name,covered_blocks,total_blocks,percent,covered_instructions,total_instructions,"
        "covered_bytes,total_bytes,partial_blocks,max_hits\n"
        "0x401000,main,3,4,75.00,,,,,,\n"
        "0x402000,loop,0,3,0.00,,,,,,\n"
        "0x403000,leaf,1,1,100.00,,,,,,\n"
    )
    assert to_csv([]) == ",".join(CSV_COLUMNS) + "\n"


def test_csv_quotes_and_formula_protection():
    rows = [
        row(1, '=HYPERLINK("http://x")', 1, 0),
        row(2, "+cmd", 1, 0),
        row(3, "-[NSObject init]", 1, 0),
        row(4, "@sum", 1, 0),
        row(5, "a,b", 1, 0),
        row(6, 'say "hi"', 1, 0),
        row(7, "line\nbreak", 1, 0),
        row(8, "\tTab", 1, 0),
    ]
    parsed = list(csv.reader(io.StringIO(to_csv(rows))))
    names = [line[1] for line in parsed[1:]]
    assert names == [
        '\'=HYPERLINK("http://x")',
        "'+cmd",
        "'-[NSObject init]",
        "'@sum",
        "a,b",
        'say "hi"',
        "line\nbreak",
        "'\tTab",
    ]
    raw = [line[1] for line in list(csv.reader(io.StringIO(to_csv(rows, sanitize=False))))[1:]]
    assert raw[2] == "-[NSObject init]" and raw[0].startswith("=")


LINE_BREAK_NAMES = ["a\rb", "c\nd", 'e"f', "\rg"]
READ_BACK = ["a\rb", "c\nd", 'e"f', "'\rg"]  # a leading CR is also a formula prefix


def test_csv_rows_with_carriage_returns_read_back_on_every_python_version():
    # Python 3.10's minimal quoting leaves a bare CR unquoted when the line terminator is LF; such a row splits.
    rows = [row(number + 1, name, 2, 1) for number, name in enumerate(LINE_BREAK_NAMES)]
    parsed = list(csv.reader(io.StringIO(to_csv(rows), newline="")))
    assert parsed[0] == list(CSV_COLUMNS) and len(parsed) == 1 + len(rows)
    assert [line[1] for line in parsed[1:]] == READ_BACK
    assert [line[0] for line in parsed[1:]] == ["0x1", "0x2", "0x3", "0x4"]
    assert all(line[2:5] == ["1", "2", "50.00"] for line in parsed[1:])
    assert to_csv([row(5, "plain", 1, 1)]).splitlines()[1] == "0x5,plain,1,1,100.00,,,,,,"  # others: minimal quoting


def test_frontier_csv_rows_with_carriage_returns_read_back():
    entries = [
        FrontierEntry(0x1000 * (number + 1), 0x1000 * (number + 1), name, (0x1000 * (number + 1) + 4,))
        for number, name in enumerate(LINE_BREAK_NAMES)
    ]
    parsed = list(csv.reader(io.StringIO(frontier_to_csv(entries), newline="")))
    assert parsed[0] == list(FRONTIER_CSV_COLUMNS) and len(parsed) == 1 + len(entries)
    assert [line[3] for line in parsed[1:]] == READ_BACK
    assert [line[4] for line in parsed[1:]] == ["0x1004", "0x2004", "0x3004", "0x4004"]


def test_json_structure_and_determinism():
    text = to_json(
        ROWS, title="Coverage report: A", metadata={"Set": "A", "Records": 12, "Ratio": 0.5, "Flag": True, "None": None}
    )
    document = json.loads(text)
    assert document["format"] == REPORT_FORMAT and document["version"] == 2
    assert document["title"] == "Coverage report: A"
    assert document["metadata"] == {"Set": "A", "Records": 12, "Ratio": 0.5, "Flag": True, "None": None}
    assert document["summary"]["blocks_covered"] == 4
    assert [entry["address"] for entry in document["functions"]] == ["0x401000", "0x402000", "0x403000"]
    assert document["functions"][0] == {
        "address": "0x401000",
        "name": "main",
        "covered_blocks": 3,
        "total_blocks": 4,
        "percent": 75.0,
        "covered_instructions": None,
        "total_instructions": None,
        "covered_bytes": None,
        "total_bytes": None,
        "partial_blocks": None,
        "max_hits": None,
    }
    assert (
        to_json(
            list(reversed(ROWS)),
            title="Coverage report: A",
            metadata={"Set": "A", "Records": 12, "Ratio": 0.5, "Flag": True, "None": None},
        )
        == text
    )
    assert text.endswith("\n")


def test_json_keeps_unicode_and_control_characters_safe():
    text = to_json([row(1, "\u540d\u524d\x00\u2028", 1, 1)])
    assert json.loads(text)["functions"][0]["name"] == "\u540d\u524d\x00\u2028"
    assert "\x00" not in text


def test_metadata_validation():
    with pytest.raises(TypeError):
        to_json([], metadata={1: "x"})  # type: ignore[dict-item]
    with pytest.raises(TypeError):
        to_markdown([], metadata={"x": [1]})  # type: ignore[dict-item]


def test_markdown_escape():
    assert markdown_escape("a|b") == "a\\|b"
    assert markdown_escape("<script>&") == "&lt;script&gt;&amp;"
    assert markdown_escape("[x](http://e)") == "\\[x\\]\\(http://e\\)"
    assert markdown_escape("*_`~#!") == "\\*\\_\\`\\~\\#\\!"
    assert markdown_escape("new\nline\r\x00") == "new line  "
    assert markdown_escape("back\\slash") == "back\\\\slash"
    assert markdown_escape("operator+-") == "operator\\+\\-"
    assert markdown_escape(5) == "5"  # type: ignore[arg-type]


def test_markdown_report():
    text = to_markdown(ROWS, title="Coverage report: A", metadata={"File": "C:\\cov|1.log"})
    lines = text.splitlines()
    assert lines[0] == "# Coverage report: A"
    assert "| File | C:\\\\cov\\|1.log |" in lines
    assert "**Summary:** 2 of 3 functions touched, 4 of 8 basic blocks covered (50.00%)." in lines
    assert lines.index("| `0x401000` | main | 3 | 4 | 75.00% |") < lines.index("| `0x402000` | loop | 0 | 3 | 0.00% |")
    assert text.endswith("\n")


def test_markdown_row_limit():
    text = to_markdown(ROWS, limit=1)
    assert "| `0x401000` | main |" in text and "loop" not in text
    assert "2 more functions are not shown" in text
    assert "1 more function is not shown" in to_markdown(ROWS, limit=2)
    assert "not shown" not in to_markdown(ROWS, limit=3)
    assert "**Summary:** 2 of 3" in to_markdown(ROWS, limit=0)
    for bad in (-1, 1.5, True):
        with pytest.raises(ValueError):
            to_markdown(ROWS, limit=bad)  # type: ignore[arg-type]


def test_markdown_without_rows():
    text = to_markdown([], title="Empty")
    assert "No functions." in text and "0 of 0 basic blocks covered (0.00%)" in text


def test_markdown_escapes_hostile_function_names():
    text = to_markdown([row(1, "evil|<img src=x>[link](javascript:x)", 1, 0)])
    assert "<img" not in text and "](" not in text
    assert "evil\\|&lt;img src=x&gt;\\[link\\]\\(javascript:x\\)" in text


def test_frontier_markdown():
    entries = [
        FrontierEntry(0x402008, 0x402000, "loop", (0x402010,)),
        FrontierEntry(0x401000, 0x401000, "ma|in", (0x401010, 0x401020)),
    ]
    text = frontier_to_markdown(entries, title="Frontier of A")
    lines = text.splitlines()
    assert lines[0] == "# Frontier of A"
    assert "2 covered blocks have 3 edges into uncovered blocks." in lines
    assert lines.index("| `0x401000` | ma\\|in | `0x401010`, `0x401020` |") < lines.index(
        "| `0x402008` | loop | `0x402010` |"
    )
    single = frontier_to_markdown(entries[:1])
    assert "1 covered block has 1 edge into uncovered blocks." in single
    limited = frontier_to_markdown(entries, limit=1)
    assert "1 more frontier block is not shown." in limited and "loop" not in limited
    assert "2 more frontier blocks are not shown." in frontier_to_markdown(entries, limit=0)
    assert "No covered block has an uncovered successor." in frontier_to_markdown([])


# ------------------------------------------------------ detail, ordering, links


def detailed(address: int, name: str, total: int, covered: int, **detail) -> FunctionRow:
    return FunctionRow(address, name, FuncCoverage.from_counts(total, covered), RowDetail(**detail))


DETAILED = [
    detailed(0x401000, "main", 4, 3, bytes_total=64, bytes_covered=40, instructions_total=16,
             instructions_covered=10, partial_blocks=1, hits=7),
    detailed(0x402000, "loop", 3, 0, bytes_total=24, bytes_covered=0),
    detailed(0x403000, "leaf", 1, 1, bytes_total=32, bytes_covered=32, instructions_total=8,
             instructions_covered=8, hits=None),
]


def test_csv_and_json_carry_the_detail_columns():
    lines = to_csv(DETAILED).splitlines()
    assert lines[1] == "0x401000,main,3,4,75.00,10,16,40,64,1,7"
    assert lines[2] == "0x402000,loop,0,3,0.00,,,0,24,0,"  # instructions of untouched functions are not counted
    assert lines[3] == "0x403000,leaf,1,1,100.00,8,8,32,32,0,"
    entry = json.loads(to_json(DETAILED))["functions"][0]
    assert (entry["covered_instructions"], entry["total_instructions"], entry["covered_bytes"]) == (10, 16, 40)
    assert (entry["total_bytes"], entry["partial_blocks"], entry["max_hits"]) == (64, 1, 7)


def test_markdown_detail_columns_only_when_rows_have_detail():
    text = to_markdown(DETAILED)
    assert "| Address | Function | Covered | Blocks | Coverage | Instructions | Bytes | Hits |" in text
    assert "| `0x401000` | main | 3 | 4 | 75.00% | 10/16 | 40/64 | 7 |" in text
    assert "| `0x402000` | loop | 0 | 3 | 0.00% |  | 0/24 |  |" in text
    mixed = to_markdown([DETAILED[0], row(0x500000, "plain", 1, 0)])
    assert "| `0x500000` | plain | 0 | 1 | 0.00% |  |  |  |" in mixed


def test_coverage_order_lists_touched_functions_first():
    rows = [
        row(0x1000, "untouched_big", 50, 0),
        row(0x2000, "half", 4, 2),
        row(0x3000, "full", 2, 2),
        row(0x4000, "half_bigger", 8, 4),
        row(0x5000, "untouched", 1, 0),
    ]
    ordered = [item.name for item in sorted_rows(rows, ORDER_COVERAGE)]
    assert ordered == ["full", "half_bigger", "half", "untouched_big", "untouched"]
    with pytest.raises(ValueError, match="unknown row order"):
        sorted_rows(rows, "size")
    text = to_markdown(rows, order=ORDER_COVERAGE)
    assert "## Touched functions (3)" in text and "## Untouched functions (2)" in text
    assert text.index("full") < text.index("half\\_bigger") < text.index("untouched\\_big")
    capped = to_markdown(rows, order=ORDER_COVERAGE, limit=2)
    assert "## Touched functions (2 of 3 shown)" in capped and "## Untouched functions (0 of 2 shown)" in capped
    assert "1 more function is not shown" in capped and "2 more functions are not shown" in capped
    assert "untouched\\_big" not in capped and "half\\_bigger" in capped
    only_touched = to_markdown(rows[1:4], order=ORDER_COVERAGE)
    assert "Untouched functions" not in only_touched and only_touched.endswith("|\n")


def test_links_navigate_to_addresses_and_functions():
    assert address_link(0x401000) == "[`0x401000`](binaryninja://?expr=0x401000)"
    assert address_link(0x10, "name") == "[name](binaryninja://?expr=0x10)"
    assert LINK_PREFIX == "binaryninja://?expr="
    text = to_markdown(ROWS, links=True)
    assert "| [`0x401000`](binaryninja://?expr=0x401000) | [main](binaryninja://?expr=0x401000) | 3 | 4 |" in text
    hostile = to_markdown([row(1, "a](javascript:x)", 1, 0)], links=True)
    assert "javascript:x)" not in hostile.replace("\\(javascript:x\\)", "")
    nameless = to_markdown([row(2, "", 1, 0)], links=True)
    assert "| [`0x2`](binaryninja://?expr=0x2) |  | 0 | 1 |" in nameless


def test_unique_totals_replace_the_per_function_sums():
    shared = [row(0x10, "a", 2, 1), row(0x20, "b", 2, 1)]  # the two functions share their covered block
    assert summarize(shared)["blocks"] == 4
    totals = summarize(shared, blocks=3, blocks_covered=1)
    assert (totals["blocks"], totals["blocks_covered"], totals["percent"]) == (3, 1, 33.33)
    with pytest.raises(ValueError):
        summarize(shared, blocks=1, blocks_covered=2)
    text = to_markdown(shared, totals={"blocks": 3, "blocks_covered": 1})
    assert "1 of 3 basic blocks covered (33.33%)" in text
    assert json.loads(to_json(shared, totals={"blocks": 3, "blocks_covered": 1}))["summary"]["blocks"] == 3


def test_notes_are_listed_as_warnings():
    text = to_markdown(ROWS, notes=["first <b>", "second"])
    assert "## Warnings" in text and "- first &lt;b&gt;" in text and "- second" in text
    assert text.index("**Summary:**") < text.index("## Warnings") < text.index("| Address |")
    assert "## Warnings" not in to_markdown(ROWS)


def test_ranges_to_markdown():
    ranges = [(0x401000, 0x401010, ".text"), (0x500000, 0x500001, "")]
    text = ranges_to_markdown(ranges, title="Outside")
    assert text.startswith("## Outside (2)") and "| `0x401000` | 16 | .text |" in text
    assert "| `0x500000` | 1 |  |" in text
    linked = ranges_to_markdown(ranges, title="Outside", links=True, limit=1)
    assert "[`0x401000`](binaryninja://?expr=0x401000)" in linked and "1 more range is not shown." in linked
    assert "None." in ranges_to_markdown([], title="Outside")
    assert "2 more ranges are not shown." in ranges_to_markdown(ranges, title="x", limit=0)


REACH = [
    FrontierEntry(0x401000, 0x401000, "main", (0x401010, 0x401020), (3, 1), 4, 0x40100C),
    FrontierEntry(0x402008, 0x402000, "loop", (0x402010,), (9,), 9, None),
    FrontierEntry(0x403000, 0x403000, "leaf", (0x403010,), (), None),
]


def test_frontier_markdown_with_reach_links_and_unresolved_branches():
    text = frontier_to_markdown(REACH, links=True, unresolved=[(0x404000, 0x404000, "jumpy"), (0x405000, 0x405000, "")])
    assert "| Block | Function | Uncovered successors | Uncovered blocks behind |" in text
    assert text.index("loop") < text.index("main") < text.index("leaf")  # most uncovered code first
    assert "[`0x401010`](binaryninja://?expr=0x401010) (3)" in text
    assert "[loop](binaryninja://?expr=0x402000)" in text
    assert "## Covered blocks ending in an unresolved branch (2)" in text
    assert "| [`0x404000`](binaryninja://?expr=0x404000) | [jumpy](binaryninja://?expr=0x404000) |" in text
    capped = frontier_to_markdown(REACH, unresolved=[(1, 1, "a"), (2, 2, "b")], limit=1)
    assert "1 more block is not shown." in capped and "2 more frontier blocks are not shown." in capped
    empty = frontier_to_markdown([], unresolved=[(1, 1, "a")])
    assert "No covered block has an uncovered successor." in empty and "unresolved branch (1)" in empty


def test_frontier_csv():
    lines = frontier_to_csv(REACH + [FrontierEntry(0x406000, 0x406000, "=evil", (0x406004,))]).splitlines()
    assert lines[0] == ",".join(FRONTIER_CSV_COLUMNS)
    assert lines[1:4] == [
        "0x401000,0x40100c,0x401000,main,0x401010,3,4",
        "0x401000,0x40100c,0x401000,main,0x401020,1,4",
        "0x402008,,0x402000,loop,0x402010,9,9",
    ]
    assert lines[4] == "0x403000,,0x403000,leaf,0x403010,,"
    assert lines[5] == "0x406000,,0x406000,'=evil,0x406004,,"


def test_frontier_json():
    document = json.loads(
        frontier_to_json(REACH, title="F", metadata={"Set": "A"}, unresolved=[(0x404000, 0x404000, "jumpy")])
    )
    assert document["format"] == FRONTIER_FORMAT and document["title"] == "F" and document["metadata"] == {"Set": "A"}
    first = document["frontier"][0]
    assert first["block"] == "0x401000" and first["branch"] == "0x40100c" and first["uncovered_blocks_behind"] == 4
    assert first["uncovered_successors"] == [
        {"address": "0x401010", "uncovered_blocks_behind": 3},
        {"address": "0x401020", "uncovered_blocks_behind": 1},
    ]
    assert document["frontier"][2]["uncovered_successors"][0]["uncovered_blocks_behind"] is None
    assert document["unresolved_branches"] == [{"block": "0x404000", "function_address": "0x404000", "function": "jumpy"}]


def test_frontier_reports_note_an_exhausted_reach_budget():
    from coverage_explorer.core.exporters import frontier_reach_note
    from coverage_explorer.core.index import FRONTIER_BUDGET

    assert frontier_reach_note(REACH) == ""
    skipped = [
        FrontierEntry(0x401000, 0x401000, "main", (0x401010,), (3,), 3),
        FrontierEntry(0x405000, 0x405000, "late", (0x405010,), unestimated=True),
        FrontierEntry(0x406000, 0x406000, "later", (0x406010,), unestimated=True),
    ]
    note = frontier_reach_note(skipped)
    assert note == (
        f"Reach was not estimated for at least 2 frontier blocks (the budget of {FRONTIER_BUDGET} visited blocks "
        "was exhausted)."
    )
    assert "at least 1 frontier block " in frontier_reach_note(skipped[1:2])
    text = frontier_to_markdown(skipped)
    assert note in text and "| Uncovered blocks behind |" in text
    # Even when no entry got an estimate, the column and the note say why the cells are empty.
    only = frontier_to_markdown(skipped[1:])
    assert "| Uncovered blocks behind |" in only and "at least 2 frontier blocks" in only
    assert "not estimated" not in frontier_to_markdown(REACH)
    assert json.loads(frontier_to_json(skipped))["reach_not_estimated"] == 2
    assert json.loads(frontier_to_json(REACH))["reach_not_estimated"] == 0
