# Coverage Explorer

Coverage Explorer loads code coverage into Binary Ninja, highlights the covered basic blocks (and, in partly
executed blocks, the instructions that ran), combines coverage sets with set algebra (`B - A`, `ALL - (A | B)`),
and lists the coverage frontier: covered blocks with a successor that was never reached, ranked by how much
uncovered code lies behind it.

## Installation

Install it through the Extension Manager (**Plugins > Manage Extensions**), or clone this repository into
Binary Ninja's user plugins folder.

## Quick start

1. Record coverage of the program, for example with DynamoRIO:

   ```
   drrun -t drcov -- target.exe input1
   ```

   This writes `drcov.target.exe.<pid>.<n>.proc.log`. Lighthouse's Frida script (`frida-drcov.py`), QEMU's
   drcov plugin and any tool that writes `module+offset` lines or plain addresses work too.
2. Open `target.exe` in Binary Ninja and let the analysis finish.
3. **Plugins > Coverage Explorer > Load Coverage File...** and pick the log. The covered blocks are highlighted
   and a summary opens, with the touched functions first. Addresses in reports are links: click one to go there.
4. Load a second run as set B, then **Combine Coverage Sets...** with `B - A`: the result is the code that only
   input B reached.
5. **Show Coverage Frontier...** lists the branches where execution could have gone further; **Comment Coverage
   Frontier...** marks them in the disassembly.

For a fuzzing corpus, **Load Coverage Directory...** reads every file of a directory into one combined set (its hit
count per block is the number of files that reached the block) or into one set per file.

The commands that work on the current address or function are in the right-click menu under
**Plugins > Coverage Explorer** (**Show Coverage at Address**, **Show Function Coverage**); every command is also in
the command palette.

## Coverage formats

The format is detected from the file contents.

- **drcov**: the log written by DynamoRIO's `drcov` client and by other tools that write the same format
  (Lighthouse's Frida script, QEMU's drcov plugin). Header versions 2 and 3, module table versions 1 to 5, binary and text basic
  block tables. Binary entries use DynamoRIO's 8-byte `bb_entry_t` layout (`uint32` offset, `uint16` size,
  `uint16` module id). A 12-byte variant (`uint32` module id, `uint32` offset, `uint16` size, `uint16` zero
  padding) is accepted only when the table is exactly 12 bytes per declared entry and every padding field is
  zero.
  - In version 3 logs the offsets are relative to a module *segment*; module segments that share a
    `containing_id` are merged into one module and their offsets made relative to the module base.
  - Blocks of unknown modules (id 65535) are skipped with a warning. A truncated basic block table is read
    as far as it goes, with a warning. QEMU's plugin declares more blocks than it writes, so its logs load
    with this warning too.
- **module+offset**: Lighthouse's text format, one `module+hex_offset` record per line (`target.exe+1c20`).
  Lines starting with `#` or `;` are comments. The module may be a name or a path.
- **address list**: absolute hexadecimal addresses (`0x401000`, `401000`, WinDbg's `00007ff6`12345678` or
  objdump's `401000:`) separated by whitespace or commas. `#` and `;` start a comment. Every number is an
  address (`401000 401009` and `401000,401009` are two addresses) except in a file in which *every* line that
  holds an address is an `address, size` pair: two numbers separated by a comma, the size at most 65535 (0xFFFF)
  and written with fewer digits than the address (`0x401000,16`, `401000, 0x10`; the size is decimal unless
  written with `0x`). Such a file is read as sized records and the summary says how many lines were read so; a
  file that mixes pairs with plain addresses is read as addresses only, with a warning.

Text files may be UTF-8 (with or without a byte order mark) or UTF-16 with a byte order mark.

## Mapping coverage onto the binary

Modules in a drcov or module+offset file are matched to the open binary in this order:

1. by PE header: a Windows module whose `TimeDateStamp` and `CheckSum` (written by DynamoRIO) equal the
   binary's is the same build, whatever its name;
2. by file name, ignoring case and directories (`C:\build\Target.EXE` matches `target.exe`); inside a Binary
   Ninja project the project file's name is used;
3. by file name without the extension, only when no other module matched the binary by name and the extensions
   are compatible (`target.exe` matches `target`, `libfoo.so.1` matches `libfoo.so`, but `chrome.dll` never
   matches `chrome.exe`);
4. by size, when exactly one coverage module and the binary have that size (rounded to whole pages).

The binary's size is its `SizeOfImage` for PE files, otherwise the extent of its segments without the synthetic
`.extern` and `.synthetic_builtins` segments Binary Ninja adds. A module whose size differs from the binary's by
more than 64 KiB, or whose PE timestamp or checksum differs, is another build and is not mapped. If nothing
matches, Coverage Explorer lists the modules of the file (the 200 with the most records) and asks which one is
the binary.

Offsets are rebased onto the image base of the view. A basic block counts as covered when any recorded range
overlaps it; records without a size (module+offset, address lists) mark the block that contains their address.

**Address lists recorded under ASLR.** When most addresses of an address list lie outside the analysed code,
Coverage Explorer looks for the page-aligned shift that puts them inside it (for example a PIE traced at
`0x555555554000` or a DLL at a random base) and applies it, with a note in the summary. When no shift fits, it
asks for the base address the module had while it was traced.

A file none of whose records lands on an analysed basic block is refused instead of becoming an empty set. If
the analysis is still running when you load a file, Coverage Explorer offers to wait for it.

## Commands

All commands are under **Plugins > Coverage Explorer**. Every command that changes something says what it did.

| Command | What it does |
|---|---|
| Load Coverage File... | Parse a coverage file in the background and store it as the next coverage set (A, B, C, ... then AA, AB, ...; a name is never reused). Shows a summary: warnings, touched functions first, and coverage that lies outside analysed code. Loading a file that is already loaded asks first. |
| Load Coverage Directory... | Load every file of a directory as one combined set (hit count = number of files that reached a block) or one set per file, with a per-file table of results and failures. |
| Combine Coverage Sets... | Evaluate an expression over the sets and store the result as a new set. The prompt lists the sets. |
| Rename Coverage Set... | Give a set a meaningful name. Expression sets keep working: they refer to sets, not names. |
| Highlight Coverage Set... | Highlight the blocks of a set, replacing the previous Coverage Explorer highlight. In a block of which only some instructions ran, those instructions are highlighted instead of the block. |
| Clear Highlight | Remove the Coverage Explorer highlight and restore the colours the blocks had before. Blocks you recoloured since are left alone. |
| Show Coverage Report... | Per-function blocks, instructions, bytes and hits, touched functions first, with links. |
| Show Coverage Frontier... | Covered blocks with uncovered successors, most uncovered code behind them first, and covered blocks that end in a branch Binary Ninja could not resolve. |
| Comment Coverage Frontier... | Comment the branch (the last instruction) of each frontier block with `[coverage frontier: A] ...`. Outdated frontier comments are removed; other comments are never overwritten. |
| Remove Frontier Comments | Delete every comment that Comment Coverage Frontier wrote. |
| Create Functions at Unanalysed Coverage... | Create a function at the start of each covered range that lies in executable code Binary Ninja has not analysed (undiscovered functions), then map the sets again. Ranges in a gap between the blocks of one existing function (typically cases of a jump table whose indirect branch Binary Ninja did not resolve) get no function (it would split the existing one); a report lists them with their function so that the branch can be fixed instead. |
| Export Coverage Report... | Save the per-function report as CSV, JSON or Markdown. |
| Export Coverage Frontier... | Save the frontier as CSV, JSON or Markdown. |
| Export Coverage Set... | Save a set as a drcov, module+offset or address-list file. File sets keep the recorded byte ranges, so loading the export gives the same set; records that cannot be written are counted with the reason. |
| Remove Coverage Set... | Delete a set after confirmation (the confirmation names the expression sets computed from it). |
| List Coverage Sets | Table of the stored sets with their share of the analysed blocks. |
| Show Coverage at Address | (right-click an address) Whether each set covers the block there, and whether that exact instruction ran. |
| Show Function Coverage | (right-click a function) The function's block, instruction and byte coverage in every set. |

Highlights, frontier comments and created functions are applied in one undo step each, so **Edit > Undo** reverts
them. Highlights are shown in the disassembly views (graph and linear); IL views do not show basic-block
highlights.

## Set expressions

| Operator | Meaning |
|---|---|
| `A \| B` | union |
| `A & B` | intersection |
| `A - B` | difference |
| `A ^ B` | symmetric difference |
| `~A` | complement: every analysed block not in `A` |
| `ALL` | every analysed basic block |
| `TOUCHED(A)` | every block of the functions that `A` touches |
| `( ... )` | grouping |

Precedence follows Python: `~` binds tightest, then `-`, `&`, `^` and `|`; operators of equal precedence are
evaluated left to right, so `A & B ^ C` is `(A & B) ^ C` and `A - B - C` is `(A - B) - C`. The report of a
combined set shows the fully parenthesised grouping. Set names are matched exactly, or ignoring case when that is
unambiguous; `ALL` and `TOUCHED` are reserved. Expressions are limited to 4096 characters and 32 levels of
parentheses.

Useful expressions:

- `B - A`: code that only input B reached;
- `ALL - (A | B)` or `~(A | B)`: code no input reached;
- `TOUCHED(A) - A`: the blocks that were missed inside the functions A entered.

## Settings

The settings are in the **Coverage Explorer** group of Binary Ninja's settings.

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `coverage_explorer.highlightColor` | Highlight Color | Green | Highlight color (one of Binary Ninja's standard colors). |
| `coverage_explorer.highlightStyle` | Highlight Style | Solid | `Heat map` mixes the color towards red the more often a block was hit. |
| `coverage_explorer.autoHighlight` | Highlight New Coverage Sets | on | Highlight a set as soon as it is loaded or computed (an empty result is not highlighted). |
| `coverage_explorer.maxFileSizeMiB` | Maximum Coverage File Size (MiB) | 512 | Larger coverage files are refused before they are read. |
| `coverage_explorer.reportRowLimit` | Maximum Report Rows | 2000 | Maximum rows in reports shown inside Binary Ninja (exports contain every row). |

## Hits and instruction detail

- Instructions and bytes are counted from the recorded ranges. drcov records have sizes, so a block that ran only
  in part (for example up to a call that never returned) shows which instructions ran. Address lists and
  module+offset files have no sizes: a recorded address marks its whole block.
- A block's hit count is the largest number of records that cover one of its bytes (or of one recorded address).
  For address traces that is how often the block ran; drcov records each block once, so a single drcov file has
  one hit per block.
- In a combined directory set a block's hit count is the number of files that reached the block, counted when the
  directory is loaded, also when the files reached it at different addresses. A block that a later reanalysis
  added, split or grew gets the most files that recorded any one byte or address of it instead.
- Instruction totals are counted for the functions a set touches.

## Troubleshooting

- **"none of the ... coverage records falls inside an analysed basic block"**: the coverage belongs to another
  module or build, or (address lists) was recorded at another base address and no fitting shift was found. Check
  the module table of the file and enter the runtime base address when asked.
- **The module was not matched**: the summary or the module dialog says why (another PE timestamp, or a size that
  differs by more than 64 KiB). Pick the module by hand if you are sure it is the same build.
- **Coverage outside analysed code**: the summary lists executed ranges that are not in any basic block. That is
  often code Binary Ninja has not found; **Create Functions at Unanalysed Coverage...** adds functions there.
  Ranges between the blocks of one function are usually cases of an unresolved jump table: make Binary Ninja
  follow that branch (give the jump table a correct type, or add the targets with
  `Function.set_user_indirect_branches`) and the coverage is mapped onto the new blocks.

## Storage

Coverage sets are stored in the view's metadata (key `coverage_explorer.state`), so they are saved with the
database. File sets keep their recorded byte ranges and expression sets their expression, so both are mapped
again onto the current analysis whenever a command uses them: blocks found by a later analysis are added, and
blocks that were split are counted correctly. Addresses are stored with the image base they belong to; after
**File > Rebase** (or opening the database at another base) they are moved accordingly. If the stored state
cannot be read, it is copied to `coverage_explorer.state.corrupt`, an error is logged and Coverage Explorer starts
with no sets. State written by a newer version of Coverage Explorer is not touched: the commands stop with an error
that asks for the plugin to be updated. Stored metadata that Binary Ninja cannot return at all is not touched
either: the commands stop with an error instead of replacing it with an empty state. State format 1 (basic blocks
only, written by pre-release development builds) is still read.

Reading the analysis (every function, basic block and edge) takes a while on a large binary, so Coverage Explorer
keeps what it read, per view, and watches the view for changes. It reads the analysis again only after Binary
Ninja reports a change to a function or a function name, or after a rebase. In the UI what was read is kept from
one command to the next until the file is closed (Coverage Explorer holds the view until then, and lets go of it
when Binary Ninja reports the close). Headless, it is kept while the view object first passed in is alive.
**Show Coverage at Address** and **Show Function Coverage**
do not read the whole analysis: they read the function in question and, as far as `TOUCHED(...)` sets need, the
functions that share blocks with it, which gives the same answer; only when that would be more than 512 functions
is the whole analysis read.

## Limitations

- Only the module that corresponds to the open view is mapped; records of other modules are ignored.
- At most 256 coverage sets are kept per database; a directory loaded as one combined set counts as one.
- Load Coverage Directory... reads only the files directly in the chosen directory (not its subdirectories) and
  skips hidden files (names starting with `.`) and empty files. It reads at most 10000 files per load, in name
  order; the files after those are left out with a warning in the report and the log.
- Create Functions at Unanalysed Coverage... creates at most 10000 functions per run; the report states how many
  addresses were not tried.
- An expression set whose operand was removed keeps its blocks but is no longer recomputed after reanalysis.
- Undo reverts highlights and comments; the record of what Coverage Explorer highlighted is checked against the
  actual colors before it is used, so an undone highlight is not reported or cleared again.

## Development

The algorithms and parsers live in `coverage_explorer/core/` and use only the Python standard library; the
Binary Ninja glue is in `bn_adapter.py` and `plugin.py`. The tests run against a fake `binaryninja` module, as in
CI (Python 3.10 to 3.13 on Linux and Windows):

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

The last command fails when the line and branch coverage of `coverage_explorer/core/` is below 90%. The parsers
are fuzzed with seeded random input and every writer is round-tripped through its parser. Every test input
(coverage logs, PE headers, views) is synthetic: `tests/samples.py` and the tests generate it from the format
descriptions, and the repository contains no recorded coverage files and no files of other projects.

Optional tests are switched on by environment variables:

| Variable | Effect |
|---|---|
| `BN_API_PATH` | Directory that contains the `binaryninja` package of a Binary Ninja installation. `tests/test_api_conformance.py` compares the fake API with it; without the variable the usual installation directories are tried, and the test is skipped when none is found. |
| `COVERAGE_EXPLORER_PERF` | Set to `1` to run the wall-clock tests on 64 MiB inputs (decoding a text file, the check for data after a drcov table, refusing crafted stored state). |

## Prior art

Coverage Explorer builds on the work of the projects below, with sincere thanks to their authors for sharing it
openly:

- [DynamoRIO](https://github.com/DynamoRIO/dynamorio) by the DynamoRIO project (BSD): its `drcov` tool records the
  basic-block coverage logs that Coverage Explorer reads and writes. The drcov format is DynamoRIO's.
- [Lighthouse](https://github.com/gaasedelen/lighthouse) by Markus Gaasedelen (MIT): the coverage explorer for IDA
  Pro and Binary Ninja. It paints coverage in the disassembly, lists it per function in its Coverage Overview and
  combines coverage sets in its composing shell with `|`, `&`, `^` and `-`; the set expressions of Coverage
  Explorer follow that idea. The module+offset format and the Frida drcov script mentioned above are Lighthouse's,
  and its coverage guide describes the address-trace format as well. Lighthouse describes itself as "A Coverage
  Explorer for Reverse Engineers"; this extension's name is a plain description of the same kind of tool, and it is
  a separate and much younger project.
- [bncov](https://github.com/ForAllSecure/bncov) by ForAllSecure (MIT): scriptable coverage analysis and
  visualization for Binary Ninja, with heat-map highlighting, rare blocks, frontier blocks (covered blocks with an
  uncovered outgoing edge) and a coverage database for scripts over many inputs. The coverage frontier of Coverage
  Explorer uses the same definition as bncov's frontier blocks.
- [Ariadne](https://github.com/seeinglogic/ariadne) by Mark Griffin (MIT): an interactive call graph for Binary
  Ninja that shows coverage (through bncov) and how much uncovered complexity lies behind each function, a measure
  related to the way the frontier is ranked here.
- QEMU's drcov plugin (`contrib/plugins/drcov.c` in [QEMU](https://www.qemu.org/), by Ivanov Arkady,
  GPL-2.0-or-later) writes drcov logs of programs run under QEMU; Coverage Explorer reads those logs as data.

Coverage Explorer is a small, independent helper and covers just part of what these projects offer: it has no
interactive coverage table or live composing shell like Lighthouse, and no scripting interface for coverage
databases like bncov. It is meant as a modest complement to them for work inside Binary Ninja, not as a
replacement.

For work inside Binary Ninja it adds a coverage frontier ranked by how much uncovered code lies behind each branch,
optional frontier comments written into the disassembly, creation of functions where coverage falls in code that
was not analysed, and coverage sets saved in the BNDB and remapped after reanalysis and after a rebase.

No code from these projects is used; this implementation follows the public format documentation (Lighthouse's
description of the module+offset and address-trace formats) and the drcov log layout as DynamoRIO's open-source
`drcov` tool writes it. Coverage Explorer is not affiliated with or endorsed by DynamoRIO, Lighthouse, bncov,
Ariadne, QEMU or their authors.

## License

MIT, see [LICENSE](LICENSE).
