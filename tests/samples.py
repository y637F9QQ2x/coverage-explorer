"""Builders for synthetic coverage files and fake views shared by the tests.

Every input the tests use is generated here, from a description of each
file layout; the repository contains no recorded coverage logs, no files of
other projects and none of their code.  The drcov builders write the log
layout that can be seen in logs of DynamoRIO's drcov client, of Lighthouse's
Frida script and of QEMU's drcov plugin:

* text header lines ``DRCOV VERSION: <n>`` and ``DRCOV FLAVOR: <name>``;
* a module table: ``Module Table: version <v>, count <n>``, a ``Columns:``
  line naming the comma-separated fields, then one line per module (ids
  right-aligned to three characters, addresses as zero-padded hexadecimal,
  the path last);
* ``BB Table: <n> bbs``, then either ``n`` binary records of 8 bytes
  (little-endian 32-bit offset, 16-bit size, 16-bit module id) or a text
  table headed ``module id, start, size:`` with one ``module[ id]: 0x...,
  size`` line per record.

The three producers differ only in which columns they write and how wide
the numbers are, which is what the builders below vary.
"""

from __future__ import annotations

import struct

import binaryninja as bn

VIEW_BASE = 0x400000
VIEW_SIZE = 0x10000

_RECORD = struct.Struct("<IHH")
"""A binary basic block record: offset (32 bits), size (16 bits), module id (16 bits), little-endian."""


def _hex16(value: int) -> str:
    """``0x`` and 16 zero-padded hexadecimal digits."""
    return f"0x{value:016x}"


def _module_table(version: int, columns: list[str], rows: list[str]) -> str:
    lines = [f"Module Table: version {version}, count {len(rows)}", "Columns: " + ", ".join(columns), *rows]
    return "\n".join(lines) + "\n"


def bb_entry(start: int, size: int, mod_id: int) -> bytes:
    """One binary basic block record."""
    return _RECORD.pack(start, size, mod_id)


def dr_header(version: int = 2, flavor: str = "drcov") -> str:
    return f"DRCOV VERSION: {version}\nDRCOV FLAVOR: {flavor}\n"


def dr_module_table_v5(modules: list[tuple], windows: bool = False) -> str:
    """Module table version 5 in the layout of DynamoRIO's drcov logs.

    ``modules`` holds ``(id, containing_id, start, end, entry, offset, preferred_base, path)``
    tuples, plus ``(checksum, timestamp)`` at the end when ``windows`` is set.
    The fixed fields end with a comma, and the path follows after a space.
    """
    columns = ["id", "containing_id", "start", "end", "entry", "offset", "preferred_base"]
    if windows:
        columns += ["checksum", "timestamp"]
    rows = []
    for item in modules:
        idx, containing, start, end, entry, offset, preferred, path = item[:8]
        fields = [f"{idx:3d}", f"{containing:3d}", _hex16(start), _hex16(end), _hex16(entry), f"{offset:016x}"]
        fields.append(_hex16(preferred))
        if windows:
            fields += [f"0x{item[8]:08x}", f"0x{item[9]:08x}"]
        rows.append(", ".join(fields) + ",  " + path)
    return _module_table(5, columns + ["path"], rows)


def dr_bb_table(entries: list[tuple[int, int, int]]) -> bytes:
    """``BB Table`` header and binary records from ``(mod_id, start, size)`` tuples."""
    body = b"".join(bb_entry(start, size, mod_id) for mod_id, start, size in entries)
    return f"BB Table: {len(entries)} bbs\n".encode("ascii") + body


def dr_text_bb_table(entries: list[tuple[int, int, int]]) -> bytes:
    """``BB Table`` header and a text table from ``(mod_id, start, size)`` tuples."""
    lines = [f"BB Table: {len(entries)} bbs", "module id, start, size:"]
    lines += [f"module[{mod_id:3d}]: {_hex16(start)}, {size:3d}" for mod_id, start, size in entries]
    return ("\n".join(lines) + "\n").encode("ascii")


def frida_drcov(modules: list[dict], entries: list[tuple[int, int, int]]) -> bytes:
    """A log in the layout written by Lighthouse's Frida script (flavor ``frida``, module table version 2).

    Its module lines carry 0x-prefixed addresses zero-padded to 16 characters
    in all, and zeros for the entry point, checksum and timestamp.
    """
    columns = ["id", "base", "end", "entry", "checksum", "timestamp", "path"]
    rows = [
        ", ".join(
            [f"{m['id']:3d}", f"{m['base']:#016x}", f"{m['end']:#016x}", f"{0:#016x}", f"{0:#08x}", f"{0:#08x}"]
            + [m["path"]]
        )
        for m in modules
    ]
    head = dr_header(2, "frida") + _module_table(2, columns, rows)
    return head.encode("utf-8") + dr_bb_table(entries)


def qemu_drcov(
    start_code: int,
    end_code: int,
    entry: int,
    path: str,
    entries: list[tuple[int, int]],
    translated: int | None = None,
) -> bytes:
    """A log in the layout written by QEMU's drcov plugin: one module (id 0), flavor ``drcov-64``.

    The plugin declares every translated block in the header (``translated``)
    but writes only the executed ones (``entries``).
    """
    row = f"0, {start_code:#x}, {end_code:#x}, {entry:#x}, {path}"
    head = dr_header(2, "drcov-64") + _module_table(2, ["id", "base", "end", "entry", "path"], [row])
    head += f"BB Table: {len(entries) if translated is None else translated} bbs\n"
    body = b"".join(bb_entry(start, size, 0) for start, size in entries)
    return head.encode("utf-8") + body


def windows_sample() -> bytes:
    """drcov 2 log of a Windows process: target.exe and ntdll.dll plus an unknown-module block."""
    modules = [
        (0, 0, 0x400000, 0x410000, 0x401000, 0, 0x400000, r"C:\work\target.exe", 0x0001F00D, 0x5E0F1A2B),
        (
            1,
            1,
            0x7FFB12340000,
            0x7FFB12530000,
            0,
            0,
            0x180000000,
            r"C:\Windows\System32\ntdll.dll",
            0x001F7A11,
            0x2A3B4C5D,
        ),
    ]
    entries = [(0, 0x1000, 16), (0, 0x1010, 16), (1, 0x9A20, 12), (0, 0x3000, 32), (0xFFFF, 0x12345678, 5)]
    return dr_header(2, "drcov").encode() + dr_module_table_v5(modules, windows=True).encode() + dr_bb_table(entries)


def linux_segments_sample(version: int = 3) -> bytes:
    """drcov log of a Linux process whose main module has three segments (containing_id 0)."""
    modules = [
        (0, 0, 0x555555554000, 0x555555556000, 0x555555555040, 0x0, 0x0, "/opt/demo/target"),
        (1, 0, 0x555555556000, 0x555555558000, 0x555555555040, 0x2000, 0x0, "/opt/demo/target"),
        (2, 0, 0x555555558000, 0x555555559000, 0x555555555040, 0x4000, 0x0, "/opt/demo/target"),
        (3, 3, 0x7FFFF7DC3000, 0x7FFFF7F58000, 0x7FFFF7DE9F50, 0x0, 0x0, "/usr/lib/x86_64-linux-gnu/libc.so.6"),
    ]
    entries = [(0, 0x1040, 10), (1, 0x10, 6), (2, 0x20, 4), (3, 0x2A000, 8)]
    return dr_header(version, "drcov-64").encode() + dr_module_table_v5(modules).encode() + dr_bb_table(entries)


def build_sample_view(path: str) -> bn.FakeBinaryView:
    """``target.exe`` at 0x400000 with three functions and eight basic blocks::

    main  0x401000: 0x401000 -> {0x401010, 0x401020} -> 0x401030 (returns)
    loop  0x402000: 0x402000 -> 0x402008 -> {0x402008, 0x402010} (returns)
    leaf  0x403000: 0x403000 (returns)
    """
    with open(path, "wb") as handle:
        handle.write(b"MZ" + bytes(VIEW_SIZE - 2))
    view = bn.FakeBinaryView(bytes(VIEW_SIZE), start=VIEW_BASE, filename=path, view_type="PE")
    view.add_function(
        0x401000,
        "main",
        [
            (0x401000, 0x401010, [0x401010, 0x401020]),
            (0x401010, 0x401020, [0x401030]),
            (0x401020, 0x401030, [0x401030]),
            (0x401030, 0x401040, []),
        ],
    )
    view.add_function(
        0x402000,
        "loop",
        [
            (0x402000, 0x402008, [0x402008]),
            (0x402008, 0x402010, [0x402008, 0x402010]),
            (0x402010, 0x402018, []),
        ],
    )
    view.add_function(0x403000, "leaf", [(0x403000, 0x403020, [])])
    return view


MAIN_BLOCKS = (0x401000, 0x401010, 0x401020, 0x401030)
LOOP_BLOCKS = (0x402000, 0x402008, 0x402010)
LEAF_BLOCKS = (0x403000,)
ALL_BLOCKS = MAIN_BLOCKS + LOOP_BLOCKS + LEAF_BLOCKS


def view_drcov(entries: list[tuple[int, int]], name: str = "target.exe", flavor: str = "drcov") -> bytes:
    """drcov 2 log whose module 0 is the sample view; ``entries`` are ``(offset, size)``."""
    modules = [(0, 0, VIEW_BASE, VIEW_BASE + VIEW_SIZE, 0x401000, 0, VIEW_BASE, "C:\\work\\" + name, 0, 0)]
    return (
        dr_header(2, flavor).encode()
        + dr_module_table_v5(modules, windows=True).encode()
        + dr_bb_table([(0, offset, size) for offset, size in entries])
    )


def pe_image(
    *,
    magic: int = 0x20B,
    timestamp: int = 0x5E0F1A2B,
    checksum: int = 0x1F00D,
    size_of_image: int = 0x10000,
    image_base: int = 0x140000000,
    lfanew: int = 0x80,
    optional_size: int | None = None,
) -> bytes:
    """A minimal PE header in the layout of the PE/COFF specification."""
    data = bytearray(max(0x400, lfanew + 0x200))
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, lfanew)
    data[lfanew : lfanew + 4] = b"PE\x00\x00"
    size = optional_size if optional_size is not None else (0xF0 if magic == 0x20B else 0xE0)
    struct.pack_into("<HHIIIHH", data, lfanew + 4, 0x8664, 3, timestamp, 0, 0, size, 0x22)
    optional = lfanew + 24
    struct.pack_into("<H", data, optional, magic)
    if magic == 0x20B:
        struct.pack_into("<Q", data, optional + 24, image_base)
    else:
        struct.pack_into("<I", data, optional + 28, image_base & 0xFFFFFFFF)
    struct.pack_into("<I", data, optional + 56, size_of_image)
    struct.pack_into("<I", data, optional + 64, checksum)
    return bytes(data)
