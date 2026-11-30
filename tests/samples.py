"""Builders for coverage files and fake views shared by the tests.

The drcov builders reproduce the exact output of the producers they are named
after, so parsing their output is a known-answer test of format
compatibility:

* DynamoRIO drcovlib - ``drcovlib.c`` (``version_print``: ``"DRCOV VERSION:
  %d\\n"``, ``"DRCOV FLAVOR: %s\\n"``; ``bb_table_print``: ``"BB Table: %u
  bbs\\n"``, text table ``"module id, start, size:\\n"`` and
  ``"module[%3u]: " PFX ", %3u"``), ``modules.c`` (``"Module Table: version
  %u, count %u\\n"``, the ``Columns:`` header and the module line
  ``"%3u, %3u, " PFX ", " PFX ", " PFX ", " ZHEX64 ", " PFX ", "``, on
  Windows followed by ``"0x%08x, 0x%08x, "``, then ``" %s\\n"``) and
  ``drcovlib.h`` (``bb_entry_t { uint start; ushort size; ushort mod_id; }``).
* Lighthouse ``coverage/frida/frida-drcov.py`` (``'%3d, %#016x, %#016x,
  %#016x, %#08x, %#08x, %s'`` module lines, ``DRCOV FLAVOR: frida``).
* QEMU ``contrib/plugins/drcov.c`` (single module, ``"Columns: id, base, end,
  entry, path\\n"``, ``"0, 0x%" PRIx64 ...`` module line).
"""

from __future__ import annotations

import struct

import binaryninja as bn

PFX = "0x%016x"  # DynamoRIO's PFX on 64-bit hosts
ZHEX64 = "%016x"

VIEW_BASE = 0x400000
VIEW_SIZE = 0x10000


def bb_entry(start: int, size: int, mod_id: int) -> bytes:
    """One DynamoRIO ``bb_entry_t``."""
    return struct.pack("<IHH", start, size, mod_id)


def dr_header(version: int = 2, flavor: str = "drcov") -> str:
    return "DRCOV VERSION: %d\n" % version + "DRCOV FLAVOR: %s\n" % flavor


def dr_module_table_v5(modules: list[tuple], windows: bool = False) -> str:
    """Module table version 5 as written by drmodtrack_dump.

    ``modules`` holds ``(id, containing_id, start, end, entry, offset, preferred_base, path)``
    tuples, plus ``(checksum, timestamp)`` at the end when ``windows`` is set.
    """
    columns = "Columns: id, containing_id, start, end, entry, offset, preferred_base"
    if windows:
        columns += ", checksum, timestamp"
    columns += ", path\n"
    text = "Module Table: version %u, count %u\n" % (5, len(modules)) + columns
    for item in modules:
        idx, containing, start, end, entry, offset, preferred, path = item[:8]
        line = ("%3u, %3u, " + PFX + ", " + PFX + ", " + PFX + ", " + ZHEX64 + ", " + PFX + ", ") % (
            idx,
            containing,
            start,
            end,
            entry,
            offset,
            preferred,
        )
        if windows:
            checksum, timestamp = item[8], item[9]
            line += "0x%08x, 0x%08x, " % (checksum, timestamp)
        text += line + " %s\n" % path
    return text


def dr_bb_table(entries: list[tuple[int, int, int]]) -> bytes:
    """``BB Table`` header and binary entries from ``(mod_id, start, size)`` tuples."""
    body = b"".join(bb_entry(start, size, mod_id) for mod_id, start, size in entries)
    return ("BB Table: %u bbs\n" % len(entries)).encode("ascii") + body


def dr_text_bb_table(entries: list[tuple[int, int, int]]) -> bytes:
    lines = ["BB Table: %u bbs\n" % len(entries), "module id, start, size:\n"]
    lines += [("module[%3u]: " + PFX + ", %3u" + "\n") % (mod_id, start, size) for mod_id, start, size in entries]
    return "".join(lines).encode("ascii")


def frida_drcov(modules: list[dict], entries: list[tuple[int, int, int]]) -> bytes:
    """A log in the layout of Lighthouse's frida-drcov.py."""
    header = "DRCOV VERSION: 2\n"
    header += "DRCOV FLAVOR: frida\n"
    header += "Module Table: version 2, count %d\n" % len(modules)
    header += "Columns: id, base, end, entry, checksum, timestamp, path\n"
    lines = [
        "%3d, %#016x, %#016x, %#016x, %#08x, %#08x, %s" % (m["id"], m["base"], m["end"], 0, 0, 0, m["path"])
        for m in modules
    ]
    data = ("%s%s\n" % (header, "\n".join(lines))).encode("utf-8")
    body = b"".join(struct.pack("=IHH", start, size, mod_id) for mod_id, start, size in entries)
    return data + b"BB Table: %d bbs\n" % len(entries) + body


def qemu_drcov(
    start_code: int,
    end_code: int,
    entry: int,
    path: str,
    entries: list[tuple[int, int]],
    translated: int | None = None,
) -> bytes:
    """A log in the layout of QEMU's contrib/plugins/drcov.c (one module, id 0).

    QEMU declares every translated block in the header (``translated``) but
    writes only the executed ones (``entries``).
    """
    head = "DRCOV VERSION: 2\n"
    head += "DRCOV FLAVOR: drcov-64\n"
    head += "Module Table: version 2, count 1\n"
    head += "Columns: id, base, end, entry, path\n"
    head += "0, 0x%x, 0x%x, 0x%x, %s\n" % (start_code, end_code, entry, path)
    head += "BB Table: %d bbs\n" % (len(entries) if translated is None else translated)
    body = b"".join(struct.pack("<IHH", start, size, 0) for start, size in entries)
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
        (0, 0, 0x555555554000, 0x555555556000, 0x555555555040, 0x0, 0x0, "/home/user/target"),
        (1, 0, 0x555555556000, 0x555555558000, 0x555555555040, 0x2000, 0x0, "/home/user/target"),
        (2, 0, 0x555555558000, 0x555555559000, 0x555555555040, 0x4000, 0x0, "/home/user/target"),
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
