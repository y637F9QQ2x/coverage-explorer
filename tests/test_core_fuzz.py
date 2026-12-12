"""Seeded fuzzing: malformed input may only ever raise ParseError.

Every parser gets at least 2000 iterations from ``random.Random(42)``; the
results of successful parses are checked against the model's invariants, and
writers are round-tripped on random models.
"""

from __future__ import annotations

import copy
import json
import random
import struct

import pytest
from samples import (
    dr_text_bb_table,
    frida_drcov,
    linux_segments_sample,
    pe_image,
    qemu_drcov,
    view_drcov,
    windows_sample,
)

from coverage_explorer.core import algebra
from coverage_explorer.core.errors import EvaluationError, ParseError
from coverage_explorer.core.models import MAX_U32, MAX_U64, Block, CoverageData, Module
from coverage_explorer.core.parsers import (
    LAYOUT_STANDARD,
    LAYOUT_WIDE,
    ParseLimits,
    detect_format,
    parse_address_list,
    parse_coverage,
    parse_drcov,
    parse_module_offset_text,
    write_address_list,
    write_drcov,
    write_module_offset_text,
)
from coverage_explorer.core.pe import parse_pe_header
from coverage_explorer.core.profile import CoverageProfile
from coverage_explorer.core.registry import CoverageRegistry, CoverageSet, HighlightState

ITERATIONS = 2000
SMALL_LIMITS = ParseLimits(max_input_size=1 << 16, max_modules=64, max_blocks=4096, max_line_length=512)


def check_invariants(data: CoverageData) -> None:
    assert isinstance(data, CoverageData)
    ids = [module.id for module in data.modules]
    assert len(ids) == len(set(ids))
    known = set(ids)
    for block in data.blocks:
        assert isinstance(block, Block)
        assert block.module_id in known
        assert 0 <= block.offset <= MAX_U64 and block.size >= 0
    for module in data.modules:
        assert module.base + module.size <= MAX_U64 + 1
    assert all(isinstance(warning, str) for warning in data.warnings)


def mutate(rng: random.Random, data: bytes) -> bytes:
    buffer = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        choice = rng.randrange(8)
        position = rng.randrange(len(buffer) + 1)
        if choice == 0 and buffer:  # flip a bit
            index = rng.randrange(len(buffer))
            buffer[index] ^= 1 << rng.randrange(8)
        elif choice == 1 and buffer:  # replace a byte
            buffer[rng.randrange(len(buffer))] = rng.randrange(256)
        elif choice == 2:  # truncate
            del buffer[position:]
        elif choice == 3:  # insert random bytes
            buffer[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        elif choice == 4 and buffer:  # delete a slice
            del buffer[position : position + rng.randint(1, 16)]
        elif choice == 5:  # insert an interesting token
            token = rng.choice(
                [
                    b"\n",
                    b"\r\n",
                    b",",
                    b", ",
                    b"0x",
                    b"ffffffffffffffff",
                    b"-1",
                    b"99999999999",
                    b"BB Table: ",
                    b"Module Table: ",
                    b"\x00",
                    b"\xff\xfe",
                ]
            )
            buffer[position:position] = token
        elif choice == 6 and buffer:  # duplicate a slice
            start = rng.randrange(len(buffer))
            buffer[position:position] = buffer[start : start + rng.randint(1, 32)]
        else:  # overwrite a digit with another character
            digits = [index for index, value in enumerate(buffer) if 0x30 <= value <= 0x39]
            if digits:
                buffer[rng.choice(digits)] = rng.choice(b"0123456789abcdefxX ,-")
    return bytes(buffer)


def corpus() -> list[bytes]:
    modules = [
        {"id": 0, "base": 0x10000, "end": 0x20000, "path": "C:\\a.exe"},
        {"id": 1, "base": 0x30000, "end": 0x31000, "path": "/b"},
    ]
    text_table = linux_segments_sample(2).split(b"BB Table")[0] + dr_text_bb_table(
        [(0, 0x10, 4), (2, 0x20, 8), (1, 5, 1)]
    )
    return [
        windows_sample(),
        linux_segments_sample(2),
        linux_segments_sample(3),
        frida_drcov(modules, [(0, 0x100, 4), (1, 0x10, 2)]),
        qemu_drcov(0x1000, 0x9000, 0x1100, "/tmp/q", [(0x100, 8), (0x200, 4)]),
        view_drcov([(0x1000, 0x10), (0x2000, 8)]),
        text_table,
        b"DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: 1\n  0, 4096, /bin/a\nBB Table: 1 bbs\n"
        + struct.pack("<IHH", 1, 2, 0),
        b"DRCOV VERSION: 2\nModule Table: version 2, count 1\nColumns: id, base, end, entry, path\n"
        b"0, 0x0, 0x10, 0x0, x\nBB Table: 1 bbs\n" + struct.pack("<IIHH", 0, 1, 1, 0),
    ]


def _expect_parse_error_or_valid(func, *args, **kwargs):
    try:
        result = func(*args, **kwargs)
    except ParseError:
        return None
    check_invariants(result)
    return result


def test_fuzz_drcov_random_bytes():
    rng = random.Random(42)
    for _ in range(ITERATIONS):
        prefix = rng.choice(
            [b"", b"DRCOV VERSION: 2\n", b"DRCOV VERSION: 3\nDRCOV FLAVOR: x\nModule Table: version 5, count 1\n"]
        )
        data = prefix + bytes(rng.randrange(256) for _ in range(rng.randint(0, 96)))
        _expect_parse_error_or_valid(parse_drcov, data, limits=SMALL_LIMITS, strict=rng.random() < 0.5)


def test_fuzz_drcov_mutations():
    rng = random.Random(42)
    seeds = corpus()
    parsed = 0
    for _ in range(ITERATIONS * 2):
        data = mutate(rng, rng.choice(seeds))
        if _expect_parse_error_or_valid(parse_drcov, data, limits=SMALL_LIMITS, strict=rng.random() < 0.3) is not None:
            parsed += 1
    assert parsed > 100  # the mutations also reach the deeper parsing stages


def test_fuzz_module_offset_text():
    rng = random.Random(42)
    alphabet = "ab.+0x19fF \t#;\n\r,\x00é+"
    seeds = ["player+1c20\nplayer+0x1c24\n", "# c\nC:\\x\\y.dll+10\n\nlib+x.dll+ff\n"]
    for iteration in range(ITERATIONS):
        if iteration % 2:
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
        else:
            text = mutate(rng, rng.choice(seeds).encode()).decode("utf-8", "replace")
        _expect_parse_error_or_valid(parse_module_offset_text, text, limits=SMALL_LIMITS, strict=rng.random() < 0.3)


def test_fuzz_address_list():
    rng = random.Random(42)
    alphabet = "0x123456789abcdefABCDEF \t,\n#;zZ-"
    for _ in range(ITERATIONS):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
        base = rng.choice([0, 0x1000, 0x400000, MAX_U64])
        _expect_parse_error_or_valid(parse_address_list, text, base, limits=SMALL_LIMITS, strict=rng.random() < 0.3)


def test_fuzz_detection_and_dispatch():
    rng = random.Random(42)
    seeds = corpus() + [b"a.dll+10\n", b"0x401000\n", "0x10\n".encode("utf-16")]
    for _ in range(ITERATIONS):
        data = mutate(rng, rng.choice(seeds))
        try:
            detect_format(data)
        except ParseError:
            pass
        _expect_parse_error_or_valid(parse_coverage, data, base=0x1000, limits=SMALL_LIMITS)


def test_fuzz_expressions():
    rng = random.Random(42)
    sets = {"A": {1, 2, 3}, "B": {2, 4}, "C": set(), "longer_name": {7}}
    pieces = ["A", "B", "C", "a", "longer_name", "X", "|", "&", "-", "^", "(", ")", " ", "~", "!", "1", "é"]
    for _ in range(ITERATIONS):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 24)))
        try:
            tree = algebra.parse(text)
        except ParseError:
            continue
        assert algebra.parse(algebra.format_expression(tree)) == tree
        try:
            result = algebra.evaluate(tree, sets)
        except EvaluationError:
            continue
        assert result <= {1, 2, 3, 4, 7}


def test_fuzz_registry_state():
    rng = random.Random(42)
    registry = CoverageRegistry()
    registry.add(CoverageSet("A", frozenset({0x401000, 0x401010, 7}), source="C:/a.drcov", source_format="drcov"))
    registry.add(CoverageSet("B", frozenset(), kind="expression", source="A - A"))
    registry.highlight = HighlightState("A", "Green", frozenset({7}))
    seed = registry.to_json().encode()
    for _ in range(ITERATIONS):
        text = mutate(rng, seed).decode("utf-8", "replace")
        try:
            restored = CoverageRegistry.from_json(text)
        except ParseError:
            continue
        assert all(isinstance(item, CoverageSet) for item in restored)
        CoverageRegistry.from_json(restored.to_json())


def _full_registry() -> CoverageRegistry:
    """A registry that uses every part of the stored state: profiles with depth and points, hit counts,
    an expression set, and a heat highlight with mixes, previous colours and instruction highlights."""
    registry = CoverageRegistry(0x400000)
    profile = CoverageProfile.from_records(
        [(0x401000, 0x401010), (0x401008, 0x401020), (0x401008, 0x401010), (0x402000, 0x402000),
         (0x402000, 0x402000), (0x403004, 0x403004)]
    )
    registry.add(
        CoverageSet(
            "A", frozenset({0x401000, 0x401010, 0x402000}), source="C:/corpus", source_format="drcov",
            module="t.exe", records=6, unmapped=1, files=2, profile=profile,
            block_hits={(0x401000, 0x401010): 3, (0x402000, 0x402010): 2},
        )
    )
    registry.add(
        CoverageSet("B", frozenset({0x401000}), kind="expression", source="TOUCHED(A) - A",
                    expression="TOUCHED(A) - A", bindings=(("A", 1),))
    )
    registry.highlight = HighlightState(
        "A", "Red", frozenset({0x401000, 0x401010}), "heat", {0x401010: 200}, {0x401000: (0, 4, 0, 0, 0, 0, 0, 255)},
        {0x402000: 0x401000, 0x402004: 0x401000}, {0x402004: (2, 0, 0, 0, 1, 2, 3, 255)},
    )
    registry.analysis = "8:3:0123456789abcdef:fedcba9876543210"
    return registry


_ODD_VALUES = (-1, 0, 1, 2, 255, 256, 0xFFFF, 0x10000, MAX_U64, MAX_U64 + 1, 1 << 70, 1.5, True, None, "x", "A",
               [], {}, [1, 2, 3], [[1]], {"a": 1})


def _paths(node: object, path: tuple = ()) -> list[tuple]:
    """The path of every node of a JSON document (the root is ``()``)."""
    found = [path]
    if isinstance(node, dict):
        for key, value in node.items():
            found += _paths(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            found += _paths(value, path + (index,))
    return found


def _mutate_document(rng: random.Random, document: object) -> object:
    for _ in range(rng.randint(1, 3)):
        path = rng.choice(_paths(document))
        if not path:
            continue
        parent = document
        for key in path[:-1]:
            parent = parent[key]  # type: ignore[index]
        key = path[-1]
        choice = rng.randrange(4)
        if choice == 0:
            parent[key] = copy.deepcopy(rng.choice(_ODD_VALUES))  # type: ignore[index]
        elif choice == 1:
            del parent[key]  # type: ignore[union-attr,arg-type]
        elif choice == 2 and isinstance(parent, list):
            parent.insert(key, copy.deepcopy(rng.choice(_ODD_VALUES) if rng.random() < 0.5 else parent[key]))
        elif isinstance(parent[key], int) and not isinstance(parent[key], bool):  # type: ignore[index]
            parent[key] += rng.choice([-1, 1, 1 << 32, -(1 << 63)])  # type: ignore[index]
    return document


def _stored_fields(registry: CoverageRegistry) -> list:
    """What the stored state keeps of every set (bindings are stored for expression sets only)."""
    return [
        (item.name, item.uid, item.kind, item.blocks, item.profile, dict(item.block_hits), item.expression)
        for item in registry
    ]


def test_fuzz_registry_state_full():
    rng = random.Random(42)
    seed = _full_registry().to_json()
    assert CoverageRegistry.from_json(seed).to_json() == seed
    decoded = 0
    for iteration in range(ITERATIONS):
        if iteration % 2:
            text = mutate(rng, seed.encode()).decode("utf-8", "replace")
        else:
            text = json.dumps(_mutate_document(rng, json.loads(seed)))
        try:
            restored = CoverageRegistry.from_json(text, image_base=rng.choice([None, 0x400000, 0x10400000, 0]))
        except ParseError:
            continue
        decoded += 1
        assert all(isinstance(item, CoverageSet) for item in restored)
        encoded = restored.to_json()
        again = CoverageRegistry.from_json(encoded)
        assert again.to_json() == encoded and again.highlight == restored.highlight
        assert _stored_fields(again) == _stored_fields(restored)
    assert decoded > 100  # the mutations also reach the decoding of profiles, hit counts and highlights


def test_fuzz_profile_decode():
    rng = random.Random(42)
    seed = CoverageProfile.from_records(
        [(0x10, 0x20), (0x18, 0x30), (0x18, 0x30), (0x100, 0x100), (0x100, 0x100), (0x200, 0x200), (MAX_U64, MAX_U64)]
    ).encode()
    decoded = 0
    for _ in range(ITERATIONS):
        document: dict = {"ranges": list(seed["ranges"]), "points": list(seed["points"])}
        for _ in range(rng.randint(1, 3)):
            key = rng.choice(["ranges", "points"])
            values = document.get(key)
            choice = rng.randrange(5)
            if not isinstance(values, list) or choice == 4:
                document[key] = rng.choice([None, "x", 5, {}, [[1]], [1.5, 1], []])
            elif choice == 0 and values:
                values[rng.randrange(len(values))] = copy.deepcopy(rng.choice(_ODD_VALUES + (rng.randrange(1 << 64),)))
            elif choice == 1 and values:
                del values[rng.randrange(len(values))]
            elif choice == 2:
                values.insert(rng.randrange(len(values) + 1), rng.randrange(-2, 1 << 65))
            else:
                values[rng.randrange(len(values) + 1):] = []
        try:
            profile = CoverageProfile.decode(document)
        except ParseError:
            continue
        decoded += 1
        ranges = profile.ranges()
        assert all(0 <= start < end <= MAX_U64 + 1 and depth >= 1 for start, end, depth in ranges)
        assert all(previous[1] <= current[0] for previous, current in zip(ranges, ranges[1:]))
        assert all(0 <= address <= MAX_U64 and count >= 1 for address, count in profile.points())
        assert CoverageProfile.decode(profile.encode()) == profile
    assert decoded > 100


def test_fuzz_pe_header():
    rng = random.Random(42)
    seeds = [pe_image(), pe_image(magic=0x10B), pe_image(lfanew=0x40), pe_image(lfanew=0xFF00)]
    parsed = 0
    for iteration in range(ITERATIONS):
        data = bytearray(rng.choice(seeds))
        lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        kind = iteration % 4
        if kind == 0:
            data = bytearray(mutate(rng, bytes(data)))
        elif kind == 1:  # an inflated or implausible e_lfanew
            value = rng.choice([0x10000, 0x10001, 0xFFFFFFFF, len(data) - 2, len(data), rng.randrange(1 << 32)])
            struct.pack_into("<I", data, 0x3C, value)
        elif kind == 2:  # SizeOfOptionalHeader too small, at the limit or inflated
            struct.pack_into("<H", data, lfanew + 20, rng.choice([0, 67, 68, 0xFFFF, rng.randrange(1 << 16)]))
            if rng.random() < 0.5:
                del data[lfanew + 24 + rng.randrange(0, 96):]
        else:  # truncated anywhere
            del data[rng.randrange(len(data) + 1):]
        source = rng.choice([bytes, bytearray, memoryview])(bytes(data))
        try:
            header = parse_pe_header(source)
        except ParseError:
            continue
        parsed += 1
        assert 0 <= header.machine <= 0xFFFF and 0 <= header.size_of_image <= MAX_U32
        assert 0 <= header.timestamp <= MAX_U32 and 0 <= header.checksum <= MAX_U32
        assert 0 <= header.image_base <= MAX_U64
    assert parsed > 100


def _random_model(rng: random.Random) -> CoverageData:
    modules = []
    used: set[int] = set()
    for _ in range(rng.randint(1, 4)):
        module_id = rng.randrange(0x10000)
        while module_id in used:
            module_id = rng.randrange(0x10000)
        used.add(module_id)
        base = rng.randrange(0, 1 << 47) & ~0xFFF
        size = rng.randint(1, 1 << 33)
        path = rng.choice(["C:\\Program Files\\app, inc\\", "/usr/lib/", "", "rel/"]) + rng.choice(
            ["a.dll", "b.so", "c", "d+e.exe"]
        )
        modules.append(
            Module(
                module_id,
                path.replace("\\", "/").rsplit("/", 1)[-1],
                base,
                size,
                path,
                rng.randrange(1 << 40),
                rng.randrange(1 << 32),
                rng.randrange(1 << 32),
            )
        )
    blocks = []
    for _ in range(rng.randint(0, 40)):
        module = rng.choice(modules)
        offset = rng.randrange(min(module.size, 1 << 32))
        blocks.append(Block(module.id, offset, rng.randrange(0x10000)))
    return CoverageData(modules, blocks)


def test_fuzz_drcov_writer_round_trip():
    rng = random.Random(42)
    for _ in range(ITERATIONS // 2):
        model = _random_model(rng)
        options = {
            "version": rng.choice([2, 3]),
            "module_table_version": rng.choice([2, 3, 4, 5]),
            "windows": rng.choice([None, True]),
        }
        layout = rng.choice([LAYOUT_STANDARD, LAYOUT_WIDE, "text"])
        if layout == "text":
            data = write_drcov(model, text_table=True, **options)
        else:
            data = write_drcov(model, layout=layout, **options)
        parsed = parse_drcov(data, strict=True)
        assert parsed.modules == model.modules
        assert parsed.blocks == model.blocks
        assert parsed.warnings == []


def test_fuzz_text_writers_round_trip():
    rng = random.Random(42)
    for _ in range(ITERATIONS // 2):
        names = rng.sample(["a.dll", "b.exe", "lib+c.so", "D.SYS", "e"], rng.randint(1, 3))
        modules = [Module(index, name, 0, 0, name) for index, name in enumerate(names)]
        blocks = [Block(rng.randrange(len(names)), rng.randrange(1 << 64), 0) for _ in range(rng.randint(1, 30))]
        used = sorted({block.module_id for block in blocks})
        # module+offset numbers modules by first appearance, so renumber the model the same way
        order = []
        for block in blocks:
            if block.module_id not in order:
                order.append(block.module_id)
        renumber = {old: new for new, old in enumerate(order)}
        expected_modules = [
            Module(renumber[m.id], m.name, 0, 0, m.path)
            for m in sorted((modules[i] for i in used), key=lambda m: renumber[m.id])
        ]
        expected_blocks = [Block(renumber[b.module_id], b.offset, 0) for b in blocks]
        parsed = parse_module_offset_text(write_module_offset_text(CoverageData(modules, blocks)), strict=True)
        assert parsed.modules == expected_modules and parsed.blocks == expected_blocks

        base = rng.randrange(0, 1 << 48)
        addresses = [Block(0, rng.randrange(1 << 32), 0) for _ in range(rng.randint(1, 30))]
        listed = CoverageData([Module(0, "t.exe", base, max(b.offset for b in addresses) + 1, "t.exe")], addresses)
        again = parse_address_list(write_address_list(listed), base, name="t.exe", strict=True)
        assert again.modules == listed.modules and again.blocks == listed.blocks


@pytest.mark.parametrize("seed", range(4))
def test_fuzz_huge_declared_counts_do_not_allocate(seed):
    rng = random.Random(42 + seed)
    for _ in range(50):
        count = rng.choice([0xFFFFFFFF, 1 << 30, 10**9])
        data = b"DRCOV VERSION: 2\nModule Table: version 2, count 1\nColumns: id, base, end, entry, path\n"
        data += b"0, 0, 0x1000, 0, a\n" + f"BB Table: {count} bbs\n".encode()
        data += bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))
        with pytest.raises(ParseError):
            parse_drcov(data, limits=SMALL_LIMITS)
        lenient = parse_drcov(data, limits=ParseLimits(max_blocks=1 << 32))
        assert len(lenient.blocks) <= 8 and any("truncated" in warning for warning in lenient.warnings)
