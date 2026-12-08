"""Synthetic arm64 kernel Images for kallsyms parser tests.

No real firmware is checked in.  The legacy layout mirrors 6.1/5.15:

    offsets | relative_base | num_syms | pad | names | markers | token_table | token_index

The modern layout mirrors 6.4+:

    num_syms | names | markers | token_table | token_index | offsets | relative_base

The fixtures are intentionally small but exercise the same structural anchors:
markers every 256 records, a 256-entry token table, a 512-byte token index and
a relative base that is not hard-coded to 0xffffffc080000000.
"""

from __future__ import annotations

import struct

RECORDS_PER_MARKER = 256
MARKER_COUNT = 128
TOTAL_RECORDS = RECORDS_PER_MARKER * MARKER_COUNT


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _token_table(real_records: list[str]) -> tuple[list[str], dict[str, int]]:
    """Build 256 printable tokens and map each record string to a token index."""
    prefix = [f"p{i}" for i in range(97)]
    letters = [chr(ord("a") + i) for i in range(26)]
    suffix = [f"s{i}" for i in range(133)]
    tokens = prefix + letters + suffix

    index: dict[str, int] = {}
    next_slot = 123
    for record in real_records:
        if record not in index:
            if next_slot >= 256:
                raise ValueError("too many distinct test symbols")
            tokens[next_slot] = record
            index[record] = next_slot
            next_slot += 1
    if "T_dummy" not in index:
        tokens[next_slot] = "T_dummy"
        index["T_dummy"] = next_slot
    return tokens, index


def _encode_names(symbols: list[tuple[int, str, str]], token_index: dict[str, int]):
    records = bytearray()
    positions: list[int] = []
    q = 0
    real_count = len(symbols)
    for i in range(TOTAL_RECORDS):
        if i % RECORDS_PER_MARKER == 0:
            positions.append(q)
        if i < real_count:
            address, name, kind = symbols[i]
            record = kind + name
            token = token_index[record]
        else:
            token = token_index["T_dummy"]
            record = "T_dummy"
        # The record length is the number of token indices, not the decoded
        # string length.  Each test record uses exactly one token.
        records.append(1)
        records.append(token)
        q += 2
    return bytes(records), positions


def _offsets(symbols: list[tuple[int, str, str]]) -> list[int]:
    offsets = [address for address, _, _ in symbols]
    next_offset = max(offsets, default=0) + 0x1000
    while len(offsets) < TOTAL_RECORDS:
        offsets.append(next_offset)
        next_offset += 8
    return offsets


def _assemble(
    base: int,
    symbols: list[tuple[int, str, str]],
    *,
    legacy: bool,
) -> bytes:
    records = [kind + name for _, name, kind in symbols]
    tokens, token_index = _token_table(records)
    names, positions = _encode_names(symbols, token_index)
    offsets = _offsets(symbols)

    token_blob = b"".join(token.encode("ascii") + b"\0" for token in tokens)
    token_index_blob = b"".join(
        struct.pack("<H", sum(len(token) + 1 for token in tokens[:i]))
        for i in range(256)
    )
    offsets_blob = b"".join(struct.pack("<I", value) for value in offsets)
    markers_blob = b"".join(struct.pack("<I", value) for value in positions)

    if legacy:
        # offsets | relative_base | num_syms | pad | names | markers | token | index
        offsets_start = 0x1000
        base_off = align(offsets_start + len(offsets_blob), 8)
        names_start = align(base_off + 8 + 8, 8)
        markers_start = names_start + len(names)
        token_start = markers_start + len(markers_blob)
        index_start = align(token_start + len(token_blob), 8)
        total = index_start + len(token_index_blob)
        image = bytearray(total)
        image[offsets_start:offsets_start + len(offsets_blob)] = offsets_blob
        struct.pack_into("<Q", image, base_off, base)
        struct.pack_into("<I", image, base_off + 8, TOTAL_RECORDS)
        image[names_start:names_start + len(names)] = names
        image[markers_start:markers_start + len(markers_blob)] = markers_blob
        image[token_start:token_start + len(token_blob)] = token_blob
        image[index_start:index_start + len(token_index_blob)] = token_index_blob
        return bytes(image)

    # num_syms | names | markers | token | index | offsets | relative_base
    offsets_start = 0x1000
    names_start = align(offsets_start + 4, 4)
    markers_start = names_start + len(names)
    token_start = align(markers_start + len(markers_blob), 8)
    index_start = align(token_start + len(token_blob), 8)
    offsets_off = align(index_start + len(token_index_blob), 4)
    base_off = align(offsets_off + len(offsets_blob), 8)
    total = base_off + 8
    image = bytearray(total)
    struct.pack_into("<I", image, offsets_start, TOTAL_RECORDS)
    image[names_start:names_start + len(names)] = names
    image[markers_start:markers_start + len(markers_blob)] = markers_blob
    image[token_start:token_start + len(token_blob)] = token_blob
    image[index_start:index_start + len(token_index_blob)] = token_index_blob
    image[offsets_off:offsets_off + len(offsets_blob)] = offsets_blob
    struct.pack_into("<Q", image, base_off, base)
    return bytes(image)


def build_legacy_image(base: int, symbols: list[tuple[int, str, str]]) -> bytes:
    return _assemble(base, symbols, legacy=True)


def build_modern_image(base: int, symbols: list[tuple[int, str, str]]) -> bytes:
    return _assemble(base, symbols, legacy=False)


if __name__ == "__main__":
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--base", type=lambda value: int(value, 0), default=0xFFFFFFC008000000)
    parser.add_argument("--legacy", action="store_true")
    args = parser.parse_args()
    # Offsets are relative to 0xffffffc008000000 (the 6.1 link base).
    sample = [
        (0, "_text", "T"),
        (0x59FE58, "do_timer_create", "T"),
        (0x14DCA0, "prepare_creds", "T"),
        (0x2C2CDB8, "selinux_state", "D"),
        (0x2A626B0, "init_user_ns", "D"),
        (0x25D0510, "root_user", "D"),
        (0x25D05B8, "init_groups", "D"),
        (0x25D0A88, "init_ucounts", "D"),
    ]
    image = (
        build_legacy_image(args.base, sample)
        if args.legacy
        else build_modern_image(args.base, sample)
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(image)
    print(f"{len(image)} bytes -> {args.output}")
