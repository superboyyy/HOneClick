"""Minimal BTF blobs for KernelProfileGenerator tests.

The production parser only needs struct/union members and sizes.  Member
offsets are stored in bits, as in a real BTF section.
"""

from __future__ import annotations

import struct

BTF_MAGIC = 0xEB9F
KIND_STRUCT = 4
KIND_UNION = 5


class BtfBuilder:
    def __init__(self) -> None:
        self._strings = bytearray(b"\0")
        self._string_offsets: dict[str, int] = {}

    def string(self, value: str) -> int:
        if not value:
            return 0
        if value not in self._string_offsets:
            self._string_offsets[value] = len(self._strings)
            self._strings.extend(value.encode("utf-8") + b"\0")
        return self._string_offsets[value]

    def struct(self, name: str, size: int, members: list[tuple[str, int]]) -> bytes:
        """members: list of (name, byte_offset)."""
        body = bytearray()
        for member_name, byte_offset in members:
            body.extend(struct.pack(
                "<III",
                self.string(member_name),
                1,  # type id: arbitrary, the parser ignores it
                byte_offset * 8,
            ))
        info = (KIND_STRUCT << 24) | len(members)
        return struct.pack("<III", self.string(name), info, size) + body

    def build(self, type_entries: list[bytes]) -> bytes:
        type_blob = b"".join(type_entries)
        header = struct.pack(
            "<HBBIIIII",
            BTF_MAGIC,
            1,
            0,
            24,
            0,
            len(type_blob),
            len(type_blob),
            len(self._strings),
        )
        return header + type_blob + bytes(self._strings)


def build_61_btf() -> bytes:
    """6.1-like layout: cred.uid=4, security=0x78, ... group_info=0x98."""
    builder = BtfBuilder()
    kitimer = builder.struct("k_itimer", 0x108, [("it", 0x78)])
    task = builder.struct("task_struct", 0x12C0, [("cred", 0x838)])
    cred = builder.struct("cred", 0xB0, [
        ("uid", 0x04),
        ("suid", 0x0C),
        ("cap_inheritable", 0x28),
        ("cap_permitted", 0x30),
        ("cap_effective", 0x38),
        ("cap_bset", 0x40),
        ("cap_ambient", 0x48),
        ("security", 0x78),
        ("user", 0x80),
        ("user_ns", 0x88),
        ("ucounts", 0x90),
        ("group_info", 0x98),
    ])
    return builder.build([kitimer, task, cred])


def build_618_btf() -> bytes:
    """6.18-like layout: cred.uid=8, security=0x80, ... group_info=0xA0."""
    builder = BtfBuilder()
    kitimer = builder.struct("k_itimer", 0x180, [("it", 0xE0)])
    task = builder.struct("task_struct", 0x12C0, [("cred", 0x908)])
    cred = builder.struct("cred", 0xB8, [
        ("uid", 0x08),
        ("suid", 0x10),
        ("cap_inheritable", 0x30),
        ("cap_permitted", 0x38),
        ("cap_effective", 0x40),
        ("cap_bset", 0x48),
        ("cap_ambient", 0x50),
        ("security", 0x80),
        ("user", 0x88),
        ("user_ns", 0x90),
        ("ucounts", 0x98),
        ("group_info", 0xA0),
    ])
    return builder.build([kitimer, task, cred])


if __name__ == "__main__":
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--layout", choices=["6.1", "6.18"], default="6.1")
    args = parser.parse_args()
    blob = build_61_btf() if args.layout == "6.1" else build_618_btf()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(blob)
    print(f"{len(blob)} bytes -> {args.output}")
