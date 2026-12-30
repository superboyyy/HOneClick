#!/usr/bin/env python3
"""Patch the android14-6.1 KernelSU/SukiSU LKM for 6.1.157 Honor kernels.

Two independent changes are applied to the LKM binary:

1. task_struct offsets are shifted to match BVL/FCP/ROD2 BTF (71 immediates
   for SukiSU, 63 for KernelSU), including embedded seccomp fields, the
   relative access through &task->thread_node in
   ksu_mark_running_process_locked (0x140 -> 0x148), and the
   signal->pids accesses in do_set_init_pgrp (plus its init_task+0x890
   relocation).  This is only for the larger BVL/FCP/ROD2 layout.
2. ksu_syscall_table_hook() is redirected to a tiny helper in the unused
   ksu_syscall_table_unhook() body.  Instead of writing the .rodata syscall
   table slot (which does not take effect on 6.1.157 Honor kernels), the
   helper patches the first instruction of __arm64_sys_ni_syscall to branch
   to ksu_syscall_dispatcher.  The module is never unloaded, so losing unhook
   is acceptable here.

The stock android14-6.1 LKM also needs change 2 on the standard 6.1.157
layout (CGA/CGL/DNP/ROL/C7D-136); pass --syscall-hook-only to skip change 1
and all task_struct/signal relocations. Supported stock templates include
KernelSU v3.3.1/v3.3.2, SukiSU/Nova v3.0.0, and FinaSU v2.2.3; the helper
also stores the old handler into the optional out-pointer (x2) used by
FinaSU's syscall hooks.

The script rejects any LKM whose .text does not match one of the two known
stock templates, so it cannot accidentally patch a different KMI.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path

STOCK_TEXT_SHA256 = {
    "73799fd808e4236cbe70c62d033e6e14b9694d03e6c4f694ed949fb5744b1470": ("sukisu", 71, True),
    "6581c43d1ab742d6f58adc8b4505f0629ef106ef78ed446eaa1e068e204dbbe1": ("kernelsu", 63, True),
    "b6c990959655f6318e3e9c2bcaf6ceb2c172a517da5685b824a1f121d9a220a3": ("kernelsu-v3.3.2", 65, True),
    "ed5e2d90452041967040c52d3e57ba601d8e44f6822ab3b74d9240d3451c1654": ("finasu-v2.2.3", 94, False),
}

# CGA/CGL/DNP/ROL layout (what the stock LKM was compiled for) -> BVL/FCP/ROD2.
# 0x340 is accessed relative to task->tasks (0x550): 0x550 + 0x340 = signal.
TASK_OFFSET_MAP = {
    0x340: 0x348,
    0x830: 0x838,
    0x838: 0x840,
    0x848: 0x850,
    0x870: 0x878,
    0x878: 0x880,
    0x890: 0x898,
    0x898: 0x8a0,
    0x8f0: 0x8f8,
    # task->seccomp is embedded at 0x900 in the stock layout.  Its subfields
    # move with it: mode 0x900 -> 0x908, filter_count 0x904 -> 0x90c,
    # filter pointer 0x908 -> 0x910.
    0x900: 0x908,
    0x904: 0x90C,
    0x908: 0x910,
}

# helper at ksu_syscall_table_unhook:
#   stp x29, x30, [sp, #-0x20]!
#   mov x29, sp
#   ldr x9, [x0]              ; old handler in sys_call_table[nr]
#   ldr x10, [x1]             ; new handler (ksu_syscall_dispatcher)
#   sub x10, x10, x9
#   asr x10, x10, #2
#   ubfx x10, x10, #0, #26
#   movz w11, #0x1400, lsl #16
#   orr w11, w11, w10         ; b <dispatcher>
#   str w11, [sp, #0x10]
#   mov x0, x9
#   add x1, sp, #0x10
#   mov w2, #4
#   mov w3, #3                ; icache + dcache
#   bl ksu_patch_text         ; patched below
#   ldp x29, x30, [sp], #0x20
#   ret
HELPER_WORDS = [
    0xA9BE7BFD, 0x910003FD, 0xF9400009, 0xF940002A, 0xB4000042,
    0xF9000049, 0xCB09014A, 0x9342FD4A, 0xD340654A, 0x52A2800B,
    0x2A0A016B, 0xB90013EB, 0xAA0903E0, 0x910043E1, 0x52800082,
    0x52800063, 0x00000000, 0xA8C27BFD, 0xD65F03C0,
]
HELPER_SIZE = len(HELPER_WORDS) * 4


class PatchError(RuntimeError):
    pass


def bl(pc: int, target: int) -> int:
    delta = target - pc
    if delta % 4:
        raise PatchError(f"unaligned branch {pc:#x} -> {target:#x}")
    return 0x94000000 | ((delta >> 2) & 0x03FFFFFF)


def load_sections(raw: bytes) -> tuple[dict[str, tuple[int, int, int]], list[tuple[int, int, int]]]:
    if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        raise PatchError("expected little-endian ELF64")
    shoff = struct.unpack_from("<Q", raw, 0x28)[0]
    shent = struct.unpack_from("<H", raw, 0x3A)[0]
    shnum = struct.unpack_from("<H", raw, 0x3C)[0]
    shstrndx = struct.unpack_from("<H", raw, 0x3E)[0]
    if shent != 64:
        raise PatchError("unexpected section header size")
    headers = []
    for i in range(shnum):
        off = shoff + i * shent
        name_off, typ = struct.unpack_from("<II", raw, off)
        flags, addr, soff, size = struct.unpack_from("<QQQQ", raw, off + 8)
        link, info = struct.unpack_from("<II", raw, off + 40)
        entsize = struct.unpack_from("<Q", raw, off + 56)[0]
        headers.append((name_off, typ, flags, addr, soff, size, link, info, entsize))
    shstr_off, shstr_size = headers[shstrndx][4], headers[shstrndx][5]
    shstr = raw[shstr_off:shstr_off + shstr_size]
    sections: dict[str, tuple[int, int, int]] = {}
    for i, h in enumerate(headers):
        end = shstr.find(b"\0", h[0])
        name = shstr[h[0]:end].decode("ascii", "replace")
        sections[name] = (i, h[4], h[5])
    return sections, headers


def symbols(raw: bytes, sections: dict[str, tuple[int, int, int]]) -> tuple[dict[str, int], list[str]]:
    _, sym_off, sym_size = sections[".symtab"]
    _, str_off, str_size = sections[".strtab"]
    strings = raw[str_off:str_off + str_size]
    out = {}
    ordered = []
    for pos in range(sym_off, sym_off + sym_size, 24):
        name_off, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", raw, pos)
        end = strings.find(b"\0", name_off)
        name = strings[name_off:end].decode("ascii", "replace")
        ordered.append(name)
        if name:
            out[name] = value
    return out, ordered


def patch(raw: bytes, syscall_hook_only: bool = False) -> tuple[bytes, int, int]:
    sections, headers = load_sections(raw)
    text_idx, text_off, text_size = sections[".text"]
    text = raw[text_off:text_off + text_size]
    digest = hashlib.sha256(text).hexdigest()
    if digest not in STOCK_TEXT_SHA256:
        raise PatchError(f"unsupported LKM .text SHA-256: {digest}")
    template_name, full_expected, require_relative = STOCK_TEXT_SHA256[digest]
    syms, sym_names = symbols(raw, sections)
    for name in ("ksu_patch_text", "ksu_syscall_table_hook", "ksu_syscall_table_unhook"):
        if name not in syms:
            raise PatchError(f"missing symbol {name}")

    data = bytearray(raw)
    text = bytearray(text)

    patched = 0
    pgrp_fn = pgrp_end = None
    if not syscall_hook_only:
        # 1. Shift task_struct field immediates.
        for off in range(0, text_size, 4):
            insn = struct.unpack_from("<I", text, off)[0]
            new_insn = None
            if (insn & 0x3B000000) == 0x39000000:
                size = (insn >> 30) & 3
                scale = 1 << size
                imm = ((insn >> 10) & 0xFFF) * scale
                rn = (insn >> 5) & 0x1F
                if imm in TASK_OFFSET_MAP and rn not in (29, 30, 31):
                    new_imm = TASK_OFFSET_MAP[imm]
                    if new_imm % scale:
                        raise PatchError("unaligned replacement offset")
                    new_insn = (insn & ~(0xFFF << 10)) | ((new_imm // scale) << 10)
            elif (insn & 0xFF800000) == 0x91000000:
                imm = (insn >> 10) & 0xFFF
                if imm in TASK_OFFSET_MAP:
                    new_insn = (insn & ~(0xFFF << 10)) | (TASK_OFFSET_MAP[imm] << 10)
            if new_insn is not None:
                struct.pack_into("<I", text, off, new_insn)
                patched += 1
        # The compiler also reads task->real_cred through &task->thread_node:
        # x28 = task+0x6f0 (thread_node offset is identical in both layouts), then
        # ldr x8, [x28, #0x140] reads task+0x830 (real_cred in the stock CGA
        # layout).  BVL/FCP/ROD2 place real_cred at 0x838, so the relative
        # immediate must be 0x148.
        if require_relative:
            mark_fn = syms.get("ksu_mark_running_process_locked")
            if mark_fn is None:
                raise PatchError("missing symbol ksu_mark_running_process_locked")
            relative = []
            for off in range(mark_fn, min(text_size, mark_fn + 0x400), 4):
                insn = struct.unpack_from("<I", text, off)[0]
                if (insn & 0xFFC00000) != 0xF9400000:  # LDR Xt, [Xn, #imm]
                    continue
                imm = ((insn >> 10) & 0xFFF) * 8
                if imm == 0x140:
                    new_insn = (insn & ~(0xFFF << 10)) | ((0x148 // 8) << 10)
                    struct.pack_into("<I", text, off, new_insn)
                    relative.append(off)
            if len(relative) != 1:
                raise PatchError(f"expected one thread_node-relative 0x140 access, got {relative}")
            patched += len(relative)

        # do_set_init_pgrp reads signal->pids[PIDTYPE_PGID/SID].  signal_struct is
        # 16 bytes larger before pids in the BVL/FCP/ROD2 layout (pids 0x170 ->
        # 0x180 in stock -> BVL), so the pids element offsets move +0x10 too.
        pgrp_fn = syms.get("do_set_init_pgrp")
        if pgrp_fn is None:
            raise PatchError("missing symbol do_set_init_pgrp")
        pgrp_end = min(text_size, pgrp_fn + 0x200)
        pgrp_hits = []
        for off in range(pgrp_fn, pgrp_end, 4):
            insn = struct.unpack_from("<I", text, off)[0]
            if (insn & 0xFFC00000) != 0xF9400000:  # LDR Xt, [Xn, #imm]
                continue
            imm = ((insn >> 10) & 0xFFF) * 8
            if imm in (0x180, 0x188):
                new_insn = (insn & ~(0xFFF << 10)) | (((imm + 0x10) // 8) << 10)
                struct.pack_into("<I", text, off, new_insn)
                pgrp_hits.append((off, imm))
        if len(pgrp_hits) != 4:
            raise PatchError(f"expected four signal->pids offsets, got {pgrp_hits}")
        patched += len(pgrp_hits)

        if patched != full_expected:
            raise PatchError(f"expected {full_expected} task offset immediates, patched {patched}")

    # 2. Find the syscall-table patch call and redirect to the stub helper.
    patch_text = syms["ksu_patch_text"]
    hook = syms["ksu_syscall_table_hook"]
    helper = syms["ksu_syscall_table_unhook"]
    _, rela_off, rela_size = sections[".rela.text"]
    call_sites = []
    for pos in range(rela_off, rela_off + rela_size, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, pos)
        sym_idx = r_info >> 32
        r_type = r_info & 0xFFFFFFFF
        if (hook <= r_offset < helper
                and r_type == 283 and sym_idx < len(sym_names)
                and sym_names[sym_idx] == "ksu_patch_text"):
            call_sites.append(r_offset)
    if len(call_sites) != 1:
        raise PatchError(f"expected one ksu_patch_text call in hook, got {call_sites}")
    call_site = call_sites[0]
    struct.pack_into("<I", text, call_site, bl(call_site, helper))

    if helper + HELPER_SIZE > text_size:
        raise PatchError("helper does not fit in .text")
    words = list(HELPER_WORDS)
    helper_call = helper + (len(HELPER_WORDS) - 3) * 4
    words[-3] = bl(helper_call, patch_text)
    for i, word in enumerate(words):
        struct.pack_into("<I", text, helper + i * 4, word)

    data[text_off:text_off + text_size] = text

    # Patch relocations: do_set_init_pgrp addresses init_task+0x890
    # (task->signal) via ADRP/LDR relocations; BVL moves signal to 0x898.
    # Also drop relocations that would overwrite the redirected call or helper.
    rela_idx, rela_off, rela_size = sections[".rela.text"]
    entries = []
    removed = 0
    signal_relocs = 0
    for pos in range(rela_off, rela_off + rela_size, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, pos)
        sym_idx = r_info >> 32
        if (not syscall_hook_only
                and pgrp_fn <= r_offset < pgrp_end
                and sym_idx < len(sym_names)
                and sym_names[sym_idx] == "init_task"
                and r_addend == 0x890):
            r_addend = 0x898
            signal_relocs += 1
        if r_offset == call_site or helper <= r_offset < helper + HELPER_SIZE:
            removed += 1
            continue
        entries.append(struct.pack("<QQq", r_offset, r_info, r_addend))
    if removed == 0:
        raise PatchError("no relocations removed (unexpected template?)")
    if not syscall_hook_only and signal_relocs != 2:
        raise PatchError(f"expected two init_task+0x890 relocations, got {signal_relocs}")
    compact = b"".join(entries)
    data[rela_off:rela_off + len(compact)] = compact
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shent = struct.unpack_from("<H", data, 0x3A)[0]
    struct.pack_into("<Q", data, shoff + rela_idx * shent + 0x20, len(compact))
    return bytes(data), patched, removed


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("input", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--syscall-hook-only", action="store_true",
                    help="only apply the syscall-hook redirect, skipping "
                         "BVL/FCP/ROD2 task_struct/signal offset changes")
    args = ap.parse_args()
    raw = args.input.read_bytes()
    try:
        output, patched, removed = patch(raw, syscall_hook_only=args.syscall_hook_only)
    except PatchError as exc:
        print(f"error: {exc}")
        return 1
    args.output.write_bytes(output)
    print(f"mode={'syscall-hook-only' if args.syscall_hook_only else 'full'} "
          f"patched={patched} relocations_removed={removed} "
          f"sha256={hashlib.sha256(output).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
