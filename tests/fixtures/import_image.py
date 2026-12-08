"""Assemble a synthetic 6.1-like Image that exercises the whole import path."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from btf_fixture import build_61_btf  # noqa: E402
from kallsyms_fixture import build_legacy_image, build_modern_image  # noqa: E402

BASE_61 = 0xFFFFFFC008000000
BASE_618 = 0xFFFFFFC080000000

# Deliberately small offsets so the synthetic Image stays a few hundred KB.
SYMBOLS = [
    (0x00000, "_text", "T"),
    (0x81000, "kmem_cache_alloc", "T"),
    (0x81100, "kmem_cache_alloc_node", "T"),
    (0x82000, "do_timer_create", "T"),
    (0x83000, "prepare_creds", "T"),
    (0x84000, "begin_new_exec", "T"),
    (0x85000, "unshare_files", "T"),
    (0x85100, "exec_task_namespaces", "T"),
    (0x85200, "posix_cpu_timers_exit", "T"),
    (0x85300, "exit_itimers", "T"),
    (0x86000, "selinux_state", "D"),
    (0x86100, "init_user_ns", "D"),
    (0x86200, "root_user", "D"),
    (0x86300, "init_groups", "D"),
    (0x86400, "init_ucounts", "D"),
]

FUNCTIONS = {
    "kmem_cache_alloc": 0x81000,
    "do_timer_create": 0x82000,
    "prepare_creds": 0x83000,
    "begin_new_exec": 0x84000,
    "unshare_files": 0x85000,
    "exec_task_namespaces": 0x85100,
    "posix_cpu_timers_exit": 0x85200,
    "exit_itimers": 0x85300,
}

BTF_OFFSET = 0x90000
RELEASE_OFFSET = 0x98000
IMAGE_SIZE = 0xA0000


def bl_instruction(pc: int, target: int) -> int:
    delta = target - pc
    if delta % 4 or not (-0x8000000 <= delta < 0x8000000):
        raise ValueError(f"bad BL delta {delta:#x}")
    return 0x94000000 | ((delta // 4) & 0x03FFFFFF)


def build_import_image() -> bytes:
    image = bytearray(build_legacy_image(BASE_61, SYMBOLS))
    if len(image) < IMAGE_SIZE:
        image.extend(b"\0" * (IMAGE_SIZE - len(image)))

    def put_bl(pc: int, target: int) -> None:
        struct.pack_into("<I", image, pc, bl_instruction(pc, target))

    # call-site derivation: do_timer_create / prepare_creds -> kmem_cache_alloc
    put_bl(0x82000, FUNCTIONS["kmem_cache_alloc"])
    put_bl(0x83000, FUNCTIONS["kmem_cache_alloc"])

    # vulnerability ordering inside begin_new_exec
    put_bl(0x84000, FUNCTIONS["unshare_files"])
    put_bl(0x84004, FUNCTIONS["exec_task_namespaces"])
    put_bl(0x84008, FUNCTIONS["posix_cpu_timers_exit"])
    put_bl(0x8400C, FUNCTIONS["exit_itimers"])

    btf = build_61_btf()
    image[BTF_OFFSET:BTF_OFFSET + len(btf)] = btf
    release = b"Linux version 6.1.157-android14-11-g8ed20bdebf81-test\0"
    image[RELEASE_OFFSET:RELEASE_OFFSET + len(release)] = release
    return bytes(image)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    data = build_import_image()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(data)
    print(f"{len(data)} bytes -> {args.output}")
