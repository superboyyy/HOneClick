# Third-party notices

## CVE-2026-98260 upstream exploit

- Source: `CVE-2026-98260` reference implementation by woshigenm (MIT).
- Files derived from it in this repository: `src/uid0.c`, `src/kernel_profile.h`,
  `src/lifecycle.h`, `src/trace_ids.h`, `src/vuln_precheck.h`.
- License: MIT, see [LICENSE](LICENSE).

## Android Open Source Project kernel

- Kernel sources used to derive the profile (symbol addresses, BTF layouts):
  `aosp_kernel-common-android13-5.15`, branch `2025-12`, CI build `ab15936612`
  (`5.15.194-android13-8-00038-g853eb7b6b965-ab15936612`).
- License: GPL-2.0. No kernel source is redistributed here; only the numeric
  offsets and addresses needed to match the running device.

## Tools

- Android NDK (LLVM toolchain) — Apache-2.0 / LLVM license.
- `pyelftools` (`scripts/patch_tls.py`) — public domain / Unlicense.
- Android platform-tools (adb) — Apache-2.0.
