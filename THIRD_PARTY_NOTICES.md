# Third-Party Notices

HOneClick's MIT License applies only to original project code. Third-party components retain their own copyrights and licenses.

## KernelSU

- Component: KernelSU kernel module, `ksud`, KernelSU Manager
- Tested version: KernelSU `v3.3.2`, manager version code `32767`
- Upstream: <https://github.com/tiann/KernelSU>
- License: GNU General Public License v3.0
- License text: [LICENSES/GPL-3.0.txt](LICENSES/GPL-3.0.txt)

The bundled KernelSU module is modified for the documented Honor kernel. The module metadata declares `license=GPL`. Before publicly redistributing an APK containing KernelSU binaries, the distributor must provide the complete corresponding source and build information required by the applicable GPL terms.

This source repository does not yet include a complete, matching KernelSU source tree. Public binary redistribution is therefore blocked pending resolution in [OPEN_SOURCE_CHECKLIST.md](OPEN_SOURCE_CHECKLIST.md).

## Shizuku

- Components: Shizuku Manager, Shizuku API/AIDL/provider/shared JARs
- Tested version: `13.6.0.r1086.2650830c`
- Upstream: <https://github.com/RikkaApps/Shizuku>
- License: Apache License 2.0
- License text: [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt)

## CVE-2026-99491 research code

- Upstream: <https://github.com/woshigenm/CVE-2026-99491>
- HOneClick port: `native/cve99491/`
- Embedded binaries: `assets/exp117`, `assets/ko_patch`
- License: `ko_patch.c` is distributed under GPL-2.0-only (Copyright (C) 2026 woshigenm); `exp117.c` is upstream research code with no explicit redistribution license established for this port.

The 99491 port and AVC-only route are personal research artifacts. Do not
redistribute the binary or exploit source without reviewing upstream terms and
the corresponding kernel-module obligations.

## CVE-2026-98260 research code

- Upstream: <https://github.com/sganggs/CVE-2026-98260-BRM-AN00>
- Baseline: main at `8bb92a66a3d0`
- Upstream files: `plant/uaf_plant.c`, `plant/pc98260_rootd.c`, `plant/pc98260_su.c`, `plant/slide_probe.c`
- License: no explicit upstream license was found at the audited revision

HOneClick adds a preflight mode, a fixed socket path, HOneClick integration and a 115/117 KernelSU module loader. These files are not MIT-licensed HOneClick originals and must not be redistributed as such without permission from the upstream author.


## SukiSU Nova (formerly SukiSU Ultra)

- Component: SukiSU Nova manager (`com.sukisu.nova`), `ksud`, and per-KMI / legacy LKMs
- Tested version: `v3.0.0`, manager version code `35000`
- Upstream: <https://github.com/SukiSU-Nova/SukiSU-Nova>
- License: GPL-2.0-only for kernel files; GPL-3.0-or-later for other components
- License text: [LICENSES/GPL-3.0.txt](LICENSES/GPL-3.0.txt)

The SukiSU flavor embeds the official release artifacts after verifying their
upstream SHA-256 checksums. The LKM vermagic is adjusted to the documented
Honor kernels, undefined symbols are resolved at runtime by HOneClick, and the
6.1.157 builds carry the same `task_struct`/syscall-hook compatibility patches
documented in `docs/99491-125/LKM-KMI.md`.

## FinaSU

- Component: FinaSU manager (`me.yuki.fina`), extracted `libksud.so` used as `ksud`, and legacy / per-KMI LKMs
- Tested version: `v2.2.3`, manager version code `33475`
- Upstream: <https://github.com/LyraVoid/FinaSU>
- License: GPL-2.0-only for kernel files; GPL-3.0 for userspace components as declared by upstream
- License text: [LICENSES/GPL-3.0.txt](LICENSES/GPL-3.0.txt)

FinaSU is experimental in HOneClick. The manager APK is the official release;
the bundled `ksud` is extracted from the release APK's arm64 libksud.so. The
legacy 109/115/117 modules use the official 6.18 kg5 LKM family, while the
per-KMI 125/C7D coverage uses the KernelSU-compatible LKM family documented in
`ASSET_PROVENANCE.md`.

## AndroidLiquidGlass / Backdrop

- Component: `io.github.kyant0:backdrop:2.0.1`
- Upstream: <https://github.com/Kyant0/AndroidLiquidGlass>
- License: Apache License 2.0
- License text: [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt)

## AndroidX, Jetpack Compose, Kotlin

- AndroidX and Jetpack Compose: Copyright The Android Open Source Project
- Kotlin: Copyright JetBrains s.r.o.
- License: Apache License 2.0
- License text: [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt)

## Honor firmware-derived data

`assets/syms.txt`, `assets/syms-115.txt`, and `assets/syms-117.txt` are derived from kernel symbol information associated with the tested Honor firmware. No open-source license has been established for that vendor-derived data. They must not be represented as MIT-licensed project source.

See [ASSET_PROVENANCE.md](ASSET_PROVENANCE.md) for the per-file review status.


## HAN-Root / CVE-2026-143204 payloads

- Project: <https://github.com/Origins-Eternity/HAN-Root> (Apache-2.0)
- Embedded binaries: `assets/uar/pwn_stage-5.15.194-PGS`, `assets/uar/root_payload-5.15.194-PGS`, `assets/uar/ko_patch`, `assets/uar/ksu-uar-5.15.194-PGS.ko`
- `pwn_stage`/`root_payload` derive from CVE-2026-143204 research by Hyunwoo Kim (@v4bel); upstream has no explicit redistribution license, so these binaries remain for personal research use.
- The embedded KernelSU-family LKM is GPL-2.0; see `assets/licenses/GPL-2.0.txt`.

## WysseTemp / CVE-2026-98260 ELI timer

- Project: <https://github.com/chipupelasmolokom9-ops/honor-temp-root> (MIT)
- Embedded binary: `assets/98260/timer-5.15.194-ELI` (upstream `backup/hey3-w09-ab15936612/timer`, commit `82d3f8e5c64f75ecacf81ff36869e860ca6ea07b`)
- Built for `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612`; see `assets/licenses/WysseTemp-MIT.txt` and `assets/licenses/WysseTemp-THIRD_PARTY_NOTICES.md`.
