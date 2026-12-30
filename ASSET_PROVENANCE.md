# Asset Provenance

This file records the known origin and redistribution status of embedded binaries and data. It does not grant any rights beyond the applicable upstream licenses.

| File | Version / source | License status | Release status |
|---|---|---|---|
| `src/kernelsu/assets/KernelSUManager.apk` | KernelSU `v3.3.2`, version code `32767`, official release SHA-256 `6ec8cf9b…15790` | Upstream GPL-3.0; exact artifact provenance still requires verification | Blocked pending corresponding-source and signature review |
| `assets/ShizukuManager.apk` | Shizuku `13.6.0.r1086.2650830c` | Apache-2.0 | Verify official artifact signature before public redistribution |
| `assets/ksud` | KernelSU `v3.3.2` userspace, official release SHA-256 `6f8bea8e…2833c` | GPL-3.0 | Provide corresponding source/build information |
| `src/kernelsu/assets/ksu-template.ko` | 109 Honor KernelSU LKM with the reproducible bootstrap-credential patch in `patches/patch_ksu_bootstrap_creds_v331.py`; input/output checksums and source equivalent are documented in `docs/SU_ACCESS_FIX.md` | Module metadata declares `GPL`; full matching module source is still not in this tree | Existing release blocker remains |
| `src/kernelsu/assets/ksu-template-115.ko` | `ksu-template.ko` with 115 vermagic | Module metadata declares `GPL`; matching source not in this tree | Release blocker |
| `src/kernelsu/assets/ksu-template-117.ko` | `ksu-template.ko` with 117 vermagic | Module metadata declares `GPL`; matching source not in this tree | Release blocker |
| `src/kernelsu/assets/ko_syms-117.txt` | Filtered 117 kernel symbol subset for `ko_patch` + KernelSU LKM | Derived from 117 Honor firmware kernel symbol data | Release blocker |
| `libs/shizuku-*.jar` | Shizuku client libraries | Apache-2.0 | Include notice and license |
| `assets/syms.txt` | Derived from 109 Honor firmware kernel symbol data | No redistribution license established | Release blocker |
| `assets/syms-115.txt` | Derived from 115 Honor firmware kernel symbol data | No redistribution license established | Release blocker |
| `assets/syms-117.txt` | Derived from 117 Honor firmware kernel symbol data | No redistribution license established | Release blocker |
| `src/sukisu/assets/SukiSUManager.apk` | SukiSU Nova `v3.0.0`, package `com.sukisu.nova`, version code `35000`, official release SHA-256 `1202adb8…1ac85` | GPL-3.0; upstream source available | SukiSU flavor only |
| `src/sukisu/assets/ksud` | SukiSU Nova `v3.0.0` aarch64 userspace, official release SHA-256 `61e81ce1…e908f` | GPL-3.0 | SukiSU flavor only |
| `src/sukisu/assets/sukisu-template-*.ko` | Official SukiSU Nova `v3.0.0` Android17-6.18 LKM with flavor-specific vermagic; undefined symbols patched at runtime | GPL-2.0 kernel component | SukiSU flavor only |
| `src/sukisu/assets/lkm/{BVL,FCP,ROD2}-125.ko`, `src/kernelsu/assets/lkm/{BVL,FCP,ROD2}-125.ko` | Official per-KMI LKM patched by `scripts/patch-99491-lkm.py` for the BVL/FCP/ROD2 6.1.157 `task_struct` layout and `__arm64_sys_ni_syscall` stub hook (issue #13) | Same as the corresponding upstream LKM rows | SukiSU / KernelSU flavors; verify on device before release |
| `assets/exp/C7D-136`, `src/{kernelsu,sukisu}/assets/lkm/C7D-136.ko`, `src/{kernelsu,sukisu}/assets/syms/C7D-136.txt` | 99491 profile generated from Honor v981155 `6.1.157-android14-11-gc7dd3fa941b3-ab15371444` kernel (`C7D-136`, issues #12/#16); per-KMI LKM with vermagic and `--syscall-hook-only` patch | Project-generated profile; LKM same as corresponding upstream per-KMI rows | SukiSU / KernelSU flavors; verify on device before release |
| `src/{kernelsu,sukisu}/assets/lkm/{CGA,CGL,DNP,ROL}-125.ko` | Official per-KMI 6.1.157 LKM with `--syscall-hook-only` patch from `scripts/patch-99491-lkm.py` for the `.rodata` sys_call_table issue (issue #16 follow-up) | Same as the corresponding upstream LKM rows | SukiSU / KernelSU flavors; verify on device before release |
| `src/multi/assets/managers/kernelsu/*` | Mirror of the bundled KernelSU manager, ksud, and per-KMI KernelSU LKM/symbol assets (including the issue #13/#16 6.1.157 LKM patches and v3.3.2 updates) | Same status as the `src/kernelsu/assets/` rows above | Multi flavor; release blockers remain |
| `src/multi/assets/managers/sukisu/*` | Mirror of the bundled SukiSU Nova manager, ksud, and per-KMI SukiSU LKM/symbol assets (including the issue #13/#16 6.1.157 LKM patches) | Same status as the `src/sukisu/assets/` rows above | Multi flavor; release blockers remain |
| `src/multi/assets/managers/finasu/manager.apk` | FinaSU `me.yuki.fina`, version code `33475`, versionName `v2.2.3`, official release SHA-256 `8bc2cf25…e8741c` | GPL-3.0 upstream FinaSU | Experimental only; verify on device |
| `src/multi/assets/managers/finasu/ksud` | FinaSU `v2.2.3` aarch64 userspace extracted from the release APK's `lib/arm64-v8a/libksud.so` | GPL-3.0 upstream FinaSU | Experimental only |
| `src/multi/assets/managers/finasu/legacy/*.ko` | FinaSU `v2.2.3` 6.18 kg5 LKM with per-kernel vermagic | GPL-2.0 kernel component | Experimental only |
| `src/multi/assets/managers/finasu/lkm/*`, `syms/*` | KernelSU `v3.3.2` compatible per-KMI assets (with issue #13/#16 6.1.157 patches) used for FinaSU non-6.18 coverage | Same as KernelSU rows | Experimental only |
| `src/sukisu/assets/ko_syms-sukisu117.txt` | Filtered 117 kernel symbol subset for `ko_patch` + SukiSU Nova LKM | Derived from 117 Honor firmware kernel symbol data | SukiSU flavor only; release blocker |
| `native/ksu_grant.c`, `assets/ksu_grant` | Project implementation of the KernelSU root-fd bootstrap | Project MIT | Rebuild with `scripts/build-ksu-grant.sh`; output hash verified |
| `native/root_socket_client.c`, `assets/uar/root_socket_client` | Project TCP client used via Shizuku shell to proxy the local 127.0.0.1:14444 root payload without requesting the app `INTERNET` permission | Project MIT | Rebuild with `scripts/build-root-socket-client.sh`; output hash verified |
| `native/cve99491/*`, `assets/exp117`, `assets/ko_patch` | 99491 117 port and on-device LKM patcher (`native/cve99491/`); source included | `ko_patch.c` GPL-2.0-only (ported from `woshigenm`); `exp117.c` upstream research port requires review | Personal research only; rebuild with `scripts/build-cve99491.sh` |
| `native/cve98260/*`, `assets/cve98260_*` | Port of `sganggs/CVE-2026-98260-BRM-AN00` main at `8bb92a66a3d0` | Upstream provides no explicit license | Personal research only; public redistribution blocked |
| `assets/root_stage.sh`, `assets/ksu_grant.sh` | Project scripts | Project MIT | Include checksum |
| `assets/98260/timer-5.15.194-ELI` | WysseTemp CVE-2026-98260 timer for ELI 5.15.194, upstream commit `82d3f8e` | MIT; see `assets/licenses/WysseTemp-*` | Personal research; upstream device-verified on Honor Pad 10 |
| `assets/uar/pwn_stage-5.15.194-PGS`, `assets/uar/root_payload-5.15.194-PGS`, `assets/uar/ko_patch`, `assets/uar/ksu-uar-5.15.194-PGS.ko` | HAN-Root CVE-2026-143204 PGS payloads, LKM and ko_patch | HAN-Root Apache-2.0; UAR research has no explicit redistribution license; LKM GPL-2.0 | Personal research only |

## Checksums

Run:

```bash
./scripts/verify-assets.sh
```

The expected hashes are stored in `ASSET_SHA256SUMS`.
