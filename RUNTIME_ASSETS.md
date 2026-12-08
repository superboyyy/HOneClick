# Runtime Assets

This repository includes the runtime assets used by the tested build. Their presence does not override third-party licenses or confirm redistribution rights for vendor-derived data.

The shared runtime files are located under `assets/`:

| File | Status |
|---|---|
| `assets/ShizukuManager.apk` | Included; Apache-2.0 attribution required |
| `assets/ksud` | Included; KernelSU GPL-3.0 obligations apply (overridden in `sukisu` flavor) |
| `assets/exploit-profiles.json` | Included; shared 98260 base profiles; manager-specific LKM/symbol paths are resolved at runtime |
| `assets/syms.txt` | Included; 109 firmware-derived symbols, redistribution rights unresolved |
| `assets/syms-115.txt` | Included; 115 firmware-derived symbols, redistribution rights unresolved |
| `assets/syms-117.txt` | Included; 117 firmware-derived symbols, redistribution rights unresolved |
| `assets/cve98260_plant` | Prebuilt helper; source included under `native/cve98260/` |
| `assets/cve98260_slide` | Prebuilt KASLR helper; source included under `native/cve98260/` |
| `assets/cve98260_su` | Prebuilt temporary-root client; source included under `native/cve98260/` |
| `assets/cve98260_module` | Prebuilt `finit_module` helper; source included under `native/cve98260/` |
| `assets/exp117` | 99491 117 aarch64 exploit binary; source included under `native/cve99491/` |
| `assets/ko_patch` | On-device ELF64 `.ko` vermagic/symbol patcher for 99491; source included under `native/cve99491/` |
| `assets/ksu_grant` | Prebuilt helper; reproducible source (`native/ksu_grant.c`) and build script included |

Manager and LKM assets are kept in separate Gradle source sets so each APK only bundles what it needs:

- **`src/multi/assets/managers/`** (default `multi` flavor):
  - `kernelsu/manager.apk`, `kernelsu/ksud`, `kernelsu/lkm/*.ko`, `kernelsu/syms/*.txt`, `kernelsu/legacy/*.ko`
  - `sukisu/manager.apk`, `sukisu/ksud`, `sukisu/lkm/*.ko`, `sukisu/syms/*.txt`, `sukisu/legacy/*.ko`
  - `finasu/manager.apk`, `finasu/ksud`, `finasu/lkm/*.ko`, `finasu/syms/*.txt`, `finasu/legacy/*.ko`
  - FinaSU legacy 109/115/117 templates come from the FinaSU fork; 125/per-KMI paths use KernelSU-compatible LKMs.


- **`src/sukisu/assets/`** (`sukisu` single-manager flavor):
  - `SukiSUManager.apk`, `ksud`, `exploit-profiles.json`
  - `sukisu-template-109.ko`, `sukisu-template-115.ko`, `sukisu-template-117.ko`
  - `ko_syms-sukisu117.txt` (99491 runtime symbol list for SukiSU 117 LKM)
  - `lkm/*.ko` and `syms/*.txt`: 15 个 125 release 的 SukiSU LKM / ko_syms
- **`src/kernelsu/assets/`** (`kernelsu` single-manager flavor):
  - `KernelSUManager.apk`
  - `ksu-template.ko`, `ksu-template-115.ko`, `ksu-template-117.ko`
  - `ko_syms-117.txt` (99491 runtime symbol list for KernelSU 117 LKM)
  - `lkm/*.ko` and `syms/*.txt`: 15 个 125 release 的 KernelSU LKM / ko_syms

2.1-beta 的 125 共享 exp 位于 `assets/exp/<label>`（15 个 release 代表；WKL-125 复用 117）。完整 36 个构建的对应关系、覆盖审计和 KMI 记录见 `docs/99491-125/`。

管理器资产可用以下脚本只读校验（package、versionCode、证书 SHA-256、APK SHA-256 和逐 KMI 文件）：

```bash
python3 scripts/verify-manager-assets.py
```

Keep the existing shell scripts and license files in `assets/`.

`cve98260_*` can be rebuilt with `scripts/build-cve98260.sh`. The 115 and 117
KernelSU module metadata can be regenerated with `scripts/build-ksu-template-115.sh`
and `scripts/build-ksu-template-117.sh`. The 99491 `exp117` and `ko_patch`
binaries are built from `native/cve99491/` with the fixed NDK; see
`scripts/build-cve99491.sh`.

Runtime helpers honor `HONOR_WORK`, allowing each root attempt to use a fresh
`/data/local/tmp/honor-run-*` directory instead of a stale fixed directory.

Expected hashes for all bundled runtime assets are listed in `ASSET_SHA256SUMS`. Run:

```bash
./scripts/verify-assets.sh
```

Do not publish runtime assets unless their source, license, and redistribution rights have been reviewed.
