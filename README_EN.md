# HOneClick

English | [中文](README.md)

HOneClick is an experimental temporary-root and security-research tool for Honor devices. It runs local exploit chains through Shizuku, matches the exact running kernel via `uname -r`, loads the matching root-manager kernel module, and initializes the corresponding userspace environment.

Current version: **2.1 Beta 2** (`versionCode 67`).

> [!WARNING]
> This project modifies live kernel state and loads kernel modules. Use it at your own risk. Do not use it for illegal purposes. Use it only on personally owned test devices with explicit permission.
>
> HOneClick is not affiliated with Honor, SukiSU, KernelSU, FinaSU, or Shizuku.

## Features

- **Exact kernel matching**: only complete kernel builds in the built-in support list may start. Unsupported kernels are rejected without falling back to a default exploit chain.
- **Automatic routing**: AUTO selects an exploit chain for the current kernel. Kernel 117 and the 125 adaptation entries prefer `CVE-2026-99491`; kernels 109/115 prefer `CVE-2026-98260`. You can also switch manually in the app.
- **Multiple managers**: the `multi` build bundles SukiSU, KernelSU, and FinaSU (SukiSU by default) and lets you pick one from a floating dropdown in step `02`.
- **Temporary root**: root is valid only for the current kernel boot. A full reboot removes it; a soft reboot does not unload the kernel module.
- **First-root soft-reboot prompt**: `04 Soft Reboot` and its related prompts appear only after the first successful root in a boot, and are not shown again after the soft reboot completes.
- **Chinese and English UI/logs**: the UI, status, progress stages, and runtime logs follow the selected language. Technical output (commands, paths, `stderr`, etc.) is left as-is.
- **No network permission**: the main app does not request `INTERNET` and contains no telemetry, ads, or accounts.

## Verified Kernels

| ID | Kernel | Route |
| --- | --- | --- |
| A (109) | `6.18.21-android17-5-g928d1bb4f1d7-abogki542339678-4k` | 98260 |
| B (115) | `6.18.21-android17-5-ge186062ea75f-abogki564062290-4k` | 98260 |
| C (117) | `6.18.21-android17-5-gfee2325de189-abogki572422516-4k` | 99491 / 98260 |

The app currently ships 17 supported kernel entries. The 2.1-beta series additionally adapts 36 `11.0.0.125` builds across 16 kernel releases for the 99491 route, selecting `exp125/<release>`, the matching KMI LKM, and `ko_syms` from `uname -r`.

> [!IMPORTANT]
> Only WKL-AN20 (117) and Win2 have been verified on real hardware. Except for WKL-125 (which reuses the 117 kernel), the other 125 adaptations are static adaptations and **must not be treated as verified root**.

## Usage

1. Enable Wireless Debugging and start the official Shizuku service.
2. Install and open HOneClick.
3. Tap `01 SHIZUKU` and grant the app permission in Shizuku.
4. In step `02`, pick SukiSU / KernelSU / FinaSU from the manager dropdown, then tap “Install Manager”. If it is already installed, use “Open Manager”.
5. Tap `03 Start Root`. The app keeps the screen on while running; the full flow usually takes 10–30 minutes.
6. When root succeeds, the app stays on the current screen. If this is the first root of the current boot, `04 Soft Reboot` and “Rooted. Please run 04 Soft Reboot.” are shown.
7. Tapping `04 Soft Reboot` restarts the Android userspace only and does not unload the kernel module. The app closes; reopen it to continue using the already-loaded root.

If a step makes no progress for more than 5 minutes, reboot the device and try again. After a `98260` reclaim failure, do not retry immediately: the app parks the UAF process and the device must be rebooted first.

## Managers and Build Flavors

| Flavor | Application ID | Description |
| --- | --- | --- |
| `multi` (default) | `com.aiden.honeclick` | Bundles SukiSU / KernelSU / FinaSU with all three `ksud` builds and per-KMI LKM/symbol tables |
| `kernelsu` | `com.aiden.honeclick.kernelsu` | KernelSU only, smaller APK |
| `sukisu` | `com.aiden.honeclick` | SukiSU only |

FinaSU is experimental: the 109/115/117 legacy paths use FinaSU's own template, while the 125/per-KMI paths reuse a KernelSU-compatible LKM. It has not been verified on all models.

## Build

Requirements:

- JDK 21
- Android SDK Platform 37
- Android Build Tools 37.0.0
- Android Gradle Plugin 9.4.1
- Kotlin Compose Plugin 2.4.20
- NDK `28.2.13676358` for the native helpers

Configure the SDK in `local.properties` or via `ANDROID_HOME`.

```bash
./gradlew assembleMultiDebug
./gradlew assembleKernelsuDebug
./gradlew assembleSukisuDebug
```

Release signing is provided through environment variables. Without them, Gradle produces unsigned APKs:

```bash
export HONOR_KEYSTORE=/absolute/path/to/release.keystore
export HONOR_STORE_PASSWORD='...'
export HONOR_KEY_ALIAS='...'
export HONOR_KEY_PASSWORD='...'
./gradlew assembleMultiRelease
```

Asset verification:

```bash
./scripts/verify-assets.sh
python3 scripts/verify-manager-assets.py
```

### Generate a profile from a kernel Image

```bash
python3 scripts/generate-kernel-profile.py kernel.bin \
  --symbols-out assets/syms-new.txt \
  --module-asset ksu-template-new.ko \
  --update-profiles assets/exploit-profiles.json
```

### SukiSU Ultra CLI flow

The repository also provides a standalone 98260 + SukiSU CLI flow that does not replace the bundled manager:

```bash
ANDROID_SERIAL=<DEVICE_SERIAL> ./scripts/root-98260-sukisu.sh --check
ANDROID_SERIAL=<DEVICE_SERIAL> ./scripts/root-98260-sukisu.sh --preflight
```

See [docs/SUKISU_CLI.md](docs/SUKISU_CLI.md) for details.

## CI / CD

- `.github/workflows/build.yml` verifies manager assets and `ASSET_SHA256SUMS`, builds the `multi` / `kernelsu` / `sukisu` debug APKs in a matrix, and uploads artifacts.
- `.github/workflows/release.yml` builds `assembleMultiRelease` and publishes a GitHub Release when a `v*` tag is pushed.

Release requires the following repository secrets:

```text
HONOR_KEYSTORE_BASE64
HONOR_STORE_PASSWORD
HONOR_KEY_ALIAS
HONOR_KEY_PASSWORD
```

## Privacy

The main app manifest does not request `INTERNET` and contains no telemetry, ads, or accounts. It runs commands locally through Shizuku and creates temporary files under `/data/local/tmp`.

Shizuku, SukiSU, KernelSU, and FinaSU managers bundled in the APK are separate applications; their network and privacy behavior is governed by their upstream projects.

## 11.0.0.125 Adaptation

The 2.1-beta series integrates 36 `11.0.0.125` builds across 16 kernel releases for the 99491 route. See [docs/99491-125/](docs/99491-125/) for model mappings, scan coverage, parameter matrices, and KMI/LKM records.

- 5.15 / 6.1 / 6.6 / 6.12 / 6.18 use the KernelSU/SukiSU LKM matching their KMI, with `ko_syms` regenerated per model.
- `ROL` uses a statically derived experimental trace site for `cred_link`; `PGS/PGT/PGT20` have been removed from the support list.
- Except for WKL-125 (reusing the 117 kernel), the other 125 builds have not been verified on real hardware.

## Known Limitations

- Root is valid only for the current kernel boot; a full reboot requires a new root run.
- After a `98260` reclaim failure, do not retry immediately; reboot the device first.
- `99491` has been verified end-to-end on WKL-AN20 with SukiSU + `selinux_state-7`. The Wacom write in caps can still miss; a miss may lead to a delayed panic, so do not retry repeatedly.
- Different system versions, kernel configurations, or partition layouts may break the flow.
- There is no bootloader unlock, partition flashing, or permanent root.

## Contributing

Device compatibility reports, exploit analysis, stability fixes, documentation, and UI improvements are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first:

- Test only on your own devices or devices you are explicitly authorized to use.
- Remove device serial numbers, accounts, IP addresses, and personal paths from logs before submitting.
- Do not submit third-party APKs, kernel modules, firmware, or extracted binaries of unknown origin.
- When adding third-party code or binaries, include the source, version, license, and corresponding source requirements.
- When changing device addresses, cred layouts, or race parameters, include the device model, full kernel version, reproduction steps, and pass criteria.

Report security issues privately as described in [SECURITY.md](SECURITY.md) instead of opening a public issue with working exploit details.

## Acknowledgements

- [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491): original 99491 exploit chain, the basis for this project's 117 port and `selinux_state-7`/AVC route.
- [sganggs/CVE-2026-98260-BRM-AN00](https://github.com/sganggs/CVE-2026-98260-BRM-AN00): 98260 trigger, timer-slab reclaim, and temporary-root research.
- [KernelSU](https://github.com/tiann/KernelSU) by weishu and contributors: KernelSU kernel module, `ksud`, and userspace management.
- [Shizuku](https://github.com/RikkaApps/Shizuku) by Rikka and contributors: privileged shell channel without restarting the app process.
- [AndroidLiquidGlass](https://github.com/Kyant0/AndroidLiquidGlass) by Kyant0 and contributors: liquid-glass visual components.
- [Denver3D/HOneClick-FinaSU](https://github.com/Denver3D/HOneClick-FinaSU): FinaSU manager and related assets.
- Android Open Source Project, JetBrains, and the Kotlin/Compose contributors: AndroidX, Jetpack Compose, and related foundations.
- The authors of OnePlus one-click root and HyperBreak research: references for flow comparison, KernelSU initialization, and candidate-process approaches.

## License

Original code in this project is licensed under the MIT License, Copyright (c) 2026 superboyyy.

Third-party components are not relicensed by this project. KernelSU, Shizuku, FinaSU, AndroidLiquidGlass, AndroidX, Compose, and Kotlin remain under their respective upstream licenses.

The CVE-2026-99491 and CVE-2026-98260 code comes from public research repositories. This project keeps it for research and personal testing only; parts without an explicit upstream license must not be represented as MIT or used for unreviewed public binary distribution.
