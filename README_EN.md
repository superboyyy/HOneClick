# HOneClick

English | [中文](README.md)

HOneClick is an experimental temporary-root and security-research tool for Honor devices. It runs local exploit chains through Shizuku, matches the exact running kernel via `uname -r`, loads the matching root-manager kernel module, and initializes the corresponding userspace environment.

> [!WARNING]
> This project modifies live kernel state and loads kernel modules. Use it at your own risk. Do not use it for illegal purposes. Use it only on personally owned test devices with explicit permission.
>
> HOneClick is not affiliated with Honor, SukiSU, KernelSU, FinaSU, or Shizuku.

## Features

- **Exact kernel matching**: only complete kernel builds in the built-in support list may start. Unsupported kernels are rejected without falling back to a default exploit chain.
- **Multiple managers**: the `multi` build bundles SukiSU, KernelSU, and FinaSU (SukiSU by default) and lets you pick one from a floating dropdown in step `02`.
- **Temporary root**: root is valid only for the current kernel boot. A full reboot removes it; a soft reboot does not unload the kernel module.
- **Chinese and English UI/logs**: the UI, status, progress stages, and runtime logs follow the selected language. Technical output (commands, paths, `stderr`, etc.) is left as-is.
- **No network permission**: the main app does not request `INTERNET` and contains no telemetry, ads, or accounts.

## Supported Kernels

The app ships the following 19 supported kernel entries. The full version must match `uname -r` exactly:

| # | Kernel | Route |
| --- | --- | --- |
| 1 | `6.18.21-android17-5-gfee2325de189-abogki572422516-4k` | 99491 / 98260 |
| 2 | `6.18.21-android17-5-ge186062ea75f-abogki564062290-4k` | 98260 |
| 3 | `6.18.21-android17-5-g928d1bb4f1d7-abogki542339678-4k` | 98260 |
| 4 | `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612` | 98260 |
| 5 | `5.15.194-android13-8-gd1cdcc28f0f7` | 143204 |
| 6 | `6.1.157-android14-11-g0587e0ec075e` | 99491 |
| 7 | `6.1.157-android14-11-g17aaa32c57d4` | 99491 |
| 8 | `6.1.157-android14-11-g2089e0a5e930` | 99491 |
| 9 | `6.1.157-android14-11-gce4c681b9fb2` | 99491 |
| 10 | `6.1.157-android14-11-ge27fb19dd3b8` | 99491 |
| 11 | `6.1.157-android14-11-geea2a15bc40e` | 99491 |
| 12 | `6.1.157-android14-11-gff6ee03ef986` | 99491 |
| 13 | `6.12.81-android16-6-g52d15df5db87-abogki576042287-4k` | 99491 |
| 14 | `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k` | 99491 |
| 15 | `6.18.21-android17-5-gd8d5fa48deb7-abogki586114169-4k` | 99491 |
| 16 | `6.6.118-android15-8-gc901ea41aa32-ab15981388-4k` | 99491 |
| 17 | `6.6.139-android15-8-g160d27909d27-abogki586174352-4k` | 99491 |
| 18 | `6.6.139-android15-8-g51a21ba1eeac-abogki583315530-4k` | 99491 |
| 19 | `6.1.157-android14-11-gc7dd3fa941b3-ab15371444` | 99491 |

## Usage

1. Enable Wireless Debugging and start the official Shizuku service.
2. Install and open HOneClick.
3. Tap `01 SHIZUKU` and grant the app permission in Shizuku.
4. In step `02`, pick SukiSU / KernelSU / FinaSU from the manager dropdown, then tap “Install Manager”. If it is already installed, use “Open Manager”.
5. Tap `03 Start Root`. The app keeps the screen on while running; the full flow may take up to 5–10 minutes.
6. When root succeeds, the app stays on the current screen and the `03` button changes to “04 Rooted. Please soft reboot in the manager.”
7. Perform the soft reboot in the selected root manager; the app no longer provides its own soft reboot button.

If a step makes no progress for more than 5 minutes, reboot the device and try again. After a `98260` reclaim failure, do not retry immediately: the app parks the UAF process and the device must be rebooted first.

## Managers and Build Flavors

| Flavor | Application ID | Description |
| --- | --- | --- |
| `multi` (default) | `com.aiden.honeclick` | Bundles SukiSU / KernelSU / FinaSU with all three `ksud` builds and per-KMI LKM/symbol tables |
| `kernelsu` | `com.aiden.honeclick.kernelsu` | KernelSU only, smaller APK |
| `sukisu` | `com.aiden.honeclick` | SukiSU only |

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

## Privacy

The main app manifest does not request `INTERNET` and contains no telemetry, ads, or accounts. It runs commands locally through Shizuku and creates temporary files under `/data/local/tmp`.

Shizuku, SukiSU, KernelSU, and FinaSU managers bundled in the APK are separate applications; their network and privacy behavior is governed by their upstream projects.

## Known Limitations

- Root is valid only for the current kernel boot; a full reboot requires a new root run.
- After a `98260` reclaim failure, do not retry immediately; reboot the device first.
- The 5.15.194 ELI route uses the CVE-2026-98260 `timer`; the selected manager must be installed, it gets one attempt per boot, and `parking without reap` requires a full reboot.
- The 5.15.194 PGS/PGT/PGT20 route uses the CVE-2026-143204 UAR race; after a miss or `QUARANTINE`, reboot instead of retrying in the same boot.
- The 6.1.157 BVL (`geea2a15bc40e`), FCP (`g0587e0ec075e`), and ROD2 (`gce4c681b9fb2`) kernels enable `CONFIG_MODULE_SIG_FORCE=y`; the 99491 flow zeroes `sig_enforce` through the UAF before module load and uses LKMs patched for each kernel's `task_struct` layout. Full 99491 output is saved to `/data/local/tmp/honeclick-99491-exp.log`.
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
- [Denver3D](https://github.com/Denver3D): one of the project's contributors — thank you for your work.
- Android Open Source Project, JetBrains, and the Kotlin/Compose contributors: AndroidX, Jetpack Compose, and related foundations.
- The authors of OnePlus one-click root and HyperBreak research: references for flow comparison, KernelSU initialization, and candidate-process approaches.
- [chipupelasmolokom9-ops/honor-temp-root (WysseTemp)](https://github.com/chipupelasmolokom9-ops/honor-temp-root): 5.15.194 ELI CVE-2026-98260 `timer` port and SELinux stability reference.
- [Origins-Eternity/HAN-Root](https://github.com/Origins-Eternity/HAN-Root): 5.15.194 PGS CVE-2026-143204 UAR privilege escalation and LKM loading reference.

## License

Original code in this project is licensed under the MIT License, Copyright (c) 2026 superboyyy.

Third-party components are not relicensed by this project. KernelSU, Shizuku, FinaSU, AndroidLiquidGlass, AndroidX, Compose, and Kotlin remain under their respective upstream licenses.

The CVE-2026-99491 and CVE-2026-98260 code comes from public research repositories. This project keeps it for research and personal testing only; parts without an explicit upstream license must not be represented as MIT or used for unreviewed public binary distribution.
