# HOneClick

[English](README_EN.md) | 中文

HOneClick 是一个面向荣耀设备的实验性临时 root 与安全研究工具。它通过 Shizuku 执行本地漏洞链，按实际 `uname -r` 精确匹配内核，并在应用内加载匹配的 root 管理器模块、初始化对应的用户态环境。

> [!WARNING]
> 本项目会修改运行中的内核状态并加载内核模块。使用本应用可能存在风险，请自行评估并承担相应风险。请勿用于非法用途，仅在设备所有者明确同意的个人测试设备上使用。
>
> HOneClick 与荣耀、SukiSU、KernelSU、FinaSU、Shizuku 均无隶属关系。

## 特性

- **内核精确匹配**：只有内置支持列表中的完整内核版本允许启动；未命中时直接拒绝，不回退默认利用链。
- **多管理器**：`multi` 构建内置 SukiSU、KernelSU、FinaSU，默认 SukiSU，可在 `02` 步骤的悬浮下拉框中选择。
- **临时 root**：root 仅在当前内核启动周期内有效；完整重启后失效，软重启不会卸载内核模块。
- **中英文界面与日志**：界面、状态、执行进度和运行日志均跟随语言切换；技术输出（命令、路径、`stderr` 等）保持原样。
- **无网络权限**：主应用未申请 `INTERNET`，不包含遥测、广告或账号系统。

## 已支持内核

> 2.1 Alpha 3 专用测试版：运行时只启用两条 `5.15.194` 记录，其余内置内核记录会被过滤。
>
> | # | 内核 | 路由 |
> | --- | --- | --- |
> | 1 | `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612` | 98260 |
> | 2 | `5.15.194-android13-8-gd1cdcc28f0f7` | 143204 |
>
> ELI 使用 WysseTemp 的 CVE-2026-98260 `timer` 凭证链，并通过已安装管理器的 `libksud.so late-load` 加载模块；PGS/PGT/PGT20 使用 HAN-Root 的 CVE-2026-143204（UAR 竞态）+ `ko_patch`/`insmod` 路线。原有 99235 入口已从本分支支持列表移除。

下表保留主分支的 17 条内置记录作参考；本分支实际只启用上面的 ELI 与 PGS 两条：

| # | 内核版本 | 路由 |
| --- | --- | --- |
| 1 | `6.18.21-android17-5-gfee2325de189-abogki572422516-4k` | 99491 / 98260 |
| 2 | `6.18.21-android17-5-ge186062ea75f-abogki564062290-4k` | 98260 |
| 3 | `6.18.21-android17-5-g928d1bb4f1d7-abogki542339678-4k` | 98260 |
| 4 | `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612` | 98260 |
| 5 | `6.1.157-android14-11-g0587e0ec075e` | 99491 |
| 6 | `6.1.157-android14-11-g17aaa32c57d4` | 99491 |
| 7 | `6.1.157-android14-11-g2089e0a5e930` | 99491 |
| 8 | `6.1.157-android14-11-gce4c681b9fb2` | 99491 |
| 9 | `6.1.157-android14-11-ge27fb19dd3b8` | 99491 |
| 10 | `6.1.157-android14-11-geea2a15bc40e` | 99491 |
| 11 | `6.1.157-android14-11-gff6ee03ef986` | 99491 |
| 12 | `6.12.81-android16-6-g52d15df5db87-abogki576042287-4k` | 99491 |
| 13 | `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k` | 99491 |
| 14 | `6.18.21-android17-5-gd8d5fa48deb7-abogki586114169-4k` | 99491 |
| 15 | `6.6.118-android15-8-gc901ea41aa32-ab15981388-4k` | 99491 |
| 16 | `6.6.139-android15-8-g160d27909d27-abogki586174352-4k` | 99491 |
| 17 | `6.6.139-android15-8-g51a21ba1eeac-abogki583315530-4k` | 99491 |

## 使用流程

1. 打开无线调试并启动原版 Shizuku 服务。
2. 安装并打开 HOneClick。
3. 点击 `01 SHIZUKU`，在 Shizuku 中授权本应用。
4. 在 `02` 的管理器下拉框中选择 SukiSU / KernelSU / FinaSU，再点“安装管理器”；已安装时可直接“打开管理器”。
5. 点击 `03 开始提权`。执行期间应用会保持屏幕常亮，完整流程最长可能需要 5–10 分钟。
6. root 成功后，应用会停留在当前页面，`03` 按钮变为“04 提权成功，请至管理器中进行「软重启」”。
7. 软重启请在所选的 root 管理器中执行；应用自身不再提供软重启按钮。

若某一步超过 5 分钟没有进展，建议重启设备后重试。`98260` 回收失败后不要立即连续重试，应用会保留已停放的 UAF 进程，必须先重启设备。

## 管理器与构建风味

| Flavor | Application ID | 说明 |
| --- | --- | --- |
| `multi`（默认） | `com.aiden.honeclick` | 内置 SukiSU / KernelSU / FinaSU，三套 `ksud` 与逐 KMI 的 LKM/符号表 |
| `kernelsu` | `com.aiden.honeclick.kernelsu` | 仅内置 KernelSU，体积更小 |
| `sukisu` | `com.aiden.honeclick` | 仅内置 SukiSU |

## 构建

环境要求：

- JDK 21
- Android SDK Platform 37
- Android Build Tools 37.0.0
- Android Gradle Plugin 9.4.1
- Kotlin Compose Plugin 2.4.20
- native helper 使用 NDK `28.2.13676358`

在 `local.properties` 中配置 SDK，或设置 `ANDROID_HOME`。

```bash
./gradlew assembleMultiDebug
./gradlew assembleKernelsuDebug
./gradlew assembleSukisuDebug
```

Release 签名通过环境变量提供；未提供时只生成 unsigned APK：

```bash
export HONOR_KEYSTORE=/absolute/path/to/release.keystore
export HONOR_STORE_PASSWORD='...'
export HONOR_KEY_ALIAS='...'
export HONOR_KEY_PASSWORD='...'
./gradlew assembleMultiRelease
```

资产校验：

```bash
./scripts/verify-assets.sh
python3 scripts/verify-manager-assets.py
```

### 从内核 Image 生成配置

```bash
python3 scripts/generate-kernel-profile.py kernel.bin \
  --symbols-out assets/syms-new.txt \
  --module-asset ksu-template-new.ko \
  --update-profiles assets/exploit-profiles.json
```

## 隐私

主应用清单未申请 `INTERNET` 权限，不包含遥测、广告或账号系统。应用通过 Shizuku 在设备本地执行命令，并在 `/data/local/tmp` 创建临时文件。

随 APK 分发的 Shizuku、SukiSU、KernelSU、FinaSU 管理器属于独立应用，其联网与隐私行为以上游项目为准。

## 已知限制

- root 只在本次内核启动周期内有效，完整重启后需要重新提权。
- ELI 的 `98260 timer` 每次开机只有一次机会；出现 `parking without reap` 后必须完整重启。它需要先安装并授权所选管理器（`timer` 会调用管理器 APK 里的 `libksud.so late-load`）。
- PGS/PGT/PGT20 的 `143204` 是概率型竞态，未命中或 `QUARANTINE` 后不要在同一次开机反复重试，需完整重启。
- 两条新路线分别由 HAN-Root、WysseTemp 在对应内核上真机验证；HOneClick 内的集成仍需要真机复测。
- 不同系统版本、内核配置或分区布局可能使流程失效。
- 不包含 bootloader 解锁、分区刷写或永久 root。

## 贡献

欢迎提交设备兼容性、漏洞分析、稳定性修复、文档和界面改进。提交前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)：

- 仅在自己的设备或明确获得授权的测试设备上验证。
- 提交日志前移除设备序列号、账号、IP 地址和个人路径。
- 不提交来源不明的第三方 APK、内核模块、固件或提取二进制。
- 引入第三方代码或二进制时，同时提供来源、版本、许可证和对应源码要求。
- 修改设备地址、cred 布局或竞态参数时，附上设备型号、完整内核版本、复现步骤和通过判据。

安全漏洞请按照 [SECURITY.md](SECURITY.md) 私下报告，不要先公开包含可用利用细节的 Issue。

## 致谢

- [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491)：99491 原始利用链，本项目 117 移植与 `selinux_state-7`/AVC 路线的基础。
- [sganggs/CVE-2026-98260-BRM-AN00](https://github.com/sganggs/CVE-2026-98260-BRM-AN00)：98260 触发、timer slab 回收和临时 root 研究实现。
- [chipupelasmolokom9-ops/honor-temp-root (WysseTemp)](https://github.com/chipupelasmolokom9-ops/honor-temp-root)：5.15.194 ELI 的 `timer` 适配与 SELinux 稳定修复参考。
- [Origins-Eternity/HAN-Root](https://github.com/Origins-Eternity/HAN-Root)：5.15.194 PGS 的 CVE-2026-143204 UAR 提权与 LKM 加载参考。
- [KernelSU](https://github.com/tiann/KernelSU)（weishu 及贡献者）：KernelSU 内核模块、`ksud` 与用户态管理能力。
- [Shizuku](https://github.com/RikkaApps/Shizuku)（Rikka 及贡献者）：无需重复启动应用进程的特权 shell 通道。
- [AndroidLiquidGlass](https://github.com/Kyant0/AndroidLiquidGlass)（Kyant0 及贡献者）：液态玻璃视觉组件。
- [Denver3D](https://github.com/Denver3D)：该项目的贡献者之一，感谢付出。
- Android Open Source Project、JetBrains 及 Kotlin/Compose 贡献者：AndroidX、Jetpack Compose 及相关基础组件。
- OnePlus 一键提权与 HyperBreak 的相关研究作者：流程比较、KernelSU 初始化和候选进程方案的研究参考。

## 许可证

本项目原创代码采用 MIT License，Copyright (c) 2026 superboyyy。

第三方组件不由本项目重新授权。KernelSU、Shizuku、FinaSU、AndroidLiquidGlass、AndroidX、Compose 和 Kotlin 分别遵循其上游许可证。

CVE-2026-99491 与 CVE-2026-98260 代码来自公开研究仓库；本项目仅保留研究/个人测试用途，上游未提供明确许可证的部分不得重新表述为 MIT 或用于未经审查的公开二进制分发。
