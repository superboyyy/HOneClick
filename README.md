# HOneClick

[English](README_EN.md) | 中文

HOneClick 是一个面向荣耀设备的实验性临时 root 与安全研究工具。它通过 Shizuku 执行本地漏洞链，按实际 `uname -r` 精确匹配内核，并在应用内加载匹配的 root 管理器模块、初始化对应的用户态环境。

当前版本：**2.1 Beta 2**（`versionCode 67`）。

> [!WARNING]
> 本项目会修改运行中的内核状态并加载内核模块。使用本应用可能存在风险，请自行评估并承担相应风险。请勿用于非法用途，仅在设备所有者明确同意的个人测试设备上使用。
>
> HOneClick 与荣耀、SukiSU、KernelSU、FinaSU、Shizuku 均无隶属关系。

## 特性

- **内核精确匹配**：只有内置支持列表中的完整内核版本允许启动；未命中时直接拒绝，不回退默认利用链。
- **自动路由**：AUTO 按当前内核选择利用链，117 与 125 适配条目优先 `CVE-2026-99491`，109/115 优先 `CVE-2026-98260`；也可在应用内手动切换。
- **多管理器**：`multi` 构建内置 SukiSU、KernelSU、FinaSU，默认 SukiSU，可在 `02` 步骤的悬浮下拉框中选择。
- **临时 root**：root 仅在当前内核启动周期内有效；完整重启后失效，软重启不会卸载内核模块。
- **首次 root 提示软重启**：每次开机后第一次 root 成功才显示 `04 软重启` 和相关提示；完成软重启后不再重复提示。
- **中英文界面与日志**：界面、状态、执行进度和运行日志均跟随语言切换；技术输出（命令、路径、`stderr` 等）保持原样。
- **无网络权限**：主应用未申请 `INTERNET`，不包含遥测、广告或账号系统。

## 已验证内核

| 代号 | 内核版本 | 路由 |
| --- | --- | --- |
| A（109） | `6.18.21-android17-5-g928d1bb4f1d7-abogki542339678-4k` | 98260 |
| B（115） | `6.18.21-android17-5-ge186062ea75f-abogki564062290-4k` | 98260 |
| C（117） | `6.18.21-android17-5-gfee2325de189-abogki572422516-4k` | 99491 / 98260 |

应用内置 17 条受支持内核记录。2.1-beta 系列另外适配了 36 个 `11.0.0.125` 构建、16 个内核 release 的 99491 路由，按 `uname -r` 选择对应 `exp125/<release>`、KMI 的 LKM 与 `ko_syms`。

> [!IMPORTANT]
> 目前只有 WKL-AN20（117）和 Win2 有真机验证记录。除复用 117 内核的 WKL-125 外，其余 125 适配属于静态适配，**不要视为已验证 root**。

## 使用流程

1. 打开无线调试并启动原版 Shizuku 服务。
2. 安装并打开 HOneClick。
3. 点击 `01 SHIZUKU`，在 Shizuku 中授权本应用。
4. 在 `02` 的管理器下拉框中选择 SukiSU / KernelSU / FinaSU，再点“安装管理器”；已安装时可直接“打开管理器”。
5. 点击 `03 开始提权`。执行期间应用会保持屏幕常亮，完整流程通常需要 10–30 分钟。
6. root 成功后，应用会停留在当前页面。若这是本次开机后的第一次 root，会显示 `04 软重启` 和“提权成功，请执行 04 软重启”。
7. 点击 `04 软重启` 只重启 Android 用户态，不卸载内核模块；应用会关闭，重新打开后可继续使用已加载的 root。

若某一步超过 5 分钟没有进展，建议重启设备后重试。`98260` 回收失败后不要立即连续重试，应用会保留已停放的 UAF 进程，必须先重启设备。

## 管理器与构建风味

| Flavor | Application ID | 说明 |
| --- | --- | --- |
| `multi`（默认） | `com.aiden.honeclick` | 内置 SukiSU / KernelSU / FinaSU，三套 `ksud` 与逐 KMI 的 LKM/符号表 |
| `kernelsu` | `com.aiden.honeclick.kernelsu` | 仅内置 KernelSU，体积更小 |
| `sukisu` | `com.aiden.honeclick` | 仅内置 SukiSU |

FinaSU 目前为实验性选项：109/115/117 legacy 路径使用 FinaSU 自带模板，125/逐 KMI 路径复用 KernelSU 兼容 LKM，尚未在全部机型验证。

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

### SukiSU Ultra 命令行流程

仓库同时提供独立的 98260 + SukiSU CLI 流程，不替换 APK 内置管理器：

```bash
ANDROID_SERIAL=<DEVICE_SERIAL> ./scripts/root-98260-sukisu.sh --check
ANDROID_SERIAL=<DEVICE_SERIAL> ./scripts/root-98260-sukisu.sh --preflight
```

详见 [docs/SUKISU_CLI.md](docs/SUKISU_CLI.md)。

## CI / CD

- `.github/workflows/build.yml`：校验管理器资产与 `ASSET_SHA256SUMS`，矩阵构建 `multi` / `kernelsu` / `sukisu` debug APK 并上传 artifact。
- `.github/workflows/release.yml`：推送 `v*` tag 时构建 `assembleMultiRelease` 并发布 GitHub Release。

Release 需要以下 repository secrets：

```text
HONOR_KEYSTORE_BASE64
HONOR_STORE_PASSWORD
HONOR_KEY_ALIAS
HONOR_KEY_PASSWORD
```

## 隐私

主应用清单未申请 `INTERNET` 权限，不包含遥测、广告或账号系统。应用通过 Shizuku 在设备本地执行命令，并在 `/data/local/tmp` 创建临时文件。

随 APK 分发的 Shizuku、SukiSU、KernelSU、FinaSU 管理器属于独立应用，其联网与隐私行为以上游项目为准。

## 11.0.0.125 适配

2.1-beta 系列集成 36 个 `11.0.0.125` 构建、16 个内核 release 的 99491 路由。完整机型对应、扫描覆盖、参数矩阵和 KMI/LKM 记录见 [docs/99491-125/](docs/99491-125/)。

- 5.15 / 6.1 / 6.6 / 6.12 / 6.18 分别使用对应 KMI 的 KernelSU/SukiSU LKM，并按模型重新生成 `ko_syms`。
- `ROL` 的 `cred_link` 是静态推导的 experimental trace 站点；`PGS/PGT/PGT20` 已从支持列表移除。
- 除 WKL-125（复用 117 内核）外，其余 125 构建尚未真机验证。

## 已知限制

- root 只在本次内核启动周期内有效，完整重启后需要重新提权。
- `98260` 回收失败后不能立即重试，必须重启设备。
- `99491` 在 WKL-AN20 上已验证 SukiSU + `selinux_state-7` 全链；caps 的 Wacom 写仍可能 miss，miss 后可能延迟 panic，不要连续重试。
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
- [KernelSU](https://github.com/tiann/KernelSU)（weishu 及贡献者）：KernelSU 内核模块、`ksud` 与用户态管理能力。
- [Shizuku](https://github.com/RikkaApps/Shizuku)（Rikka 及贡献者）：无需重复启动应用进程的特权 shell 通道。
- [AndroidLiquidGlass](https://github.com/Kyant0/AndroidLiquidGlass)（Kyant0 及贡献者）：液态玻璃视觉组件。
- [Denver3D/HOneClick-FinaSU](https://github.com/Denver3D/HOneClick-FinaSU)：FinaSU 管理器与相关资产。
- Android Open Source Project、JetBrains 及 Kotlin/Compose 贡献者：AndroidX、Jetpack Compose 及相关基础组件。
- OnePlus 一键提权与 HyperBreak 的相关研究作者：流程比较、KernelSU 初始化和候选进程方案的研究参考。

## 许可证

本项目原创代码采用 MIT License，Copyright (c) 2026 superboyyy。

第三方组件不由本项目重新授权。KernelSU、Shizuku、FinaSU、AndroidLiquidGlass、AndroidX、Compose 和 Kotlin 分别遵循其上游许可证。

CVE-2026-99491 与 CVE-2026-98260 代码来自公开研究仓库；本项目仅保留研究/个人测试用途，上游未提供明确许可证的部分不得重新表述为 MIT 或用于未经审查的公开二进制分发。
