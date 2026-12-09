# HOneClick

HOneClick 是一个面向荣耀设备的实验性临时 root 与安全研究工具。它通过 Shizuku 执行本地漏洞链，按实际 `uname -r` 自动选择，并允许在未锁定内核上手动切换后端，加载匹配的 root 管理器模块，并初始化对应用户态环境。新分支默认构建 `multi`，内置 SukiSU / KernelSU / FinaSU，可在应用内切换管理器和中/英文。

English summary: HOneClick is an unofficial Honor temporary-root research tool with kernel-driven exploit routing. It is not affiliated with Honor, SukiSU, KernelSU, or Shizuku.

> [!WARNING]
> 本项目会修改运行中的内核状态并加载内核模块。使用本应用可能存在风险，请自行评估并承担相应风险。请勿用于非法用途。仅在设备所有者明确同意的个人测试设备上使用。

## 当前状态

- 已验证内核 A（109）：`6.18.21-android17-5-g928d1bb4f1d7-abogki542339678-4k` → 98260
- 已验证内核 B（115）：`6.18.21-android17-5-ge186062ea75f-abogki564062290-4k` → 98260
- 已验证内核 C（117）：`6.18.21-android17-5-gfee2325de189-abogki572422516-4k` → 99491 / 98260
- 2.1-beta 新增 36 个 `11.0.0.125` 构建、16 个内核 release 的 99491 适配；按 `uname -r` 自动选择 `exp125/<release>`、对应 KMI 的 LKM 和 `ko_syms`
- `multi` 构建内置 SukiSU / KernelSU / FinaSU 三个管理器，可在应用内切换；FinaSU 目前为实验性，非 6.18 KMI 使用 KernelSU 兼容 LKM
- 支持应用内切换中文 / English；选择会持久化到本地
- WKL-AN20/AN80 的 125 构建复用 117 内核（release 相同），因此继续走 117 的 `selinux_state-7` 路径；其余 35 个 125 构建是静态适配，**尚未真机验证**
- 125 的 5.15/6.1/6.6/6.12/6.18 LKM 已按 KMI 重建；`ROL` 的 `cred_link` 是 experimental trace 站点，`PGS/PGT/PGT20` 已因实测失败移除
- 默认路由：AUTO 在已知 117 上选择 CVE-2026-99491，在 109/115 上选择 CVE-2026-98260；可手动切换
- 98260 引擎按实际 `uname -r` 选择 109、115 或 117 内核配置
- 只有内置支持列表中的内核允许启动；不在列表的内核会被直接拒绝，不再回退到默认利用链。
- `PGS/PGT/PGT20` 的 `5.15.194-android13-8-gd1cdcc28f0f7` 因 99491 cred trace 实测失败，已从支持列表移除。
- 目前只有 WKL-AN20（117）和 Win2 有真机验证记录，125 适配不要外推为已验证 root。
- root 类型：当前启动有效的临时 root；完整重启后失效，软重启不会卸载内核模块
- 不包含：bootloader 解锁、刷写分区、永久 root

## 功能

1. 安装并连接 Shizuku。
2. 在 `02` 步骤卡内选择并安装 SukiSU / KernelSU / FinaSU 管理器（默认 SukiSU；FinaSU 为实验性）。
3. 读取设备与完整内核指纹；内核必须精确命中内置支持列表，否则禁止启动提权。
4. AUTO：117 选择 CVE-2026-99491，109/115 选择 CVE-2026-98260；可手动切换。
5. 98260 根据实际 `uname -r` 自动加载匹配的地址、KASLR 泄漏点与模块符号表；99491 在 117 上使用固定目标 `selinux_state-7` + pwn 进程内 SukiSU `ko_patch`。
6. 98260 正式运行采用与命令行一致的静默时序，跳过预检；需要诊断时单独执行 `--preflight`。
7. 加载与当前内核和所选管理器匹配的 LKM。
8. 初始化所选管理器的用户态组件并通过管理器授权应用和模块。
9. `03` 完成后停留在 HOneClick，不自动跳转管理器；需要时点 `02` 打开管理器。
10. root 就绪后 `03` 按钮会变为提醒“提权成功，请执行 04 软重启。”；软重启不会卸载内核模块，应用会关闭，重新打开后可再次验收 root。

## 使用

1. 连接 Shizuku 后读取实际 `uname -r`；只有支持列表中的内核可继续，AUTO 在 117 上使用 `99491`，在 109/115 上使用 `98260`。
2. 打开无线调试和 Shizuku 服务。
3. 安装并打开 HOneClick。
4. 点击 `01 SHIZUKU` 步骤卡并在 Shizuku 中完成授权。
5. 在 `02` 步骤卡内选择 SukiSU / KernelSU / FinaSU，再点右侧“安装管理器”；安装完成后无需操作，返回本应用即可自动识别。
6. 点击 `03 开始提权`（执行期间应用会自动保持屏幕常亮）。
7. root 完成后应用会停留在当前页面，`03` 按钮变为“提权成功，请执行 04 软重启。”；也可以点 `02` 打开所选管理器按需授权。软重启只重启 Android 用户态，不卸载内核模块；应用会关闭，重新打开后会重新检测已加载的 root 模块。

运行大概需要 10-30 分钟，在某一个步骤如超过 5 分钟，重启手机再来一遍兴许是更好的选择。

设备型号不作为拦截条件，但内核必须先命中内置支持列表。未命中时应用会禁用 `03` 并拒绝执行，不会回退到默认利用链；手动选择的利用链也必须属于当前内核支持的范围。使用 `--preflight` 诊断失败时应立即停止，不要绕过。

## 构建

### 环境

- JDK 21
- Android SDK Platform 37
- Android Build Tools 37.0.0
- Android Gradle Plugin 9.4.1
- Kotlin Compose Plugin 2.4.20
- 自研 native helper 当前使用 NDK `28.2.13676358`

项目使用 Gradle Wrapper。首次构建前，在 `local.properties` 中配置本机 Android SDK，或通过 `ANDROID_HOME` 提供 SDK 路径。

```bash
./gradlew assembleSukisuRelease
```

### Release 签名

未提供签名环境变量时，Gradle 只生成 unsigned APK。

```bash
export HONOR_KEYSTORE=/absolute/path/to/release.keystore
export HONOR_STORE_PASSWORD='...'
export HONOR_KEY_ALIAS='...'
export HONOR_KEY_PASSWORD='...'
./gradlew assembleSukisuRelease
```

### 电脑端自动生成内核配置

从原始 AArch64 内核 `Image` 自动解析 kallsyms、BTF、结构偏移和漏洞调用顺序，并生成配置与符号表：

```bash
python3 scripts/generate-kernel-profile.py kernel.bin \\
  --symbols-out assets/syms-new.txt \\
  --module-asset ksu-template-new.ko \\
  --update-profiles assets/exploit-profiles.json
```

生成器会验证 `begin_new_exec` 中 POSIX timer 清理仍位于可失败 exec 步骤之后；不满足时拒绝生成可用配置。

### 资产校验

```bash
./scripts/verify-assets.sh
```

`ksu_grant` 可用固定 NDK 版本重新构建：

```bash
export ANDROID_NDK_HOME="$HOME/Library/Android/sdk/ndk/28.2.13676358"
./scripts/build-ksu-grant.sh
./scripts/build-cve98260.sh
./scripts/build-cve99491.sh
./scripts/build-ksu-template-115.sh
./scripts/build-ksu-template-117.sh
```

### APK 产品风味

默认构建 `multi`；也可单独构建两个单管理器 flavor：

```bash
./gradlew assembleMultiDebug
./gradlew assembleKernelsuDebug
./gradlew assembleSukisuDebug
```

- `multi`（默认）：`com.aiden.honeclick`，内置 SukiSU / KernelSU / FinaSU 管理器、三套 `ksud` 和逐 KMI 的 LKM/符号表；应用内可切换。
- `kernelsu`：`com.aiden.honeclick.kernelsu`，仅内置 KernelSU，体积更小。
- `sukisu`：`com.aiden.honeclick`，仅内置 SukiSU，保留旧单管理器构建。

FinaSU 目前在 `multi` 中是实验性选项；109/115/117 legacy 路径使用 FinaSU 自带模板，125/逐 KMI 路径复用 KernelSU 兼容 LKM，尚未在全部机型真机验证。

### CI / CD

仓库包含两条 GitHub Actions：

- `.github/workflows/build.yml`：校验管理器资产和 `ASSET_SHA256SUMS`，矩阵构建 `multi` / `kernelsu` / `sukisu` debug APK，并上传 artifact。
- `.github/workflows/release.yml`：tag `v*` 时构建 `assembleMultiRelease` 并发布 GitHub Release。
- 两条 workflow 都只安装 Gradle 要求的 `platforms;android-37` 和 `build-tools;37.0.0`；安装失败直接失败，不再回退到 SDK 36。

Release 需要以下 repository secrets：

```text
HONOR_KEYSTORE_BASE64
HONOR_STORE_PASSWORD
HONOR_KEY_ALIAS
HONOR_KEY_PASSWORD
```

本地校验：

```bash
python3 scripts/verify-manager-assets.py
./scripts/verify-assets.sh
```

### 中 / 英文切换

页面右上角有 `EN` / `中文` 切换按钮；选择会持久化。状态标题/详情保存为消息键和参数，显示时按当前语言解析，切换语言会立即更新已经显示的状态；动态日志中仍可能保留中文片段。

### SukiSU Ultra 命令行版本

仓库提供独立的 SukiSU Ultra 命令行流程，不替换 APK 内置管理器。它会在全新启动后执行 98260、加载官方 SukiSU LKM、初始化用户态并安装管理器：

```bash
ANDROID_SERIAL=<DEVICE_SERIAL> ./scripts/root-98260-sukisu.sh --check
ANDROID_SERIAL=<DEVICE_SERIAL> ./scripts/root-98260-sukisu.sh --preflight
```

默认下载并校验 SukiSU Ultra `v4.3.0-r2` 官方资产。切换前必须重启，且不能已经加载 `kernelsu` 模块。详细说明见 [docs/SUKISU_CLI.md](docs/SUKISU_CLI.md)。

## 隐私

HOneClick 主应用清单未申请 `INTERNET` 权限，不包含遥测、广告或账号系统。应用会通过 Shizuku 在设备本地执行命令，并在 `/data/local/tmp` 创建临时文件。

随 APK 分发的 Shizuku 和 SukiSU/KernelSU 管理器属于独立应用，其联网权限和隐私行为以上游项目为准。

## 11.0.0.125 适配

2.1-beta 集成 36 个 `11.0.0.125` 构建、16 个内核 release 的 99491 路由。完整机型对应、扫描覆盖、参数矩阵和 KMI/LKM 记录见 [docs/99491-125/](docs/99491-125/)。

- 5.15 / 6.1 / 6.6 / 6.12 / 6.18 分别使用对应 KMI 的 KernelSU/SukiSU LKM，并按模型重新生成 `ko_syms`。
- `ROL` 的 `cred_link` 是静态推导的 experimental trace 站点；`PGS/PGT/PGT20` 已从支持列表移除。
- 除 WKL-125（复用 117 内核）外，其余 35 个 125 构建尚未真机验证。

## 已知限制

- 98260 回收失败后不能立即重试；应用会保留已停放的 UAF 进程，必须重启设备。
- 99491 真机 WKL-AN20 已用 SukiSU + `selinux_state-7` 验证全链；caps 的 Wacom 写仍可能 miss，miss 后可能延迟 panic，不要连续重试。125 的 36 个构建只有静态适配记录，没有真机 root 证据。
- root 只在本次启动中有效，重启后需要重新执行。
- 不同系统版本、内核配置或分区布局可能使流程失效。
- 当前没有永久化、bootloader 解锁或自动开机提权能力。

## 贡献

欢迎提交设备兼容性、漏洞分析、稳定性修复、文档和界面改进。提交前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)，并遵守以下要求：

- 仅在自己的设备或明确获得授权的测试设备上进行验证。
- 提交日志前移除设备序列号、账号、IP 地址和个人路径。
- 不提交来源不明的第三方 APK、内核模块、厂商固件或提取二进制。
- 引入第三方代码或二进制时，必须同时提供来源、版本、许可证和对应源码要求。
- 修改设备地址、cred 布局或竞态参数时，应附上设备型号、完整内核版本、复现步骤和通过判据。

安全漏洞请按照 [SECURITY.md](SECURITY.md) 私下报告，不要先公开包含可用利用细节的 Issue。

## 致谢

HOneClick 的实现和验证离不开以下公开研究与开源项目：

- [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491)：提供 99491 原始利用链，作为本项目 117 移植、`selinux_state-7`/AVC 路线的基础。
- [sganggs/CVE-2026-98260-BRM-AN00](https://github.com/sganggs/CVE-2026-98260-BRM-AN00)：提供 CVE-2026-98260 触发、timer slab 回收和临时 root 研究实现。
- [KernelSU](https://github.com/tiann/KernelSU) 作者 weishu 及贡献者：提供 KernelSU 内核模块、`ksud` 和用户态管理能力。
- [Shizuku](https://github.com/RikkaApps/Shizuku) 作者 Rikka 及贡献者：提供无需重复启动应用进程的特权 shell 通道。
- [AndroidLiquidGlass](https://github.com/Kyant0/AndroidLiquidGlass) 作者 Kyant0 及贡献者：提供液态玻璃视觉组件。
- Android Open Source Project、JetBrains 及 Kotlin/Compose 贡献者：提供 AndroidX、Jetpack Compose 和相关基础组件。
- OnePlus 一键提权与 HyperBreak 的相关研究作者：为流程比较、KernelSU 初始化和候选进程方案提供了研究参考。

## 许可证

本项目原创代码采用 MIT License，Copyright (c) 2026 superboyyy。

第三方组件不由本项目重新授权。KernelSU、Shizuku、AndroidLiquidGlass、AndroidX、Compose 和 Kotlin 分别遵循其上游许可证。

CVE-2026-99491 与 CVE-2026-98260 代码来自公开研究仓库；本项目只保留研究/个人测试用途，上游未提供明确许可证的部分不得重新表述为 MIT 或用于未经审查的公开二进制分发。
