# CVE-2026-99491 · 11.0.0.125 适配（2.1-beta）

本目录记录 2.1-beta 集成的 36 个 `11.0.0.125` 构建 / 16 个内核 release 的 99491 适配结果。

- `MODELS.md`：36 个构建与真实机型/系列的对应及置信度
- `MATRIX.md`：每个构建的 timer/cred/AVC/input_dev 参数和生成的 exp
- `COVERAGE.md`：v-id 与增量包扫描覆盖审计
- `LKM-KMI.md`：5.15/6.1/6.6/6.12/6.18 KMI 的 LKM 与 ko_syms 重建记录
- `REPORT.md`：完整研究记录、限制和复现命令

## 集成方式

- `assets/exp/<label>`：15 个 release 代表 exp（WKL-125 复用 117）
- `src/kernelsu/assets/lkm|syms/`、`src/sukisu/assets/lkm|syms/`：按 flavor 打包的 15 组 LKM/符号表
- `SupportedKernels.entries`：按 `uname -r` 匹配 14 个 125 release + 109/115/117 旧内核
- `MainActivity.runCve99491Pipeline`：按匹配项 stage 对应 exp、LKM、ko_syms
- 内核不在支持列表时直接拒绝启动，不再回退到默认 98260 利用链
- 2026-12 BVL/FCP/ROD2（6.1.157）补充：这些构建开启 `CONFIG_MODULE_SIG_FORCE=y` 且 `task_struct` 布局比其余 6.1.157 构建大；`exp125` 现会检查并清零 `sig_enforce`，对应 LKM 由 `scripts/patch-99491-lkm.py` 修正 task 字段偏移并将 syscall 表钩子改为 `__arm64_sys_ni_syscall` stub 分支
- `PGS/PGT/PGT20` 的 `5.15.194-android13-8-gd1cdcc28f0f7` 因真机 cred trace 失败，已从支持列表移除；三款共用同一 `uname -r`，一条记录即覆盖全部三款
- `BKQ-AN10` 的 `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k` 曾因 `req=0xc0` 被旧过滤误杀；2.1-beta 已改为接受 `sizeof + 8`，暂保留支持并等待复测

## 重要限制

- 没有真机验证 125 适配；不能声明任何机型已 root。
- `ROL` 的 `cred_link` 是 experimental trace 站点；`PGS/PGT/PGT20` 已因真机失败移除，`PGS/PGT20` 零售名仍未确认。
- WKL-125 的 release 与 117 相同，复用现有 117 路径；其余 35 个构建使用新的 `exp125`。

## 2.1-beta 构建

```text
HOneClick-2.1-beta.apk          (SukiSU, com.aiden.honeclick, versionCode 66)
HOneClick-2.1-beta-KernelSU.apk (KernelSU, com.aiden.honeclick.kernelsu, versionCode 66)
```

两个 APK 都用 Android debug key 签名，证书 SHA-256 与 2.0.1 一致：
`8a94093ac442383145a02d2eabc93fed48657ea166260716a2d73b4b8c3dd46f`。


## 2.1-beta multi-manager 分支

当前 feature 分支在 2.1-beta 基础上增加了：

- `multi` flavor：同一 APK 内置 SukiSU / KernelSU / FinaSU，管理器选择位于 02 步骤卡，页面右上角切换中/英文
- FinaSU 为实验性：109/115/117 legacy 路径使用官方 FinaSU v2.2.3 kg5 6.18 LKM，125/C7D 逐 KMI 路径复用 KernelSU v3.3.2 兼容 LKM（保留 6.1.157 补丁）
- 中文 / English 切换，选择持久化
- 03 完成后停留在应用内，不自动跳转管理器；03 按钮变为提醒“提权成功，请执行 04 软重启。”（重启 Android 系统服务，不卸载内核模块）
- GitHub Actions：资产校验 + multi/kernelsu/sukisu debug 构建；tag 发布签名 multi release

构建与校验：

```bash
./gradlew assembleMultiDebug
python3 scripts/verify-manager-assets.py
./scripts/verify-assets.sh
```
