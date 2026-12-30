# 125 构建的 KMI / LKM / ko_syms 重建

旧 125 资产 `ksu-template-125.ko` / `sukisu-template-125.ko` 是 6.18 构建，只改了 vermagic，不能用于 5.15/6.1/6.6。这里改用官方按 KMI 构建的 LKM，并为每个模型重新生成 ko_syms。

> 注意：`src/kernelsu/assets/ksu-template-125.ko` 和 `src/sukisu/assets/sukisu-template-125.ko` 仍是 6.18 资产，只适用于 BRM/WKL；其他 KMI 请使用 `lkm/patched/<manager>/<label>.ko`。

## 模板来源

- KernelSU `v3.3.2`：`lkm-aarch64-<kmi>_kernelsu.ko`
- SukiSU Nova `v3.0.0`：`lkm-aarch64-<kmi>_kernelsu.ko`

| KMI | 构建数 | KernelSU 模板 | SukiSU 模板 | KSU 符号 | SukiSU 符号 |
|---|---:|---|---|---:|---:|
| `android13-5.15` | 4 | `lkm/ksu/android13-5.15.ko` | `lkm/sukisu/android13-5.15.ko` | 246 | 263 |
| `android14-6.1` | 8 | `lkm/ksu/android14-6.1.ko` | `lkm/sukisu/android14-6.1.ko` | 243 | 261 |
| `android15-6.6` | 12 | `lkm/ksu/android15-6.6.ko` | `lkm/sukisu/android15-6.6.ko` | 242 | 259 |
| `android16-6.12` | 11 | `lkm/ksu/android16-6.12.ko` | `lkm/sukisu/android16-6.12.ko` | 242 | 259 |
| `android17-6.18` | 2 | `lkm/ksu/android17-6.18.ko` | `lkm/sukisu/android17-6.18.ko` | 242 | 259 |

## 每模型产物

- `lkm/patched/ksu/<label>.ko`、`lkm/patched/sukisu/<label>.ko`：vermagic 已改为该模型 `kernel_release`。
- `ko_syms/ksu/<label>.txt`、`ko_syms/sukisu/<label>.txt`：从该模型恢复的 vmlinux 符号表解析 LKM 的 undefined 符号。
- `lkm/MANIFEST.json`：模板、解析数、缺失项、fallback 的机器可读记录。

## 校验

```text
$ python3 research/99491-125/verify_lkm.py
... 72 行 PASS ...
checked=36 ok=True
```

- 36 个模型 × 2 个管理器 = 72 个 `.ko` 全部 vermagic 匹配；ko_syms 行数与解析数一致。
- 33 个构建 0 缺失符号。

## 例外：PGS / PGT / PGT20

这三个 5.15 内核只有 `__ubsan_handle_cfi_check_fail`，而官方 5.15 LKM 引用 `__ubsan_handle_cfi_check_fail_abort`。两者原型相同，生成 ko_syms 时做显式 fallback：

```text
__ubsan_handle_cfi_check_fail_abort -> __ubsan_handle_cfi_check_fail
```

这是 compatibility shim，不是真机验证；如果 CFI 检查真的失败，行为从 abort 变为非 abort 报告。

## 未验证

- 没有真机：未验证 LKM 能否在 Honor 内核上加载、ksud 能否安装、SU 是否可用。
- 未验证 5.15/6.1/6.6 的 `CONFIG_MODVERSIONS` CRC 是否与官方 GKI LKM 的 `__versions` 完全一致；`ko_patch` 只处理符号地址，不验证 CRC。
- 不能声明任何机型 root。

## 模板 SHA256

| 文件 | SHA256 |
|---|---|
| `research/99491-125/lkm/ksu/android13-5.15.ko` | `70da6b2b93329441b81d18581671ff4e0580984630095bc155b295d07e9802fd` |
| `research/99491-125/lkm/ksu/android14-6.1.ko` | `27d45be86a68e03aa9d8e103fe229c66245f5c3ddccd236e52272131ad156f0e` |
| `research/99491-125/lkm/ksu/android15-6.6.ko` | `e57ce23de951be6b0dee5030f6724322fed126aa4af71828994437bfb0bb61ad` |
| `research/99491-125/lkm/ksu/android16-6.12.ko` | `7e25d68419d08535d35e3630d9f0ff1a08e97a7026d36e878991eecb13554d9f` |
| `research/99491-125/lkm/ksu/android17-6.18.ko` | `d848bcbeb3f4daffeea4b2ad2d70aac8f79211ce9f15f200dd87c7b8d68ebe30` |
| `research/99491-125/lkm/sukisu/android13-5.15.ko` | `d28d9aef604af9d50a74aa04a8651bf46ed9b2d3ef78a4cddbf7b631a773bb3f` |
| `research/99491-125/lkm/sukisu/android14-6.1.ko` | `73748b0b87a674b9384181c52bb38619e9298fee77ca77974b6df1e5f75d095f` |
| `research/99491-125/lkm/sukisu/android15-6.6.ko` | `e95d40f51d5a6aa59f5321a39e704240569c6bd167131a052678a4871984ec3e` |
| `research/99491-125/lkm/sukisu/android16-6.12.ko` | `9a9e9288c073a0336143b920356f4f8fce4b1615bd053034782bc99bb57929cb` |
| `research/99491-125/lkm/sukisu/android17-6.18.ko` | `823a82a7a40c46ef3ff19fa3ec58356af794a149399cece09c93ab0ae97d48a2` |


## BVL / FCP / ROD2（6.1.157）issue #13 补丁

`BVL`（`6.1.157-android14-11-geea2a15bc40e`）、`FCP`（`g0587e0ec075e`）、`ROD2`（`gce4c681b9fb2`）三个构建：

- 内核配置开启 `CONFIG_MODULE_SIG_FORCE=y`，`sig_enforce` 是 `bool_enable_only`，sysfs 写 0 无效。`generate_model.py` 从内核 ELF 提取 `sig_enforce` 符号地址写入生成源码的 `SIG_ENFORCE_LINK`；`exp125` 在 SELinux permissive 后、释放 `finit_module` 前用 8 字节 UAF 零写清除它。其余 125 构建该宏为 `0`，运行时读取 `/sys/module/module/parameters/sig_enforce`，未开启强制时不动作；开启但缺少地址则直接报错退出。
- 这三个内核的 `task_struct` 布局（`posix_cputimers` 之前的字段起）比 CGA/CGL/DNP/ROL 大，随 APK 的 android14-6.1 LKM 是按后者编译的。`scripts/patch-99491-lkm.py` 将 SukiSU / KernelSU 的 BVL/FCP/ROD2 6.1.157 LKM 中 71（SukiSU）或 63（KernelSU v3.3.1）/ 65（KernelSU v3.3.2）处 `task_struct`/嵌套字段访问立即数改为 BVL/FCP/ROD2 布局，包括 `ksu_mark_running_process_locked` 里通过 `&task->thread_node` 读取 `real_cred` 的相对立即数 `0x140 -> 0x148`、内嵌 `seccomp` 字段（`mode 0x900 -> 0x908`、`filter_count 0x904 -> 0x90c`、`filter 0x908 -> 0x910`）、以及 `do_set_init_pgrp` 中 `signal->pids` 偏移与 `init_task+0x890 -> init_task+0x898` 重定位；CGA/CGL/DNP/ROL 等标准 6.1.157 布局不做 task_struct 偏移调整。
- 这些 6.1.157 内核的 `.rodata` `sys_call_table` 槽经 fixmap 写入不生效，导致被 sys_enter tracepoint 重定向的 syscall 落入仍指向 `__arm64_sys_ni_syscall` 的槽位并返回 `ENOSYS`（`su`/supercall，以及 #16 复测确认的 `execve`）。同一个脚本把 `ksu_syscall_table_hook` 重定向到原 `ksu_syscall_table_unhook` 位置的新 helper：读取槽内原 handler（`__arm64_sys_ni_syscall`）和新的 dispatcher，生成 `b ksu_syscall_dispatcher` 指令，再用 flags=3（icache+dcache）的 `ksu_patch_text` 写入 `__arm64_sys_ni_syscall` 的 `.text` 入口。模块不会被卸载，因此失去 unhook 在当前使用场景可接受。
- #16 后续真机复测发现标准 6.1.157 布局的 `C7D-136`（以及同样使用 stock `android14-6.1` LKM 的 `CGA`/`CGL`/`DNP`/`ROL`）在模块加载后 `execve` 返回 `ENOSYS`，原因相同；这些构建使用 `scripts/patch-99491-lkm.py --syscall-hook-only` 只应用第 2 项 syscall-hook 修复，不改 task_struct/signal 偏移。FinaSU 在 per-KMI 覆盖上使用 KernelSU v3.3.2 兼容 LKM；legacy 109/115/117 使用官方 FinaSU v2.2.3 kg5 6.18 LKM。最近一次更新将 KernelSU 升至 v3.3.2、SukiSU 升级并更名至 SukiSU Nova v3.0.0（`com.sukisu.nova` / 35000）、FinaSU 升至 v2.2.3（33475）。

输入/输出校验：脚本只接受已知的 stock `.text` SHA-256，输出哈希记录在 `ASSET_SHA256SUMS`。此补丁尚未在本仓库环境中用真机复测。
