# CVE-2026-99491 on 11.0.0.136 (`gc7dd3fa941b3-ab15371444`)

日期：2026-12-29  
目标：荣耀 Magic V3 FCP-N49 / Magic6 Pro BVL-N49，MagicOS `11.0.0.136(C901E3)`（issues #12 / #16）  
内核：`6.1.157-android14-11-gc7dd3fa941b3-ab15371444`  
结论：**内核仍为 99491 的漏洞形态；已完成静态适配并生成 `exp` / LKM / `ko_syms`。未在真机运行，不能声称已 root。**

## 1. 固件包

使用 #12/#16 评论区提供的荣耀官方全量包远程抽取 `boot`：

```text
https://update.hihonorcdn.com/TDS/data/bl/files/v981155/f1/full/update_full_base.zip
```

| 项 | 值 |
|---|---|
| v-id | `981155` |
| zip 大小 | `8,250,012,421` 字节 |
| securityPatch | `2026-12-01` |
| boot 大小 | `100,663,296` 字节 |
| boot SHA256 | `94abb0a1da89766439f6f574b0754e89ed0cc455b84d540a4fbc1b5a41637ba3` |
| kernel.bin 大小 | `35,637,760` 字节 |
| kernel.bin SHA256 | `e0e97fd27283db64b57feda9c1ccfa6d42364eb8dff70522471a8097000bb637` |
| Linux version | `#1 SMP PREEMPT Thu May 7 23:55:15 UTC 2026` |

内核 release 与 #12（FCP-N49）和 #16（BVL-N49，截图同串）完全一致，因此共用一条支持记录 `C7D-136`。

## 2. 内核配置与 BTF

```text
CONFIG_UHID=y
CONFIG_HID_WACOM=y
CONFIG_KASAN_HW_TAGS=y
CONFIG_KALLSYMS=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_BTF=y
CONFIG_MODVERSIONS=y
CONFIG_MODULE_SIG=y
CONFIG_MODULE_SIG_PROTECT=y
# CONFIG_MODULE_SIG_FORCE is not set
CONFIG_SECURITY_SELINUX=y
CONFIG_RANDOMIZE_BASE=y
CONFIG_SLAB_FREELIST_RANDOM=y
CONFIG_SLAB_FREELIST_HARDENED=y
```

无 `sig_enforce` 符号，`SIG_ENFORCE_LINK=0`。

BTF 布局与 CGA/CGL/DNP/ROL 的标准 6.1.157 布局一致（不是 BVL/FCP/ROD2 的大布局）：

```text
struct task_struct size 4800
  real_cred 0x830, cred 0x838, signal 0x890, pending 0x8b8, seccomp 0x900
struct input_dev size 1608
  sw 0x1d0, event 0x1f0, grab 0x1f8, event_lock 0x200
  num_vals 0x5f0, max_vals 0x5f4, vals 0x5f8, inhibited 0x620
struct k_itimer size 264, it 0x78
struct cred size 176 (0xb0)
```

`wacom_remove_shared_data` 仍不清 `shared->touch_input` 且不调用 `synchronize_rcu`，99491 成立。

## 3. 99491 profile

| 常量 | 值 |
|---|---|
| `TIMER_LINK` | `0xffffffc008193270` |
| `TIMER_SITE_LOW` | `0x193270` |
| `TIMER_REQ` | `264` (`0x108`) |
| `CRED_LINK` | `0xffffffc0080e5044` |
| `CRED_REQ` | `176` (`0xb0`) |
| `CRED_TRY_LAST` | `1` |
| `AVC_LINK` | `0xffffffc008605c7c` |
| AVC low | `0x5c7c` |
| `SELINUX_LINK` | `0xffffffc00a25b820` |
| `SIG_ENFORCE_LINK` | `0` |

`prepare_creds` 内是 out-of-line `bl kmem_cache_alloc`（非 5.15 内联分配），cred trace 路线可用。

## 4. 产物

| 文件 | SHA256 |
|---|---|
| `assets/exp/C7D-136` | `d7017af2172f79ca26ec33c0b202a13d9c9a03e76a1c1ebe9d0328cfb51e5e43` |
| `src/kernelsu/assets/lkm/C7D-136.ko` | `193a0a7917781dcc1f13f4a40fcafe38798616ecc589ee4ee3126aef4b05eb69` |
| `src/kernelsu/assets/syms/C7D-136.txt` | `873bdad69663510768e349a96ab72fc2696a69099595435c96b9c5d4e6892a91` |
| `src/sukisu/assets/lkm/C7D-136.ko` | `80f06a75b7df4f2758a6df098c5f0839b3f5026d10fc63510589f46af629133c` |
| `src/sukisu/assets/syms/C7D-136.txt` | `19b00805bef006431bc552ae29927463782695bac405564b3f96a80288de2394` |

LKM 使用 stock `android14-6.1` KernelSU / SukiSU 模板修改 vermagic，并用 `scripts/patch-99491-lkm.py --syscall-hook-only` 修复 syscall-hook：这些 6.1.157 内核上写入 `.rodata` `sys_call_table` 槽不生效，必须把 `__arm64_sys_ni_syscall` 的 `.text` 入口改成跳到 `ksu_syscall_dispatcher`，否则模块加载后 `execve` 会返回 `ENOSYS`。标准布局不需要 `task_struct` 偏移调整。KernelSU v3.3.2 243/243、SukiSU Ultra 261/261 个 undefined 符号全部解析，无缺失；FinaSU per-KMI 使用官方 v2.2.3 LKM，267/267 个 undefined 符号全部解析。

## 5. 真机验证

2.1 Alpha 4 首次反馈（BVL-N49）：KASLR slide、cred 候选、LKM 预补丁均成功（`PATCHED=261 MISSING=0`），但在 `selinux_state-7 enforce=1` 单次 UAF 写 miss 后失败。2.1 Alpha 4 r2 将 `selinux_state-7` 改为最多 4 次重试并逐次验证 `enforce=0`（与 98260 路线一致），同时重新生成 `exp117` 与全部 `exp/*` 资产。尚待 FCP-N49 / BVL-N49 用户真机复测。
