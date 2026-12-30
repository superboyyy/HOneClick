# 11.0.0.125 机型的 CVE-2026-99491 内核适配研究

分支：`research/99491-125`  
worktree：`/Users/aiden/Desktop/Projects/HOneClick-99491-125`  
日期：2026-12-03

## 1. 目标与方法

目标：找出所有能定位到的 `11.0.0.125` 全量包，提取 boot/kernel，判断 99491 是否仍成立，并按内核族生成可直接编译的 99491 适配源码、符号表和 profile。

方法：

1. `scan_125.py` 扫 Honor CDN v-id 的 `filelist.xml`，只对 full/base 包读 zip 头的 `ota-property-files`，远程解 `VERSION.mbn` / `SOFTWARE_VER.mbn`。
2. `extract_kernel.py` 按 `payload_metadata.bin` 的 InstallOperation 只下载 `boot` 分区，拼出 `boot.img` 和 `kernel.bin`。
3. `analyze_kernel.py` 用 `vmlinux-to-elf` 恢复符号，读 BTF，定位 `do_timer_create`/`alloc_posix_timer`、`prepare_creds`、`avc_*` 的 `kmem_cache_alloc` 调用点，检查 `wacom_remove_shared_data` 是否清 `touch_input`/调用 `synchronize_rcu`。
4. `generate_model.py` 按 profile 生成 `exp_<label>.c`，替换地址、`TIMER_REQ`、`input_dev` 偏移、AVC low，静态编译；同时从模型 ELF 生成 `ko_syms` 并给模块模板打 vermagic。
5. 对 5.15/6.1 内联 `prepare_creds`，`inline_cred.py` 取 `__kasan_slab_alloc` 后 trace `nop` 的 `+4` 作为 experimental `cred_link`。
6. `scan_all_range.py` 对每个 v-id 记录探测结果，用于覆盖审计；`build_lkm_profiles.py` 按 KMI 取官方 LKM、逐模型改 vermagic 并生成 `ko_syms`。
7. `verify_generated.py` 逐项比对生成源码与 profile；`verify_lkm.py` 校验 72 个 LKM/符号文件。

## 2. 当前扫描结果

完整矩阵见 `research/99491-125/MATRIX.md`。截至当前共 **36 个模型/构建**：

- 36 个都已生成 exp
- 其中 32 个使用常规 `prepare_creds`/`cred_jar` 调用点
- 4 个（PGS/PGT/PGT20/ROL）使用 **experimental inline trace 站点**：`prepare_creds` 内联 `kmem_cache_alloc`，`cred_link` 取 `__kasan_slab_alloc` 之后静态调用 `nop` 的返回地址；静态校验通过，但未真机验证

内核族分布：

| 内核族 | 模型 |
|---|---|
| 5.15.194 | ELI；PGS/PGT/PGT20（experimental cred） |
| 6.1.157 | FCP, CGA, CGL, ROD2, DNP, BVL；ROL（experimental cred） |
| 6.6.118 | VKJ |
| 6.6.139 | BRS, SER, VKI（g51a21ba1eeac）；PTP, MBH, PPG, AAK, MEY, DNN, MEP, VKJ-CHN（g160d27909d27） |
| 6.12.81 | MLM, MLY（g52d15df5db87）；AAP, APH, BKQ, BRT, LDY, PNM, HES, YLP, YLE（g890797cbdad4） |
| 6.18.21 | WKL, BRM |


扫描窗口与状态：

- `958000–964500`：`scan_all_range.py` 逐 v-id 全扫 6501 个，8 个 125 命中（VKJ/MLM/BRS/MLY/WKL/ELI/BRM/BRT），没有额外 full/base 125。
- `944000–958000`：部分扫，无 125 命中。
- `964501–966228`：命中 PTP/MBH/AAP/PNM/BKQ/APH/LDY/PPG/AAK/HES/YLP/YLE/ROL。
- `966228–967500`：补扫，YLE（已计入）+ `VKJ-LGRP1-CHN 11.0.0.125`（v967444），后者已作为 `VKJ-CHN-125` 单独适配。
- `968501–974500`：**完整扫完 6000 个 v-id**，23 个 125 命中；最后一个是 ROD2 `970965`，`971181–974500` 无 125 full/base。
- `967501–968500`：补扫完成 1000 个 v-id，29 个 full/base，8 个 125 命中；其中 **`VKI-LGRP1-CHN 11.0.0.125`（v967737）是新构建**，对应荣耀 600 Pro（VKI-AN00），已生成 `VKI-125` profile/exp。
- `964501–967500`：`scan_all_range.py` 逐 v-id 全量复核完成 3000 个 v-id，14 个 LGRP，全部已收录。
- `958000–974500` 的覆盖证据、增量和缺口处理见 `COVERAGE.md`；最终为 **36 个 LGRP 构建**，没有在补扫中再发现新机型。
- `974501–980000`：`scan_all_fast.py` 逐 v-id 全扫 5500 个，全部 `filelist:404`，0 个 125。

LGRP 与公开机型前缀对应（仅作机型提示，具体销售名以 Honor 为准）：

- `VKJ` → VKJ-AN00 / VKJ-AN90 / VKJ-N09 / VKJ-N39
- `MLM` → MLM-AN00
- `MLY` → MLY-AN00
- `WKL` → WKL-AN20 / WKL-AN80
- `ELI` → ELI-AN00 / ELI-N09 / ELI-N39 / ELI-N39I / ELI-TN00
- `BRM` → BRM-AN00（项目文档中的 HONOR Win2）
- `BRT` → BRT-AN09 / BRT-W09 / BRT-W09S
- `FCP` → FCP-AN10 / FCP-AN20 / FCP-N49
- `BRS` → BRS-AN00（荣耀 WIN Turbo2）
- `VKI` → VKI-AN00（荣耀 600 Pro）
- `CGA` → CGA-W00 / CGA-W09
- `CGL` → CGL-W00 / CGL-W10 / CGL-W60
- `ROD2` → ROD2-W09 / ROD2-W09S / ROD2-W69
- `YLP` → YLP-W00
- `YLE` → YLE-W00 / YLE-W09
- `PGT` → PGT-AN00 / PGT-AN10 / PGT-AN20 / PGT-N19 / PGT-N29 / PGT-N49（Magic5 系列；本包为 `PGT-LGRPG1-CHN`）
- `PGT20` / `PGS` → 公开型号表未收录，只知道 LGRP；PGS/PGT/PGT20 三个包的内核 SHA256 完全相同
- `HES` → HES-W00（荣耀 WIN 平板）
- `DNN` → DNN-AN00
- `DNP` → DNP-AN00 / DNP-N09 / DNP-N39
- `BVL` → BVL-AN00 / BVL-AN16 / BVL-AN20 / BVL-N19 / BVL-N49 / BVL-N59
- `MEP` → MEP-AN00 / MEP-AN20

早先已知 125 候选的 92 个 full/base 包也单独重探过，未发现额外 125。

increment-only 补扫（`probe_increment.py` / `scan_increment_range.py`，只对 `increment`+`base`、2026-10/11 补丁、>50MB 的包远程解 `VERSION.mbn`）：

```text
958000-964500 增量候选 946 个，命中 15 个 LGRP，全部已在 36 个 full/base 列表内
964501-971500 全量增量扫描 7000 个 v-id，301 个命中，31 个 LGRP，全部已收录
```

31 个增量 LGRP 包括 AAK/AAP/APH/BKQ/BVL/CGA/CGL/DNN/DNP/FCP/HES/LDY/MBH/MEP/MEY/MLM/MLY/PGS/PGT/PGT20/PNM/PPG/PTP/ROD2/ROL/SER/VKI/VKJ/WKL/YLE/YLP；没有发现“只有增量包、没有 full/base”的新机型。完整机型对应见 `MODELS.md`。

## 3. 内核族与偏移差异

99491 的 wacom UAF 在所有已抽内核中都存在：

- `wacom_remove_shared_data` 仍只清 `shared->pen` / `shared->touch`，不清 `shared->touch_input`，也不调用 `synchronize_rcu`。
- `wacom_shared` 偏移稳定：`touch_input=0x10`, `pen=0x18`, `touch=0x20`。
- `shared` 在 `wacom` 里的偏移随内核族变化（例如 6.12/6.6 是 `0x328`，6.18 是 `0x1c0`），但这是驱动内部偏移，exploit 不需要直接使用。

关键差异：

| 内核族 | 代表 | `k_itimer` | `cred` | `input_dev` size | num/max/vals |
|---|---|---:|---:|---:|---|
| 5.15.194 | ELI；PGS/PGT/PGT20（experimental cred） | 264 | 176 | 1608 | 0x5f0/0x5f4/0x5f8 |
| 6.1.157 | FCP；ROL（experimental cred） | 280 | 176 | 1624 | 0x600/0x604/0x608 |
| 6.6.118 | VKJ | 264 | 184 | 1632 | 0x608/0x60c/0x610 |
| 6.6.139 | BRS | 264 | 184 | 1632 | 0x608/0x60c/0x610 |
| 6.12.81 | MLM/MLY/BRT | 256 | 184 | 1592 | 0x5e0/0x5e4/0x5e8 |
| 6.18.21 | WKL/BRM | 384 | 184 | 1600 | 0x5e8/0x5ec/0x5f0 |

因此不能只改 kernel 地址：`TIMER_REQ`、fake `input_dev` 的 `num_vals/max_vals/vals` 必须按族替换；5.15 的 `cred` 还是 0xb0。

## 4. 已生成的适配产物

`research/99491-125/exp/`：

| 标签 | 生成源码 | 可执行文件 SHA256 |
|---|---|---|
| VKJ-125 | `exp_VKJ-125.c` | `c93bc00633a4fa79420a3a48446463dff9ca3e9f7705bb57d744b6df9b17b71f` |
| MLM-125 | `exp_MLM-125.c` | `a7f056059b1f91a688424ce27116ee99557df7527f6bc37ca5f8de77b9ddd1e5` |
| BRS-125 | `exp_BRS-125.c` | `b2d1db6bb8ee409c29b9f7c5f5c7ef814a0e27f017b7daf0e9c309d9b9d435db` |
| MLY-125 | `exp_MLY-125.c` | `f6727768ce76cc873603533eca2893b66f5461ec7e87b4ec114568fd0f7a7333` |
| WKL-125 | `exp_WKL-125.c` | `253e48a4065e1146c7a38097a5c437fdf2f732a4c7e4c90971f78f42ea2f8cb9` |
| ELI-125 | `exp_ELI-125.c` | `b3e69cf6c61ef6664cb0344924017b71a9acad52734022b5e472cb6a3a9082eb` |
| FCP-125 | `exp_FCP-125.c` | `fc377c647b3f288f668f4968015d49f64d05b2767de9ccc1fb10ac7a98612942` |
| BRM-125 | `exp_BRM-125.c` | `90261a5f5c02c178f9bb9652cbc72db3dfee42b5195b7b16856d9ccd4b749dbf` |
| BRT-125 | `exp_BRT-125.c` | `552f96e694f1f7627ac1ec41281b9d718ea82a62d82878ada62bd5260aae0f97` |

静态校验：

```text
$ python3 research/99491-125/verify_generated.py
... 36 个 PASS ...
checked=36 ok=True
```

5.15/6.1 内联 cred trace 的推导证据：

```text
PGS/PGT/PGT20:
  prepare_creds          0xffffffc00803e150
  bl __kasan_slab_alloc  0xffffffc008907c6c  (call at 0xffffffc00803e2f4)
  nop                    0xffffffc00803e334   (trace static-call site)
  cred_link              0xffffffc00803e338   (nop + 4)
  cred_req               0xb0

ROL:
  prepare_creds          0xffffffc00816043c
  bl __kasan_slab_alloc  0xffffffc00891cee0  (call at 0xffffffc0081605f0)
  nop                    0xffffffc008160614
  cred_link              0xffffffc008160618
  cred_req               0xb0
```

这是从 out-of-line `kmem_cache_alloc` tracepoint 的 `nop` 模式推导出的 **experimental** 站点，不是真机 trace 证据。`MATRIX.md` 中这 4 个 `cred_link` 带 `*`。

每个 profile 还保存了完整的 `wacom_remove_shared_data` 反汇编、BTF 结构、配置项和符号表，见 `profiles/<label>.json`。

## 5. 模块 / Root 的限制

LKM 已按 KMI 重建（后续管理器更新：KernelSU v3.3.2 / SukiSU Nova v3.0.0 / FinaSU v2.2.3）：

| KMI | 内核族 | 构建数 | KernelSU 解析 | SukiSU 解析 | vermagic |
|---|---|---:|---:|---:|---|
| android13-5.15 | 5.15.194 | 4 | 229/229 | 263/263 | 逐模型改为目标 release |
| android14-6.1 | 6.1.157 | 7 | 226/226 | 261/261 | 逐模型改为目标 release |
| android15-6.6 | 6.6.118 / 6.6.139 | 12 | 225/225 | 259/259 | 逐模型改为目标 release |
| android16-6.12 | 6.12.81 | 11 | 225/225 | 259/259 | 逐模型改为目标 release |
| android17-6.18 | 6.18.21 | 2 | 225/225 | 259/259 | 逐模型改为目标 release |

- 每个模型生成 `lkm/patched/{ksu,sukisu}/<label>.ko` 和 `ko_syms/{ksu,sukisu}/<label>.txt`；`lkm/MANIFEST.json` 记录模板、解析数、缺失项。旧的 `src/*/assets/*-125.ko` 仍是 6.18 资产，只适用于 BRM/WKL。
- `PGS/PGT/PGT20` 的 5.15 内核只有 `__ubsan_handle_cfi_check_fail`，官方 LKM 引用 `__ubsan_handle_cfi_check_fail_abort`；按同原型映射到非 abort 版本，标为 experimental fallback。其余 33 个构建 0 缺失。
- 旧 6.18 模板只改 vermagic，不能用于 5.15/6.1/6.6；本次已换成对应 KMI 的二进制。
- 99491 的用户态触发和 cred 写入已按内核族生成；**没有真机加载/运行验证**，不能声明 root。

## 6. 真机反馈：5.15 PGS/PGT/PGT20

2026-12-04 在 `5.15.194-android13-8-gd1cdcc28f0f7`（PGS/PGT/PGT20）上实测 99491：

```text
[*] slide=0x1edf400000
[*] cred trace raw=8192 candidates=0
[-] no cred candidates
```

反汇编显示 `prepare_creds` 把 cred 的 SLUB 分配完全内联，只有 `bl __kasan_slab_alloc` 和 `memcg_slab_post_alloc_hook`，没有 `bl kmem_cache_alloc`。此前把 `__kasan_slab_alloc` 后 `nop+4` 当作 trace 站点是误判，它不是 `kmem_cache_alloc` 的 static call。因此这条 trace 里不会出现 cred 分配记录。

结论：**PGS/PGT/PGT20 的 99491 cred 泄漏当前不可用**。这不是 `CRED_REQ` 过滤问题，换 `0xb8`/`0xc0` 也不会出候选。98260 也没有 5.15 配置，不能作为替代。需要另找 cred 泄漏路径或把 98260 移植到 5.15，才能继续。

## 6. 复现

```sh
cd /Users/aiden/Desktop/Projects/HOneClick-99491-125
python3 research/99491-125/scan_125.py <start> <end> <out.jsonl> --workers 12
python3 research/99491-125/scan_all_range.py <start> <end> <out.jsonl> --workers 20
python3 research/99491-125/run_one.py --vid <vid> --label <label> --ver "<ver>" --swver "<swver>"
python3 research/99491-125/generate_model.py research/99491-125/profiles/<label>.json --label <label>
python3 research/99491-125/verify_generated.py
python3 research/99491-125/build_lkm_profiles.py
python3 research/99491-125/refresh_models.py
python3 research/99491-125/summarize.py
```

## 7. 结论

截至当前证据，所有 36 个 `11.0.0.125` 构建的内核都仍是 99491 的漏洞形态，但分属 5.15、6.1、6.6、6.12、6.18 五个内核族，不能共用一套常量。36 个 profile、36 个可编译 `exp_<label>` 已生成；其中 PGS/PGT/PGT20/ROL 的 `cred_link` 是静态推导的 experimental 站点。KSU/SukiSU LKM 已按 5.15/6.1/6.6/6.12/6.18 KMI 重建并生成逐模型 ko_syms，但仍需真机验证加载和最终 root。
