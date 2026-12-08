# 11.0.0.125 扫描覆盖审计

日期：2026-12-03  
范围：Honor CDN v-id `958000–974500`，另加 `974501–980000` 采样和增量包补扫。

## full/base 窗口

| 窗口 | v-id 数 | 方法 | 125 命中 | 新 LGRP |
|---|---:|---|---:|---|
| 958000–964500 | 6501 | `scan_all_range.py` 逐 v-id 全扫 | 8 条 / 8 个 LGRP | 0 |
| 964501–967500 | 3000 | `scan_all_range.py` 逐 v-id 全量复核 | 14 个 LGRP | 0 |
| 967501–968500 | 1000 | `scan_all_range.py` / `scan_125.py` 全量补扫 | 8 条 / 5 个 LGRP | **VKI** |
| 968501–974500 | 6000 | 逐 v-id 全量扫描 | 23 条 | 0 |
| 974501–980000 | 5500 | `scan_all_fast.py` 逐 v-id 全扫（5500/5500，全部 404） | 0 | 0 |

`958000–964500` 的 6501 行逐 v-id 记录：

```text
rows 6501 hits 8 LGRP 8 unknown 0
```

`964501–967500` 的 3000 行逐 v-id 记录：

```text
rows 3000 125 LGRP 14 unknown 0
```

`967501–968500` 的补扫结果：

```text
# done 1000 hit=8 306s
VKI-LGRP1-CHN 11.0.0.125  (v967737)
```

## increment-only 补扫

只对 `increment` + `base`、2026-10/11 补丁、>50MB 的包远程解 `VERSION.mbn`：

| 窗口 | 处理量 | 125 命中 | 新 LGRP |
|---|---:|---:|---|
| 958000–964500 候选 | 946 | 15 个 LGRP | 0 |
| 964501–971500 | 7000 个 v-id | 301 条 / 31 个 LGRP | 0 |

最后一个增量窗口：

```text
# done 4600 hits=301
```

31 个增量 LGRP 全部在 36 个 full/base 构建列表内，没有“只有增量包、没有 full/base”的新机型。

## 最终列表

36 个 LGRP 构建：

```text
AAK AAP APH BKQ BRM BRS BRT BVL CGA CGL DNN DNP ELI FCP HES LDY
MBH MEP MEY MLM MLY PGS PGT PGT20 PNM PPG PTP ROD2 ROL SER
VKI VKJ WKL YLE YLP
```

其中 `VKI-125` 是 967501–968500 补扫新发现，对应荣耀 600 Pro（VKI-AN00）。

## 未覆盖/限制

- `958000–974500` 的 16501 个 v-id 已全部逐 v-id 扫完：6501 + 3000 + 1000 + 6000。
- `974501–980000` 已逐 v-id 全扫 5500 个，全部返回 `filelist:404`。
- 全量扫描只证明 CDN 上可枚举的 v-id 覆盖；Honor 内部未公开的构建不在验证范围。
