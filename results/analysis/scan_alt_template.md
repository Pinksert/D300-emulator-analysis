# 替代上下文模板扫描报告（altA）

数据基础：`~/d300work/ram_5b.bin`（step 1.4M 时 0x9F5B0000–0x9F5BFFFF 64KB RAM dump），
`results/analysis/artifacts/ui_gallery_manifest.json`（174 项；其中 130 项带 hash 前 10 位）。
CPU/字段均为大端（指针 `9F 5B xx xx` = 0x9F5Bxxxx）。

## 1. 6 个非标准上下文的 RAM 结构

| 名称 | ctx | +0x00 | +0x04 | +0x08 (两个 BE16) | +0x10 | +0x14 | +0x18 | +0x1c | 结论 |
|---|---|---|---|---|---|---|---|---|---|
| retouch | 0x9F5B66D0 | FFFFFFFF | 00100000 | 7 / 7 | 0000015D | 00000000 | 9F5BFCF0 | 9F5B66F0 | 模板 B（root，+0x14=0） |
| sky_tone | 0x9F5B6790 | FFFFFFFF | 00320000 | 2 / 2 | 0000015F | 9F5B66D0 | 9F5BFE28 | 9F5B67B0 | 模板 B |
| bw_tone | 0x9F5B6830 | FFFFFFFF | 00320000 | 3 / 3 | 0000015E | 9F5B66D0 | 9F5BFE20 | 9F5B6850 | 模板 B |
| quick_adjust | 0x9F5B71F0 | FFFFFFFF | 00300000 | 6 / 6 | 0000004D | 9F5B9280 | 9F5BFCE8 | 9F5B7210 | 模板 B |
| sharpness | 0x9F5B7270 | FFFFFFFF | 00300000 | 5 / 5 | 0000004E | 9F5B9280 | 9F5BFD68 | 9F5B7290 | 模板 B |
| delete_confirm | 0x9F5B6DD0 | 825500C0 | 40000003 | 0001 / 0017 | 00000000 | 00000000 | 00C1... | ... | **非 header**：是 playback(0x9F5B6DB0) +0x1c 指向的 3×16B item 数组（82 55 00 C0 …）；RAM 中无可推导的独立 header，不产生同模板新候选 |

（另：manifest 中 `empty_dash` 0x9F5B8A20 也低于原模板条件：+0x04=00080001、+0x08 两个 BE16 为 0/1，不等。）

## 2. 替代模板签名

原模板（A）：16B 对齐、+0x0c=0、+0x06 起的 BE16=1、+0x08 两半 BE16 相等、+0x10 高 16=0、+0x14/+0x18/+0x1c 均指向 0x9F5Bxxxx。

**模板 B（主替代模板）**，16B 对齐，大端：
- `be32(+0x00) == 0xFFFFFFFF`
- `(be32(+0x04) & 0xFFFF) == 0`（即 +0x06 的 BE16=0；原模板此处为 1；实测高 16 ∈ {0004,0010,0020,0028,0030,0032}）
- `be16(+0x08) == be16(+0x0a)`（严格版要求两半相等）
- `be32(+0x0c) == 0`
- `(be32(+0x10) >> 16) == 0`
- `be32(+0x14) == 0 或 0x9F5Bxxxx`（root 为 0）
- `be32(+0x18)`、`be32(+0x1c)` ∈ 0x9F5Bxxxx

严格模板 B 在 0x9F5B6000–0x9F5BFFFF 的 16B 网格命中 **17 个**：5 个已知（66D0/6790/6830/71F0/7270）+ **12 个新候选**（72E0,7360,73E0,7730,77B0,7820,78A0,7920,7BC0,7C40,7CB0,BA630）。
放宽“两半相等”后额外命中 **5 个**（69F0, 6D80, BE010, BC4D0, BEBB0），它们同样只有 `w0=FFFFFFFF` 和 `+0x04 low16=0` 特征。
（`w0=FFFFFFFF` 且 `+0x04 low16!=0` 的地址为 0 个。）

**模板 C（empty_dash 类，+0x08 两半不等）**：`be32(+0x04)==0x00080001`、两个 BE16 为 0/1、+0x0c=0、+0x10 高 16=0、+0x18/+0x1c 为指针 → 命中 8A20（已知 empty_dash）、**8A90（新）**。
另取 C 放宽的 root 类（+0x04=00000001、+0x08 两半 4/17）→ **9150、9280**。

## 3. 候选与实跑

- `~/d300work/alt_cands.txt`：20 个非 manifest 候选（12 严格 B 新 + 5 放宽 B + 8A90 + 9150 + 9280）。与 manifest 174 项去重后 20 个全部未收录。
- 按指定命令实跑：`sweep_ctx.py --cands-file .../alt_cands.txt --jobs 1 --timeout 4.0`
  - **实跑 7 个**：4 个 NZ（A630/BC4D0/9150/9280），3 个超时（6D80/BBE10/BEBB0）。
  - **跳过 13 个**：`sweep_ctx.py` 检测到 `~/d300work` 已有同名 raw 覆盖（11 个 `H_9F5B*.raw`、`s_9F5B69F0.raw`、`sw_9F5B8A90.raw`，均为更早时间生成，非本轮产生；按规则直接复用其结果分析）。
- 对 3 个超时候选按允许方式用 `--force --jobs 1 --timeout 8.0` 重测一次：**仍全部超时**（8s×3），无 raw，判为挂死/无法出屏候选，跳过。
- 结果记录：`~/d300work/altA_sweep_run1.json`（7 条首跑）、`~/d300work/altA_sweep_retry.json`（3 条重测）；注意脚本把结果写到固定名 `sweep_9F5B6000_9F5B8FFF.json`，最后一次重测覆盖了该文件（现为 3 条重测）。

### 20 候选结果汇总

| ctx | 模板 | raw 来源 | fb0 nz | hash(前10) | 判定 |
|---|---|---|---|---|---|
| 0x9F5B72E0 | B严格 | H_9F5B72E0.raw | 164761 | aba384bcac | 重复：与 quick_adjust(71F0) 同 fb0 |
| 0x9F5B7360 | B严格 | H_9F5B7360.raw | 164761 | aba384bcac | 重复：同上 |
| 0x9F5B73E0 | B严格 | H_9F5B73E0.raw | 136444 | de23728806 | 重复：与 sharpness(7270) 同 fb0 |
| 0x9F5B7730 | B严格 | H_9F5B7730.raw | 164761 | aba384bcac | 重复：同 quick_adjust |
| 0x9F5B77B0 | B严格 | H_9F5B77B0.raw | 136444 | de23728806 | 重复：同 sharpness |
| 0x9F5B7820 | B严格 | H_9F5B7820.raw | 164761 | aba384bcac | 重复：同 quick_adjust |
| 0x9F5B78A0 | B严格 | H_9F5B78A0.raw | 164761 | aba384bcac | 重复：同 quick_adjust |
| 0x9F5B7920 | B严格 | H_9F5B7920.raw | 136444 | de23728806 | 重复：同 sharpness |
| 0x9F5B7BC0 | B严格 | H_9F5B7BC0.raw | 167232 | 77482f9e6f | **新增** u7bc0 |
| 0x9F5B7C40 | B严格 | H_9F5B7C40.raw | 136444 | 788cce9811 | **新增** u7c40 |
| 0x9F5B7CB0 | B严格 | H_9F5B7CB0.raw | 54046 | 0a0a0b1cce | 重复：与 yesno2(6690) 同 fb0 |
| 0x9F5BA630 | B严格 | sw_9F5BA630.raw（本轮） | 222976 | d1408fd198 | 拒绝：列表文字与左侧图标重叠且右侧文字截断 |
| 0x9F5B69F0 | B放宽 | s_9F5B69F0.raw | 108361 | 956d1e7151 | 拒绝：标题/正文多行严重重叠+截断 |
| 0x9F5B6D80 | B放宽 | 无（4s/8s 超时） | - | - | 超时跳过（旧 ctx_6D80.raw 为全 0） |
| 0x9F5BC4D0 | B放宽 | sw_9F5BC4D0.raw（本轮） | 26947 | f38eee4a62 | 拒绝：仅空白条+OK，无任何标题/文本 |
| 0x9F5BBE10 | B放宽 | 无（4s/8s 超时） | - | - | 超时跳过 |
| 0x9F5BEBB0 | B放宽 | 无（4s/8s 超时） | - | - | 超时跳过 |
| 0x9F5B8A90 | C | sw_9F5B8A90.raw | 165721 | ae9da67d83 | 重复：与 empty_dash(8A20) 同 fb0 |
| 0x9F5B9150 | C2 | sw_9F5B9150.raw（本轮） | 165282 | 60f81004cf | **新增** u9150 |
| 0x9F5B9280 | C2 | sw_9F5B9280.raw（本轮） | 192501 | 80cb6fc963 | **新增** u9280 |

（去重基线：manifest 130 个 hash 前缀 + 其余 44 项由 `ITEMS` 名称/ctx 映射的 ctx raw md5，共 174 个不同非零 fb0 hash。）

## 4. 新增屏幕（4 个）

| name | ctx | fb0_nonzero | hash | 说明 | PNG |
|---|---|---|---|---|---|
| u7bc0 | 0x9F5B7BC0 | 167232 | 77482f9e6f | 「クイック調整」标题栏，空列表状态，清晰 | `results/analysis/screens/ui_ctx_u7bc0_fb0.png` |
| u7c40 | 0x9F5B7C40 | 136444 | 788cce9811 | 「輪郭強調」标题栏，空列表状态，清晰 | `results/analysis/screens/ui_ctx_u7c40_fb0.png` |
| u9150 | 0x9F5B9150 | 165282 | 60f81004cf | 图像图标+「スタンダード」标题条(右箭头)，空列表状态，清晰 | `results/analysis/screens/ui_ctx_u9150_fb0.png` |
| u9280 | 0x9F5B9280 | 192501 | 80cb6fc963 | 图像风格菜单：SD スタンダード / NL ニュートラル / VI ビビッド / MC モノクローム，完整清晰 | `results/analysis/screens/ui_ctx_u9280_fb0.png` |

## 5. 文件清单

- `results/analysis/artifacts/scan_alt_template.json`（4 项数组：name/ctx/fb0_nonzero/hash/desc）
- `results/analysis/scan_alt_template.md`（本报告）
- `results/analysis/screens/ui_ctx_u7bc0_fb0.png`、`screens/ui_ctx_u7c40_fb0.png`、`screens/ui_ctx_u9150_fb0.png`、`screens/ui_ctx_u9280_fb0.png`
- `~/d300work/alt_cands.txt`（20 个候选）
- `~/d300work/altA_sweep_run1.json`、`~/d300work/altA_sweep_retry.json`（保留的本轮结果副本）
- 临时 PNG `tmp_altA_*.png`、临时候选 `altA_retry_cands.txt` 已清理。
