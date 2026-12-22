# 边界与口径审计 R2（KNOWN_ISSUES §一.7 `[BOUNDARY]` / §一.8 `[WONTFIX]`）

日期：2026-12-22　分支：`agent/p7`（工作树 `wt-p7`，基于 main `89e59dc`）
范围：测试夹具/替身/观测口径的工具化审计、边界清点与文档/断言口径复核。
本轮**不打通新功能**，只把边界审计做成可回归工具，并校准文档与断言口径；
未修改 `KNOWN_ISSUES.md`、`README.md`、`qemu-fr/tools/gate_all.sh`（修改建议见 §6）。

## 1. 复现环境与实测命令

| 命令 | 实测结果 |
| --- | --- |
| `python3 qemu-fr/tools/audit_assertions.py` | **PASS：90 个 Python 探针/工具文件未发现恒真/恒假断言**；59 条 W1 WARN（宽捕获 `except …: pass`，不阻断，`--strict` 才判失败）；退出码 0 |
| `python3 qemu-fr/tools/audit_assertions_selftest.py` | **SELFTEST PASS**：13 条坏样例全部抓到，7 条合法样例无误伤，端到端退出码正确（坏目录 exit 1 / 干净目录 exit 0） |
| `python3 qemu-fr/tools/audit_boundaries.py --json results/analysis/artifacts/boundary_audit_round2.json` | 清点完成，退出码 0；`--strict` 下存在 8 条未文档化设备夹具时退出 1（已用脚本验证：strict_rc=1 / normal_rc=0） |

> 说明：原基线为 88 个 `.py` 文件；本轮新增 `audit_assertions_selftest.py`、
> `audit_boundaries.py` 后，审计目录共 90 个 `.py` 文件。WARN 不进入闸门失败口径。

## 2. `audit_assertions.py` 审计器增强

### 2.1 保留的既有防线

- V1 断言函数条件为真值字面量（`True` / 非零数值 / 非空字符串 / `not False`）；
- V2 `or` 真值字面量恒真短路、`and` 假值字面量恒假短路；
- V3 裸 `assert True` / `assert not False` 恒真断言。

### 2.2 本轮新增规则

| 代码 | 形态 | 等级 | 说明 |
| --- | --- | --- | --- |
| V4 | 断言条件为假值字面量（`False` / `0` / `""`） | WARN | 复核是否应为可失败断言；**except 处理器内 `check(name, False)` 是合法负对照**（异常一旦发生即判失败），自动放行，不误杀 |
| V5 | 自比较恒真 `x == x`、`x is x`（两侧同一变量/属性链） | FAIL | 条件恒真，不可能失败 |
| V6 | 方法式断言恒真 `assertTrue(True)` / `assertFalse(False)` | FAIL | 同上；`assertFalse(True)` / `assertTrue(False)` 归为 V4 待复核 |
| W1 | 宽捕获 `except Exception/BaseException:`（含裸 `except:`）体仅 `pass` | WARN | 复核是否掩盖被测失败；typed-exception 的 cleanup（`except OSError: pass`）不在此列 |

### 2.3 防误杀口径（实测全绿验证）

- 既有探针中 `except Exception as e: check("…异常", False)` 是统一的负对照写法，
  审计器按上下文识别：except 内的假值断言不算失败。
- 现有 90 个 `.py` 文件实测 **FAIL=0**；59 条 W1 WARN 全部为待人工复核项，不阻断闸门。
- `check(..., 0)` 这类"恒假"在现有代码中只出现在上述负对照上下文，未被误报。

### 2.4 负对照自测（`audit_assertions_selftest.py`）

坏样例（必须抓到，13/13）：`check(..., True)`、`check(..., 1)`、`check(..., "x")`、
`a == a`、`a is a`、`True or b`、`b or 1`、`a and 0`、`a and False`、
`self.assertTrue(True)`、`self.assertFalse(False)`、`assert True`、`assert not False`。

合法样例（必须不误伤，7/7）：`a == b`、`a > 0`、`a and b`、`a or b`、`assert a`、
`self.assertTrue(a > 0)`、except 内 `check("e", False)`。

端到端：临时目录注入坏样例时 `main()` 返回 1，干净目录返回 0。

## 3. 边界清点工具 `audit_boundaries.py`

### 3.1 清点范围与口径

- 源码根：`qemu-fr/hw`、`qemu-fr/target`、`qemu-fr/tools`；另扫根目录 `start-d300.bat`。
- 环境变量入口：C 中任意以字符串字面量传入的 env 名（`getenv` / `d300_env_on` /
  `osd_env_u8` / `env_u8` / `fr_env_on` / `ser50_env_u8` / `flash_env_set` …）、
  Python `os.environ*` / `os.getenv`、shell 赋值/读取/export、批处理 `%VAR%` / `if defined`。
- 文档语料：`README.md`、`KNOWN_ISSUES.md`、`qemu-fr/README.md`、`data/README.md`、
  `qemu-fr/docs/**`、`results/analysis/**`、`docs/**`；审计自身产物
  （`boundary_audit_round2.md` / `artifacts/boundary_audit_round2.json`）不计入
  语料，避免"报告点名 = 已记录"的自证循环。
- 分类：`device`（`D300_*` 设备夹具/模型入口）与 `tooling`（工具链路径/开关，单列）。
- 非 env 测试桩入口：`-global fr-cpu.*` / `d300-expeed.replay` 等属性（53 个），
  以及 `evtat-set` / `call-on-pc` / `call-seq` / `setflg-on-pc` / `poke-set` 等
  14 个注入/观测关键字，明细见 JSON 产物。

### 3.2 清点摘要（JSON：`results/analysis/artifacts/boundary_audit_round2.json`）

| 指标 | 数值 |
| --- | --- |
| 源码站点（env 读取/赋值） | 1,849 |
| 环境变量条目合计 | 415 |
| 其中设备夹具入口（`D300_*`） | 103 |
| 文档已记录（documented） | 353 |
| 未文档化合计 | 62（设备 8 / 工具链 54） |
| 文档提及但代码未读取（doc_only） | 23（已分类：internal_macro / proposal / historical / filename） |
| 非 env 桩：global 属性 / 关键字 | 53 / 14 |

### 3.3 未文档化设备夹具（代码读取，文档语料无记录）

| 变量 | 站点 | 性质 |
| --- | --- | --- |
| `D300_CLK_DEBUG` | `qemu-fr/hw/fr/nikon_d300.c:310` | 调试打印开关（CLKDBG 写日志） |
| `D300_CTR5C_IRQ_LVL` | `qemu-fr/hw/fr/d300_ctr5c.c:325` | CTR5C 中断级别覆盖（夹具参数） |
| `D300_DEV5C_CMD` | `qemu-fr/hw/fr/d300_dev5c.c:198` | dev5c 命令寄存器默认值替身 |
| `D300_DEV5C_STAT0` | `qemu-fr/hw/fr/d300_dev5c.c:199` | dev5c 状态寄存器默认值替身 |
| `D300_DEV5C_STAT` | `qemu-fr/hw/fr/d300_dev5c.c:200` | dev5c 状态寄存器默认值替身 |
| `D300_DEV5C_LEVEL` | `qemu-fr/hw/fr/d300_dev5c.c:202` | dev5c 中断级别默认值替身 |
| `D300_EXPEED_B_REPLY` | `qemu-fr/hw/fr/d300_expeed.c:469` | EXPEED B 通道应答注入（替身刺激） |
| `D300_EXPEED_TRACE_R` | `qemu-fr/hw/fr/d300_iolog.c:128` | EXPEED 读操作轨迹日志（观测开关） |

> 这 8 项均为模型/夹具入口，应在 README 环境表或 KNOWN_ISSUES §一.7 补边界说明；
> 其中 `DEV5C_*` 属器件替身默认值，`EXPEED_B_REPLY` 属合成刺激，结论只在该外加条件下成立。

### 3.4 doc_only 分类要点（文档提及、代码未读取）

- **internal_macro（9）**：报告引用 C 内部宏/寄存器常量被误识别为 env，如
  `D300_DMA_AUX_B_ARM/CMDOFF/GO`、`D300_SER50_BASE`、`D300_EVT_BASE`、
  `D300_COLD_RAM_MAX`、`D300_STUB_TBR`、`D300_DUAL60_H`、`D300_CTR5C_BASE`；非过期 env。
- **proposal（13）**：拟议/未合并开关或描述性简写，如 `D300_FW_UPDATE_READY`
  （报告原文即标注"例如"）、`D300_DUAL60_AUTO`（见 §6 建议）、`D300_FLASH_DQ5`、
  `D300_DUAL60_STS100` / `D300_SER50_RDY100`（寄存器值简写）。
- **historical（1）**：`D300_A_TABLE`，frbox 时代台账，见 `docs/03-frbox.md` 与归档。
- 其余歧义项（`D300_DEV`、`D300_DUAL60`、`D300_NT`、`D300_TEST`、`D300_EXPEED_REPLAY`）
  见 §6 逐条核对；`D300_NT(Sc)04.pdf` 是说明书文件名，不是环境变量。

## 4. §一.7 `[BOUNDARY]` 核对结论

| 边界口径 | 现状核对 | 结论 |
| --- | --- | --- |
| 共模契约 | Oracle↔QEMU 35/35 逐位一致仍属"两侧一致"，不是独立规格证据；README「证据边界」与 `test_tautology_audit.md` §中已披露 | 口径保持；核心结论仍以手册定向测试/带反向对照的器件 gate 为准 |
| 替身/夹具清单 | §一.7 列 `D300_FW_PEER`/`D300_DEV`、`D300_CF_CIS22`、`D300_DUAL60_STATUS`、`D300_EVT`、`D300_CTR5C_SOCK`、`D300_DISP_DONE_IRQ`、`D300_DISP_DONE_DELAY_US`，以及 `evtat-set`、`D300_TIMER_TICK`、`D300_TICK_INJECT`；清点显示代码侧设备入口共 103 个，其中 8 个未进文档（§3.3） | 清单不完整，建议补"完整清点以 `audit_boundaries.py` JSON 产物为准"；`D300_DEV` 系 `D300_DEV5C` 简写（§6） |
| 观测替代 PASS | `probe_aux_dma_semantics.py` 10 条 reglog 统计仍为 INFO；恒真断言由 `audit_assertions.py` 静态拦截，本轮再补 V4/V5/V6/W1 | 口径保持；新增规则见 §2.2 |
| 屏幕证据 | 180 个上下文/画廊像素是回归基线，不代表约 7MB 代码路径已覆盖；"覆盖率 0.144%" 为 frbox 20M 步早期采样，已作废 | 口径保持；活跃文档未再把 0.144% 当当前度量 |
| 模型自证 | `+0x00` 旧辅助 DMA 触发、CTR5C 人工注入帧、`d300_ab_bridge.py` 的 `[CODEC/SKELETON]` 仍属模型/协议自检，不是自然固件往返证明 | 口径保持；未发现把自检写成规格证明的新文档 |

## 5. §一.8 `[WONTFIX]` 逐条核对

| 条目 | 证据与核对 | 结论 |
| --- | --- | --- |
| 只针对 Nikon D300（A/B 两段 FR）；其他机型/镜头/EXPEED 真机行为不保证 | 代码目标为 `fr-softmmu` 的 `d300-a`/`d300-b`；活跃文档无 D90/D3/D700/D300S 等其他机型实现承诺；EXPEED 真实芯片状态机/像素管线未硅级建模（§1.4、`expeed_7000.md`），B↔EXPEED 对话仍标替身/近似 | 一致，未越界承诺 |
| D700 官方 v1.01/v1.02 为**明文**大端 FR（非密文）；仅 D300S 官方包是 XOR 容器 | `KNOWN_ISSUES.md` §一.8、§二表与归档校准头一致；活跃文档未再出现"D700 固件解不出来/仍是密文"的结论；`docs/archive/known-issues-history.md` 顶部已标注旧结论作废 | 一致；旧密文结论只存在于归档历史 |
| 不提供版权固件分发许可保证；`data/*.bin` 仅用于可复现研究，合规性由使用者自行判断 | README §合规（`README.md:411`）注明 A3000111/B3000111 仅兼容性分析、对外分发先移除；`emu/fr30.cpu` 等 GPLv3 见 `emu/NOTICE.md`。**缺口**：`data/README.md` 未写研究用途/合规判断一句；README §合规未把 B3000112 列入研究用途说明 | 口径方向一致，建议补两句（§6） |
| 不承诺周期精确/硅级时序；外设延迟、引脚电气、模拟成像链路未完整建模 | §1.4 与 §一.8 已披露；活跃报告（如 `ctr5c_ipc_byte_mode.md:108`）明确写"辅助 DMA 模型仍非硬件周期精确"；未发现把模型延迟/引脚行为说成硅级时序的声明 | 一致，未越界承诺 |

## 6. 文档不一致与修改建议（受保护文件未改，行号供整合）

### 6.1 建议修改 `README.md`（本轮未动）

1. `README.md:305`：「当前 87 个 Python 工具 PASS」为过期计数。建议改为
   「当前 `tools/*.py` 全量扫描 PASS（文件数以 `audit_assertions.py` 输出为准）」。
2. `README.md:79`：`D300_FW_PEER/DEV` 中的 `DEV` 对应代码环境变量 `D300_DEV5C`
   （`D300_DEV5C_ONESHOT`/`D300_DEV5C_VEC` 等同源），建议改为 `D300_FW_PEER/D300_DEV5C`，
   避免读者按 `D300_DEV` 找不到入口。
3. 环境表（`README.md:219-278`）漏列 §3.3 八个未文档化设备夹具；建议至少补
   `D300_EXPEED_B_REPLY`、`D300_EXPEED_TRACE_R`、`D300_CTR5C_IRQ_LVL` 与
   `D300_DEV5C_CMD/STAT/STAT0/LEVEL`、`D300_CLK_DEBUG` 的边界性质（替身/观测/夹具）。
4. `README.md:410-411`：B3000112 说明行与合规行建议一并注明"仅用于本地 QEMU 探针
   与回归，研究用途，合规性由使用者自行判断"；与 §一.8 口径对齐。

### 6.2 建议修改 `KNOWN_ISSUES.md`（本轮未动）

1. `KNOWN_ISSUES.md:141`：`D300_FW_PEER`/`D300_DEV` → `D300_FW_PEER`/`D300_DEV5C`（同上）。
2. `KNOWN_ISSUES.md:145`：「当前扫 88 个探针文件」为过期计数，建议改为
   「文件数以 `audit_assertions.py` 输出为准」。
3. §一.7 替身/夹具清单后建议补一句："完整环境变量/桩入口清点见
   `results/analysis/artifacts/boundary_audit_round2.json`，未文档化项以 `audit_boundaries.py` 为准"。

### 6.3 建议修改其他文档（非保护文件，本轮仅记录口径，未改写历史结论）

- `qemu-fr/docs/display-controller.md:261`：`D300_EXPEED_REPLAY` 实际是 QEMU 属性
  `-global d300-expeed.replay=<file>`（见 `try_exp26.sh:32`、`d300_expeed.c:164`），
  不是环境变量；建议改名对齐，避免误按 env 查找。
- `results/analysis/dual60_auto.md`：报告设计稿中的 `D300_DUAL60_AUTO` 与合并实现
  （`D300_DUAL60_DEV`/`D300_DUAL60_RAM`）命名不一致；建议在文首标注"历史设计稿，
  开关名以合并实现为准"。
- `results/analysis/gemini_integration.md:118`：「画面与固件帧缓冲逐像素一致」是模型内
  FB0 自洽断言，不是与真机像素对比；建议注明"模型内帧缓冲一致，非真机对比"。
- `qemu-fr/docs/gate-and-boot-stub.md:210,219`：「与真机条数一致 / 逐条同序」的证据
  来源未在本树内复核，建议软化为"固件表解析与参考快照一致"，除非补录真机抓包证据。
- `results/analysis/d442_bit5_entry_analysis.md:238`：`D300_FW_UPDATE_READY` 为拟议开关
  （未实现），原文已用"例如"限定，保持现状即可，勿当成已有夹具。

### 6.4 本轮已直接修正的非保护文件

- `results/analysis/test_tautology_audit.md:3,22`：过期硬编码"85 个 Python 工具"
  改为"文件数以 `audit_assertions.py` 输出为准"，避免后续再过期。

## 7. 闸门与后续建议

1. **接入自测**：建议在 `gate_all.sh` 恒真断言审计维度旁增加
   `python3 tools/audit_assertions_selftest.py`（纯静态/临时目录，不依赖 QEMU 夹具）。
2. **边界清点入闸（观察模式）**：`audit_boundaries.py` 默认退出 0，适合先作为信息维度
   汇总未文档化夹具；待 §3.3 八项补齐文档后，再用 `--strict` 把"未文档化设备夹具"
   纳入失败口径。工具内部已断言：扫描到零站点或零设备入口时退出 2（结果不可信）。
3. **口径分层**：`gate_all.sh` 的 SPEC/PARITY/BASELINE/STUB 分层保持不变；本批未文档化
   夹具在补文档前，结论一律带条件限定，不计入独立规格证据。
4. **后续回归**：新增 env 入口或注入桩时，先跑 `audit_boundaries.py` 核对是否已记录；
   新增探针断言时由 `audit_assertions.py` 拦截恒真/自比较/方法式恒真。

## 8. 产物清单

- `qemu-fr/tools/audit_assertions.py`（增强版防线脚本）
- `qemu-fr/tools/audit_assertions_selftest.py`（负对照/正对照自测）
- `qemu-fr/tools/audit_boundaries.py`（边界清点与交叉核对工具）
- `results/analysis/artifacts/boundary_audit_round2.json`（清点明细：来源站点、文档命中、分层、doc_only 分类、桩入口）
- `results/analysis/boundary_audit_round2.md`（本报告）
