# R39-A —— raise vec 0x19 的全部代码路径与身份判定（静态普查）

- 轮次：Round 39-A（窄单问，承接 R37/R38 遗留：硅级 raise 源身份未闭环）
- 日期：2026-12-26
- 固件：`data/A3000111.bin`（A 段基址 0x80000，大端，只读，524290 B）；夹具 `data/B3000112.bin`（基址 0x40000，只读，7340032 B）
- QEMU 源码：`/home/poohfch/qemu`（只读，未改任何 C/H、未重建、未下载）；仓库模型目录 `qemu-fr/hw/fr/`
- 探针：`qemu-fr/tools/probe_r39_vec19_source.py`（纯静态普查，0 例 QEMU 动态运行）
- 工件：`results/analysis/artifacts/r39_vec19_source/r39_vec19_source.json`（≤1MB）
- 计数：**PASS=7，FAIL=0，INFO=20，STATIC=6**；`py_compile` 通过；探针真实运行退出码 0，末行 `PASS=7 FAIL=0 INFO=20 STATIC=6 -> <json>`

## 1. 结论（先行）

1. **模型源码中能 raise vec 0x19 的代码路径只有一条**：`hw/fr/nikon_d300.c` 的 RLT50 最小重载定时器替身——定时器回调 `d300_a_rlt50_timer_cb`（line 441）经 `fr_request_irq(s->env, s->vec, s->level)` 请求中断；`s->vec` 默认 **0x19**、`s->level` 默认 **0x10**（line 583），vec/lvl 均可被环境变量 `D300_A_RLT50_VEC / _LVL` 覆盖。
2. **该替身默认关**：只有环境变量 `D300_A_RLT50` 置位时才在 `d300_add_a_rlt50` 中实例化并挂接 0x0050..0x0057 窗口（line 1611–1612）；未设置时不建窗口，保持既有 mmio RAM 语义。
3. **其余 17 个 `fr_request_irq` 调用点全部指向别的 vec**（0x1B/0x1E/0x1F/0x25/0x27/0x37/0x38/0x3C+/0x3F 或配置化字段），没有任何调用点以字面量 0x19 请求中断（普查 PASS）。
4. **固件静态只闭环了软件链**：vec 0x19 向量槽 0x0FFF98 → ISR stub 0x080B78 → 经槽 0x3F040 间接派发 → 注册回调 0x0AD430（体内 0x0AD442 `borl #0xC R8` 写位图 0x41A56）。静态面未定位到“哪台硅级定时器/事件源自然 raise vec 0x19”的直接映射。
5. **身份判定边界**：RLT50 是 8 字节寄存器影子 + `QEMU_CLOCK_VIRTUAL` 虚拟定时器的**最小替身模型**，不是真机周期、中断优先级或中断控制器建模；**不得表述为真实 D300 定时器 / 串口 / CF 卡 / 显示外设**。

## 2. 方法

- **源码普查（模型事实）**：遍历 `/home/poohfch/qemu/hw/fr/*.c`（排除 `.bak` 与注释行），收集所有 `fr_request_irq(...)` 调用点，记录文件:行号、vec 表达式、源码行；再按设备归类 vec 默认值（源码 `#define` / `osd_env_u8` 默认值 / 结构体字段）。
- **core 入口核对**：`target/fr/helper.c` 中 `fr_request_irq(env, vec, level)`（line 2064）是唯一受理入口；`inject_force / from_inject` 是独立的诊断注入路径（7 条相关行），绕过 PS I/ILM 门槛，不等同外设自然请求。
- **固件只读普查（静态事实）**：A 段镜像大端 u32 扫描；向量槽 0x0FFF98 复核为 0x00080B78（与 R37/R38 锚点一致）；A 段绝对指针 `0x000AD430` 出现 0 次（R34 基线复核 PASS）。
- **锚点回放（既有结论引用，非本轮新解码）**：R34 回调体/注册链/调用者普查，R37 stub 动态边界，R38 注入闭合链。
- 观测/计数走 INFO/STATIC；可失败比较走 check()；无恒真断言；未跑 QEMU、未写 C/H、未 git。

## 3. 源码行号证据表

### 3.1 唯一 vec 0x19 生产者（RLT50 替身）

| 证据 | 文件:行号 | 内容 | 判定 |
|---|---|---|---|
| 回调请求 | `hw/fr/nikon_d300.c:441` | `fr_request_irq(s->env, s->vec, s->level);` | vec 来自结构体字段 |
| 默认 vec/lvl | `nikon_d300.c:583` | `s->vec = (...) ? strtoul(...) : 0x19u;`；level 默认 0x10u | 默认 vec=0x19 |
| 实例化门控 | `nikon_d300.c:1611-1612` | `if (d300_env_on("D300_A_RLT50")) { d300_add_a_rlt50(...); }` | 环境变量，未设置=默认关 |
| 周期模型 | `nikon_d300.c:520-524` | `cycle_ns=(TMRLR+1)*1000`（1 拍=1µs）；`D300_A_RLT50_DELAY_US` 可覆盖 | 虚拟时钟，非真机节拍 |
| 寄存器影子 | `nikon_d300.c:393-399` | base 0x0050，size 8；TMRLR=0x50..0x51，TMCSR=0x56..0x57 | 8 字节影子，无外设时序 |
| 取消 | `nikon_d300.c:565` | reset 时 `fr_cancel_irq(s->env, s->vec)` | 复位清挂起 |

### 3.2 其余生产者（均非 vec 0x19）

| 文件:行号 | vec 表达式 | 默认/归属 | 外设身份（模型口径） |
|---|---|---|---|
| `d300_cf.c:166` | `0x3Cu + s->ch`，lvl 0x08 | 0x3C+通道 | CF 通道中断替身 |
| `d300_cf.c:221` | `vec`（tick_vec） | 配置化 | CF tick |
| `d300_ctr5c.c:82` | `ctr5c_sock.irq_vec` | 默认 `IPC_VEC_RX_SM 0x1B`（line 58），!=0 才请求 | 内部 IPC 套接字替身 |
| `d300_dev5c.c:159` | `s->vec` | 配置化 | dev5c 替身 |
| `d300_disp.c:67` | `DISP_VEC` | `#define DISP_VEC 0x3F`（line 35） | 显示完成 |
| `d300_lcd.c:545` | `s->vec` | `D300_DISP_DONE_VEC` 默认 0x25（line 1243） | LCD 完成 |
| `d300_lcd.c:675` | `s->vec` | 同上 0x25 | LCD 完成（另一路径） |
| `d300_lcd.c:767` | `s->dma_vec` | `D300_DISP_DMA_VEC` 默认 0x27（line 1245） | LCD DMA |
| `d300_ser50.c:340` | `s->irq_vec` | 配置化 | ser50 主中断 |
| `d300_ser50.c:379` | `SER50_EDGE_VEC_1E` | 0x1E（line 128） | ser50 边沿 bit4 |
| `d300_ser50.c:403` | `SER50_EDGE_VEC_1F` | 0x1F（line 129） | ser50 边沿 bit5 |
| `nikon_d300.c:679` | `s->vec37` | B 侧 0x37 | dev700 替身 |
| `nikon_d300.c:682` | `s->vec38` | B 侧 0x38 | dev700 替身 |
| `nikon_d300.c:994` | `t->vec` | D300ATick 配置化 | 系统 tick 替身 |
| `nikon_d300.c:1118` | `u->rx_vec` | UART 配置化 | UART 接收 |
| `nikon_d300.c:1127` | `u->rx_vec` | UART 配置化 | UART 接收 |
| `nikon_d300.c:1484` | 字面量 `0x1E`，lvl 0x10 | 0x1E | d592 替身 |

普查合计：有效调用点 **18**；字面量 0x19 直传调用点 **0**（PASS）。

### 3.3 core 侧

| 证据 | 位置 | 内容 |
|---|---|---|
| 受理入口 | `target/fr/helper.c:2064` | `void fr_request_irq(CPUArchState *env, unsigned vec, unsigned level)`：按向量锁存、优先级选择、受理后 `fr_eit` |
| 注入路径 | `helper.c`（7 条 inject/force 相关行） | `inject_force` 绕过 PS I/ILM；`from_inject` 记录注入返回 PC；属诊断激励，非外设请求 |

### 3.4 固件静态证据（锚点解码地址，A 段只读复核）

| 项 | 地址 | 内容 | 来源 |
|---|---|---|---|
| vec 0x19 向量槽 | 0x0FFF98 | 大端 u32 = 0x00080B78（本轮复核一致） | R37/R38 |
| stub 派发体 | 0x080B78 / 0x080B82 / 0x080B8C / 0x080B94 / 0x080BA4 | `ldi:20 R4=0x3F040` → `ld R0,[R4]` → `call @R0` → `reti` | R37/R38 |
| 回调体 | 0x0AD430 → 0x0AD4CA | `stm1`；0x0AD43A `ldi R8=0x41A56`；**0x0AD442 `borl #0xC R8`**（mask 0xC，置 bit2/bit3）；0x0AD4CA `ret` | R34 |
| 注册链 | 0x0AD67C / 0x0AD69C / 0x0AD6EA / 0x0AD6FE | R6=0x3F040；R5≠0 且 R4≠0 时 `st [R6],R4`；清槽站 0x0AD6EA/0x0AD6FE | R34 |
| 调用者普查 | — | A/B 段无相对 call 直连 0x0AD430，无 u32 表项指针；仅 0x0AD424 `ldi:20 R4=0xAD430` 后 0x0AD428 `call 0xAD67C` 注册 | R34 |
| R38 动态回放 | step 1,500,002 起 | 注入 vec 0x19（force=1）+ 反事实槽 0x3F040=0x0AD430 下闭合：0x080B78→0x080B94→0x0AD430→0x0AD442 位图写→ret→0x080BA4 reti；RLT50 arms=317/fires=317（诊断激励，非自然时序） | R38 工件 |

## 4. 事实与推断区分

- **模型事实（本轮源码直接读取）**：18 个生产者清单、vec 表达式、默认值、门控环境变量；RLT50 是唯一默认 vec=0x19 的生产者；core 入口与 inject 路径分离。
- **固件静态事实（本轮只读复核 + R34/R37/R38 解码地址）**：向量槽 0xFFF98=0x080B78；A 段无 `0x000AD430` 绝对指针；回调体/注册链地址与指令。
- **推断（未闭环，不作结论）**：0x0050..0x0057 寄存器块与 16 位重载常数（1250/6250/25000/50000，对应 1:5:20:40）在固件使用形态上像一台真实 FR30 重载定时器；但真机时钟源、节拍、中断优先级、中断控制器归属未标定，不能据此把 RLT50 替身等同于真机外设。
- **未取得**：硅级事件源到 vec 0x19 的直接映射；0x0AD430 上层调用者（R4 实参来源）；回调完整业务语义。

## 5. 边界

- 本轮 0 例 QEMU 动态运行；R38 的 317 次 RLT50 到期发生在替身开启 + 诊断激励配方下，不代表真机自然时序。
- 未刷写机身固件；未触碰夹具 `B3000112.bin`、`ctx_*.raw`、`gate_*.log`；未改 C/H、未重建 QEMU、未下载、未 git add/commit/push。
- 环境变量可把 tick/uart/dev5c/ctr5c 等配置化字段改成任意 vec，本轮默认值普查基于源码默认分支；配置化字段在被显式覆盖时理论上也能请求 vec 0x19，但源码默认路径下不存在该用法。

## 6. 遗留项

1. 硅级物理外设身份（真实 FR30 定时器/事件源到 vec 0x19 的映射）未闭环；需真机手册或外设时序证据补证。
2. RLT50 重载常数 1250/6250/25000/50000 对应的真机时钟节拍、中断优先级未标定。
3. 0x0AD430 回调完整业务语义与上层 R4 实参来源未追到。
4. R38 后续重复派发落到 0x0AD4F4 / 0x000ACAFE 等槽值，其注册/改写来源未逐条追踪。

## 7. 复现与清理

- 复现：`cd <repo> && PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r39_vec19_source.py`；末行输出计数与 JSON 路径，退出码 0。
- 临时目录 `/home/poohfch/d300work/r39_vec19_source` 由探针收尾 `shutil.rmtree` 删除；`/tmp` 无本轮临时脚本；探针 `.pyc` / `__pycache__` 已清（`PYTHONDONTWRITEBYTECODE=1`）。
- 保留：夹具 `data/B3000112.bin`、`ctx_*.raw`、`gate_*.log` 及既有 r31–r38 工件目录；未触碰上述文件；无残留 `qemu-system-fr` 进程；未改 KNOWN_ISSUES.md / README / 既有报告。
