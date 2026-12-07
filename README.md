# Nikon D300 固件模拟器 · QEMU `fr-softmmu` 版

> **本仓库已全面迁移到 QEMU**：唯一维护的运行时是 QEMU 8.2+ 的 `fr-softmmu`
> 目标，产物是 `qemu-system-fr`，支持 Nikon D300 的 A/B 两段大端序固件
> （`-M d300-a` / `-M d300-b`）。
> 早期纯 Python 实现 `emu/frbox` 不再作为模拟器推荐，只保留为**只读 Oracle**
> ——用它的输出来生成黄金快照，给 QEMU 版出题。

---

## 1. 项目定位

| 项 | 内容 |
|---|---|
| 目标架构 | FR30/FR60（Fujitsu FR 系列），**大端序**，16/32/48 位变长指令 |
| 运行时 | QEMU 8.2.x + `--target-list=fr-softmmu`，产物 `qemu-system-fr` |
| 机器模型 | `d300-a`（IO 协处理器，512KB+2 固件）、`d300-b`（主控，7MB 固件） |
| 语义来源 | GNU binutils 的 `fr30.cpu`（CGEN 描述）+ 本项目对 `fr_emu` 的逐条核对 |
| 解码表 | **自动生成**：`tools/gen_decodetree.py` 把 `fr30.cpu` 变成三棵 decodetree（16/32/48），无手写编码表 |
| 现状 | 阶段 1 完成并在真实 QEMU 上编译启动通过；阶段 2 语义实现进行中（见 §5、§7） |

三条硬性约定（2026-12-06 起生效）：

1. **QEMU 是唯一运行时**。`frbox` 能跑通不算交付，`qemu-system-fr` 跑到同一 PC
   **且 35 个字段逐位相同**才算。
2. **黄金数据由 Oracle 出**。`emu/frbox` 只负责生成 `qemu-fr/tests/golden/*.json`，
   不参与对外功能。
3. **不改 QEMU 核心**。所有改动集中在 `qemu-fr/target/fr/`、`qemu-fr/hw/fr/`、
   `qemu-fr/configs/`，通过安装脚本幂等注入 QEMU 源码树。

---

## 2. 目录结构

```
D300-emulator-analysis/
├── qemu-fr/                     ← 核心：QEMU fr-softmmu 目标（唯一运行时）
│   ├── target/fr/               CPU/翻译/helper：cpu.h, cpu.c, translate.c,
│   │                            helper.c, fr_ops.h, insns-impl.c,
│   │                            implemented.txt, insns{16,32,48}.decode …
│   ├── hw/fr/                   板级模型：nikon_d300.c（内存映射、固件装载、
│   │                            时钟/PLL 寄存器组）、meson.build、Kconfig
│   ├── configs/
│   │   ├── targets/fr-softmmu.mak
│   │   └── devices/fr-softmmu/default.mak
│   ├── tools/                   生成器与验收工装（见 §6）
│   ├── tests/
│   │   ├── golden/              ★ 黄金快照（Oracle 产出，验收基准）
│   │   │   ├── d300-a.000fe50c.json   A 段 43,445 步 @ 0x000FE50C
│   │   │   └── d300-b.000407d8.json   B 段 191,519 步 @ 0x000407D8
│   │   └── actual/              QEMU 导出的快照与日志（.gitignore，不入库）
│   └── README.md                阶段 1/2 的详细工程说明（编译错误根因、坑位清单）
│
├── emu/                         ← 历史原型 / 只读 Oracle（不推荐作为模拟器）
│   ├── fr30.cpu, fr30-opc.c     CGEN 描述（GPLv3，来自 binutils，原样引入）
│   ├── fr_emu.py                参考语义实现（Oracle 本体）
│   ├── frbox/                   机器模型/设备/总线（生成黄金快照用）
│   └── README.md                用途与边界说明
│
├── data/                        固件镜像（A3000111.bin / B3000111.bin，不入库）
├── docs/                        分析文档
├── KNOWN_ISSUES.md              已知问题清单
└── README.md                    本文件
```

职责边界一句话：**`qemu-fr/` 是产品，`emu/` 是量具，`tests/golden/` 是刻度。**

---

## 3. 快速开始（WSL2 / Linux）

依赖与构建都在 Linux 侧完成（WSL2 的 ext4 上编译，别放在 `/mnt/d`）：

```bash
# 依赖（只需一次）
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

cd qemu-fr

# 装目标 + configure + ninja（--clone 会在 ~/qemu 缺失时浅克隆 v8.2.0）
bash tools/wsl_build.sh --clone

# 烟雾测试：跑 A 段，确认取指→长度表→48 位窗口→trans 派发四段链路
bash tools/wsl_smoke.sh
```

**阶段 1 的预期输出**（`PASS` 判据）：

```
D300: 固件 A3000111.bin 已装载到 0x00080000（524290 字节，直接写入 RAM 区）
FR: ldi:32（48 位）尚未实现 @0x000fc000
```

A 段复位入口是 `0x000FC000`，第一条指令是 48 位 `ldi:32 R15,0x0004616C`；
能打出这行，说明取指、宽度表、48 位解码窗口、`trans_*` 派发全部接通。
阶段 2 把语义补齐后这行会消失。

手工等价步骤、以及首次实编译踩到的 9 类问题（Kconfig 符号、`cpu_get_tb_cpu_state`、
`memory_region_init_ram` 的 owner 断言、`rom_reset` 时序等）见
[`qemu-fr/README.md`](qemu-fr/README.md)。

> 从 Windows 侧调用 `wsl.exe` 时，Git Bash 会改写以 `/` 开头的参数，
> 需先 `export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1`。

---

## 4. 两台机器

| | `d300-a` | `d300-b` |
|---|---|---|
| 定位 | IO 协处理器 | 主控 |
| 固件 | `A3000111.bin`，524,290 字节 | `B3000111.bin` |
| ROM | `0x00080000` 起 512KB+2 | `0x00040000` 起 7MB |
| RAM | `0x00001000–0x0007FFFF` | `0x00001000–0x0003FFFF` |
| 额外窗口 | — | `0x68000000` 内核对象区、`0x9F800000` 任务用户栈区 |
| TBR / SSP | `0x000FFC00` / `0x0007F000` | `0x000EFC00` / `0x0003F000` |
| 复位入口 | `0x000FC000` | `0x00040000` |
| 黄金基准 | 43,445 步 → `0x000FE50C` | 191,519 步 → `0x000407D8` |

---

## 5. 移植阶段与验收标准

| 阶段 | 内容 | 验收判据 | 状态 |
|---|---|---|---|
| **1** 骨架 | `fr-softmmu` 目标、`cpu.h` 寄存器模型（R0–R15/PC/PS/TBR/RP/SSP/USP/MDH/MDL）、三棵 decodetree 自动生成、`-M d300-a/b` 内存映射、`-Werror` 编译 | `qemu-system-fr` 编译零警告；A 段停在 `ldi:32 @0x000FC000` | **已完成**（2026-12-06 实机验证） |
| **2** 语义 | 执行机制（延迟槽、CCR、换栈、EIT）+ A/B 两段动态并集 **59 条助记符**；实际已扩到全部 168 条编码 | 用 `tools/parity_diff.py` 对齐黄金快照的 **35 个字段**：A 段 **43,445 步 @ `0x000FE50C`**、B 段 **191,519 步 @ `0x000407D8`**，差异为 0 | **已完成**（2026-12-06）：两段均 35/35、步数精确一致 |
| **3** 外设 | ROM 只读 ✅、**中断注入 ✅**、ICU/优先级编码器、定时器、串口、直接页寄存器、双核联调 | 中断路径可复现、B 段调度器起任务、A/B 协同跑通；同时 `parity_checkpoints.sh` 保持 13/13 | **进行中**：中断注入 12/12 用例 35/35（调度器被叫醒并切任务）；外设窗口仍未建模 |
| **4** 屏显 | QEMU 窗口出画面：`d300-ui` 结构化重建（描述符表 + 文案池 + **帮助表**）、键盘翻阅六段菜单、`tools/parity_ui.sh` 文本对齐 Oracle、`tools/ui_shots.sh` 像素级闸门 | 六段菜单词条与 Oracle 逐条相同；帮助正文取自固件帮助表；画面尺寸/内容/非纯色可断言；真像素需 EXPEED 协议 | **L1 完成 + 完整显示**：6/6 菜单（17/23/24/15/24/24 条）0 差异；标题栏、滚动、滚动条、翻页键、浮层压暗、**六个页签各不同图标**、**`H` 打开固件帮助浮层**（79 条链接，无匹配时如实说明），见 [qemu-fr/README §9.5/§9.7](qemu-fr/README.md) |

阶段 2 的判据是可执行的，不是描述性的：

```bash
cd qemu-fr
bash tools/parity_run.sh          # A + B 两段，自动跑 QEMU 并逐字段 diff
```

---

## 6. 工具清单（`qemu-fr/tools/`）

| 工具 | 作用 |
|---|---|
| `gen_decodetree.py` | `fr30.cpu` → `insns{16,32,48}.decode`，含三重验证（对 `fr30-opc.c`、65,536 半字扫描、重新解析比对） |
| `install_into_qemu.py` | 幂等注入 QEMU 源码树，五处注册 + `QEMU_ARCH_FR` |
| `check_phase1.py` | 静态自检，不需要 QEMU 树；挡住 9 类历史编译/启动错误 |
| `wsl_build.sh` | 一条命令：环境检查 → 注入 → `configure --target-list=fr-softmmu` → `ninja`（默认保留 `-Werror`） |
| `wsl_smoke.sh` | 跑 `-M d300-a`，断言日志出现 `尚未实现 @0x000fc000` |
| `wsl_probe.sh` | 环境体检（编译器、glib/pixman、磁盘、GitHub 连通性） |
| `parity_baseline.py` | **Oracle 侧**：`frbox` 跑固定断点，产出 `tests/golden/*.json` |
| `parity_diff.py` | 35 个字段逐字段比对，缺字段直接判失败 |
| `parity_run.sh` | QEMU 侧验收台：读黄金 `stop_pc` → `dump-at` 导出快照 → diff |
| `parity_pcs.py` / `parity_steps.py` | 按 PC / 按步数取检查点（用于二分定位分歧） |
| `parity_stepcmp.sh` / `parity_bisect*.sh` | 逐点比对，找第一处不一致 |
| `parity_checkpoints.py` / `parity_checkpoints.sh` | 多点回归闸门：13 个 (机器, 步数) 检查点（含 idle 自旋后的 300k），判"是不是一路都对" |
| `parity_ui.sh` / `parity_ui.py` | 屏显文本验收：**六个菜单**（17/23/24/15/24/24 条）与 Oracle 逐条比 |
| `ui_shots.sh` | **画面闸门**：五个界面状态（含帮助浮层）各导 640x480 PPM，断言尺寸、颜色数、非主色占比 |
| `gen_help.py` | 从固件三张指针表（`0x3A6478`/`0x3A6564`/`0x3A6894`）抽标签与帮助正文，生成 `hw/fr/d300_help.h` |
| `run-ui.sh` | 起模拟器并开画面：有 gtk/sdl 直接开窗，否则退回 `-vnc :1` |
| `d300_view.py` | **自带 VNC 客户端**（RFB 3.8 + Raw）：Windows 侧看画面、转发方向键 |
| `parity_boot.sh` | **boot stub 验收**：复位 → 桩 → 固件 链完整、除 steps 外 34/34 字段一致、步数 +4 可解释 |
| `parity_audit.sh` | **建模缺口审计**：未映射读必须为 0（读会静默返回 0）、未实现指令必须为 0；未映射写只统计 |
| `trace_stats.py` | 按 64KB 区聚合 trace、列热点 PC、统计指定 PC 命中数 |
| `trace_window.py` | trace 窗口：打印某个 PC 前后 N 条执行序列；或列某区域的热点 PC |
| `sweep_vectors.sh` | **实测向量→处理器映射**：逐个注入中断、读“受理中断 … -> 0x…”日志（并发跑，约 2 分钟） |
| `tasks_dump.py` | 导出固件任务表（`0x54BFC` 表头 / `0x54C00` 起 29 条），可配 trace 统计每个任务的启动次数 |
| `irq_baseline.py` / `parity_irq.sh` | 中断注入验收：12 个 (机器, 向量, 级别, 偏移) 用例，含"被 ILM 挡掉"的负例 |
| `gen_font.py` | 生成屏显用的 7×12 ASCII 点阵（`hw/fr/font7x12.h`） |

调试开关（都是 CPU property，不改 QEMU 核心）：

```bash
-global fr-cpu.dump-at=0x000fe50c           # 执行到该 PC 时导出 35 字段后退出
-global fr-cpu.dump-at-step=20000           # 按「已执行指令数」停机（循环里按 PC 比不可靠）
-global fr-cpu.trace-insn=2000              # 逐指令 "step pc" 轨迹
-global fr-cpu.trace-file=/tmp/trace.txt
```

---

## 7. 当前实测状态（不虚报）

构建（2026-12-06，WSL2）：

| 项目 | 值 |
|---|---|
| 发行版 / 编译器 | Debian 13 trixie / gcc 14.2.0 |
| QEMU | v8.2.0，`--target-list=fr-softmmu --disable-docs` |
| 结果 | `-Werror` 全绿，`qemu-system-fr` 生成 |

运行验收（`bash tools/parity_run.sh`）：

```
== d300-a ==   steps = 43445    35/35 字段一致，差异 0
== d300-b ==   steps = 191519   35/35 字段一致，差异 0
全部用例 35/35 一致。
```

即：两台机器都跑满黄金步数、命中目标 PC，`pc`、`r0–r15`、PS 的 10 位、
6 个专用寄存器逐位相同。判定不靠"看起来对"，靠 `parity_diff.py` 的 35 个字段。

沿途还有 13 个检查点（`bash tools/parity_checkpoints.sh`），当前 **13/13 全等**，
用来挡住"终点碰巧对上、中间路径已经跑偏"的情况；其中两个点落在固件的 idle
自旋里（A `0x000FE510`、B `0x000407DC`），确认跑到停机之后两边仍同步。

建模缺口审计（`bash tools/parity_audit.sh`）：

```
== d300-a ==  未映射读：0    未映射写：0    未实现指令：0
== d300-b ==  未映射读：0    未映射写：92   未实现指令：0
```

判据是"**未映射读必须为 0**"——读未映射区会静默返回 0，是最容易骗过 35 字段
快照的一类错误。未映射写（B 段 92 次，集中在 `0x40000000` 外部总线区和
`0x70000000` 总线控制器）允许存在，因为固件**只写不读**，写进去即丢弃不影响
控制流；这条由同一份报告里的"读=0"来支撑，不是拍脑袋放过。

---

## 8. 真机 PTP 探测：Bootloader 读不出来（2026-12-06 实测）

`emu/probe/` 下的工具在真实 D300（V1.10 / SN 7019004）上跑完了全量探测，
完整报告见 [`results/ptp_probe_report.md`](results/ptp_probe_report.md)：

- 本机是 **PTP 1.0（PIMA 15740:2000）编号**：`GetDeviceInfo` 在 `0x1001`，
  `0x1000` 是保留码（对它一律 stall）。这与固件分发表 `0x1CA028` 正好从
  `0x1001` 起完全一致，静态与动态互相印证；
- 真机自报 **44 条命令 / 13 个事件 / 21 个属性**，已全部枚举；
- 静态扫描找到的 `0x1CADB0`（`0x90E8–0x90F8`，16 条）**不是活表**：
  16 条全部 stall，且一条都不在能力表里 —— 上一轮的推测被推翻；
- 全空间扫描（`0x9000–0x91FF`、`0x9200–0x9206`、`0x9801–0x9805`）
  **没有找到任何"地址 + 长度 → 定长数据"的读内存命令**。判定标准是返回内容
  必须逐字节等于本地镜像同偏移字节，`rc=OK` 和"长度对"都不算证据。

所以 `0x00000000–0x0003FFFF` 这段 Bootloader 无法通过 PTP 获取：它既不是
卡上对象（卡里只有 38 张 NEF），也不在官方固件文件里（`B3000111.bin` 只覆盖
`0x40000–0x73FFFF`）。

### 8.1 后续：追了权限门，结论是"门不是卡点"

完整报告见 [`qemu-fr/docs/gate-and-boot-stub.md`](qemu-fr/docs/gate-and-boot-stub.md)。

在 QEMU 里新增了字节级写入监视器（`D300_WATCH=地址`），把 `0x9F59EE68`
盯了整整 191,519 步，结果是：

- **只有固件自己的 BSS 清零写过它**（`0x4036E` 的 `memset(0x9F58C470, 0, 0x23368)`），
  写进去的值恒为 0，读完 191,519 步**连读都没有**；
- 静态侧 161 处引用里，严格读 7 处、**直接写 0 处** —— 静态数据流也追不到写者；
- 但真机对 `0x90E8` 回的是 **stall** 而不是 `0x200F`，而固件里
  `0x16431A → 0x17D06C → 0x1CADB0` 这条厂商路由是**完整的**。

唯一与 500 多个探测码 100% 吻合的解释：**传输层按 `GetDeviceInfo` 宣告的
44 条操作码做过滤，不在表里就 stall**。所以把门置 1 并不能解锁 `0x90E8` ——
命令根本进不到分发器。

进一步复查（`emu/probe/verify_deviceinfo.py`）把这条也钉死了：DeviceInfo 的
构造函数 `0x16BC7E` **写死**遍历三张表（`0x1CA028` 19 条 + `0x1C9F78` 21 条 +
`0x1C9F50` 4 条 = 44 条），复现结果与真机**逐条同序完全一致**；而 `0x1CADB0`
那 16 条**一条都没被宣告**。也就是说这不是"开关没拨"，是**结构上不可能** ——
USB-PTP 这一侧没有服务模式可进。

顺带补上了 QEMU 漏建的 `0x9F580000` 2.5MB SDRAM，并加了 boot stub
（`D300_BOOT_STUB=1`，替身不是原始字节），用 `tools/parity_boot.sh` 证明
"复位 → 桩 → 固件"这条链除 steps 外 34/34 字段一致。

---

## 9. 历史原型：`emu/`（只读 Oracle）

- `emu/fr_emu.py` + `emu/frbox/` 是最初的纯 Python 模拟器，能跑通 A/B 两段，
  也是本项目所有固件行为的**事实来源**；
- 现在它只做两件事：给 `gen_decodetree.py` 提供 `fr30.cpu`/`fr30-opc.c`，
  给 `parity_baseline.py` 产出黄金快照；
- **不要**再以它为主入口；其命令行保留只是为了复现历史结论。
- `fr30.cpu`、`fr30-opc.c` 来自 GNU binutils，GPLv3，原样引入未修改，
  详见 [`emu/NOTICE.md`](emu/NOTICE.md)。

---

## 10. 固件与合规

- `data/A3000111.bin`、`data/B3000111.bin` 是尼康公司的固件镜像，
  **不属于本项目**，不在仓库内分发；本地分析请自行从自有设备提取。
- 本仓库代码用于互操作研究与固件分析；引用/再分发前请阅读 `emu/NOTICE.md`
  与 `docs/` 下的合规说明。

---

## 11. 延伸阅读

| 文档 | 内容 |
|---|---|
| [`qemu-fr/README.md`](qemu-fr/README.md) | 阶段 1/2 工程细节：9 类编译错误的根因与修法、延迟槽实现、时钟设备口径、验收台用法 |
| [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) | 已知问题与开放项（含语义层面待真机核对的条目） |
| [`BUILD.md`](BUILD.md) | 早期 Python 线的构建与运行（历史存档） |
| `docs/` | 固件逆向分析与协议笔记 |
| [`results/ptp_probe_report.md`](results/ptp_probe_report.md) | 真机 PTP 探测报告：能力表全量枚举、0x1CADB0 表证伪、Bootloader 不可读的结论与替代路径 |
