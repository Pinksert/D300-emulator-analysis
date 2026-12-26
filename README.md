# Nikon D300 固件模拟器 · QEMU `fr-softmmu`

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/中文-当前文档-red?style=for-the-badge" alt="中文"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/English-README-blue?style=for-the-badge" alt="English"></a>
</p>

> **唯一运行时为 QEMU 8.2+ `fr-softmmu`（`qemu-system-fr`）**，支持 Nikon D300 A/B 两段大端序固件（`-M d300-a` / `-M d300-b`）。早期纯 Python 实现 `emu/frbox` 仅保留为**只读 Oracle**，用于生成黄金快照与校验基准。

| 维度 | 现状（2026-12-27，Round 55） |
| --- | --- |
| 指令与语义 | 168/168 编码覆盖；A/B 黄金快照 **35/35 逐位一致**；检查点 **13/13**；逐条 PC 序列零差异 |
| 固件升级链路 | 无 ROM 替身整链跑通（`0x17AC50` → 记录区落盘 → 主升级 → 改写镜像），故障/掉电/负路径/时序 profile 均有回归 |
| 屏显与操作 | 180 个真实固件上下文 640×480 8bpp 屏幕；Web 控制台 + live-cmd 菜单映射（71 状态 / 768 绑定）；[屏幕画廊](results/analysis/ui_gallery.html) |
| 双机 IPC 与协议 | A↔B 确认为 **1 字节全双工 SPI 移位寄存器**；`cmd 0x02` 双固件自然通过（零合成字节，`D300_A_UART3_TX_ANY_RX=1`）；已作为 `--spi-duplex` 合入 `d300_ab_bridge.py` 并持续供时钟，B 侧 TX poll/响应与 A 侧长度门/校验门均动态闭环 |
| 全量验收 | `qemu-fr/tools/gate_all.sh` **71 维中 71 通过，0 SKIP，0 失败**（`SPEC=37 PARITY=8 BASELINE=5 STUB=21`）；`audit_assertions.py` 审计 **224 个工具/探针 0 FAIL / 75 条既有 WARN** |

## 目录

1. [项目定位与硬约定](#项目定位与硬约定)
2. [当前状态](#当前状态)
3. [快速开始](#快速开始)
4. [机器模型与目录结构](#机器模型与目录结构)
5. [移植阶段与实测状态](#移植阶段与实测状态)
6. [自然启动与常用调试属性](#自然启动与常用调试属性)
7. [关键逆向结论](#关键逆向结论)
8. [文档索引](#文档索引)
9. [合规与延伸阅读](#合规与延伸阅读)

## 项目定位与硬约定

| 项 | 内容 |
| --- | --- |
| 目标架构 | Fujitsu FR30/FR60，**大端序**，16 / 32 / 48 位变长指令 |
| 运行时 | QEMU 8.2.x + `--target-list=fr-softmmu`（产物 `qemu-system-fr`） |
| 机器模型 | `d300-a`（IO 协处理器，512KB+2）、`d300-b`（主控，7MB 固件；`D300_FLASH=1` 时整颗 8MB flash 可写模型） |
| 解码与语义 | `tools/gen_decodetree.py` 将 GNU binutils `fr30.cpu` 自动转为 16/32/48 三棵 decodetree；逐条对齐 Oracle `fr_emu` |
| 工程边界 | **`qemu-fr/` 是产品，`emu/` 是量具，`tests/golden/` 是刻度**（不改 QEMU 核心代码，通过脚本幂等注入） |

三条硬性约定（2026-12-06 起生效）：

1. **QEMU 是唯一运行时**：必须由 `qemu-system-fr` 跑到同一 PC 且 **35 个字段逐位一致**才算通过。
2. **黄金数据由 Oracle 产出**：`emu/frbox` 只生成 `qemu-fr/tests/golden/*.json`，不参与对外功能。
3. **不侵入 QEMU 核心**：全部改动集中在 `qemu-fr/target/fr/`、`qemu-fr/hw/fr/`、`qemu-fr/configs/`。

> **证据边界（避免把“一致”当“正确”）**：Oracle 与 QEMU 并非在所有细节上独立——历史上若干次把两侧一起修到同一手册口径（如 5 处指令语义），个别设备细节也以 Oracle 对齐 QEMU（`PrioEncoder` 的复位值/逐字节实时编码、`dev_serial` 的 SSR 复位 0x00；见 `qemu-fr/docs/device-acceptance.md` §5.5 与 `disp_regs_diff.py` 的 `*` 标记）。这些点的 `35/35` 或差分全绿只能说明“两侧一致”（共模契约），不能当独立规格证据；独立证据以手册定向测试（`oracle_sem_test.py` 等）与带反向对照的器件 gate 为准。黄金快照是回归刻度，不是规格证明；`D300_TIMER_TICK`、`D300_TICK_INJECT`、`evtat-set` 等是仿真测试桩。所有新探针通过恒真审计（`audit_assertions.py`）：观测记录列为 INFO，硬断言须有独立判据；`gate_all.sh` 按 `SPEC/PARITY/BASELINE/STUB` 分层计数。

## 当前状态

**最新提交**：Round 50（2026-12-26）——全双工 1 字节 SPI 移位寄存器对齐与双固件 `cmd 0x02` 自然通过：`qemu-fr/hw/fr/nikon_d300.c` 新增默认关闭开关 `D300_A_UART3_TX_ANY_RX=1`（已增量重编），新增 `probe_r50_spi_duplex.py`（43 PASS / 0 FAIL / 3 INFO），报告 [`r50_spi_duplex.md`](results/analysis/r50_spi_duplex.md)。彻底闭合 R48/R49 三项遗留：A↔B 为 **1 字节全双工 SPI 移位寄存器**，`cmd_b + (~cmd_b & 0xFF) == 0xFF` 为协议设计而非固件缺陷；`spi_duplex_ff` 与 `spi_duplex_pure`（零合成字节）均命中 A 侧校验门 `0x0AD316`，通过后零 `0x02` 重试、B 进入 `st=0x07`；负对照 `neg_no_any_rx` 证实不开该开关时 `0x0AD316` 0 命中。验证：`audit_assertions.py` 221 探针 0 FAIL / 75 既有 WARN；`gate_all.sh` **71/71 全绿**（`gate_r50.log`）。

**Round 53（2026-12-26）**：纠正「本机无 QEMU/编译链」误判（实为漏查 WSL Debian——含 gcc 14/ninja/glib 与 2026-12-26 21:50 构建的 `~/qemu/build-fr/qemu-system-fr`，`D300_A_UART3_TX_ANY_RX` 开关齐备、源码与仓库一致）；真实双机 QEMU 复跑 R50 探针 **43 PASS / 0 FAIL / 3 INFO**，并实跑 `--spi-duplex` 暴露后修复 `SpiDuplexBridge` 两处时序 bug（`serve_u3` spi 阶段未记录 `sr.xfers`、`serve_ctr` 第 8 字节就地切 phase 未转发给 A），两种 B 固件均 `b_count=56 xfers=25 cmd02_windows=2`、MISO `01 00×9 FE` → PASS，闭环 R51/R52 动态遗留。报告 [`r53_spi_duplex_live.md`](results/analysis/r53_spi_duplex_live.md)。此前 R52 纯静态闭环 `0x12E6F8` 调用方与队列状态机（`probe_r52_ipc_queue.py` 24/24 PASS）。三轮均未改 C/H、`gate_all.sh` 71/71 全绿。

**Round 54（2026-12-26）**：真实 QEMU 无侵入字节流取证把 `cmd 0x03+` 断点定位到 A 侧（`probe_r54_spi_clock.py` 12/12 PASS，报告 [`r54_spi_clock_advance.md`](results/analysis/r54_spi_clock_advance.md)）——被动模式延长到 30s 仍只发 2 次完整 `cmd 0x02` 帧后停拍，B 侧持续发字节、A 定时器正常；`D300_WATCH` 覆盖 SDRAM 破坏双机时序不可用于本场景；给 `SpiDuplexBridge` 增默认关的 `watch_a`/`watch_b`/`spi_clock_ms`（首个 cmd02 后主动补拍借 `TX_ANY_RX` 打破停拍，但 A 仍以 `0x02` 重发、无 `0x03`，确认触发不在 SPI 线本身）。默认 `--spi-duplex` 行为零改动、`gate_all.sh` 71/71 全绿。

**Round 55（2026-12-27）**：静态闭环 A 侧命令号状态机（`0x41A5C` 位图选命令 / `0x41A5D` RX 首字节 / `0x41A5E` 当前 TX 命令 / 命令表 `0x0E6908` / TX DMA `0x0AD658`），并改用 QEMU 自带 `reglog-on-pc=0x0ACF0C` **无侵入寄存器采样**（替代 R54 会破坏时序的 `D300_WATCH`）在真实双机上直接观测组帧命令号；主动补拍打破停拍后 `[0x41A5E]` 稳定卡在 2（与 MOSI 恒 `0x02`、无 `0x03` 一一对应），串起 R49 长度门/校验门重试因果，闭环 R54 遗留第 1 项——`cmd 0x02` 重发是「应答未获长度门验收 → RLT50 重试」的确定性结果而非时钟供给不足。新增 `probe_r55_a_cmd_schedule.py`（**28 PASS / 0 FAIL**），报告 [`r55_a_cmd_schedule.md`](results/analysis/r55_a_cmd_schedule.md)。未改 C/H、`gate_all.sh` 71/71 全绿。

未决问题与下一轮候选以 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md)（含 Round 55 补充记录）为准；当前主线已从「定位双机 IPC 断点」推进到「真实 QEMU 动态复核协议闭环后的固件行为」（`[0x41848]` 末字节累加致长度门失配的根因、A 侧 `0xFF`/B 侧 `0xFE` 校验约定、`cmd 0x07` 的 `r4=7` 来源、A 侧 Task8/B 侧 tid8 自然触发链）。**Round 2–55 完整逐轮进展见 [`docs/progress-log.md`](docs/progress-log.md)**。

## 快速开始

### 1. 构建（WSL2 / Linux，建议在 ext4 文件系统上编译）

```bash
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

cd qemu-fr
bash tools/wsl_build.sh --clone   # ~/qemu 缺失时浅克隆 v8.2.0，注入目标并 ninja -Werror 构建
bash tools/wsl_smoke.sh           # A 段烟雾测试
```

> 从 Windows Git Bash 调用 `wsl.exe` 时，需先执行 `export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1`。编译踩坑与等价手动步骤见 [qemu-fr/README.md](qemu-fr/README.md)。

### 2. 启动可操作 Web 界面

**Windows 一键启动**：双击根目录 [start-d300.bat](start-d300.bat)（自动在 WSL 后台启动 `d300-b` VNC + live-cmd 会话，并在浏览器打开 `http://127.0.0.1:8765/`）；`start-d300.bat 2` 换显示号 2，`start-d300.bat stop` 停止会话。

**手动启动（双终端）**：

```bash
# 终端 1（WSL）：真实固件 + VNC + live-cmd 操作通道
bash qemu-fr/tools/run-ui.sh --op --n 1
# 终端 2（Windows 或 WSL；浏览器模式不依赖 Pillow）
python qemu-fr/tools/d300_view.py --op --port 5901
# 浏览器打开 http://127.0.0.1:8765/
```

- **真实菜单操作**：`playlist` 按 `MENU` → 相机菜单根屏 → `↑/↓` 选菜单、`OK`/`▶` 进入、`BACK`/`◀`/`MENU` 退出。映射规则在 `qemu-fr/tools/op_keymap.json`（71 状态 / 768 绑定），经 `fr-cpu.live-cmd-file` 原子注入；对照说明书 PDF p.24–28 见 [`results/analysis/menu_pdf_check.md`](results/analysis/menu_pdf_check.md)。
- **机制说明（避免误解）**：按键由 `SCREEN` 伪命令切换固件真实菜单上下文并触发固件重绘，**不是**向固件注入物理按键事件；画面是固件绘制函数生成的像素，不是重建图。
- **相机与镜头模拟 HUD**：点工具栏「相机 HUD」、按 `Tab` 或访问 `?hud=1`，叠加 30 键相机/镜头模拟面板（曝光三要素、EV100、白平衡、AF、闪光、Live View、4 款镜头预设等）；关闭后固件画面逐像素不变。

### 3. 运行验收

```bash
cd qemu-fr
bash tools/parity_run.sh            # A/B 黄金快照 35/35 逐位比对
bash tools/parity_checkpoints.sh    # 沿途 13 个检查点回归
bash tools/parity_mnem.sh           # 指令分布验收（A 45/45, B 55/55）
bash tools/parity_audit.sh          # 未映射读 / 未实现指令审计
bash tools/gate_all.sh              # 71 维全量验收；任一行 rc!=0 或输出 FAIL 时最后退出非 0
python3 tools/audit_assertions.py tools  # 探针恒真断言静态审计
```

## 机器模型与目录结构

| 项目 | `d300-a` | `d300-b` |
| --- | --- | --- |
| 角色 | IO 协处理器 | 主控 |
| 固件 | `A3000111.bin`（524,290 字节） | `B3000111.bin`（7MB；仓库另含 1.12B 修改版 `B3000112.bin`） |
| ROM | `0x00080000` 起 512KB+2 | `0x00040000` 起 7MB（`D300_FLASH=1` 时同芯片 8MB 可写模型，含上 1MB 记录区 `0x740000..0x840000`） |
| RAM | `0x00001000–0x0007FFFF` | `0x00001000–0x0003FFFF` |
| 额外窗口 | — | `0x68000000` 内核对象区、`0x9F800000` 任务栈区、`0x9F580000` 2.5MB SDRAM |
| TBR / SSP | `0x000FFC00` / `0x0007F000` | `0x000EFC00` / `0x0003F000` |
| 复位入口 | `0x000FC000` | `0x00040000` |
| 黄金基准 | 43,445 步 @ `0x000FE50C` | 191,519 步 @ `0x000407D8` |

```text
D300-emulator-analysis/
├── qemu-fr/                 # 核心：QEMU fr-softmmu 目标（唯一运行时）
│   ├── target/fr/           # CPU / TCG 翻译 / helper / 自动生成 decodetree
│   ├── hw/fr/               # nikon_d300.c 与外设模型（ui/cam/lcd/expeed/ser50/dual60/disp 等）
│   ├── configs/             # targets 与 devices 配置
│   ├── tools/               # 构建、差分、探针、UI 与 Web 控制台脚本（清单见 docs/tools-inventory.md）
│   ├── tests/golden/        # Oracle 产出的黄金快照（d300-a / d300-b）
│   └── docs/                # 工程与逆向专题文档（含 device-env-vars.md / tools-inventory.md）
├── emu/                     # 历史原型 / 只读 Oracle（fr30.cpu, fr_emu.py, frbox/）
├── data/                    # 固件镜像与资料（firmware-archive/ 收藏 D300 v1.02–v1.11 全版本固件）
├── docs/                    # 阶段文档、升级链归档与 Round 2–50 进展日志（progress-log.md）
├── results/                 # 213 篇专题报告、屏幕画廊与探测产物（analysis/、ptp/、realos/ 等）
├── start-d300.bat           # Windows 一键启动脚本
├── KNOWN_ISSUES.md          # 已知问题清单
└── BUILD.md                 # 当前构建入口 + 早期 Python 线历史说明
```

## 移植阶段与实测状态

| 阶段 | 内容 | 状态 |
| --- | --- | --- |
| **1 骨架** | `fr-softmmu` 目标、寄存器模型、三棵 decodetree、`-M d300-a/b` 映射、`-Werror` 编译 | **已完成**（Debian 13 / gcc 14.2.0 / QEMU 8.2.0 零警告） |
| **2 语义** | 延迟槽、CCR、换栈、EIT 及全部 168 条编码 | **已完成**：A 段 43,445 步、B 段 191,519 步 **35/35 逐位一致**；检查点 **13/13**；指令分布 A **45/45**、B **55/55**；逐条 PC 序列零差异；覆盖总账 **168/168（100.0%）** |
| **3 外设** | ROM 只读、中断注入、调度器、串口、dual60、CF/IDE 控制器 + FR30 片上 DMAC、EXPEED 位串行、LCD 寄存器、Flash 模型 | **进行中**：主要链路均有定向回归（中断注入 12/12、CF/IDE+DMAC 52 项、FAT32 挂载 64 项、升级全流程 12 项、Flash 命令/时序 98 项、按键矩阵 84 项等）；`gate_all.sh` **71 维全绿（0 SKIP / 0 失败）** |
| **4 屏显** | `d300-ui` 菜单重建与帮助表 + `vram` 真帧缓冲镜像 + Web 控制台 + 相机 HUD | **已完成**：6/6 菜单文本与 Oracle 0 差异；79 条固件帮助链接；调用 `0x1FB206` 已渲染并验证 **180 个真实上下文** 640×480 8bpp 屏幕；live-cmd 端到端菜单操作与相机 HUD 回归全绿 |

性能参考：关闭 `-d` / `trace-insn` 时，B 段约 **4M 步/秒**（此前文档中的“3–4M 步上限”仅源于日志写盘开销）。

## 自然启动与常用调试属性

### 推荐自然启动组合（`d300-b`，18/29 任务）

```bash
D300_DISPATCH=1 D300_EXPEED_PORTS=1 D300_SER50_IRQ=1 \
D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C \
~/qemu/build-fr/qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.tick-every=10000
```

在 10M 步内可通过 `qemu-fr/tools/probe_natural_boot_18.sh` 验证：`FR-SER50` ch0 接收 `0x2000` 并读回事件字节 `0x6B000034→0x01`、`FR-DUAL60` 双通道初始化且 `+0x100→0x8C`、`FR-DISP` 调度 ≥1100 次（实测 1,133 次）、内核 RAM 中 18 个任务活跃。

### 常用调试属性（不改 QEMU 核心）

```bash
-global fr-cpu.dump-at=0x000fe50c        # 到达指定 PC 时导出 35 字段快照并退出
-global fr-cpu.dump-at-step=20000        # 按已执行指令数停机
-global fr-cpu.trace-insn=2000           # 输出逐指令 "step pc" 轨迹
-global fr-cpu.trace-file=/tmp/trace.txt
-global fr-cpu.call-after-step=200000   # call-on-pc 仅在已执行步数 ≥ N 后才触发
-global fr-cpu.call-seq="0x1A4000:0:0:0:0;0x1A5000:r0:0:0:0"  # 多步串行调用（; 分隔）
```

> **全部外设环境变量（`D300_*`，默认全关保证 35/35 黄金路径不变）**与完整调试属性见 [`qemu-fr/docs/device-env-vars.md`](qemu-fr/docs/device-env-vars.md)（[English](qemu-fr/docs/device-env-vars.en.md)），按 Flash/显示 DMA/CF 卡/串口 EXPEED/按键复位分类；**完整工具清单**见 [`qemu-fr/docs/tools-inventory.md`](qemu-fr/docs/tools-inventory.md)（[English](qemu-fr/docs/tools-inventory.en.md)）。

## 关键逆向结论

### 显示子系统与帧缓冲（`0x40040000` / `0x9F3E2B20`）

- **早期启动阶段不画帧**：10M 步自然启动内（不调用 UI 绘制函数），CPU 不会往 SDRAM 或 `0x9F3E2B20` 写入 640×480 帧缓冲；`0x40020000`（DMA）仅被写入 4 个 0。
- **调用 UI 入口即可渲染真实像素**：经 `0x1FB206` 配合真实上下文 `C`（如 `0x9F5BDD30`、`0x9F5B6ED0` 及扫出的 **180 个上下文**）调用 12M 步后，固件将真实 640×480 8bpp 菜单画面写入 **`0x9F3E2B20`**，`d300-ui` 的 `vram` 模式可直接镜像显示并支持实时操作。
- **显示控制器初始化**：`0x14C07E` 向 `0x40040000` 写入 270 笔 / 266 个地址（`+0x14/+0x16` = 640×480 等）；`d300_lcd.c` 在 `D300_LCD=1` 时记录并回读这些寄存器。位串行通路 `0x70000000`（EXPEED 通道 A/B）与 `0x50000000` 均为命令通道，`reg 0x26` 属心跳查询。
- **避坑**：`reglog` 需配合 `-d unimp -D` 才输出；`d300_watch` 已修复 `valid.max_access_size=4`。详见 [`display-controller.md`](qemu-fr/docs/display-controller.md)。

### CF/IDE 控制器与 FR30 片上 DMAC（`0x60000000` / `0x61000000` + `0x0DC0` / `0x0DE0`）

- **单一 CF 卡槽**：D300 实际只有 **一个** CompactFlash 卡槽（Type I/II），对应 `0x60000000`（`0x4000` B，可挂 `D300_CF_IMG`）；`0x61000000` 是同一控制器第二 MMIO 窗口、D300 未接线，模型恒报空槽（`+0x100` 读回 `0x80`）。槽位控制/状态兼容 `dual60`：`+0x100` 默认 `0x2C`、`+0x103` CF IRQ 状态（**W1C**，bit2 完成 / bit3 CD 变化）、`+0x10A` bit0 IRQ 使能（→ `vec 0x2C`）。
- **ATA taskfile**：Memory 模式 `+0x2000..+0x2007`（DATA/ERR/SECCNT/LBA0-2/DEVHEAD/CMD-STAT）与 `+0x200E`，I/O 模式别名 `+0x0200..+0x0207`；支持 `0xEC` IDENTIFY、`0x20/0x21` READ、`0x30/0x31` WRITE 等，未知命令返回 `ERR|ABRT`。只读模式（`D300_CF_RW=0`）写命令直接 `ERR|ABRT`（状态 `0x51`）。
- **FR30 片上 DMAC**：`0x0DC0`（卡槽）/ `0x0DE0`（无卡第二通道），每通道 `0x20` B：`+0x00` 方向/模式（`0x0123` 读 / `0x0213` 写）、`+0x04` 控制兼启动（bit15 使能，完成后自清）、`+0x08` 外设端口、`+0x0C` SDRAM 地址、`+0x18` 字节数；完成 `+0x02` u16 置 `0x2000`（TC OK），并置 `+0x103` bit5 `0x20` + `vec 0x3C`/`0x3D`。`D300_CF` 默认关闭，不影响 35/35 黄金路径。

### 真机 PTP 探测（Bootloader 边界）

见 [results/ptp/ptp_probe_report.md](results/ptp/ptp_probe_report.md)：设备使用 PTP 1.0（PIMA 15740:2000）编号，自报 **44 条命令 / 13 个事件 / 21 个属性**（与构造函数 `0x16BC7E` 遍历结果逐条同序一致）；静态表 `0x1CADB0`（16 条）不在能力表内、真机传输层直接 stall；全空间未发现读内存命令，因此 `0x00000000–0x0003FFFF` Bootloader 无法通过 USB-PTP 读取。权限门 `0x9F59EE68` 追踪见 [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md)。

## 文档索引

| 位置 | 放什么 | 从哪里开始看 |
| --- | --- | --- |
| [`qemu-fr/docs/`](qemu-fr/docs/README.md) | 工程交接与逆向专题（含 [环境变量全表](qemu-fr/docs/device-env-vars.md)、[工具清单](qemu-fr/docs/tools-inventory.md)、显示控制器、设备验收、RealOS 调度长文） | [`code-review-handover.md`](qemu-fr/docs/code-review-handover.md) §9 逐轮交接 · [`realos-dispatch.md`](qemu-fr/docs/realos-dispatch.md) |
| [`docs/`](docs/README.md) | 阶段文档、升级链归档与 [`progress-log.md`](docs/progress-log.md)（Round 2–50 完整进展日志） | [`cf-fw-update-chain.md`](docs/cf-fw-update-chain.md) |
| [`results/analysis/`](results/analysis/README.md) | **213 篇专题报告** + [屏幕画廊](results/analysis/ui_gallery.html)（180 张真实固件屏，三语）+ `screens/`（243 张 PNG）+ `artifacts/` | [`results/analysis/README.md`](results/analysis/README.md) 主题索引 |
| [`results/`](results/README.md) | 真机 PTP 探测、RealOS 活跃统计、历史 `frbox/` 存档 | [`results/README.md`](results/README.md) |
| 根目录 | [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) 已知问题 · [`BUILD.md`](BUILD.md) 构建入口与历史 · [`data/README.md`](data/README.md) 固件说明 · [`emu/NOTICE.md`](emu/NOTICE.md) 许可证 | — |

## 合规与延伸阅读

- `data/B3000112.bin` 为 **D300 1.12B 修改版固件**（64GB FAT32 修复 v3，SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`），发布与下载见 **[D300 1.12b - 64GB FAT32 patch v3 (B3000112)](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**；说明见 [data/README.md](data/README.md)。
- `data/A3000111.bin`、`data/B3000111.bin` 为尼康公司固件镜像（当前仓库历史中已包含，提交 8cdb101），仅用于兼容性分析；如需对外分发请先移除；`emu/fr30.cpu` 与 `emu/fr30-opc.c` 来自 GNU binutils（GPLv3，见 [emu/NOTICE.md](emu/NOTICE.md)）。`data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与回归研究，不提供分发许可保证，合规性由使用者自行判断。
- 延伸文档：[qemu-fr/README.md](qemu-fr/README.md)（阶段 1/2 工程细节）· [qemu-fr/docs/README.md](qemu-fr/docs/README.md)（工程专题索引）· [display-controller.md](qemu-fr/docs/display-controller.md) · [gate-and-boot-stub.md](qemu-fr/docs/gate-and-boot-stub.md) · [progress-log.md](docs/progress-log.md) · [KNOWN_ISSUES.md](KNOWN_ISSUES.md) · [BUILD.md](BUILD.md)。
