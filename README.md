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
| 现状 | 阶段 1/2 已完成（35/35 逐位一致）；阶段 3 外设进行中；**显示子系统已完成取证**：显示控制器寄存器全表、`0x7000`/`0x5000` 两条位串行通路、以及"固件里不存在帧缓冲"的实测结论（见 §5、§7、§9） |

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
│   │                            设备：d300_ui（屏显重建）、d300_lcd（显示控制器寄存器）、
│   │                            d300_expeed（0x7000 位串行）、d300_ser50、d300_evt、
│   │                            d300_done、d300_dev5c、d300_ctr5c、d300_disp（调度器）、
│   │                            d300_iolog（取证窗口）、d300_watch（写入监视）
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

### 3.1 可操作界面（一键启动 / 两分钟上手）

**Windows 一键启动**：双击项目根目录的 **`start-d300.bat`**（或命令行 `start-d300.bat`）。
它会自动：在 WSL 后台起真实固件的 QEMU（`d300-b`，VNC 5901 + live-cmd 操作通道）→
等 VNC 端口就绪 → 起 Windows 侧 `d300_view.py --op` Web 控制台并打开浏览器
`http://127.0.0.1:8765/`。关闭控制台窗口（Ctrl+C）会自动清理本次启动的 QEMU；
若检测到 VNC 5901 已有会话在跑则直接复用（退出时保留该会话）。

```bat
start-d300.bat          :: 显示号 1 → VNC 5901 / Web 8765
start-d300.bat 2        :: 显示号 2 → VNC 5902 / Web 8766
start-d300.bat stop     :: 停掉由本脚本启动的 QEMU 会话（pid 文件 /tmp/d300_ui_N.pid）
```

前置：WSL 里已按 §3 构建 `~/qemu/build-fr/qemu-system-fr`；Windows PATH 有 Python 3
（浏览器模式不需要 Pillow）。任一步失败窗口会保留并打印日志尾部。自检（隔离用显示号 7）：
`python qemu-fr/tools/launcher_selftest.py` → `results/analysis/launcher_selftest.json`。

手动方式（两终端，WSL + 任意侧 Python）：

```bash
# 终端 1（WSL）：起真实固件 + VNC + live-cmd 运行时操作通道
bash qemu-fr/tools/run-ui.sh --op --n 1

# 终端 2（Windows 或 WSL 均可；浏览器模式不需要 Pillow）
python qemu-fr/tools/d300_view.py --op --port 5901
# 浏览器打开 http://127.0.0.1:8765/
```

界面内容：实时 640×480 固件画面 + 虚拟相机按键（MENU / PLAY / DEL / INFO /
THUMB / BACK + 方向盘与 OK）。当前 keymap 状态下可用的按键会高亮为琥珀色，
未映射按键变暗并提示"不伪造事件"。右上角显示 VNC 尺寸/操作状态；右侧是
操作通道状态、可用键和操作日志（每条命令与状态切换）；工具栏支持刷新状态、
重载 keymap、保存截图、全屏。键盘同样可用（`M`=MENU、`P`=PLAY、`D`=DELETE、
`I`=INFO、`T`=THUMB、方向键、`Enter`=OK、`Esc`=BACK、`PgUp/PgDn` 等）。

**相机与镜头模拟 HUD**：点工具栏 **「相机 HUD」**（或按 `Tab`，或打开
`http://127.0.0.1:8765/?hud=1`）即在当前画面（含 `--op` 的固件帧缓冲镜像）上叠加
相机/镜头模拟面板：曝光模式、快门/光圈/ISO/EV、白平衡/画质/释放模式/测光/AF/闪光/
包围/Live View/VR、镜头型号与焦距、景深（超焦距/近远限）、快门计数与最近事件。
打开后右侧出现 **「相机与镜头模拟 · HUD 按键」** 面板（30 个按键：`M` 模式、`G` 换镜头、
`Space` 快门、`[`/`]` 快门速度、`,`/`.` 光圈、`-`/`=` EV、`I` ISO、`W` WB、`Q` 画质、
`R` 释放、`E` 测光、`A` AF、`F` AF 区、`L` AE/AF-L、`B` 闪光、`N` 包围、`P` LiveView、
`K` 保护、`BS` 删除、`Z` 放大、`S` 半按、`V` 防抖、`;`/`'` 变焦环、`/`/`\` 对焦环、
`Esc` 关 HUD）；键盘同样可用。HUD 按键走后端 `/ui` 原始 QEMU UI 通道（绕过 keymap、
不写 live-cmd），开关/关闭后固件画面逐像素不变。

默认实测链路：`playlist`（播放列表对话框）按 **MENU** → 播放菜单（9 项，干净三列布局：
左列图标/当前值、右列文字）；**↑/↓** 在 9 项间移动高亮（`menu0..menu8`，自动在
第 1 页项 0..7 / 第 2 页项 1..8 之间翻页）；**OK** 打开「再生フォルダー設定」子菜单；
**MENU** 关闭子菜单返回菜单（光标保留）。keymap 可在 `qemu-fr/tools/op_keymap.json`
扩展；每次点击/按键都会原子写入 `fr-cpu.live-cmd-file`，QEMU 在 `0x138CA0`
（仅 UI 等待包装器 RP 范围）注入事件并重绘真实固件画面。

> 播放菜单画面修复（2026-12-17）：固件 boot 上下文 `C=0x9F5B6C30` 自带布局 `0x9F5BFDD8`
> （x=35 紧凑 8 行）+ 可见行 9 项，会把图标与 x=70 标签叠在一起、第 9 项坐标越界叠到第 2 行。
> `op_keymap.json` 每次重绘前改写成正确富菜单元数据（布局 `0x9F5BFDF0`、可见行 8、
> 记录表指针分页 `0x9F5B6C50`/`0x9F5B6C60`），详见 `results/analysis/menu_cleanup.md`。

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
| **2** 语义 | 执行机制（延迟槽、CCR、换栈、EIT）+ A/B 两段动态并集 **59 条助记符**；实际已扩到全部 168 条编码 | 用 `tools/parity_diff.py` 对齐黄金快照的 **35 个字段**：A 段 **43,445 步 @ `0x000FE50C`**、B 段 **191,519 步 @ `0x000407D8`**，差异为 0 | **已完成**（2026-12-06）：两段均 35/35、步数精确一致；**2026-12-15 追加指令分布维度**：A 45/45、B 55/55 助记符逐项一致（`tools/parity_mnem.sh`） |
| **3** 外设 | ROM 只读 ✅、**中断注入 ✅**、ICU/优先级编码器、定时器、串口、直接页寄存器、双核联调 | 中断路径可复现、B 段调度器起任务、A/B 协同跑通；同时 `parity_checkpoints.sh` 保持 13/13 | **进行中**：中断注入 12/12 用例 35/35（调度器被叫醒并切任务）；外设窗口仍未建模 |
| **4** 屏显 | QEMU 窗口出画面：`d300-ui` 结构化重建（描述符表 + 文案池 + **帮助表**）、键盘翻阅六段菜单、`tools/parity_ui.sh` 文本对齐 Oracle、`tools/ui_shots.sh` 像素级闸门 | 六段菜单词条与 Oracle 逐条相同；帮助正文取自固件帮助表；画面尺寸/内容/非纯色可断言；真像素需 EXPEED 协议 | **L1 完成 + 完整显示**：6/6 菜单（17/23/24/15/24/24 条）0 差异；标题栏、滚动、滚动条、翻页键、浮层压暗、**六个页签各不同图标**、**`H` 打开固件帮助浮层**（79 条链接，无匹配时如实说明），见 [qemu-fr/README §9.5/§9.7](qemu-fr/README.md)。**L3 的路线已被实测修正**（2026-12-14）：固件**从不把帧写进内存**，"真帧缓冲"这一步不存在，详见 §9 |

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
| `rebuild.sh` | WSL 内增量重装 + 重编译（`install_into_qemu.py` + `ninja`）；给 Windows 侧调用（`wsl.exe bash -lc` 会吞 `$变量`） |
| `wsl_smoke.sh` | 跑 `-M d300-a`，断言日志出现 `尚未实现 @0x000fc000` |
| `wsl_probe.sh` | 环境体检（编译器、glib/pixman、磁盘、GitHub 连通性） |
| `parity_baseline.py` | **Oracle 侧**：`frbox` 跑固定断点，产出 `tests/golden/*.json` |
| `parity_diff.py` | 35 个字段逐字段比对，缺字段直接判失败 |
| `ctrl4_diff.py` | **控制流四条差分**（入 `gate_all.sh`）：`jmpd`/`callr`/`callrd`/`inte` 各 16/16（共 64/64）；返回地址写 RP、延迟槽副作用可观测；`inte` 按手册 §7.92 压 PS/PC+2、ILM=4、S=0、I 不变、跳向量 #9（TBR+0x3D8），handler 读回栈内容逐项断言；`--guard-test`/`--negctl`/`--negctl-guard` 实证区分力 |
| `coverage_ledger.py` | **覆盖总账**：把"黄金窗口真的执行过"与差分工具验过并起来，回答 168 条里还剩多少条从未验过（当前 **168/168（100.0%）**，无剩余；`copld/copop/copst/copsv` 由 `cop_diff.py`、`inte` 由 `ctrl4_diff.py` 补齐） |
| `gate_all.sh` | **一次跑完全部验收维度**（**35 行**：35 字段 / 13 检查点 / 中断注入 / boot stub / 未映射审计 / 除法定向 / 逻辑·ZN 语义定向 / Oracle 机器层定向 / A3 定向 / 指令分布+序列 / 单指令差分 / hw 设备边界定向 / 条件/控制流差分 / 协处理器差分 / 器件断言 / 画面 / 实时操作 / **可操作界面** / **相机 HUD 与复位** / **自然启动 18 任务** / 操作模拟 / 覆盖总账；多上下文真实屏幕需 `ctx_*.raw` 夹具，缺失时 SKIP、`GATE_REQUIRE_CTX=1` 强制），每维一行结论；脚本用 `bash --norc --noprofile` 并支持从任意工作区路径调用 |
| `parity_run.sh` | QEMU 侧验收台：读黄金 `stop_pc` → `dump-at` 导出快照 → diff |
| `parity_mnem.sh` + `mnem_parity.py` | **指令分布验收（第二维）**：`trace-insn` 抓 PC → 用 Oracle 解码表反解 → 与黄金 `mnemonics` 直方图逐项比。实测 A **45/45**、B **55/55**，次数一笔不差；`--negctl` 两项反向对照都能 FAIL；`--cov` 顺带报执行覆盖度（57/168） |
| `mnem_hist.py` | 从 `-d in_asm,exec,nochain` 日志统计助记符直方图（不依赖 QEMU dump 的 `mnemonics`，那条是硬编码空 `{}`） |
| `parity_seq.py` | **逐条 PC 序列验收（第三维）**：Oracle 现场跑 `frbox` 取 `cpu.trace`，与 QEMU `trace-insn` 逐条比 —— 含延迟槽顺序与每次分支方向。实测 A 43,445 / B 191,519 条**一条不差** |
| `parity_pcs.py` / `parity_steps.py` | 按 PC / 按步数取检查点（用于二分定位分歧） |
| `parity_stepcmp.sh` / `parity_bisect*.sh` | 逐点比对，找第一处不一致 |
| `parity_checkpoints.py` / `parity_checkpoints.sh` | 多点回归闸门：13 个 (机器, 步数) 检查点（含 idle 自旋后的 300k），判"是不是一路都对" |
| `parity_ui.sh` / `parity_ui.py` | 屏显文本验收：**六个菜单**（17/23/24/15/24/24 条）与 Oracle 逐条比 |
| `ui_shots.sh` | **画面闸门**：五个界面状态（含帮助浮层）各导 640x480 PPM，断言尺寸、颜色数、非主色占比 |
| `gen_help.py` | 从固件三张指针表（`0x3A6478`/`0x3A6564`/`0x3A6894`）抽标签与帮助正文，生成 `hw/fr/d300_help.h` |
| `run-ui.sh` | 起模拟器并开画面：有 gtk/sdl 直接开窗，否则退回 `-vnc :1`；`--vram` 进 d300-ui 镜像模式并用 call-on-pc 调屏幕 11，窗口里看**固件自己画的帧缓冲**；`--vram --ctx 0x9F5B6ED0` 可指定任意屏幕上下文；**`--op`** 实时操作模式：带 `fr-cpu.live-cmd-file` 通道并让屏幕 step 返回后重入自身（`call-ret=0x1FB206`），配合 `d300_view.py --op` 的**可操作 Web 控制台**用 `op_keymap.json` 把按键写成 RAM 命令/事件，实测 MENU/方向/OK 切屏 |
| `start-d300.bat` | **Windows 一键启动**：双击即可起 WSL QEMU（`run-ui.sh --op`）+ 等 VNC 就绪 + 起 Windows 侧 Web 控制台并开浏览器；`start-d300.bat [N]` 换显示号，`start-d300.bat stop` 清理由它启动的会话；退出/Ctrl+C 自动清理本次 QEMU；失败保留窗口并打印日志尾 |
| `ui_session.sh` | `start-d300.bat` 的 WSL 会话管理（简单参数，避开 cmd→wsl.exe 的引号转义坑）：`start N [timeout]`（端口已监听→退出码 3 REUSED；否则 `setsid` 后台起 `run-ui.sh --op --n N`，PID 写 `/tmp/d300_ui_N.pid`、日志 `/tmp/d300_ui_N.log`，轮询 VNC 端口就绪）、`stop N`、`stop-all`、`logtail N`、`status N`；只 kill comm==`qemu-system-fr` 的 PID 防误杀 |
| `launcher_selftest.py` | **一键启动 bat 端到端自检**（Windows Python 运行）：用显示号 7（VNC 5907/HTTP 8771）隔离，起 `start-d300.bat 7` → 校验 `/status`、`/frame`（640×480×3）→ `POST /op` MENU/DOWN/OK/MENU 画面指纹变化、未映射 LEFT → 等 viewer 到点退出 → 校验 rc=0、日志 cleanup、WSL 无残留 QEMU；**19/19 PASS** |
| `d300_view.py` | **可操作 Web 控制台 + VNC 客户端**（RFB 3.8 + Raw）：浏览器打开即见实时固件画面与虚拟相机按键（点击或键盘）；右侧显示 keymap 当前状态/可用按键/操作日志，支持截图、全屏、重载 keymap、**相机 HUD**；后端 `/status`、`/frame`、`/op`、`/reload`、`/key`、**`/ui`（原始 QEMU UI 键，绕过 keymap，供相机 HUD 用）**；浏览器模式**不需要 Pillow**（`blit_rgb` 直接拼 RGB），`--grab/--tk` 才需要 Pillow；写 live-cmd 的 `os.replace` 遇 Windows→WSL 文件占用（WinError 5）会短暂重试（50×5ms） |
| `d300_console.html` | **可操作控制台前端**：Nikon D300 风格深色面板 —— 640×480 实时 LCD、相机按键（MENU/PLAY/DEL/INFO/THUMB/BACK + 方向盘/OK）、状态徽标、可用键高亮、未映射键提示（不伪造事件）、操作日志、截图/全屏、**相机 HUD 开关（工具栏/`Tab`/`?hud=1`）+ 30 键 HUD 面板**；键盘快捷键 `M/P/D/I/T`、方向键、`Enter=OK`、`Esc=BACK`（HUD 开时字母/标点直达 `/ui`）；有 `--op` 走 `/op` live-cmd，否则回落 `/key` VNC 转发 |
| `parity_boot.sh` | **boot stub 验收**：复位 → 桩 → 固件 链完整、除 steps 外 34/34 字段一致、步数 +4 可解释 |
| `parity_audit.sh` | **建模缺口审计**：未映射读必须为 0（读会静默返回 0）、未实现指令必须为 0；未映射写只统计 |
| `trace_stats.py` | 按 64KB 区聚合 trace、列热点 PC、统计指定 PC 命中数 |
| `trace_window.py` | trace 窗口：打印某个 PC 前后 N 条执行序列；或列某区域的热点 PC |
| `sweep_vectors.sh` | **实测向量→处理器映射**：逐个注入中断、读“受理中断 … -> 0x…”日志（并发跑，约 2 分钟） |
| `tasks_dump.py` | 导出固件任务表（`0x54BFC` 表头 / `0x54C00` 起 29 条），可配 trace 统计每个任务的启动次数 |
| `irq_baseline.py` / `parity_irq.sh` | 中断注入验收：12 个 (机器, 向量, 级别, 偏移) 用例，含"被 ILM 挡掉"的负例 |
| `gen_font.py` | 生成屏显用的 7×12 ASCII 点阵（`hw/fr/font7x12.h`） |
| `insn_diff.py` + `insn_diff.sh` | **单指令差分验收**：目标指令字节从固件里扫真实实例（不手写机器码），造 124 字节小 ROM，让 QEMU 与 Oracle 在**同一初始状态**下各执行一条，比全部字段。实测覆盖 **82/111** 条"固件从未执行"的指令、18,368 组**全部一致** |
| `branch_diff.py` | **条件分支差分**：把"方向"变成坐标（`dump-at` 指预期下一条 PC，护栏自环防假通过）。实测 **20/20** 条条件分支、我复跑 304/304、`--negctl` 两方向必 FAIL |
| `insn_diff_negctl.sh` | 上者的**正对照**：把 `fr_div0s_ps` 掩码改回旧写法重编译 → 必须 FAIL（实测 2/8 失配、精确报 `ps.d1`）→ 自动还原重编译 |
| `div_semantics_test.py` | **除法定向验收**：把 `target/fr/fr_div.h` 编成宿主程序，与 Oracle 语义逐组比对（12006 组；阳性对照旧代码失配 1927 组）——35/35 对除法零覆盖，只能这样测 |
| `oracle_sem_test.py` | **指令语义定向（手册判据）**（入 `gate_all.sh`）：A1 逻辑 h/b Z/N 按宽度、V/C 不动；A4 `st r15,@-r15` 存减前值；A2 `div1` Z=条件提交后 MDH==0；A3 `mulh/muluh` Z=(MDL==0)；A5 `xchb` Ri 零扩展整字替换；A6 `mulu` N=MDL bit31、`mul/mulu` Z/V；A7 `enter #u10` R15=old-extu(u8*4) 与 LEAVE；A8 `inte` 0x9F30 压 PS/PC+2、ILM=4、S=0、I 不变、跳 TBR+0x3D8；A9 `cop*` 未找到协处理器陷阱 #7（TBR+0x3E0，压 PS/PC+4、S=0、I/ILM 保持，COPST/COPSV 陷阱前 Ri=0）——**341/341 PASS** |
| `oracle_infra_test.py` | **Oracle 机器/设备层定向**（入 `gate_all.sh`）：F1 串口 IRQ 接线、F2 `ram-vram` 映射与邻接、F3 dual60 双通道快照不互盖、F4/F6/F14 reset/重叠/审计与 RAM 清零、F7 字节序、F8-F13 自检与注释、F15 mailbox/callback/isr2b reset 与快照隔离，**108/108 PASS** |
| `hw_edge_test.py` | **hw 设备边界 + 探针安全定向**（入 `gate_all.sh`，23 项）：iolog+lcd 同开互斥报错、expeed 16 位端口按字节拆/B 通道 RMW+EN 解出 0x1234（含反对照）、dev5c 2 字节门铃、expeed/iolog/lcd reset 回调、ui 浮层不再错用 sel 索引描述符、ser50 静态核实、logw/dumpmem/splog/inject-set/inject-set2/EIT-reti 在 `D300_WATCH` 同址下不 fatal、无残留 QEMU |
| `cop_diff.py` | **协处理器 4 条指令差分**（入 `gate_all.sh`）：按字段布局手工编码 `copop/copld/copst/copsv` 各 8 组共 32 组（固件无真实例）；按手册 §4.5.4 验证无协处理器时 coprocessor-not-found trap（压 PS/PC+4、S=0、I/ILM 保持、PC←TBR+0x3E0 向量 #7；COPST/COPSV 陷阱前 Ri=0 约定）→ 34 字段一致 + 语义自检 **32/32 PASS** |
| `probe_ser50_reply.sh` | ser50 应答位的可见性对照：全 1 vs 全 0 两种 `D300_SER50_REPLY`，看固件路径是否真的不同 |
| `probe_ser50_hw2.sh` / `probe_ser50_hw2b.sh` | hw2 的运行验证：前者比两种 `D300_SER50_REPLY` 下的时钟沿/完整轮次；后者在 `0x1254EE` 用 reglog 直接取应答字 `r5` |
| `probe_read_pcs.sh` | 批量数一组 PC 的执行次数，**末尾强制带阳性对照**（`0x1200AC`），防"探针没工作" |
| `device_sensitivity.py` | **设备验收敏感性矩阵**：黄金窗口执行过的指令里，有没有立即数落在各设备范围 ⇒ 判定 35/35 对每个设备"敏感/盲"（当前 4 个盲：disp/done/dev5c/dual60） |
| `probe_record_chain.sh` | 记录链第一道门的 SER50 门控 A/B：`D300_SER50_STS107=0x08` → `0x198692` 96 次（关掉时 0，门1 判 116 次都到） |
| `probe_record_writer.sh` | 记录链硬门写者的 A/B：加 flag14 bit25 时 `0x199272` 被调用并 `0x19930A` 写 `u8[0x9F5A310B]=1`，去掉时 `0x1982BC`/`0x19930A`=0（反向对照成立） |
| `probe_call_ui.sh` | 用 `call-on-pc` 从空闲点伪调用 `0x1FB472`（ui_events §3.2）：poke C=0x9F5BDD30 + call-frame=28 + 外部栈；加 `call-noint=1`（第6参）后 `0x1629E4` 跑 192,484 步正常返回，链走到 `0x1FB4C6/4CA/50C→24A4E6` |
| `probe_call_ui_fb.sh` | 调 UI 块/屏幕到绘制完成后用 `memdump-*` dump `0x9F3E2B20` 帧缓冲（FB0+FB1/FB2）并转 PNG；参数 `STEPS TAG HIJACK TARGET FRAME [CTX]`；`TARGET=0x1FB206 FRAME=0`（真入口，12M 步）画出完整屏幕「-- 未登録 [OK]」；`CTX` 是 poke 进 `u32[0x9F5A3118]` 的上下文 C（默认 `0x9F5BDD30`） |
| `probe_ui_fb.sh` | **帧缓冲绘制断言**（gate_all #20）：A 劫持 4.3M 步 FB0 非零 53,395/白 50,027；B 不劫持同 4.3M 步全 0；S 真入口 0x1FB206 12M 步完整屏幕（非零 136,361/暗面板29 113,632/亮像素 16,381）；steps 三重核对 |
| `probe_vram_window.sh` | **帧缓冲镜像显示断言**（gate_all #21）：`d300-ui` 的 `vram` 模式（`D300_UI_VRAM=1` 或 `-global d300-ui.vram=on`）把固件帧缓冲 `0x9F3E2B20`（640×480 8bpp，值→灰直读）刷进 QEMU 显示表面；A 劫持 0x1FB206 12M 步显示表面逐像素==FB0（非零 136,361，0 差异），B 不劫持显示表面全黑（反证不是重建图），C steps 核对 |
| `probe_vram_vnc.sh` | **VNC 真实画面端到端断言**（gate_all #24）：真起 QEMU `-display none -vnc` + 探针配置，纯 Python RFB 客户端抓帧 —— 默认 ctx=0x9F5BDD30：640×480 全灰度、非零 136,361 / 值29 113,632 / 亮≥200 16,381；追加非默认 ctx=0x9F5B6ED0：全灰度且非零精确 191,972；抓帧时 QEMU 均存活 |
| `probe_ui_ctx.sh` | **多上下文真实屏幕全集断言**（gate_all #25）：同一 `0x1FB206` 换 **180 个**上下文 C（含 2 个其它屏幕 step）调 12M 步 —— 覆盖拍摄/播放/自定义/设置/网络/打印/修图/白平衡/ISO/快门/AF/闪光/电池/语言/日期等菜单；180 张 FB0 非零逐一精确匹配、FB1 非零≥75,000（其它 step 2 张 ≥40,000）、md5 互异 |
| `ui_gallery_pages.py` | **分页总览 + 三语 HTML 画廊生成器**（纯 Python）：每 20 张一页（4×5，1/2 缩放，1320×1272）→ `ui_gallery_page_01..09.png` + `ui_gallery_pages.json`；单文件 `ui_gallery.html`（响应式网格、搜索/过滤/放大、**中文/English/日本語** 一键切换 43 key×3、localStorage 记忆、浏览器语言回退，引用相对路径 PNG） |
| `lang_blocks.py` | **15 套界面语言资源盘点**（纯 Python 静态）：解析 `0x19C3A4` 跳表 15 分支 → 每语言 4 张字符串表基址、样例文案、块指针范围；机制 `0x21A228`/设置字节 `0x9F595AB0` bits3..6/映射表 `0x1C8934` → `language_blocks.json` |
| `op_sim.py` | **离线操作模拟器**：`cursor` 模式对真实上下文 C 的 `C+0x0C/+0x0E` 光标字段执行 DOWN/UP/HOME/SET 并重绘（`0x1FB206`），`call` 模式调动作/设置函数（如 `0x19C3A4`、`0x24A4E6`）；全局 flock + killpg，产出前后 PNG/diff/JSON |
| `op_selftest.sh` | **固件操作模拟一键自检**：retouch/quick_adjust 固定场景断言非零像素、md5、变化像素数与包围盒，外加无残留 QEMU 检查；已入 `gate_all.sh` |
| `probe_key_evt.sh` | **事件注入探针**：在 `probe_key_evt.sh` 配置上支持自定义 poke-on-pc/evtat/REGLOG/TRACE；实证 `0x9F58DEA4` 事件回退槽注入 `0x00400000` 让 `0x1FB206` 切到播放菜单（见 `key_event_injection.md`） |
| `live_op_selftest.py` | **实时操作端到端自检**（入 `gate_all.sh`）：起带 `live-cmd` 的 VNC QEMU，纯 Python RFB 抓帧，自动选空闲端口/killpg；每步先写 6C30 上下文修正（布局 `0x9F5BFDF0`/可见行 8/记录表分页/行号），6 步断言：播放列表 `136,361/88b08e86f9d4` → MENU → 播放菜单 page1 `222,976/03df06ecba40` → DOWN → page2 项1「再生フォルダー設定」高亮 `222,976/2149dfcf13a4` → OK(事件 0x04000000) → 文件夹子菜单 `214,079/6d99da34d467` → MENU 返回 page2 `2149dfcf13a4` → UP → page1 `03df06ecba40` |
| `live_ui_selftest.py` | **可操作界面端到端自检**（入 `gate_all.sh`）：起真实 QEMU（live-cmd+VNC 空闲端口）与 `d300_view.py` Web 控制台；HTTP 校验 `/` 页面含虚拟按键、`/status`（op/state/available）、`/frame` 画面指纹；`POST /op`：MENU→`menu0`(page1 `03df06ecba40`) → DOWN→`menu1`(page2 `2149dfcf13a4`) → OK→子菜单(`6d99da34d467`) → MENU→page2 → UP→page1；**`POST /ui` Tab 开相机 HUD（画面变）→ `g`+`Space` 操作再变 → Tab 关恢复 menu0 原指纹，且不改写 live-cmd**；未映射 LEFT 不写 live-cmd、`/reload` 状态保留 `menu0`；只统计本次 VNC 端口上的残留 QEMU |
| `test_d300_cam_qmp.py` | **相机 HUD 与 system_reset 自动化回归**（入 `gate_all.sh` 第 32 行“相机 HUD 与复位”）：QMP 起 `-global d300-ui.cam=on`，`screendump` 比 md5 —— `g`+`Space` 改 HUD 画面、Tab 关/开 HUD 画面可逆、`system_reset` 恢复关 HUD 的干净画面；**PASS**（`h0=3b36f0b9 h1=a6389a89 h2=57f39b98`） |
| `probe_natural_boot_18.sh` | **自然启动 18 任务断言**（入 `gate_all.sh` 第 33 行）：`D300_DISPATCH/EXPEED_PORTS/SER50_IRQ/DUAL60_DEV/STATUS=0x8C` + `tick-every=10000` 跑 10M 步；断言 SER50 收 `0x2000` 与事件字节 `0x6B000034→0x01`、dual60 双通道初始化与 `+0x100→0x8C`、`FR-DISP` ≥1100 次、`0x68000000` 内核 RAM 中非 DORMANT 任务 **18**（17 等待态 + 空闲 29）；实测 alive=18/29 waiting=17 disp=1133 |
| `op_keymap.json` / `live-cmd` | **状态化**按键映射与 QEMU 运行时 RAM 命令文件：`playlist`、`menu0..menu8` 共 10 状态；每次切页/重绘先写 6C30 修正（`W32 0x9F5B6C48=0x9F5BFDF0`、`W16 0x9F5B6C3A=8`、记录表 `0x9F5B6C4C` page1 `0x9F5B6C50`/page2 `0x9F5B6C60`、光标行 `0x9F5B6C3C` 0..7、`0x9F5B6C3E=0`）→ 清 DEA0/写 DEA4=`0x00400000` 重绘；`playlist.MENU`→`goto menu0`；`menu_i` 的 UP/DOWN 在项 0..8 间移动并自动翻页（项0 在 page1 行0；项1..8 在 page2 行 item-1；首尾饱和）、OK 写 `0x04000000`、MENU 关闭子菜单/重绘并保留页/光标；其余键未映射。live-cmd 命令 `W8/16/32、OR/AND/ADD/SUB/INC(MAX)/DEC(MIN) 8/16/32、ADDR:VAL16`，只写可写 RAM、默认关闭；`--op` 用 `pc=0x138CA0`+RP∈[0x138D4C,0x139130)（共享出队入口仅限 UI 等待包装器，避免被其它任务抢走事件） |
| `probe_lang.sh` | **语言切换探针**：在 `probe_call_ui_fb.sh` 配置上支持 call 链 `TARGET/ARG4/RET`、追加 poke-set（≤8 组）、任意 RAM 区 dump；Python killpg 清理；用它实证 `0x19C3A4` 装载语言表、设置字段→语言槽映射（见 `language_blocks.md`/`language_switch.md`） |
| `ui_contact_sheet.py` | 把 `probe_ui_ctx.sh` 的 180 张画面拼成总览 PNG（纯 Python 手写 PNG，无 PIL；>32 张自动 1/4 缩放 8 列）：`results/analysis/ui_gallery_contact_sheet.png`（1334×2904）；逐项清单元数据见 `results/analysis/ui_gallery_manifest.json` |
| `probe_ui_fb_src.sh` | **FB1/FB2 放大显示断言**（gate_all #26）：`d300-ui` vram 模式配 `fb-w=320 fb-h=240 fb-addr=0x9F42DB20/0x9F440720`，导出显示表面 640×480 全灰度且逐像素 == 源 FB 2x2 最近邻放大（0 差异），非零 76,800 |
| `fb_color_analysis.py` | 8bpp 色彩调查工具：FB0/FB1/FB2 直方图、FB1≠FB2 检查、FB0(2x,2y)→FB1 函数性检验；结论见 `results/analysis/fb_color_mapping.md` |
| `sweep_ctx.py` | **安全批量扫描候选上下文**（独立进程组+超时 killpg，杜绝孤儿 QEMU；支持 ROM 区间或 `--cands-file`、断点续扫 tried 文件），本次用它扫完 257 个 RAM 结构候选（191 新跑/184 非零） |
| `probe_dual60.sh` | `d300_dual60` 的断言型 gate：`D300_DUAL60_DEV=1 STATUS=0x8C` vs `0x00` 两跑同事件 —— 8C 时 `0x15CBB2` 写 84A2=1 且 `0x17339C` 子系统被调，0x00 时两者皆 0（循环头两边都 2，防没跑到） |
| `probe_dev5c.sh` | `d300_dev5c` 的断言型 gate：开/关 `D300_DEV5C` 同配置跑 1.5M 步 —— 开时 vec 0x33 ISR 入口 579 次、`set_flg(17,2)` 560 次；关时 ISR=0 且两边都到任务 17 等待点 |
| `probe_disp.sh` | `d300_disp` 的断言型 gate：开/关 `D300_DISPATCH` 跑 300k 步 —— 开时请求调度 20 次/撤销 17 次，关时 FR-DISP 全 0；固件路径到不了的 0x3F4/0x3FC 编码器半边改由后半段调用 `disp_regs_diff.py` 微差分覆盖（固件查询计数仍照实打印） |
| `disp_regs_diff.py` | **d300_disp 寄存器微差分**（入 `probe_disp.sh`）：自制 FR 程序直接访问 0x3F4/0x3FC 与 0x44（QEMU `D300_DISPATCH=1` / Oracle `dispatch=True`），13 组覆盖字写位图→clz32、逐字节写、中途读实时编码、0x3F8 空洞越界守卫、复位值（空位图读 32）、0x44 锁存 1→0；34 字段全等 + 期望值断言 13/13 PASS；顺带修 Oracle `PrioEncoder` 复位 `last_out=0` 应为 32 并改实时编码 |
| `probe_done.sh` | `d300_done` 的断言型 gate：开/关设备各注入 vec 0x29，断言"ISR 入口两次都到、bit15 支只在开时到"（两次轨迹长度相同） |
| `probe_lcd.sh` | `d300_lcd` 的断言型 gate：开/关 `D300_LCD` 两次同配置跑 700k 步，断言"几何 640x480 只在开时出现"（反向对照成立） |
| `probe_bit_reg.sh` / `probe_bit27_reg.sh` / `probe_bit27_reg2.sh` | 等待位分派探针：看 `wai_flg` 返回字 r0、`0x15D15C` 寄存器、`ldub` 后的值（注意 `0x15D16A` 读的是 `u8[0x84A2]`） |
| `probe_dual60_dev_natural.sh` | 用正式 dual60 器件模型（`D300_DUAL60_DEV=1 D300_DUAL60_STATUS=0x8C`，**不 poke**）重放自然链路：`0x15CBB2` 写 84A2=1 → `0x15D15C` → 子系统 → 返回 → 第 3 圈 |
| `probe_84a2_natural.sh` | **自然链路全流程**：`D300_DUAL60_RAM=1` + poke `60000100:8C00` + 两次 evtat（bit31 唤醒→tick 写 84A2=1；bit27 → `0x15D15C` 非 0 支 → `0x17339C`/`0x19A1CC`/`0x14F994` 子系统→返回→第 3 圈） |
| `probe_unlock_natural3.sh` | **vec 0x2C 自然唤醒三组对照**：gate1 打开后在空闲自旋处注入 vec 0x2C，事件字节 bit0=1 → `set_flg(7,bit31)` → 任务 21 循环头 1→2；阴性对照（事件=0）不唤醒 |
| `probe_unlock_long.sh` / `probe_unlock_repeat.sh` | 单次注入长跑（3M 步，第二圈 ≈393k 步）与周期注入（4 次唤醒，后续圈无新 PC） |
| `probe_ps_at_pc.sh` / `probe_idle_ps.sh` | 取某 PC / 空闲自旋处的 PS（归因注入被丢：0x40B6A 是 I=0，0x407DC 是 I=1/ILM=0x1F） |
| `probe_vec1b.sh` | **`0x60` 语义四方裁定断言**（入 `gate_all.sh`）：QEMU 无EVT=无事件支 / EVT=1=有事件支 / **Oracle 空闲=无事件**（SSR 复位已修 0x00，与 QEMU 一致）/ Oracle 塞 1 字节=有事件支（F1 后由串口中断线自身请求 vec 0x1B，不再手工二次注入）；四次 ISR 入口=1、轨迹 229,999 条（防没跑到） |
| `probe_expeed.sh` | **`d300_expeed` 位串行 GPIO 断言**（gate_all 第 23 行）：关设备同 2M 步 FR-EXPEED 读/写命令=0；开设备建模行=1 且真收到 11 读/1 写命令；两次 steps=2,000,000、轨迹非空（反向对照+防没跑到） |
| `probe_a3_branch.py` | **A3 定向用例**：把中断注入到一个**被取的条件分支**（`0x1A4DF8`）上，断言 `reti` 回到分支目标而非延迟槽 |
| `a3_negctl.sh` | 上者的**反向对照**：临时改回旧写法必须 FAIL，跑完自动还原并重编译 — 证明用例有区分力 |
| `a3_accept.sh` | 注入"有没有被受理"的判定：同窗口跑 baseline/注入、比出现过的 PC 集合（带同一组 `D300_*`） |
| `find_taken_branch.py` | 从执行轨迹里找"被执行且**被取**"的条件分支（判据用 i+2，FR 有延迟槽） |
| `capture_disp_init.sh` | **抓显示控制器初始化**：`0x14C07E` 的 270 笔 / 266 个地址写（`0x4004`/`0x4002`），产物 `docs/display-init-capture.txt` |
| `scan_mem_writes.sh` | **找帧缓冲**：把任意 RAM 区挂上写入监视，按 4KB 页统计（一帧 8bpp 640×480 = 75 页） |
| `scan_unmapped.sh` | 把**未映射**区占住，看固件有没有往里写（QEMU 对未映射写是静默丢弃的） |
| `replay_sdram.py` | 把写入监视日志重放成内存镜像，并按 640×480 渲染 PNG（自带极简 PNG 编码器） |
| `probe_4004.sh` | 判定"显示初始化是否依赖 `0x4004` 窗口存在"（结论：只受探针语义影响，见 `docs/display-controller.md` §2） |
| `dbg_wait500.sh` | 盯 `0x120472` 那个"等 500 个节拍"的循环（`0x68000114` = 节拍计数器低半） |
| `count_log.py` | 统计一次运行：通道 A 命令分布、`0x4002/0x4004` 写笔数、通道 B 帧数 |
| `try_exp26.sh` | 用 `-global d300-expeed.replay` 给 EXPEED `reg 0x26` 不同应答，看固件行为是否变化 |
| `hot_pcs.py` | 轨迹热点统计（占用最多的 PC、首次/末次步数） |
| `k23.sh` | **可复现的基线**：把"任务 19→17 记录链"那套 env/poke 固化下来，支持覆盖 poke 值与目标 PC |

调试开关（都是 CPU property，不改 QEMU 核心）：

```bash
-global fr-cpu.dump-at=0x000fe50c           # 执行到该 PC 时导出 35 字段后退出
-global fr-cpu.dump-at-step=20000           # 按「已执行指令数」停机（循环里按 PC 比不可靠）
-global fr-cpu.trace-insn=2000              # 逐指令 "step pc" 轨迹
-global fr-cpu.trace-file=/tmp/trace.txt
```

设备/模型开关（**环境变量，默认全关**；不开时 35/35 逐位不变）：

| 变量 | 作用 |
|---|---|
| `D300_LCD=1` | 显示控制器寄存器模型（`0x40040000` / `0x40020000`），可查固件编程的几何 |
| `D300_LCD_LOG=1` | 上者逐笔写日志 |
| `D300_EXPEED=1` | `0x70000000` 八端口位串行（通道 A/B） |
| `D300_EXPEED_LOG=1` | 通道 A 逐命令（读/写 reg、载荷、发起 PC） |
| `D300_EXPEED_TRACE=1` | `0x40020000` / `0x40040000` 只记录窗口（**取证设施**，不模拟行为） |
| `D300_EXPEED_PORTS=1` | 端口锁存读回。**⚠ 会改变 A/B 位串行结果**，开了不能当基线 |
| `D300_DISPATCH=1` | 调度器替身（`0x044` 请求 + `0x3F4/0x3FC` 优先级编码器） |
| `D300_EVT=1` / `D300_DONE=1` | 事件应答 / 完成应答 |
| `D300_SER50_IRQ=1` | vec 0x2C 通道完成中断（级别默认 `0x08`，必须小于 ILM） |
| `D300_DUAL60_RAM=1` | `0x60000000` 起 4KB RAM |
| `D300_WATCH=0xADDR` + `D300_WATCH_LEN` / `_LOG` / `_READ` | **字节级写入监视**（新旧值都记；会强制拆成字节访问） |
| `D300_BOOT_STUB=1` | boot stub 替身（跳过 512KB Bootloader 区） |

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

# 第二维：指令分布（2026-12-15）
bash tools/parity_mnem.sh
== d300-a ==  45/45 助记符、43445 次执行全部对上
== d300-b ==  55/55 助记符、191519 次执行全部对上
指令分布验收通过。
```

2026-12-14 复测（在改了 `d300_watch` 的访问宽度、新增 `d300_lcd` 之后）：仍为
**35/35 差异 0**，默认路径逐位不变。

另一条实测：**不开 `-d` / `trace-insn` 时约 4M 步/秒**（200 万步约 0.3 秒）。
以前文档里"单次实验上限 3–4M 步"是 `-d unimp` 与 trace 的写盘开销，不是步数限制——
看"更晚发生什么"应当直接跑长步数，只有逐指令定位才用 `trace-insn`。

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

## 9. 显示子系统：实测结论（2026-12-14）

完整档案见 [`qemu-fr/docs/display-controller.md`](qemu-fr/docs/display-controller.md)，
逐字节抓包见 `qemu-fr/docs/display-init-capture.txt`。

### 9.1 一句话结论

**固件从不把像素写进内存。** 所以"L3 真实像素 = 解码协议 → 拿到真帧缓冲"这条路里，
**后半段不存在**——不是没找到，是压根没有。像素只能由 EXPEED 或显示控制器自带 OSD 产生。

### 9.2 显示控制器 `0x40040000`：初始化全表（实测）

`0x14C07E` 在 **step 574,987 – 576,266** 写 **270 笔 / 266 个字节地址**，
`0x14C27E` 返回。几何是四组，不是一组：

| 偏移 | 值 | 含义 |
|---|---|---|
| `+0x14` / `+0x16` | 640 / 480 | 主窗口（横构图） |
| `+0x24` / `+0x26` | 640 / 320 | 副窗口 |
| `+0x8C4` / `+0x8C6` | 720 / 480 | 720 模式 |
| **`+0x11C` / `+0x11E`** | **480 / 640** | **宽高转置（竖构图）** |

`+0x400` 与 `+0xC00` 各 56 字节、内容逐字节相同，由 `0x14CF02` 从 ROM 按 32 位字
一次拷两处（像面板命令表）。`0x40020000`（DMA）整窗口只被写 **4 个 0**。

### 9.3 为什么"找帧缓冲"是死路：四条否证

| 候选 | 实测 |
|---|---|
| CPU 自己在 SDRAM 画帧 | 1000 万步：350,421 笔写 / 205 页，但整块 2.5MB 最终**只有 57,765 个非零字节**；没有 640 字节行缓冲，也没有 307,200 字节的帧区 |
| 低端 RAM / 内核区 / 节点区 / 任务栈区 | 逐块扫过，同样没有 |
| 未映射区藏 VRAM（`0x9F3E2B20`、`0x96D28900`） | 占住后跑 500 万步：**0 笔写** ⇒ 那两条配帧包装器根本没被调 |
| DMA 从内存取帧 | `0x40020000` 只被写 4 个 0；`0x146710` 在 1000 万步内一次没跑 |

### 9.4 两条位串行通路都是"命令通道"，不是像素通道

| 通路 | 引脚 | 实测 |
|---|---|---|
| `0x70000000` | A：CS=`+0x02`.2、CLK=`+0x0A`.1、DATA=`+0x0A`.2（LSB 先）<br>B：EN=`+0x0D`.3、CLK=`.4`、DATA=`.5`（MSB 先，16 位） | 段内最大搬运 76 字节；300 万步通道 A 只有 **79 条命令**，73 条是 `read reg=0x26` |
| `0x50000000` | `+0x105` 位串行（时钟 `0x20` / 数据 `0x08`）、`+0x106` 片选 | 3M 步 1580 笔写，其中 `+0x105` 1424 次 ≈ **10 个 17 位帧** |

通道 A 那个 `reg 0x26` 不是"就绪门"：用 `-global d300-expeed.replay` 试了 **7 种应答**
（全 0 / 全 FF / `01` / `08` / `80` …），命令数与通道 B 帧数**完全不变** ⇒ 它只是心跳。

### 9.5 模型侧落地了什么

* `hw/fr/d300_lcd.c`（`D300_LCD=1`）：`0x40040000` / `0x40020000` 的**有状态寄存器模型**，
  按字节大端存取、可读回，并从 `+0x14/+0x16` 解出固件编程的几何；
* `d300_ui.c` 页脚右侧显示 **`fw 640x480`**（只在开了 `D300_LCD=1` 且固件已编程时出现）——
  它不是装饰，是"模型确实收到了那 270 笔写"的证据：

  ![ui](qemu-fr/docs/ui-lcd-model.png)

* **它不产生像素**，这是刻意的：像素不在这颗 CPU 的地址空间里，伪造一个空帧缓冲只会误导。

### 9.6 复现

```bash
cd qemu-fr
bash tools/capture_disp_init.sh          # 默认 200 万步 / tick=200 / PORTS=0
# → W=270，574,987 起，266 个地址
```

> 两个必须知道的开关：`D300_EXPEED_PORTS=1` 会让 A/B 退化成 8 笔写；
> `tick-every=2000` 时"等 500 拍"在 300 万步内过不去（那 500 拍等的是
> `[0x68000114]` —— 64 位节拍计数器的低半，ISR 维护的是 `0x68000110`，
> 所以 `xref 0x68000114` 永远是 0）。详见 `docs/display-controller.md` §2。

### 9.7 三次"探针假阴性"（踩过的坑，写下来省后人的时间）

| 坑 | 表现 | 判据 |
|---|---|---|
| `reglog` 走 `qemu_log_mask(LOG_UNIMP)`，没加 `-d unimp` 就**静默** | 明明执行了，`grep` 得 0 | 日志要带 `-d unimp -D` |
| `-global fr-cpu.reglog-on-pc2=` **这个属性不存在** | qemu 直接拒绝启动，stderr 一行 | 先看 `dump-file` 里的 `steps` |
| `d300_watch` 的 `valid.max_access_size=1` | 2/4 字节访问被判非法、**静默丢弃**：监视 `0x4004` 得 0 笔 | 已修为 4（`impl` 仍为 1） |

**共同教训：只要探针报 0，先证明探针能报非 0（阳性对照）。**

---

## 10. 历史原型：`emu/`（只读 Oracle）

- `emu/fr_emu.py` + `emu/frbox/` 是最初的纯 Python 模拟器，能跑通 A/B 两段，
  也是本项目所有固件行为的**事实来源**；
- 现在它只做两件事：给 `gen_decodetree.py` 提供 `fr30.cpu`/`fr30-opc.c`，
  给 `parity_baseline.py` 产出黄金快照；
- **不要**再以它为主入口；其命令行保留只是为了复现历史结论。
- `fr30.cpu`、`fr30-opc.c` 来自 GNU binutils，GPLv3，原样引入未修改，
  详见 [`emu/NOTICE.md`](emu/NOTICE.md)。

---

## 11. 固件与合规

- `data/A3000111.bin`、`data/B3000111.bin` 是尼康公司的固件镜像，
  **不属于本项目**，不在仓库内分发；本地分析请自行从自有设备提取。
- 本仓库代码用于互操作研究与固件分析；引用/再分发前请阅读 `emu/NOTICE.md`
  与 `docs/` 下的合规说明。

---

## 12. 延伸阅读

| 文档 | 内容 |
|---|---|
| [`qemu-fr/README.md`](qemu-fr/README.md) | 阶段 1/2 工程细节：9 类编译错误的根因与修法、延迟槽实现、时钟设备口径、验收台用法 |
| [`qemu-fr/docs/display-controller.md`](qemu-fr/docs/display-controller.md) | **显示控制器 `0x40040000` 档案**：266 个地址的实测寄存器表、两个会破坏实验的开关、"固件不画帧"的四条否证、`d300_lcd` 模型（含 `docs/display-init-capture.txt` 逐字节抓包） |
| [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) | 已知问题与开放项（含语义层面待真机核对的条目） |
| [`BUILD.md`](BUILD.md) | 早期 Python 线的构建与运行（历史存档） |
| `docs/` | 固件逆向分析与协议笔记 |
| [`results/ptp_probe_report.md`](results/ptp_probe_report.md) | 真机 PTP 探测报告：能力表全量枚举、0x1CADB0 表证伪、Bootloader 不可读的结论与替代路径 |
