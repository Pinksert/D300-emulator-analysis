# `emu/` — 历史原型 · 只读 Oracle

> **这里不是本项目的主模拟器。**
> 自 2026-12-06 起，唯一维护的运行时是 [`qemu-fr/`](../qemu-fr/) 里的
> QEMU `fr-softmmu` 目标（`qemu-system-fr -M d300-a` / `-M d300-b`）。
> 本目录只作为**出题器 / 黄金快照生成器**保留，不再提供对外功能。

## 它现在只做两件事

1. **给解码器生成器提供输入**
   `fr30.cpu`（CGEN 描述）与 `fr30-opc.c` 由
   [`../qemu-fr/tools/gen_decodetree.py`](../qemu-fr/tools/gen_decodetree.py) 读取，
   生成 `qemu-fr/target/fr/insns{16,32,48}.decode`。
   这两份文件来自 GNU binutils，GPLv3，原样引入未修改（见 `NOTICE.md`）。

2. **产出黄金快照**
   [`../qemu-fr/tools/parity_baseline.py`](../qemu-fr/tools/parity_baseline.py) 驱动
   `frbox` 跑到固定断点，写出 `qemu-fr/tests/golden/*.json`：

   | 机器 | 断点 | 步数 |
   |---|---|---|
   | `d300-a` | `0x000FE50C` | 43,445 |
   | `d300-b` | `0x000407D8` | 191,519 |

   QEMU 版必须在同一 PC 上让 35 个字段逐位相同（`parity_diff.py` 判定）。

## 为什么还被调用

- 语义是**从它逆出来的**：`fr_emu.py` 的 `_do()` 是本项目对 FR30 指令行为的
  事实来源，`qemu-fr/target/fr/insns-impl.c` 逐条对照它写成；
- 它有设备模型（时钟/PLL、ICU、串口、定时器、自旋消除），能跑出"固件应该走到哪"
  这条路径，QEMU 侧还没补齐外设时，靠它出题比凭猜测可靠。

## 边界

- **不要**再用 `frbox` 的命令行作为项目入口；保留它只为复现历史结论与重生成黄金数据。
- **不要**在 `emu/` 里继续加功能；新增能力一律进 `qemu-fr/`。
- 本目录的改动只允许是"为了继续产出正确黄金快照"的必要修复，且必须重跑
  `parity_baseline.py` 并同步 `qemu-fr/tests/golden/`。

## 合规

`fr30.cpu` / `fr30-opc.c` 版权归 Free Software Foundation，GPLv3；
`data/` 下的固件镜像属于尼康，不在仓库内分发。详见 [`NOTICE.md`](NOTICE.md)。
