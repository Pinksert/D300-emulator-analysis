# 构建与运行

> **当前唯一运行时是 QEMU `fr-softmmu`（`qemu-fr/`）。** 本文件顶部给出当前构建/验收命令；frbox 仅保留为只读 Oracle，NikonEmulator 函数级驱动已退场。旧版全文（含 NikonEmulator 驱动、补丁与探针手册）归档在 [`docs/archive/build-historical.md`](docs/archive/build-historical.md)。

## 1. 当前构建（QEMU `fr-softmmu`）

环境：WSL2 / Linux（建议 ext4 文件系统），QEMU 8.2.x，`--target-list=fr-softmmu`。构建细节与踩坑见 [`qemu-fr/README.md`](qemu-fr/README.md)。

```bash
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

cd qemu-fr
bash tools/wsl_build.sh --clone   # ~/qemu 缺失时浅克隆 v8.2.0 并注入目标构建
bash tools/wsl_smoke.sh           # A 段烟雾测试
```

如本机已有 `/home/poohfch/qemu` 与 `build-fr/qemu-system-fr`，直接复用现有构建即可，无需重新克隆或从零编译。`wsl_build.sh` / `rebuild.sh` 默认使用 ninja `-Werror` 构建。

### 验收

```bash
cd qemu-fr
bash tools/parity_run.sh          # A/B 黄金快照 35/35 逐位比对
bash tools/parity_checkpoints.sh  # 13 个检查点回归
bash tools/parity_mnem.sh         # 指令分布验收（A 45/45, B 55/55）
bash tools/parity_audit.sh        # 未映射读 / 未实现指令审计
bash tools/gate_all.sh            # 71 维全量闸门（当前 71/71，0 SKIP、0 失败）
python3 tools/audit_assertions.py tools  # 探针恒真断言静态审计
```

从 Windows 通过 Git Bash 调 `wsl.exe` 时，先执行：

```bash
export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1
```

---

## 2. 只读 Oracle：frbox（纯 Python，仍可用）

`emu/frbox` 只用于生成 `qemu-fr/tests/golden/*.json` 与做基准对照，不是对外模拟器；其定位见 [`README.md`](README.md) 与 [`docs/03-frbox.md`](docs/03-frbox.md)。

固件默认从仓库 `data/` 读取；换目录时设置 `FRBOX_FW_DIR`，解析顺序为 `FRBOX_FW_DIR` → 仓库 `data/` → 仓库同级 `D300Update/`。

```bash
cd emu
python fr_selftest.py          # CPU 核心 54 条
python frbox_selftest.py       # 整机 345 条（自检不过时，取证脚本结论无意义）

python -m frbox -M help                              # 列出机器
python -m frbox -M d300-a -c "bp 0xFE50C;c;info"     # A 段跑到启动链尽头
python -m frbox -M d300-b -c "bp 0x407D8;c;info"     # B 段跑到复位链尽头
python -m frbox -M d300-a -S                         # 进入 monitor 交互
```

常用参数：`-M d300-a|d300-b`、`-kernel PATH`、`-S`、`-c "cmd;cmd"`、`-d <日志类别>`、`-D <file>`、`-max-steps N`、`--clk-lock N`、`--poke ADDR=VAL[:SIZE]`、`--latch ADDR=VAL[:N]`、`--task ENTRY:SP:ARG:STOPPC`、`--itron`。monitor 命令、快照格式与分层设计见 [`docs/03-frbox.md`](docs/03-frbox.md)。

速度参考：单线程 CPython 3.13 约 30,000–43,000 步/秒；长实验优先用快照：

```bash
python -m frbox -M d300-b -c "bp 0x407D8;c;savevm b_base.snap"
python -m frbox -M d300-b -c "loadvm b_base.snap;step 100000;info"
```

---

## 3. 已退场：NikonEmulator 函数级线（历史）

早期曾使用 JDK 8 + 上游 NikonEmulator + 5 处上游补丁 + `drivers/` 驱动层做函数级分析（`D300Draw` 显示管线、`D300Isr` 中断注入、`D300Cover` 覆盖率、`D300Clock`/`D300Flag`/`D300Key`/`D300Press`）。**该线的 `drivers/`、`patches/`、`tools/build_emu.sh`、`tools/analyze_cover.py` 及相关反汇编压缩包已不在当前仓库**，相关命令与 mode 表仅保留在历史归档中：

- 全文快照：[`docs/archive/build-historical.md`](docs/archive/build-historical.md)
- 历史问题台账：[`docs/archive/known-issues-history.md`](docs/archive/known-issues-history.md)

当前请使用 QEMU 线（`qemu-fr/`）与 `results/analysis/` 中的最新探针/报告。

---

## 4. 复现结论时容易踩的坑

- **CPU 地址 ≠ 文件偏移**：B 段基址 `0x40000`、A 段基址 `0x80000`，读固件文件先减基址。
- **μITRON 参数寄存器不同**：`wai_flg`/`twai_flg` 的 flag 号在 R5，`set_flg`/`clr_flg` 的 flag 号在 R4。
- **FR 位操作立即数是掩码，不是位号**；中断向量表为倒序 `TBR + (255 - n) * 4`。
- **trace 窗口必须确认未截断**：零命中结论前先确认 trace 没有提前截断（Round 16 的 10M trace 曾误判 Task1 未续跑，Round 17 用 40M trace 更正）。
- 更多方法论陷阱与当前开放问题见 [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) 与 [`docs/archive/known-issues-history.md`](docs/archive/known-issues-history.md)。