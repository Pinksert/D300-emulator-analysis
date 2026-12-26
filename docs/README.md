# docs/ —— 阶段文档与升级链归档

本目录是 `results/analysis/` 之前的**阶段性文档 / 长文归档**（以 `B3000111.bin` / `B3000112.bin` 的静态分析与系统级追踪为主）。日常逐轮的工程交接与专题细节在 [`../qemu-fr/docs/`](../qemu-fr/docs/)，专题报告在 [`../results/analysis/`](../results/analysis/README.md)。

| 文档 | 内容 | 状态 |
| --- | --- | --- |
| [`cf-fw-update-chain.md`](cf-fw-update-chain.md) | `B3000112.bin` CF 文件 I/O 与固件升级检测链：fs_* API、CF 卡检、升级 12 步（`0x17AC50` → `0x1203CC` 记录区 → `0x14E614` 主升级）静态链与 §6.8–§6.10 实测补充 | 活跃维护 |
| [`natural-boot-cf-trace.md`](natural-boot-cf-trace.md) | 零 `call-on-pc`、零手工改写 RAM 的自然启动到 CF 卡检握手与 `tid=2` 上电任务门控追踪 | 活跃 |
| [`b3000112-diff-audit.md`](b3000112-diff-audit.md) | `B3000112.bin` vs 官方 `B3000111.bin` 全量 diff 与正文 CRC-16/XMODEM 校验和审计 | 存档 |
| [`expeed-blocker.md`](expeed-blocker.md) | EXPEED 串口早期「卡点」复核（第二版，推翻了第一版 `int #0x40` 阻塞结论） | 存档（已被后续模型取代） |
| [`transition-plan.md`](transition-plan.md) | 从「两套实现」收敛到「一套」的过渡计划：`qemu-fr` 当产品、`emu/frbox` 当量具与试错台 | 存档 |
| [`03-frbox.md`](03-frbox.md) | 早期纯 Python 全系统模拟器 frbox 0.34.0 的构造长文（540 KB，历史参考） | 存档 |
| [`progress-log.md`](progress-log.md) | Round 2–20 进展日志：逐轮实证、升级/显示/IPC/按键等子系统摘要（自根目录 README 归档，按时间倒序） | 活跃维护 |
| [`handover-20261226/`](handover-20261226/) | DeepSeek / 双固件 IPC 工作线交接包（2026-12-26）：`README_DEEPSEEK_HANDOVER.md` 与 `d300_known_issues_handover.md`（第 1–29 节逆向/联调记录） | 存档 |
| [`archive/build-historical.md`](archive/build-historical.md) | 根目录 `BUILD.md` 2026-12-24 整理前全文快照：早期 frbox 与 NikonEmulator 环境搭建、驱动与探针手册 | 历史归档 |
| [`archive/known-issues-round-log.md`](archive/known-issues-round-log.md) | 根目录 `KNOWN_ISSUES.md` 2026-12-24 整理前全文快照（含 Round 1–17 原始长记录与旧基线） | 历史归档 |
| [`archive/known-issues-history.md`](archive/known-issues-history.md) | 根目录 `KNOWN_ISSUES.md` 整理前完整历史台账（KI#1–#422，NikonEmulator / frbox 时代，旧编号引用目标） | 历史归档 |
| `oracle.lock` | Oracle 只读锁：`emu/` 子树 tree hash，由 `scripts/check-oracle-frozen.sh` 维护 | 数据文件 |

## 相关入口

- 工程专题（显示控制器、EXPEED 链路、指令覆盖、设备验收、逐轮交接）：[`../qemu-fr/docs/`](../qemu-fr/docs/)
- 专题报告 / 实测数据 / 屏幕画廊：[`../results/analysis/README.md`](../results/analysis/README.md)
- 仓库总览：[`../README.md`](../README.md)