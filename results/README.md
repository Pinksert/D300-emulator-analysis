# results/ —— 分析报告、屏幕画廊与探测产物

本目录放下游产物（不属于 `qemu-fr/` 运行时代码）：专题报告、真实屏幕截图、机器可读 JSON、真机 PTP 探测与历史快照。顶层只保留分类目录与说明，原始文件已按用途归档到子目录。

## 目录结构

| 路径 | 内容 | 说明 |
| --- | --- | --- |
| [`analysis/`](analysis/README.md) | **主报告目录**：121 篇专题报告 `*.md`（不含目录 README）+ [`ui_gallery.html`](analysis/ui_gallery.html) + `screens/`（243 张 PNG）+ `artifacts/`（124 个 JSON/日志，含 `r3_*`–`r17_*` 子目录）+ `round2_logs/` | 全部报告的主题索引见 [`analysis/README.md`](analysis/README.md) |
| [`ptp/`](ptp/ptp_probe_report.md) | 真机 V1.10 USB PTP 探测：报告 `ptp_probe_report.md` + 11 个原始响应/扫描/转储文件（`ptp_sweep_*.txt`、`ptp_probe_*.txt`、`ptp_device_info.txt`、`ptp_*.bin`、`ptp_scan_report.txt`） | 报告入口见 [`ptp/ptp_probe_report.md`](ptp/ptp_probe_report.md) |
| [`realos/`](realos/alive_report.md) | 自然启动下 RealOS 活跃任务统计：`alive_report.md`（18/29）与长日志 `alive_report.log` | 由 `qemu-fr/tools/alive_report.sh` 生成并覆盖 |
| [`legacy/`](legacy/expeed_burst_dispatch.txt) | 早期 EXPEED 突发抓包：`expeed_burst_dispatch.{txt,json}`、`expeed_burst_dump.{txt,json}` | 仅作历史对照，见 [`analysis/expeed_7000.md`](analysis/expeed_7000.md) |
| [`frbox/`](frbox/Readme.txt) | 历史 `emu/frbox`（纯 Python 原型）跑出的原始输出 137 个文件 | 仅作历史存档，对应命令见 [`frbox/Readme.txt`](frbox/Readme.txt) |
| [`round2_logs/`](round2_logs) | Round 2 固件升级/Flash 探针原始日志（14 个：`*.log`、`updater_disasm.log`、`cis22_disasm.log`、复现脚本） | 对应报告 [`analysis/flash_upgrade_round2.md`](analysis/flash_upgrade_round2.md) |
| `ui/`、`ser/` | 运行时临时输出（帧缓冲 dump、串口日志等，本地生成，已 `.gitignore`） | 不入库 |

## 常见入口

- 看真实固件界面：打开 [`analysis/ui_gallery.html`](analysis/ui_gallery.html)
- 找某条逆向结论或模型说明：按主题查 [`analysis/README.md`](analysis/README.md)
- 真机 PTP 探测与 Bootloader 边界：[`ptp/ptp_probe_report.md`](ptp/ptp_probe_report.md)
- RealOS 活跃任务状态：[`realos/alive_report.md`](realos/alive_report.md)
- 找阶段文档 / 升级链归档：见 [`../docs/README.md`](../docs/README.md)

> 脚本与报告中的路径已同步到新目录：`emu/probe/*` 默认输出到 `results/ptp/` 或 `results/legacy/`，`qemu-fr/tools/alive_report.sh` 输出到 `results/realos/`。历史归档文档若出现旧的顶层 `results/ptp_*` 路径，按上述目录对应查找即可。