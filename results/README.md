# results/ —— 分析报告、屏幕画廊与探测产物

本目录放下游产物（不属于 `qemu-fr/` 运行时代码）：专题报告、真实屏幕截图、机器可读 JSON 与历史快照。

## 目录结构

| 路径 | 内容 | 说明 |
| --- | --- | --- |
| [`analysis/`](analysis/README.md) | **主目录**：专题报告 `*.md`（78 篇）+ `ui_gallery.html` + `screens/`（243 张 PNG）+ `artifacts/`（20 个 JSON/日志） | 全部报告的索引见 [`analysis/README.md`](analysis/README.md) |
| [`frbox/`](frbox/Readme.txt) | 历史 `emu/frbox`（纯 Python 原型）跑出的原始输出 137 个文件 | 仅作历史存档，对应命令见 [`frbox/Readme.txt`](frbox/Readme.txt) |
| `ui/`、`ser/` | 运行时临时输出（帧缓冲 dump、串口日志等，本地生成，已 `.gitignore`） | 不入库 |

## 顶层探测文件

| 文件 | 内容 |
| --- | --- |
| [`ptp_probe_report.md`](ptp_probe_report.md) | 真机（V1.10）USB PTP 全量探测报告：44 条命令 / 13 个事件 / 21 个属性，Bootloader 不可经 PTP 读取 |
| `ptp_probe_*.txt`、`ptp_sweep_*.txt`、`ptp_device_info.txt`、`ptp_*.bin` | 上述 PTP 探测的原始响应与扫描数据 |
| `alive_report.md` / `alive_report.log` | 自然启动下 RealOS 活跃任务统计（18/29）与长日志 |
| `expeed_burst_dispatch.*`、`expeed_burst_dump.*` | EXPEED 突发分派 / dump 的早期探测数据 |

## 常见入口

- 看真实固件界面：打开 [`analysis/ui_gallery.html`](analysis/ui_gallery.html)
- 找某条逆向结论或模型说明：按主题查 [`analysis/README.md`](analysis/README.md)
- 找阶段文档 / 升级链归档：见 [`../docs/README.md`](../docs/README.md)