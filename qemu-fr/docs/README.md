# qemu-fr/docs/ —— 工程与逆向专题文档

`qemu-fr/`（QEMU `fr-softmmu` 唯一运行时）的工程交接、设备验收与逆向专题。按主题报告见 [`../../results/analysis/README.md`](../../results/analysis/README.md)，阶段归档见 [`../../docs/README.md`](../../docs/README.md)。

| 文档 | 内容 |
| --- | --- |
| [`code-review-handover.md`](code-review-handover.md) | **工程交接总文档**（2300 行）：代码审查范围、§9.1–§9.39 逐轮「新能力 + 默认开关 + 探针 + 证据」记录，新增功能先看这里 |
| [`realos-dispatch.md`](realos-dispatch.md) | **RealOS 调度追踪长文**（9150 行）：自然启动、任务/事件/标志位、显示与升级链的逐节实测记录（§1–§158） |
| [`display-controller.md`](display-controller.md) | 显示控制器 `0x40040000` / DMA 块 `0x40020000` 实测档案；逐字节抓包见 [`display-init-capture.txt`](display-init-capture.txt) |
| [`expeed-link.md`](expeed-link.md) | EXPEED / 显示链路：有代码证据的事实与下一步 |
| [`insn-coverage.md`](insn-coverage.md) | 指令分布与执行覆盖度（168/168 覆盖总账的第二验收维度） |
| [`device-acceptance.md`](device-acceptance.md) | 设备模型的验收与「35/35 盲区」：哪些设备靠 35/35 覆盖、哪些只能靠定向 gate |
| [`device-env-vars.md`](device-env-vars.md) · [English](device-env-vars.en.md) | 全部外设环境变量 `D300_*` 与调试属性参考表（从根 README 移出，按 Flash/显示 DMA/CF/串口/按键分类） |
| [`tools-inventory.md`](tools-inventory.md) · [English](tools-inventory.en.md) | `qemu-fr/tools/` 完整工具与探针清单（从根 README 移出，含各类断言数） |
| [`gate-and-boot-stub.md`](gate-and-boot-stub.md) | 权限门 `0x9F59EE68` 追踪 + boot stub 复现 |
| `display-init-capture.txt` | 显示控制器初始化抓包（266 个地址） |
| `ui-*.png` | 屏显重建阶段的 UI 示意图（help / lcd-model / playback / popup / reconstruction / retouch / scrolled / selection-row2 / setup / shot / tabs） |