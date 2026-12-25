# Round 32 轻量轮：A 侧事件码 handler 表 18 项、B 侧 (key, handler) 表 64 项与表边界引用

> 2026-12-25。Round 32 四路取证子任务（task8_frame2 / dev700_dispatch / flag9_root / aux_upstream）因墙钟预算耗尽在环境核验后即中止，未产出探针、未运行 QEMU、无动态实证（如实记录）。本文件是协调者手做的**静态只读补充**（读 data/A3000111.bin 与 data/B3000112.bin 原始字节，无 QEMU 运行），外加干净环境 gate 复核。所有结论口径为**静态字节级**，未做动态验证。

## 1. A 侧 flag9 事件码表 handler 全表（code 0x20..0x31，18 项）

文件 A3000111.bin 运行时基址 0x080000（file offset = addr − 0x80000；核验：表内值全部落在 0x0AEBxx–0x0B3Axx 代码域）。
表地址 0x0E6CC8，每项 4 字节大端 handler 地址：

| code | handler | code | handler | code | handler |
|---|---|---|---|---|---|
| 0x20 | 0x0AEBC4 | 0x26 | 0x0AED1E | 0x2C | 0x0B169C |
| 0x21 | 0x0AEC84 | 0x27 | 0x0AF922 | 0x2D | 0x0B146C |
| 0x22 | 0x0B57F8 | 0x28 | 0x0B0314 | 0x2E | 0x0B2EC4 |
| 0x23 | 0x0B5F2C | 0x29 | 0x0B109C | 0x2F | 0x0B3740 |
| 0x24 | 0x0B6B4C | 0x2A | 0x0B130E | 0x30 | 0x0B3850 |
| 0x25 | 0x0B6D66 | 0x2B | 0x0B148A | 0x31 | 0x0B3900 |

- 18 项 handler 都不等于 0x0AD752 / 0x0AD7C0 → 事件码分派器 0x0AEBAA 与 0x0AD7C0 状态分派链**没有直接 handler 关系**（是否经 handler 间接调用 0x0AD752/0x0AD7C0 未查）。
- 表后紧邻还有两项：0x0E6D10 → 0x0B3AFA（code 0x32）、0x0E6D14 → 0x0AF7C6（code 0x33），超出 R31-C 声明范围（0x0E6CC8..0x0E6D0C）；表可能是 20 项或更长，待核。
- A3000111.bin 内不含 0x0E6CC8 / 0x0E6CC0 / 0x0E6CCC 的 4 字节大端立即数（count=0）→ 表基址是计算得到或经指针表，本轮未追。

## 2. B 侧 (key, handler) 表：0x1CA570..0x1CA768，64 项

文件 B3000112.bin 运行时基址 0x040000（file offset = addr − 0x40000；核验：key 0xFD800000 对应文件偏移 0x18A6D0 = 运行时 0x1CA6D0）。
表布局 8 字节/项：key（大端 u32，形如 0xFC/0xFD/0xFE + 2 位十六进制 + 0x0000）+ handler（大端 u32，全部在 0x176F84..0x17926C）。

| addr | key | handler |
|---|---|---|
| 0x1CA570 | FC010000 | 0x176F84 |
| 0x1CA578 | FC020000 | 0x176FFC |
| 0x1CA580 | FE010000 | 0x177080 |
| 0x1CA590 | FE030000 | 0x1771CA |
| 0x1CA5B8 | FC310000 | 0x1774D6 |
| ... | (共 64 项，连续) | ... |
| 0x1CA6C8 | FC5C0000 | 0x17824E |
| **0x1CA6D0** | **FD800000** | **0x17827A** |
| **0x1CA6D8** | **FC810000** | **0x178B92** |
| 0x1CA6E0 | FC820000 | 0x178C00 |
| ... | ... | ... |
| 0x1CA760 | FCFE0000 | 0x1791B4 |
| 0x1CA768 | FCFF0000 | 0x17926C |

- 项数：(0x1CA768 − 0x1CA570) / 8 + 1 = **64 项**；表首 0x1CA570、表尾 0x1CA768（首项 0x1CA760 与表尾 0x1CA768 相邻，表明表尾就是最后一项）。0x1CA4C8..0x1CA508 附近 3 条命中（handler=0x1F0000）为邻表噪声，不属于本表。
- 两个目标入口：0x17827A（key 0xFD800000）、0x178B92（key 0xFC810000）各仅一次，位于 0x1CA6D0/0x1CA6D8（与 R31-B 的 0x1CA6B0 表域口径一致）。
- 表内地址 0x1CA6D0 / 0x1CA6D8 在 B 固件中无立即数引用；**表边界立即数**只出现 4 次：
  - 0x1CA568 @ 0x17829C、0x1CA560 @ 0x1782B2（均在 handler 0x17827A 体内邻域，形如 ldi r1/u 立即数）
  - 0x1CA570（表首）@ 0x1792AA：前文 0x179270 段含 ldi r12=0x175A82 → 后接 ldi r4=0x1CA570 → 调用
  - 0x1CA778（表尾+0x10）@ 0x178FE6：前文 0x178FD8 段读 0x9F59EE68 后 ldi r8=0x1CA778、ldi r12=0x175A82 → 调用
- **候选 walker**（未闭环，待下一轮静态解码/动态验证）：
  - #1 0x179270 段（约 0x179262..0x1792B8）：引用表首 0x1CA570，并调用已知等待器入口 0x175A82；
  - #2 0x178FD8 段（约 0x178FB8..0x178FF4）：引用表尾 0x1CA778、读 0x9F59EE68，并调用 0x175A82。
  - 两段都调用 0x175A82，提示 walker 可能逐项调用等待器/比较 key；loop 结构与函数起点本轮未解码，**不得**当作已证实调用者。
- 其他指向 0x1CA4xx/0x1CA5xx 的立即数（0x1CA400@0x17257C、0x1CA410@0x1733EC、0x1CA518@0x17491C、0x1CA528@0x174814、0x1CA538@0x1746E8、0x1CA548@0x1745A4）属邻表边界，非本表 64 项。

## 3. 验证与边界

- 本轮无新探针、无 PCMon/动态 trace（子任务预算耗尽，如实记录）；以上全部为对 data 下固件镜像的只读字节解析。
- 未改任何 C/H、未重建 QEMU、未改探针/工具。
- 干净环境 gate：见 KNOWN_ISSUES.md 基线与 docs/progress-log.md Round 32（env -u QEMU、VDISPLAY=47、VDISPLAY2=49，避开上轮被占端口 5948）。

## 4. 遗留（下一轮起点）

- R32-A Task8 第二帧：0x0AD0A6/0x0AD0B0 的 R4 快照、0x0AD430/0x0AD442 调用者与第二遍 bit3 时间线、proto 0x4184A 结构、第二遍是否进 0x0AD030 校验（全部未取证）。
- R32-B dev700：按本文件 §2 候选段 0x179270 / 0x178FD8 解码 walker 与表项分派；gate5AB0 bit0 写 watch（0x09 与台账冲突）；0x1706C4/0x1706D2 命中 0 的原因。
- R32-C flag9：0x0AD752 根入口、0x3F4CA 写者、0x44C90+2/0x458D9 写者、0x0AEBAA 调用者（表是否 20 项见 §1）。
- R32-D aux：r11=0x1F40 对象、[R14+27] 栈帧字节、[0x84A1] 写者、最早未通过门（全部未取证）。
