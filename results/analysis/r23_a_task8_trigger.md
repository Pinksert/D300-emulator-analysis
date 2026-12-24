# R23-A Task8 创建链触发通道定位（vec 0x13/0x14/0x19/0x1A · 端口 0x40/0x41/0x43/0x56/0x57 · 位图 0x41A56）

- 探针：`qemu-fr/tools/probe_r23_a_task8_trigger.py`
- 数据：`results/analysis/artifacts/r23_a_task8_trigger/r23_a_task8_trigger.json`
- 固件：`data/A3000111.bin`（基址 0x80000，TBR 0xFFC00）；QEMU `/home/poohfch/qemu/build-fr/qemu-system-fr`（本轮未改任何 C/H）
- 计数：**PASS 36 / FAIL 0 / INFO 11**（静态断言 8，动态断言 28；INFO 含 3 条静态普查 + 8 条动态用例快照）
- 基线继承：Round 22-A/C 已证实的事实（Task8 TCB 0x45B30 休眠 0x10、两路回调/注册器/槽/ICR 地址、0x560 簇）不再重复验证，直接作起点。

## 1. 结论速览

1. **四个目标向量在现有 oracle 与 QEMU A 侧模型里都没有已知 raise 者**：oracle `emu/frbox/` 真实器件只绑 0x18（tick18）、0x23（evt）、0x2B（irq2b）；QEMU A 侧 `d300_a_init` 请求的字面量向量为 0x1E/0x23/0x24/0x3C（节拍向量由 env 配置为 0x2B/0x18/0x3F），均不含 0x13/0x14/0x19/0x1A。
2. **0x41/0x43 与 0x56/0x57 是两组“中断使能/屏蔽”形状的直页端口**：分别由注册器 0x0AD58E（0x13/0x14 通道）与 0x0AD67C（0x19/0x1A 通道）做 RMW 位操作；0x40 仅被启动零初始化例程写 0 一次。端口的**真实硬件位语义（使能/屏蔽/状态/写 1 清）与所属硅片模块，固件侧证据不足，未定位**。
3. **位图 0x41A56 是一个 16 位字**（低字节 0x41A56，高字节 0x41A57）。静态普查在 Task8/回调/helper 簇内解析出的位操作写者见 §2.5；自然 idle 快照 `0x41A56=0x00, 0x41A57=0x20`，回调 B 判 bit6（0x40）、回调 A 判 bit7（0x80）均为 0，两路闸门都不通过。
4. **动态复核（base / xfer_both 两组，trace 均未截断）**：vec 0x13/0x14/0x19/0x1A 受理 0 次；entry8 / cb_a / cb_b / sta_a / sta_b 命中 0；槽位维持 `0x3F028=0x0ACBDA、0x3F02C=0、0x3F040=0x0ACAFE、0x3F044=0`；TCB 状态字 0x10、栈块全 0。与 Round 22-A 一致。
5. **可落地的默认关模型规格：本轮证据不足，不产出寄存器面规格**。现有证据只支持“两组未建模直页端口 + 两个未建模向量，自然 idle 期间无事件”的保守默认关（不建 MMIO、不 raise 向量）。缺的具体证据见 §5。

## 2. 静态普查（ROM A3000111.bin）

### 2.1 向量表 / 槽 / ICR 复核（PASS ×4）

| vec | 跳板槽 TBR+… | 跳板值 | RAM 槽 | ICR | 自然 idle ICR |
|-----|--------------|--------|--------|-----|---------------|
| 0x13 | 0xFFD04 | 0x080A54 | 0x3F028 | 0x44C | 0x1A |
| 0x14 | 0xFFD08 | 0x080A86 | 0x3F02C | 0x450 | 0x1F |
| 0x19 | 0xFFD1C | 0x080B78 | 0x3F040 | 0x464 | 0x1F |
| 0x1A | 0xFFD20 | 0x080BA6 | 0x3F044 | 0x468 | 0x1F |

跳板值与 R22-A 记录一致；0x44C=0x1A 为待处理向量号（0x13 通道挂起位），其余 ICR 槽 0x1F 为空闲/未挂起形态。

### 2.2 注册器 0x0AD58E（vec 0x13/0x14，端口 0x41/0x43）位语义

入参约定（反汇编自函数体）：r4=通道号（1/2/3），r5=子类型，r6=回调指针，r7=槽址。掩码按 `fr_emu.py` 位操作语义还原（立即数是掩码，不是位号；`...L` 低半字节、`...H` 高半字节）：

| PC | 指令 | 端口 | 掩码/方向 | 固件侧动作 |
|----|------|------|-----------|------------|
| 0x0AD5AA | bandl #7 | 0x41 | 0xF7，清位 | `[0x41] &= 0xF7`（清 bit0/1/2） |
| 0x0AD5B4 | borh #12 | 0x43 | 0xC0，置位 | r5==1 分支：`[0x43] \|= 0xC0`（置 bit6/7） |
| 0x0AD5B8–5C6 | ldub/and/or/stb | 0x43 | 0x3F/0x02，RMW | r5!=1 分支：`[0x43] = ([0x43] & 0x3F) \| 0x02`（清高两位、置 bit1） |
| 0x0AD5CC | borl #8 | 0x41 | 0x08，置位 | `[0x41] \|= 0x08`（置 bit3） |
| 0x0AD5D4 | bandl #7 | 0x41 | 0xF7，清位 | 通道 2 分支：`[0x41] &= 0xF7` |
| 0x0AD5E6 | borl #8 | 0x41 | 0x08，置位 | 通道 3 分支：`[0x41] \|= 0x08` |

另有槽写：r6≠0 时写入 r7（0x3F028/2C 对应通道）；通道 2 把槽清 0。**端口 0x41 的 bit3（0x08）在“注册成功”分支被置位，bit0/1/2 在重配时被清；0x43 的 bit6/7 与 bit1 按子类型互斥改写。** 这些位是使能、屏蔽还是状态位，固件内无旁证，未定位。

### 2.3 注册器 0x0AD67C（vec 0x19/0x1A，端口 0x56/0x57）位语义

| PC | 指令 | 端口 | 掩码/方向 | 固件侧动作 |
|----|------|------|-----------|------------|
| 0x0AD684 | bandl #13 | 0x57 | 0xFD，清位 | 清 bit1 |
| 0x0AD686 | bandl #7 | 0x57 | 0xF7，清位 | 清 bit2 |
| 0x0AD68C | bandl #3 | 0x56 | 0xF3，清位 | 清 bit2/3 |
| 0x0AD692 | bandh #14 | 0x57 | 0xEF，清位 | 清 bit7 |
| 0x0AD6A2 | bandl #11 | 0x57 | 0xFB，清位 | 清 bit3 |
| 0x0AD6E0 | borl #8 | 0x57 | 0x08，置位 | 置 bit3 |
| 0x0AD6E2 | borl #2 | 0x57 | 0x02，置位 | 置 bit1 |
| 0x0AD6E4 | borl #1 | 0x57 | 0x01，置位 | 置 bit0 |

子类型 r5=1/2/3/4 分别经 r13/dmovh 载入 16 位常量 `0x04E1 / 0x1869 / 0x61A7 / 0xC34F`（r5 §1.4 已记：目的半字节直页寄存器未完全解析）。动态 watch 末态 0x57=0x0B（0x08|0x02|0x01），与上表置位序列吻合。**四个比较/重载常量的形态接近定时器/捕获通道，但硅片模块身份无证据。**

### 2.4 init 簇 0x0ACFEC 调用链

- 0x0AD016 call:d → **0x0AD408**（helper；内部 0x0AD418/0x0AD424 两处 call 到 0x0AD67C，注册器 B）
- 0x0AD020 call:d → **0x0AD58E**（注册器 A）
- init 簇本体（0x0ACFEC–0x0AD02C）无直接端口 RMW 站点；0x56/0x57 的首次配置经 0x0AD408→0x0AD67C 一跳到达。

### 2.5 位图 0x41A56（16 位字）写者/读者普查

别名跟踪全 ROM：站点合计 151（位操作/RMW/整字写候选 40，读测试候选 49）。**注意**：跟踪器对整字 `st/sth/stb` 存在寄存器复用导致的假阳性（如 0x0ACBDA 入口压栈、0x0AD69C 槽写被误标到 0x41A56）；下表只列 Task8/回调/helper 簇内**已人工复核到位操作掩码**的站点，完整候选清单见 JSON `static.bitmap`。

| PC | 函数归属 | 指令 | 字节 | 掩码 | 方向 |
|----|----------|------|------|------|------|
| 0x0ACB20 | CB_A 0x0ACAFE | borh #2 | 0x41A56 | 0x20 | 置 bit5 |
| 0x0ACB22 | CB_A | bandh #3 | 0x41A56 | 0x3F | 清 bit4/5 |
| 0x0ACBB4 | CB_A | borh #4 | 0x41A56 | 0x40 | 置 bit6 |
| 0x0ACC0A | CB_B 0x0ACBDA | borh #2 | 0x41A56 | 0x20 | 置 bit5 |
| 0x0ACC0C | CB_B | bandh #3 | 0x41A56 | 0x3F | 清 bit4/5 |
| 0x0ACC22 | CB_B | borh #8 | 0x41A56 | 0x80 | 置 bit7 |
| 0x0ACC50 | Task8 体 0x0ACC32 | bandl #0 | 0x41A56 | 0xF0 | 清低 nibble |
| 0x0ACEA2 | helper 0x0ACE86 | borl #10 | 0x41A56 | 0x0A | 置 bit1/3 |
| 0x0ACEDA | helper 0x0ACEAC | borl #10 | 0x41A56 | 0x0A | 置 bit1/3 |
| 0x0AD322 | helper 0x0AD308 | borl #9 | 0x41A56 | 0x09 | 置 bit0/3 |
| 0x0AD35A | helper 0x0AD34C | borl #9 | 0x41A56 | 0x09 | 置 bit0/3 |
| 0x0AD3FA | helper 0x0AD3E4 | borl #8 | 0x41A56 | 0x08 | 置 bit3 |
| 0x0AD416 | helper 0x0AD408 | bandh #14 | 0x41A56 | 0xEF | 清 bit7（高字节侧） |
| 0x0AD422 | helper 0x0AD408 | borh #1 | 0x41A56 | 0x10 | 置 bit4 |
| 0x0AD442 | func 0x0AD430 | borl #12 | 0x41A56 | 0x0C | 置 bit2/3 |
| 0x0AD468 | func 0x0AD430 | bandh #11 | 0x41A56 | 0xBF | 清 bit5/6/7 |
| 0x0AD4DA | helper 0x0AD4CC | bandl #7 | 0x41A56 | 0xF7 | 清 bit0/1/2 |
| 0x0AD4E6 | helper 0x0AD4CC | borl #8 | 0x41A56 | 0x08 | 置 bit3 |
| 0x0AD66E | helper 0x0AD662 | borl #8 | 0x41A56 | 0x08 | 置 bit3 |
| 0x0AD672 | helper 0x0AD662 | borh #8 | 0x41A57 | 0x80 | 置高字节 bit7 |

读测试（闸门）站点：CB_A 0x0ACB08 btsth #8（bit7=0x80）、0x0ACB7E btsth #2（bit5）、0x0ACB8A btsth #4（bit6）；CB_B 0x0ACBFC btsth #4（bit6=0x40）；Task8 体 0x0ACC72/0x0ACC8C btstl #8（bit3）；helper 0x0AD378 btstl #1（bit0）、0x0AD380 btsth #4（0x41A57 bit6）。

自然 idle 快照：`0x41A56=0x00`、`0x41A57=0x20`，0x41A58–0x41A63 全 0。bit6/bit7 均为 0。

## 3. 外设身份普查

### 3.1 Oracle `emu/frbox/` 器件清单（静态扫描）

| 文件 | 绑定向量 | 直页/端口范围 | 备注 |
|------|----------|----------------|------|
| dev_timer.py | — | 0x10–0x17 | 重载定时器桩，真机频率/身份未证（KI#191） |
| dev_serial.py | — | 0x60–0x67 | UART 桩；0x60 实为事件状态字节 |
| dev_evt.py | 0x23 | — | 事件槽分发 0x3F074 |
| dev_irq2b.py | 0x2B | — | 自动节拍 |
| dev_tick18.py | 0x18 | — | 内核 tick |
| dev_dispatch.py / dev_prio.py | — | 0x44 / 0x3F4–0x3FF | 调度请求 / 优先级编码器 |
| dev_xfer.py / dev_dual60.py / dev_expeed.py / dev_ctrl40.py / dev_ctrl50.py / dev_hwcnt.py / dev_clk.py | — | 见各文件 | 不绑目标向量 |
| **dev_bits.py** | **0x13, 0x19** | 直接写位图 0x41A56 | **合成事件桩（BitEvent），不是物理器件模型**：它自己写位图再 raise_irq，raise 的向量不构成真实外设身份证据；0x14/0x1A 无任何 oracle 桩 |

### 3.2 QEMU A 侧模型清单（`qemu-fr/hw/fr/*.c` 静态扫描）

- MMIO 基址：`0xAF, 0x174, 0x3F4, 0x524, 0x534, 0x590`（另有 UART 0x60/0x80/0x90、调度 0x44）。
- `fr_request_irq` 字面量向量：`0x1E`（D592）、`0x3C`（CF）、`0x23/0x24`（UART rx）；节拍向量 env 可配（0x2B / 0x18 / 0x3F）。
- **目标向量 0x13/0x14/0x19/0x1A 在 C 侧无任何请求点（PASS）**；低 4K 0x40/0x41/0x43/0x56/0x57 在 QEMU A 侧与 oracle frbox 都未映射（影子 RAM），与 R22-C 结论一致。

### 3.3 形态推断与无证据项

- **形态线索**：0x0AD67C 按子类型载入四个 16 位比较常量，0x57 做使能位 RMW，接近“定时器/输入捕获通道 + 中断屏蔽”；0x0AD58E 的 0x41/0x43 是另一组使能/屏蔽寄存器。两组各挂两个相邻向量（0x13/0x14、0x19/0x1A），形态上像双通道器件。
- **无证据（未定位）**：① 硅片模块名（定时器/串口/GPIO/边沿中断均无固件或手册旁证）；② 每个端口 bit 的真实方向（使能/屏蔽/状态/写 1 清）；③ 哪个物理事件在何时 raise 哪个向量；④ 0x14/0x1A 第二通道为何槽位留空（注册器通道 2 清槽，未见调用方）。

## 4. 动态实证（WSL 真实 QEMU，只读；两组用例）

用例：`base`（A 侧既有自然 idle：ADC/TICK=0x2B/DISP/UART1/D592/AF）；`xfer_both`（+ XFER524/534）。trace 上限 20,000,000 步，两组均未截断（19.998M / 19.998M 步）。未写 RAM、未注入 IRQ、未伪造事件。受理计数随运行时长小幅波动，下表为本快照值。

### 4.1 受理计数 / 快照

| 项 | base | xfer_both |
|----|------|-----------|
| 受理向量 | 2B=1737, 3F=45, 23=7, 1E=7 | 2B=1737, 3F=47, 23=7, 1E=7 |
| vec 0x13/0x14/0x19/0x1A 受理 | 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 |
| entry8 / cb_a / cb_b / sta_a / sta_b | 0 / 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 / 0 |
| 槽 0x3F028 / 0x3F02C / 0x3F040 / 0x3F044 | 0x0ACBDA / 0 / 0x0ACAFE / 0 | 同左 |
| TCB8 状态字 w2 | 0x00000010 | 0x00000010 |
| 栈块 0x4699C | 全 0 | 全 0 |
| 位图 0x41A56/57 | 0x00 / 0x20 | 0x00 / 0x20 |

### 4.2 候选端口 watch（R/W 双记；PC 为 TB 起点近似值）

| 端口 | 写次数 | 读次数 | 写者 PC 来源 | 写值序列 |
|------|--------|--------|--------------|----------|
| 0x40 | 1 | 0 | 0x080354（启动直页零初始化例程） | 0x00 |
| 0x41 | 4 | 3 | 0x080352（boot 零初始化）、0x0A8248（0x560 簇初始化，R22-C）、0x0AD5AA / 0x0AD5CC（REG1314） | 0x00, 0x00, 0x00, 0x08 |
| 0x43 | 3 | 2 | 0x08035A（boot 零初始化）、0x0A8262（0x560 簇）、0x0AD5B4（REG1314） | 0xFF×3（影子 RAM RMW 旧值，非编程值） |
| 0x56 | 2 | 1 | 0x08037C（boot 零初始化）、0x0AD68C（REG191A） | 0x00, 0x00 |
| 0x57 | 8 | 7 | 0x08037C（boot 零初始化）、0x0AD684/86/92/A2/E0/E2/E4（REG191A） | 0x00×5, 0x08, 0x0A, 0x0B |

两组用例端口 watch 序列完全一致；xfer524/534 开关不改变 0x40–0x57 访问形态。0x43 的 0xFF 是影子 RAM 未映射读回 0xFF 参与 RMW 的旧值，不代表固件编程值。

## 5. 遗留缺口（要把默认关模型升级为有规格的器件模型，还缺）

1. **硅片身份旁证**：需要 FR30/尼康机身相关的寄存器手册、B 固件同构端口对拍（B 侧是否有同址器件被建模）、或更多 ROM 内调用方（0x0AD58E 的 10 个调用方、0x0AD67C 的 7 个调用方，R22-A §2.1）逐个人工复核用途。
2. **位语义方向**：0x41/0x43/0x56/0x57 各 bit 是中断使能、屏蔽、状态挂起还是写 1 清，需对照真实硬件读数或手册；当前仅有固件 RMW 序列。
3. **事件源**：哪个外设动作把 0x41A56 bit6/bit7 置位并触发 vec 0x13/0x19；0x14/0x1A 通道何时启用。自然 idle 与 xfer 开关组合均未复现。
4. **0x57 比较常量落点**：0x04E1/0x1869/0x61A7/0xC34F 写入的半字节寄存器地址未解析（r5 §1.4）。
5. 别名跟踪器对整字写的假阳性需在后续轮次用逐函数控制流复核收敛。

## 6. 复跑方法

```bash
wsl.exe -d Debian -- bash -lc \
  "cd /mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis && \
   PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r23_a_task8_trigger.py"
```

- 临时目录 `/home/poohfch/d300work/r23_a`（mkdtemp 前缀 `r23a_`），trace/log/watch 用例结束即删；`D300_R23A_KEEP=1` 可保留调试。
- 审计：`PYTHONDONTWRITEBYTECODE=1 python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` → **0 FAIL，75 WARN（与基线持平，本探针无新增 WARN）**。
- 本轮未改 `qemu-fr/hw/fr` 任何 C/H，未改既有探针/文档，未执行 git add/commit。
