# -*- coding: utf-8 -*-
"""FR 串口（UART）模型 —— 直接页 0x60–0x67。

已知事实（来自对 1.11 固件的实测，见报告 V3）：
  * 串口中断 0x1B 的 ISR 在 0x0012FDB4，它先读 0x60，`(值 & 0xE0) == 0` 就直接返回；
    非零时再读 0x62，然后 `sys_set_flg(flag=3, pattern=0x20)`。
  * 0x60 = 0 时走另一支，读 0x61。
  * 直接页 0x64 在固件里没有任何访问（视为未映射）。

由上述行为反推的寄存器布局（**属推断**，厂商未公开）：
  0x60 SSR  状态：bit7 ORE 溢出 / bit6 RDRF 收到数据 / bit5 TDRE 发送就绪
  0x61 TDR  发送数据（写即发）
  0x62 RDR  接收数据（读即取走一个字节）
  0x63 SCR  控制（bit1 TXE / bit0 RXE）
  0x64      —— 未映射
  0x65 SMR  模式（波特率/时钟源，只有符号意义）
  0x66/0x67 波特率分频（低/高字节）

只所以把 bit5–7 当作「事件汇总」，是因为 ISR 用的就是掩码 0xE0 一次判完；
三个位各自的名字是推断，掩码本身是实测。

⚠️ **2026-12-15 复核（QEMU 侧对拍时发现，未改本文件行为）**

`qemu-fr/tools/insn_diff.py` 把 QEMU 与 frbox 逐字段对拍时发现：`@dir` 指向 `0x60` 时
本模型读回 `0x2000`（= SSR 的 `0x20`，TDRE），QEMU 的同址读回 0。追到固件后判：
**这套 UART 布局是误模，`0x60` 是事件状态字节**。依据（全部来自 B 段固件反汇编）：

* `0x12FDB4` 是 vec 0x1B 的 ISR，也是**全镜像唯一**碰直接页 `0x60–0x67` 的代码点
  （`ldi:20 #0x62` 全镜像只出现 1 次，就在 `0x12FDDA` 的应答处）；
* 它只做三件事：读 `u8[0x60]` 判 `&0xE0`、`bandl #0xB, @0x62` 清 bit2 应答、`set_flg(3,0x20)`；
  **没有**"写数据 → 轮询发送就绪 → 写下一个"的发送环，也没有把 `0x62` 当接收字节流的消费者；
* 无事件支读 `u8[0x61]` 后**立刻丢弃**该值（`0x12FDF8` 用 RAM `0x9F58DA86` 的索引覆盖 r0），
  说明那次读只为副作用；
* 因此 `SSR` 复位成 `0x20`（TDRE=1）是**凭空**的：无事件时 bits5..7 应为 0，
  否则 ISR 每次进都判"有事件"。

**已按上述对照修了复位值**（2026-12-15）：`self.ssr` 的初值/复位值 `TDRE(0x20)` → `0x00`。
四方对照（`qemu-fr/tools/probe_vec1b.sh`）证明改动方向正确且不过头：

| 配置 | 有事件支 | 无事件支 |
|---|---|---|
| QEMU 不开 EVT（空闲） | 0 | 1 |
| QEMU `D300_EVT=1` | 1 | 0 |
| 本模型，空闲（修后） | 0 | 1 |
| 本模型，`push_rx(0x41)` 后 | 1 | 0 |

即：空闲时不再虚报事件，真收到字节时仍然报。详见 `qemu-fr/docs/insn-coverage.md` §7.1。「裁定」。
"""

from collections import deque

from .device import Device


class SerialIf(Device):
    name = "serial"

    SSR = 0x00
    TDR = 0x01
    RDR = 0x02
    SCR = 0x03
    SMR = 0x05
    BRGL = 0x06
    BRGH = 0x07

    ORE = 0x80
    RDRF = 0x40
    TDRE = 0x20

    def __init__(self, machine=None, irq_line=None, tx_sink=None, rx_capacity=4096,
                 default_byte_cycles=10, tx_irq_on_done=False):
        self.irq_line = irq_line
        self.tx_sink = tx_sink
        self.rx_capacity = rx_capacity
        self.default_byte_cycles = max(1, int(default_byte_cycles))
        self.tx_irq_on_done = bool(tx_irq_on_done)
        self.tx = bytearray()
        self.rx = deque()
        self.rx_staged = deque()
        # 2026-12-15：复位**不**置 TDRE。
        # 依据（`qemu-fr/tools/probe_vec1b.sh` 的三方对照）：vec 0x1B 的 ISR 用
        # `u8[0x60] & 0xE0` 判"有没有事件"，把它当**事件位**用；置 TDRE 会让 ISR
        # 每次都判"有事件"，模型**永远表示不出正常空闲态**。
        # 实测：旧值(0x20) → ISR 走"有事件支"0x12FDDA；改 0 后 → 走"无事件支"0x12FDEE，
        # 与 QEMU 默认（0x60 读 0）一致。TX 真正发完后 `_tick` 仍会置 TDRE。
        self.ssr = 0x00
        self.scr = 0x00
        self.smr = 0x00
        self.brg = 0x0000
        self.tx_rem = 0
        self.rx_rem = 0
        self.overruns = 0
        self.tx_count = 0
        self.rx_count = 0
        self.open_bus_reads = 0
        super().__init__(machine)

    def reset(self):
        self.tx = bytearray()
        self.rx.clear()
        self.rx_staged.clear()
        # 2026-12-15：复位**不**置 TDRE。
        # 依据（`qemu-fr/tools/probe_vec1b.sh` 的三方对照）：vec 0x1B 的 ISR 用
        # `u8[0x60] & 0xE0` 判"有没有事件"，把它当**事件位**用；置 TDRE 会让 ISR
        # 每次都判"有事件"，模型**永远表示不出正常空闲态**。
        # 实测：旧值(0x20) → ISR 走"有事件支"0x12FDDA；改 0 后 → 走"无事件支"0x12FDEE，
        # 与 QEMU 默认（0x60 读 0）一致。TX 真正发完后 `_tick` 仍会置 TDRE。
        self.ssr = 0x00
        self.scr = 0
        self.smr = 0
        self.brg = 0
        self.tx_rem = 0
        self.rx_rem = 0
        self.overruns = 0
        self.tx_count = 0
        self.rx_count = 0
        self.open_bus_reads = 0

    def byte_cycles(self):
        """按 BRGL/BRGH 计算一帧（默认 10 bit）所需周期数。"""
        if self.brg > 0:
            return (self.brg + 1) * 10
        return self.default_byte_cycles

    def schedule_rx(self, data):
        """按波特率节拍分批送入接收队列（每 byte_cycles() 周期送达 1 字节）。"""
        if isinstance(data, int):
            data = bytes([data & 0xFF])
        for b in data:
            self.rx_staged.append(b & 0xFF)
        if self.rx_staged and self.rx_rem <= 0:
            self.rx_rem = self.byte_cycles()

    def tick(self, cycles=1):
        """推进波特率移位定时：发送完成恢复 TDRE，定时接收到达置 RDRF 并拉中断。"""
        if cycles <= 0:
            return
        if self.tx_rem > 0:
            self.tx_rem -= cycles
            if self.tx_rem <= 0:
                self.tx_rem = 0
                self.ssr |= self.TDRE
                if self.tx_irq_on_done and (self.scr & 0x02):
                    self.raise_irq(self.irq_line)
        if self.rx_staged:
            self.rx_rem -= cycles
            while self.rx_staged and self.rx_rem <= 0:
                b = self.rx_staged.popleft()
                if len(self.rx) >= self.rx_capacity:
                    self.overruns += 1
                    self.ssr |= self.ORE
                else:
                    self.rx.append(b)
                    self.rx_count += 1
                    self.ssr |= self.RDRF
                    self.raise_irq(self.irq_line)
                if self.rx_staged:
                    self.rx_rem += self.byte_cycles()
                else:
                    self.rx_rem = 0

    # ---- 外部接口（给测试/监视器注入数据）----
    def push_rx(self, data):
        """往接收队列塞字节，并像真硬件一样置 RDRF、拉中断线"""
        if isinstance(data, int):
            data = bytes([data & 0xFF])
        for b in data:
            if len(self.rx) >= self.rx_capacity:
                self.overruns += 1
                self.ssr |= self.ORE
                continue
            self.rx.append(b)
            self.rx_count += 1
        if self.rx:
            self.ssr |= self.RDRF
            self.raise_irq(self.irq_line)
        self.dbg(f"注入接收 {len(data)} 字节，队列 {len(self.rx)}")

    def pop_tx(self):
        out = bytes(self.tx)
        self.tx.clear()
        return out

    # ---- 总线接口 ----
    def read(self, off, size):
        if size > 1:                       # 多字节访问按大端逐字节拼（与总线口径一致）
            v = 0
            for i in range(size):
                v = (v << 8) | (self.read(off + i, 1) & 0xFF)
            return v
        if off == self.SSR:
            self.dbg(f"读 SSR = 0x{self.ssr:02X}")
            return self.ssr
        if off == self.RDR:
            if self.rx:
                b = self.rx.popleft()
                if not self.rx:
                    self.ssr &= ~self.RDRF
                self.dbg(f"读 RDR = 0x{b:02X}（剩 {len(self.rx)}）")
                return b
            self.dbg("读 RDR 但队列空")
            return 0x00
        if off == self.SCR:
            return self.scr
        if off == self.SMR:
            return self.smr
        if off == self.BRGL:
            return self.brg & 0xFF
        if off == self.BRGH:
            return (self.brg >> 8) & 0xFF
        self.open_bus_reads += 1
        self.dbg(f"读未映射寄存器 0x{0x60 + off:02X}")
        return 0x00

    def write(self, off, size, val):
        if size > 1:                       # 多字节访问按大端逐字节拆（与总线口径一致）
            for i in range(size):
                self.write(off + i, 1,
                           (val >> (8 * (size - 1 - i))) & 0xFF)
            return
        val &= 0xFF
        if off == self.TDR:
            self.tx.append(val)
            self.tx_count += 1
            self.ssr &= ~self.TDRE
            self.tx_rem = self.byte_cycles()
            if self.tx_sink is not None:
                self.tx_sink(bytes([val]))
            self.dbg(f"发送 0x{val:02X} ({chr(val)!r})" if 32 <= val < 127 else f"发送 0x{val:02X}")
            return
        if off == self.SCR:
            self.scr = val
            self.dbg(f"SCR ← 0x{val:02X}")
            return
        if off == self.SMR:
            self.smr = val
            self.dbg(f"SMR ← 0x{val:02X}")
            return
        if off == self.BRGL:
            self.brg = (self.brg & 0xFF00) | val
            return
        if off == self.BRGH:
            self.brg = (self.brg & 0x00FF) | (val << 8)
            return
        self.dbg(f"写未映射寄存器 0x{0x60 + off:02X} ← 0x{val:02X}")

    # ---- 视图 ----
    def state(self):
        return {
            "SSR": f"0x{self.ssr:02X}",
            "TX": f"{self.tx_count} 字节",
            "RX": f"{len(self.rx)} 待取 / 累计 {self.rx_count}",
            "SCR": f"0x{self.scr:02X}",
        }
