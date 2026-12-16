#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""oracle_infra_test.py —— Oracle 机器/设备层基础设施定向验收。

覆盖：
  F1  串口中断线接到 ICU：push_rx → icu 请求 vec 0x1B；timer 不接线不崩。
  F2  D300B 补 framebuffer RAM：0x9F370000–0x9F54FFFF 可读写、与邻区首尾相接。
  F3  dual60 双通道快照隔离：两个实例名字/键不同，save→改→load 各通道值复原。
  F4  reset() 清 blocked/exited/task_boot：复位后 run() 能正常走步。
  F5  ctrl50/ctrl40 各只在 devices 里出现一次。
  F6  总线重叠检测双向生效（后插区域也不能盖住已有区域）。
  F7  timer 16 位寄存器按大端字节偏移读写；serial 多字节访问按大端逐字节拼接。
  F14 reset() 清总线审计计数与 RAM，并重放 poke。
  F15 mailbox/callback/isr2b 手动挂接模块的 reset()：清运行态、保留配置、不进 devices。

判据来源：总线大端约定（bus.rd/wr 逐字节拼装）、区域首尾相接、快照隔离语义。
本文件不读取修复后的“期望输出”，全部独立计算。

用法：
    python3 tools/oracle_infra_test.py
退出码：0 = 全部 PASS；1 = 有 FAIL。
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)                       # qemu-fr/
ROOT = os.path.dirname(SRC)
sys.path.insert(0, os.path.join(ROOT, "emu"))
sys.stdout.reconfigure(encoding="utf-8")

from frbox.bus import AddressSpace, BusError                  # noqa: E402
from frbox.device import DirectPage                            # noqa: E402
from frbox.dev_serial import SerialIf                          # noqa: E402
from frbox.dev_timer import ReloadTimer                        # noqa: E402
from frbox.machine import create                               # noqa: E402
from frbox import snapshot                                     # noqa: E402

TOTAL = 0
FAIL = []


def check(name, got, want):
    global TOTAL
    TOTAL += 1
    ok = got == want
    if not ok:
        FAIL.append(name)
    print("  %s  %-52s got=%r want=%r"
          % ("OK  " if ok else "FAIL", name, got, want))


def _regions_ok(bus):
    rs = sorted(bus.regions, key=lambda r: r.base)
    for i in range(1, len(rs)):
        if rs[i - 1].end > rs[i].base:
            return False, f"0x{rs[i-1].base:X}+0x{rs[i-1].size:X} > 0x{rs[i].base:X}"
    return True, ""


def test_f1_serial_irq():
    print("\n[F1 串口中断线接到 ICU]")
    m = create("d300-a")
    n0 = m.icu.total_raised
    m.serial.push_rx(0x41)
    check("push_rx 后 icu 累计请求增加", m.icu.total_raised > n0, True)
    check("pending 里出现线 0x1B", 0x1B in m.icu.pending, True)
    check("线 0x1B 绑定向量就是 0x1B",
          m.icu.bindings.get(0x1B, (None,))[0], 0x1B)
    check("CPU 待决队列收到 vec 0x1B",
          any(vec == 0x1B for _lvl, vec in m.cpu.irq_pending), True)
    # reset 后接线仍在
    m.reset()
    n1 = m.icu.total_raised
    m.serial.push_rx(0x42)
    check("reset 后 push_rx 仍能触发 ICU 请求", m.icu.total_raised > n1, True)
    # timer 无实证绑定：欠载时 irq_line=None、irq 未接，不应抛异常/触发 ICU
    tm = m.timer
    before = m.icu.total_raised
    tm.write(ReloadTimer.TMRLR, 2, 0x0002)
    tm.write(ReloadTimer.TMCSR, 2, ReloadTimer.CNTE | ReloadTimer.IE)
    tm.tick(0x10)
    check("timer 欠载一次", tm.underflows, 1)
    check("timer 未接线，不触发 ICU 请求", m.icu.total_raised, before)


def test_f2_vram():
    print("\n[F2 D300B framebuffer RAM 0x9F370000–0x9F54FFFF]")
    m = create("d300-b")
    r = m.bus.find(0x9F3E2B20)
    check("0x9F370000 落在 ram-vram",
          m.bus.find(0x9F370000).name if m.bus.find(0x9F370000) else None,
          "ram-vram")
    ok, why = _regions_ok(m.bus)
    check("整机区域按 base 排序无重叠", ok, True)
    if not ok:
        print("       " + why)
    # 邻接边界
    vr = m.bus.find(0x9F370000)
    check("vram 起点 = 0x9F370000", vr.base if vr else None, 0x9F370000)
    check("vram 终点 = 0x9F550000", (vr.base + vr.size) if vr else None,
          0x9F550000)
    check("vram 尾字节 0x9F54FFFF 仍属 ram-vram",
          m.bus.find(0x9F54FFFF).name if m.bus.find(0x9F54FFFF) else None,
          "ram-vram")
    check("0x9F550000 属 ram-nodes",
          m.bus.find(0x9F550000).name if m.bus.find(0x9F550000) else None,
          "ram-nodes")
    check("0x9F580000 属 ram-sdram",
          m.bus.find(0x9F580000).name if m.bus.find(0x9F580000) else None,
          "ram-sdram")
    # 写读 + 未映射计数不增
    w0, r0 = len(m.bus.unmapped_writes), len(m.bus.unmapped_reads)
    m.bus.wr(0x9F3E2B20, 4, 0x12345678)
    check("vram 0x9F3E2B20 写 4 字节读回", m.bus.rd(0x9F3E2B20, 4), 0x12345678)
    m.bus.wr(0x9F54FFFC, 4, 0xDEADBEEF)
    check("vram 末 4 字节可写读回", m.bus.rd(0x9F54FFFC, 4), 0xDEADBEEF)
    m.bus.wr(0x9F550000, 4, 0x0BADF00D)
    check("邻接 ram-nodes 首 4 字节写读回",
          m.bus.rd(0x9F550000, 4), 0x0BADF00D)
    check("上述 vram/邻区访问没有新增未映射写",
          len(m.bus.unmapped_writes), w0)
    check("上述 vram/邻区访问没有新增未映射读",
          len(m.bus.unmapped_reads), r0)


def test_f3_dual60_snapshot():
    print("\n[F3 dual60 双通道快照隔离]")
    m = create("d300-b")
    check("默认两个 dual60 通道", len(m.dual60), 2)
    check("两个通道实例 name 不同",
          m.dual60[0].name != m.dual60[1].name, True)
    m.bus.wr(0x60000002, 1, 0x80)
    m.bus.wr(0x61000002, 1, 0x11)
    check("写后 ch0 = 0x80", m.dual60[0].ctrl(), 0x80)
    check("写后 ch1 = 0x11", m.dual60[1].ctrl(), 0x11)
    path = os.path.join(tempfile.gettempdir(), "oracle_infra_dual60.snap")
    try:
        snapshot.save(m, path)
        # 破坏两通道状态
        m.bus.wr(0x60000002, 1, 0x00)
        m.bus.wr(0x61000002, 1, 0x00)
        check("破坏后 ch0 = 0", m.dual60[0].ctrl(), 0x00)
        check("破坏后 ch1 = 0", m.dual60[1].ctrl(), 0x00)
        snapshot.load(m, path)
        check("load 后 ch0 恢复 0x80", m.dual60[0].ctrl(), 0x80)
        check("load 后 ch1 恢复 0x11", m.dual60[1].ctrl(), 0x11)
        # 新机器加载同一快照也必须各自复原（验证设备键不是同一个）
        m2 = create("d300-b")
        snapshot.load(m2, path)
        check("新机器 load 后 ch0 = 0x80", m2.dual60[0].ctrl(), 0x80)
        check("新机器 load 后 ch1 = 0x11", m2.dual60[1].ctrl(), 0x11)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def test_f4_reset_clears_runtime():
    print("\n[F4 reset 清 blocked/exited/task_boot]")
    m = create("d300-a")
    m.load()
    m.blocked = {"pc": 0, "reason": "test"}
    m.exited = {"pc": 1, "reason": "test"}
    m.task_boot = (0x0008133A, 0x0004616C, 0)
    m.reset()
    check("reset 清 blocked", m.blocked, None)
    check("reset 清 exited", m.exited, None)
    check("reset 清 task_boot", m.task_boot, None)
    n = m.run(max_steps=50, spin_guard=False, fault_guard=False)
    check("reset 后 run 正常走步（>0）", n > 0, True)


def test_f5_device_dedup():
    print("\n[F5 ctrl50/ctrl40 不在 devices 里重复]")
    m = create("d300-b")
    check("ctrl50 只出现一次", m.devices.count(m.ctrl50), 1)
    check("ctrl40 只出现一次", m.devices.count(m.ctrl40), 1)
    ids = [id(d) for d in m.devices]
    check("devices 无重复对象", len(ids), len(set(ids)))


def test_f6_overlap_both_directions():
    print("\n[F6 总线重叠检测双向]")
    b = AddressSpace("t")
    b.map_ram(0x40000, 0x100, "hi")
    try:
        b.map_ram(0x1000, 0x80000, "cover-hi")   # 后插的低区盖住先插的高区
        caught = False
    except BusError:
        caught = True
    check("后插低区覆盖已有高区要报错", caught, True)
    b2 = AddressSpace("t2")
    b2.map_ram(0x1000, 0x1000, "lo")
    try:
        b2.map_ram(0x1800, 0x1000, "cover-lo")   # 后插高区盖住已有低区
        caught2 = False
    except BusError:
        caught2 = True
    check("后插高区覆盖已有低区要报错", caught2, True)
    b3 = AddressSpace("t3")
    b3.map_ram(0x1000, 0x1000, "a")
    try:
        b3.map_ram(0x2000, 0x1000, "b")
        ok = True
    except BusError:
        ok = False
    check("首尾相接不重叠要允许", ok, True)


def test_f7_byte_order():
    print("\n[F7 timer/serial 16 位字节序]")
    # ---- timer：直接设备 + 通过直接页
    tm = ReloadTimer()
    tm.write(ReloadTimer.TMRLR, 2, 0x1234)
    check("timer 直写 TMRLR=0x1234 读回 16 位", tm.read(ReloadTimer.TMRLR, 2), 0x1234)
    check("timer TMRLR 高字节在偶偏移", tm.read(ReloadTimer.TMRLR, 1), 0x12)
    check("timer TMRLR 低字节在奇偏移", tm.read(ReloadTimer.TMRLR + 1, 1), 0x34)

    tm2 = ReloadTimer()
    dp = DirectPage()
    dp.attach(0x10, 0x18, tm2)
    dp.write(0x10, 2, 0x1234)
    check("dp 写 TMRLR 16 位存成 0x1234", tm2.reload, 0x1234)
    check("dp 读 TMRLR 16 位 = 0x1234", dp.read(0x10, 2), 0x1234)
    check("dp 读 0x10 高字节 = 0x12", dp.read(0x10, 1), 0x12)
    check("dp 读 0x11 低字节 = 0x34", dp.read(0x11, 1), 0x34)

    tm3 = ReloadTimer()
    tm3.write(ReloadTimer.TMRLR, 2, 0x0002)
    tm3.write(ReloadTimer.TMCSR, 2, ReloadTimer.CNTE)
    tm3.tick(0x10)
    check("timer 直读 ST 16 位 = 1", tm3.read(ReloadTimer.ST, 2), 0x0001)
    check("timer ST 读后自清", tm3.read(ReloadTimer.ST, 2), 0x0000)

    tm4 = ReloadTimer()
    dp4 = DirectPage()
    dp4.attach(0x10, 0x18, tm4)
    dp4.write(0x10, 2, 0x0002)
    dp4.write(0x14, 2, ReloadTimer.CNTE | ReloadTimer.MOD | ReloadTimer.TRG)
    dp4.write(0x16, 2, 0xFFFF)                   # 清 ST
    tm4.tick(0x10)
    check("dp 读 ST 16 位 = 1（逐字节也不丢低字节）", dp4.read(0x16, 2), 0x0001)
    check("dp 再读 ST = 0", dp4.read(0x16, 2), 0x0000)

    # ---- serial：多字节访问按大端逐字节拼接/拆分
    ser = SerialIf()
    ser.write(SerialIf.BRGL, 1, 0x34)
    ser.write(SerialIf.BRGH, 1, 0x12)
    check("serial 字节写 BRGL/BRGH = 0x34/0x12",
          (ser.read(SerialIf.BRGL, 1), ser.read(SerialIf.BRGH, 1)), (0x34, 0x12))
    b0, b1 = ser.read(SerialIf.BRGL, 1), ser.read(SerialIf.BRGH, 1)
    check("serial 16 位读 = 逐字节大端拼接",
          ser.read(SerialIf.BRGL, 2), (b0 << 8) | b1)

    ser2 = SerialIf()
    ser2.write(SerialIf.BRGL, 1, 0x34)
    ser2.write(SerialIf.BRGH, 1, 0x12)
    ser3 = SerialIf()
    ser3.write(SerialIf.BRGL, 2, 0x3412)
    check("serial 16 位写 = 逐字节大端拆分",
          (ser3.read(SerialIf.BRGL, 1), ser3.read(SerialIf.BRGH, 1)),
          (ser2.read(SerialIf.BRGL, 1), ser2.read(SerialIf.BRGH, 1)))


def test_f14_reset_audit_ram():
    print("\n[F14 reset 清审计计数与 RAM]")
    m = create("d300-a")
    m.bus.rd(0x7F000000, 4)                      # 未映射读
    m.bus.wr(0x7F000000, 4, 0x55)                # 未映射写
    m.bus.wr(0x00002000, 4, 0xA1B2C3D4)          # RAM 写
    check("reset 前 RAM 有值", m.bus.rd(0x00002000, 4), 0xA1B2C3D4)
    check("reset 前未映射读已被记账", len(m.bus.unmapped_reads) > 0, True)
    check("reset 前未映射写已被记账", len(m.bus.unmapped_writes) > 0, True)
    m.reset()
    check("reset 清未映射读", len(m.bus.unmapped_reads), 0)
    check("reset 清未映射写", len(m.bus.unmapped_writes), 0)
    check("reset 清 io_reads/io_writes", (len(m.bus.io_reads), len(m.bus.io_writes)), (0, 0))
    check("reset 清 all_writes/writes_to_rom",
          (len(m.bus.all_writes), len(m.bus.writes_to_rom)), (0, 0))
    check("reset 清 access_log", len(m.bus.access_log), 0)
    check("reset 清 RAM 内容", m.bus.rd(0x00002000, 4), 0)
    # poke 仍要在 reset 后重放
    m.poke(0x00002010, 4, 0xCAFEBABE)
    m.reset()
    check("reset 后 poke 重放", m.bus.rd(0x00002010, 4), 0xCAFEBABE)


def test_f8_f9_f10_f11_f13_quality():
    print("\n[F8/F9/F10/F11/F13 自检与注释修复]")
    selftest_path = os.path.join(ROOT, "emu", "frbox_selftest.py")
    src = open(selftest_path, encoding="utf-8").read()
    check("F8 去掉恒真 `or True`",
          "all(0x000FE3C0 <= v < 0x000FF000 for v in hit) or True" not in src, True)
    check("F9 去掉 0x0B==0x0B 字面量自比较",
          'check("TCB 状态字节偏移", 0x0B, 0x0B)' not in src, True)
    check("F10 test_disp_infra 有缺 Pillow 保护（skip）",
          "skip(\"预览 PNG 生成成功\"" in src, True)
    ctrl50_doc = open(os.path.join(ROOT, "emu", "frbox", "dev_ctrl50.py"),
                      encoding="utf-8").read()
    check("F11 ctrl50 docstring 不再写 +05 不回读",
          "`+05` **不回读**" not in ctrl50_doc, True)
    icu_doc = open(os.path.join(ROOT, "emu", "frbox", "icu.py"),
                   encoding="utf-8").read()
    check("F13 icu 注释不再说硬编码 8 被 ILM=0x10 掩掉",
          "硬编码 8 会被 ILM=0x10 掩掉" not in icu_doc, True)


def test_f15_attachments_reset():
    print("\n[F15 mailbox/callback/isr2b reset]")
    from frbox.mailbox import Mailbox
    from frbox.callback import Callbacks
    from frbox.isr2b import Irq2B

    # 未启用时 reset 无异常、不改设备数
    m0 = create("d300-a")
    m0.load()
    n0 = len(m0.devices)
    m0.reset()
    check("F15 未启用三模块时 reset 不报错",
          (m0.msg, m0.cb, m0.isr2b), (None, None, None))
    check("F15 未启用时 reset 不改设备数", len(m0.devices), n0)

    # ---- mailbox：发送一次 → reset → 再发送正常工作
    m = create("d300-a")
    m.load()
    m.reset()
    m.enable_cov()
    m.boot_realos(1)
    m.enable_events(period=4096)
    m.attach_flow()
    mb = m.enable_msgs()
    dev0 = len(m.devices)
    check("F15 挂上 Mailbox", isinstance(mb, Mailbox) and m.msg is mb, True)
    check("F15 Mailbox 不进 devices", mb in m.devices, False)
    for _ in range(24):
        m.run(max_steps=5000, spin_guard=False)
        m.bus.wr(0x90, 1, m.bus.rd(0x90, 1) | 0x02)
        for v in (0x13, 0x19):
            m.raise_irq(v)
    r = mb.send()
    check("F15 mailbox 发送一次成功", r.get("err"), 0)
    check("F15 发送后 sent/history/loaded",
          (mb.sent, len(mb.history), mb.loaded), (1, 1, True))
    cfg = (mb.mbx, mb.buf, mb.sample, mb.size)
    m.reset()
    check("F15 reset 清 mailbox sent", mb.sent, 0)
    check("F15 reset 清 mailbox history", mb.history, [])
    check("F15 reset 清 mailbox loaded", mb.loaded, False)
    check("F15 reset 保留 mailbox 配置",
          (mb.mbx, mb.buf, mb.sample, mb.size), cfg)
    check("F15 reset 不改 devices 数（msg）", len(m.devices), dev0)
    r2 = mb.send()
    check("F15 reset 后再发送成功", r2.get("err"), 0)
    check("F15 reset 后再发送记账",
          (mb.sent, len(mb.history), mb.loaded), (1, 1, True))

    # ---- callbacks：触发两次 → reset 清 fired/ticks，槽配置保留
    m = create("d300-a")
    m.load()
    m.reset()
    m.enable_cov()
    m.boot_realos(1)
    m.enable_events(period=4096)
    m.attach_flow()
    cb = m.enable_callbacks()
    dev0 = len(m.devices)
    check("F15 挂上 Callbacks", isinstance(cb, Callbacks) and m.cb is cb, True)
    check("F15 Callbacks 不进 devices", cb in m.devices, False)
    cfg = [(s.name, s.ptr, s.cnt, s.flag, s.bit, s.dispatch, s.caller)
           for s in cb.slots]
    for _ in range(24):
        m.run(max_steps=5000, spin_guard=False)
        m.bus.wr(0x90, 1, m.bus.rd(0x90, 1) | 0x02)
        for v in (0x13, 0x19):
            m.raise_irq(v)
    got = cb.tick(12)
    check("F15 回调 12 圈触发两个槽", len(got), 2)
    check("F15 触发后 ticks=12 且每槽 1 条 fired",
          (cb.ticks, [len(s.fired) for s in cb.slots]), (12, [1, 1]))
    m.reset()
    check("F15 reset 清 cb.ticks", cb.ticks, 0)
    check("F15 reset 清槽 fired", [len(s.fired) for s in cb.slots], [0, 0])
    check("F15 reset 保留槽配置",
          [(s.name, s.ptr, s.cnt, s.flag, s.bit, s.dispatch, s.caller)
           for s in cb.slots], cfg)
    check("F15 reset 后槽 RAM 指针/计数归零",
          [(s.state()["cb"], s.state()["count"]) for s in cb.slots],
          [(0, 0), (0, 0)])
    check("F15 reset 不改 devices 数（cb）", len(m.devices), dev0)

    # ---- isr2b：注入一次 → reset → 计数清零、仍接线、可再注入
    m = create("d300-a")
    m.load()
    m.reset()
    m.enable_cov()
    m.boot_realos(1)
    m.attach_flow()
    m.enable_callbacks()
    h = m.enable_isr2b()
    dev0 = len(m.devices)
    check("F15 挂上 Irq2B", isinstance(h, Irq2B) and m.isr2b is h, True)
    check("F15 Irq2B 不进 devices", h in m.devices, False)
    for _ in range(12):
        m.run(max_steps=5000, spin_guard=False)
    check("F15 预热后 0x2B 已接线", h.installed(), True)
    r = h.raise_once()
    check("F15 isr2b 注入一次进 ISR", (r["entered"], r["cut"]), (True, False))
    check("F15 isr2b 计数/答话/历史",
          (h.count, len(h.history), h.answers), (1, 1, 0))
    m.reset()
    check("F15 reset 清 isr2b count", h.count, 0)
    check("F15 reset 清 isr2b answers", h.answers, 0)
    check("F15 reset 清 isr2b history", h.history, [])
    check("F15 reset 后 isr2b 仍接线/保留配置",
          (h.installed(), h.machine is m), (True, True))
    check("F15 reset 不改 devices 数（isr2b）", len(m.devices), dev0)
    for _ in range(12):
        m.run(max_steps=5000, spin_guard=False)
    r2 = h.raise_once()
    check("F15 reset 后再注入正常", (r2["entered"], r2["cut"]), (True, False))
    check("F15 reset 后再注入计数从 1 起", (h.count, len(h.history)), (1, 1))

    # ---- 复用对象 reset 后与全新 create 状态一致（同 F14 口径）
    a = create("d300-a")
    a.load()
    a.enable_msgs()
    a.enable_callbacks()
    a.enable_isr2b()
    a.run(max_steps=50, spin_guard=False, fault_guard=False)
    a.bus.wr(0x00002000, 4, 0x11223344)
    a.raise_irq(0x13)
    a.reset()
    b = create("d300-a")
    b.load()
    b.enable_msgs()
    b.enable_callbacks()
    b.enable_isr2b()
    check("F15 reset 后与全新机器同 CPU 复位态",
          (a.cpu.pc, a.cpu.ilm, list(a.cpu.dr[:3]), a.step_count,
           len(a.cpu.irq_pending)),
          (b.cpu.pc, b.cpu.ilm, list(b.cpu.dr[:3]), b.step_count,
           len(b.cpu.irq_pending)))
    check("F15 reset 后与全新机器同 RAM/审计计数器",
          (a.bus.rd(0x00002000, 4), len(a.bus.unmapped_reads),
           len(a.bus.unmapped_writes), len(a.bus.io_reads)),
          (b.bus.rd(0x00002000, 4), len(b.bus.unmapped_reads),
           len(b.bus.unmapped_writes), len(b.bus.io_reads)))
    check("F15 reset 后与全新机器同运行态字段",
          (a.spin, a.fault, a.blocked, a.exited, a.task_boot),
          (b.spin, b.fault, b.blocked, b.exited, b.task_boot))
    check("F15 reset 后 mailbox 状态同新机器", a.msg.state(), b.msg.state())
    check("F15 reset 后 callbacks 状态同新机器", a.cb.state(), b.cb.state())
    check("F15 reset 后 isr2b 状态同新机器", a.isr2b.state(), b.isr2b.state())


def main():
    test_f1_serial_irq()
    test_f2_vram()
    test_f3_dual60_snapshot()
    test_f4_reset_clears_runtime()
    test_f5_device_dedup()
    test_f6_overlap_both_directions()
    test_f7_byte_order()
    test_f14_reset_audit_ram()
    test_f8_f9_f10_f11_f13_quality()
    test_f15_attachments_reset()
    print("\n%s %d/%d 通过" % ("PASS" if not FAIL else "FAIL",
                              TOTAL - len(FAIL), TOTAL))
    if FAIL:
        print("失败项：" + "; ".join(FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
