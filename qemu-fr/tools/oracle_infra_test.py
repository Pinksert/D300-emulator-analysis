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
    print("\n%s %d/%d 通过" % ("PASS" if not FAIL else "FAIL",
                              TOTAL - len(FAIL), TOTAL))
    if FAIL:
        print("失败项：" + "; ".join(FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
