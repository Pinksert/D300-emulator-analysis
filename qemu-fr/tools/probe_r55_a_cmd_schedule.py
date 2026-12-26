#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r55_a_cmd_schedule.py — Round 55: A 侧命令调度链静态闭环 +
reglog-on-pc 无侵入动态取证，闭环 R54 遗留「cmd 0x02 后为何持续重发 0x02
不推进 0x03」。

背景（R49 / R54 遗留）：
  R49 已证自然响应 `00×9 FE` 把 A 侧长度累加器 [0x41848] 从 2 累加成
  0x0100，长度门 0x0AD304..0x0AD314 期望 264 字节而实际仅 10，校验段
  0x0AD316..0x0AD324 被跳过，RLT50 回调 0x0AD430 每 2.5s 置 [0x41A56]|=0x0C
  触发重试。R54 在真实 QEMU 上证明被动延长到 30s、以及主动补拍打破停拍后，
  A 侧 MOSI 仍以 0x02 重发、全程无 0x03，断点在 A 侧协议状态而非时钟供给。

本轮结论（静态 + 真实 QEMU 无侵入寄存器采样）：
  1. A 侧命令号状态机（A3000111.bin，基址 0x80000）：
       - 0x41A5C：位图 0x3F8C6 × 命令表 0x0E6908 选出的待发命令
         （0x0ACDC0 段，0x0ACE1C 写入）；
       - 0x41A5D：RX 帧首字节写入的下一命令（0x0ACE90：[0x41A5D]<-[0x41952]）；
       - 0x41A5E：当前 TX 命令号，由 0x0ACEB0 按「0x41A5C 非零优先，
         否则 0x41A5D（1..0x4F），否则清 0 并置 0x41A56|=0x0A」装载；
       - 0x0ACEF6 以 [0x41A5E]*12 索引命令表 0x0E6908 组帧，最终由
         UART3 TX ISR 0x0AD658 dmovh #150 发出。
     命令表 idx=2 项 `06 00 0a 00` 的 +0=0x06 正是 cmd 0x02 帧第 2 字节，
     把静态命令表与动态 MOSI 帧 `02 06 01 11 00 00 00 00 E5 00 00` 对齐。
  2. 动态（reglog-on-pc=0x0ACF0C，无任何内存覆盖、不破坏双机时序）：
     被动与主动补拍两例中，A 侧组帧时 [0x41A5E] 均从 1 起步、随即进入 2；
     主动补拍打破停拍后 [0x41A5E] 稳定卡在 2（占比 >=50%），与 MOSI 首字节
     恒 0x02、全程无 0x03 一一对应。结合 R49 长度门不通过 -> 0x41A56|=0x0C
     重试的因果，闭环「cmd 0x02 重发闭环」：A 认为 0x02 应答未获有效接收，
     故反复重发同一命令而不推进 0x03；主动补拍只供时钟、不改变应答验收判定。

退出码：0 全部 PASS；1 有 FAIL。无 QEMU 时动态用例记 INFO SKIP，仅跑静态。
"""
import json
import os
import re
import struct
import sys
from collections import Counter
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
EMU_DIR = os.path.join(REPO, "emu")
for p in (HERE, EMU_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from d300_ab_bridge import SpiDuplexBridge, SpiDuplexShiftRegister  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r55_a_cmd_schedule"
JSON_OUT = ART / "r55_a_cmd_schedule.json"

A_BASE = 0x80000
CMD_TABLE = 0x0E6908
REG_CURR_CMD = 0x41A5E       # 当前 TX 命令号（命令表索引）
_REG_NEXT_CMD = 0x41A5D      # RX 首字节写入的下一命令
_REG_SEL_CMD = 0x41A5C       # 位图选出的待发命令
_REG_FLAGS = 0x41A56         # 协议状态位图
_BITMAP = 0x3F8C6            # 命令选择位图
REGLOG_PC = 0x0ACF0C         # 0x0ACF0C: ldub [0x41A5E], r0 —— 组帧读取命令号
DMA_TX_PC = 0x0AD658         # 0x0AD658: dmovh #150 —— UART3 TX DMA
CMD02_MOSI = list(SpiDuplexShiftRegister.CMD02_MOSI)


class Reporter:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    def info(self, topic, msg):
        self.infos.append((topic, str(msg)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def u16(data, addr):
    return struct.unpack_from(">H", data, addr - A_BASE)[0]


def ldi20_refs(data, target):
    """扫描所有 `ldi:20 #target, rN`（0x9Bxy：高 4 位立即数在 bit4..7）"""
    hi4 = (target >> 16) & 0xF
    lo = target & 0xFFFF
    hits = []
    for off in range(0, len(data) - 4, 2):
        w1, w2 = struct.unpack_from(">HH", data, off)
        if (w1 & 0xFF00) == 0x9B00 and (((w1 >> 4) & 0xF) == hi4) and w2 == lo:
            hits.append((A_BASE + off, w1 & 0xF))
    return hits


def count_frames(mos, frame):
    return sum(1 for i in range(len(mos) - len(frame) + 1)
               if mos[i:i + len(frame)] == frame)


def parse_reglog(a_log):
    """从 -D 日志提取 reglog-on-pc 采样：r0（命令号）、r9、r11。"""
    out = []
    for line in open(a_log, errors="replace"):
        if "FR: REG" not in line:
            continue
        m = re.search(r"r0=0x([0-9a-f]+).*r9=0x([0-9a-f]+).*r11=0x([0-9a-f]+)", line)
        if m:
            out.append((int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)))
    return out


def static_checks():
    data = Path(FWA).read_bytes()
    refs_curr = ldi20_refs(data, REG_CURR_CMD)
    refs_next = ldi20_refs(data, _REG_NEXT_CMD)
    refs_sel = ldi20_refs(data, _REG_SEL_CMD)
    refs_flags = ldi20_refs(data, _REG_FLAGS)
    rep.check("静态:当前命令号 [0x41A5E] 有 ldi:20 引用", len(refs_curr) >= 8,
              len(refs_curr))
    rep.check("静态:TX 组帧 0x0ACF04 装载 [0x41A5E]",
              (0x0ACF04, 9) in refs_curr)
    rep.check("静态:命令装载 0x0AD112 与 Task8 初始化 0x0ACC3E 引用 [0x41A5E]",
              (0x0AD112, 12) in refs_curr and (0x0ACC3E, 10) in refs_curr)
    rep.check("静态:下一命令 [0x41A5D] 仅 2 处引用（写者 0x0ACE60 / 读者 0x0ACEB0）",
              set(p for p, _ in refs_next) == {0x0ACE60, 0x0ACEB0},
              [hex(p) for p, _ in refs_next])
    rep.check("静态:位图选命令 [0x41A5C] 含写入 0x0ACE8C 与读取 0x0ACEB8",
              (0x0ACE8C, 12) in refs_sel and (0x0ACEB8, 2) in refs_sel)
    rep.check("静态:重试状态 [0x41A56] 含 RLT50 回调 0x0AD43A",
              (0x0AD43A, 8) in refs_flags)

    # 关键指令字逐条核验（避免仅凭地址断言）
    rep.check("静态:0x0ACEBC 读取 [0x41A5C] (ldub r2,r0 = 0x0620)",
              u16(data, 0x0ACEBC) == 0x0620)
    rep.check("静态:0x0ACEE6 将 [0x41A5C] 装入 [0x41A5E] (stb r6,r0 = 0x1660)",
              u16(data, 0x0ACEE6) == 0x1660)
    rep.check("静态:0x0ACE90 将 RX 首字节写入 [0x41A5D] (stb r9,r0 = 0x1690)",
              u16(data, 0x0ACE90) == 0x1690)
    rep.check("静态:0x0ACF0C 组帧读取 [0x41A5E] (ldub r9,r0 = 0x0690)",
              u16(data, REGLOG_PC) == 0x0690)
    rep.check("静态:0x0AD442 RLT50 置 [0x41A56]|=0x0C (borl #0xC,r8 = 0x90C8)",
              u16(data, 0x0AD442) == 0x90C8)
    rep.check("静态:0x0AD658 UART3 TX DMA (dmovh #150 = 0x194B)",
              u16(data, DMA_TX_PC) == 0x194B)

    # 命令表 0x0E6908：12B/项，idx=2 项 +0=0x06（cmd02 帧第 2 字节）
    def cmd_entry(idx):
        off = CMD_TABLE + idx * 12 - A_BASE
        return list(data[off:off + 4]), struct.unpack_from(">I", data, off + 4)[0]

    e1, _ = cmd_entry(1)
    e2, p1_2 = cmd_entry(2)
    rep.check("静态:命令表 idx=2 项 +0=0x06、+2=0x0A（10 字节载荷）",
              e2[0] == 0x06 and e2[2] == 0x0A, e2)
    rep.check("静态:命令表 idx=1 项为 00 03 1e 01",
              e1 == [0x00, 0x03, 0x1E, 0x01], e1)
    rep.check("静态:cmd 0x02 帧第 2 字节 0x06 对齐命令表 idx=2 +0",
              CMD02_MOSI[1] == e2[0] == 0x06)
    rep.check("静态:命令表 idx=2 源指针 p1=0x0003F8FE",
              p1_2 == 0x0003F8FE, hex(p1_2))

    rep.static = {
        "a_base": hex(A_BASE), "cmd_table": hex(CMD_TABLE),
        "reglog_pc": hex(REGLOG_PC), "dma_tx_pc": hex(DMA_TX_PC),
        "refs_41A5E": [[hex(p), r] for p, r in refs_curr],
        "refs_41A5D": [[hex(p), r] for p, r in refs_next],
        "refs_41A5C": [[hex(p), r] for p, r in refs_sel],
        "refs_41A56": [[hex(p), r] for p, r in refs_flags],
        "cmd_entry_1": [hex(v) for v in e1], "cmd_entry_2": [hex(v) for v in e2],
        "cmd02_mosi": [hex(v) for v in CMD02_MOSI],
    }


def run_case(label, **kw):
    b = SpiDuplexBridge(QEMU, FWA, FWB, reg_pc=hex(REGLOG_PC), **kw)
    r = b.run(label=label)
    regs = parse_reglog(r["a_log"])
    mos = [x["mosi"] for x in r["spi_xfers"]]
    cmd_seq = [v[0] for v in regs]
    return r, regs, cmd_seq, mos


def dynamic_checks():
    missing = [label for label, p in (("QEMU", QEMU), ("FWA", FWA), ("FWB", FWB))
               if not os.path.exists(p)]
    if missing:
        rep.info("SKIP", "缺少 %s，动态用例跳过（仅静态）" % ",".join(missing))
        return

    ra, regs_a, seq_a, mos_a = run_case("r55_passive", runtime_b=14.0)
    rb, regs_b, seq_b, mos_b = run_case("r55_active", runtime_b=14.0, spi_clock_ms=30)

    for tag, r, regs, mos in (("被动", ra, regs_a, mos_a), ("主动补拍", rb, regs_b, mos_b)):
        rep.check("动态:%s无异常且切入 spi" % tag,
                  r["error"] is None and r["phase"] == "spi")
        rep.check("动态:%s reglog-on-pc 命中且 r9/r11 锚点正确" % tag,
                  len(regs) > 0 and all(v[1] == REG_CURR_CMD and v[2] == CMD_TABLE
                                        for v in regs),
                  "%d hits" % len(regs))
        rep.check("动态:%s MOSI 无 cmd 0x03 首字节" % tag, 0x03 not in mos)
        rep.check("动态:%s MOSI 含完整 cmd 0x02 帧" % tag,
                  count_frames(mos, CMD02_MOSI) >= 1)

    rep.check("动态:被动 [0x41A5E] 从 1 起步并进入 2",
              len(seq_a) >= 2 and seq_a[0] == 1 and 2 in seq_a, seq_a)
    rep.check("动态:被动捕获 >=2 个 cmd02 窗口",
              len(ra["cmd02_windows"]) >= 2, str(ra["cmd02_windows"]))
    rep.check("动态:主动补拍打破停拍（auto_clocks > 0）",
              rb["auto_clocks"] > 0, str(rb["auto_clocks"]))
    rep.check("动态:主动补拍 [0x41A5E] 从 1 起步并稳定卡在 2（>=50%）",
              len(seq_b) >= 2 and seq_b[0] == 1
              and Counter(seq_b)[2] >= len(seq_b) / 2.0,
              "%s %s" % (seq_b, dict(Counter(seq_b))))

    rep.dynamic = {
        "passive": {
            "phase": ra["phase"], "b_count": ra["b_count"],
            "cmd02_windows": ra["cmd02_windows"], "auto_clocks": ra["auto_clocks"],
            "reglog_41A5E_seq": seq_a, "mosi": mos_a,
        },
        "active_clock": {
            "phase": rb["phase"], "b_count": rb["b_count"],
            "cmd02_windows": rb["cmd02_windows"], "auto_clocks": rb["auto_clocks"],
            "reglog_41A5E_seq": seq_b, "mosi": mos_b,
        },
    }


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 55,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R55 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
