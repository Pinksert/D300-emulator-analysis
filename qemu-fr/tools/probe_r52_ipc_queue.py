#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r52_ipc_queue.py — Round 52: B 侧 IPC 队列入队原语 0x12E6F8 全量调用方
与队列状态机（闭环 R50/R51 遗留）。

背景（R50 / R51 遗留）：
  R50 已确认 A↔B 为 1 字节全双工 SPI 移位寄存器、cmd 0x02 自然通过，并把
  `0x12E6F8`（入队/重发标记）与 `0x12E674`（出队/重发）识别为队列操作；
  但遗留两项未闭环：
    (1) `0x12E6F8` 的全部调用方是谁、为何 cmd 0x01 结束后仍保留/重发 0x01；
    (2) cmd 0x07 在独立 d300-b 下的入队条件。

本轮结论（纯静态，无需 QEMU）：
  1. `0x12E6F8` 是 B 侧**全局通用队列项入队/重发标记原语**，而非 IPC 专用：
     参数 r4 = 队列项索引（项地址 = 0x9F58D508 + r4*12），dr5 = 待写值；
     项 +9 字节 flags 的 bit0x8（0x80）= 在队、bit0x4（0x40）= 重发 pending。
     若已在队则只置 0x40 重发标记（0x12E73E borh #0x4），不覆盖已有命令；
     否则 call 0x124F5A 真正入队并置 0x80、int #0x40 svc 0xD0 唤醒任务。
     xref 权威口径：317 条直接 call 边 / 170 个不同调用方函数。
  2. `0x12E674` 仅 1 条直接调用边：0x12DFFE（属调度函数 0x12DFA2，其上游
     为 0x1200FA / 函数 0x12008E）。它按当前获胜命令 [0x9F58DA82] 索引队列项：
     若项带 0x40 则 call 0x124F5A 重新入队（r10=0，不触发回调）；否则清
     0x80（bandh #0x7）并回调 0x9F58D858 分派表（call r0）。
  3. 「cmd 0x02 之后继续发 0x01」由状态机确定解释：已在队的 0x01 项收到重复
     请求时被置 0xC0（在队+重发）；cmd 0x02 碰撞获胜只消费 [DA82]=0x02，
     0x01 项未被消费；0x01 再次获胜出队时因带 0x40 被重新入队（保持 0x80），
     因此 B 继续发出 0x01。
  4. cmd 0x07：队列项索引 r4=7、命令缓冲 0x9F58D475、处理函数 0x12E8E2、
     长度 18B、方向 B→A（与 d300_ab_ipc_static_audit.md 表一致）。证据边界：
     静态扫描 317 个调用点邻近未发现 `ldi:8 #7, r4` 常量，r4 由运行期计算得出，
     故「哪个业务路径以 r4=7 入队」不能仅凭静态唯一确定，需动态取证。

退出码：0 全部 PASS；1 有 FAIL。
"""
import bisect
import json
import os
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
EMU_DIR = os.path.join(REPO, "emu")
for p in (HERE, EMU_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from fr_emu import TABLE  # noqa: E402
import xref  # noqa: E402

FWB = os.path.join(REPO, "data", "B3000111.bin")
B_BASE = 0x40000
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r52_ipc_queue"
JSON_OUT = ART / "r52_ipc_queue.json"

Q_BASE = 0x9F58D508      # 队列项数组基址，每项 12B
Q_CTRL = 0x9F58D500      # 队列控制块
Q_WINNER = 0x9F58DA82    # 当前获胜命令号 [DA82]
Q_DISPATCH = 0x9F58D858  # 回调分派表基址
CMD07_BUF = 0x9F58D475   # cmd 0x07 命令缓冲区
ENQ = 0x12E6F8
DEQ = 0x12E674
CMD07_FN = 0x12E8E2
SCHED = 0x12DFA2

FLAG_QUEUED = 0x80       # 项+9 字节 bit0x8
FLAG_RESEND = 0x40       # 项+9 字节 bit0x4


class Report:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}

    def check(self, name, cond, detail=""):
        self.checks.append((name, bool(cond), str(detail)))

    def info(self, topic, msg):
        self.infos.append([topic, str(msg)])

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Report()


def disasm_at(data, base, addr, count):
    from fr_dis import disasm_addr
    return disasm_addr(data, addr, addr + count * 8, base)


def enqueue(slot_flags, cmd):
    """复现 0x12E6F8：已在队则仅置 0x40；否则置 0x80 入队。"""
    f = slot_flags.get(cmd, 0)
    if f & FLAG_QUEUED:
        slot_flags[cmd] = f | FLAG_RESEND
        return "mark_resend"
    slot_flags[cmd] = f | FLAG_QUEUED
    return "enqueue"


def dequeue(slot_flags, winner):
    """复现 0x12E674：按 [DA82] 出队；带 0x40 则重新入队，否则清除并回调。"""
    f = slot_flags.get(winner, 0)
    if not (f & FLAG_QUEUED):
        return "absent"
    if f & FLAG_RESEND:
        slot_flags[winner] = FLAG_QUEUED
        return "requeue"
    del slot_flags[winner]
    return "dequeue"


def static_checks():
    b = Path(FWB).read_bytes()

    # --- 1. 调用图（与 xref.py 权威口径一致）---
    imgs = xref.load_images()
    calls, refs = xref.scan(imgs[0])
    starts = sorted(set(t for _, t in calls))

    def fn(pc):
        i = bisect.bisect_right(starts, pc) - 1
        return starts[i] if i >= 0 else None

    e_enq = [(pc, fn(pc)) for pc, t in calls if t == ENQ]
    e_deq = [(pc, fn(pc)) for pc, t in calls if t == DEQ]
    e_sched = [(pc, fn(pc)) for pc, t in calls if t == SCHED]
    enq_funcs = sorted({f for _, f in e_enq})
    rep.static["enq_call_edges"] = len(e_enq)
    rep.static["enq_caller_funcs"] = len(enq_funcs)
    rep.static["deq_call_sites"] = [[hex(pc), hex(f)] for pc, f in e_deq]
    rep.static["sched_call_sites"] = [[hex(pc), hex(f)] for pc, f in e_sched]
    rep.check("静态:0x12E6F8 被大量直接 call（>300 条边）", len(e_enq) > 300, len(e_enq))
    rep.check("静态:0x12E6F8 调用方函数 >100 个（全局通用原语）", len(enq_funcs) > 100, len(enq_funcs))
    rep.check("静态:0x12E674 仅 1 条直接调用边 0x12DFFE",
              e_deq == [(0x12DFFE, SCHED)], rep.static["deq_call_sites"])
    rep.check("静态:调度函数 0x12DFA2 上游为 0x1200FA",
              len(e_sched) == 1 and e_sched[0][0] == 0x1200FA, rep.static["sched_call_sites"])

    # --- 2. 0x12E6F8 入队函数体 ---
    eq = "\n".join(disasm_at(b, B_BASE, ENQ, 22))
    rep.check("静态:0x12E6F8 以 r4*0xC 索引队列项 0x9F58D508",
              "mul      r0, r4" in eq and "9F58D508" in eq)
    rep.check("静态:0x12E6F8 临界区 int #0x40 svc 0xCB/0xC9",
              "#0xCB" in eq and "#0xC9" in eq)
    rep.check("静态:0x12E6F8 项+9 btsth #0x8 判在队",
              "add      #0x9, r0" in eq and "btsth    #0x8, r0" in eq)
    rep.check("静态:0x12E6F8 已在队则 borh #0x4 置重发标记（0x12E740）",
              "0012E740" in eq and "borh     #0x4, r8" in eq)
    rep.check("静态:0x12E6F8 未在队则 call 0x124F5A 入队并唤醒 svc 0xD0",
              "#0x124F5A" in eq and "#0xD0" in eq)

    # --- 3. 0x12E674 出队/重发函数体 ---
    dq = "\n".join(disasm_at(b, B_BASE, DEQ, 36))
    rep.check("静态:0x12E674 读当前获胜命令 [0x9F58DA82]",
              "9F58DA82" in dq and "ldub     r12, r0" in dq)
    rep.check("静态:0x12E674 项+9 btsth #0x8 判在队 / btsth #0x4 判重发",
              "btsth    #0x8, r0" in dq and "btsth    #0x4, r0" in dq)
    rep.check("静态:0x12E674 带 0x40 则 call 0x124F5A 重新入队",
              "#0x124F5A" in dq and "0012E6C2" in dq)
    rep.check("静态:0x12E674 无重发则 bandh #0x7 清项",
              "bandh    #0x7, r8" in dq)
    rep.check("静态:0x12E674 回调表 0x9F58D858 + call r0",
              "9F58D858" in dq and "call     r0" in dq)

    # --- 4. cmd 0x07 静态证据与入队条件边界 ---
    c07 = "\n".join(disasm_at(b, B_BASE, CMD07_FN, 20))
    rep.check("静态:cmd 0x07 处理函数 0x12E8E2 引用缓冲 0x9F58D475",
              "9F58D475" in c07)
    rep.check("静态:0x12E8E2 位域合并含 borl #0x8 / bandl #0x7",
              "borl     #0x8, r4" in c07 and "bandl    #0x7, r4" in c07)
    refs07 = [hex(B_BASE + off) for off in range(0, len(b) - 4, 2)
              if struct.unpack_from(">I", b, off)[0] == CMD07_BUF]
    rep.static["cmd07_buf_refs"] = len(refs07)
    rep.check("静态:0x9F58D475 被多处引用（非孤立缓冲）", len(refs07) > 10, len(refs07))
    # 调用点邻近无 ldi:8 #7, r4 -> r4 由运行期计算，静态不可唯一归属
    def u16(addr):
        return struct.unpack_from(">H", b, addr - B_BASE)[0]
    imm7 = []
    for pc, _ in e_enq:
        for back in range(2, 18, 2):
            w = u16(pc - back)
            if (w & 0xFF0F) == 0xC004 and ((w >> 8) & 0xFF) == 7:
                imm7.append(hex(pc))
                break
    rep.static["enq_sites_with_ldi7_r4"] = imm7
    rep.check("静态:317 个调用点邻近无 ldi:8 #7,r4（r4 运行期计算，证据边界）",
              len(imm7) == 0, imm7)
    rep.info("cmd07_boundary",
             "r4=7 由运行期计算，静态不能唯一确定哪个业务路径以 r4=7 入队；需动态取证")

    # --- 5. 队列状态机纯函数单测（解释 cmd 0x02 后继续发 0x01）---
    slots = {}
    rep.check("状态机:0x01 首次入队 -> enqueue(0x80)",
              enqueue(slots, 0x01) == "enqueue" and slots[0x01] == FLAG_QUEUED)
    rep.check("状态机:0x01 重复请求 -> mark_resend(0xC0)",
              enqueue(slots, 0x01) == "mark_resend" and slots[0x01] == (FLAG_QUEUED | FLAG_RESEND))
    rep.check("状态机:cmd 0x02 碰撞获胜时 0x01 项仍在队未被消费",
              dequeue(slots, 0x02) == "absent" and 0x01 in slots)
    rep.check("状态机:0x01 获胜出队因带 0x40 -> requeue（保持 0x80）",
              dequeue(slots, 0x01) == "requeue" and slots[0x01] == FLAG_QUEUED)
    rep.check("状态机:此后 B 仍保有 0x01 项（解释 cmd 0x02 后续发 0x01）",
              0x01 in slots and slots[0x01] == FLAG_QUEUED)
    clean = {}
    enqueue(clean, 0x07)
    rep.check("状态机:cmd 0x07 无重发标记获胜 -> dequeue 清除",
              dequeue(clean, 0x07) == "dequeue" and 0x07 not in clean)

    rep.static["queue_layout"] = {
        "ctrl": hex(Q_CTRL), "items_base": hex(Q_BASE), "item_size": 12,
        "flags_offset": 9, "flag_queued": hex(FLAG_QUEUED),
        "flag_resend": hex(FLAG_RESEND), "winner": hex(Q_WINNER),
        "dispatch_table": hex(Q_DISPATCH), "cmd07_buf": hex(CMD07_BUF),
    }


def main():
    static_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 52,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": {},
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R52 STATIC: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
