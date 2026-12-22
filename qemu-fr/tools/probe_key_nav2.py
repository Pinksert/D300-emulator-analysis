#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_key_nav2.py —— 物理按键导航链第二轮取证（R2）

第一轮（probe_key_nav.py）已证：物理输入线 → 任务 17 主循环 0x137B12 →
打包 0x138A2C → DEA4 事件字一致；但事件环/入队/出队/等待/分派器/外壳命中
全 0，环头环尾与 16 槽全 0，C=0、FB0 指纹不变。

本轮回答四件事（只取证，不硬造 PASS；有确凿证据才改模型）：
  1. 状态机两段循环 0x137ED4 / 0x1382BE 的归属与门控字节静态引用；
  2. sem14 的静态表记录/对象、内核创建/等待语义，以及等待者线索；
  3. 112 固件 TCB 0x68000244 字段偏移（state / wfmode / waiptn / saved R13）；
  4. D300_KEY=1 自然按下 OK（线 0x02）后，链上各 PC 命中与可见变化。

运行（WSL，工作目录为工作树）：
    QEMU=/home/poohfch/qemu-w1/build-fr/qemu-system-fr \\
        python3 -u qemu-fr/tools/probe_key_nav2.py

静态断言直接读 data/B3000112.bin；运行态断言起 QEMU 自然启动后采样。
"""
import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FW = REPO / "data" / "B3000112.bin"
QEMU = Path(os.environ.get("QEMU", os.environ.get("D300_QEMU",
            str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
try:
    import probe_natural_fat32 as pnf
except Exception:
    pnf = None

# ---- 端口 / 固件状态地址 ----
PORT08 = 0x70000008
PORT0C = 0x7000000C
CTL = 0x70000020
DEE0 = 0x9F58DEE0
DEE1 = 0x9F58DEE1
DEA0 = 0x9F58DEA0
DEA4 = 0x9F58DEA4
RING_HEAD = 0x9F58DE44
RING_TAIL = 0x9F58DE48
RING = 0x9F58DE4C
RING_LEN = 16
CTX = 0x9F5A3118
FB0 = 0x9F3E2B20
FB0_LEN = 0x4B000

# 任务表 / TCB（tasks_dump.py 在 112 固件上实测一致）
TASK7_TCB = 0x68000244
TASK17_TCB = 0x680003FC
CUR_TCB = 0x68000000
READY = 0x68000004
TASK7_ENTRY = 0x175192
TASK17_ENTRY = 0x137B12
TASK7_STACK = 0x9F805AA4
TASK17_STACK = 0x9F810EA4

# sem14：表头 0x54F2C（count=40, stride=0x10）；记录 14 @0x55000；
# 对象 0x68000638 + (14-1)*0x10 = 0x68000708
SEM_TABLE = 0x54F2C
SEM14_REC = 0x55000
SEM14_OBJ = 0x68000708
# flg12：对象 0x680008B8 + (12-1)*0x10 = 0x68000968；表项 0x551B0+11*0x10+4
FLG12_OBJ = 0x68000968
FLG12_ENTRY = 0x551B0 + 11 * 0x10 + 4

# 门控/镜像字节（取证用，不断言语义）
GATE_BYTES = {
    "C61C": 0x9F58C61C, "C630": 0x9F58C630, "C631": 0x9F58C631,
    "9F59705A": 0x9F59705A, "D4DC": 0x9F58D4DC, "9F595AAE": 0x9F595AAE,
    "D44A": 0x9F58D44A, "D452": 0x9F58D452, "DEB8": 0x9F58DEB8,
    "DEBC": 0x9F58DEBC, "DEE2": 0x9F58DEE2, "DEE9": 0x9F58DEE9,
    "DEEA": 0x9F58DEEA, "DE94": 0x9F58DE94, "C4C4": 0x9F58C4C4,
}

# 链上关键 PC（reglog-on-pc 每次只能挂一个，故分轮跑）
PC_PACK = 0x138A2C
PC_PHASE_A = 0x137ED4
PC_PHASE_B = 0x1382BE
PC_ENQUEUE = 0x138C72
PC_DEQUEUE = 0x138CA0
PC_WAIT = 0x139076
PC_DISPATCH = 0x207FC0
PC_SHELL = 0x1FB206
PC_TWAI_SEM = 0x41978

# 内核 TCB 存储点（wai_flg handler 0x41B0A 内，wai_flg_abi.md §1 实证）
TCB_STORES = {
    "wfmode  TCB+0x0E": 0x41B56,
    "waiptn  TCB+0x14": 0x41B54,
    "savedR13 TCB+0x20": 0x41B62,
}

PASS, FAIL = [], []


def check(name, cond, detail=""):
    print("%s  %-74s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASS if cond else FAIL).append(name)
    return cond


def u32(b):
    return struct.unpack(">I", b)[0]


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


# ---------- 静态固件读取 ----------
_FW = FW.read_bytes() if FW.is_file() else b""


def fw_u16(a):
    return struct.unpack_from(">H", _FW, a - 0x40000)[0]


def fw_u32(a):
    return struct.unpack_from(">I", _FW, a - 0x40000)[0]


def fw_bytes(a, n):
    return _FW[a - 0x40000:a - 0x40000 + n]


def run_case(work, tag, keys=0x00, mode2=0, pre=1.2, post=2.4,
             reglog_pc=0, reglog_max=128, watch_fb=False):
    """自然启动一轮；可选按下 keys 并在 reglog_pc 采样寄存器。返回 (vals, log)。"""
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img, logf, watch = rd / "img.bin", rd / "qemu.log", rd / "watch.log"
    pnf.build_fat32_image(str(img), pnf.GEOM4)
    env = pnf.base_env(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_SER50_IRQ="1", D300_DISPATCH="1",
        D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_MAX="0",
        D300_KEY="1", D300_KEY_LOG="1",
        D300_WATCH="0x%X" % DEA4, D300_WATCH_LEN="4",
        D300_WATCH_LOG=str(watch))
    port = pnf.free_port()
    args = [str(QEMU), "-M", "d300-b", "-bios", str(FW), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(logf)]
    if reglog_pc:
        args += ["-global", "fr-cpu.reglog-on-pc=0x%X" % reglog_pc,
                 "-global", "fr-cpu.reglog-max=%d" % reglog_max]
    p = g = None
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        g.cont()
        time.sleep(pre)
        g.interrupt()
        if keys:
            g.xfer(("M%x,1:%02x" % (CTL, keys)).encode())
            g.xfer(("M%x,1:%02x" % (CTL + 1, mode2)).encode())
            g.cont()
        time.sleep(post)
        g.interrupt()
        vals = {}
        for a, n in [(PORT08, 2), (PORT0C, 1), (CTL, 8),
                     (DEE0, 2), (DEA0, 4), (DEA4, 4),
                     (RING_HEAD, 4), (RING_TAIL, 4), (RING, RING_LEN * 4),
                     (CTX, 4), (TASK7_TCB, 44), (TASK17_TCB, 44),
                     (CUR_TCB, 4), (READY, 4),
                     (SEM14_REC, 16), (SEM14_OBJ, 16),
                     (FLG12_OBJ, 16), (FLG12_ENTRY, 4)]:
            vals[a] = g.read(a, n)
        for name, a in GATE_BYTES.items():
            vals[a] = g.read(a, 1)
        if watch_fb:
            vals[FB0] = g.read(FB0, FB0_LEN)
        m = re.findall(r"FR-TICK:.*\(#(\d+)\)", read_text(logf))
        vals["tick"] = int(m[-1]) if m else 0
        vals["dir"] = rd
        return vals, read_text(logf)
    finally:
        if g:
            g.close()
        if p:
            p.terminate()
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()


def reg_snapshots(txt, pc):
    """返回该 PC 前若干次 REG 采样的寄存器 dict 列表。"""
    out = []
    for line in txt.splitlines():
        m = re.match(r"FR: REG pc=0x%08x ps=0x([0-9A-Fa-f]+)" % pc, line)
        if not m:
            continue
        regs = {}
        for r in range(16):
            mm = re.search(r" r%d=0x([0-9A-Fa-f]+)" % r, line)
            if mm:
                regs[r] = int(mm.group(1), 16)
        regs["ps"] = int(m.group(1), 16)
        out.append(regs)
    return out


def reg_hits(txt, pc):
    return len(re.findall(r"FR: REG pc=0x%08x " % pc, txt))


def fb_fp(fb):
    return sum(1 for b in fb if b), hashlib.md5(fb).hexdigest()


def main():
    if pnf is None:
        print("环境错误：无法 import probe_natural_fat32", flush=True)
        return 2
    if not QEMU.is_file() or not FW.is_file():
        print("环境错误：QEMU 或固件不存在", flush=True)
        return 2

    work = Path(tempfile.mkdtemp(prefix="key_nav2_"))
    t0 = time.time()
    try:
        # ============ 一、静态断言（固件镜像，不起模拟器） ============
        print("\n=== 一、静态固件结构 ===")
        sem_cnt, sem_stride = fw_u16(SEM_TABLE), fw_u16(SEM_TABLE + 2)
        check("S1. sem 表头 @0x54F2C：count=40 stride=0x10",
              sem_cnt == 40 and sem_stride == 0x10,
              "count=%d stride=0x%X" % (sem_cnt, sem_stride))
        rec_obj = fw_u32(SEM14_REC)
        rec_param = fw_u32(SEM14_REC + 0x0C)
        check("S2. sem14 记录 @0x55000：对象指针=0x68000708，参数=%08X",
              rec_obj == SEM14_OBJ,
              "obj=0x%08X param=0x%08X" % (rec_obj, rec_param))
        flg_entry = fw_u32(FLG12_ENTRY)
        check("S3. flg12 表项 @0x%08X：对象指针=0x68000968" % FLG12_ENTRY,
              flg_entry == FLG12_OBJ, "entry=0x%08X" % flg_entry)
        # TCB 存储点：反汇编存在性（指令半字非 0xFFFF）
        for label, pc in TCB_STORES.items():
            w = struct.unpack_from(">H", _FW, pc - 0x40000)[0]
            check("S4. 内核 TCB 存储点 %s @0x%X 非空" % (label, pc),
                  w != 0xFFFF, "hw=0x%04X" % w)
        # 任务表条目（tasks_dump.py 布局：头 0x54BFC，记录 0x54C00，stride 0x18；
        # 字段 +0 TCB / +4 IDS / +0xC FLAGS / +0x10 ENTRY / +0x14 STACK）
        task_hdr = 0x54BFC
        t_cnt, t_stride = fw_u16(task_hdr), fw_u16(task_hdr + 2)
        rec7 = 0x54C00 + 6 * t_stride
        rec17 = 0x54C00 + 16 * t_stride
        tcb7, ent7, stk7 = fw_u32(rec7), fw_u32(rec7 + 0x10), fw_u32(rec7 + 0x14)
        tcb17, ent17, stk17 = fw_u32(rec17), fw_u32(rec17 + 0x10), fw_u32(rec17 + 0x14)
        check("S5. 任务表：任务7 entry=0x175192 TCB=0x68000244；任务17 entry=0x137B12 TCB=0x680003FC",
              (ent7 == TASK7_ENTRY and tcb7 == TASK7_TCB and stk7 == TASK7_STACK and
               ent17 == TASK17_ENTRY and tcb17 == TASK17_TCB and stk17 == TASK17_STACK),
              "t7: entry=0x%06X tcb=0x%08X stack=0x%08X | t17: entry=0x%06X tcb=0x%08X stack=0x%08X"
              % (ent7, tcb7, stk7, ent17, tcb17, stk17))

        # ============ 二、空闲基线（KEY=1，不按键） ============
        print("\n=== 二、空闲基线 ===")
        base, blog = run_case(work, "idle", keys=0x00, watch_fb=True)
        bfb = fb_fp(base[FB0])
        print("[idle] DEA4=0x%08X DEA0=0x%08X C=0x%08X tail=%d head=%d "
              "tick=%d FB nz=%d md5=%s"
              % (u32(base[DEA4]), u32(base[DEA0]), u32(base[CTX]),
                 u32(base[RING_TAIL]), u32(base[RING_HEAD]), base["tick"],
                 bfb[0], bfb[1]))
        print("[idle] 环槽: %s" % " ".join(
            "0x%08X" % u32(base[RING][i*4:i*4+4]) for i in range(RING_LEN)))

        sem_obj = [u32(base[SEM14_OBJ][i*4:i*4+4]) for i in range(4)]
        flg_obj = [u32(base[FLG12_OBJ][i*4:i*4+4]) for i in range(4)]
        print("[idle] sem14 对象: self=0x%08X waitq=0x%08X count=0x%08X back=0x%08X"
              % tuple(sem_obj))
        print("[idle] flg12 对象: self=0x%08X waiter=0x%08X pattern=0x%08X back=0x%08X"
              % tuple(flg_obj))
        t7 = base[TASK7_TCB]
        t17 = base[TASK17_TCB]
        print("[idle] 任务7 TCB: %s" % t7.hex())
        print("[idle] 任务17 TCB: %s" % t17.hex())
        print("[idle] cur_tcb=0x%08X ready=0x%08X"
              % (u32(base[CUR_TCB]), u32(base[READY])))
        gate_dump = {k: base[a][0] for k, a in GATE_BYTES.items()}
        print("[idle] 门控字节: %s" %
              " ".join("%s=0x%02X" % (k, v) for k, v in gate_dump.items()))

        check("R1. 空闲 sem14 对象可读（self==对象自指，count=0 起）",
              sem_obj[0] == SEM14_OBJ and sem_obj[2] == 0,
              "self=0x%08X waitq=0x%08X count=0x%04X" %
              (sem_obj[0], sem_obj[1], sem_obj[2]))
        check("R2. 空闲 flg12 位模式=0x00000001（flag12 被任务7等待）",
              flg_obj[2] == 0x00000001,
              "self=0x%08X waiter=0x%08X pattern=0x%08X" %
              (flg_obj[0], flg_obj[1], flg_obj[2]))
        check("R3. 空闲任务7 TCB+0x14 waiptn=0xA2A05E1C（flag12 等待掩码）",
              u32(t7[0x14:0x18]) == 0xA2A05E1C,
              "TCB+0x08=0x%08X TCB+0x0E=0x%04X TCB+0x14=0x%08X TCB+0x20=0x%08X"
              % (u32(t7[8:12]), struct.unpack_from(">H", t7, 0x0E)[0],
                 u32(t7[0x14:0x18]), u32(t7[0x20:0x24])))
        check("R4. 空闲门控字节全 0（C61C/C630/C631/9F59705A/D4DC/9F595AAE）",
              all(gate_dump[k] == 0 for k in
                  ("C61C", "C630", "C631", "9F59705A", "D4DC", "9F595AAE")),
              " ".join("%s=0x%02X" % (k, gate_dump[k]) for k in
                       ("C61C", "C630", "C631", "9F59705A", "D4DC", "9F595AAE")))

        # ============ 三、按下 OK（线 0x02），分轮挂 reglog ============
        print("\n=== 三、自然按下 OK（线 0x02）链上 PC 命中 ===")
        press_pcs = [
            ("twai_sem 入口", PC_TWAI_SEM),
            ("状态机 A 0x137ED4", PC_PHASE_A),
            ("状态机 B 0x1382BE", PC_PHASE_B),
            ("入队 0x138C72", PC_ENQUEUE),
            ("出队 0x138CA0", PC_DEQUEUE),
            ("等待循环 0x139076", PC_WAIT),
            ("分派器 0x207FC0", PC_DISPATCH),
            ("屏幕外壳 0x1FB206", PC_SHELL),
        ]
        press_results = {}
        for label, pc in press_pcs:
            vals, txt = run_case(work, "press_%x" % pc, keys=0x02,
                                 reglog_pc=pc, reglog_max=128, watch_fb=True)
            hits = reg_hits(txt, pc)
            snaps = reg_snapshots(txt, pc)
            press_results[label] = {"hits": hits, "snaps": snaps, "vals": vals}
            fb = fb_fp(vals[FB0])
            print("[press %s] hits=%d DEA4=0x%08X C=0x%08X tail=%d head=%d "
                  "FB nz=%d md5=%s"
                  % (label, hits, u32(vals[DEA4]), u32(vals[CTX]),
                     u32(vals[RING_TAIL]), u32(vals[RING_HEAD]), fb[0], fb[1]))

        # sem 入口寄存器快照（r4=sem id, r5=timeout, r12=err, r14=obj）
        sem_snaps = press_results["twai_sem 入口"]["snaps"]
        if sem_snaps:
            s = sem_snaps[0]
            print("[twai_sem 首拍] r4=0x%08X r5=0x%08X r12=0x%08X r14=0x%08X"
                  % (s.get(4, 0), s.get(5, 0), s.get(12, 0), s.get(14, 0)))
        else:
            print("[twai_sem 首拍] 无命中（出队路径根本没进到内核 sem 调用）")

        any_ring = any(u32(v["vals"][RING][i*4:i*4+4]) != 0
                       for v in press_results.values() for i in range(RING_LEN))
        any_ctx = any(u32(v["vals"][CTX]) != 0 for v in press_results.values())
        any_fb = any(fb_fp(v["vals"][FB0]) != bfb for v in press_results.values())
        check("R5. 物理线自然按下：DEA4 事件字=0x04000000（输入线链路本身成立）",
              u32(press_results["入队 0x138C72"]["vals"][DEA4]) == 0x04000000,
              "DEA4=0x%08X" % u32(press_results["入队 0x138C72"]["vals"][DEA4]))
        check("R6. 按下后事件环未推进（头/尾/16 槽全 0，复现第一轮）",
              not any_ring, "见上各轮环槽/头/尾")
        check("R7. 按下后上下文 C 与 FB0 指纹无变化",
              (not any_ctx) and (not any_fb),
              "any_ctx=%s any_fb=%s" % (any_ctx, any_fb))
        chain_hits = {k: v["hits"] for k, v in press_results.items()
                      if k != "twai_sem 入口"}
        check("R8. 链上固件 PC（状态机/入队/出队/等待/分派/外壳）命中全 0",
              all(h == 0 for h in chain_hits.values()),
              " ".join("%s=%d" % (k, h) for k, h in chain_hits.items()))

        print("\n断言：PASS=%d FAIL=%d  耗时 %.1fs" %
              (len(PASS), len(FAIL), time.time() - t0))
        return 1 if FAIL else 0
    finally:
        pass


if __name__ == "__main__":
    sys.exit(main())
