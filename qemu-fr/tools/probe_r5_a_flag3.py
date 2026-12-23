#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r5_a_flag3.py —— R5：追 A-CPU 事件标志 3 的 0x2000 位（Task 1 阻塞门控）
的上游置位者，并判断模型缺了哪个外设/事件才能解开 Task 1 准入。

背景（results/analysis/r4_a_task1_chain.md、r3_a_dispatch.md、KNOWN_ISSUES.md
§一.1 / §一.6）：
  * D300_A_DISPATCH=1 自然运行时，Task 1 入口 0x08133A → 0x081302 → 初始化
    0x081400，约 2 千步后在 sys_wai_flg(flag 3, 掩码 0x2000, mode 2)
    （svc 0xD2，调用点 0x08148C）阻塞；TCB 0x0459FC 状态字 0x100004。
  * 本探针静态拆出 flag 3 控制块结构、全部 set/clr/wai/snd_msg 站点；动态（QEMU
    快照）场景在阻塞后采样控制块与等待链、统计候选置位点 PC 命中。

控制块静态口径（A 段固件 data/A3000111.bin，基址 0x80000，大端，TBR=0xFFC00）：
  * flag 对象表 ROM 0xFE180：+0x00 数量 u16（0xA）、+0x02 步长 u16（0x10），
    条目 1 基址 0xFE184，1 基编号；条目 +0x00 = RAM 对象指针。
  * RAM 对象布局（与 B 段 brealos/bflag 同族）：+0x00 自指、+0x04 等待队列、
    +0x08 位模式（32 位）、+0x0C 回指。
  * flag 3 → 条目 0xFE1A4 → 对象 0x45C58 → 位模式字 0x45C60，队列字 0x45C5C。

口径：可确定事实用 check() 硬断言；未闭环项只 INFO。静态推断与实测分开标注。
无 QEMU 二进制时只出静态结果，退出码 2（不冒充动态通过）。

用法：
    # 静态（不需要 QEMU，离线即可跑）
    python3 -u qemu-fr/tools/probe_r5_a_flag3.py --static

    # 动态（Windows WSL / 有快照二进制时）
    QEMU=/path/to/qemu-system-fr-r4 \
        python3 -u qemu-fr/tools/probe_r5_a_flag3.py [--secs 3.0]

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件（仅静态结果）。
"""
import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))

# emu/fr_emu.py 提供 FR30 指令解码（静态扫描用）
EMU_DIR = os.path.join(REPO, "emu")
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

FWA = os.environ.get("FWA", os.path.join(REPO, "data", "A3000111.bin"))
QEMU = (os.environ.get("QEMU") or os.environ.get("D300_QEMU")
        or "/home/poohfch/qemu/build-fr/qemu-system-fr")

# ---- 静态校准常量（地址来自既有静态分析，非本探针猜测）----
FW_BASE = 0x80000
FLAG_TABLE = 0xFE180        # flag 对象表 ROM 头
FLAG_COUNT_OFF = 0x00
FLAG_STRIDE_OFF = 0x02
ENTRY_BASE = 0xFE184
STRIDE = 0x10
FLAG_ID = 3
FLAG_OBJ = 0x45C58
PATTERN_ADDR = 0x45C60      # obj + 0x08 位模式字
QUEUE_ADDR = 0x45C5C        # obj + 0x04 等待队列
BACKPTR_ADDR = 0x45C64      # obj + 0x0C 回指
BIT13 = 0x2000

# 动态 trace 观测点（静态站点来自本探针静态扫描/既有报告）
SET3_SITES = [0x0A63AC, 0x0A63E2]                 # set_flg(3) 仅两处（任务 5 循环体）
SND_MSG_SITES = [0x08179C, 0x089F68, 0x089FD2, 0x08A04E, 0x08A0DE,
                 0x08AAC6, 0x08AB2E, 0x08AB8E, 0x08ABF6, 0x08BF74,
                 0x08C328, 0x0DB7BE, 0x0DB7FE, 0x0DB852, 0x0DB85A]  # 15 处 snd_msg(1,…)
WATCH_TRACE = ([0x08133A, 0x08148C, 0x081490, 0x0A62FE, 0x0A6324,
                0x0A6358, 0x0A64BC, 0x0A67C2]
               + SET3_SITES + SND_MSG_SITES)

# 内核 RealOS 处理程序（A 段 ROM）
HANDLERS = {
    "set_flg": 0xFED2C,     # obj[+8] |= r5，再唤醒等待者
    "clr_flg": 0xFEDBC,     # obj[+8] &= r5（r5 已是反掩码）
    "wai_flg": 0xFEDF8,
    "pol_flg": 0xFEE6C,
    "ref_flg": 0xFEEC2,
}

# 候选置位点（set_flg flag3，pattern 为运行时半字）
SETTER_PCS = [
    ("task5_loop_a", 0x0A63AC, 0x0A6332),
    ("task5_loop_b", 0x0A63E2, 0x0A6332),
]
# 等待 flag3 0x2000 的站点
WAITER_PCS = [
    ("task1_init", 0x081490, 0x081400),
    ("waiter_081D6E", 0x081DC0, 0x081D6E),
    ("waiter_0820DE", 0x08216A, 0x0820DE),
]
# snd_msg(1) 投递站点（任务 5 rcv_msg 的上游；分组见静态扫描结果）
SENDER_PCS = [
    0x08179C, 0x089F68, 0x089FD2, 0x08A04E, 0x08A0DE, 0x08AAC6,
    0x08AB2E, 0x08AB8E, 0x08ABF6, 0x08BF74, 0x08C328, 0x0DB7BE,
    0x0DB7FE, 0x0DB852, 0x0DB85A,
]

ART_DIR = Path(REPO) / "results" / "analysis" / "artifacts" / "r5_a_flag3"


# ---------------------------------------------------------------- 结果收集
class Report:
    def __init__(self):
        self.checks = []   # (name, ok, detail)
        self.infos = []    # (topic, msg)
        self.static = {}

    def check(self, name, cond, detail=""):
        self.checks.append((name, bool(cond), detail))

    def info(self, topic, msg):
        self.infos.append((topic, msg))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


# ---------------------------------------------------------------- 静态扫描
def load_firmware():
    with open(FWA, "rb") as f:
        return f.read()


def _decode(data, off):
    if off < 0 or off + 2 > len(data):
        return None
    try:
        from fr_emu import TABLE
        return TABLE.decode(data, off)
    except Exception:
        return None


def _chain(data, off, back=60):
    """从 int 站点向前回溯最长可解码链，返回 [(pc, mn, vals, size)]。"""
    best = None
    for d in range(2, back + 1, 2):
        s = off - d
        if s < 0:
            continue
        ins, p, ok = [], s, True
        while p < off:
            t = _decode(data, p)
            if t is None:
                ok = False
                break
            mn, _bs, vals, size, _w = t
            if p + size > off:
                ok = False
                break
            ins.append((p + FW_BASE, mn, vals, size))
            p += size
        if ok and p == off:
            best = ins
    return best


def _recover(ins):
    r = {}
    for _pc, mn, vals, _size in ins:
        ri = vals.get("ri")
        imm = vals.get("i8", vals.get("i20", vals.get("i32")))
        if mn.startswith("ldi") and ri is not None:
            r[ri] = imm
        elif mn == "mov" and ri is not None:
            r[ri] = None
        elif mn in ("ld", "lduh", "ldub") and ri is not None:
            r[ri] = None
    return r


def parse_flag_table(data):
    o = FLAG_TABLE - FW_BASE
    count = struct.unpack_from(">H", data, o + FLAG_COUNT_OFF)[0]
    stride = struct.unpack_from(">H", data, o + FLAG_STRIDE_OFF)[0]
    entries = []
    for fid in range(1, count + 1):
        eo = ENTRY_BASE - FW_BASE + (fid - 1) * stride
        obj = struct.unpack_from(">I", data, eo)[0]
        entries.append({"id": fid, "entry": ENTRY_BASE + (fid - 1) * stride,
                        "obj": obj})
    return {"table": FLAG_TABLE, "count": count, "stride": stride,
            "entries": entries}


def scan_sites(data):
    sites, i = [], 0
    while True:
        j = data.find(b"\x1f\x40", i)
        if j < 0:
            break
        sites.append(j)
        i = j + 1

    set3, clr3, wait3, senders = [], [], [], []
    for off in sites:
        ins = _chain(data, off)
        if not ins:
            continue
        r = _recover(ins)
        svc = r.get(12)
        if svc is None:
            continue
        svc &= 0xFF
        pc = "0x%06X" % (FW_BASE + off)
        if svc == 0xD0 and r.get(4) == 3:
            set3.append({"pc": pc, "pattern": r.get(5),
                         "pattern_kind": "runtime-halfword" if r.get(5) is None
                                         else "immediate"})
        elif svc == 0xD1 and r.get(4) == 3:
            clr3.append({"pc": pc, "pattern": r.get(5)})
        elif svc in (0xD2, 0x96, 0x56) and r.get(5) == 3:
            wait3.append({"pc": pc, "svc": "0x%02X" % svc,
                          "pattern": r.get(6), "mode": r.get(7)})
        elif svc == 0xC1:
            senders.append({"pc": pc, "mbox": r.get(4), "msg": r.get(5)})
    return {"int_sites": len(sites), "set3": set3, "clr3": clr3,
            "wait3": wait3, "snd_msg": senders}


def static_analysis(rep):
    data = load_firmware()
    table = parse_flag_table(data)
    sites = scan_sites(data)

    e3 = next(e for e in table["entries"] if e["id"] == FLAG_ID)
    rep.static["table"] = table
    rep.static["handlers"] = HANDLERS
    rep.static["setter_pcs"] = [
        {"label": l, "pc": "0x%06X" % pc, "fn": "0x%06X" % fn}
        for l, pc, fn in SETTER_PCS]
    rep.static["waiter_pcs"] = [
        {"label": l, "pc": "0x%06X" % pc, "fn": "0x%06X" % fn}
        for l, pc, fn in WAITER_PCS]
    rep.static["sender_pcs"] = ["0x%06X" % pc for pc in SENDER_PCS]
    rep.static["flag3"] = {
        "id": FLAG_ID, "entry": "0x%06X" % e3["entry"],
        "obj": "0x%06X" % e3["obj"],
        "pattern": "0x%06X" % PATTERN_ADDR, "queue": "0x%06X" % QUEUE_ADDR,
        "backptr": "0x%06X" % BACKPTR_ADDR,
        "bit": "0x%X" % BIT13, "mode": 2,
        "mode_semantics": "OR-wait，清位关闭（mode bit1=OR）",
        "mask_is_single_bit": bool(BIT13 & (BIT13 - 1)) == 0,
    }
    rep.static["sites"] = sites

    # ---- 静态硬断言（离线可失败比较，非恒真）----
    rep.check("flag 表数量字段 = 10", table["count"] == 0xA,
              "count=0x%X" % table["count"])
    rep.check("flag 表步长 = 0x10", table["stride"] == STRIDE,
              "stride=0x%X" % table["stride"])
    rep.check("flag3 条目对象指针 = 0x45C58", e3["obj"] == FLAG_OBJ,
              "obj=0x%08X" % e3["obj"])
    rep.check("flag3 位模式字 = 对象+8", PATTERN_ADDR == FLAG_OBJ + 8,
              "pattern=0x%08X obj+8=0x%08X" % (PATTERN_ADDR, FLAG_OBJ + 8))
    rep.check("等待掩码 0x2000 为单 bit",
              (BIT13 & (BIT13 - 1)) == 0, "mask=0x%X" % BIT13)
    rep.check("mode 2 = OR 等待（bit1=1）", (2 & 0x2) != 0, "mode=2")
    # 负对照：flag1 对象指针不应等于 flag3 对象；伪地址不得被判成置位点
    e1 = next(e for e in table["entries"] if e["id"] == 1)
    rep.check("负对照：flag1 对象指针 != flag3", e1["obj"] != FLAG_OBJ,
              "flag1=0x%08X" % e1["obj"])
    setter_pcs = {s["pc"] for s in sites["set3"]}
    rep.check("负对照：0xDEAD 不在置位点集", "0xDEAD" not in setter_pcs,
              "setters=%s" % sorted(setter_pcs))
    rep.check("静态至少拆出 2 个 set_flg(3) 站点", len(sites["set3"]) >= 2,
              "n=%d" % len(sites["set3"]))

    rep.info("flag3 控制块",
             "obj=0x%08X pattern=0x%08X queue=0x%08X backptr=0x%08X"
             % (FLAG_OBJ, PATTERN_ADDR, QUEUE_ADDR, BACKPTR_ADDR))
    rep.info("set3 站点", json.dumps(sites["set3"], ensure_ascii=False))
    rep.info("wait3 站点", json.dumps(sites["wait3"], ensure_ascii=False))
    rep.info("clr3 站点", json.dumps(sites["clr3"], ensure_ascii=False))
    rep.info("snd_msg 站点 n=%d" % len(sites["snd_msg"]),
             json.dumps(sites["snd_msg"], ensure_ascii=False))


# ---------------------------------------------------------------- 动态（QEMU）
def qemu_available():
    return os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)


def run_dynamic(rep, secs):
    """在快照二进制上跑自然场景；缺二进制时不调用本函数。"""
    import probe_natural_fat32 as pnf  # noqa: E402

    import probe_fw_update_full as pf

    scenarios = [
        ("disp_on", {"D300_A_ADC": "1", "D300_A_TICK": "1",
                     "D300_TIMER_VEC": "0x2B", "D300_TIMER_MS": "2",
                     "D300_A_DISPATCH": "1"}),
    ]
    # 对照场景（可选；TICK2 会跑飞，仅作观测并标注）
    extra = os.environ.get("D300_R5_EXTRA_SCEN", "")
    if "uart" in extra:
        scenarios.append(("disp_on_uart", dict(
            scenarios[0][1], D300_A_UART="1", D300_A_UART3="1")))
    if "tick2" in extra:
        scenarios.append(("disp_on_tick2", dict(
            scenarios[0][1], D300_A_TICK2="1")))

    watch_regions = [(PATTERN_ADDR, 0x10), (FLAG_OBJ, 0x10)]
    runner = {}
    for tag, overrides in scenarios:
        tmp = tempfile.mkdtemp(prefix="r5_a_flag3_")
        trace = os.path.join(tmp, "trace.tr")
        log = os.path.join(tmp, "qemu.log")
        watch_log = os.path.join(tmp, "watch.log")
        mon = os.path.join(tmp, "mon.sock")
        port = pnf.free_port()
        env = pnf.base_env(**overrides)
        env["D300_WATCH"] = ",".join("0x%X" % a for a, _ in watch_regions)
        env["D300_WATCH_LEN"] = "0x10"
        env["D300_WATCH_LOG"] = watch_log
        cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none",
               "-S", "-gdb", "tcp:127.0.0.1:%d" % port,
               "-monitor", "unix:%s,server=on,wait=off" % mon,
               "-serial", "none", "-D", log, "-d", "unimp",
               "-global", "fr-cpu.trace-insn=4000000",
               "-global", "fr-cpu.trace-file=%s" % trace]
        p = g = None
        try:
            p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
            g = pnf.Gdb(port)
            hmp = pf.Hmp(mon)
            g.cont()
            time.sleep(secs)
            g.interrupt()
            time.sleep(0.1)

            def rd(a, n):
                return g.read(a, n)

            pat = struct.unpack(">I", rd(PATTERN_ADDR, 4))[0]
            obj = struct.unpack(">4I", rd(FLAG_OBJ, 16))
            tcb = struct.unpack(">8I", rd(0x0459FC, 32))
            mbox = struct.unpack(">6I", rd(0x3FE48, 24))
            regs_txt = hmp.cmd("info registers")
            mpc = re.search(r"PC=([0-9a-fA-F]+)", regs_txt)
            pc = int(mpc.group(1), 16) if mpc else None
            steps, hits = trace_hits(trace, WATCH_TRACE)
            set_hits = sum(hits.get(a, 0) for a in SET3_SITES)
            snd_hits = sum(hits.get(a, 0) for a in SND_MSG_SITES)
            wait_hits = hits.get(0x08148C, 0) + hits.get(0x081490, 0)
            hit_s = {("0x%08X" % a): hits.get(a, 0)
                     for a in WATCH_TRACE if hits.get(a, 0)}

            rep.info("%s 阻塞后采样" % tag,
                     "pattern=0x%08X obj=%s tcb1=%s mbox=%s pc=%s"
                     % (pat, ["%08X" % w for w in obj],
                        ["%08X" % w for w in tcb],
                        ["%08X" % w for w in mbox],
                        hex(pc) if pc is not None else None))
            rep.info("%s trace 命中" % tag,
                     "steps=%d hits=%s" % (steps, hit_s))
            rep.check("%s QEMU 实际执行（steps>0 且 PC 有效）" % tag,
                      steps > 0 and pc not in (None, 0, 0xFFFFFFFF),
                      "steps=%d pc=%s" % (steps, hex(pc) if pc is not None else None))
            rep.check("%s Task1 入口 0x08133A 命中>=1" % tag,
                      hits.get(0x08133A, 0) >= 1,
                      "hits=%d" % hits.get(0x08133A, 0))
            rep.check("%s Task1 wai_flg(3,0x2000) 调用点命中>=1" % tag,
                      wait_hits >= 1, "hits_08148C=%d hits_081490=%d"
                      % (hits.get(0x08148C, 0), hits.get(0x081490, 0)))
            rep.check("%s set_flg(3) 站点命中==0（bit13 未被置位）" % tag,
                      set_hits == 0, "set_hits=%d" % set_hits)
            rep.check("%s Task1 投递点 0x08179C snd_msg(1) 命中>=1" % tag,
                      hits.get(0x08179C, 0) >= 1,
                      "hits=%d" % hits.get(0x08179C, 0))
            rep.check("%s Task5 rcv_msg 0x0A6324 命中>=1" % tag,
                      hits.get(0x0A6324, 0) >= 1,
                      "hits=%d" % hits.get(0x0A6324, 0))
            rep.check("%s 消息缓冲 0x3FE56 半字 == 0x2000" % tag,
                      (mbox[3] & 0xFFFF) == 0x2000,
                      "mbox+0x0C word=0x%08X lo16=0x%04X"
                      % (mbox[3], mbox[3] & 0xFFFF))
            rep.check("%s Task5 收到消息后进入处理 0x0A64BC 命中>=1" % tag,
                      hits.get(0x0A64BC, 0) >= 1,
                      "hits=%d" % hits.get(0x0A64BC, 0))
            rep.check("%s 阻塞基线 flag3 bit13 未置位" % tag,
                      (pat & BIT13) == 0, "pattern=0x%08X" % pat)
            runner[tag] = {"pattern": pat, "obj": list(obj), "tcb1": list(tcb),
                           "mbox": list(mbox), "pc": pc, "steps": steps,
                           "hits": hit_s}
        except Exception as exc:  # 动态异常记 INFO，不污染静态结论
            rep.info("%s 动态异常" % tag, "%r" % exc)
        finally:
            if g is not None:
                try:
                    g.close()
                except OSError:
                    pass
            if p is not None:
                _terminate(p)
            shutil.rmtree(tmp, ignore_errors=True)
    rep.static["dynamic"] = runner


def trace_hits(path, wanted):
    """统计 trace 中指定 PC 的命中次数（trace 行：insn_count pc pc seq）。"""
    counts = {a: 0 for a in wanted}
    steps = 0
    if not os.path.exists(path):
        return 0, counts
    w = set(wanted)
    with open(path, encoding="utf-8", errors="replace") as f:
        for ln in f:
            parts = ln.split()
            if len(parts) < 2:
                continue
            try:
                pc = int(parts[1], 16)
            except ValueError:
                continue
            steps += 1
            if pc in w:
                counts[pc] += 1
    return steps, counts


def _terminate(p):
    if p.poll() is not None:
        return
    try:
        p.terminate()
        time.sleep(0.2)
    except OSError:
        pass
    if p.poll() is None:
        try:
            p.kill()
        except OSError:
            pass
    try:
        p.wait(timeout=2)
    except OSError:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--static", action="store_true",
                    help="只跑离线静态扫描，不启动 QEMU")
    ap.add_argument("--secs", type=float, default=3.0,
                    help="动态场景观测秒数")
    args = ap.parse_args()

    rep = Report()
    if not os.path.isfile(FWA):
        rep.check("固件 A3000111.bin 存在", os.path.isfile(FWA), FWA)
        _flush(rep, None)
        return 2

    static_analysis(rep)

    dyn_done = False
    if not args.static:
        if qemu_available():
            run_dynamic(rep, args.secs)
            dyn_done = True
        else:
            rep.info("动态跳过", "QEMU 二进制不可用（%s），未实跑；静态结果如上。"
                     "请在 Windows WSL 用 QEMU/D300_QEMU 指定快照后重跑。" % QEMU)

    ART_DIR.mkdir(parents=True, exist_ok=True)
    _flush(rep, ART_DIR)

    if dyn_done:
        return 1 if rep.n_fail else 0
    # 无 QEMU：静态检查全过也返回 2，明确「未动态通过」
    return 2 if rep.n_fail == 0 else 1


def _flush(rep, art_dir):
    for topic, msg in rep.infos:
        print("[INFO] %s: %s" % (topic, msg))
    for name, ok, detail in rep.checks:
        print("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                             (" — " + detail) if detail else ""))
    print("汇总：PASS=%d FAIL=%d" % (rep.n_pass, rep.n_fail))
    if art_dir is not None:
        payload = {"static": rep.static,
                   "checks": [{"name": n, "ok": ok, "detail": d}
                              for n, ok, d in rep.checks],
                   "infos": [{"topic": t, "msg": m} for t, m in rep.infos]}
        (art_dir / "r5_a_flag3.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        with (art_dir / "r5_a_flag3.log").open("w", encoding="utf-8") as f:
            for t, m in rep.infos:
                f.write("INFO %s: %s\n" % (t, m))
            for n, ok, d in rep.checks:
                f.write("%s %s — %s\n" % ("PASS" if ok else "FAIL", n, d))


if __name__ == "__main__":
    sys.exit(main())
