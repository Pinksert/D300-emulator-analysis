#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_key_nav.py —— 物理按键事件 0x138A2C → UI 任务/菜单回调链路取证探针

    python3 qemu-fr/tools/probe_key_nav.py [--keep] [--dump]

背景（results/analysis/key_matrix_full.md、key_event_injection.md、ui_events.md、
task7_dispatch.md、realos-dispatch.md）：
  * 任务 17 主循环 0x137B12：0x137BE2 读 0x70000008 七根低有效输入线 →
    DEE1=(keys<<1)&0xFE；0x137C04 与 DEE0 比较，变化时更新 DEE0/D44A 并
    call 0x12E6F8；0x137C84 调 0x138A2C 把 DEE1 打包进事件字 DEA4 最高字节。
  * 按键状态机（同函数内 0x137ED4 / 0x138274 两段循环）在新旧键位图有差异时
    经 0x138C72 把 “键位变化”事件 0x01000000 入 16 项环（0x9F58DE4C+i，
    tail=0x9F58DE48，head=0x9F58DE44）并 sig_sem(14)；0x138CA0 出队
    twai_sem(14,-1)，失败回退返回 DEA4；0x139076 循环直到 E & (E ^ DEA0)!=0。
  * 屏幕外壳 0x1FB206 → 0x138D4C → 0x139076 取事件 r8 → 0x1FB318 分派；
    未直接命中的事件进 0x207FC0 消费器（r10=DEA4），分支含
    0x20831E(0x04000000 OK) / 0x20846E(0x08000000) / 0x208138(0x20000000) /
    0x20810A(0x40000000)。
  * 已知风险：本环境 sem14 不可用（twai_sem(14,-1) 返回 -17）；自然启动
    C=0x9F5A3118=0，屏幕外壳不自然进入。

本探针只做运行时取证，不改默认关行为：
  - 自然启动（CF + FAT32 + SER50_IRQ + DISPATCH + 虚拟定时器），D300_KEY=1；
  - 经模型控制口 0x70000020 按下按键线，其余全部由固件自己的扫描/打包/消费链处理；
  - 采样 DEE1/DEA4/环头环尾/环槽/DEA0/任务 7 TCB/上下文 C/FB0 指纹；
  - 用 reglog-on-pc 统计下游关键 PC 命中次数（每轮一个 PC）；
  - 负对照：D300_KEY=0 默认关。

退出码：0=PASS，1=FAIL（断言失败），2=环境/用法错误。
"""

import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FW = REPO / "data" / "B3000112.bin"
QEMU = Path(os.environ.get("D300_QEMU",
                           str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")))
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
TASK7_TCB = 0x68000244
CUR_TCB = 0x68000000
READY = 0x68000004
D44A = 0x9F58D44A
D452 = 0x9F58D452
STATE = 0x9F58D02C
FB0 = 0x9F3E2B20
FB0_LEN = 0x4B000
# 状态机门控/镜像字节（取证用，不断言语义）
GATE_BYTES = {
    "0x9F595BFA": 0x9F595BFA, "0x9F58DEB8": 0x9F58DEB8,
    "0x9F58DEBC": 0x9F58DEBC, "0x9F58DEE2": 0x9F58DEE2,
    "0x9F58DEE9": 0x9F58DEE9, "0x9F58DEEA": 0x9F58DEEA,
    "0x9F58D44A": 0x9F58D44A, "0x9F58D452": 0x9F58D452,
    "0x9F58DE94": 0x9F58DE94, "0x9F58C4C4": 0x9F58C4C4,
    "0x9F58D4DC": 0x9F58D4DC, "0x9F58D450": 0x9F58D450,
    "0x9F58D453": 0x9F58D453, "0x9F58D456": 0x9F58D456,
    "0x9F58C61C": 0x9F58C61C, "0x9F58C630": 0x9F58C630,
    "0x9F58C631": 0x9F58C631, "0x9F59705A": 0x9F59705A,
    "0x9F595AAE": 0x9F595AAE,
}

# ---- 下游关键 PC（reglog-on-pc 命中统计用） ----
PC_PACK = 0x138A2C             # 事件字打包（0x137C84 / 0x137F04 / 0x1382C8 三处调用）
PC_PACK_A = 0x137C8A           # 主循环打包点
PC_PACK_B = 0x137F04           # 状态机 A 打包点
PC_ENQUEUE = 0x138C72          # 入队（键位变化事件 0x01000000）
PC_CHGHANDLER = 0x12E6F8       # 键位变化回调
PC_PHASE_A = 0x137ED4          # 状态机 A 循环
PC_PHASE_B = 0x1382BE          # 状态机 B 循环
PC_DEQUEUE = 0x138CA0          # 出队（twai_sem14）
PC_WAIT = 0x139076             # 事件等待循环
PC_DISPATCH = 0x207FC0         # 事件消费器
PC_SHELL = 0x1FB206            # 屏幕外壳

PASS, FAIL, INFO = [], [], []


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASS if cond else FAIL).append(name)
    return cond


def info(name, _cond=None, detail=""):
    """观测记录：只打印/计数，不计入 PASS/FAIL（条件恒真的取证项不得冒充实断言）。"""
    print("INFO  %-72s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFO.append(name)


def dee1_from_port(port):
    inv = (~port) & 0xFFFF
    x = ((inv & 0x83F0) >> 2) & 0xFFFF
    x = (x | (x >> 12)) & 0xFFFF
    return x & 0xFF


def u32(b):
    return struct.unpack(">I", b)[0]


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def run_case(work, tag, keys, mode2=0, pre=1.2, post=2.2,
             key_on=True, reglog_pc=0, reglog_max=64, watch_fb=False,
             release_after=0.0):
    """跑一轮自然启动 + 可选按键；返回 (vals, log_text, watch_text)。"""
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img, logf, watch = rd / "img.bin", rd / "qemu.log", rd / "watch.log"
    pnf.build_fat32_image(str(img), pnf.GEOM4)
    env = pnf.base_env(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_SER50_IRQ="1", D300_DISPATCH="1",
        D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_MAX="0",
        D300_KEY=("1" if key_on else None), D300_KEY_LOG="1",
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
        if key_on and keys:
            r1 = g.xfer(("M%x,1:%02x" % (CTL, keys)).encode())
            r2 = g.xfer(("M%x,1:%02x" % (CTL + 1, mode2)).encode())
            if r1 != b"OK" or r2 != b"OK":
                raise RuntimeError("控制口写入失败: %r %r" % (r1, r2))
            g.cont()
            if release_after > 0.0:
                time.sleep(release_after)
                g.interrupt()
                g.xfer(("M%x,1:00" % CTL).encode())
                g.cont()
        time.sleep(post)
        g.interrupt()
        vals = {}
        for a, n in [(PORT08, 2), (PORT0C, 1), (CTL, 8),
                     (DEE0, 2), (DEA0, 4), (DEA4, 4),
                     (RING_HEAD, 4), (RING_TAIL, 4), (RING, RING_LEN * 4),
                     (CTX, 4), (TASK7_TCB, 44), (CUR_TCB, 4), (READY, 4),
                     (D44A, 1), (D452, 1), (STATE, 12)]:
            vals[a] = g.read(a, n)
        for name, a in GATE_BYTES.items():
            vals[a] = g.read(a, 1)
        if watch_fb:
            vals[FB0] = g.read(FB0, FB0_LEN)
        m = re.findall(r"FR-TICK:.*\(#(\d+)\)", read_text(logf))
        vals["tick"] = int(m[-1]) if m else 0
        vals["dir"] = rd
        txt = read_text(logf)
        wt = read_text(watch)
        return vals, txt, wt
    finally:
        if g:
            g.close()
        if p:
            p.terminate()
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()


def reg_hits(txt, pc):
    return len(re.findall(r"FR: REG pc=0x%08x " % pc, txt))


def fb_fingerprint(fb):
    nz = sum(1 for b in fb if b)
    return nz, hashlib.md5(fb).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="保留临时目录")
    ap.add_argument("--dump", action="store_true", help="只转储状态，不跑断言")
    a = ap.parse_args()
    if pnf is None:
        print("环境错误：无法 import probe_natural_fat32", flush=True)
        return 2
    if not QEMU.is_file() or not FW.is_file():
        print("环境错误：QEMU 或固件不存在", flush=True)
        return 2

    work = Path(tempfile.mkdtemp(prefix="key_nav_"))
    t0 = time.time()
    try:
        # ---------- 1. 基线空闲（KEY=1，不按键） ----------
        base, blog, bwt = run_case(work, "idle", 0x00, watch_fb=True)
        base_fb = fb_fingerprint(base[FB0])
        print("\n[基线 idle] DEA4=0x%08x DEA0=0x%08x C=0x%08x "
              "tail=%d head=%d tick=%d FB nz=%d md5=%s"
              % (u32(base[DEA4]), u32(base[DEA0]), u32(base[CTX]),
                 u32(base[RING_TAIL]), u32(base[RING_HEAD]), base["tick"],
                 base_fb[0], base_fb[1]))
        print("[基线 idle] 环槽: %s" %
              " ".join("0x%08x" % u32(base[RING][i*4:i*4+4])
                       for i in range(RING_LEN)))

        # ---------- 2. 逐键按下：线 → DEE1 → DEA4 打包 ----------
        sweep = {}
        for key in (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40):
            v, txt, wt = run_case(work, "line%02x" % key, key, watch_fb=False)
            port = struct.unpack(">H", v[PORT08])[0]
            dee1 = v[DEE0][1]
            dea4 = u32(v[DEA4])
            tail = u32(v[RING_TAIL])
            head = u32(v[RING_HEAD])
            ring = [u32(v[RING][i*4:i*4+4]) for i in range(RING_LEN)]
            sweep[key] = dict(port=port, dee1=dee1, dea4=dea4, tail=tail,
                               head=head, ring=ring, v=v, txt=txt, wt=wt)
            print("\n[键 0x%02x] port=0x%04x DEE1=0x%02x DEA4=0x%08x "
                  "tail=%d head=%d" % (key, port, dee1, dea4, tail, head))
            print("  环槽: %s" % " ".join("0x%08x" % x for x in ring))

        # ---------- 3. 按下 OK 键全状态快照（含 FB） ----------
        ok, oktxt, okwt = run_case(work, "ok_press", 0x02, watch_fb=True)
        ok_fb = fb_fingerprint(ok[FB0])
        ok_ring = [u32(ok[RING][i*4:i*4+4]) for i in range(RING_LEN)]
        print("\n[OK 按下快照] DEA4=0x%08x DEA0=0x%08x C=0x%08x "
              "tail=%d head=%d tick=%d FB nz=%d md5=%s"
              % (u32(ok[DEA4]), u32(ok[DEA0]), u32(ok[CTX]),
                 u32(ok[RING_TAIL]), u32(ok[RING_HEAD]), ok["tick"],
                 ok_fb[0], ok_fb[1]))
        print("[OK 按下快照] 环槽: %s" % " ".join("0x%08x" % x for x in ok_ring))
        print("[OK 按下快照] 门控字节: %s" %
              " ".join("%s=0x%02x" % (k, ok[GATE_BYTES[k]][0])
                       for k in GATE_BYTES))

        # ---------- 3b. 按下再松开（双边沿）取证 ----------
        tgl = {}
        for tag, pc in (("tgl_enqueue", PC_ENQUEUE), ("tgl_phaseA", PC_PHASE_A)):
            v, txt, wt = run_case(work, tag, 0x02, post=1.4, release_after=0.8,
                                  reglog_pc=pc, reglog_max=64)
            tgl[tag] = dict(hits=reg_hits(txt, pc),
                            dea4=u32(v[DEA4]), dea0=u32(v[DEA0]),
                            tail=u32(v[RING_TAIL]), head=u32(v[RING_HEAD]),
                            ring=[u32(v[RING][i*4:i*4+4]) for i in range(RING_LEN)])
            print("\n[toggle-%s] PC=0x%08x 命中=%d DEA4=0x%08x DEA0=0x%08x "
                  "tail=%d head=%d" % (tag, pc, tgl[tag]["hits"],
                                       tgl[tag]["dea4"], tgl[tag]["dea0"],
                                       tgl[tag]["tail"], tgl[tag]["head"]))
            print("  环槽: %s" % " ".join("0x%08x" % x for x in tgl[tag]["ring"]))

        # ---------- 4. 下游 PC 命中取证（OK 键 0x02，每轮一个 PC） ----------
        nav = {}
        nav_sites = [
            ("pack", PC_PACK), ("packA", PC_PACK_A), ("packB", PC_PACK_B),
            ("chg", PC_CHGHANDLER), ("phaseA", PC_PHASE_A),
            ("phaseB", PC_PHASE_B), ("enqueue", PC_ENQUEUE),
            ("dequeue", PC_DEQUEUE), ("wait", PC_WAIT),
            ("dispatch", PC_DISPATCH), ("shell", PC_SHELL),
        ]
        for tag, pc in nav_sites:
            v, txt, wt = run_case(work, "nav_" + tag, 0x02, post=2.2,
                                  reglog_pc=pc, reglog_max=64)
            hits = reg_hits(txt, pc)
            nav[tag] = dict(hits=hits, v=v, txt=txt)
            print("\n[nav-%s] PC=0x%08x 命中=%d DEA4=0x%08x C=0x%08x"
                  % (tag, pc, hits, u32(v[DEA4]), u32(v[CTX])))

        # ---------- 5. 负对照：默认关 D300_KEY=0 ----------
        neg, nlog, nwt = run_case(work, "off", 0x02, key_on=False)
        print("\n[负对照 off] 日志含 FR-KEY: %s  DEA4=0x%08x DEE1=0x%02x"
              % ("FR-KEY" in nlog, u32(neg[DEA4]), neg[DEE0][1]))

        # ================= 派生事实 =================
        ring_has_chg = any(x == 0x01000000 for x in ok_ring)
        ring_adv = (u32(ok[RING_TAIL]) != u32(base[RING_TAIL]) or
                    u32(ok[RING_HEAD]) != u32(base[RING_HEAD]))
        fb_changed = ok_fb[1] != base_fb[1]
        ctx_changed = u32(ok[CTX]) != u32(base[CTX])
        enqueue_hit = nav["enqueue"]["hits"] > 0
        tgl_enqueue_hit = tgl["tgl_enqueue"]["hits"] > 0 or \
            tgl["tgl_phaseA"]["hits"] > 0
        tgl_ring_chg = any(x == 0x01000000 for x in tgl["tgl_enqueue"]["ring"])
        consumer_hit = (nav["dequeue"]["hits"] > 0 or
                        nav["dispatch"]["hits"] > 0 or
                        nav["shell"]["hits"] > 0)
        print("\n[派生事实] 环含 0x01000000=%s 环推进=%s 入队命中=%s "
              "双边沿入队命中=%s 双边沿环含事件=%s 消费链命中=%s C 变化=%s "
              "FB 变化=%s"
              % (ring_has_chg, ring_adv, enqueue_hit, tgl_enqueue_hit,
                 tgl_ring_chg, consumer_hit, ctx_changed, fb_changed))

        if a.dump:
            return 0

        # ================= 断言 =================
        # A. 物理线 → 固件扫描 → 事件字打包（矩阵层端到端）
        check("A1. 基线空闲：模型日志在建，DEE1=0、DEA4=0",
              "FR-KEY: 输入线模型已建" in blog and base[DEE0][1] == 0 and
              u32(base[DEA4]) == 0,
              "DEE1=0x%02x DEA4=0x%08x" % (base[DEE0][1], u32(base[DEA4])))

        for key, s in sweep.items():
            want_dee1 = (key << 1) & 0xFE
            want_ev = want_dee1 << 24
            check("A-%02x. 线 0x%02x：端口公式/DEE1/DEA4 高字节一致=0x%02x"
                  % (key, key, want_dee1),
                  dee1_from_port(s["port"]) == s["dee1"] == want_dee1 and
                  s["dea4"] == want_ev,
                  "port=0x%04x DEE1=0x%02x DEA4=0x%08x"
                  % (s["port"], s["dee1"], s["dea4"]))
            check("A-%02x. watch 记录固件写入 DEE1 00→%02x" % (key, want_dee1),
                  ("new=%02x" % want_dee1) in s["wt"])

        # B. 下游链路状态取证（记录实测事实，不硬造 PASS）
        check("B1. 按下 OK 后事件字 DEA4=0x04000000（0x138A2C 打包）",
              u32(ok[DEA4]) == 0x04000000,
              "0x%08x" % u32(ok[DEA4]))

        info("B2. 事件环 tail/head/槽位（实测：推进=%s 含 0x01000000=%s）"
              % (ring_adv, ring_has_chg), True,
              "base tail=%d head=%d  press tail=%d head=%d ring=%s"
              % (u32(base[RING_TAIL]), u32(base[RING_HEAD]),
                 u32(ok[RING_TAIL]), u32(ok[RING_HEAD]),
                 " ".join("0x%08x" % x for x in ok_ring)))

        tcb = ok[TASK7_TCB]
        tcb_state = u32(tcb[8:12])
        tcb_wait = u32(tcb[0x14:0x18])
        info("B3. 任务 7 TCB 终态采样（state=0x%08x waitpat=0x%08x）"
              % (tcb_state, tcb_wait), True,
              "cur_tcb=0x%08x ready=0x%08x"
              % (u32(ok[CUR_TCB]), u32(ok[READY])))

        info("B4. 按键前后上下文 C（基线 0x%08x → 按下 0x%08x，变化=%s）"
              % (u32(base[CTX]), u32(ok[CTX]), ctx_changed), True,
              "FB nz=%d md5=%s" % (ok_fb[0], ok_fb[1]))

        for tag, n in nav_sites:
            info("B5-%s. 下游 PC 0x%08x 命中 %d 次" % (tag, n, nav[tag]["hits"]),
                  True, "见 nav 日志")

        info("B6. 按下再松开双边沿：状态机/入队命中=%s 环含 0x01000000=%s"
              % (tgl_enqueue_hit, tgl_ring_chg), True,
              "tgl_enqueue hits=%d tgl_phaseA hits=%d"
              % (tgl["tgl_enqueue"]["hits"], tgl["tgl_phaseA"]["hits"]))

        # C. 负对照
        check("C1. 默认关：无 FR-KEY 模型日志", "FR-KEY" not in nlog)
        check("C2. 默认关：固件空闲线读成全低 → DEE1=0xFE、DEA4=0xFE000000",
              neg[DEE0][1] == 0xFE and u32(neg[DEA4]) == 0xFE000000,
              "DEE1=0x%02x DEA4=0x%08x" % (neg[DEE0][1], u32(neg[DEA4])))

        print("\n断言：PASS=%d FAIL=%d  观测记录(INFO)=%d  耗时 %.1fs" %
              (len(PASS), len(FAIL), len(INFO), time.time() - t0), flush=True)
        if FAIL:
            for f in FAIL:
                print("  FAILED: %s" % f, flush=True)
        return 1 if FAIL else 0
    except Exception as e:
        print("环境错误：%r" % (e,), flush=True)
        return 2
    finally:
        if not a.keep:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print("保留临时目录：%s" % work, flush=True)


if __name__ == "__main__":
    sys.exit(main())
