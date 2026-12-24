#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r16_flag4_src.py — Round 16 C 子任务：追 Task6 wai_flg(4,0x780) 的触发源
（R15 遗留），重点槽 0x3F07C(=0xA93AE, vec 0x25) 与 0x3F020(=0xA9560, vec 0x11)
的注册者/调用链及门控 [0x560] bit3。

静态（全镜像 A 段反汇编 + ins_A.pkl 缓存）：
  1. 全镜像找所有写 0x3F07C / 0x3F020 的站点（ldi:20 装槽地址 + 后续 st/stb/sth），
     区分注册写入 / 清槽写入 / 读槽派发器；
  2. 0xA93AE 回调体范围、[0x560] bit3 门控流、出口；0xA93FA 与 0xA9444 两个
     set_flg(4,0x400) 站点各自的分支路径；0xA9444 的入口与调用链；
  3. 0x560..0x56F 块读写站点分类，确认 bit3 是否有固件写者；
  4. vec 0x11 向量表项与派发器；模型侧 vec 0x11/0x25 请求源普查。

动态（可选，QEMU 存在时复刻 R13/R15 自然链 env）：
  统计 vec 0x25/0x11 受理次数与目标 PC 命中；只读快照 [0x560]、0x45658、
  0x3F07C/0x3F020/0x3F0E4、flag4、Task6 TCB。0 命中按“边界：仍未…”记 PASS。

口径：不修改 QEMU 源码/构建树、不改既有探针/文档/索引、不 git 操作；无恒真断言；
未发生观测记边界，数值记 INFO。
"""
import argparse
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_emu import TABLE

QEMU = os.environ.get("QEMU") or "/home/poohfch/qemu/build-fr/qemu-system-fr"
FWA = os.path.join(REPO, "data", "A3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r16_flag4_src"
BASE = 0x80000
TRACE_LIMIT = 10_000_000

PASS = 0
FAIL = 0
INFOS = []
CHECKS = []

# ---- 静态反汇编载入 ----
DATA = open(FWA, "rb").read()
import pickle
INS = pickle.load(open("/home/poohfch/d300work/ins_A.pkl", "rb"))
ORDER = [pc for pc, *_ in INS]
IDX = {pc: i for i, pc in enumerate(ORDER)}


def check(name, cond, detail=""):
    global PASS, FAIL
    ok = bool(cond)
    if ok:
        PASS += 1
    else:
        FAIL += 1
    CHECKS.append({"name": name, "ok": ok, "detail": detail})
    print("%s  %s %s" % ("PASS" if ok else "FAIL", name, detail), flush=True)


def info(tag, msg):
    INFOS.append([tag, msg])
    print("INFO  [%s] %s" % (tag, msg), flush=True)


def di(addr):
    ins = TABLE.decode(DATA, addr - BASE)
    return ins[0], dict(ins[2])


def u32(addr):
    return struct.unpack(">I", DATA[addr - BASE:addr - BASE + 4])[0]


def call_target(pc, mn, v):
    for k in ("rel12", "rel9"):
        if k in v:
            return (pc + 2 + v[k] * 2) & 0xFFFFF
    return None


# ---- 槽位读写站点普查 ----
def slot_sites(slot):
    """返回 (writers, readers, dead)：装槽地址的 ldi:20 后 3 条内出现
    st/stb/sth 记写入；出现 ld/ldub/lduh 记读槽；其余记未使用的死引用。"""
    writers, readers, dead = [], [], []
    for i, (pc, mn, nb, v) in enumerate(INS):
        if mn == "ldi:20" and v.get("i20") == slot:
            ri = v.get("ri")
            kind = None
            for j in range(i + 1, min(len(ORDER), i + 4)):
                p2, m2, n2, v2 = INS[j]
                if m2 in ("st", "stb", "sth") and v2.get("rj") == ri:
                    writers.append(p2); kind = "w"; break
                if m2 in ("ld", "ldub", "lduh") and v2.get("rj") == ri:
                    readers.append(pc); kind = "r"; break
            if kind is None:
                dead.append(pc)
    return sorted(writers), sorted(readers), sorted(dead)


def static_analysis():
    # S1 向量表：vec 0x11 -> 0x0809F0；vec 0x25 -> 0x080DDA
    ent11 = u32(0xFFC00 + (255 - 0x11) * 4)
    ent25 = u32(0xFFC00 + (255 - 0x25) * 4)
    check("S1 vec 0x11 向量表入口 = 0x0809F0（槽 0x3F020 派发器）",
          ent11 == 0x0809F0, "0x%06X" % ent11)
    check("S1b vec 0x25 向量表入口 = 0x080DDA（槽 0x3F07C 派发器）",
          ent25 == 0x080DDA, "0x%06X" % ent25)

    # S2 槽 0x3F07C 写入者 / 读取者
    w25, r25, d25 = slot_sites(0x3F07C)
    exp_w25 = [0xA8220, 0xA82C2]
    check("S2 槽 0x3F07C 写入者恰为注册 0xA8220 + 清槽 0xA82C2",
          w25 == exp_w25, "writers=%s" % [hex(x) for x in w25])
    check("S2b 槽 0x3F07C 读槽派发器 PC = 0x080DE2",
          r25 == [0x080DE2], "readers=%s" % [hex(x) for x in r25])

    # S3 槽 0x3F020 写入者 / 读取者 / 死引用
    w11, r11, d11 = slot_sites(0x3F020)
    exp_w11 = [0xA7FFA, 0xA822A, 0xA82B0, 0xA9416, 0xA958A, 0xA9646]
    check("S3 槽 0x3F020 写入者 = 注册/重注册/自注销/清槽 6 处",
          w11 == exp_w11, "writers=%s" % [hex(x) for x in w11])
    check("S3b 槽 0x3F020 读槽派发器 PC = 0x0809FA",
          r11 == [0x0809FA], "readers=%s" % [hex(x) for x in r11])
    check("S3c 槽 0x3F020 死引用仅 0xA802E（寄存器 r11 后续未做存取）",
          d11 == [0xA802E], "dead=%s" % [hex(x) for x in d11])
    # 0xA802E 载入 r11=0x3F020；其所在函数 0xA8028..0xA80F0 内无 st/stb/sth rj=11
    store11 = [pc for pc, mn, nb, v in INS
               if 0xA8028 <= pc < 0xA80F0 and mn in ("st", "stb", "sth")
               and v.get("rj") == 11]
    check("S3d 0xA802E 的 r11 在函数内无任何写槽（排除误判为注册点）",
          store11 == [], "stores_rj11=%s" % [hex(x) for x in store11])

    # S4 注册点：routine A 0xA81A6 内把 0xA93AE→0x3F07C、0xA9560→0x3F020
    mn, v = di(0xA8218); check("S4a 0xA8218 载入回调 0xA93AE",
          mn == "ldi:20" and v.get("i20") == 0xA93AE and v.get("ri") == 0,
          "%s %s" % (mn, v))
    mn, v = di(0xA821C); check("S4b 0xA821C 载入槽 0x3F07C",
          mn == "ldi:20" and v.get("i20") == 0x3F07C and v.get("ri") == 12,
          "%s %s" % (mn, v))
    mn, v = di(0xA8220); check("S4c 0xA8220 st 注册 0xA93AE→0x3F07C",
          mn == "st" and v.get("rj") == 12 and v.get("ri") == 0, "%s %s" % (mn, v))
    mn, v = di(0xA8222); check("S4d 0xA8222 载入回调 0xA9560",
          mn == "ldi:20" and v.get("i20") == 0xA9560 and v.get("ri") == 0,
          "%s %s" % (mn, v))
    mn, v = di(0xA8226); check("S4e 0xA8226 载入槽 0x3F020",
          mn == "ldi:20" and v.get("i20") == 0x3F020 and v.get("ri") == 12,
          "%s %s" % (mn, v))
    mn, v = di(0xA822A); check("S4f 0xA822A st 注册 0xA9560→0x3F020",
          mn == "st" and v.get("rj") == 12 and v.get("ri") == 0, "%s %s" % (mn, v))

    # S5 注册/清槽例程的调用者（A 段静态直接调用）
    callers_a = [pc for pc, mn, nb, v in INS if call_target(pc, mn, v) == 0xA81A6]
    callers_b = [pc for pc, mn, nb, v in INS if call_target(pc, mn, v) == 0xA8270]
    check("S5a routine A(0xA81A6) 唯一直接调用者 = 0xA7F52（Task6 等待链体内）",
          callers_a == [0xA7F52], "callers=%s" % [hex(x) for x in callers_a])
    check("S5b routine B(0xA8270) 唯一直接调用者 = 0xA8010（Task6 等待链体内）",
          callers_b == [0xA8010], "callers=%s" % [hex(x) for x in callers_b])

    # S6 cb 0xA93AE 门控流：r5=0x560；读/清低 nibble；btstl bit3；beq 跳 fallback
    mn, v = di(0xA93B8); check("S6a 0xA93B8 r5=0x560（门控低 MMIO 块）",
          mn == "ldi:20" and v.get("i20") == 0x560 and v.get("ri") == 5, "%s %s" % (mn, v))
    mn, v = di(0xA93E2); check("S6b 0xA93E2 ldub [r5=0x560]",
          mn == "ldub" and v.get("rj") == 5, "%s %s" % (mn, v))
    mn, v = di(0xA93E8); check("S6c 0xA93E8 stb 清低 nibble 回写 [0x560]",
          mn == "stb" and v.get("rj") == 5, "%s %s" % (mn, v))
    mn, v = di(0xA93EA); check("S6d 0xA93EA btstl u4=8 测 [0x560] bit3（ri=5）",
          mn == "btstl" and v.get("ri") == 5 and v.get("u4") == 8, "%s %s" % (mn, v))
    mn, v = di(0xA93EC); check("S6e 0xA93EC beq 门控不通过跳 fallback 0xA9402",
          mn == "beq", "%s %s" % (mn, v))
    mn, v = di(0xA93EE); check("S6f 0xA93EE borh u4=8 ri=5（门通过后置回标志位）",
          mn == "borh" and v.get("ri") == 5 and v.get("u4") == 8, "%s %s" % (mn, v))

    # S7 门通过路径唯一 set_flg(4,0x400)：0xA93FA
    mn, v = di(0xA93F0); check("S7a 0xA93F0 r4=4（flag4）",
          mn == "ldi:8" and v.get("i8") == 4 and v.get("ri") == 4, "%s %s" % (mn, v))
    mn, v = di(0xA93F2); check("S7b 0xA93F2 r5=0x400（掩码）",
          mn == "ldi:20" and v.get("i20") == 0x400 and v.get("ri") == 5, "%s %s" % (mn, v))
    mn, v = di(0xA93F6); check("S7c 0xA93F6 r12=0xD0（set_flg svc）",
          mn == "ldi:8" and v.get("i8") == 0xD0 and v.get("ri") == 12, "%s %s" % (mn, v))
    mn, v = di(0xA93FA); check("S7d 0xA93FA int 0x40 = set_flg(4,0x400)（bit3=1 路径）",
          mn == "int" and v.get("u8") == 0x40, "%s %s" % (mn, v))

    # S8 fallback 分支第二个 0x400 站点 0xA9444（RAM 状态字节门控，非 bit3 路径）
    mn, v = di(0xA9402); check("S8a 0xA9402 = bit3=0 fallback 分支入口",
          mn == "ldi:20" and v.get("i20") == 0x4561D, "%s %s" % (mn, v))
    mn, v = di(0xA943A); check("S8b 0xA943A r4=4",
          mn == "ldi:8" and v.get("i8") == 4, "%s %s" % (mn, v))
    mn, v = di(0xA943C); check("S8c 0xA943C r5=0x400",
          mn == "ldi:20" and v.get("i20") == 0x400, "%s %s" % (mn, v))
    mn, v = di(0xA9444); check("S8d 0xA9444 int 0x40 = set_flg(4,0x400)（fallback RAM 门控）",
          mn == "int" and v.get("u8") == 0x40, "%s %s" % (mn, v))
    # 0xA9444 无独立直接调用者：仅作为 0xA93AE 内部分支站点
    callers_444 = [pc for pc, mn, nb, v in INS if call_target(pc, mn, v) == 0xA9444]
    check("S8e 0xA9444 无独立直接调用者（回调 0xA93AE 内部分支站点）",
          callers_444 == [], "callers=%s" % [hex(x) for x in callers_444])

    # S9 共享尾 0xA935C 路径 set_flg(4,0x100)：0xA93A6
    mn, v = di(0xA939E); check("S9a 0xA939E r5=0x100",
          mn == "ldi:20" and v.get("i20") == 0x100, "%s %s" % (mn, v))
    mn, v = di(0xA93A6); check("S9b 0xA93A6 int 0x40 = set_flg(4,0x100)",
          mn == "int" and v.get("u8") == 0x40, "%s %s" % (mn, v))

    # S10 cb 0xA9560 体内无 int（不直接置 flag4）；清 0x3F0E4 / 自注销 0x3F020
    ints11 = [pc for pc, mn, nb, v in INS if 0xA9560 <= pc < 0xA95F0 and mn == "int"]
    check("S10a cb 0xA9560 体内 int 数 = 0（清理/状态迁移回调，不直接置 flag4）",
          ints11 == [], "ints=%s" % [hex(x) for x in ints11])
    mn, v = di(0xA957C); check("S10b 0xA957C st 清共享槽 0x3F0E4",
          mn == "st" and v.get("rj") == 12, "%s %s" % (mn, v))
    mn, v = di(0xA958A); check("S10c 0xA958A st 自注销槽 0x3F020",
          mn == "st" and v.get("rj") == 12, "%s %s" % (mn, v))

    # S11 0x560 块立即数直接引用恰为 5 处（两份初始化 + 三份回调副本）
    ref560 = sorted(pc for pc, mn, nb, v in INS
                    if mn == "ldi:20" and v.get("i20") == 0x560)
    exp560 = [0xA81A8, 0xA8274, 0xA92F4, 0xA93B8, 0xA9560]
    check("S11 0x560 块 ldi:20 直接引用恰为 5 处",
          ref560 == exp560, "refs=%s" % [hex(x) for x in ref560])

    # S12 两个回调在 A 段均无直接 call 调用者（纯槽位间接调用）
    callers_25 = [pc for pc, mn, nb, v in INS if call_target(pc, mn, v) == 0xA93AE]
    callers_11 = [pc for pc, mn, nb, v in INS if call_target(pc, mn, v) == 0xA9560]
    check("S12a 回调 0xA93AE 无直接 call 调用者（仅经 0x3F07C 间接调用）",
          callers_25 == [], "callers=%s" % [hex(x) for x in callers_25])
    check("S12b 回调 0xA9560 无直接 call 调用者（仅经 0x3F020 间接调用）",
          callers_11 == [], "callers=%s" % [hex(x) for x in callers_11])

    # S13 0x560 基址 RMW 分类（语义：*-l 低字节掩码 u4；*-h 高半字节 u4<<4，
    # 见 emu/fr30.cpu bandl/borl/borh/btstl）。门控 bit3 = 低字节掩码 0x08，
    # 固件低半字节置位指令 borl/beorl u4=8 才算 bit3 写者；borh/beorh u4=8 置的是 bit7。
    funcs = {0xA81A6: (0xA826E, 4), 0xA8270: (0xA82CE, 8),
             0xA92E8: (0xA9392, 10), 0xA93AE: (0xA944C, 5),
             0xA9560: (0xA95F0, 4)}
    RMW = ("bandl", "bandh", "borl", "borh", "beorl", "beorh")
    set_on_560 = []
    for a, (b, base_ri) in funcs.items():
        for pc, mn, nb, v in INS:
            if a <= pc < b and mn in RMW and v.get("ri") == base_ri:
                set_on_560.append((pc, mn, v.get("u4")))
    info("560_rmw", "0x560 基址 RMW：%s" %
         [("%08X %s u4=%s" % (p, m, u)) for p, m, u in set_on_560])
    low_set_u4 = sorted({u for _, m, u in set_on_560
                         if m in ("borl", "beorl") and u is not None})
    high_set_u4 = sorted({u for _, m, u in set_on_560
                          if m in ("borh", "beorh") and u is not None})
    check("S13 0x560 基址低字节置位 RMW 无 u4=8（门控 bit3 0x08 无固件写者）",
          8 not in low_set_u4, "low_set_u4=%s high_set_u4=%s" % (low_set_u4, high_set_u4))

    # S14 模型侧普查：A 侧 nikon_d300.c 没有请求 vec 0x11 / 0x25 的器件
    model = open(os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c"),
                 encoding="utf-8", errors="replace").read()
    req11 = [ln for ln in model.splitlines() if "request_irq" in ln and "0x11" in ln]
    req25 = [ln for ln in model.splitlines() if "request_irq" in ln and "0x25" in ln]
    check("S14 模型 A 侧无 fr_request_irq(vec=0x11) 器件", req11 == [], "hits=%d" % len(req11))
    check("S14b 模型 A 侧无 fr_request_irq(vec=0x25) 器件", req25 == [], "hits=%d" % len(req25))
    info("model_vec", "A 侧已建模请求源：timer 0x18/0x3F/0x2B、D592 0x1E、"
                      "UART1 RX 0x23、UART3 RX 0x24、ADC 0x174")

    return {
        "slot_3F07C": {"writers": [hex(x) for x in w25], "readers": [hex(x) for x in r25],
                       "dead": [hex(x) for x in d25]},
        "slot_3F020": {"writers": [hex(x) for x in w11], "readers": [hex(x) for x in r11],
                       "dead": [hex(x) for x in d11]},
        "ref560": [hex(x) for x in ref560],
        "rmw_on_560": ["%08X %s u4=%s" % (p, m, u) for p, m, u in set_on_560],
    }


# ================= 动态部分（复刻 R13/R15 自然链） =================
TARGETS = [
    ("disp_vec25", 0x080DDA),
    ("disp_vec11", 0x0809F0),
    ("cb_vec25", 0xA93AE),
    ("cb_vec11", 0xA9560),
    ("site_set400_A", 0xA93FA),
    ("site_set400_B", 0xA9444),
    ("site_set100", 0xA93A6),
]
TGT = {a: lbl for lbl, a in TARGETS}
ACCEPT_RE = re.compile(r"受理中断 vec=0x([0-9A-Fa-f]+)")


def parse_trace(path):
    counts = {lbl: 0 for lbl, _ in TARGETS}
    total = 0
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for ln in f:
                parts = ln.split()
                if len(parts) < 2:
                    continue
                try:
                    int(parts[0]); pc = int(parts[1], 16)
                except ValueError:
                    continue
                total += 1
                lbl = TGT.get(pc)
                if lbl:
                    counts[lbl] += 1
    return counts, total


def dynamic_analysis():
    if not (os.path.isfile(QEMU) and os.access(QEMU, os.X_OK)):
        info("dynamic", "QEMU 不可执行，跳过动态观测（静态结论不受影响）")
        return None
    import probe_natural_fat32 as pnf
    import probe_fw_update_full as pf

    tmp = tempfile.mkdtemp(prefix="r16_flag4_src_")
    sock_path = os.path.join(tmp, "u1.sock")
    mon = os.path.join(tmp, "mon.sock")
    log = os.path.join(tmp, "qemu.log")
    trace = os.path.join(tmp, "trace.tr")
    port = pnf.free_port()
    pairs = 7
    interval = 0.20
    payload = bytes([0x55, 0x57]) * pairs

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(1)
    srv.settimeout(10.0)

    def srv_run():
        c = None
        try:
            c, _ = srv.accept()
            time.sleep(1.2)
            for i in range(pairs):
                try:
                    c.sendall(payload[i * 2:i * 2 + 2])
                except (OSError, BrokenPipeError):
                    break
                time.sleep(interval)
            end = time.time() + 4.0 + 1.0
            while time.time() < end:
                try:
                    c.settimeout(0.1)
                    if not c.recv(256):
                        break
                except socket.timeout:
                    pass
                except (OSError, BrokenPipeError):
                    break
        except Exception as exc:
            info("srv", str(exc))
        finally:
            try:
                if c is not None:
                    c.close()
            except OSError:
                pass
            srv.close()

    threading.Thread(target=srv_run, daemon=True).start()

    env = pnf.base_env(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B",
        D300_TIMER_MS="2", D300_A_DISPATCH="1",
        D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=sock_path,
        D300_A_D592="1")
    cmd = [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % mon,
           "-serial", "none", "-D", log, "-d", "unimp",
           "-global", "fr-cpu.trace-insn=%d" % TRACE_LIMIT,
           "-global", "fr-cpu.trace-file=%s" % trace]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    g = None
    try:
        g = pnf.Gdb(port)
        g.cont()
        time.sleep(1.2 + pairs * interval + 4.0)
        g.interrupt()
        time.sleep(0.15)

        def words(addr, n):
            return list(struct.unpack(">%dI" % n, g.read(addr, n * 4)))

        b0560 = g.read(0x560, 1)[0]
        b45658 = g.read(0x45658, 1)[0]
        slot_25 = words(0x3F07C, 1)[0]
        slot_11 = words(0x3F020, 1)[0]
        slot_sh = words(0x3F0E4, 1)[0]
        fl4 = words(0x45C68, 6)
        t6 = words(0x045AD8, 6)

        bp_hits, steps = parse_trace(trace)
        for lbl, cnt in bp_hits.items():
            if cnt:
                info("hit", "%s cnt=%d" % (lbl, cnt))

        lines = open(log, encoding="utf-8", errors="replace").read().splitlines()
        accepts = {}
        for ln in lines:
            am = ACCEPT_RE.search(ln)
            if am:
                v = am.group(1).upper()
                accepts[v] = accepts.get(v, 0) + 1
        acc25 = accepts.get("25", 0)
        acc11 = accepts.get("11", 0)

        rr = pf.Hmp(mon).cmd("info registers")
        m = re.search(r"PC=([0-9a-fA-F]+)", rr)
        pc_final = int(m.group(1), 16) if m else None
        info("final", "PC=%s accepts=%s" % (hex(pc_final) if pc_final else None, accepts))

        # B 系列：边界如实断言（vec 0x25/0x11 未受理、回调未命中）
        check("B1 边界：vec 0x25 受理次数 = 0（A 侧显示/DMA 中断未建模）",
              acc25 == 0, "accepts25=%d" % acc25)
        check("B2 边界：vec 0x11 受理次数 = 0（设备源未建模）",
              acc11 == 0, "accepts11=%d" % acc11)
        check("B3 边界：派发器 0x080DDA / 0x0809F0 命中 0",
              bp_hits["disp_vec25"] == 0 and bp_hits["disp_vec11"] == 0,
              "25=%d 11=%d" % (bp_hits["disp_vec25"], bp_hits["disp_vec11"]))
        check("B4 边界：回调 0xA93AE / 0xA9560 命中 0",
              bp_hits["cb_vec25"] == 0 and bp_hits["cb_vec11"] == 0,
              "25=%d 11=%d" % (bp_hits["cb_vec25"], bp_hits["cb_vec11"]))
        check("B5 边界：set_flg(4,0x400) 两站点 0xA93FA/0xA9444 命中 0",
              bp_hits["site_set400_A"] == 0 and bp_hits["site_set400_B"] == 0,
              "A=%d B=%d" % (bp_hits["site_set400_A"], bp_hits["site_set400_B"]))
        check("B6 边界：Task6 仍 WAITING(flag4 0x780)，flag4 0x780 位仍为 0",
              (t6[2] & 0xF) == 4 and t6[5] == 0x780 and (fl4[2] & 0x780) == 0,
              "t6=%08X wait=%08X flag4=%08X" % (t6[2], t6[5], fl4[2]))
        info("snapshot", "0x560=0x%02X 0x45658=0x%02X slot25=0x%06X slot11=0x%06X "
                         "slotSH=0x%06X" % (b0560, b45658, slot_25, slot_11, slot_sh))

        return {
            "bp_hits": bp_hits, "trace_steps": steps,
            "trace_truncated": steps >= TRACE_LIMIT,
            "accepts_by_vec": accepts,
            "final_pc": ("0x%06X" % pc_final) if pc_final is not None else None,
            "mem": {
                "b0560": "0x%02X" % b0560, "b45658": "0x%02X" % b45658,
                "slot_3F07C": "0x%06X" % slot_25, "slot_3F020": "0x%06X" % slot_11,
                "slot_3F0E4": "0x%06X" % slot_sh,
                "fl4": ["%08X" % x for x in fl4], "t6": ["%08X" % x for x in t6],
            },
        }
    finally:
        if g is not None:
            try:
                g.close()
            except OSError:
                pass
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    global PASS, FAIL
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-dynamic", action="store_true", help="只跑静态断言")
    a = ap.parse_args()

    if not os.path.isfile(FWA):
        print("FAIL  缺少固件: %s" % FWA)
        return 2

    static_out = static_analysis()
    dyn_out = None
    if not a.no_dynamic:
        dyn_out = dynamic_analysis()

    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": "R16-C", "date": "2026-12-24",
        "scope": "Task6 wai_flg(4,0x780) trigger source: slots 0x3F07C/0x3F020 + [0x560] bit3 gate",
        "model_changed": False, "git": "none",
        "static": static_out, "dynamic": dyn_out,
        "pass": PASS, "fail": FAIL, "infos": INFOS, "checks": CHECKS,
    }
    (ART / "r16_flag4_src.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2))
    print("\nPASS=%d FAIL=%d INFO=%d" % (PASS, FAIL, len(INFOS)), flush=True)
    print("SUMMARY PASS=%d FAIL=%d" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
