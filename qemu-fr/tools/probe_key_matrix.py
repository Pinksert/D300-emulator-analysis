#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_key_matrix.py —— 物理按键输入线（D300_KEY=1）与固件真实扫描链回归

    python3 qemu-fr/tools/probe_key_matrix.py [--keep]

固件依据（B3000112.bin，基址 0x40000，大端）：
  * 任务 17 的 `0x137BE2` 读 `0x70000008` 半字端口：
        0x137BE2  ldi:32 #0x70000008, r12
        0x137BE8  lduh   r12, r4
        0x137BEA  ldi:8  #0, r12 ; 0x137BEC add2 #-1,r12 ; 0x137BEE eor r12,r4
        0x137BF0  ldi:20 #0x83F0, r0 ; 0x137BF4 and r0,r4
        0x137BF6  asr #2, r4 ; 0x137BF8 extuh r4 ; 0x137BFA mov r4,r0
        0x137BFC  asr #12, r0 ; 0x137BFE or r0,r4 ; 0x137C00 extuh r4
        0x137C02  stb r8, r4              ; r8 = 0x9F58DEE1（当前按键位图）
    即 `(~port & 0x83F0) >> 2` 折叠高位后写 `u8[0x9F58DEE1]`；
    7 根输入线（word bit15/9/8/7/6/5/4）空闲为高电平，按下时拉低。
  * `0x137C84` 调 `0x138A2C`（事件打包），`0x138A34` 读 `0x9F58DEE1`，
    与 `0x9F5AF810` 键码半字表、`u8[0x9F58DEA8]` 一起生成事件字
    `u32[0x9F58DEA4]`（实测按键位图进入其最高字节，如 0x04 → 0x04000000）。
  * `0x139138` 读取 `0x7000000C` bits7:6 的 2 位开关输入。

模型（`qemu-fr/hw/fr/d300_key.c`，默认关，D300_KEY=1 才建）：
  * 以优先级 2 覆盖 `0x70000008..09` / `0x7000000C` 的输入位，空闲 0x83F0；
  * 控制口 `0x70000020`（测试台引脚驱动，固件不访问）：+0 写 keys bit0..6、
    +1 写 mode2、+2 只读期望 DEE1、+3 只读 lat08[0]；
  * 不写 RAM、不改 `0x9F5A3118`、不调用任何固件函数。

探针做法：每轮自建唯一 FAT32 镜像/QEMU/日志/监视文件，自然启动（CF + 虚拟
定时器 + 调度器），用 gdbstub 在运行时向模型控制口"按下"按键线，然后完全由
固件自己的 `0x137BE2 → 0x138A2C` 链消费，用 `D300_WATCH` 证明 `0x9F58DEE1`
的 0→N 写入来自固件而非注入。另跑默认关负对照与空闲/多键位对照。

退出码：0=PASS，1=FAIL（断言失败），2=环境/用法错误。
"""

import argparse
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
except Exception:                          # pragma: no cover
    pnf = None

PORT08 = 0x70000008
PORT0C = 0x7000000C
CTL = 0x70000020
DEE1 = 0x9F58DEE1
DEA4 = 0x9F58DEA4
CTX = 0x9F5A3118

PASS, FAIL = [], []


def check(name, cond, detail=""):
    print("%s  %-70s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASS if cond else FAIL).append(name)
    return cond


def dee1_from_port(port):
    """复刻 0x137BE8..0x137C02 的固件公式，用于把模型端口与固件状态对齐。"""
    inv = (~port) & 0xFFFF
    x = ((inv & 0x83F0) >> 2) & 0xFFFF
    x = (x | (x >> 12)) & 0xFFFF
    return x & 0xFF


def run_case(work, tag, key_on, keys, mode2=0, pre=0.7, post=1.6,
             dynamic=True):
    """返回 (vals, log_text, watch_text, before_watch_steps)。"""
    rd = work / tag
    rd.mkdir(parents=True, exist_ok=True)
    img, logf, watch = rd / "img.bin", rd / "qemu.log", rd / "watch.log"
    pnf.build_fat32_image(str(img), pnf.GEOM4)
    env = pnf.base_env(
        D300_CF="1", D300_CF_IMG=str(img), D300_CF_LOG="1",
        D300_SER50_IRQ="1", D300_DISPATCH="1",
        D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_MAX="0",
        D300_KEY=("1" if key_on else None), D300_KEY_LOG="1",
        D300_WATCH="0x%X" % DEE1, D300_WATCH_LEN="1",
        D300_WATCH_LOG=str(watch))
    port = pnf.free_port()
    args = [str(QEMU), "-M", "d300-b", "-bios", str(FW), "-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-d", "unimp,guest_errors", "-D", str(logf)]
    p = None
    g = None
    try:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        g = pnf.Gdb(port, timeout=10.0)
        if not dynamic and key_on:
            g.xfer(("M%x,1:%02x" % (CTL, keys)).encode())
            g.xfer(("M%x,1:%02x" % (CTL + 1, mode2)).encode())
        g.cont()
        if dynamic:
            time.sleep(pre)
            g.interrupt()
            before = read_text(watch)
            steps = [int(x) for x in re.findall(r"W step=(\d+)", before)]
            before_step = max(steps) if steps else 0
            r1 = g.xfer(("M%x,1:%02x" % (CTL, keys)).encode())
            r2 = g.xfer(("M%x,1:%02x" % (CTL + 1, mode2)).encode())
            if r1 != b"OK" or r2 != b"OK":
                raise RuntimeError("控制口写入失败: %r %r" % (r1, r2))
            g.cont()
        else:
            before_step = 0
        time.sleep(post)
        g.interrupt()
        vals = {}
        for a, n in [(PORT08, 2), (PORT0C, 1), (CTL, 4),
                     (0x9F58DEE0, 2), (DEA4, 4), (CTX, 4)]:
            vals[a] = g.read(a, n)
        txt = read_text(logf)
        wt = read_text(watch)
        # 附加元信息
        vals["tick"] = int(re.findall(r"FR-TICK:.*\(#(\d+)\)", txt)[-1]) \
            if re.findall(r"FR-TICK:.*\(#(\d+)\)", txt) else 0
        vals["before_step"] = before_step
        vals["dir"] = rd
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


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def u8(b):
    return b[0] if b else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="保留临时目录")
    a = ap.parse_args()
    if pnf is None:
        print("环境错误：无法 import probe_natural_fat32", flush=True)
        return 2
    if not QEMU.is_file() or not FW.is_file():
        print("环境错误：QEMU 或固件不存在", flush=True)
        return 2
    work = Path(tempfile.mkdtemp(prefix="key_matrix_"))
    t0 = time.time()
    try:
        # ---------- A. 默认关负对照 ----------
        v, log, wt = run_case(work, "off", False, 0x02, dynamic=True)
        check("A1. 默认关：无 FR-KEY 模型日志", "FR-KEY" not in log)
        check("A2. 默认关：0x70000008 无输入线模型（读回 0x0000）",
              v[PORT08] == b"\x00\x00", v[PORT08].hex())
        check("A3. 默认关：控制口 0x70000020 不存在（全 0）",
              v[CTL] == b"\x00\x00\x00\x00", v[CTL].hex())
        check("A4. 默认关：固件把空闲线读成全低 → DEE1=0xFE",
              u8(v[0x9F58DEE0][1:]) == 0xFE,
              "DEE1=0x%02x" % (u8(v[0x9F58DEE0][1:]) or 0))
        check("A5. 默认关：事件字 DEA4=0xFE000000（伪全按键）",
              struct.unpack(">I", v[DEA4])[0] == 0xFE000000,
              "0x%08x" % struct.unpack(">I", v[DEA4])[0])
        check("A6. 默认关：注入 keys 不影响 DEE1 监视（无 new=04 写入）",
              "new=04" not in wt)

        # ---------- B. 运行时按下 keys=0x02（OK/动作线） ----------
        v, log, wt = run_case(work, "press02", True, 0x02, mode2=1,
                              pre=0.7, post=1.8, dynamic=True)
        ctl = v[CTL]
        port = struct.unpack(">H", v[PORT08])[0]
        dee1 = u8(v[0x9F58DEE0][1:])
        ev = struct.unpack(">I", v[DEA4])[0]
        check("B1. 模型启用日志与运行时按下日志齐备",
              "FR-KEY: 输入线模型已建" in log and "FR-KEY: keys -> 0x02" in log)
        check("B2. 控制口回读 keys=0x02 / mode2=1 / 期望 DEE1=0x04",
              ctl[0] == 0x02 and ctl[1] == 0x01 and ctl[2] == 0x04,
              ctl.hex())
        check("B3. 0x7000000C bits7:6 反映 mode2=1",
              (v[PORT0C][0] & 0xC0) == 0x40, "0x%02x" % v[PORT0C][0])
        check("B4. 固件确实经模型读端口（FR-KEY R+08 且 keys=0x02）",
              any("FR-KEY: R+08" in l and "keys=0x02" in l
                  for l in log.splitlines()))
        check("B5. 端口值经固件公式得 DEE1，且与实测 DEE1 一致",
              dee1_from_port(port) == dee1 == (0x02 << 1) & 0xFE,
              "port=0x%04x formula=0x%02x DEE1=0x%02x"
              % (port, dee1_from_port(port), dee1 or 0))
        check("B6. D300_WATCH 记录固件在按键后写入 DEE1 00→04",
              any(int(m.group(1)) > v["before_step"] and m.group(2) == "04"
                  for m in re.finditer(r"W step=(\d+) addr=0x9f58dee1 size=1 "
                                      r"old=00 new=([0-9a-f]{2})", wt)))
        check("B7. 事件字由固件 0x138A2C 打包为 0x04000000",
              ev == 0x04000000, "0x%08x" % ev)
        check("B8. 控制口 +3 = 固件写入的 lat08[0]（模型只覆盖输入位）",
              ctl[3] == (port >> 8),
              "ctl+3=0x%02x port_hi=0x%02x" % (ctl[3], port >> 8))
        check("B9. 自然进度正常（tick>=800），未改屏幕上下文",
              v["tick"] >= 800 and struct.unpack(">I", v[CTX])[0] == 0,
              "tick=%d C=0x%08x" % (v["tick"], struct.unpack(">I", v[CTX])[0]))

        # ---------- C. 空闲高电平对照 ----------
        v, log, wt = run_case(work, "idle", True, 0x00, dynamic=False, post=1.6)
        check("C1. 空闲（keys=0）：DEE1=0、DEA4=0，无伪按键",
              u8(v[0x9F58DEE0][1:]) == 0 and
              struct.unpack(">I", v[DEA4])[0] == 0,
              "DEE1=0x%02x DEA4=0x%08x" %
              (u8(v[0x9F58DEE0][1:]) or 0,
               struct.unpack(">I", v[DEA4])[0]))
        check("C2. 空闲端口公式与控制口期望值均为 0",
              dee1_from_port(struct.unpack(">H", v[PORT08])[0]) == 0
              and v[CTL][2] == 0,
              "port=0x%04x" % struct.unpack(">H", v[PORT08])[0])

        # ---------- D. 另外两根输入线 ----------
        for tag, keys, want_dee1, want_ev in [("key01", 0x01, 0x02, 0x02000000),
                                              ("key40", 0x40, 0x80, 0x80000000)]:
            v, log, wt = run_case(work, tag, True, keys, dynamic=False, post=1.6)
            port = struct.unpack(">H", v[PORT08])[0]
            dee1 = u8(v[0x9F58DEE0][1:])
            ev = struct.unpack(">I", v[DEA4])[0]
            check("D-%s. keys=0x%02x → 期望/端口公式/实测 DEE1 三者一致"
                  % (tag, keys),
                  v[CTL][2] == dee1_from_port(port) == dee1 == want_dee1,
                  "ctl+2=0x%02x formula=0x%02x DEE1=0x%02x" %
                  (v[CTL][2], dee1_from_port(port), dee1 or 0))
            check("D-%s. 事件字 = 0x%08x（高字节=按键位图）" % (tag, want_ev),
                  ev == want_ev, "0x%08x" % ev)
            check("D-%s. 监视日志出现固件写入 new=%02x" % (tag, want_dee1),
                  ("new=%02x" % want_dee1) in wt)

        print("\n断言：PASS=%d FAIL=%d  耗时 %.1fs" %
              (len(PASS), len(FAIL), time.time() - t0), flush=True)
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
