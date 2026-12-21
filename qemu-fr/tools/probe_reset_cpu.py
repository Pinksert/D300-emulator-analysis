#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_reset_cpu.py —— D300 CPU 复位 / 冷复位语义独立回归探针

    python3 -u qemu-fr/tools/probe_reset_cpu.py

不重跑固件升级流程，直接用 monitor `system_reset` 验证：
  A 组（默认复位，不启用 D300_COLD_RESET）
    - -S 启动初始 PC == 0x40000（镜像 0xEFFFC 复位向量）
    - cont 后 PC 离开 0x40000（固件在跑）
    - 在 0x00002000 写 RAM 哨兵 0xA5A5C0DE
    - system_reset 后 PC 回到 0x40000（CPU 复位），哨兵保留（普通复位不清 RAM）
    - 日志不含 "D300: 冷复位清零"（负对照）
    - cont 后 PC 再次离开 0x40000（从复位向量重新执行）
  B 组（D300_COLD_RESET=1, D300_COLD_RESET_LOG=1）
    - 同 A 启动 / 哨兵 / system_reset
    - 日志出现 "D300: 冷复位清零 N 块 RAM（flash shadow 保留）"（N>=1）
    - 复位后哨兵变成 0
    - PC 回到 0x40000，cont 后重新执行离开
每组结束 terminate/kill 本次 QEMU 并断言进程已退出、socket 已清理。
退出码：0 全部 PASS；1 有 FAIL；2 缺少固件/QEMU。
"""
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import probe_natural_fat32 as pnf   # noqa: E402
import probe_fw_update_full as pf   # noqa: E402

SENTINEL_ADDR = 0x00002000
SENTINEL_VAL = 0xA5A5C0DE
RESET_PC = 0x00040000

PASSED = []
FAILED = []


def check(name, cond, detail=""):
    print("%s  %s%s" % ("PASS" if cond else "FAIL", name,
                        ("  " + detail) if detail else ""), flush=True)
    if cond:
        PASSED.append(name)
    else:
        FAILED.append((name, detail))
    return bool(cond)


def hx(v):
    return hex(v) if isinstance(v, int) else str(v)


def read_log(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def hmp_pc(hmp):
    txt = hmp.cmd("info registers")
    m = re.search(r"PC=([0-9a-fA-F]+)", txt)
    return int(m.group(1), 16) if m else None


def hmp_xp32(hmp, addr):
    txt = hmp.cmd("xp /1wx 0x%x" % addr, wait=0.15)
    vals = re.findall(r"0x([0-9a-fA-F]{8})\b", txt)
    if vals:
        return int(vals[-1], 16)
    m = re.search(r":\s*([0-9a-fA-F]{8})\b", txt)
    return int(m.group(1), 16) if m else None


def wait_pc(hmp, pred, timeout):
    dl = time.time() + timeout
    last = None
    while time.time() < dl:
        last = hmp_pc(hmp)
        if last is not None and pred(last):
            return last
        time.sleep(0.05)
    return last


def connect_hmp(sock, timeout=8.0):
    dl = time.time() + timeout
    while time.time() < dl:
        if os.path.exists(sock):
            try:
                h = pf.Hmp(sock)
                if hmp_pc(h) is not None:
                    return h
            except (OSError, AssertionError):
                pass
        time.sleep(0.05)
    raise AssertionError("monitor socket 未就绪: %s" % sock)


def run_group(tag, cold):
    pg = "%s 组" % tag
    env = pnf.base_env(
        D300_TIMER_TICK="1",
        D300_TIMER_MS="5",
        D300_TIMER_MAX="60",
        D300_DISPATCH="1",
    )
    if cold:
        env["D300_COLD_RESET"] = "1"
        env["D300_COLD_RESET_LOG"] = "1"

    os.makedirs(pnf.WORK, exist_ok=True)
    log = os.path.join(pnf.WORK, "reset_cpu_%s.log" % tag)
    try:
        os.remove(log)
    except OSError:
        pass
    sock = "/tmp/d300_reset_cpu_%s_%d.sock" % (tag, os.getpid())
    try:
        os.remove(sock)
    except OSError:
        pass
    port = pnf.free_port()
    cmd = [pnf.QEMU, "-M", "d300-b", "-bios", pnf.FW,
           "-S", "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % sock,
           "-display", "none", "-serial", "none",
           "-d", "unimp,guest_errors", "-D", log]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    g = None
    try:
        g = pnf.Gdb(port)
        hmp = connect_hmp(sock)

        # 1. 初始 PC（-S 停在复位向量）
        pc0 = hmp_pc(hmp)
        check("%s-1 启动初始 PC==0x40000（镜像 0xEFFFC 复位向量）" % pg,
              pc0 == RESET_PC, "pc=%s" % hx(pc0))

        # 2. cont 后离开复位向量，证明固件在跑
        g.cont()
        pc_run = wait_pc(hmp, lambda pc: pc not in (0, RESET_PC, 0xFFFFFFFF), 10.0)
        check("%s-2 cont 后 PC 离开 0x40000（固件运行）" % pg,
              pc_run not in (None, 0, RESET_PC, 0xFFFFFFFF),
              "pc=%s" % hx(pc_run))

        # 3. gdb 中断寻址，向低端 RAM 写哨兵并读回
        g.interrupt()
        pc_before = hmp_pc(hmp)
        pf.write_u32(g, SENTINEL_ADDR, SENTINEL_VAL)
        rb = pf.read_u32(g, SENTINEL_ADDR)
        pre = hmp_xp32(hmp, SENTINEL_ADDR)
        check("%s-3 写入 RAM 哨兵 0x%08x 且 GDB/HMP 读回一致" % (pg, SENTINEL_VAL),
              rb == SENTINEL_VAL and pre == SENTINEL_VAL,
              "gdb=%s hmp=%s" % (hx(rb), hx(pre)))

        # 4. CPU 暂停态下发 system_reset（异步请求，轮询 PC 回到复位向量）
        hmp.cmd("system_reset", wait=0.2)
        pc_rst = wait_pc(hmp, lambda pc: pc == RESET_PC, 4.0)
        check("%s-4 system_reset 后 CPU PC 回到 0x40000" % pg,
              pc_rst == RESET_PC,
              "pc=%s reset前=%s" % (hx(pc_rst), hx(pc_before)))

        sent_after = hmp_xp32(hmp, SENTINEL_ADDR)
        logtxt = read_log(log)
        if not cold:
            # 5/6. 普通复位不清 RAM，且日志无冷复位清零
            check("%s-5 普通复位后 RAM 哨兵保留 0x%08x" % (pg, SENTINEL_VAL),
                  sent_after == SENTINEL_VAL, "val=%s" % hx(sent_after))
            check("%s-6 普通复位日志无冷复位清零（负对照）" % pg,
                  "D300: 冷复位清零" not in logtxt,
                  "log_has_cold=%s" % ("D300: 冷复位清零" in logtxt))
        else:
            # 5. 日志出现冷复位清零，6. RAM 哨兵被清零
            m = re.search(r"D300: 冷复位清零 (\d+) 块 RAM", logtxt)
            check("%s-5 冷复位日志出现 'D300: 冷复位清零 N 块 RAM'" % pg,
                  m is not None and int(m.group(1)) >= 1,
                  "N=%s" % (m.group(1) if m else None))
            check("%s-6 冷复位后 RAM 哨兵被清零" % pg,
                  sent_after == 0, "val=%s" % hx(sent_after))

        # 7. 恢复运行，确认固件从复位向量重新执行并离开
        hmp.cmd("cont", wait=0.1)
        pc_re = wait_pc(hmp, lambda pc: pc not in (None, 0, RESET_PC, 0xFFFFFFFF), 10.0)
        check("%s-7 cont 后固件重新执行（PC 离开 0x40000）" % pg,
              pc_re not in (None, 0, RESET_PC, 0xFFFFFFFF),
              "pc=%s" % hx(pc_re))
    except Exception as e:
        check("%s 执行异常: %s" % (pg, e), False)
    finally:
        if g is not None:
            g.close()
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except Exception:
                p.kill()
                try:
                    p.wait(timeout=2)
                except Exception:
                    pass
        try:
            os.remove(sock)
        except OSError:
            pass
    # 8. 本次 QEMU 已退出且 monitor socket 清理完毕
    check("%s-8 本次 QEMU 已退出且 monitor socket 已清理" % pg,
          p.poll() is not None and not os.path.exists(sock),
          "pid=%d rc=%s" % (p.pid, p.poll()))


def main():
    fw = pnf.FW
    if not os.path.exists(fw):
        alt = os.path.join(pnf.REPO, "data", "B3000111.bin")
        if os.path.exists(alt):
            fw = alt
        else:
            fw = ""
    if not fw or not os.path.exists(pnf.QEMU):
        print("FAIL  缺少固件或 QEMU（FW=%r QEMU=%r）" % (fw, pnf.QEMU), flush=True)
        return 2
    # 启动前检查：只记录既有 QEMU 进程，不触碰它们
    try:
        out = subprocess.run(["pgrep", "-x", "qemu-system-fr"], capture_output=True,
                             text=True).stdout.split()
        existing = [x for x in out if x.isdigit()]
    except Exception:
        existing = []
    if existing:
        print("INFO  检测到既有 QEMU 进程 pid=%s（不触碰，仅管理本次启动的进程）"
              % ",".join(existing), flush=True)
    pnf.FW = fw

    run_group("A", cold=False)
    run_group("B", cold=True)

    if FAILED:
        print("\nFAIL：复位 CPU 语义回归未全部通过（%d 项 PASS / %d 项 FAIL）"
              % (len(PASSED), len(FAILED)), flush=True)
        for name, detail in FAILED:
            print("  - %s  %s" % (name, detail), flush=True)
        return 1
    print("\nPASS：复位 CPU/冷复位语义回归全部通过（%d 项）" % len(PASSED), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
