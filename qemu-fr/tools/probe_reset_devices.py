#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_reset_devices.py —— D300 设备复位清理独立回归探针

    python3 -u qemu-fr/tools/probe_reset_devices.py

不重跑固件升级流程，直接用 monitor `system_reset` 验证当前二进制里的设备复位清理：
  A 组：EXPEED `bus_other` 复位清零
    - D300_EXPEED=1 D300_EXPEED_BUS_OTHER=1 D300_EXPEED_PORTS=1，
      gdb 写 0x7000000A=0x10 与 +0x08=0x57，读回确认附加位与锁存影子生效；
    - HMP `system_reset` 后读回 0x7000000A==0、+0x08==0，日志出现
      FR-EXPEED: reset，PC 回到 0x40000。
  B 组：CPU 调用注入计数/门槛复位（call_count）
    - call-on-pc=0x407DC，call-target=0x1000（RAM 里放 `ret` 桩），
      call-ret=0x1800（RAM 里放 `bra *-2` 自旋桩），call-max=1；
    - 首次触发日志 "第 1 次"，CPU 停在 0x1800；
    - HMP `system_reset` 后 cont，同一 0x407DC 再次触发且仍为 "第 1 次"
      （call_count 从 0 重新计数；总调用 2 次）。
  B2 组：call_seq_idx 复位
    - call-on-pc=0x407DC，call-seq="0x1000;0x1000"，首次启动打出
      FR-CALL-SEQ[0] 与 [1]；
    - system_reset 后再次从 [0]、[1] 完整重放（call_seq_idx 归零）。
  C 组：d300_cf 异步命令/CD/DMA 定时器不跨复位 + ATA taskfile 复位
    - call-on-pc=0x40000 把 CPU 劫持到 0x1800 自旋桩（固件不执行、VM 运行、
      虚拟时钟推进；复位后 call_count 清零会再次劫持，仍停在自旋桩）。
    - D300_CF=1 D300_CF_ASYNC=1 D300_CF_DELAY_US=1000000 D300_SER50_IRQ=1；
      gdb 写 ATA LBA0=0x12、CMD=0xEC 并写 +0x10A/+0x117 挂起 cmd/dma 两个
      异步定时器（1 s 后事件）；立即 system_reset；
    - 复位后 LBA0 回到默认 1（taskfile 复位）；恢复运行并等待 >1.3 s，
      日志无 FR-SER50 事件（旧定时器已 timer_del，不跨复位触发）；
    - 正向对照：复位后再发 0xEC + +0x10A，1 s 后必出现 FR-SER50 事件
      （第 1 次），证明定时器/事件通路本身可用，负结果不是假阴性。

每组结束 terminate/kill 本次 QEMU 并断言进程已退出、monitor socket 已清理。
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

RESET_PC = 0x00040000
EXPEED_BUS = 0x7000000A
CF_BASE = 0x60000000
RET_STUB = 0x00001000
SPIN_STUB = 0x00001800
SPIN_OP = bytes.fromhex("e0ff")       # bra *-2
RET_OP = bytes.fromhex("9720")        # ret
SER50_EVT = "FR-SER50: ch0 事件"
CALL_RE = re.compile(
    r"FR-CALL: 在 pc=0x([0-9a-fA-F]+) 劫持 → call 0x([0-9a-fA-F]+) "
    r"r4=0x([0-9a-fA-F]+) ret=0x([0-9a-fA-F]+)（第 (\d+) 次 steps=(\d+)）")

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


def read_log(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def wait_log(path, pred, timeout):
    dl = time.time() + timeout
    txt = read_log(path)
    while time.time() < dl:
        txt = read_log(path)
        if pred(txt):
            return txt
        time.sleep(0.02)
    return read_log(path)


def count_sub(txt, sub):
    return sum(1 for ln in txt.splitlines() if sub in ln)


def hmp_pc(hmp):
    txt = hmp.cmd("info registers")
    m = re.search(r"PC=([0-9a-fA-F]+)", txt)
    return int(m.group(1), 16) if m else None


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


def start_qemu_extra(env, log, sock, fw, port, globals_):
    """同 probe_fw_update_full.start_qemu 的启动方式，可追加 -global。"""
    for path in (log, sock):
        try:
            os.remove(path)
        except OSError:
            pass
    cmd = [pnf.QEMU, "-M", "d300-b", "-bios", fw,
           "-S", "-gdb", "tcp:127.0.0.1:%d" % port,
           "-monitor", "unix:%s,server=on,wait=off" % sock,
           "-display", "none", "-serial", "none",
           "-d", "unimp,guest_errors", "-D", log]
    for gopt in globals_:
        cmd += ["-global", gopt]
    return subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop_and_cleanup(p, g, sock):
    if g is not None:
        g.close()
    if p is not None and p.poll() is None:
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
    return (p is not None and p.poll() is not None and not os.path.exists(sock))


def unique_paths(tag):
    base = "reset_dev_%s_%d" % (tag.lower(), os.getpid())
    log = os.path.join(pnf.WORK, base + ".log")
    sock = "/tmp/d300_%s_%d.sock" % (base, os.getpid())
    return log, sock


def run_a(fw):
    tag = "A"
    log, sock = unique_paths(tag)
    port = pnf.free_port()
    env = pnf.base_env(D300_EXPEED="1", D300_EXPEED_BUS_OTHER="1",
                       D300_EXPEED_PORTS="1")
    p = g = None
    try:
        p = pf.start_qemu(env, log, sock, fw, port)
        g = pnf.Gdb(port)
        hmp = connect_hmp(sock)

        txt = wait_log(log, lambda t: "FR-EXPEED: 70000000 已建模" in t, 3.0)
        check("A-0 EXPEED 设备已建模（D300_EXPEED=1）",
              "FR-EXPEED: 70000000 已建模" in txt)

        # 写 +0x0A bit4（既非 CLK=0x02 也非 DATA=0x04）；另写 +0x08=0x57
        # 置脏 lat 影子（expeed_reset 的 dirty 判定含 lat[]，不含 bus_other），
        # 以便同时验证复位日志与两类运行态的归零。
        pf.write_mem(g, EXPEED_BUS, bytes([0x10]))
        pf.write_mem(g, 0x70000008, bytes([0x57]))
        v1 = g.read(EXPEED_BUS, 1)[0]
        l1 = g.read(0x70000008, 1)[0]
        check("A-1 写 +0A=0x10 / +08=0x57 后读回一致（BUS_OTHER 与端口锁存生效）",
              v1 == 0x10 and l1 == 0x57,
              "read bus=0x%02x port08=0x%02x" % (v1, l1))

        hmp.cmd("system_reset", wait=0.2)
        pc = hmp_pc(hmp)
        wait_log(log, lambda t: "FR-EXPEED: reset" in t, 1.0)
        v2 = g.read(EXPEED_BUS, 1)[0]
        l2 = g.read(0x70000008, 1)[0]
        check("A-2 system_reset 后 0x7000000A 复位清零（bus_other=0）",
              v2 == 0x00, "read=0x%02x" % v2)
        check("A-3 system_reset 后端口锁存影子 +08 也清零",
              l2 == 0x00, "read=0x%02x" % l2)

        logtxt = read_log(log)
        rst = [ln for ln in logtxt.splitlines() if "FR-EXPEED: reset" in ln]
        check("A-4 复位日志出现 FR-EXPEED: reset（运行态/影子/统计归零）",
              len(rst) >= 1 and "ports_on=on" in rst[-1],
              rst[-1] if rst else "no reset log")
        check("A-5 system_reset 后 PC 回到 0x40000",
              pc == RESET_PC, "pc=%s" % (hex(pc) if pc is not None else None))
    except Exception as e:
        check("A 执行异常: %s" % e, False)
    finally:
        ok = stop_and_cleanup(p, g, sock)
    check("A-6 本次 QEMU 已退出且 monitor socket 已清理", ok,
          "pid=%s rc=%s" % (getattr(p, "pid", None),
                            p.poll() if p is not None else None))


def run_b(fw):
    tag = "B"
    log, sock = unique_paths(tag)
    port = pnf.free_port()
    env = pnf.base_env()
    glb = [
        "fr-cpu.call-on-pc=0x407DC",
        "fr-cpu.call-target=0x%x" % RET_STUB,
        "fr-cpu.call-arg4=0x1234",
        "fr-cpu.call-ret=0x%x" % SPIN_STUB,
        "fr-cpu.call-max=1",
    ]
    p = g = None
    try:
        p = start_qemu_extra(env, log, sock, fw, port, glb)
        g = pnf.Gdb(port)
        hmp = connect_hmp(sock)

        pf.write_mem(g, RET_STUB, RET_OP)
        pf.write_mem(g, SPIN_STUB, SPIN_OP)
        ok_stub = (g.read(RET_STUB, 2) == RET_OP and
                   g.read(SPIN_STUB, 2) == SPIN_OP)
        check("B-0 RAM 桩：0x1000=ret / 0x1800=bra *-2", ok_stub)

        g.cont()
        txt = wait_log(log, lambda t: "FR-CALL: 在 pc=0x" in t, 8.0)
        m1 = CALL_RE.findall(txt)
        c_before = count_sub(txt, "FR-CALL: 在 pc=0x000407dc")
        good1 = (len(m1) == 1 and m1[0][0].lower() == "000407dc" and
                 m1[0][1].lower() == "%08x" % RET_STUB and
                 m1[0][3].lower() == "%08x" % SPIN_STUB and m1[0][4] == "1")
        check("B-1 复位前 0x407DC 触发第 1 次调用并跳到 ret→自旋桩",
              good1 and c_before == 1, "lines=%d" % c_before)

        g.interrupt()
        pc_park = hmp_pc(hmp)
        check("B-2 调用返回后 CPU 停在 0x1800 自旋桩",
              pc_park is not None and SPIN_STUB - 4 <= pc_park <= SPIN_STUB + 4,
              "pc=%s" % (hex(pc_park) if pc_park is not None else None))

        hmp.cmd("system_reset", wait=0.2)
        pc_rst = hmp_pc(hmp)
        c_mid = count_sub(read_log(log), "FR-CALL: 在 pc=0x000407dc")
        check("B-3 system_reset 后 PC 回到 0x40000 且日志仍为 1 次调用",
              pc_rst == RESET_PC and c_mid == 1,
              "pc=%s calls=%d" % (hex(pc_rst) if pc_rst is not None else None,
                                  c_mid))

        g.cont()
        txt2 = wait_log(
            log,
            lambda t: count_sub(t, "FR-CALL: 在 pc=0x000407dc") >= 2,
            8.0)
        m2 = CALL_RE.findall(txt2)
        c_after = count_sub(txt2, "FR-CALL: 在 pc=0x000407dc")
        good2 = (len(m2) == 2 and m2[1][0].lower() == "000407dc" and
                 m2[1][1].lower() == "%08x" % RET_STUB and
                 m2[1][3].lower() == "%08x" % SPIN_STUB and m2[1][4] == "1")
        check("B-4 复位后同一 0x407DC 再次触发且仍为第 1 次（call_count 清零）",
              good2 and c_after == 2,
              "calls=%d second_count=%s" %
              (c_after, m2[1][4] if len(m2) > 1 else None))
    except Exception as e:
        check("B 执行异常: %s" % e, False)
    finally:
        ok = stop_and_cleanup(p, g, sock)
    check("B-5 本次 QEMU 已退出且 monitor socket 已清理", ok,
          "pid=%s rc=%s" % (getattr(p, "pid", None),
                            p.poll() if p is not None else None))


def run_b2(fw):
    tag = "B2"
    log, sock = unique_paths(tag)
    port = pnf.free_port()
    env = pnf.base_env()
    glb = [
        "fr-cpu.call-on-pc=0x407DC",
        "fr-cpu.call-seq=0x%x;0x%x" % (RET_STUB, RET_STUB),
    ]
    p = g = None
    try:
        p = start_qemu_extra(env, log, sock, fw, port, glb)
        g = pnf.Gdb(port)
        hmp = connect_hmp(sock)
        pf.write_mem(g, RET_STUB, RET_OP)
        g.cont()
        txt = wait_log(
            log,
            lambda t: ("FR-CALL-SEQ[0]:" in t and "FR-CALL-SEQ[1]:" in t),
            8.0)
        n0 = count_sub(txt, "FR-CALL-SEQ[0]:")
        n1 = count_sub(txt, "FR-CALL-SEQ[1]:")
        check("B2-1 复位前 call-seq 顺序打出 [0] 与 [1] 两条调用日志",
              n0 == 1 and n1 == 1 and "call 0x00001000" in txt,
              "n0=%d n1=%d" % (n0, n1))

        g.interrupt()
        hmp.cmd("system_reset", wait=0.2)
        pc_rst = hmp_pc(hmp)
        check("B2-2 system_reset 后 PC 回到 0x40000", pc_rst == RESET_PC,
              "pc=%s" % (hex(pc_rst) if pc_rst is not None else None))

        g.cont()
        txt2 = wait_log(
            log,
            lambda t: (count_sub(t, "FR-CALL-SEQ[0]:") >= 2 and
                       count_sub(t, "FR-CALL-SEQ[1]:") >= 2),
            8.0)
        n0b = count_sub(txt2, "FR-CALL-SEQ[0]:")
        n1b = count_sub(txt2, "FR-CALL-SEQ[1]:")
        check("B2-3 复位后 call-seq 再次从 [0]、[1] 重放（call_seq_idx 清零）",
              n0b == 2 and n1b == 2, "n0=%d n1=%d" % (n0b, n1b))
    except Exception as e:
        check("B2 执行异常: %s" % e, False)
    finally:
        ok = stop_and_cleanup(p, g, sock)
    check("B2-4 本次 QEMU 已退出且 monitor socket 已清理", ok,
          "pid=%s rc=%s" % (getattr(p, "pid", None),
                            p.poll() if p is not None else None))


def run_c(fw):
    tag = "C"
    log, sock = unique_paths(tag)
    port = pnf.free_port()
    env = pnf.base_env(
        D300_CF="1", D300_CF_LOG="1",
        D300_CF_ASYNC="1", D300_CF_DELAY_US="1000000",
        D300_SER50_IRQ="1", D300_SER50_VEC="0x2C", D300_SER50_LEVEL="0x08",
    )
    glb = [
        "fr-cpu.call-on-pc=0x%x" % RESET_PC,
        "fr-cpu.call-target=0x%x" % SPIN_STUB,
        "fr-cpu.call-max=1",
    ]
    p = g = None
    try:
        p = start_qemu_extra(env, log, sock, fw, port, glb)
        g = pnf.Gdb(port)
        hmp = connect_hmp(sock)
        pf.write_mem(g, SPIN_STUB, SPIN_OP)

        # 启动后 call-on-pc=0x40000 劫持到自旋桩：固件代码不跑，VM 运行推进虚拟时钟
        g.cont()
        txt = wait_log(log, lambda t: "call 0x00001800" in t, 3.0)
        check("C-0 0x40000 劫持到 0x1800 自旋桩（固件未执行、VM 可推进时钟）",
              count_sub(txt, "FR-CALL: 在 pc=0x00040000") >= 1)
        time.sleep(0.1)

        g.interrupt()
        pc_spin = hmp_pc(hmp)
        check("C-1 中断时 CPU 停在 0x1800 自旋桩",
              pc_spin is not None and SPIN_STUB - 4 <= pc_spin <= SPIN_STUB + 4,
              "pc=%s" % (hex(pc_spin) if pc_spin is not None else None))

        # 挂起两个异步定时器（1 s 后触发事件）并立刻复位
        pf.write_mem(g, CF_BASE + 0x2003, bytes([0x12]))
        lba_pre = g.read(CF_BASE + 0x2003, 1)[0]
        pf.write_mem(g, CF_BASE + 0x2007, bytes([0xEC]))   # IDENTIFY DEVICE
        pf.write_mem(g, CF_BASE + 0x010A, bytes([0x01]))   # schedule cmd IRQ
        pf.write_mem(g, CF_BASE + 0x0117, bytes([0x00]))   # schedule DMA IRQ
        txt = wait_log(log, lambda t: "FR-CF: ch0 CMD=0xEC" in t, 1.0)
        check("C-2 gdb 写入 ATA LBA0=0x12 且 CMD=0xEC 被 CF 模型受理",
              lba_pre == 0x12 and "FR-CF: ch0 CMD=0xEC" in txt,
              "lba=0x%02x" % lba_pre)
        check("C-3 复位前未提前触发 SER50 事件",
              count_sub(read_log(log), SER50_EVT) == 0)

        hmp.cmd("system_reset", wait=0.2)
        pc_rst = hmp_pc(hmp)
        lba_post = g.read(CF_BASE + 0x2003, 1)[0]
        check("C-4 system_reset 后 ATA taskfile 复位（LBA0 0x12→0x01）",
              lba_post == 0x01, "lba=0x%02x" % lba_post)

        # 复位后 call_count 清零 → 0x40000 再次劫持到自旋桩；让 VM 跑 >1.3 s
        g.cont()
        txt2 = wait_log(
            log,
            lambda t: count_sub(t, "FR-CALL: 在 pc=0x00040000") >= 2,
            3.0)
        check("C-5 复位后 0x40000 再次劫持到 0x1800（CPU 复位生效）",
              count_sub(txt2, "FR-CALL: 在 pc=0x00040000") == 2 and
              "call 0x00001800" in txt2)
        time.sleep(1.4)
        ev_mid = count_sub(read_log(log), SER50_EVT)
        check("C-6 复位后运行 >1.3 s 无旧 SER50 事件（cmd/dma 定时器已取消）",
              ev_mid == 0, "events=%d" % ev_mid)

        # 正向对照：复位后重新挂一个 cmd IRQ，1 s 后必须出现事件
        g.interrupt()
        pf.write_mem(g, CF_BASE + 0x2007, bytes([0xEC]))
        pf.write_mem(g, CF_BASE + 0x010A, bytes([0x01]))
        g.cont()
        txt3 = wait_log(log, lambda t: SER50_EVT in t, 2.5)
        ev_pos = count_sub(txt3, SER50_EVT)
        check("C-7 正向对照：复位后新挂 cmd IRQ 1 s 后出现事件（第 1 次）",
              ev_pos == 1 and "（第 1 次）" in
              [ln for ln in txt3.splitlines() if SER50_EVT in ln][-1]
              if ev_pos else False,
              "events=%d" % ev_pos)
    except Exception as e:
        check("C 执行异常: %s" % e, False)
    finally:
        ok = stop_and_cleanup(p, g, sock)
    check("C-8 本次 QEMU 已退出且 monitor socket 已清理", ok,
          "pid=%s rc=%s" % (getattr(p, "pid", None),
                            p.poll() if p is not None else None))


def pick_fw():
    cands = [
        pnf.FW,
        os.path.join(pnf.REPO, "qemu-fr", "data", "B3000111.bin"),
        os.path.join(pnf.REPO, "data", "B3000112.bin"),
        os.path.join(pnf.REPO, "data", "B3000111.bin"),
        os.path.expanduser("~/d300work/B3000112.bin"),
    ]
    for c in cands:
        if c and os.path.exists(c):
            return c
    return ""


def main():
    fw = pick_fw()
    if not fw or not os.path.exists(pnf.QEMU):
        print("FAIL  缺少固件或 QEMU（FW=%r QEMU=%r）" % (fw, pnf.QEMU), flush=True)
        return 2
    os.makedirs(pnf.WORK, exist_ok=True)

    # 启动前检查既有 QEMU 进程：只记录，不触碰
    try:
        out = subprocess.run(["pgrep", "-x", "qemu-system-fr"],
                             capture_output=True, text=True).stdout.split()
        existing = [x for x in out if x.isdigit()]
    except Exception:
        existing = []
    if existing:
        print("INFO  检测到既有 QEMU 进程 pid=%s（不触碰，仅管理本次启动的进程）"
              % ",".join(existing), flush=True)
    pnf.FW = fw

    run_a(fw)
    run_b(fw)
    run_b2(fw)
    run_c(fw)

    if FAILED:
        print("\nFAIL：设备复位清理回归未全部通过（%d 项 PASS / %d 项 FAIL）"
              % (len(PASSED), len(FAILED)), flush=True)
        for name, detail in FAILED:
            print("  - %s  %s" % (name, detail), flush=True)
        return 1
    print("\nPASS：设备复位清理回归全部通过（%d 项）" % len(PASSED), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
