#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hw_edge_test.py —— hw/fr 设备边界断言（§2.9 的 7 类 + 同族修复）

    python3 qemu-fr/tools/hw_edge_test.py

覆盖：
  1. iolog / lcd 同优先级重叠：同时开会明确报错退出（不再静默被 LCD 遮住）
  2. d300_expeed 端口字节模型 + 通道 B：
       * boot 的 16 位 sth 必须按大端拆成字节（+0C=0x31 / +0D=0xFA），
         +08/+09 拆成 0x57 / 0xFF（旧实现会把 0x31FA 的 0x31 交给通道 B）
       * 用 call-on-pc 调固件 0x126124(0x1234)（16 位字，MSB 先）：
         通道 B 必须收到 0x1234 —— 同时验证 RMW 的 b_dout 回读、
         EN 低=进行中 的采样窗口、字节写/读模型
       * 反向对照：不开 D300_EXPEED_PORTS 时（读回 0）不得解出 0x1234
  3. d300_dev5c：用 gdbstub 写 2 字节（0x5200）到 0x5C002000，必须触发门铃
     （固件自己只做 stb；这里验证 size>1 也不再是语义门限）
  4. 三个 SysBusDevice 的 reset 回调：monitor `system_reset` 后必须能看到
     FR-LCD / FR-IOLOG / FR-EXPEED 的 reset 日志行
  5. d300_ui 浮层：不得再用 s->sel 去索引描述符表（desc_type/desc_fn）；
     浮层照样能渲染出 PPM
  6. ser50_new_txn 的静态结论（不改代码）：不碰 cs[] 与 Oracle 口径一致
  7. 探针 + D300_WATCH 同址不再 fatal：logw / dumpmem / splog，
     inject-set / inject-set2，以及 EIT/reti 栈读写

结束前核对 `pgrep -c -x qemu-system-fr` == 0。
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
QEMU = os.environ.get("QEMU", os.path.expanduser("~/qemu/build-fr/qemu-system-fr"))
FW = os.environ.get("BIOS", os.path.join(REPO, "data", "B3000111.bin"))
WORK = os.path.join(os.path.expanduser("~"), "d300work", "hw_edge")
LOCK = os.path.join(os.path.expanduser("~"), "d300work", "qemu.lock")
os.makedirs(WORK, exist_ok=True)
os.makedirs(os.path.dirname(LOCK), exist_ok=True)

PASSED = []


def base_env(**kw):
    env = {}
    for k, v in os.environ.items():
        if k.startswith("D300_"):
            continue
        env[k] = v
    env.update({k: str(v) for k, v in kw.items() if v is not None})
    return env


def wrap(qargs, timeout=90):
    return (["flock", "-w", "180", LOCK,
             "timeout", "--foreground", str(timeout), QEMU]
            + ["-M", "d300-b", "-bios", FW] + qargs)


def run_qemu(qargs, env=None, timeout=90):
    p = subprocess.run(wrap(qargs, timeout), env=env or base_env(),
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True,
                       start_new_session=True,
                       timeout=timeout + 30)
    return p


def check(name, cond, detail=""):
    print("PASS  %-58s%s" % (name, ("  " + detail) if detail else ""))
    if not cond:
        raise AssertionError("%s FAIL: %s" % (name, detail))
    PASSED.append(name)


def t_iolog_lcd_mutex():
    log = os.path.join(WORK, "mutex.log")
    p = run_qemu(["-global", "fr-cpu.dump-at-step=1", "-display", "none",
                  "-serial", "none", "-monitor", "none"],
                 env=base_env(D300_EXPEED_TRACE="1", D300_LCD="1",
                              D300_EXPEED="1"))
    ok = (p.returncode == 1 and "互斥" in p.stderr
          and "D300_EXPEED_TRACE" in p.stderr)
    check("1. iolog+lcd 同时开明确报错退出", ok,
          "rc=%s stderr=%r" % (p.returncode, p.stderr.strip()[:80]))

    # 反向对照：只开一个都能正常起步（dump-at-step=1 立即退出 0）
    p1 = run_qemu(["-global", "fr-cpu.dump-at-step=1", "-display", "none",
                   "-serial", "none", "-monitor", "none"],
                  env=base_env(D300_EXPEED_TRACE="1"))
    p2 = run_qemu(["-global", "fr-cpu.dump-at-step=1", "-display", "none",
                   "-serial", "none", "-monitor", "none"],
                  env=base_env(D300_LCD="1"))
    check("1b. 只开 iolog 或只开 LCD 均正常（反向对照）",
          p1.returncode == 0 and p2.returncode == 0,
          "rc_trace=%s rc_lcd=%s" % (p1.returncode, p2.returncode))


def t_expeed():
    log = os.path.join(WORK, "expeed_on.log")
    js = os.path.join(WORK, "expeed_on.json")
    for f in (log, js):
        if os.path.exists(f):
            os.unlink(f)
    common = [
        "-global", "fr-cpu.call-on-pc=0x407DC",
        "-global", "fr-cpu.call-target=0x126124",
        "-global", "fr-cpu.call-arg4=0x1234",
        "-global", "fr-cpu.call-ret=0x407DC",
        "-global", "fr-cpu.call-max=1",
        "-global", "fr-cpu.call-sp=0x9F7F0000",
        "-global", "fr-cpu.call-noint=1",
        "-global", "fr-cpu.dump-at-step=230000",
        "-global", "fr-cpu.dump-file=" + js,
        "-display", "none", "-serial", "none", "-monitor", "none",
        "-d", "unimp", "-D", log,
    ]
    p = run_qemu(common, env=base_env(
        D300_EXPEED="1", D300_EXPEED_PORTS="1", D300_EXPEED_PORTLOG="1",
        D300_EXPEED_LOG="1"))
    txt = open(log, encoding="utf-8", errors="replace").read() if os.path.exists(log) else ""
    steps = None
    try:
        steps = json.load(open(js)).get("steps")
    except Exception:
        pass
    want_boot = [
        "FR-EXPEED-PORT: W +0c = 0x31 size=1",
        "FR-EXPEED-PORT: W +0d = 0xfa size=1",
        "FR-EXPEED-PORT: W +08 = 0x57 size=1",
        "FR-EXPEED-PORT: W +09 = 0xff size=1",
        "FR-EXPEED-PORT: W +0a = 0x3e size=1",
        "FR-EXPEED-PORT: W +0b = 0x0a size=1",
    ]
    boot_ok = all(x in txt for x in want_boot)
    b_ok = "FR-EXPEED-B: 帧 0 结束，16 位 = 0x1234" in txt
    check("2a. expeed boot 16 位写按大端拆成字节", boot_ok)
    check("2b. expeed 通道 B 解出 16 位字 0x1234（RMW/dout/EN）", b_ok,
          "steps=%s" % steps)
    check("2c. expeed 运行跑到 230k 步（防没跑到）",
          p.returncode == 0 and steps == 230000,
          "rc=%s steps=%s" % (p.returncode, steps))

    # 反向对照：不开 PORTS（+0D 读回 0）时解不出 0x1234
    log_off = os.path.join(WORK, "expeed_off.log")
    js_off = os.path.join(WORK, "expeed_off.json")
    for f in (log_off, js_off):
        if os.path.exists(f):
            os.unlink(f)
    common_off = [x.replace("expeed_on.log", "expeed_off.log")
                   .replace("expeed_on.json", "expeed_off.json")
                  for x in common]
    p_off = run_qemu(common_off, env=base_env(D300_EXPEED="1"))
    txt_off = (open(log_off, encoding="utf-8", errors="replace").read()
               if os.path.exists(log_off) else "")
    check("2d. 不开 PORTS 时不会解出 0x1234（反向对照）",
          p_off.returncode == 0 and
          "16 位 = 0x1234" not in txt_off and
          "FR-EXPEED: 70000000 已建模" in txt_off)


def _gdb_packet(body):
    ck = sum(body) & 0xFF
    return b"$" + body + b"#" + ("%02x" % ck).encode()


def _gdb_write(port, addr, data):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(3)
    body = ("M%x,%x:" % (addr, len(data))).encode() + data.hex().encode()
    s.sendall(_gdb_packet(body))
    buf = b""
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        if b"$OK#" in buf or b"$E" in buf:
            break
    try:
        s.sendall(b"+")
        s.sendall(_gdb_packet(b"D"))
    except OSError:
        pass
    s.close()
    return b"$OK#" in buf, buf


def t_dev5c():
    log = os.path.join(WORK, "dev5c_size2.log")
    js = os.path.join(WORK, "dev5c_size2.json")
    for f in (log, js):
        if os.path.exists(f):
            os.unlink(f)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    cmd = wrap([
        "-S",
        "-gdb", "tcp:127.0.0.1:%d" % port,
        "-global", "fr-cpu.call-on-pc=0x407DC",
        "-global", "fr-cpu.call-target=0x1000",
        "-global", "fr-cpu.call-ret=0x407DC",
        "-global", "fr-cpu.call-max=1",
        "-global", "fr-cpu.call-sp=0x9F7F0000",
        "-global", "fr-cpu.dump-at-step=230000",
        "-global", "fr-cpu.dump-file=" + js,
        "-display", "none", "-serial", "none", "-monitor", "none",
        "-d", "unimp", "-D", log,
    ], timeout=30)
    env = base_env(D300_DEV5C="1", D300_DEV5C_STAT0="0", D300_DEV5C_STAT="0")
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                         text=True, start_new_session=True)
    try:
        ok_conn = False
        for _ in range(100):
            try:
                c = socket.create_connection(("127.0.0.1", port), timeout=0.1)
                c.close()
                ok_conn = True
                break
            except OSError:
                if p.poll() is not None:
                    break
                time.sleep(0.05)
        if not ok_conn:
            raise AssertionError("dev5c gdbstub 端口未起来，rc=%s" % p.poll())
        # 往 RAM 0x1000 写一个 14 字节的 FR 桩：
        #   ldi:32 #0x5C002000,r0 ; ldi:20 #0x5200,r1 ; sth r0,r1 ; ret
        # sth 是 16 位写（大端字节 52 00 落在 +0/+1），用来验证 size>1 门铃。
        stub = bytes.fromhex("9f805c002000" "9b015200" "1501" "9720")
        okw, raw = _gdb_write(port, 0x1000, stub)
        if not okw:
            raise AssertionError("gdbstub RAM 写失败: %r" % raw[:60])
        try:
            p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(os.getpgid(p.pid), 9)
            p.wait()
    finally:
        if p.poll() is None:
            os.killpg(os.getpgid(p.pid), 9)
            p.wait()
    txt = open(log, encoding="utf-8", errors="replace").read() if os.path.exists(log) else ""
    steps = None
    try:
        steps = json.load(open(js)).get("steps")
    except Exception:
        pass
    check("3a. dev5c gdbstub 写入 RAM 桩并恢复运行", okw and steps == 230000,
          "steps=%s rc=%s" % (steps, p.returncode))
    check("3b. dev5c size=2 写 0x5200 触发门铃（+0 <- 0x52）",
          "FR-DEV5C: 门铃 #1（+0 <- 0x52）" in txt)


def _reset_case(tag, env_kw, need_line, wait_s=1.5):
    log = os.path.join(WORK, "reset_%s.log" % tag)
    js = os.path.join(WORK, "reset_%s.json" % tag)
    if os.path.exists(log):
        os.unlink(log)
    cmd = wrap([
        "-monitor", "stdio",
        "-global", "fr-cpu.tick-every=200",
        "-global", "fr-cpu.tick-after=200000",
        "-global", "fr-cpu.evt-every=20000",
        "-global", "fr-cpu.evt-after=220000",
        "-global", "fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F",
        "-global", "fr-cpu.evt2-every=20000",
        "-global", "fr-cpu.evt2-after=210000",
        "-display", "none", "-serial", "none",
        "-d", "unimp", "-D", log,
    ], timeout=30)
    p = subprocess.Popen(cmd, env=base_env(**env_kw), stdin=subprocess.PIPE,
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                         text=True, start_new_session=True)
    try:
        time.sleep(wait_s)
        try:
            p.stdin.write("system_reset\n")
            p.stdin.flush()
            time.sleep(0.5)
            p.stdin.write("quit\n")
            p.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            os.killpg(os.getpgid(p.pid), 9)
            p.wait()
    finally:
        if p.poll() is None:
            os.killpg(os.getpgid(p.pid), 9)
            p.wait()
        try:
            p.stdin.close()
        except Exception:
            pass
    txt = open(log, encoding="utf-8", errors="replace").read() if os.path.exists(log) else ""
    try:                       # reset 跑 200k 步的 -d unimp 日志 ~34MB，读完即删
        os.unlink(log)
    except OSError:
        pass
    return txt, ("FR-%s: reset" % need_line) in txt


def t_reset():
    common = dict(D300_DISPATCH="1", D300_EVT="1", D300_DONE="1",
                  D300_SER50_RDY7="1", D300_SER50_STS104="0x30",
                  D300_EXPEED="1")
    txt_a, ok_lcd = _reset_case("a", dict(common, D300_LCD="1"), "LCD")
    ok_exp = "FR-EXPEED: reset" in txt_a
    check("4a. monitor system_reset 触发 d300_lcd reset", ok_lcd)
    check("4b. monitor system_reset 触发 d300_expeed reset", ok_exp)

    txt_b, ok_io = _reset_case("b", dict(common, D300_EXPEED_TRACE="1"),
                               "IOLOG")
    ok_exp_b = "FR-EXPEED: reset" in txt_b
    check("4c. monitor system_reset 触发 d300_iolog reset", ok_io)
    check("4d. D300_EXPEED_TRACE 配置下 expeed reset 同样生效", ok_exp_b)


def t_ui():
    src = open(os.path.join(QEMU_FR, "hw", "fr", "d300_ui.c"),
               encoding="utf-8").read()
    bad = ("s->desc_type" in src) or ("s->desc_fn" in src) or ("slot %u" in src)
    check("5a. d300_ui.c 不再用 sel 索引 desc_type/desc_fn", not bad)
    check("5b. d300_ui.c 浮层改为显示 row/desc 规模",
          "row %u/%d" in src and "desc table:" in src)

    ppm = os.path.join(WORK, "popup.ppm")
    for f in (ppm, ppm + ".txt"):
        if os.path.exists(f):
            os.unlink(f)
    p = run_qemu([
        "-global", "fr-cpu.dump-at-step=1",
        "-global", "d300-ui.popup=on",
        "-global", "d300-ui.menu=MY MENU",
        "-global", "d300-ui.sel=3",
        "-global", "d300-ui.dump-file=" + ppm,
        "-display", "none", "-serial", "none", "-monitor", "none",
    ], env=base_env())
    ok = p.returncode == 0 and os.path.exists(ppm) and os.path.getsize(ppm) > 1000
    check("5c. d300_ui popup 模式仍能导出 640x480 PPM", ok,
          "rc=%s size=%s" % (p.returncode,
                             os.path.getsize(ppm) if os.path.exists(ppm) else 0))


def t_ser50_static():
    s = open(os.path.join(QEMU_FR, "hw", "fr", "d300_ser50.c"),
             encoding="utf-8").read()
    o = open(os.path.join(REPO, "emu", "frbox", "dev_ctrl50.py"),
             encoding="utf-8").read()
    start = s.find("static void ser50_new_txn")
    end = s.find("\n}", start)
    body = s[start:end] if start >= 0 else ""
    # 去注释再判代码（注释里会解释"不动 s->cs[ch]"）
    import re
    code = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    ok = (start >= 0 and "s->cs[ch]" not in code and
          "self._armed[ch] = True" in o and
          "self._shift[ch] = 0" in o and "self._nbits[ch] = 0" in o)
    check("6. ser50_new_txn 不碰 cs[] 与 Oracle 一致（静态核实）", ok)


def _watch_run(tag, env_kw, qargs, step=192000, timeout=20):
    log = os.path.join(WORK, "watch_%s.log" % tag)
    js = os.path.join(WORK, "watch_%s.json" % tag)
    wlog = os.path.join(WORK, "watch_%s.wlog" % tag)
    for f in (log, js, wlog):
        if os.path.exists(f):
            os.unlink(f)
    env = base_env(D300_WATCH_LOG=wlog, **env_kw)
    p = run_qemu([
        "-global", "fr-cpu.dump-at-step=%d" % step,
        "-global", "fr-cpu.dump-file=" + js,
        "-display", "none", "-serial", "none", "-monitor", "none",
        "-d", "unimp", "-D", log,
    ] + qargs, env=env, timeout=timeout)
    txt = open(log, encoding="utf-8", errors="replace").read() \
        if os.path.exists(log) else ""
    wtxt = open(wlog, encoding="utf-8", errors="replace").read() \
        if os.path.exists(wlog) else ""
    bad = any(s in (p.stderr + p.stdout)
              for s in ("cpu_io_recompile", "fatal"))
    return p, txt, wtxt, bad


def t_watch_probes():
    p, txt, wtxt, bad = _watch_run(
        "logw", dict(D300_WATCH="0x9F59EE68"),
        ["-global", "fr-cpu.logw-on-pc=0x407DC",
         "-global", "fr-cpu.logw-addr=0x9F59EE68"])
    check("8a. logw + D300_WATCH 同址不 fatal（FR: 观察）",
          p.returncode == 0 and not bad and
          "FR: 观察 0x9f59ee68 = 0x00000000" in txt,
          "rc=%s" % p.returncode)

    p, txt, wtxt, bad = _watch_run(
        "dumpmem", dict(D300_WATCH="0x9F59EE68", D300_WATCH_LEN="16"),
        ["-global", "fr-cpu.dumpmem-on-pc=0x407DC",
         "-global", "fr-cpu.dumpmem-addr=0x9F59EE68",
         "-global", "fr-cpu.dumpmem-len=16",
         "-global", "fr-cpu.dumpmem-after=0"])
    check("8b. dumpmem + D300_WATCH 同址不 fatal（FR: 转储）",
          p.returncode == 0 and not bad and
          "FR: 转储 0x9f59ee68 +16" in txt,
          "rc=%s" % p.returncode)

    p, txt, wtxt, bad = _watch_run(
        "splog", dict(D300_WATCH="0x3F000", D300_WATCH_LEN="8"),
        ["-global", "fr-cpu.splog-on-pc=0x40000",
         "-global", "fr-cpu.splog-max=1"], step=1000)
    check("8c. splog 入口读 SSP 栈 + D300_WATCH 不 fatal（FR: SP 采样）",
          p.returncode == 0 and not bad and
          "FR: SP 采样 pc=0x00040000 sp=0x0003f000" in txt,
          "rc=%s" % p.returncode)

    p, txt, wtxt, bad = _watch_run(
        "injset", dict(D300_WATCH="0x9F59EE68"),
        ["-global", "fr-cpu.inject-on-pc=0x407DC",
         "-global", "fr-cpu.inject-force=1",
         "-global", "fr-cpu.inject-set-addr=0x9F59EE68",
         "-global", "fr-cpu.inject-set-mask=0x0001"])
    check("8d. inject-set + D300_WATCH 同址不 fatal（FR: 事件位）",
          p.returncode == 0 and not bad and
          "FR: 事件位 0x9f59ee68: 0x0000 -> 0x0001" in txt and
          "addr=0x9f59ee69 size=1 old=00 new=01" in wtxt,
          "rc=%s" % p.returncode)

    p, txt, wtxt, bad = _watch_run(
        "injset2", dict(D300_WATCH="0x9F59EE68"),
        ["-global", "fr-cpu.inject-on-pc=0x407DC",
         "-global", "fr-cpu.inject-force=1",
         "-global", "fr-cpu.inject-set2-addr=0x9F59EE68",
         "-global", "fr-cpu.inject-set2-mask=0x0002"])
    check("8e. inject-set2 + D300_WATCH 同址不 fatal（FR: 事件位2）",
          p.returncode == 0 and not bad and
          "FR: 事件位2 0x9f59ee68: 0x0000 -> 0x0002" in txt and
          "addr=0x9f59ee69 size=1 old=00 new=02" in wtxt,
          "rc=%s" % p.returncode)

    p, txt, wtxt, bad = _watch_run(
        "eit_reti", dict(D300_WATCH="0x3EFF8", D300_WATCH_LEN="8"),
        ["-global", "fr-cpu.inject-on-pc=0x40000",
         "-global", "fr-cpu.inject-force=1"])
    check("8f. EIT 压栈/reti 读栈 + D300_WATCH 不 fatal",
          p.returncode == 0 and not bad and
          "FR: 快照已写出（pc=0x000407dc, steps=192000）" in txt and
          "addr=0x3eff9 size=1 old=00 new=04" in wtxt,
          "rc=%s" % p.returncode)


def t_no_leftover_qemu():
    p = subprocess.run(["pgrep", "-c", "-x", "qemu-system-fr"],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out = p.stdout.strip() or "0"
    n = int(out) if out.isdigit() else -1
    check("7. 结束时 qemu-system-fr 进程数 == 0", n == 0, "count=%s" % out)


def main():
    if not os.path.exists(QEMU):
        print("找不到 QEMU: %s" % QEMU)
        return 2
    if not os.path.exists(FW):
        print("找不到固件: %s" % FW)
        return 2
    tests = [t_iolog_lcd_mutex, t_expeed, t_dev5c, t_reset, t_ui,
             t_ser50_static, t_watch_probes, t_no_leftover_qemu]
    try:
        for t in tests:
            t()
    except AssertionError as e:
        print("FAIL  %s" % e)
        t_no_leftover_qemu_best_effort()
        return 1
    print("\nALL PASS (%d 项)" % len(PASSED))
    return 0


def t_no_leftover_qemu_best_effort():
    try:
        p = subprocess.run(["pgrep", "-c", "-x", "qemu-system-fr"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True)
        print("  [结尾核对] qemu-system-fr 进程数 = %s" % (p.stdout.strip() or "0"))
    except Exception:
        pass


if __name__ == "__main__":
    sys.exit(main())
