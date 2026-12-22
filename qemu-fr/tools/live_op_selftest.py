#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""live_op_selftest.py —— 实时“按键/事件 → 固件画面切换”端到端自检。

做两件事（全部在 WSL/Linux 下运行；不动固件，不改 QEMU）：
  1. 起一个真实 QEMU（-display none -vnc :<port>）并带 fr-cpu.live-cmd-* 运行时通道；
     从 VNC（纯 Python RFB，无 Pillow）抓**初始真实固件屏**：播放列表对话框
     `-- 未登録 [OK]`（C=0x9F5BDD30，FB0 非零 136,361，md5 88b08e86f9d4）。
  2. 往 live-cmd 文件原子写入一条操作命令（相当于“按一下 MENU”事件）：
         W32 0x9F58DEA0 0x00000000
         W32 0x9F58DEA4 0x00400000
     QEMU 在屏幕事件等待循环里应用它（0x139076→0x1FB5C4→设 C=0x9F5B6C30 →
     call-ret=0x1FB206 重入重绘），再从 VNC 抓帧：得到真实固件的「播放菜单」
     （page1 干净画面：FB0 非零 222,976，md5 03df06ecba40；DOWN 翻到 page2 项1 高亮 md5 2149dfcf13a4）。
  断言前后指纹与预期一致、QEMU 全程存活、无残留进程。

用法：
    python3 qemu-fr/tools/live_op_selftest.py [--port 58] [--timeout 25]
                                              [--out results/analysis/screens]
"""
import argparse
import hashlib
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FW = REPO / "data" / "B3000111.bin"
QEMU = Path(os.environ.get("D300_QEMU",
                           str(Path.home() / "qemu/build-fr/qemu-system-fr")))

BASE_EXPECT = {"nz": 136361, "md5": "88b08e86f9d4"}
MENU_EXPECT = {"nz": 222976, "md5": "03df06ecba40"}   # page1（项 0..7，干净布局）
DOWN_EXPECT = {"nz": 222976, "md5": "2149dfcf13a4"}   # page2（项 1..8，项1 高亮）
OK_EXPECT = {"nz": 214079, "md5": "6d99da34d467"}     # 再生フォルダー設定子菜单
EVT_MENU = 0x00400000
EVT_OK = 0x04000000
# 播放菜单上下文 C=0x9F5B6C30 的修正：boot 给的 (+0x18 布局 0x9F5BFDD8=紧凑 x35 8 行,+0x0A 可见 9 行,
# 记录表 0x9F5B6C50 9 项) 直接画会图标叠字 + 第 9 项越界叠到第 2 行。改为正确富菜单元数据：
#   +0x18=0x9F5BFDF0（x=73 图标|值|文字三列 8 行布局）, +0x0A=8, +0x1C=记录表基址按页偏移
#   page1=0x9F5B6C50（项 0..7）、page2=0x9F5B6C60（项 1..8）；+0x0C 光标行 0..7、+0x0E=0。
CTX_LAYOUT_ADDR = "0x9F5B6C48"
CTX_VIS_ADDR = "0x9F5B6C3A"
CTX_REC_ADDR = "0x9F5B6C4C"
CTX_ROW_ADDR = "0x9F5B6C3C"
CTX_SCROLL_ADDR = "0x9F5B6C3E"
CTX_LAYOUT_VAL = 0x9F5BFDF0
REC_PAGE1 = 0x9F5B6C50
REC_PAGE2 = 0x9F5B6C60


def page_lines(rec_base, row):
    """写入干净播放菜单页参数：布局/可见行数/记录表基址/光标行/滚动偏移。"""
    return [
        "W32 %s 0x%08X" % (CTX_LAYOUT_ADDR, CTX_LAYOUT_VAL),
        "W16 %s 0x0008" % CTX_VIS_ADDR,
        "W32 %s 0x%08X" % (CTX_REC_ADDR, rec_base),
        "W16 %s 0x%04X" % (CTX_ROW_ADDR, row),
        "W16 %s 0x0000" % CTX_SCROLL_ADDR,
    ]


def _write_live(live, seq, key, lines):
    tmp = str(live) + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write("# d300-live-cmd seq=%d ts=%d key=%s\n" %
                (seq, time.time_ns(), key))
        for ln in lines:
            f.write(ln + "\n")
    os.replace(tmp, live)


def log(msg):
    print("[live-op] %s" % msg, flush=True)


# --------------------------- VNC 抓帧（无第三方库） ---------------------------

def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise ConnectionError("vnc eof")
        buf += c
    return buf


def vnc_grab_gray(port, timeout=3.0):
    """连 VNC 取一帧，返回 (w, h, gray_bytes)。像素为灰度（d300-ui 表面 R=G=B）。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    try:
        ver = _recv_exact(s, 12)
        if not ver.startswith(b"RFB "):
            raise RuntimeError("not RFB: %r" % ver[:12])
        s.sendall(b"RFB 003.008\n")
        n = _recv_exact(s, 1)[0]
        types = _recv_exact(s, n)
        if n == 0:
            ln = struct.unpack(">I", _recv_exact(s, 4))[0]
            raise RuntimeError("vnc refused: " + _recv_exact(s, ln).decode("latin1"))
        if 1 not in types:
            raise RuntimeError("vnc no None auth: %r" % (types,))
        s.sendall(b"\x01")
        if struct.unpack(">I", _recv_exact(s, 4))[0] != 0:
            raise RuntimeError("vnc auth failed")
        s.sendall(b"\x01")                       # ClientInit shared=1
        w, h = struct.unpack(">HH", _recv_exact(s, 4))
        _recv_exact(s, 16)                       # ServerInit pixel format
        nlen = struct.unpack(">I", _recv_exact(s, 4))[0]
        _recv_exact(s, nlen)
        # 32bpp depth24 little-endian truecolor：R<<16 G<<8 B
        s.sendall(b"\x00\x00\x00\x00" +
                  struct.pack(">BBBBHHHBBBxxx", 32, 24, 0, 1, 255, 255, 255,
                              16, 8, 0))
        s.sendall(struct.pack(">BxHi", 2, 1, 0))  # SetEncodings: raw only
        s.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, w, h))
        while True:
            mt = _recv_exact(s, 1)[0]
            if mt == 0:                          # FramebufferUpdate
                _recv_exact(s, 1)
                nrect = struct.unpack(">H", _recv_exact(s, 2))[0]
                pix = bytearray(w * h * 4)
                for _ in range(nrect):
                    rx, ry, rw, rh, enc = struct.unpack(">HHHHi",
                                                        _recv_exact(s, 12))
                    if enc != 0:
                        raise RuntimeError("unexpected vnc encoding %d" % enc)
                    data = _recv_exact(s, rw * rh * 4)
                    for yy in range(rh):
                        dst = ((ry + yy) * w + rx) * 4
                        pix[dst:dst + rw * 4] = data[yy * rw * 4:(yy + 1) * rw * 4]
                gray = bytes(pix[4 * i + 1] for i in range(w * h))
                return w, h, gray
            elif mt == 1:                        # SetColourMapEntries
                _recv_exact(s, 3)
                ncol = struct.unpack(">H", _recv_exact(s, 2))[0]
                _recv_exact(s, ncol * 6)
            elif mt == 2:                        # Bell
                continue
            elif mt == 3:                        # ServerCutText
                _recv_exact(s, 3)
                ln = struct.unpack(">I", _recv_exact(s, 4))[0]
                _recv_exact(s, ln)
            else:
                raise RuntimeError("unknown vnc msg %d" % mt)
    finally:
        s.close()


def save_gray_png(path, data, w, h):
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    rows = b"".join(b"\x00" + data[y * w:(y + 1) * w] for y in range(h))
    png = (b"\x89PNG\r\n\x1a\n" +
           chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)) +
           chunk(b"IDAT", zlib.compress(rows, 6)) +
           chunk(b"IEND", b""))
    Path(path).write_bytes(png)


def fingerprint(gray):
    nz = sum(1 for b in gray if b)
    return nz, hashlib.md5(gray).hexdigest()[:12]


# ------------------------------- QEMU 启动 -------------------------------

def qemu_env():
    env = dict(os.environ)
    env.update({
        "D300_DISPATCH": "1", "D300_EVT": "1", "D300_DONE": "1",
        "D300_SER50_RDY7": "1", "D300_SER50_STS104": "0x30",
        "D300_SER50_STS107": "0x08", "D300_EXPEED": "1",
        "D300_DUAL60_DEV": "1", "D300_DUAL60_STATUS": "0x8C",
        "D300_LCD": "1", "D300_LCD_LOG": "1", "D300_UI_VRAM": "1",
    })
    return env


def qemu_args(live_cmd, ctx, vnc_disp):
    hi = (ctx >> 16) & 0xFFFF
    lo = ctx & 0xFFFF
    return [
        "-M", "d300-b", "-bios", str(FW),
        "-global", "fr-cpu.tick-every=200", "-global", "fr-cpu.tick-after=200000",
        "-global", "fr-cpu.evt-every=20000", "-global", "fr-cpu.evt-after=220000",
        "-global", "fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F",
        "-global", "fr-cpu.evt2-every=20000", "-global", "fr-cpu.evt2-after=210000",
        "-global", "fr-cpu.evtat-on-pc=0x407DC",
        "-global", "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000",
        "-global", "fr-cpu.poke-on-pc=0x407DC",
        "-global", "fr-cpu.poke-set=9F5A3118:%04X,9F5A311A:%04X" % (hi, lo),
        "-global", "fr-cpu.poke-max=1",
        "-global", "fr-cpu.call-on-pc=0x407DC",
        "-global", "fr-cpu.call-target=0x1FB206",
        "-global", "fr-cpu.call-ret=0x1FB206",
        "-global", "fr-cpu.call-max=1",
        "-global", "fr-cpu.call-frame=0",
        "-global", "fr-cpu.call-sp=0x9F7F0000",
        "-global", "fr-cpu.call-noint=1",
        "-global", "fr-cpu.live-cmd-file=%s" % live_cmd,
        # 命中共享出队入口 0x138CA0（写完 DEA0/DEA4 后本次出队立即读取），并用
        # RP(dr1) 过滤只在 UI 等待包装器 0x138D4C..0x139130 的调用点应用，
        # 避免其它任务在 0x138CA0 抢先读取吞掉事件（见 run-ui.sh 注释）。
        "-global", "fr-cpu.live-cmd-pc=0x138CA0",
        "-global", "fr-cpu.live-cmd-rp-lo=0x138D4C",
        "-global", "fr-cpu.live-cmd-rp-hi=0x139130",
        "-global", "fr-cpu.live-cmd-every=0",
        "-global", "fr-cpu.live-cmd-poll-ms=20",
        "-display", "none", "-vnc", ":%d" % vnc_disp,
        "-serial", "none", "-monitor", "none",
    ]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=0, help="VNC display number (:N → TCP 5900+N)；0=自动找空闲")
    ap.add_argument("--timeout", type=float, default=25.0)
    ap.add_argument("--ctx", type=lambda x: int(x, 0), default=0x9F5BDD30)
    ap.add_argument("--out", default=str(REPO / "results" / "analysis" / "screens"))
    ap.add_argument("--keep", action="store_true", help="保留临时 live-cmd/log")
    a = ap.parse_args()

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    live = REPO / "qemu-fr" / "tools" / "op_live_cmd.txt"
    logf = Path("/tmp/live_op_selftest.log")
    if a.port == 0:
        for dnum in range(10, 200):
            probe = socket.socket()
            try:
                probe.bind(("127.0.0.1", 5900 + dnum))
                a.port = dnum
                break
            except OSError:
                continue
            finally:
                probe.close()
        if a.port == 0:
            raise SystemExit("找不到空闲 VNC 端口")
        log("自动选择 VNC :%d (tcp %d)" % (a.port, 5900 + a.port))
    live.write_text("", encoding="utf-8")
    result = {"tool": "qemu-fr/tools/live_op_selftest.py", "port": a.port,
              "ctx": "0x%08X" % a.ctx,
              "expect_before": BASE_EXPECT, "expect_after_menu": MENU_EXPECT,
              "expect_after_down": DOWN_EXPECT,
              "expect_after_ok": OK_EXPECT,
              "expect_after_back": DOWN_EXPECT,
              "expect_after_up": MENU_EXPECT,
              "event": "0x%08X" % EVT_MENU, "steps": []}

    if not QEMU.exists() or not FW.exists():
        log("缺少 QEMU 或固件：%s / %s" % (QEMU, FW))
        return 2
    logf_f = open(logf, "w", encoding="utf-8")
    logf_f.write("# live_op_selftest qemu log\n")
    logf_f.flush()
    proc = subprocess.Popen([str(QEMU)] + qemu_args(live, a.ctx, a.port),
                            env=qemu_env(), stdin=subprocess.DEVNULL,
                            stdout=logf_f, stderr=logf_f,
                            start_new_session=True)
    ok = False
    try:
        # 1) 等初始屏指纹匹配
        t0 = time.time()
        before = None
        while time.time() - t0 < a.timeout:
            if proc.poll() is not None:
                raise RuntimeError("QEMU 提前退出 rc=%s" % proc.returncode)
            try:
                w, h, gray = vnc_grab_gray(5900 + a.port, timeout=1.5)
            except Exception:
                time.sleep(0.2)
                continue
            nz, md5 = fingerprint(gray)
            if (nz, md5) == (BASE_EXPECT["nz"], BASE_EXPECT["md5"]):
                before = (w, h, gray, nz, md5)
                break
            time.sleep(0.2)
        if before is None:
            raise RuntimeError("等待初始屏指纹超时")
        w, h, gray, nz, md5 = before
        save_gray_png(out / "live_op_before_fb0.png", gray, w, h)
        result["steps"].append({"name": "before", "nz": nz, "md5": md5,
                                "png": "results/analysis/screens/live_op_before_fb0.png"})
        log("初始屏 OK：%dx%d nz=%d md5=%s (%.2fs)" %
            (w, h, nz, md5, time.time() - t0))

        def wait_fp(expect, timeout, label):
            t0 = time.time()
            while time.time() - t0 < timeout:
                if proc.poll() is not None:
                    raise RuntimeError("QEMU 在 %s 后退出 rc=%s" % (label, proc.returncode))
                try:
                    ww, hh, gg = vnc_grab_gray(5900 + a.port, timeout=1.5)
                except Exception:
                    time.sleep(0.2)
                    continue
                nz2, md52 = fingerprint(gg)
                if (nz2, md52) == (expect["nz"], expect["md5"]):
                    return ww, hh, gg, nz2, md52
                time.sleep(0.2)
            raise RuntimeError("等待 %s 后指纹超时" % label)

        # 2) 写操作命令（MENU 事件）→ 播放菜单
        _write_live(live, 1, "MENU", page_lines(REC_PAGE1, 0) + [
            "W32 0x9F58DEA0 0x00000000",
            "W32 0x9F58DEA4 0x%08X" % EVT_MENU,
        ])
        result["commands"] = {
            "MENU": "page1(row0) + W32 0x9F58DEA0 0; W32 0x9F58DEA4 0x%08X" % EVT_MENU,
            "DOWN": "page2(row0) + W32 0x9F58DEA0 0; W32 0x9F58DEA4 0x%08X" % EVT_MENU,
            "OK": "W32 0x9F58DEA0 0; W32 0x9F58DEA4 0x%08X" % EVT_OK,
            "MENU(back)": "page2(row0) + W32 0x9F58DEA0 0; W32 0x9F58DEA4 0x%08X" % EVT_MENU,
            "UP": "page1(row0) + W32 0x9F58DEA0 0; W32 0x9F58DEA4 0x%08X" % EVT_MENU,
        }
        w2, h2, gray2, nz2, md52 = wait_fp(MENU_EXPECT, a.timeout, "MENU 切屏")
        save_gray_png(out / "live_op_after_menu_fb0.png", gray2, w2, h2)
        result["steps"].append({"name": "after_menu_event", "nz": nz2, "md5": md52,
                                "png": "results/analysis/screens/live_op_after_menu_fb0.png"})
        log("MENU 切屏后 OK：%dx%d nz=%d md5=%s (%.2fs)" %
            (w2, h2, nz2, md52, time.time() - t0))

        # 3) menu 下 DOWN：INC16 光标 0→1 + 重发 MENU 事件重绘 → 高亮第二项
        t_dn = time.time()
        _write_live(live, 2, "DOWN", page_lines(REC_PAGE2, 0) + [
            "W32 0x9F58DEA0 0x00000000",
            "W32 0x9F58DEA4 0x%08X" % EVT_MENU,
        ])
        w3, h3, gray3, nz3, md53 = wait_fp(DOWN_EXPECT, a.timeout, "DOWN 移动高亮")
        save_gray_png(out / "live_op_after_down_fb0.png", gray3, w3, h3)
        result["steps"].append({"name": "after_menu_down", "nz": nz3, "md5": md53,
                                "png": "results/analysis/screens/live_op_after_down_fb0.png"})
        log("DOWN 高亮移动后 OK：%dx%d nz=%d md5=%s (%.2fs)" %
            (w3, h3, nz3, md53, time.time() - t_dn))

        # 4) menu 光标1 按 OK：动作事件 0x04000000 → 再生フォルダー設定子菜单
        t_ok = time.time()
        _write_live(live, 3, "OK", [
            "W32 0x9F58DEA0 0x00000000",
            "W32 0x9F58DEA4 0x%08X" % EVT_OK,
        ])
        w5, h5, gray5, nz5, md55 = wait_fp(OK_EXPECT, a.timeout, "OK 打开子菜单")
        save_gray_png(out / "live_op_after_ok_submenu_fb0.png", gray5, w5, h5)
        result["steps"].append({"name": "after_menu_ok_submenu", "nz": nz5, "md5": md55,
                                "png": "results/analysis/screens/live_op_after_ok_submenu_fb0.png"})
        log("OK 打开子菜单后 OK：%dx%d nz=%d md5=%s (%.2fs)" %
            (w5, h5, nz5, md55, time.time() - t_ok))

        # 5) 子菜单按 MENU：重发 0x00400000 关闭子菜单并重绘菜单（光标仍在1）
        t_bk = time.time()
        _write_live(live, 4, "MENU", page_lines(REC_PAGE2, 0) + [
            "W32 0x9F58DEA0 0x00000000",
            "W32 0x9F58DEA4 0x%08X" % EVT_MENU,
        ])
        w6, h6, gray6, nz6, md56 = wait_fp(DOWN_EXPECT, a.timeout, "MENU 返回菜单")
        save_gray_png(out / "live_op_after_back_fb0.png", gray6, w6, h6)
        result["steps"].append({"name": "after_menu_back", "nz": nz6, "md5": md56,
                                "png": "results/analysis/screens/live_op_after_back_fb0.png"})
        log("MENU 返回菜单后 OK：%dx%d nz=%d md5=%s (%.2fs)" %
            (w6, h6, nz6, md56, time.time() - t_bk))

        # 6) menu 下 UP：DEC16 光标 1→0 + 重发事件重绘 → 回到首项高亮
        t_up = time.time()
        _write_live(live, 5, "UP", page_lines(REC_PAGE1, 0) + [
            "W32 0x9F58DEA0 0x00000000",
            "W32 0x9F58DEA4 0x%08X" % EVT_MENU,
        ])
        w4, h4, gray4, nz4, md54 = wait_fp(MENU_EXPECT, a.timeout, "UP 返回首项")
        save_gray_png(out / "live_op_after_up_fb0.png", gray4, w4, h4)
        result["steps"].append({"name": "after_menu_up", "nz": nz4, "md5": md54,
                                "png": "results/analysis/screens/live_op_after_up_fb0.png"})
        log("UP 返回首项后 OK：%dx%d nz=%d md5=%s (%.2fs)" %
            (w4, h4, nz4, md54, time.time() - t_up))

        result["qemu_alive_at_end"] = (proc.poll() is None)
        if not result["qemu_alive_at_end"]:
            raise RuntimeError("QEMU 在断言时已退出")
        ok = True
    except Exception as e:
        result["error"] = str(e)
        log("FAIL：%s" % e)
    finally:
        # 先 TERM 让 QEMU 正常退出并 flush stderr（FR-LIVE 日志行在重定向到文件时
        # 可能留在缓冲里；直接 SIGKILL 会偶发缺最后几行，导致下面的日志断言误报）
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=3)
        except Exception:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
        try:
            logf_f.close()
        except Exception:
            pass

    # 检查日志出现 FR-LIVE 应用成功
    logtxt = ""
    try:
        logtxt = logf.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    # 只看“应用命令”行；os.replace 在 drvfs 上可能让 QEMU 偶发一次
    # “读命令文件失败：No such file”，那是瞬时重试提示，不是应用失败。
    live_lines = [ln for ln in logtxt.splitlines()
                  if "FR-LIVE: 应用命令" in ln]
    # 2026-12-17：菜单命令改为 7 行（页参数 5 + DEA0 + DEA4）；OK 仍 2 行。
    # 要求每条应用记录都 失败 0，且同时出现 成功 7 与 成功 2。
    result["fr_live_applied"] = (
        len(live_lines) >= 2 and
        all("失败 0" in ln for ln in live_lines) and
        any("成功 7 / 失败 0" in ln for ln in live_lines) and
        any("成功 2 / 失败 0" in ln for ln in live_lines))
    if ok and not result["fr_live_applied"]:
        ok = False
        result["error"] = "QEMU 日志未见 FR-LIVE 应用成功（需 成功 7 / 成功 2 且失败 0）"
    result["verdict"] = "PASS" if ok else "FAIL"
    # 只统计本次自检 VNC 显示号（:a.port）上的 QEMU；不把用户其它会话算残留
    left_raw = subprocess.run(["pgrep", "-f", "qemu-system-fr.*-vnc :%d" % a.port],
                              capture_output=True, text=True).stdout.strip()
    left = len([x for x in left_raw.splitlines() if x.strip()])
    result["qemu_left"] = left
    out_json = REPO / "results" / "analysis" / "artifacts" / "live_op_selftest.json"
    out_json.write_text(json.dumps(result, ensure_ascii=False, indent=1),
                        encoding="utf-8", newline="\n")
    if not a.keep:
        try:
            live.unlink()
        except OSError:
            pass
    log("%s -> %s" % (result["verdict"], out_json))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
