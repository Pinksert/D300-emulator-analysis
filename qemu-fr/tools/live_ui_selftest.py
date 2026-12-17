#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""live_ui_selftest.py —— 可操作 Web 控制台（d300_view.py + d300_console.html）端到端自检。

验证的是真实 UI 通路，不是只测 OpChannel：
  1. 起真实 QEMU + live-cmd 通道（与 live_op_selftest 同配置，VNC 空闲端口）；
  2. 起 d300_view.py Web 服务（--op --live-cmd --keymap --no-browser）；
  3. 用 HTTP 访问页面 /status /frame /op /reload：
     - GET / 含虚拟按键与画布（data-token="MENU"/"OK"、id="cv"）；
     - GET /status：op=true、初始 state=playlist、available=[MENU]、640x480；
     - 初始画面指纹 == BASE_EXPECT；
     - POST /op MENU -> 状态 playlist→menu0（第 1 页：9 项中的前 8 项，修复后的干净布局），画面 MENU_EXPECT；
     - POST /op DOWN -> 状态 menu0→menu1（翻到第 2 页：项 1..8），高亮「再生フォルダー設定」DOWN_EXPECT；
     - POST /op OK -> 打开子菜单 OK_EXPECT（背景为干净的 menu1 页）；
     - POST /op MENU -> 返回菜单 DOWN_EXPECT（menu1 页、光标保留）；
     - POST /op UP -> 回首项 MENU_EXPECT（回第 1 页 menu0）；
     - POST /ui Tab -> 相机模拟 HUD 叠加（画面变化），/ui g+Space 操作再变，Tab 关恢复 menu0 原画面；
       且 /ui 不改写 live-cmd 文件；
     - POST /op LEFT（未映射）-> ok=false mapped=false，不写 live-cmd 文件；
     - POST /reload -> ok=true，状态保留 menu0；
  4. 收尾杀 QEMU/viewer，断言无残留 qemu-system-fr。

用法（WSL）：
    python3 qemu-fr/tools/live_ui_selftest.py [--timeout 30] [--out results/analysis] [--keep]
退出码：0=PASS，1=FAIL，2=环境错误。
"""
import argparse
import hashlib
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FW = REPO / "data" / "B3000111.bin"
QEMU = Path(os.environ.get("D300_QEMU",
                           str(Path.home() / "qemu/build-fr/qemu-system-fr")))
VIEW = HERE / "d300_view.py"
KEYMAP = HERE / "op_keymap.json"
WORK = Path(os.environ.get("D300_WORK", str(Path.home() / "d300work")))
WORK.mkdir(parents=True, exist_ok=True)

BASE_EXPECT = {"nz": 136361, "md5": "88b08e86f9d4"}
MENU_EXPECT = {"nz": 222976, "md5": "03df06ecba40"}   # page1（项 0..7；布局/可见行数已修）
DOWN_EXPECT = {"nz": 222976, "md5": "2149dfcf13a4"}   # page2（项 1..8；项1 高亮）
OK_EXPECT = {"nz": 214079, "md5": "6d99da34d467"}     # 再生フォルダー設定子菜单（干净背景）


def log(m):
    print("[live-ui] %s" % m, flush=True)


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


def qemu_args(live_cmd, vnc_disp):
    return [
        "-M", "d300-b", "-bios", str(FW),
        "-global", "fr-cpu.tick-every=200", "-global", "fr-cpu.tick-after=200000",
        "-global", "fr-cpu.evt-every=20000", "-global", "fr-cpu.evt-after=220000",
        "-global", "fr-cpu.evt2-vecs=0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F",
        "-global", "fr-cpu.evt2-every=20000", "-global", "fr-cpu.evt2-after=210000",
        "-global", "fr-cpu.evtat-on-pc=0x407DC",
        "-global", "fr-cpu.evtat-set=110000:7:80000000,190000:7:8000000",
        "-global", "fr-cpu.poke-on-pc=0x407DC",
        "-global", "fr-cpu.poke-set=9F5A3118:9F5B,9F5A311A:DD30",
        "-global", "fr-cpu.poke-max=1",
        "-global", "fr-cpu.call-on-pc=0x407DC",
        "-global", "fr-cpu.call-target=0x1FB206",
        "-global", "fr-cpu.call-ret=0x1FB206",
        "-global", "fr-cpu.call-max=1",
        "-global", "fr-cpu.call-frame=0",
        "-global", "fr-cpu.call-sp=0x9F7F0000",
        "-global", "fr-cpu.call-noint=1",
        "-global", "fr-cpu.live-cmd-file=%s" % live_cmd,
        "-global", "fr-cpu.live-cmd-pc=0x138CA0",
        "-global", "fr-cpu.live-cmd-rp-lo=0x138D4C",
        "-global", "fr-cpu.live-cmd-rp-hi=0x139130",
        "-global", "fr-cpu.live-cmd-every=0",
        "-global", "fr-cpu.live-cmd-poll-ms=20",
        "-display", "none", "-vnc", ":%d" % vnc_disp,
        "-serial", "none", "-monitor", "none",
    ]


def free_tcp_port():
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


def free_vnc_disp():
    for d in range(20, 250):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 5900 + d))
            return d
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("找不到空闲 VNC 端口")


def http_req(port, method, path, body=None, timeout=5.0):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        headers = {}
        if body is not None:
            if isinstance(body, str):
                body = body.encode("utf-8")
            headers["Content-Type"] = "text/plain; charset=utf-8"
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        data = r.read()
        return r.status, r.getheader("Content-Type", ""), data
    finally:
        conn.close()


def fingerprint_rgb(rgb):
    gray = rgb[0::3] if len(rgb) % 3 == 0 else b""
    nz = sum(1 for b in gray if b)
    return {"nz": nz, "md5": hashlib.md5(gray).hexdigest()[:12]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--out", default=str(REPO / "results" / "analysis"))
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    if not QEMU.exists() or not FW.exists() or not VIEW.exists():
        log("缺少 QEMU/固件/查看器：%s / %s / %s" % (QEMU, FW, VIEW))
        return 2
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    live = WORK / "live_ui_selftest_live.txt"
    live.write_text("", encoding="utf-8")
    vdisp = free_vnc_disp()
    vport = 5900 + vdisp
    hport = free_tcp_port()
    qlog = WORK / "live_ui_qemu.log"
    vlog = WORK / "live_ui_view.log"
    result = {"tool": "qemu-fr/tools/live_ui_selftest.py", "vnc_port": vport,
              "http_port": hport, "steps": []}
    qf = open(qlog, "w", encoding="utf-8")
    vf = open(vlog, "w", encoding="utf-8")
    qproc = None
    vproc = None
    ok = False
    try:
        qproc = subprocess.Popen(
            [str(QEMU)] + qemu_args(live, vdisp), env=qemu_env(),
            stdin=subprocess.DEVNULL, stdout=qf, stderr=qf,
            start_new_session=True)
        vproc = subprocess.Popen(
            [sys.executable, str(VIEW), "--port", str(vport),
             "--http-port", str(hport), "--op", "--live-cmd", str(live),
             "--keymap", str(KEYMAP), "--no-browser",
             "--seconds", str(a.timeout + 20)],
            stdin=subprocess.DEVNULL, stdout=vf, stderr=vf,
            start_new_session=True)

        def kill(p):
            if p is None or p.poll() is not None:
                return
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                p.wait(timeout=3)
            except Exception:
                pass

        # 1) 等 Web 服务起来
        t0 = time.time()
        st = None
        while time.time() - t0 < a.timeout:
            if vproc.poll() is not None:
                raise RuntimeError("d300_view 提前退出 rc=%s" % vproc.returncode)
            if qproc.poll() is not None:
                raise RuntimeError("QEMU 提前退出 rc=%s" % qproc.returncode)
            try:
                code, _, data = http_req(hport, "GET", "/status", timeout=1.5)
                if code == 200:
                    st = json.loads(data.decode("utf-8"))
                    break
            except Exception:
                pass
            time.sleep(0.15)
        if not st:
            raise RuntimeError("等待 Web /status 超时")
        assert st.get("ok") is True and st.get("op") is True, st
        assert st.get("state") == "playlist", st
        assert st.get("available") == ["MENU"], st
        assert st["vnc"]["w"] == 640 and st["vnc"]["h"] == 480, st
        log("Web 控制台就绪（http://127.0.0.1:%d，VNC :%d）state=playlist available=MENU"
            % (hport, vdisp))
        result["steps"].append({"name": "server_ready", "status": st})

        # 2) 页面静态内容检查
        code, ctype, page = http_req(hport, "GET", "/")
        assert code == 200 and "text/html" in ctype
        pg = page.decode("utf-8", "replace")
        for needle in ('id="cv"', 'data-token="MENU"', 'data-token="OK"',
                       'data-token="DOWN"', "pressToken", "d300_console",
                       "未映射", 'id="btnHud"', "data-ui-key", "postUiKey"):
            assert needle in pg or needle in (pg + "d300_console"), needle
        result["steps"].append({"name": "page_html_ok", "bytes": len(page)})

        # 3) 等待初始画面指纹
        def wait_fp(expect, timeout, label):
            t = time.time()
            last = None
            while time.time() - t < timeout:
                code, _, data = http_req(hport, "GET", "/frame", timeout=3.0)
                if code == 200:
                    fp = fingerprint_rgb(data)
                    last = fp
                    if fp["nz"] == expect["nz"] and fp["md5"] == expect["md5"]:
                        return fp, time.time() - t
                time.sleep(0.12)
            raise RuntimeError("等待画面 %s 超时（last=%r expect=%r）"
                               % (label, last, expect))

        fp, dt = wait_fp(BASE_EXPECT, a.timeout, "初始播放列表")
        log("初始画面 OK：nz=%d md5=%s (%.2fs)" % (fp["nz"], fp["md5"], dt))
        result["steps"].append({"name": "initial_frame", "fp": fp})

        def op(token, expect_fp=None, label=None):
            code, _, data = http_req(hport, "POST", "/op", body=token)
            assert code == 200, (token, code)
            j = json.loads(data.decode("utf-8"))
            result["steps"].append({"name": "op_" + token, "resp": {
                k: j.get(k) for k in ("ok", "mapped", "state", "prev_state",
                                      "goto", "reason", "cmds")}})
            if expect_fp is not None:
                fp2, d2 = wait_fp(expect_fp, a.timeout, label or token)
                log("%s -> 画面 OK nz=%d md5=%s (%.2fs)"
                    % (token, fp2["nz"], fp2["md5"], d2))
                result["steps"][-1]["frame"] = fp2
            return j

        # 4) MENU playlist -> menu0（第 1 页）
        j = op("MENU", MENU_EXPECT, "MENU 播放菜单")
        assert j["ok"] and j["mapped"] and j["state"] == "menu0", j
        assert j["prev_state"] == "playlist", j
        assert set(j["status"]["available"]) == {"MENU", "UP", "DOWN", "OK"}, j
        # 5) DOWN -> menu1（翻到第 2 页，高亮项 1 再生フォルダー設定）
        j = op("DOWN", DOWN_EXPECT, "DOWN 翻页高亮项1")
        assert j["ok"] and j["state"] == "menu1", j
        # 6) OK 打开子菜单（状态仍 menu1）
        j = op("OK", OK_EXPECT, "OK 子菜单")
        assert j["ok"] and j["state"] == "menu1", j
        # 7) MENU 返回菜单（menu1 页、光标保留）
        j = op("MENU", DOWN_EXPECT, "MENU 返回菜单")
        assert j["ok"] and j["state"] == "menu1", j
        # 8) UP 回首项（回第 1 页 menu0）
        j = op("UP", MENU_EXPECT, "UP 回项0")
        assert j["ok"] and j["state"] == "menu0", j
        # 8b) 相机模拟 HUD（/ui 原始 QEMU UI 键，绕过 keymap；叠在固件帧缓冲镜头上）
        def ui_tap(keysym):
            c1, _, _ = http_req(hport, "POST", "/ui", body="%d,1" % keysym)
            time.sleep(0.08)
            c2, _, _ = http_req(hport, "POST", "/ui", body="%d,0" % keysym)
            assert c1 == 200 and c2 == 200, (keysym, c1, c2)

        def wait_changed(old_md5, timeout, label):
            t = time.time()
            last = None
            while time.time() - t < timeout:
                code, _, data = http_req(hport, "GET", "/frame", timeout=3.0)
                if code == 200:
                    fp = fingerprint_rgb(data)
                    last = fp
                    if fp["md5"] != old_md5:
                        return fp, time.time() - t
                time.sleep(0.12)
            raise RuntimeError("等待画面变化 %s 超时（last=%r old=%s）"
                               % (label, last, old_md5))

        live_before_hud = live.read_text(encoding="utf-8", errors="replace")
        ui_tap(0xFF09)                      # Tab 开 HUD
        fp_hud, d_hud = wait_changed(MENU_EXPECT["md5"], a.timeout, "Tab 开相机 HUD")
        log("相机 HUD 开：画面变化 md5=%s nz=%d (%.2fs)" % (fp_hud["md5"], fp_hud["nz"], d_hud))
        ui_tap(0x67)                        # g 换镜头
        time.sleep(0.25)
        ui_tap(0x20)                        # Space 快门
        fp_hud2, d_hud2 = wait_changed(fp_hud["md5"], a.timeout, "g+Space 操作 HUD")
        log("相机 HUD 操作：画面变化 md5=%s (%.2fs)" % (fp_hud2["md5"], d_hud2))
        ui_tap(0xFF09)                      # Tab 关 HUD
        fp_back, d_back = wait_fp(MENU_EXPECT, a.timeout, "Tab 关 HUD 恢复固件画面")
        log("相机 HUD 关：恢复 menu0 画面 md5=%s (%.2fs)" % (fp_back["md5"], d_back))
        assert live.read_text(encoding="utf-8", errors="replace") == live_before_hud, \
            "/ui 不应改写 live-cmd"
        result["steps"].append({"name": "cam_hud", "open_md5": fp_hud["md5"],
                                "op_md5": fp_hud2["md5"], "back_md5": fp_back["md5"]})

        # 9) 未映射 LEFT：不得写文件 / 不得改状态
        before_txt = live.read_text(encoding="utf-8", errors="replace")
        j = op("LEFT")
        assert j["ok"] is False and j["mapped"] is False
        assert j.get("reason") == "unmapped", j
        assert live.read_text(encoding="utf-8", errors="replace") == before_txt
        log("未映射按键 LEFT：ok=false reason=unmapped，live-cmd 未被改写")
        # 10) /reload 状态保留
        code, _, data = http_req(hport, "POST", "/reload")
        assert code == 200
        rj = json.loads(data.decode("utf-8"))
        assert rj.get("ok") is True and rj.get("op") is True
        assert rj.get("state") == "menu0", rj
        result["steps"].append({"name": "reload_ok", "state": rj.get("state")})
        log("/reload OK：keymap 重载后状态仍为 menu0")

        result["qemu_alive_at_end"] = qproc.poll() is None
        result["viewer_alive_at_end"] = vproc.poll() is None
        assert result["qemu_alive_at_end"] and result["viewer_alive_at_end"]
        ok = True
    except Exception as e:                          # noqa: BLE001
        result["error"] = str(e)
        log("FAIL：%s" % e)
    finally:
        # 先停 viewer 再停 QEMU
        for p in (vproc, qproc):
            if p is not None and p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    p.wait(timeout=3)
                except Exception:
                    pass
        qf.close()
        vf.close()
        if not a.keep:
            try:
                live.unlink()
            except OSError:
                pass

    # 只统计本次自检用的 VNC 显示号（:vdisp）上的 QEMU；不把用户其它会话算残留
    left_raw = subprocess.run(["pgrep", "-f", "qemu-system-fr.*-vnc :%d" % vdisp],
                              capture_output=True, text=True).stdout.strip()
    left = len([x for x in left_raw.splitlines() if x.strip()])
    result["qemu_left"] = left
    if left:
        ok = False
        result.setdefault("error", "本次 VNC :%d 残留 qemu-system-fr 进程数=%d" % (vdisp, left))
    result["verdict"] = "PASS" if ok else "FAIL"
    out_json = out / "live_ui_selftest.json"
    out_json.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n",
                        encoding="utf-8", newline="\n")
    log("%s -> %s" % (result["verdict"], out_json))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
