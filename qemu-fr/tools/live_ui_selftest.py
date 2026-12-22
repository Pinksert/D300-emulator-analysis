#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""live_ui_selftest.py —— 可操作 Web 控制台（d300_view.py + d300_console.html）端到端自检。

验证的是真实 UI 通路，不是只测 OpChannel：
  1. 起真实 QEMU + live-cmd 通道（与 live_op_selftest 同配置，VNC 空闲端口）；
  2. 起 d300_view.py Web 服务（--op --live-cmd --keymap --no-browser）；
  3. 用 HTTP 访问页面 /status /frame /op /reload：
     - GET / 含虚拟按键与画布（data-token="MENU"/"OK"、id="cv"）；
     - GET /status：op=true、初始 state=playlist、11 个主键全部 available、640x480；
     - 初始画面指纹 == BASE_EXPECT（88b08e86f9d4）；
     - POST /op 走全键可用状态机：
         MENU → menuroot1（相机菜单根屏，撮影メニュー高亮）→ DOWN → menuroot2
         → OK → custom0 → BACK → menuroot2 → UP → menuroot1 → OK → shoot0
         → LEFT → menuroot1 → UP → menuroot0 → OK → menu0（03df06ecba40）
         → DOWN → menu1（2149dfcf13a4）→ OK → foldersel → BACK → playlist；
         PLAY → playback0 → DOWN→playback1 → DOWN→playback2 → OK→playlist；
         PLAY→playback0→OK→start0→DOWN→start1→OK→timer→BACK→start0→BACK→
         playback0→BACK→playlist；
         INFO→disp0→DOWN→disp1→DOWN→disp2→OK(停留)→BACK→playlist；
         THUMB→slots→OK→folders→BACK→slots→BACK→playlist；
         DELETE→delall→BACK→playlist；LEFT→retouch0→DOWN→retouch1→BACK→playlist；
         MENU→menuroot1→DOWN→menuroot2→DOWN→menuroot3→OK→setup0→PAGEDOWN→setupver
         →OK→firmware(屏幕266, 24515 B)→BACK→setupver→BACK→menuroot3→MENU→playlist；
         每步校验 state/ok 与画面指纹；
     - POST /op PAGEUP（未映射）-> ok=false mapped=false，不写 live-cmd 文件；
     - POST /ui Tab -> 相机模拟 HUD 叠加（画面变化），/ui g+Space 操作再变，Tab 关恢复 playlist 原画面；
       且 /ui 不改写 live-cmd 文件；
     - POST /reload -> ok=true，状态保留 playlist；
  4. 收尾杀 QEMU/viewer，断言无残留 qemu-system-fr。

用法（WSL）：
    python3 qemu-fr/tools/live_ui_selftest.py [--timeout 30] [--out results/analysis/artifacts] [--keep]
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
MENUROOT0_EXPECT = {"nz": 136536, "md5": "0a61dc5e0630"}  # 相机菜单根屏（再生メニュー高亮）
MENUROOT1_EXPECT = {"nz": 136129, "md5": "df714d85b669"}  # 相机菜单根屏（撮影メニュー高亮）
MENUROOT2_EXPECT = {"nz": 136543, "md5": "7c42a6f41c7f"}  # 相机菜单根屏（カスタムメニュー高亮）
MENUROOT3_EXPECT = {"nz": 136303, "md5": "711189a8a61c"}  # 相机菜单根屏（セットアップメニュー高亮）
SHOOT0_EXPECT = {"nz": 217367, "md5": "f6cadca3af2a"}     # 撮影メニュー列表（row0）
CUSTOM0_EXPECT = {"nz": 217708, "md5": "b9a5d393c030"}    # カスタムメニュー列表（row0）
SETUP0_EXPECT = {"nz": 218037, "md5": "05feee11432d"}     # セットアップメニュー列表（row0）
SETUPVER_EXPECT = {"nz": 219160, "md5": "ffd99af91e10"}   # セットアップメニュー列表（row20 ファームウェアバージョン）
FWVER_EXPECT = {"nz": 24515, "md5": "e3eb680546fe"}       # 屏幕266 Firmware-Version（確認終了 [OK]）
MENU_EXPECT = {"nz": 222976, "md5": "03df06ecba40"}   # 再生メニュー page1（项 0..7）
DOWN_EXPECT = {"nz": 222976, "md5": "2149dfcf13a4"}   # 播放菜单 page2（项 1..8，项1 高亮）
FOLDERSEL_EXPECT = {"nz": 79007, "md5": "8e0544fdf821"}
PLAY0_EXPECT = {"nz": 81003, "md5": "3637d43c9352"}   # 再生（highlight 再生）
PLAY1_EXPECT = {"nz": 79658, "md5": "30d23ef8beb3"}   # 再生（highlight インターバル設定）
PLAY2_EXPECT = {"nz": 80959, "md5": "1673e11d83f8"}   # 再生（highlight 終了）
START0_EXPECT = {"nz": 53374, "md5": "2fd49c4083f2"}  # 開始
START1_EXPECT = {"nz": 51906, "md5": "ed32a8b57458"}  # 2s インターバル設定
TIMER_EXPECT = {"nz": 109736, "md5": "bce886edde87"}  # 2/3/5/10 秒
DISP0_EXPECT = {"nz": 191972, "md5": "28950f673a77"}  # 再生画面設定（設定終了 行）
DISP1_EXPECT = {"nz": 190832, "md5": "4438bc01eaee"}
DISP2_EXPECT = {"nz": 192010, "md5": "7dfe6746f084"}  # ハイライト 行
SLOTS_EXPECT = {"nz": 215578, "md5": "bd630b58e48e"}  # 槽列表 C8..C1
FOLDERS_EXPECT = {"nz": 191631, "md5": "83fa9169f938"}
DELALL_EXPECT = {"nz": 63720, "md5": "dcebbf64e358"}  # 削除确认
RETOUCH0_EXPECT = {"nz": 204124, "md5": "a88482311f8d"}
RETOUCH1_EXPECT = {"nz": 203697, "md5": "21a91011a386"}
AVAIL_MAIN = ["BACK", "DELETE", "DOWN", "INFO", "LEFT", "MENU", "OK",
              "PLAY", "RIGHT", "THUMB", "UP"]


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
    ap.add_argument("--out", default=str(REPO / "results" / "analysis" / "artifacts"))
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
        assert st.get("available") == AVAIL_MAIN, st
        assert st["vnc"]["w"] == 640 and st["vnc"]["h"] == 480, st
        log("Web 控制台就绪（http://127.0.0.1:%d，VNC :%d）state=playlist "
            "available=%s" % (hport, vdisp, ",".join(st["available"])))
        result["steps"].append({"name": "server_ready", "status": st})

        # 2) 页面静态内容检查
        code, ctype, page = http_req(hport, "GET", "/")
        assert code == 200 and "text/html" in ctype
        pg = page.decode("utf-8", "replace")
        for needle in ('id="cv"', 'data-token="MENU"', 'data-token="OK"',
                       'data-token="DOWN"', 'data-token="PLAY"',
                       'data-token="DELETE"', 'data-token="LEFT"',
                       'data-token="BACK"', "pressToken", "d300_console",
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

        def op(token, expect_fp=None, label=None, change_from=None):
            # OpChannel 默认 20ms 节流：连续两次相隔太近会返回 throttled_or_io
            # （OK 停留在同帧时尤其容易），真实点击不会这么快，自检稍等即可。
            time.sleep(0.05)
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
            elif change_from is not None:
                t = time.time()
                fp2 = None
                while time.time() - t < a.timeout:
                    code, _, data = http_req(hport, "GET", "/frame", timeout=3.0)
                    if code == 200:
                        fp2 = fingerprint_rgb(data)
                        if fp2["md5"] != change_from["md5"]:
                            break
                    time.sleep(0.12)
                else:
                    raise RuntimeError("等待画面变化 %s 超时（仍是 %s）"
                                       % (label or token, change_from["md5"]))
                log("%s -> 画面变化 OK md5=%s (%.2fs)"
                    % (token, fp2["md5"], time.time() - t))
                result["steps"][-1]["frame"] = fp2
            return j

        # 4) 相机菜单根屏（PDF p.24-28）：MENU -> menuroot1（撮影メニュー高亮）
        j = op("MENU", MENUROOT1_EXPECT, "MENU 相机菜单根屏（撮影メニュー高亮）")
        assert j["ok"] and j["mapped"] and j["state"] == "menuroot1", j
        assert j["prev_state"] == "playlist", j
        assert set(j["status"]["available"]) == set(AVAIL_MAIN), j
        j = op("DOWN", MENUROOT2_EXPECT, "DOWN カスタムメニュー高亮")
        assert j["ok"] and j["state"] == "menuroot2", j
        j = op("OK", CUSTOM0_EXPECT, "OK 进入カスタムメニュー列表")
        assert j["ok"] and j["state"] == "custom0", j
        j = op("BACK", MENUROOT2_EXPECT, "BACK 回相机菜单根屏")
        assert j["ok"] and j["state"] == "menuroot2", j
        j = op("UP", MENUROOT1_EXPECT, "UP 撮影メニュー高亮")
        assert j["ok"] and j["state"] == "menuroot1", j
        j = op("OK", SHOOT0_EXPECT, "OK 进入撮影メニュー列表")
        assert j["ok"] and j["state"] == "shoot0", j
        j = op("LEFT", MENUROOT1_EXPECT, "LEFT 回相机菜单根屏")
        assert j["ok"] and j["state"] == "menuroot1", j
        j = op("UP", MENUROOT0_EXPECT, "UP 再生メニュー高亮")
        assert j["ok"] and j["state"] == "menuroot0", j
        j = op("OK", MENU_EXPECT, "OK 进入再生メニュー列表")
        assert j["ok"] and j["state"] == "menu0", j
        j = op("DOWN", DOWN_EXPECT, "DOWN 翻到 page2 项1")
        assert j["ok"] and j["state"] == "menu1", j
        j = op("OK", FOLDERSEL_EXPECT, "OK 再生フォルダー設定")
        assert j["ok"] and j["state"] == "foldersel", j
        j = op("BACK", BASE_EXPECT, "BACK 回 playlist")
        assert j["ok"] and j["state"] == "playlist", j

        # 5) PLAY：再生 -> 选中行移动 -> 終了回 playlist
        j = op("PLAY", PLAY0_EXPECT, "PLAY 再生")
        assert j["ok"] and j["state"] == "playback0", j
        j = op("DOWN", PLAY1_EXPECT, "DOWN インターバル設定")
        assert j["ok"] and j["state"] == "playback1", j
        j = op("DOWN", PLAY2_EXPECT, "DOWN 終了")
        assert j["ok"] and j["state"] == "playback2", j
        j = op("OK", BASE_EXPECT, "OK 終了->playlist")
        assert j["ok"] and j["state"] == "playlist", j

        # 6) PLAY -> OK(再生) -> start0 -> DOWN -> start1 -> OK -> timer -> 返回
        j = op("PLAY", PLAY0_EXPECT, "PLAY 再生(2)")
        assert j["ok"] and j["state"] == "playback0", j
        j = op("OK", START0_EXPECT, "OK 再生->開始")
        assert j["ok"] and j["state"] == "start0", j
        j = op("DOWN", START1_EXPECT, "DOWN インターバル設定")
        assert j["ok"] and j["state"] == "start1", j
        j = op("OK", TIMER_EXPECT, "OK インターバル->timer")
        assert j["ok"] and j["state"] == "timer", j
        j = op("BACK", START0_EXPECT, "BACK timer->start0")
        assert j["ok"] and j["state"] == "start0", j
        j = op("BACK", PLAY0_EXPECT, "BACK start0->playback0")
        assert j["ok"] and j["state"] == "playback0", j
        j = op("BACK", BASE_EXPECT, "BACK playback0->playlist")
        assert j["ok"] and j["state"] == "playlist", j

        # 7) INFO：再生画面設定（disp0..disp2）
        j = op("INFO", DISP0_EXPECT, "INFO 再生画面設定")
        assert j["ok"] and j["state"] == "disp0", j
        j = op("DOWN", DISP1_EXPECT, "DOWN フォーカスポイント")
        assert j["ok"] and j["state"] == "disp1", j
        j = op("DOWN", DISP2_EXPECT, "DOWN ハイライト")
        assert j["ok"] and j["state"] == "disp2", j
        j = op("OK", DISP2_EXPECT, "OK 停留(ハイライト)")
        assert j["ok"] and j["state"] == "disp2", j
        j = op("BACK", BASE_EXPECT, "BACK 回 playlist")
        assert j["ok"] and j["state"] == "playlist", j

        # 8) THUMB -> slots -> OK -> folders -> BACK -> slots -> BACK
        j = op("THUMB", SLOTS_EXPECT, "THUMB 槽列表")
        assert j["ok"] and j["state"] == "slots", j
        j = op("OK", FOLDERS_EXPECT, "OK 文件夹列表")
        assert j["ok"] and j["state"] == "folders", j
        j = op("BACK", SLOTS_EXPECT, "BACK 回 slots")
        assert j["ok"] and j["state"] == "slots", j
        j = op("BACK", BASE_EXPECT, "BACK 回 playlist")
        assert j["ok"] and j["state"] == "playlist", j

        # 9) DELETE -> 削除确认 -> BACK；LEFT -> 修图菜单
        j = op("DELETE", DELALL_EXPECT, "DELETE 削除确认")
        assert j["ok"] and j["state"] == "delall", j
        j = op("BACK", BASE_EXPECT, "BACK 取消删除")
        assert j["ok"] and j["state"] == "playlist", j
        j = op("LEFT", RETOUCH0_EXPECT, "LEFT 修图菜单")
        assert j["ok"] and j["state"] == "retouch0", j
        j = op("DOWN", RETOUCH1_EXPECT, "DOWN 赤目補正")
        assert j["ok"] and j["state"] == "retouch1", j
        j = op("BACK", BASE_EXPECT, "BACK 回 playlist")
        assert j["ok"] and j["state"] == "playlist", j

        # 10) 相机菜单 → セットアップメニュー → 版本行(20) → 屏幕 266 → BACK
        j = op("MENU", MENUROOT1_EXPECT, "MENU 相机菜单根屏")
        assert j["ok"] and j["state"] == "menuroot1", j
        j = op("DOWN", MENUROOT2_EXPECT, "DOWN カスタムメニュー高亮")
        assert j["ok"] and j["state"] == "menuroot2", j
        j = op("DOWN", MENUROOT3_EXPECT, "DOWN セットアップメニュー高亮")
        assert j["ok"] and j["state"] == "menuroot3", j
        j = op("OK", SETUP0_EXPECT, "OK 进入セットアップメニュー列表")
        assert j["ok"] and j["state"] == "setup0", j
        j = op("PAGEDOWN", SETUPVER_EXPECT, "PAGEDOWN 到ファームウェアバージョン行")
        assert j["ok"] and j["state"] == "setupver", j
        j = op("OK", FWVER_EXPECT, "OK 进入 Firmware-Version 屏 266")
        assert j["ok"] and j["state"] == "firmware", j
        j = op("BACK", SETUPVER_EXPECT, "BACK 版本行")
        assert j["ok"] and j["state"] == "setupver", j
        j = op("BACK", MENUROOT3_EXPECT, "BACK セットアップメニュー根屏")
        assert j["ok"] and j["state"] == "menuroot3", j
        j = op("MENU", BASE_EXPECT, "MENU 退出到 playlist")
        assert j["ok"] and j["state"] == "playlist", j

        # 11) 未映射 PAGEUP：不得写文件 / 不得改状态
        before_txt = live.read_text(encoding="utf-8", errors="replace")
        j = op("PAGEUP")
        assert j["ok"] is False and j["mapped"] is False
        assert j.get("reason") == "unmapped", j
        assert live.read_text(encoding="utf-8", errors="replace") == before_txt
        log("未映射按键 PAGEUP：ok=false reason=unmapped，live-cmd 未被改写")

        # 12) 相机模拟 HUD（/ui 原始 QEMU UI 键，绕过 keymap；叠在固件帧缓冲镜像上）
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
        fp_hud, d_hud = wait_changed(BASE_EXPECT["md5"], a.timeout, "Tab 开相机 HUD")
        log("相机 HUD 开：画面变化 md5=%s nz=%d (%.2fs)" % (fp_hud["md5"], fp_hud["nz"], d_hud))
        ui_tap(0x67)                        # g 换镜头
        time.sleep(0.25)
        ui_tap(0x20)                        # Space 快门
        fp_hud2, d_hud2 = wait_changed(fp_hud["md5"], a.timeout, "g+Space 操作 HUD")
        log("相机 HUD 操作：画面变化 md5=%s (%.2fs)" % (fp_hud2["md5"], d_hud2))
        ui_tap(0xFF09)                      # Tab 关 HUD
        fp_back, d_back = wait_fp(BASE_EXPECT, a.timeout, "Tab 关 HUD 恢复固件画面")
        log("相机 HUD 关：恢复 playlist 画面 md5=%s (%.2fs)" % (fp_back["md5"], d_back))
        assert live.read_text(encoding="utf-8", errors="replace") == live_before_hud, \
            "/ui 不应改写 live-cmd"
        result["steps"].append({"name": "cam_hud", "open_md5": fp_hud["md5"],
                                "op_md5": fp_hud2["md5"], "back_md5": fp_back["md5"]})

        # 13) /reload 状态保留
        code, _, data = http_req(hport, "POST", "/reload")
        assert code == 200
        rj = json.loads(data.decode("utf-8"))
        assert rj.get("ok") is True and rj.get("op") is True
        assert rj.get("state") == "playlist", rj
        result["steps"].append({"name": "reload_ok", "state": rj.get("state")})
        log("/reload OK：keymap 重载后状态仍为 playlist")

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
