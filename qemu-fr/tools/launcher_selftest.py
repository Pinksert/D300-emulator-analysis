#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""launcher_selftest.py —— start-d300.bat 一键启动脚本的端到端自检（Windows 侧运行）。

    python qemu-fr/tools/launcher_selftest.py

做的事（不碰默认显示号 :1 / 8765，改用显示号 7 → VNC 5907 / HTTP 8771）：
  1. 以 D300_NO_BROWSER=1 D300_UI_SECONDS=30 运行 `start-d300.bat 7`；
  2. 轮询 http://127.0.0.1:8771/status 等到 Web 控制台就绪；
  3. 校验 /status（op=true, 640x480, state=playlist, 11 个主键全部 available）、/frame 640*480*3；
  4. POST /op：MENU→menuroot1（相机菜单根屏）→ UP→menuroot0 → OK→menu0
     → DOWN→menu1 → OK→foldersel → BACK→playlist，
     每步校验 state/available 与画面指纹变化；未映射键 PAGEUP 必须 ok=False/mapped=False 且 state 不变；
  5. 等 bat 自行退出（viewer --seconds 到点 → cleanup 杀 QEMU），校验 rc=0、
     日志含 cleanup / STOPPED、WSL 内显示号 7 的 VNC 端口与 pid 文件均已消失；
  6. 结果写 results/analysis/artifacts/launcher_selftest.json。

只应在 Windows（cmd 可用、WSL 可用、Windows Python 3）下运行；WSL 内运行会直接退出 2。
"""

import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request

DISPLAY = 7
HTTP_PORT = 8764 + DISPLAY
BASE_URL = "http://127.0.0.1:%d" % HTTP_PORT
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT_JSON = os.path.join(ROOT, "results", "analysis", "artifacts", "launcher_selftest.json")
BAT = os.path.join(ROOT, "start-d300.bat")


def http_get(path, timeout=3.0):
    with urllib.request.urlopen(BASE_URL + path, timeout=timeout) as r:
        return r.read()


def http_post(path, body, timeout=5.0):
    req = urllib.request.Request(BASE_URL + path, data=str(body).encode("utf-8"),
                                 method="POST",
                                 headers={"Content-Type": "text/plain"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def status():
    return json.loads(http_get("/status").decode("utf-8"))


def frame_hash():
    return hashlib.sha256(http_get("/frame")).hexdigest()


def wsl_session(cmd, *args):
    """调用 ui_session.sh <cmd> <display> [args]（经 wsl.exe --cd）。"""
    argv = ["wsl.exe", "--cd", ROOT, "bash",
            "qemu-fr/tools/ui_session.sh", cmd, str(DISPLAY)] + [str(a) for a in args]
    r = subprocess.run(argv, capture_output=True, timeout=30)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def wait_until(pred, timeout, interval=0.25):
    end = time.time() + timeout
    while time.time() < end:
        try:
            v = pred()
        except Exception:
            v = False
        if v:
            return v
        time.sleep(interval)
    return None


def main():
    if os.name != "nt":
        print("launcher_selftest.py 需在 Windows Python 下运行（要调用 cmd/start-d300.bat）")
        return 2
    if not os.path.isfile(BAT):
        print("找不到 %s" % BAT)
        return 2

    checks = []
    logs = []

    def check(name, ok, detail=""):
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail)})
        logs.append(("PASS " if ok else "FAIL ") + name + (("  [" + str(detail) + "]") if detail else ""))
        print(logs[-1])
        return bool(ok)

    t0 = time.time()
    proc = None
    actual_dir = os.path.join(ROOT, "qemu-fr", "tests", "actual")
    try:
        os.makedirs(actual_dir, exist_ok=True)
    except OSError:
        pass
    log_path = os.path.join(actual_dir, "launcher_selftest.log")
    try:
        # 预检：本测试用的端口应空闲（若已有占用请先关掉）
        try:
            status()
            print("端口 %d 已有 Web 控制台在运行，请先关闭后再跑自检" % HTTP_PORT)
            return 2
        except Exception:
            pass

        env = dict(os.environ, D300_NO_BROWSER="1", D300_UI_SECONDS="30")
        with open(log_path, "wb") as outf:
            proc = subprocess.Popen(["cmd", "/c", "start-d300.bat", str(DISPLAY)],
                                    cwd=ROOT, env=env, stdout=outf,
                                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)

        st = wait_until(status, 25.0)
        check("Web 控制台就绪（/status）", st is not None,
              "%.2fs" % (time.time() - t0))
        if st is None:
            raise RuntimeError("viewer not ready")

        check("status.op=true", st.get("op") is True, st.get("op"))
        check("VNC 640x480 (QEMU)", st.get("vnc") == {"w": 640, "h": 480, "name": "QEMU"},
              st.get("vnc"))
        check("初始状态 playlist", st.get("state") == "playlist", st.get("state"))
        avail_main = ["BACK", "DELETE", "DOWN", "INFO", "LEFT", "MENU", "OK",
                      "PLAY", "RIGHT", "THUMB", "UP"]
        check("初始 11 主键全部可用", st.get("available") == avail_main, st.get("available"))

        frame = http_get("/frame")
        check("/frame 长度 640*480*3", len(frame) == 640 * 480 * 3, len(frame))
        h0 = hashlib.sha256(frame).hexdigest()

        r = http_post("/op", "MENU")
        check("MENU ok + state playlist->menuroot1（相机菜单）",
              r.get("ok") is True and r.get("state") == "menuroot1"
              and r.get("prev_state") == "playlist", r.get("state"))
        h1 = wait_until(lambda: (lambda h: h if h != h0 else None)(frame_hash()), 10.0, 0.3)
        check("MENU 后画面变化（相机菜单根屏）", bool(h1), h0[:8] + "->" + (h1 or "?")[:8])
        st = status()
        check("menuroot1 11 主键全部可用",
              st.get("available") == avail_main, st.get("available"))

        r = http_post("/op", "PAGEUP")
        check("未映射 PAGEUP 不伪造事件",
              r.get("ok") is False and r.get("mapped") is False
              and r.get("reason") == "unmapped" and r.get("state") == "menuroot1", r.get("reason"))

        r = http_post("/op", "UP")
        check("UP ok + state menuroot1->menuroot0",
              r.get("ok") is True and r.get("state") == "menuroot0", r.get("state"))
        h2 = wait_until(lambda: (lambda h: h if h != h1 else None)(frame_hash()), 10.0, 0.3)
        check("UP 后画面变化（再生メニュー高亮）", bool(h2), (h1 or "?")[:8] + "->" + (h2 or "?")[:8])

        r = http_post("/op", "OK")
        check("OK ok + state menuroot0->menu0",
              r.get("ok") is True and r.get("state") == "menu0", r.get("state"))
        h3 = wait_until(lambda: (lambda h: h if h != h2 else None)(frame_hash()), 10.0, 0.3)
        check("OK 后画面变化（再生メニュー列表）", bool(h3), (h2 or "?")[:8] + "->" + (h3 or "?")[:8])

        r = http_post("/op", "DOWN")
        check("DOWN ok + state menu0->menu1",
              r.get("ok") is True and r.get("state") == "menu1", r.get("state"))
        h4 = wait_until(lambda: (lambda h: h if h != h3 else None)(frame_hash()), 10.0, 0.3)
        check("DOWN 后画面变化", bool(h4), (h3 or "?")[:8] + "->" + (h4 or "?")[:8])

        r = http_post("/op", "OK")
        check("OK ok + state menu1->foldersel",
              r.get("ok") is True and r.get("state") == "foldersel", r.get("state"))
        h5 = wait_until(lambda: (lambda h: h if h != h4 else None)(frame_hash()), 10.0, 0.3)
        check("OK 后画面变化（再生フォルダー設定）", bool(h5), (h4 or "?")[:8] + "->" + (h5 or "?")[:8])

        r = http_post("/op", "BACK")
        check("BACK ok + state foldersel->playlist",
              r.get("ok") is True and r.get("state") == "playlist", r.get("state"))
        h6 = wait_until(lambda: (lambda h: h if h != h5 else None)(frame_hash()), 10.0, 0.3)
        check("BACK 后画面变化（回播放列表）", bool(h6), (h5 or "?")[:8] + "->" + (h6 or "?")[:8])

        rc = proc.wait(timeout=45)
        check("launcher 退出码 0", rc == 0, rc)
        text = open(log_path, "rb").read().decode("utf-8", "replace")
        check("日志含 [cleanup] / STOPPED",
              "[cleanup] Stopping QEMU session" in text
              and "STOPPED: display :%d" % DISPLAY in text)
        src, sout, serr = wsl_session("status")
        check("退出后 WSL 无残留 QEMU 会话（ui_session status 非 0）",
              src != 0 and "NOT_RUNNING" in sout, sout.strip())
    except Exception as e:                                # noqa: BLE001
        check("自检流程异常", False, repr(e))
    finally:
        if proc is not None and proc.poll() is None:
            try:
                wsl_session("stop")
            except Exception:
                pass
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                pass
        # 兜底清理本次显示号的会话（不影响其它显示号）
        try:
            wsl_session("stop")
        except Exception:
            pass

    elapsed = time.time() - t0
    ok_n = sum(1 for c in checks if c["ok"])
    total = len(checks)
    print("\n%d/%d PASS  elapsed=%.1fs" % (ok_n, total, elapsed))
    result = {
        "tool": "launcher_selftest.py",
        "bat": "start-d300.bat",
        "display": DISPLAY,
        "vnc_port": 5900 + DISPLAY,
        "http_port": HTTP_PORT,
        "elapsed_s": round(elapsed, 2),
        "passed": ok_n,
        "total": total,
        "all_ok": ok_n == total,
        "checks": checks,
    }
    try:
        os.makedirs(os.path.dirname(OUT_JSON), exist_ok=True)
        with open(OUT_JSON, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
            f.write("\n")
    except OSError as e:
        print("写结果失败：%s" % e)
    return 0 if ok_n == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
