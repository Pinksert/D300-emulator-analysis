#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""d300_view.py —— D300 模拟器画面查看器（自带极简 RFB/VNC 客户端）。

    # 1) 先起模拟器（WSL 里）
    bash tools/run-ui.sh

    # 2) 看画面（Windows 侧，默认开浏览器）
    python qemu-fr/tools/d300_view.py
    python qemu-fr/tools/d300_view.py --grab shot.png    # 只抓一张，不开窗口

## 为什么需要这个

这版 QEMU 只编了 `-display none` / `dbus` 两个后端（`-display help` 可见），
**没有 gtk / sdl**，所以 `qemu-system-fr` 默认开不出窗口。但 `CONFIG_VNC=y`
是有的 —— VNC 不是 `-display` 的后端，而是独立的 `-vnc` 选项，所以 help 里
看不到它。

Windows 上没有内置 VNC 客户端。这个脚本就是最小替代：RFB 3.8 + Raw 编码 +
无认证（QEMU 默认），640x480 一帧 1.2MB。

显示端有两条路：

  * `--web`（默认）：起一个本地 HTTP 服务 + 浏览器页面。**零 GUI 依赖**，
    键盘直接可用。之所以默认走这条 —— Windows 上常见的 Python 发行版
    （包括本机 WorkBuddy 自带的那个）**没有 tkinter**，Tk 方案会直接
    `ModuleNotFoundError`。
  * `--tk`：Tk 窗口，需要 tkinter。

按键转发成 X keysym，QEMU 再转 PS/2 扫描码 —— 和 d300_ui.c 的键盘处理是
同一套。方向键、Enter、Esc、PgUp/PgDn 都能用。

依赖：Pillow（`pip install pillow`）。
"""

import argparse
import http.server
import socket
import struct
import sys
import threading
import time
import webbrowser

try:
    from PIL import Image
except ImportError:
    raise SystemExit("缺 Pillow：pip install pillow")


# ---------------------------------------------------------------- RFB 客户端
class Vnc:
    """只实现本场景需要的那一小撮：3.8 握手、None 认证、Raw 编码、键盘。"""

    def __init__(self, host, port, timeout=10.0):
        self.sock = socket.create_connection((host, port), timeout)
        self.sock.settimeout(timeout)
        self.bpp = 4
        self.w = self.h = 0
        self.name = ""
        self._handshake()

    def _recv(self, n):
        """必须收满 —— 短读会让后续消息全部错位。"""
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("连接被对端关闭")
            buf += chunk
        return buf

    def _handshake(self):
        ver = self._recv(12)
        if not ver.startswith(b"RFB "):
            raise RuntimeError("对端不是 RFB 服务：%r" % ver)

        self.sock.sendall(b"RFB 003.008\n")
        n = self._recv(1)[0]
        if n == 0:
            ln = struct.unpack(">I", self._recv(4))[0]
            raise RuntimeError("服务器拒绝：%s" % self._recv(ln).decode("latin-1"))
        types = self._recv(n)
        if 1 not in types:
            raise RuntimeError("只支持 None 认证，服务器给的是 %r" % list(types))
        self.sock.sendall(b"\x01")

        res = struct.unpack(">I", self._recv(4))[0]
        if res != 0:
            raise RuntimeError("认证失败（SecurityResult=%d）" % res)

        self.sock.sendall(b"\x01")           # ClientInit: shared
        self.w, self.h = struct.unpack(">HH", self._recv(4))
        self._recv(16)                        # 服务器像素格式；我们用自己请求的
        ln = struct.unpack(">I", self._recv(4))[0]
        self.name = self._recv(ln).decode("latin-1", "replace")

        self._set_pixel_format()
        self._set_encodings()

    def _set_pixel_format(self):
        # 32bpp / depth24 / 小端 / true-colour，r=0 g=8 b=16
        # → 32 位值 0x00BBGGRR 小端存成 R,G,B,X，正好是 PIL 的 "RGBX"。
        # （按 r=16 请求再用 "BGRX" 解，Pillow 13 会 unrecognized image mode。）
        pf = struct.pack(">BBBBHHHBBBxxx", 32, 24, 0, 1, 255, 255, 255, 0, 8, 16)
        self.sock.sendall(b"\x00\x00\x00\x00" + pf)

    def _set_encodings(self):
        self.sock.sendall(struct.pack(">BxH", 2, 1) + struct.pack(">i", 0))  # Raw=0

    def request(self, incremental=0, x=0, y=0, w=None, h=None):
        w = self.w if w is None else w
        h = self.h if h is None else h
        self.sock.sendall(struct.pack(">BBHHHH", 3, incremental, x, y, w, h))

    def _drain(self):
        """吃掉非 FramebufferUpdate 的消息，否则流会错位。"""
        while True:
            t = self._recv(1)[0]
            if t == 0:
                return
            if t == 1:                        # SetColourMapEntries
                self._recv(3)
                n = struct.unpack(">H", self._recv(2))[0]
                self._recv(6 * n)
            elif t == 2:                      # Bell
                pass
            elif t == 3:                      # ServerCutText
                self._recv(3)
                ln = struct.unpack(">I", self._recv(4))[0]
                self._recv(ln)
            else:
                raise RuntimeError("未知服务器消息 %d" % t)

    def update(self):
        """等一帧，返回 [(x, y, w, h, bytes)]。"""
        self._drain()
        self._recv(1)                         # padding
        n = struct.unpack(">H", self._recv(2))[0]
        rects = []
        for _ in range(n):
            x, y, w, h, enc = struct.unpack(">HHHHi", self._recv(12))
            if enc != 0:
                raise RuntimeError("不支持的编码 %d（只实现了 Raw）" % enc)
            rects.append((x, y, w, h, self._recv(w * h * self.bpp)))
        return rects

    def key(self, keysym, down):
        self.sock.sendall(struct.pack(">BBHI", 4, 1 if down else 0, 0, keysym))

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------- 帧缓冲拼装
def new_image(vnc):
    return Image.new("RGB", (vnc.w, vnc.h), (0, 0, 0))


def blit(img, rects):
    for x, y, w, h, data in rects:
        try:
            part = Image.frombytes("RGBX", (w, h), data).convert("RGB")
        except ValueError:
            part = Image.frombytes("RGBA", (w, h), data).convert("RGB")
        img.paste(part, (x, y))


# --------------------------------------------------------------------- 抓图
def grab(host, port, path, settle=1.0):
    """只抓一张存 PNG —— 无窗口环境下验证 VNC 通路。"""
    vnc = Vnc(host, port)
    print("已连上 %s:%d  屏幕 %dx%d  %r" % (host, port, vnc.w, vnc.h, vnc.name))
    vnc.request(0)
    img = new_image(vnc)
    blit(img, vnc.update())
    time.sleep(settle)
    vnc.request(1)
    try:
        blit(img, vnc.update())
    except (socket.timeout, ConnectionError):
        pass
    img.save(path)
    print("已保存 %s（%dx%d）" % (path, img.width, img.height))
    vnc.close()
    return 0


# ------------------------------------------------------------------ 浏览器端
PAGE = """<!doctype html>
<meta charset="utf-8">
<title>Nikon D300 — QEMU</title>
<style>
  html,body{margin:0;height:100%;background:#0b0c10;color:#9aa4b2;
            font:13px/1.5 ui-monospace,Consolas,monospace}
  #wrap{display:flex;flex-direction:column;align-items:center;gap:10px;padding:14px}
  canvas{background:#000;border:1px solid #2a2f3a;border-radius:4px;
         image-rendering:pixelated;cursor:crosshair}
  #hint{opacity:.75}
  kbd{background:#1a1e26;border:1px solid #333a46;border-radius:3px;padding:0 4px}
</style>
<div id="wrap">
  <canvas id="cv" width="640" height="480" tabindex="0"></canvas>
  <div id="hint">
    <kbd>&#8593;&#8595;</kbd> 选择 &nbsp; <kbd>&#8592;&#8594;</kbd> 切页签 &nbsp;
    <kbd>PgUp/PgDn</kbd> 翻页 &nbsp; <kbd>Enter</kbd> 开浮层 &nbsp;
    <kbd>Esc</kbd> 返回 &nbsp;&middot;&nbsp; 先点一下画面取得焦点
  </div>
</div>
<script>
const cv = document.getElementById('cv');
const ctx = cv.getContext('2d');
const KEYS = {
  ArrowUp:0xFF52, ArrowDown:0xFF54, ArrowLeft:0xFF51, ArrowRight:0xFF53,
  Enter:0xFF0D, Escape:0xFF1B, PageUp:0xFF55, PageDown:0xFF56,
  Home:0xFF50, End:0xFF57, Backspace:0xFF08, Tab:0xFF09, ' ':0x20
};
let ver = -1, busy = false;

async function tick(){
  if (busy) { setTimeout(tick, 30); return; }
  busy = true;
  try {
    const r = await fetch('/version');
    const v = parseInt(await r.text(), 10);
    if (v !== ver) {
      const f = await fetch('/frame');
      const buf = new Uint8Array(await f.arrayBuffer());
      const img = ctx.createImageData(cv.width, cv.height);
      for (let i = 0, j = 0; i < buf.length; i += 3, j += 4) {
        img.data[j] = buf[i]; img.data[j+1] = buf[i+1];
        img.data[j+2] = buf[i+2]; img.data[j+3] = 255;
      }
      ctx.putImageData(img, 0, 0);
      ver = v;
    }
  } catch (e) { /* 模拟器还没起来，下一轮再试 */ }
  busy = false;
  setTimeout(tick, 30);
}

function send(key, down){
  const ks = (key in KEYS) ? KEYS[key] : (key.length === 1 ? key.codePointAt(0) : null);
  if (ks === null) return;
  fetch('/key', {method:'POST', body: ks + ',' + (down ? 1 : 0)}).catch(()=>{});
}

addEventListener('keydown', e => {
  if ((e.key in KEYS) || e.key.length === 1) { e.preventDefault(); send(e.key, true); }
});
addEventListener('keyup', e => {
  if ((e.key in KEYS) || e.key.length === 1) { e.preventDefault(); send(e.key, false); }
});
cv.addEventListener('click', () => cv.focus());
cv.focus();
tick();
</script>
"""


def web(host, port, http_port, seconds=0, open_browser=True):
    """本地 HTTP + 浏览器页面。零 GUI 依赖，键盘天然可用。"""
    vnc = Vnc(host, port)
    print("已连上 %s:%d  屏幕 %dx%d" % (host, port, vnc.w, vnc.h))

    lock = threading.Lock()
    img = new_image(vnc)
    st = {"ver": 0, "rgb": img.tobytes()}
    stop = threading.Event()

    def reader():
        try:
            vnc.request(0)
            while not stop.is_set():
                rects = vnc.update()
                if rects:
                    with lock:
                        blit(img, rects)
                        st["rgb"] = img.tobytes()
                        st["ver"] += 1
                vnc.request(1)
        except Exception as e:                # noqa: BLE001
            if not stop.is_set():
                print("收帧线程退出：%s" % e)

    threading.Thread(target=reader, daemon=True).start()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):        # 别刷屏
            pass

        def _send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/" or self.path.startswith("/index"):
                self._send(200, "text/html; charset=utf-8", PAGE.encode())
            elif self.path == "/version":
                with lock:
                    v = st["ver"]
                self._send(200, "text/plain", str(v).encode())
            elif self.path == "/frame":
                with lock:
                    data = st["rgb"]
                self._send(200, "application/octet-stream", data)
            else:
                self._send(404, "text/plain", b"not found")

        def do_POST(self):
            if self.path != "/key":
                self._send(404, "text/plain", b"not found")
                return
            n = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(n).decode()
            try:
                ks, down = body.split(",")
                vnc.key(int(ks), down == "1")
            except Exception:                 # noqa: BLE001
                pass
            self._send(200, "text/plain", b"ok")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", http_port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    url = "http://127.0.0.1:%d/" % http_port
    print("浏览器打开：%s" % url)
    print("方向键选择 / 左右切页签 / Enter 开浮层 / Esc 返回 / PgUp,PgDn 翻页")
    if open_browser:
        webbrowser.open(url)

    try:
        if seconds > 0:
            time.sleep(seconds)
        else:
            while True:
                time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n收到 Ctrl+C，退出")
    finally:
        stop.set()
        srv.shutdown()
        vnc.close()
    return 0


# ------------------------------------------------------------------- Tk 窗口
KEYSYMS = {
    "Up": 0xFF52, "Down": 0xFF54, "Left": 0xFF51, "Right": 0xFF53,
    "Return": 0xFF0D, "KP_Enter": 0xFF0D, "Escape": 0xFF1B,
    "Prior": 0xFF55, "Next": 0xFF56, "Home": 0xFF50, "End": 0xFF57,
    "space": 0x20, "Tab": 0xFF09, "BackSpace": 0xFF08,
}


def tk_view(host, port, seconds=0):
    """Tk 窗口。需要 tkinter —— 很多 Windows Python 发行版没带，所以非默认。"""
    import queue
    import tkinter as tk
    from PIL import ImageTk

    vnc = Vnc(host, port)
    print("已连上 %s:%d  屏幕 %dx%d" % (host, port, vnc.w, vnc.h))

    root = tk.Tk()
    root.title("Nikon D300 — %dx%d（VNC）" % (vnc.w, vnc.h))
    canvas = tk.Canvas(root, width=vnc.w, height=vnc.h, highlightthickness=0)
    canvas.pack()

    img = new_image(vnc)
    item = canvas.create_image(0, 0, anchor="nw", image=ImageTk.PhotoImage(img))

    frames = queue.Queue(maxsize=8)
    stop = threading.Event()

    def reader():
        try:
            vnc.request(0)
            while not stop.is_set():
                rects = vnc.update()
                if rects:
                    while frames.full():
                        try:
                            frames.get_nowait()
                        except queue.Empty:
                            break
                    frames.put(rects)
                vnc.request(1)
        except Exception as e:                # noqa: BLE001
            if not stop.is_set():
                print("收帧线程退出：%s" % e)
            frames.put(None)

    threading.Thread(target=reader, daemon=True).start()

    def on_key(event, down):
        ks = KEYSYMS.get(event.keysym)
        if ks is None and len(event.char) == 1:
            ks = ord(event.char)
        if ks is None:
            return
        try:
            vnc.key(ks, down)
        except OSError:
            pass

    root.bind("<KeyPress>", lambda e: on_key(e, True))
    root.bind("<KeyRelease>", lambda e: on_key(e, False))

    def pump():
        updated = False
        while True:
            try:
                rects = frames.get_nowait()
            except queue.Empty:
                break
            if rects is None:
                stop.set()
                root.destroy()
                return
            blit(img, rects)
            updated = True
        if updated:
            # 引用必须留住，否则 PhotoImage 被 GC、画布变白
            root._d300_photo = ImageTk.PhotoImage(img)
            canvas.itemconfig(item, image=root._d300_photo)
        root.after(16, pump)

    root.after(16, pump)
    if seconds > 0:
        root.after(int(seconds * 1000), root.destroy)
    try:
        root.mainloop()
    finally:
        stop.set()
        vnc.close()
    return 0


# ---------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="D300 模拟器画面查看器（VNC）")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5901)
    ap.add_argument("--http-port", type=int, default=8765)
    ap.add_argument("--grab", default=None, help="只抓一张 PNG，不开窗口")
    ap.add_argument("--tk", action="store_true", help="用 Tk 窗口（需要 tkinter）")
    ap.add_argument("--no-browser", action="store_true", help="不自动开浏览器")
    ap.add_argument("--wait", type=float, default=0, help="先等这么多秒")
    ap.add_argument("--seconds", type=float, default=0,
                    help="N 秒后自动退出（自测用）")
    a = ap.parse_args()

    if a.wait > 0:
        time.sleep(a.wait)

    for attempt in range(20):
        try:
            if a.grab:
                return grab(a.host, a.port, a.grab)
            if a.tk:
                return tk_view(a.host, a.port, a.seconds)
            return web(a.host, a.port, a.http_port, a.seconds,
                       open_browser=not a.no_browser)
        except (ConnectionRefusedError, socket.timeout, OSError) as e:
            if attempt == 0:
                print("连不上 %s:%d（%s）—— 先跑 tools/run-ui.sh" % (a.host, a.port, e))
            time.sleep(0.5)
    print("放弃：连不上 %s:%d" % (a.host, a.port))
    return 2


if __name__ == "__main__":
    sys.exit(main())
