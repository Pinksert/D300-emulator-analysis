#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""d300_view.py —— D300 模拟器画面查看器（极简 RFB/VNC 客户端）。

    # 1) 先起模拟器（WSL 里）
    bash tools/run-ui.sh                 # 等价于 qemu-system-fr ... -vnc :1

    # 2) Windows 这边看画面（WSL2 会把 localhost:5901 转发出来）
    python qemu-fr/tools/d300_view.py
    python qemu-fr/tools/d300_view.py --host 127.0.0.1 --port 5901
    python qemu-fr/tools/d300_view.py --grab shot.png     # 只抓一张，不开窗口

## 为什么需要这个

这版 QEMU 只编了 `-display none` / `dbus` 两个后端（`-display help` 可见），
**没有 gtk / sdl**，所以 `qemu-system-fr` 默认开不出窗口。但 `CONFIG_VNC=y`
是有的 —— VNC 不是 `-display` 的后端，而是独立的 `-vnc` 选项，所以 help 里
看不到它。

Windows 上没有内置 VNC 客户端，装一个又太重。这个脚本就是最小可用替代：
RFB 3.8 + Raw 编码 + 无认证（QEMU 默认），640x480 一帧 1.2MB，够用。

按键会转发成 X keysym，QEMU 再转 PS/2 扫描码 —— 所以方向键、Enter、Esc、
PgUp/PgDn 在窗口里直接可用，和 d300_ui.c 的键盘处理是同一套。

依赖：Pillow（`pip install pillow`）。Tk 是 Python 自带的。
"""

import argparse
import os
import socket
import struct
import sys
import time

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

    # -- 收字节：必须收满，短读会让后续全部错位 --
    def _recv(self, n):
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
        self._recv(16)                        # 服务器像素格式，我们用自己请求的
        ln = struct.unpack(">I", self._recv(4))[0]
        self.name = self._recv(ln).decode("latin-1", "replace")

        self._set_pixel_format()
        self._set_encodings()

    def _set_pixel_format(self):
        # 32bpp / depth24 / 小端 / true-colour，r=0 g=8 b=16
        # → 32 位值 0x00BBGGRR 小端存成 R,G,B,X，正好是 PIL 的 "RGBX"。
        # （早先按 r=16 请求、用 "BGRX" 读，Pillow 13 不认这个 raw 模式。）
        pf = struct.pack(">BBBBHHHBBBxxx", 32, 24, 0, 1, 255, 255, 255, 0, 8, 16)
        self.sock.sendall(b"\x00\x00\x00\x00" + pf)

    def _set_encodings(self):
        self.sock.sendall(struct.pack(">BxH", 2, 1) + struct.pack(">i", 0))  # Raw=0

    def request(self, incremental=0, x=0, y=0, w=None, h=None):
        w = self.w if w is None else w
        h = self.h if h is None else h
        self.sock.sendall(struct.pack(">BBHHHH", 3, incremental, x, y, w, h))

    def _drain(self):
        """把非 FramebufferUpdate 的服务器消息吃掉，否则流会错位。"""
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

    # -- 输入 --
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


# --------------------------------------------------------------------- 模式
def grab(host, port, path, settle=1.0):
    """只抓一张存 PNG —— 用来在无窗口环境下验证 VNC 通路。"""
    vnc = Vnc(host, port)
    print("已连上 %s:%d  屏幕 %dx%d  %r" % (host, port, vnc.w, vnc.h, vnc.name))
    vnc.request(0)
    img = new_image(vnc)
    blit(img, vnc.update())
    # 再等一帧，避免抓到半张（QEMU 首帧可能只覆盖部分区域）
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


# Tk keysym → X keysym
KEYSYMS = {
    "Up": 0xFF52, "Down": 0xFF54, "Left": 0xFF51, "Right": 0xFF53,
    "Return": 0xFF0D, "KP_Enter": 0xFF0D, "Escape": 0xFF1B,
    "Prior": 0xFF55, "Next": 0xFF56, "Home": 0xFF50, "End": 0xFF57,
    "space": 0x20, "Tab": 0xFF09, "BackSpace": 0xFF08,
}


def view(host, port):
    import tkinter as tk
    from PIL import ImageTk

    vnc = Vnc(host, port)
    print("已连上 %s:%d  屏幕 %dx%d" % (host, port, vnc.w, vnc.h))
    print("方向键选择 / 左右切页签 / Enter 开浮层 / Esc 返回 / PgUp,PgDn 翻页")

    root = tk.Tk()
    root.title("Nikon D300 — %dx%d（VNC）" % (vnc.w, vnc.h))
    canvas = tk.Canvas(root, width=vnc.w, height=vnc.h, highlightthickness=0)
    canvas.pack()

    img = new_image(vnc)
    photo = ImageTk.PhotoImage(img)
    item = canvas.create_image(0, 0, anchor="nw", image=photo)
    state = {"photo": photo}

    def on_key(event, down):
        ks = KEYSYMS.get(event.keysym)
        if ks is None and len(event.char) == 1:
            ks = ord(event.char)
        if ks is None:
            return
        vnc.key(ks, down)

    root.bind("<KeyPress>", lambda e: on_key(e, True))
    root.bind("<KeyRelease>", lambda e: on_key(e, False))

    def pump():
        try:
            vnc.request(1)
            rects = vnc.update()
            if rects:
                blit(img, rects)
                state["photo"] = ImageTk.PhotoImage(img)
                canvas.itemconfig(item, image=state["photo"])
        except socket.timeout:
            pass
        except (ConnectionError, OSError) as e:
            print("连接断开：%s" % e)
            root.destroy()
            return
        root.after(30, pump)

    # 首帧用全量
    vnc.request(0)
    blit(img, vnc.update())
    state["photo"] = ImageTk.PhotoImage(img)
    canvas.itemconfig(item, image=state["photo"])
    root.after(30, pump)

    try:
        root.mainloop()
    finally:
        vnc.close()
    return 0


def main():
    ap = argparse.ArgumentParser(description="D300 模拟器画面查看器（VNC）")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5901)
    ap.add_argument("--grab", default=None, help="只抓一张 PNG，不开窗口")
    ap.add_argument("--wait", type=float, default=0,
                    help="先等这么多秒（等模拟器起来）")
    a = ap.parse_args()

    if a.wait > 0:
        time.sleep(a.wait)

    for attempt in range(20):
        try:
            if a.grab:
                return grab(a.host, a.port, a.grab)
            return view(a.host, a.port)
        except (ConnectionRefusedError, socket.timeout, OSError) as e:
            if attempt == 0:
                print("连不上 %s:%d（%s）—— 先跑 tools/run-ui.sh" % (a.host, a.port, e))
            time.sleep(0.5)
    print("放弃：连不上 %s:%d" % (a.host, a.port))
    return 2


if __name__ == "__main__":
    sys.exit(main())
