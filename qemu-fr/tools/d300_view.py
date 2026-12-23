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

依赖：浏览器模式（默认 `--web` 控制台）**不需要 Pillow**；`--grab` / `--tk` 才需要
Pillow（`pip install pillow`）。
"""

import argparse
import http.server
import json
import os
import socket
import struct
import sys
import threading
import time
import webbrowser

try:
    from PIL import Image
except ImportError:                     # 浏览器模式不需要 Pillow（blit_rgb 直接拼 RGB）
    Image = None


# ------------------------------------------------------------ 运行时操作通道
DEFAULT_KEYMAP = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "op_keymap.json")
DEFAULT_LIVE_CMD = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "op_live_cmd.txt")

# VNC keysym -> 规范键名（与 op_keymap.json 的键名一致）
KEYSYM_TO_TOKEN = {
    0xFF52: "UP", 0xFF54: "DOWN", 0xFF51: "LEFT", 0xFF53: "RIGHT",
    0xFF0D: "OK", 0xFF1B: "BACK", 0xFF08: "BS",
    0xFF55: "PAGEUP", 0xFF56: "PAGEDOWN",
    0xFF50: "HOME", 0xFF57: "END", 0xFF09: "TAB",
    0x20: "SPACE",
    0x6D: "MENU", 0x4D: "MENU",        # m / M
    0x70: "PLAY", 0x50: "PLAY",        # p / P
    0x64: "DELETE", 0x44: "DELETE",    # d / D
    0x69: "INFO", 0x49: "INFO",        # i / I
    0x74: "THUMB", 0x54: "THUMB",      # t / T
}


class OpChannel:
    """按键 -> live-cmd 命令文件（QEMU fr-cpu.live-cmd-file）。

    只负责：读 keymap、把该键的命令列表原子写入 live-cmd 文件、写 seq/ts 头注释
    让同一键连按也产生新内容、节流；on_key() 返回 True 表示该键已由操作通道处理。

    命令里的 `SCREEN <ctx> [row]` 伪命令由 expand_cmds() 展开（见该方法注释）。

支持两种 keymap：
      * 平铺：{"MENU": {"cmds":[...]}, ...} 或 {"keys": {...}}
      * 状态化：{"initial_state":"playlist",
                 "states":{"playlist":{"MENU":{"cmds":[...],"goto":"menu"}},
                           "menu":{"DOWN":{"cmds":[...]}}}}
        当前状态只匹配该状态的键；成功发送后若条目带 goto/"next"/"state"，
        则把当前状态切到目标名（前端侧状态机，用于跨屏按键语义不同的场景）。
    """

    def __init__(self, live_path, keymap_path, min_interval=0.02, verbose=False):
        self.live_path = live_path
        self.keymap_path = keymap_path
        self.min_interval = max(0.0, float(min_interval))
        self.verbose = bool(verbose)
        self.lock = threading.Lock()
        self.seq = 0
        self.last_write = 0.0
        self._down_handled = set()
        self.keymap_path = keymap_path
        self.live_path = live_path
        self.map, self.states, self.state = self._load_keymaps(keymap_path)
        self.initial_state = self.state
        total = len(self.map) + sum(len(v) for v in self.states.values())
        print("操作通道：live-cmd=%s  keymap=%s（已映射 %d 个按键）"
              % (live_path, keymap_path, total))
        if self.states:
            print("操作通道：状态化 keymap initial_state=%s，状态 %s"
                  % (self.state, ", ".join(sorted(self.states))))
        elif not self.map:
            print("操作通道：keymap 为空，按键不会写 live-cmd 文件")

    @staticmethod
    def _norm_table(table, path, scope=""):
        out = {}
        if not isinstance(table, dict):
            print("操作通道：keymap%s 不是对象，已忽略" % scope)
            return out
        for name, ent in table.items():
            if not isinstance(name, str) or name.startswith("_"):
                continue
            cmds = ent.get("cmds", []) if isinstance(ent, dict) else ent
            if not isinstance(cmds, list):
                print("操作通道：keymap[%s] 的 cmds 不是数组，已跳过" % name)
                continue
            goto = None
            if isinstance(ent, dict):
                g = ent.get("goto", ent.get("next", ent.get("state")))
                if g is not None:
                    goto = str(g)
            clean = []
            for c in cmds:
                if not isinstance(c, str):
                    continue
                # 单条命令内不允许换行（换行会被 QEMU 当成两条命令）
                c = c.replace("\r", " ").replace("\n", " ").strip()
                if c:
                    clean.append(c)
            if clean:
                out[name.strip().upper()] = {"cmds": clean, "goto": goto}
        return out

    @classmethod
    def _load_keymaps(cls, path):
        """返回 (flat_map, states, initial_state)；读失败按空表处理。"""
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except FileNotFoundError:
            print("操作通道：找不到 keymap %s，按空表处理" % path)
            return {}, {}, None
        except (OSError, ValueError) as e:
            print("操作通道：keymap 读取/解析失败（%s）：%s，按空表处理" % (path, e))
            return {}, {}, None
        if isinstance(raw, dict) and isinstance(raw.get("states"), dict) and raw["states"]:
            states = {}
            for sname, stab in raw["states"].items():
                norm = cls._norm_table(stab, path, ".states.%s" % sname)
                if norm:
                    states[str(sname)] = norm
            initial = raw.get("initial_state")
            if initial not in states:
                initial = next(iter(states))
            flat = {}
            if isinstance(raw.get("keys"), dict):
                flat = {k: v["cmds"] for k, v in
                        cls._norm_table(raw["keys"], path, ".keys").items()}
            return flat, states, initial
        # 平铺格式：{"keys":{...}} 或顶层直接是按键表
        table = raw["keys"] if (isinstance(raw, dict) and
                                isinstance(raw.get("keys"), dict)) else raw
        norm = cls._norm_table(table, path)
        return {k: v["cmds"] for k, v in norm.items()}, {}, None

    @staticmethod
    def expand_cmds(cmds):
        """把 SCREEN <ctx> [row] 伪命令展开为 live-cmd 行。

        屏幕切换（2026-12-17）：清 640x480 固件帧缓冲 -> 设上下文 C ->
        可选写光标行（C+0x0C）-> 置 6C30 外壳局部重绘标志 0x9F7EFFE0=1 ->
        清 DEA0/DEA2 并投重绘事件 0x08000000。只改显示上下文与内存，不改固件业务。
        """
        out = []
        for c in cmds:
            parts = c.split()
            if parts and parts[0].upper() == "SCREEN":
                if len(parts) not in (2, 3):
                    continue
                try:
                    ctx = int(parts[1], 16) & 0xFFFFFFFF
                    row = int(parts[2], 16) if len(parts) == 3 else None
                except ValueError:
                    continue
                out.append("ZERO 0x9F3E2B20 0x4B000")
                out.append("W32 0x9F5A3118 0x%08X" % ctx)
                if row is not None:
                    out.append("W16 0x%08X 0x%04X" % ((ctx + 0x0C) & 0xFFFFFFFF, row))
                out.append("W32 0x9F7EFFE0 0x00000001")
                out.append("W16 0x9F58DEA0 0x0000")
                out.append("W16 0x9F58DEA2 0x0000")
                out.append("W32 0x9F58DEA4 0x08000000")
            else:
                out.append(c)
        return out

    def _write(self, token, cmds):
        cmds = self.expand_cmds(cmds)
        now = time.monotonic()
        with self.lock:
            if (self.min_interval > 0 and self.last_write > 0 and
                    (now - self.last_write) < self.min_interval):
                if self.verbose:
                    print("操作通道：节流丢弃 key=%s（间隔 < %.0f ms）"
                          % (token, self.min_interval * 1000))
                return False
            self.seq += 1
            self.last_write = now
            header = "# d300-live-cmd seq=%d ts=%d key=%s\n" % (
                self.seq, time.time_ns(), token)
            content = header + "\n".join(cmds) + "\n"
            try:
                d = os.path.dirname(os.path.abspath(self.live_path))
                if d:
                    os.makedirs(d, exist_ok=True)
                tmp = self.live_path + ".tmp"
                with open(tmp, "w", encoding="utf-8", newline="\n") as f:
                    f.write(content)
                # Windows 侧写 -> WSL QEMU 轮询读同一文件（drvfs）：QEMU 恰好打开目标文件时
                # os.replace 会偶发 WinError 5（拒绝访问）。QEMU 读完即关，短暂重试即可。
                last = None
                for _ in range(50):
                    try:
                        os.replace(tmp, self.live_path)
                        last = None
                        break
                    except OSError as e:
                        last = e
                        time.sleep(0.005)
                if last is not None:
                    raise last
            except OSError as e:
                print("操作通道：写 live-cmd 失败（%s）：%s" % (self.live_path, e))
                return False
            print("操作通道：key=%s -> 写 %d 条命令（seq=%d）"
                  % (token, len(cmds), self.seq))
            return True

    def _lookup(self, token):
        """按当前状态取 (cmds, goto)；状态化时允许顶层 keys 作全局兜底。"""
        if self.states:
            ent = self.states.get(self.state, {}).get(token)
            if ent is not None:
                return ent["cmds"], ent.get("goto")
            if token in self.map:
                return self.map[token], None
            return None
        if token in self.map:
            return self.map[token], None
        return None

    def available_tokens(self):
        """当前状态下可用的按键 token（当前状态表 + 全局兜底表）。"""
        if self.states:
            cur = set(self.states.get(self.state, {}).keys())
            cur |= set(self.map.keys())
        else:
            cur = set(self.map.keys())
        return sorted(cur)

    def snapshot(self):
        """给 Web 控制台的 /status：当前状态、可用键、keymap 概览。"""
        mapped_by_state = {}
        if self.states:
            for sname, tab in self.states.items():
                mapped_by_state[sname] = sorted(set(tab) | set(self.map))
        else:
            mapped_by_state[""] = sorted(self.map)
        return {
            "mode": "stateful" if self.states else "flat",
            "state": self.state,
            "initial_state": self.initial_state,
            "states": sorted(self.states) if self.states else [],
            "available": self.available_tokens(),
            "mapped_by_state": mapped_by_state,
            "keymap": self.keymap_path,
            "live_cmd": self.live_path,
        }

    def press_token(self, token, source="api"):
        """按 token 触发一次按键（Web 按钮/快捷键共用）。

        返回 JSON 友好 dict：ok/mapped/state/cmds/goto/reason。
        未映射不写文件（不伪造事件）；写失败（节流/IO）ok=False。
        """
        token = str(token or "").strip().upper()
        before = self.state
        if not token:
            return {"ok": False, "mapped": False, "token": token,
                    "state": before, "reason": "empty"}
        found = self._lookup(token)
        if found is None:
            return {"ok": False, "mapped": False, "token": token,
                    "state": before, "reason": "unmapped"}
        cmds, goto = found
        ok = self._write(token, cmds)
        if ok and goto:
            with self.lock:
                self.state = goto
            print("操作通道：状态切换 %s -> %s" % (token, goto))
        res = {"ok": bool(ok), "mapped": True, "token": token,
               "state": self.state, "prev_state": before,
               "goto": goto, "cmds": list(cmds),
               "source": source}
        if not ok:
            res["reason"] = "throttled_or_io"
        return res

    def reload_keymap(self):
        """从磁盘重新读取 keymap（开发/调试用）；状态尽量保留，否则回初始态。"""
        with self.lock:
            old_state = self.state
            m, states, initial = self._load_keymaps(self.keymap_path)
            self.map, self.states = m, states
            if states:
                self.state = old_state if old_state in states else initial
            else:
                self.state = None
            self.initial_state = initial if states else None
        return self.snapshot()

    def on_key(self, keysym, down):
        token = KEYSYM_TO_TOKEN.get(keysym)
        if token is None:
            return False
        if not down:
            if keysym in self._down_handled:
                self._down_handled.discard(keysym)
                return True
            return False
        if self._lookup(token) is None:
            return False
        self._down_handled.add(keysym)
        res = self.press_token(token, source="vnc-key")
        return bool(res.get("mapped"))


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


def blit_rgb(frame, w, rects):
    """把 VNC Raw rect（32bpp RGBX 小端）直接拼进 RGB 字节数组（无 Pillow 依赖）。

    Vnc 请求的 pixel format：32bpp/depth24/little-endian，内存字节序为 R,G,B,X；
    这里逐行取每像素前 3 字节，按大端/小端无关的 RGB 顺序写入 frame（w*h*3）。
    """
    for x, y, rw, rh, data in rects:
        for ry in range(rh):
            src = ry * rw * 4
            dst = ((y + ry) * w + x) * 3
            row = data[src:src + rw * 4]
            out = bytearray(rw * 3)
            out[0::3] = row[0::4]
            out[1::3] = row[1::4]
            out[2::3] = row[2::4]
            frame[dst:dst + rw * 3] = out


# ------------------------------------------------------------------ 浏览器端
HTML_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "d300_console.html")


def web(host, port, http_port, seconds=0, open_browser=True, op=None):
    """本地 HTTP + 浏览器页面。零 GUI 依赖，键盘天然可用。"""
    vnc = Vnc(host, port)
    print("已连上 %s:%d  屏幕 %dx%d" % (host, port, vnc.w, vnc.h))

    try:
        with open(HTML_PATH, "rb") as f:
            page = f.read()
    except OSError as e:
        raise SystemExit("找不到界面模板 %s：%s" % (HTML_PATH, e))

    lock = threading.Lock()
    frame = bytearray(vnc.w * vnc.h * 3)
    st = {"ver": 0, "rgb": bytes(frame)}
    stop = threading.Event()

    def reader():
        try:
            vnc.request(0)
            while not stop.is_set():
                rects = vnc.update()
                if rects:
                    with lock:
                        blit_rgb(frame, vnc.w, rects)
                        st["rgb"] = bytes(frame)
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

        def _json(self, obj, code=200):
            self._send(code, "application/json; charset=utf-8",
                       json.dumps(obj, ensure_ascii=False).encode("utf-8"))

        def _status_obj(self):
            with lock:
                v = st["ver"]
            out = {
                "ok": True,
                "op": op is not None,
                "vnc": {"w": vnc.w, "h": vnc.h, "name": vnc.name},
                "version": v,
            }
            if op is not None:
                out.update(op.snapshot())
            return out

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/" or path.startswith("/index"):
                self._send(200, "text/html; charset=utf-8", page)
            elif path == "/version":
                with lock:
                    v = st["ver"]
                self._send(200, "text/plain", str(v).encode())
            elif path == "/frame":
                with lock:
                    data = st["rgb"]
                self._send(200, "application/octet-stream", data)
            elif path == "/status":
                self._json(self._status_obj())
            else:
                self._send(404, "text/plain", b"not found")

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            n = int(self.headers.get("Content-Length", "0") or 0)
            if n > 1024:
                self._send(413, "text/plain", b"too large")
                return
            body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
            if path == "/key":
                try:
                    ks_s, down_s = body.split(",")
                    ks = int(ks_s)
                    down = (down_s == "1")
                    if op is None or not op.on_key(ks, down):
                        vnc.key(ks, down)
                except ValueError:
                    self._send(400, "text/plain", b"bad key payload")
                    return
                except Exception as exc:      # noqa: BLE001
                    self._send(502, "text/plain",
                               ("key error: %s" % exc).encode("utf-8", "replace"))
                    return
                self._send(200, "text/plain", b"ok")
            elif path == "/ui":
                # 原始 QEMU UI 按键（绕过 live-cmd keymap）：相机模拟 HUD 用
                # Tab/Esc 与机身/镜头键；VNC 键事件直达 d300_ui_kbd。
                try:
                    ks_s, down_s = body.split(",")
                    vnc.key(int(ks_s), down_s == "1")
                except ValueError:
                    self._send(400, "text/plain", b"bad key payload")
                    return
                except Exception as exc:      # noqa: BLE001
                    self._send(502, "text/plain",
                               ("key error: %s" % exc).encode("utf-8", "replace"))
                    return
                self._send(200, "text/plain", b"ok")
            elif path == "/op":
                if op is None:
                    self._json({"ok": False, "mapped": False, "op": False,
                                "reason": "op-disabled"})
                    return
                res = op.press_token(body.strip(), source="web")
                res["op"] = True
                res["status"] = self._status_obj()
                self._json(res)
            elif path == "/reload":
                if op is None:
                    self._json({"ok": False, "reason": "op-disabled"})
                else:
                    op.reload_keymap()
                    self._json(self._status_obj())
            else:
                self._send(404, "text/plain", b"not found")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", http_port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    url = "http://127.0.0.1:%d/" % http_port
    print("浏览器打开：%s" % url)
    print("可操作界面：画面 + 虚拟相机按键（点击或键盘），右侧状态/操作日志")
    print("快捷：M=MENU P=PLAY D=DELETE I=INFO T=THUMB Enter=OK Esc=BACK 方向键/翻页键")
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


def tk_view(host, port, seconds=0, op=None):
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
        if op is not None and op.on_key(ks, down):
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
    ap.add_argument("--op", action="store_true",
                    help="开启运行时操作通道：按键按 keymap 写入 live-cmd 文件")
    ap.add_argument("--live-cmd", default=None,
                    help="live-cmd 文件路径（默认同目录 op_live_cmd.txt，需与 run-ui.sh --op 一致）")
    ap.add_argument("--keymap", default=None,
                    help="按键→命令映射 JSON（默认同目录 op_keymap.json）")
    ap.add_argument("--op-min-interval", type=float, default=0.02,
                    help="写 live-cmd 文件的最小间隔秒（默认 0.02）")
    ap.add_argument("--op-verbose", action="store_true", help="打印节流等细节")
    a = ap.parse_args()

    op = None
    if a.op or a.live_cmd is not None or a.keymap is not None:
        op = OpChannel(a.live_cmd or DEFAULT_LIVE_CMD,
                       a.keymap or DEFAULT_KEYMAP,
                       a.op_min_interval, a.op_verbose)

    if a.wait > 0:
        time.sleep(a.wait)

    if (a.grab or a.tk) and Image is None:
        print("抓图 / Tk 窗口需要 Pillow：pip install pillow（浏览器模式不需要）")
        return 2

    for attempt in range(20):
        try:
            if a.grab:
                return grab(a.host, a.port, a.grab)
            if a.tk:
                return tk_view(a.host, a.port, a.seconds, op=op)
            return web(a.host, a.port, a.http_port, a.seconds,
                       open_browser=not a.no_browser, op=op)
        except (ConnectionRefusedError, socket.timeout, OSError) as e:
            if attempt == 0:
                print("连不上 %s:%d（%s）—— 先跑 tools/run-ui.sh" % (a.host, a.port, e))
            time.sleep(0.5)
    print("放弃：连不上 %s:%d" % (a.host, a.port))
    return 2


if __name__ == "__main__":
    sys.exit(main())
