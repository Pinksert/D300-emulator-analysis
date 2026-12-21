#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_live_cmd.py —— 运行时操作通道（live-cmd）离线自检。

不依赖 QEMU，也不启动任何模拟器：
  1. 用与 helper.c 同规格的参考解析器检查命令语法、大端/对齐/OR/AND 语义；
  2. 检查默认 op_keymap.json 的状态表（playlist + menu0..menu8）与命令逐条匹配
     （含 6C30 上下文画面修正/分页参数、边界饱和、OK/MENU），并验证命令符合 live-cmd 语法；
  3. 实例化 d300_view.OpChannel，验证按键→命令列表、seq/ts 头注释、
     原子写、keyup 不重复写、未映射键回退、节流等行为；
  4. 静态检查 run-ui.sh 的 --op 接线与 C 源里的 live-cmd 属性名。

用法（Windows 或 WSL 均可）：
    python3 qemu-fr/tools/test_live_cmd.py
"""

import json
import os
import re
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

# d300_view.py 顶层 import PIL；无 Pillow 的环境用空壳顶上只测 OpChannel
try:
    import PIL  # noqa: F401
except ImportError:
    import types
    _pil = types.ModuleType("PIL")
    _pil.Image = None
    sys.modules["PIL"] = _pil

sys.path.insert(0, HERE)
import d300_view  # noqa: E402


# ------------------------------------------------------------ 参考解析器
HEX_OPS = {
    "W8": ("W", 1), "W16": ("W", 2), "W32": ("W", 4),
    "OR8": ("OR", 1), "OR16": ("OR", 2), "OR32": ("OR", 4),
    "AND8": ("AND", 1), "AND16": ("AND", 2), "AND32": ("AND", 4),
    "ADD8": ("ADD", 1), "ADD16": ("ADD", 2), "ADD32": ("ADD", 4),
    "SUB8": ("SUB", 1), "SUB16": ("SUB", 2), "SUB32": ("SUB", 4),
    "INC8": ("INC", 1), "INC16": ("INC", 2), "INC32": ("INC", 4),
    "DEC8": ("DEC", 1), "DEC16": ("DEC", 2), "DEC32": ("DEC", 4),
}
HEX_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]+$")


def _parse_hex(tok):
    if not HEX_RE.match(tok):
        raise ValueError("bad hex: %r" % tok)
    v = int(tok, 16)
    if v > 0xFFFFFFFF:
        raise ValueError("out of 32-bit: %r" % tok)
    return v


def parse_live_line(line):
    """返回 (kind, width, addr, val)；空行/注释返回 None；非法抛 ValueError。"""
    line = line.split("#", 1)[0].strip()
    if not line:
        return None
    parts = line.split()
    word = parts[0]
    up = word.upper()
    if up in HEX_OPS:
        kind, width = HEX_OPS[up]
        if len(parts) != 3:
            raise ValueError("need 2 args: %r" % line)
        addr = _parse_hex(parts[1])
        val = _parse_hex(parts[2])
    elif up == "ZERO":
        if len(parts) != 3:
            raise ValueError("ZERO need 2 args: %r" % line)
        addr = _parse_hex(parts[1])
        val = _parse_hex(parts[2])
        if val == 0 or (addr & 3) or (val & 3):
            raise ValueError("ZERO needs 4-byte aligned addr/len: %r" % line)
        return ("ZERO", 1, addr, val)
    elif up == "SCREEN":
        if len(parts) not in (2, 3):
            raise ValueError("SCREEN ctx [row]: %r" % line)
        ctx = _parse_hex(parts[1])
        row = _parse_hex(parts[2]) if len(parts) == 3 else 0
        if len(parts) == 3 and row > 0xFF:
            raise ValueError("SCREEN row range: %r" % line)
        return ("SCREEN", 4, ctx, row)
    else:
        m = re.match(r"^([0-9a-fA-Fx]+)\s*:\s*([0-9a-fA-Fx]+)$", line)
        if not m:
            raise ValueError("unknown command: %r" % line)
        kind, width = "OR", 2
        addr = _parse_hex(m.group(1))
        val = _parse_hex(m.group(2))
    if width == 1:
        val &= 0xFF
    elif width == 2:
        val &= 0xFFFF
        if addr & 1:
            raise ValueError("W16/OR16/AND16/... unaligned: 0x%x" % addr)
    else:
        if addr & 3:
            raise ValueError("W32/OR32/AND32/... unaligned: 0x%x" % addr)
    return kind, width, addr, val


def encode_be(val, width):
    return [(val >> (8 * (width - 1 - i))) & 0xFF for i in range(width)]


def simulate_batch(text, mem):
    """按 helper.c 语义模拟整批命令；mem 是 {addr: byte}。"""
    applied = 0
    for lineno, raw in enumerate(text.split("\n"), 1):
        raw = raw.rstrip("\r")
        try:
            cmd = parse_live_line(raw)
        except ValueError as e:
            raise AssertionError("line %d %r: %s" % (lineno, raw, e))
        if cmd is None:
            continue
        kind, width, addr, val = cmd
        old = 0
        for i in range(width):
            old = (old << 8) | mem.get(addr + i, 0)
        if kind == "W":
            new = val
        elif kind == "OR":
            new = old | val
        elif kind == "AND":
            new = old & val
        elif kind == "ADD":
            new = old + val
        elif kind == "SUB":
            new = old - val
        elif kind == "INC":
            new = old + 1 if old < val else old
        else:  # DEC
            new = old - 1 if old > val else old
        new &= (1 << (8 * width)) - 1
        for i, b in enumerate(encode_be(new, width)):
            mem[addr + i] = b
        applied += 1
    return applied


def test_parser_and_semantics():
    assert parse_live_line("# comment") is None
    assert parse_live_line("   ") is None
    assert parse_live_line("W16 0x9F5A3118 0x0001") == ("W", 2, 0x9F5A3118, 1)
    assert parse_live_line("w8 0x9F5A3119 ff") == ("W", 1, 0x9F5A3119, 0xFF)
    assert parse_live_line("W32 9F5A3118 12345678 # tail") == (
        "W", 4, 0x9F5A3118, 0x12345678)
    assert parse_live_line("OR16 0x9F5A3118 0x80") == (
        "OR", 2, 0x9F5A3118, 0x80)
    assert parse_live_line("AND16 0x9F5A3118 0xFFFE") == (
        "AND", 2, 0x9F5A3118, 0xFFFE)
    assert parse_live_line("ADD16 0x9F5B6C3C 0x0001") == (
        "ADD", 2, 0x9F5B6C3C, 1)
    assert parse_live_line("SUB16 0x9F5B6C3C 1") == ("SUB", 2, 0x9F5B6C3C, 1)
    assert parse_live_line("INC16 0x9F5B6C3C 0x0010") == (
        "INC", 2, 0x9F5B6C3C, 0x10)
    assert parse_live_line("DEC32 0x9F5B6C3C 0") == (
        "DEC", 4, 0x9F5B6C3C, 0)
    assert parse_live_line("9F5A3118:0001") == ("OR", 2, 0x9F5A3118, 1)
    assert parse_live_line("W16 0x9F5A3118 0x12345")[3] == 0x2345  # 截到 16 位

    for bad in ("W16 0x9F5A3119 1",            # 2 字节对齐
                "W32 0x9F5A311A 1",            # 4 字节对齐
                "W16 0x9F5A3118",              # 缺参数
                "W16 0x9F5A3118 1 2",          # 多参数
                "BOGUS 0x10 1",
                "W16 0x100000000 1",           # 超 32 位
                "W8 0x9F5A3118 zz"):
        try:
            parse_live_line(bad)
        except ValueError:
            continue
        raise AssertionError("should reject: %r" % bad)

    # 大端 + OR/AND + 简写
    mem = {}
    n = simulate_batch(
        "# d300-live-cmd seq=1 ts=0 key=UP\n"
        "W16 0x9F5A1000 0x1234\r\n"
        "OR16 0x9F5A1000 0x0080\n"
        "9F5A1000:0001\n"
        "AND16 0x9F5A1000 0xFFF0\n",
        mem)
    assert n == 4
    assert bytes(mem[0x9F5A1000 + i] for i in range(2)) == b"\x12\xB0"
    mem2 = {}
    simulate_batch("W32 0x9F5A2000 0x12345678\n", mem2)
    assert bytes(mem2[0x9F5A2000 + i] for i in range(4)) == b"\x12\x34\x56\x78"
    mem3 = {}
    simulate_batch("OR16 0x9F5A3000 0x8000\n", mem3)
    assert bytes(mem3[0x9F5A3000 + i] for i in range(2)) == b"\x80\x00"
    # ADD/SUB/INC/DEC（含饱和边界、回绕掩码）
    mem4 = {}
    simulate_batch(
        "W16 0x9F5A4000 0x0010\n"
        "INC16 0x9F5A4000 0x0010\n"      # 已在 MAX，不变
        "DEC16 0x9F5A4000 0x0000\n"      # 0x10 -> 0x0F
        "ADD16 0x9F5A4000 0x0002\n"      # -> 0x11
        "SUB16 0x9F5A4000 0x0020\n"      # 回绕 -> 0xFFF1
        "W8 0x9F5A4002 0x00\n"
        "DEC8 0x9F5A4002 0x00\n"         # 下限 0，不变
        "INC8 0x9F5A4002 0xFF\n"         # -> 0x01
        "ADD8 0x9F5A4002 0xFF\n",        # -> 0x00
        mem4)
    assert bytes(mem4[0x9F5A4000 + i] for i in range(2)) == b"\xFF\xF1"
    assert mem4[0x9F5A4002] == 0x00
    return True


# 默认 keymap（2026-12-17 全键可用版）：由 tools/op_keymap_build.py 生成，
# 状态覆盖 playlist / menuroot0..4 / shoot0..7 / custom0..7 / setup0..6 /
# setupver / firmware（Setup 版本行20 -> 屏幕266）/ menu0..8 / playback0..2 /
# start0..1 / timer / disp0..4 / delall / foldersel / clearhidden / clearprint /
# frame_adv / yn4_* / yn6_* / slots / folders / retouch0..6 / skytone / bwtone；
# 全部 11 个主键在每个状态可用（setup0..6 额外带 PAGEDOWN -> setupver）。
def test_default_keymap_matches_builder():
    sys.path.insert(0, HERE)
    import op_keymap_build
    path = os.path.join(HERE, "op_keymap.json")
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    want = op_keymap_build.build_doc()
    assert raw.get("initial_state") == "playlist"
    assert raw.get("keys", {}) == {}, "顶层 keys 应为空（全部在 states 中）"
    assert raw["states"] == want["states"], "op_keymap.json 与生成器不一致（请重跑 op_keymap_build.py）"
    core_keys = {"LEFT", "RIGHT", "OK", "BACK", "MENU", "PLAY", "DELETE",
                 "INFO", "THUMB"}
    full_keys = core_keys | {"UP", "DOWN"}
    for sname, tab in raw["states"].items():
        assert core_keys.issubset(tab.keys()), (sname, sorted(tab.keys()))
        if sname in ("setupver", "firmware"):
            assert full_keys.issubset(tab.keys()), (sname, sorted(tab.keys()))
        for name, ent in tab.items():
            assert ent["cmds"], (sname, name)
            assert isinstance(ent.get("goto"), str), (sname, name, ent.get("goto"))
            for c in ent["cmds"]:
                parse_live_line(c)
    for sname in ("playlist", "menuroot1", "shoot0", "custom0", "setup0",
                  "menu0", "playback0", "disp0", "retouch0", "start0"):
        assert full_keys.issubset(raw["states"][sname].keys()), sname
    # Setup 版本行（第 20 行）→ 屏幕 266 路由
    for sname in ["setup%d" % i for i in range(7)]:
        ent = raw["states"][sname]["PAGEDOWN"]
        assert ent["goto"] == "setupver", (sname, ent)
        assert ent["cmds"] == [
            "W16 0x9F5BF3CA 0x0007", "SCREEN 0x9F5BF3C0 0x14"], (sname, ent)
    ver = raw["states"]["setupver"]
    assert ver["OK"] == {"cmds": ["SCREEN 0x9F5BCF60"], "goto": "firmware"}, ver["OK"]
    assert ver["BACK"]["goto"] == "menuroot3" and ver["MENU"]["goto"] == "playlist"
    fw = raw["states"]["firmware"]
    assert fw["OK"]["goto"] == "setupver" and fw["BACK"]["goto"] == "setupver"
    assert fw["MENU"]["goto"] == "playlist"
    return True



def test_op_channel():
    with tempfile.TemporaryDirectory() as td:
        keymap = os.path.join(td, "km.json")
        live = os.path.join(td, "live_cmd.txt")
        with open(keymap, "w", encoding="utf-8", newline="\n") as f:
            json.dump({
                "UP": {"cmds": ["W16 0x9F5A3118 0x0001"]},
                "MENU": ["OR16 0x9F5A3118 0x0080", "9F5A311A:0001"],
                "_ignore": {"cmds": ["W16 0x1 1"]},
            }, f)

        ch = d300_view.OpChannel(live, keymap, min_interval=0.0)
        assert sorted(ch.map) == ["MENU", "UP"]
        assert ch.map["MENU"] == ["OR16 0x9F5A3118 0x0080", "9F5A311A:0001"]

        # 未映射键不处理 → 调用方仍走 VNC
        assert ch.on_key(0xFF54, True) is False          # DOWN 没有命令

        # 按下 UP：原子写 + seq/ts 头 + 命令
        assert ch.on_key(0xFF52, True) is True
        with open(live, "r", encoding="utf-8", newline="") as f:
            c1 = f.read()
        lines = c1.splitlines()
        assert lines[0].startswith("# d300-live-cmd seq=1 ts=")
        assert " key=UP" in lines[0]
        assert lines[1] == "W16 0x9F5A3118 0x0001"
        assert "\r" not in c1

        # keyup 被消耗但不再写文件
        assert ch.on_key(0xFF52, False) is True
        assert open(live, "r", encoding="utf-8").read() == c1

        # 同一键连按：seq/ts 改变，内容必须不同（QEMU 才会重新执行）
        time.sleep(0.001)
        assert ch.on_key(0xFF52, True) is True
        assert ch.on_key(0xFF52, False) is True
        with open(live, "r", encoding="utf-8") as f:
            c2 = f.read()
        assert c2 != c1
        assert c2.splitlines()[0].startswith("# d300-live-cmd seq=2 ts=")

        # MENU 列表型写法 & 多命令
        assert ch.on_key(0x6D, True) is True
        assert ch.on_key(0x6D, False) is True
        with open(live, "r", encoding="utf-8") as f:
            c3 = f.read()
        assert " key=MENU" in c3
        assert "OR16 0x9F5A3118 0x0080" in c3 and "9F5A311A:0001" in c3

        # 节流：窗口内再按不改变文件内容
        live2 = os.path.join(td, "live2.txt")
        ch2 = d300_view.OpChannel(live2, keymap, min_interval=10.0)
        assert ch2.on_key(0xFF52, True) is True
        first = open(live2, "r", encoding="utf-8").read()
        assert ch2.on_key(0xFF52, True) is True
        assert open(live2, "r", encoding="utf-8").read() == first

        # SCREEN 伪命令展开（清帧缓冲/切上下文/可选行/重绘事件）
        exp = d300_view.OpChannel.expand_cmds(["SCREEN 0x9F5B6DB0 0x01"])
        assert exp == [
            "ZERO 0x9F3E2B20 0x4B000",
            "W32 0x9F5A3118 0x9F5B6DB0",
            "W16 0x9F5B6DBC 0x0001",
            "W32 0x9F7EFFE0 0x00000001",
            "W16 0x9F58DEA0 0x0000",
            "W16 0x9F58DEA2 0x0000",
            "W32 0x9F58DEA4 0x08000000",
        ], exp
        exp2 = d300_view.OpChannel.expand_cmds(["SCREEN 0x9F5B6C30"])
        assert "W16 0x9F5B6C3C" not in "\n".join(exp2)
        assert exp2[1] == "W32 0x9F5A3118 0x9F5B6C30" and len(exp2) == 6

        # 空 keymap：任何键都不处理
        km3 = os.path.join(td, "empty.json")
        with open(km3, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"keys": {}}, f)
        ch3 = d300_view.OpChannel(os.path.join(td, "live3.txt"), km3)
        assert ch3.on_key(0xFF52, True) is False
    return True


def test_stateful_op_channel():
    """状态化 keymap：状态隔离 + goto 切换 + 未映射键回退。"""
    with tempfile.TemporaryDirectory() as td:
        keymap = os.path.join(td, "km.json")
        live = os.path.join(td, "live.txt")
        with open(keymap, "w", encoding="utf-8", newline="\n") as f:
            json.dump({
                "initial_state": "playlist",
                "states": {
                    "playlist": {"MENU": {"cmds": ["W32 0x9F58DEA0 0x00000000"],
                                          "goto": "menu"}},
                    "menu": {"DOWN": ["INC16 0x9F5B6C3C 0x0010"],
                             "UP": [{"bad": 1}]},
                },
                "keys": {"MENU": ["W32 0x9F58DEA0 0x00000000"]},
            }, f)
        ch = d300_view.OpChannel(live, keymap, min_interval=0.0)
        assert ch.state == "playlist"
        assert ch.states["menu"]["DOWN"]["cmds"][0] == "INC16 0x9F5B6C3C 0x0010"
        assert "UP" not in ch.states["menu"]          # 非法条目被丢弃
        assert ch.on_key(0xFF54, True) is False       # playlist 下 DOWN 未映射
        assert ch.on_key(0x4D, True) is True          # playlist 下 MENU
        assert ch.state == "menu"
        assert ch.on_key(0x4D, False) is True         # keyup 被消耗
        txt = open(live, "r", encoding="utf-8", newline="").read()
        assert "key=MENU" in txt and "W32 0x9F58DEA0 0x00000000" in txt
        assert ch.on_key(0xFF54, True) is True        # menu 下 DOWN
        txt = open(live, "r", encoding="utf-8", newline="").read()
        assert "key=DOWN" in txt and "INC16 0x9F5B6C3C 0x0010" in txt
        assert ch.state == "menu"
        assert ch.on_key(0xFF52, True) is False       # menu 下 UP 非法被丢且无兜底
    return True


def test_ui_channel_methods():
    """Web 控制台后端：press_token/snapshot/available/reload 行为。"""
    with tempfile.TemporaryDirectory() as td:
        keymap = os.path.join(td, "km.json")
        live = os.path.join(td, "live.txt")
        with open(keymap, "w", encoding="utf-8", newline="\n") as f:
            json.dump({
                "initial_state": "playlist",
                "states": {
                    "playlist": {"MENU": {"cmds": ["W32 0x9F58DEA0 0x00000000"],
                                          "goto": "menu"}},
                    "menu": {"UP": {"cmds": ["DEC16 0x9F5B6C3C 0x0000"]},
                             "DOWN": {"cmds": ["INC16 0x9F5B6C3C 0x0010"]}},
                },
            }, f)
        ch = d300_view.OpChannel(live, keymap, min_interval=0.0)
        assert ch.available_tokens() == ["MENU"]
        snap = ch.snapshot()
        assert snap["mode"] == "stateful" and snap["state"] == "playlist"
        assert snap["initial_state"] == "playlist"
        assert snap["states"] == ["menu", "playlist"]
        assert snap["available"] == ["MENU"]
        assert snap["mapped_by_state"]["menu"] == ["DOWN", "UP"]

        r = ch.press_token("menu")          # 小写也接受
        assert r["ok"] and r["mapped"] and r["token"] == "MENU", r
        assert r["state"] == "menu" and r["prev_state"] == "playlist"
        assert r["goto"] == "menu" and r["cmds"] == ["W32 0x9F58DEA0 0x00000000"]
        txt = open(live, encoding="utf-8").read()
        assert "key=MENU" in txt and "W32 0x9F58DEA0 0x00000000" in txt
        assert ch.available_tokens() == ["DOWN", "UP"]

        r2 = ch.press_token("LEFT")
        assert r2["ok"] is False and r2["mapped"] is False
        assert r2["reason"] == "unmapped" and r2["state"] == "menu"
        assert open(live, encoding="utf-8").read() == txt   # 未映射不写文件

        r3 = ch.press_token("DOWN")
        assert r3["ok"] and r3["state"] == "menu" and r3["prev_state"] == "menu"
        assert "key=DOWN" in open(live, encoding="utf-8").read()
        assert ch.on_key(0xFF52, True) is True     # UP 映射
        assert ch.on_key(0xFF54, True) is True     # DOWN 映射
        assert ch.on_key(0xFF51, True) is False    # LEFT 未映射 → 回退 VNC
        assert ch.on_key(0xFF52, False) is True    # keyup 消耗

        # 改 keymap 后 reload：状态保留，新增映射生效
        with open(keymap, "w", encoding="utf-8", newline="\n") as f:
            json.dump({
                "initial_state": "playlist",
                "states": {
                    "playlist": {"MENU": {"cmds": ["W32 0x9F58DEA0 0x00000000"],
                                          "goto": "menu"}},
                    "menu": {"UP": {"cmds": ["DEC16 0x9F5B6C3C 0x0000"]},
                             "OK": {"cmds": ["W32 0x9F58DEA4 0x04000000"]}},
                },
            }, f)
        snap2 = ch.reload_keymap()
        assert snap2["state"] == "menu"
        assert snap2["available"] == ["OK", "UP"]
        r4 = ch.press_token("OK")
        assert r4["ok"] and r4["state"] == "menu"
        assert "0x04000000" in open(live, encoding="utf-8").read()
    return True


def test_sources_wired():
    sh = open(os.path.join(HERE, "run-ui.sh"), "r", encoding="utf-8").read()
    for token in ("--op)", "--live-cmd", "--keymap|--keys-file",
                  "fr-cpu.live-cmd-file=", "fr-cpu.live-cmd-pc=",
                  "fr-cpu.live-cmd-every=", "fr-cpu.live-cmd-poll-ms="):
        assert token in sh, "run-ui.sh 缺少 %s" % token
    view = open(os.path.join(HERE, "d300_view.py"), "r", encoding="utf-8").read()
    for token in ("class OpChannel", "KEYSYM_TO_TOKEN", "--live-cmd", "--keymap",
                  "def press_token", "def snapshot", "def reload_keymap",
                  "blit_rgb", '"/status"', '"/op"', '"/reload"', '"/ui"'):
        assert token in view, "d300_view.py 缺少 %s" % token
    console = open(os.path.join(HERE, "d300_console.html"), "r", encoding="utf-8").read()
    for token in ('id="cv"', 'data-token="MENU"', 'data-token="OK"',
                  "pressToken", "fetch('/status'", "fetch('/op'",
                  "fetch('/reload'", 'id="btnHud"', "data-ui-key", "postUiKey",
                  "fetch('/ui'"):
        assert token in console, "d300_console.html 缺少 %s" % token
    base = os.path.join(ROOT, "qemu-fr", "target", "fr")
    helper_c = open(os.path.join(base, "helper.c"), "r", encoding="utf-8").read()
    for token in ("HELPER(fr_live_cmd)", "FR_LIVE_CMD_MAX",
                  "memory_region_is_ram", "address_space_write"):
        assert token in helper_c, "helper.c 缺少 %s" % token
    trans = open(os.path.join(base, "translate.c"), "r", encoding="utf-8").read()
    for token in ("gen_helper_fr_live_cmd", "cpu_live_cmd_budget",
                  "live_cmd_file", "live_cmd_every"):
        assert token in trans, "translate.c 缺少 %s" % token
    cpu_c = open(os.path.join(base, "cpu.c"), "r", encoding="utf-8").read()
    for token in ('"live-cmd-file"', '"live-cmd-pc"', '"live-cmd-every"',
                  '"live-cmd-poll-ms"'):
        assert token in cpu_c, "cpu.c 缺少 %s" % token
    cpu_h = open(os.path.join(base, "cpu.h"), "r", encoding="utf-8").read()
    for token in ("live_cmd_file", "live_cmd_pc", "live_cmd_every",
                  "live_cmd_poll_ms", "live_cmd_budget"):
        assert token in cpu_h, "cpu.h 缺少 %s" % token
    return True


def main():
    tests = [
        ("命令语法/大端/OR-AND 语义（参考实现）", test_parser_and_semantics),
        ("默认 keymap 与生成器一致（主键覆盖、SCREEN 语法合法）", test_default_keymap_matches_builder),
        ("OpChannel 按键→文件写入/seq/节流", test_op_channel),
        ("状态化 OpChannel（状态隔离/goto/回退）", test_stateful_op_channel),
        ("Web 控制台后端（press_token/snapshot/reload）", test_ui_channel_methods),
        ("源码接线静态检查", test_sources_wired),
    ]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print("PASS  %s" % name)
        except Exception as e:                    # noqa: BLE001
            failed += 1
            print("FAIL  %s: %s" % (name, e))
    if failed:
        print("%d 项失败" % failed)
        return 1
    print("全部通过（%d 项）" % len(tests))
    return 0


if __name__ == "__main__":
    sys.exit(main())
