#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r54_spi_clock.py — Round 54: SPI 桥接主动时钟与 cmd 0x03+ 断点动态取证。

背景（R50 / R53 遗留）：
  R50 确认 A↔B 为 1 字节全双工 SPI 移位寄存器、cmd 0x02 自然通过；
  R53 在 WSL Debian 真实 QEMU 上闭环 `--spi-duplex`（cmd02_windows=2，
  MISO 01 00×9 FE），并把「cmd 0x03+ 真实应答链」列为遗留，建议延长运行时窗 +
  D300_WATCH 观测点取证。

本轮结论（真实双机 QEMU + 桥接无侵入字节流取证）：
  1. 被动模式（--spi-duplex 默认）延长到 14s/30s 运行窗，A 侧 MOSI 只发出
     2 次完整的 cmd 0x02 帧（02 06 01 11 00 00 00 00 E5 00 00）后即停拍；
     B 侧仍持续通过 CTR5C 发字节（c7c=0x97、st 回到 0），但 A 不再发 UART3 TX
     时钟，形成停拍死锁。断点在 A 侧协议状态，而非桥接未供时钟。
  2. D300_WATCH 覆盖 SDRAM 会把正常 RAM 访问变成 MMIO 回调、拖慢 B 侧并破坏
     两机 socket 时序（B 停在 c01、b_count=1），不能用于 --spi-duplex 时序敏感
     场景；故取证改用桥接 socket 层的 100% 字节流记录（无侵入）。
  3. 主动补拍模式（SpiDuplexBridge(spi_clock_ms=30)）在首个 11 时钟 cmd 0x02
     窗口完成后按节拍主动送 MISO latch，借 D300_A_UART3_TX_ANY_RX=1 重新武装
     A 的 TX，成功打破 A 停拍（auto_clocks>0、xfers 增加）；但 A 侧 MOSI 仍以
     0x02 首字节重发 cmd 0x02，未自然推进到 cmd 0x03。因此 cmd 0x03+ 的触发
     不在 SPI 线本身，需另行定位 A 侧命令推进条件（或 B 侧主动发起路径）。

退出码：0 全部 PASS；1 有 FAIL。无 QEMU 时动态用例记 INFO SKIP，仅跑静态。
"""
import inspect
import json
import os
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from d300_ab_bridge import SpiDuplexBridge, SpiDuplexShiftRegister  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r54_spi_clock"
JSON_OUT = ART / "r54_spi_clock.json"
CMD02_MOSI = list(SpiDuplexShiftRegister.CMD02_MOSI)


class Reporter:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), detail))

    def info(self, topic, msg):
        self.infos.append((topic, msg))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def count_frames(mos, frame):
    n = 0
    for i in range(len(mos) - len(frame) + 1):
        if mos[i:i + len(frame)] == frame:
            n += 1
    return n


def static_checks():
    sig = inspect.signature(SpiDuplexBridge.__init__)
    params = set(sig.parameters)
    rep.check("桥接:__init__ 支持 spi_clock_ms 主动补拍", "spi_clock_ms" in params)
    rep.check("桥接:__init__ 支持 watch_a/watch_b 观测点注入",
              "watch_a" in params and "watch_b" in params)
    rep.check("状态机:CMD02_MOSI 为 11 字节 cmd 0x02 帧",
              len(CMD02_MOSI) == 11 and CMD02_MOSI[0] == 0x02
              and CMD02_MOSI[-3:] == [0xE5, 0x00, 0x00])
    rep.static["cmd02_mosi"] = [hex(v) for v in CMD02_MOSI]
    rep.static["bridge_params"] = sorted(params)


def dynamic_checks():
    missing = [label for label, p in (("QEMU", QEMU), ("FWA", FWA), ("FWB", FWB))
               if not os.path.exists(p)]
    if missing:
        rep.info("SKIP", "缺少 %s，动态用例跳过（仅静态）" % ",".join(missing))
        return

    # Case A：被动模式（--spi-duplex 默认行为），延长运行窗确认 A 停拍
    ra = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=14.0).run(label="r54_passive")
    mos_a = [x["mosi"] for x in ra["spi_xfers"]]
    miso_a = [x["miso"] for x in ra["spi_xfers"]]
    rep.check("动态:被动模式切入 spi 且无异常", ra["error"] is None and ra["phase"] == "spi")
    rep.check("动态:被动模式捕获 >=2 个 cmd02 窗口", len(ra["cmd02_windows"]) >= 2,
              str(ra["cmd02_windows"]))
    rep.check("动态:被动模式 MOSI 含 >=2 次完整 cmd 0x02 帧",
              count_frames(mos_a, CMD02_MOSI) >= 2)
    rep.check("动态:被动模式 A 未发出 cmd 0x03 首字节（0x03 不在 MOSI）",
              0x03 not in mos_a)
    rep.check("动态:被动模式 cmd02 窗口 MISO 命中 01 00×9 FE",
              miso_a[ra["cmd02_windows"][-1]:ra["cmd02_windows"][-1] + 11]
              == [0x01] + [0x00] * 9 + [0xFE])

    # Case B：首个 cmd02 窗口后启用主动补拍，验证打破 A 停拍但协议仍停在 cmd 0x02
    rb = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=14.0, spi_clock_ms=30).run(label="r54_active")
    mos_b = [x["mosi"] for x in rb["spi_xfers"]]
    rep.check("动态:主动补拍模式无异常且切入 spi", rb["error"] is None and rb["phase"] == "spi")
    rep.check("动态:主动补拍 auto_clocks > 0（A 停拍被打破）", rb["auto_clocks"] > 0,
              str(rb["auto_clocks"]))
    rep.check("动态:主动补拍下 MOSI 仍无 cmd 0x03 首字节",
              0x03 not in mos_b)
    rep.check("动态:主动补拍下首个 11 时钟后 A 仍以 0x02 重发",
              0x02 in mos_b[len(CMD02_MOSI):])

    rep.dynamic["passive"] = {
        "phase": ra["phase"], "b_count": ra["b_count"],
        "cmd02_windows": ra["cmd02_windows"], "xfers": len(ra["spi_xfers"]),
        "cmd02_frames": count_frames(mos_a, CMD02_MOSI), "mosi": mos_a,
    }
    rep.dynamic["active_clock"] = {
        "phase": rb["phase"], "b_count": rb["b_count"],
        "cmd02_windows": rb["cmd02_windows"], "xfers": len(rb["spi_xfers"]),
        "auto_clocks": rb["auto_clocks"], "mosi": mos_b,
    }


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 54,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R54 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
