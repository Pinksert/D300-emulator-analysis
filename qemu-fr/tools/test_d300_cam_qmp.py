#!/usr/bin/env python3
"""Automated QMP regression test for d300-ui camera/lens HUD and system_reset."""

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
QEMU = Path(os.environ.get("QEMU_FR", Path.home() / "qemu/build-fr/qemu-system-fr"))
BIOS = Path(os.environ.get("D300_BIOS", ROOT / "data/B3000111.bin"))


def md5(path: Path) -> str:
    return hashlib.md5(path.read_bytes()).hexdigest()


def main() -> int:
    if not QEMU.exists():
        print(f"FAIL: missing QEMU binary {QEMU}")
        return 2
    if not BIOS.exists():
        print(f"FAIL: missing firmware {BIOS}")
        return 2

    with tempfile.TemporaryDirectory(prefix="d300_cam_qmp_") as td:
        tmp = Path(td)
        sock_path = tmp / "qmp.sock"
        ppms = [tmp / f"s{i}.ppm" for i in range(5)]

        proc = subprocess.Popen(
            [
                str(QEMU),
                "-M", "d300-b",
                "-bios", str(BIOS),
                "-display", "none",
                "-serial", "none",
                "-global", "d300-ui.cam=on",
                "-qmp", f"unix:{sock_path},server,nowait",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            for _ in range(100):
                if sock_path.exists():
                    break
                time.sleep(0.05)
            assert sock_path.exists(), "QMP socket did not appear"

            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(str(sock_path))
            s.settimeout(5.0)
            f = s.makefile("rwb", buffering=0)
            json.loads(f.readline().decode())

            def qmp(cmd: dict) -> dict:
                f.write((json.dumps(cmd) + "\n").encode())
                while True:
                    msg = json.loads(f.readline().decode())
                    if "event" in msg:
                        continue
                    return msg

            def send_key(qcode: str) -> None:
                r = qmp({
                    "execute": "send-key",
                    "arguments": {"keys": [{"type": "qcode", "data": qcode}]},
                })
                assert "return" in r, r
                time.sleep(0.08)

            def dump(path: Path) -> str:
                r = qmp({"execute": "screendump", "arguments": {"filename": str(path)}})
                assert "return" in r, r
                return md5(path)

            assert "return" in qmp({"execute": "qmp_capabilities"})
            time.sleep(0.15)

            h0 = dump(ppms[0])
            send_key("g")
            send_key("spc")
            h1 = dump(ppms[1])
            assert h1 != h0, "HUD pixels did not change after lens switch + shutter"

            send_key("tab")
            h2 = dump(ppms[2])
            assert h2 != h1, "HUD did not close on Tab"

            send_key("tab")
            h3 = dump(ppms[3])
            assert h3 == h1, f"Reopening HUD mismatch: {h3} != {h1}"

            assert "return" in qmp({"execute": "system_reset"})
            time.sleep(0.15)
            h4 = dump(ppms[4])
            assert h4 == h2, f"system_reset did not restore clean view: {h4} != {h2}"

            qmp({"execute": "quit"})
            proc.wait(timeout=3)
            print(f"PASS: QMP cam/HUD/reset (h0={h0[:8]} h1={h1[:8]} h2={h2[:8]})")
            return 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    sys.exit(main())
