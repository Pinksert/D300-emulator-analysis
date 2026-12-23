#!/usr/bin/env python3
"""验证 d300_ctr5c.c Socket 帧口 (TX/RX)、负对照与可选完成 IRQ (vec 0x1B)。

基于 B3000111.bin 实证地址 (TBR = 0x000EFC00):
  - IPC kick:    0x5C003000 <- 0x000B (0x12E3DC)
  - TX header:   0x9F58DA7C (hdr), 0x9F58DA7D (cmd), 0x9F58DA7F (len)
  - TX ptr:      0x9F58D854 (big-endian u32 payload pointer)
  - RX buf:      0x9F58D87C
  - 真实硬件 ISR:
      vec 0x1B (0xEFF90) -> 0x12FDB4 (RX/状态机 0x1BC490[0x9F58DA86], set_flg(3, 0x10/0x20))
      vec 0x20 (0xEFF7C) -> 0x12FE54 (分发 0x1BC480[0x9F58DA85])
      vec 0x2D (0xEFF48) -> 0x12FE84 (中止/超时, set_flg(3, 0x40))
"""
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path


class RspClient:
    def __init__(self, port: int, timeout: float = 5.0):
        deadline = time.time() + timeout
        last_err = None
        while time.time() < deadline:
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                s.settimeout(2.0)
                self.s = s
                return
            except OSError as e:
                last_err = e
                time.sleep(0.05)
        raise RuntimeError(f"GDB RSP connect failed on port {port}: {last_err}")

    def cmd(self, payload: str) -> str:
        ck = sum(payload.encode("ascii")) & 0xFF
        pkt = f"${payload}#{ck:02x}".encode("ascii")
        self.s.sendall(pkt)
        buf = b""
        while True:
            ch = self.s.recv(4096)
            if not ch:
                break
            buf += ch
            if b"$" in buf and b"#" in buf[buf.index(b"$"):]:
                i = buf.index(b"$")
                j = buf.index(b"#", i)
                if len(buf) >= j + 3:
                    return buf[i + 1:j].decode("ascii", errors="replace")
        return ""

    def read_mem(self, addr: int, length: int) -> bytes:
        res = self.cmd(f"m{addr:x},{length:x}")
        if not res or res.startswith("E"):
            raise RuntimeError(f"RSP read_mem failed @ 0x{addr:x}: {res!r}")
        return bytes.fromhex(res)

    def write_mem(self, addr: int, data: bytes) -> None:
        res = self.cmd(f"M{addr:x},{len(data):x}:{data.hex()}")
        if res != "OK":
            raise RuntimeError(f"RSP write_mem failed @ 0x{addr:x}: {res!r}")

    def cont_and_wait(self, secs: float = 0.25) -> None:
        self.s.sendall(b"$c#63")
        time.sleep(secs)
        self.s.sendall(b"\x03")
        buf = b""
        deadline = time.time() + 2.0
        while time.time() < deadline:
            try:
                chunk = self.s.recv(4096)
                if not chunk:
                    break
                buf += chunk
                if b"$T" in buf or b"$S" in buf:
                    break
            except socket.timeout:
                break

    def close(self) -> None:
        try:
            self.s.close()
        except OSError:
            pass


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_dual_kick_stub() -> bytes:
    """FR80 最小实机指令桩 (装在复位入口 0x00040000):
      ldi:32 #0x5C003000, r12   (9f 8c 5c 00 30 00)
      ldi:8  #0x01, r0          (c0 10)
      sth    r12, r0            (15 c0)  ; 负对照：非 0x000B 不应发帧
      ldi:8  #0x0B, r0          (c0 b0)
      sth    r12, r0            (15 c0)  ; 真实 IPC TX 触发
      bra    *-2                (e0 ff)  ; 原地自旋等待 RX 定时器
    """
    return bytes([
        0x9F, 0x8C, 0x5C, 0x00, 0x30, 0x00,
        0xC0, 0x10,
        0x15, 0xC0,
        0xC0, 0xB0,
        0x15, 0xC0,
        0xE0, 0xFF,
    ])



def build_tx_byte_stub(tx_byte: int) -> bytes:
    """FR80 最小 TX 桩 (复位入口 0x00040000)：guest 先写 EVT 0x61 = tx_byte，
    再向 CTR5C 0x5C003000+0x00 写 0x000B 触发逐字节 TX，最后原地自旋。

      ldi:32 #0x61, r12        (9f 8c 00 00 00 61)
      ldi:8  #tx_byte, r0      (c0 xx)
      stb    r12, r0            (16 c0)  ; 写 EVT 0x61 -> tx_byte 锁存
      ldi:32 #0x5C003000, r12  (9f 8c 5c 00 30 00)
      ldi:8  #0x0B, r0          (c0 b0)
      sth    r12, r0            (15 c0)  ; kick 0x000B -> CTR5C 发 1 字节
      bra    *-2                (e0 ff)
    """
    b = tx_byte & 0xFF
    # ldi8 编码：w16 = 0xC000 | (i8 << 4) | ri（ri=0），大端两字节
    ldi_hi = 0xC0 | (b >> 4)
    ldi_lo = (b & 0x0F) << 4
    return bytes([
        0x9F, 0x8C, 0x00, 0x00, 0x00, 0x61,
        ldi_hi, ldi_lo,
        0x16, 0xC0,
        0x9F, 0x8C, 0x5C, 0x00, 0x30, 0x00,
        0xC0, 0xB0,
        0x15, 0xC0,
        0xE0, 0xFF,
    ])


def run_tx_byte_case(qemu: str, fwb: str, tx_byte: int):
    """端到端 TX：guest 写 EVT 0x61 -> kick 0x000B -> CTR5C socket 实际收到字节。

    返回 (socket 收到的字节, 日志文本)。不含任何模型自检读回：断言对象是 socket
    对端拿到的原始字节，而不是 evt/tx_byte 内部锁存。
    """
    with tempfile.TemporaryDirectory() as td:
        sock_path = os.path.join(td, "tx.sock")
        log_path = os.path.join(td, "tx.log")
        port = free_port()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(4)
        srv.settimeout(0.2)
        conns = []
        tx_out = []
        stop = threading.Event()

        def accept_loop():
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                    c.settimeout(0.2)
                    conns.append(c)

                    def reader(conn):
                        while not stop.is_set():
                            try:
                                d = conn.recv(4096)
                                if not d:
                                    break
                                tx_out.append(d)
                            except socket.timeout:
                                continue
                            except OSError:
                                break

                    threading.Thread(target=reader, args=(c,), daemon=True).start()
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=accept_loop, daemon=True).start()
        env = os.environ.copy()
        env.update({
            "D300_EVT": "1",
            "D300_CTR5C_SOCK": sock_path,
            "D300_CTR5C_BYTE_MODE": "1",
            "D300_CTR5C_IRQ_VEC": "0",
        })
        p = subprocess.Popen(
            [
                qemu, "-M", "d300-b", "-bios", fwb, "-display", "none",
                "-S", "-gdb", f"tcp:127.0.0.1:{port}", "-d", "unimp", "-D", log_path,
            ],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            rsp = RspClient(port)
            deadline = time.time() + 2.0
            while not conns and time.time() < deadline:
                time.sleep(0.05)
            rsp.write_mem(0x00040000, build_tx_byte_stub(tx_byte))
            rsp.cont_and_wait(0.35)
            rsp.close()
            log_text = Path(log_path).read_text(errors="replace") if Path(log_path).exists() else ""
            return b"".join(tx_out), log_text
        finally:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
            stop.set()
            srv.close()


def run_native_isr_case(qemu: str, fwb: str, rx_bytes: bytes):
    """Run UNMODIFIED B3000111.bin vec 0x1B (0x12FDB4) + 0x1BC490 state machine.
    Only patches reset loop @ 0x40000 (enable IRQ + spin) and int #0x40 spy @ 0xEFEFC.
    """
    main_stub = bytes([0x87, 0x10, 0x93, 0x10, 0xE0, 0xFF])
    svc_spy = bytes([
        0x9F, 0x8A, 0x9F, 0x58, 0xD9, 0x40, 0x14, 0xA4,  # flg_id (r4)
        0x9F, 0x8A, 0x9F, 0x58, 0xD9, 0x44, 0x14, 0xA5,  # flgptn (r5)
        0x9F, 0x8A, 0x9F, 0x58, 0xD9, 0x48, 0x14, 0xAC,  # svc id (r12)
        0x9F, 0x8A, 0x9F, 0x58, 0xD9, 0x4C, 0x04, 0xA0, 0xA4, 0x10, 0x14, 0xA0,  # count++
        0x97, 0x30,
    ])
    with tempfile.TemporaryDirectory() as td:
        sock_path = os.path.join(td, "ipc.sock")
        log_path = os.path.join(td, "b.log")
        port = free_port()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(4)
        srv.settimeout(0.2)
        conns = []
        tx_out = []
        stop = threading.Event()

        def accept_loop():
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                    c.settimeout(0.2)
                    conns.append(c)

                    def reader(conn):
                        while not stop.is_set():
                            try:
                                d = conn.recv(4096)
                                if not d:
                                    break
                                tx_out.append(d)
                            except socket.timeout:
                                continue
                            except OSError:
                                break

                    threading.Thread(target=reader, args=(c,), daemon=True).start()
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=accept_loop, daemon=True).start()
        env = os.environ.copy()
        env["D300_EVT"] = "1"
        env["D300_CTR5C_SOCK"] = sock_path
        env["D300_CTR5C_BYTE_MODE"] = "1"
        env["D300_CTR5C_IRQ_LVL"] = "1"
        p = subprocess.Popen(
            [
                qemu, "-M", "d300-b", "-bios", fwb, "-display", "none",
                "-S", "-gdb", f"tcp:127.0.0.1:{port}", "-d", "unimp", "-D", log_path,
            ],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            rsp = RspClient(port)
            deadline = time.time() + 2.0
            while not conns and time.time() < deadline:
                time.sleep(0.05)
            rsp.write_mem(0x00040000, main_stub)
            rsp.write_mem(0x9F580300, svc_spy)
            rsp.write_mem(0x000EFEFC, struct.pack(">I", 0x9F580300))
            rsp.write_mem(0x9F58D920, b"\x00" * 64)
            rsp.write_mem(0x9F58DA7C, b"\x00" * 16)
            rsp.write_mem(0x9F58DA86, bytes([0x02]))  # state = 2 (receive len)
            rsp.write_mem(0x9F58D850, struct.pack(">I", 0x9F58D920))
            conns[0].sendall(rx_bytes)
            rsp.cont_and_wait(0.45)
            st = rsp.read_mem(0x9F58DA86, 1)[0]
            sm = rsp.read_mem(0x9F58DA7D, 1)[0]
            pay = rsp.read_mem(0x9F58D920, 2)
            flg_id, flgptn, svc_id, cnt = struct.unpack(">IIII", rsp.read_mem(0x9F58D940, 16))
            rsp.close()
            return st, sm, pay, flg_id, flgptn, svc_id, cnt, b"".join(tx_out)
        finally:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
            stop.set()
            srv.close()


def _resolve_qemu() -> str:
    env = os.environ.get("QEMU")
    if env and os.access(env, os.X_OK):
        return env
    here = Path(__file__).resolve()
    repo = here.parents[2]
    cands = [repo / "build-fr/qemu-system-fr", repo / "../build-fr/qemu-system-fr",
             repo / "../qemu/build-fr/qemu-system-fr",
             repo / "../../qemu/build-fr/qemu-system-fr",
             Path("/home/poohfch/qemu/build-fr/qemu-system-fr")]
    for c in cands:
        try:
            if c.is_file() and os.access(c, os.X_OK):
                return str(c)
        except OSError:
            pass
    import shutil as _sh
    w = _sh.which("qemu-system-fr")
    return w or (env or "qemu-system-fr")


def main() -> int:
    qemu = _resolve_qemu()
    fwb = os.environ.get("FWB")
    if not fwb:
        for cand in (Path("data/B3000111.bin"),
                     Path(__file__).resolve().parents[2] / "data/B3000111.bin"):
            if cand.exists():
                fwb = str(cand)
                break
        else:
            fwb = "data/B3000111.bin"
    if not Path(fwb).exists():
        print(f"SKIP: 找不到固件 {fwb}")
        return 0

    passed = 0
    failed = 0

    def check(name: str, ok: bool, detail: str = ""):
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"[PASS] {name}" + (f" ({detail})" if detail else ""))
        else:
            failed += 1
            print(f"[FAIL] {name}" + (f" ({detail})" if detail else ""))

    with tempfile.TemporaryDirectory() as td:
        sock_path = os.path.join(td, "ctr5c.sock")
        log_path = os.path.join(td, "b.log")
        port = free_port()

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(4)
        srv.settimeout(0.2)

        conns = []
        tx_chunks = []
        stop = threading.Event()

        def accept_loop():
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                    c.settimeout(0.2)
                    conns.append(c)

                    def reader(conn):
                        while not stop.is_set():
                            try:
                                d = conn.recv(4096)
                                if not d:
                                    break
                                tx_chunks.append(d)
                            except socket.timeout:
                                continue
                            except OSError:
                                break

                    threading.Thread(target=reader, args=(c,), daemon=True).start()
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=accept_loop, daemon=True).start()

        env = os.environ.copy()
        env["D300_CTR5C_SOCK"] = sock_path
        env["D300_CTR5C_IRQ_VEC"] = "0"

        p = subprocess.Popen(
            [
                qemu, "-M", "d300-b", "-bios", fwb, "-display", "none",
                "-S", "-gdb", f"tcp:127.0.0.1:{port}",
                "-d", "unimp", "-D", log_path,
            ],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            rsp = RspClient(port)
            deadline = time.time() + 2.0
            while not conns and time.time() < deadline:
                time.sleep(0.05)
            check("1. [STUB] CTR5C Socket 已连接", len(conns) == 1, f"clients={len(conns)}")

            # 写入 payload 与 TX 头 (hdr=0xA5, cmd=0x04, len=2, payload=DEAD)
            payload = bytes([0xDE, 0xAD])
            pay_addr = 0x9F58D900
            rsp.write_mem(pay_addr, payload)
            rsp.write_mem(0x9F58DA7C, bytes([0xA5]))
            rsp.write_mem(0x9F58DA7D, bytes([0x04]))
            rsp.write_mem(0x9F58DA7F, bytes([len(payload)]))
            rsp.write_mem(0x9F58D854, struct.pack(">I", pay_addr))

            # 在复位 PC=0x00040000 处放最小实机指令桩 (先 kick=0x0001 再 kick=0x000B)
            rsp.write_mem(0x00040000, build_dual_kick_stub())

            # 发送 RX 帧到 Socket，让 CPU 跑 0.35s 一次性完成 TX + 负对照 + RX
            rx_frame = bytes([0x04, 0x00, 0xFB])
            conns[0].sendall(rx_frame)
            rsp.cont_and_wait(0.35)

            got_tx = b"".join(tx_chunks)
            exp_tx = bytes([0xA5, 0x04, 0x02, 0xDE, 0xAD])
            check("2. [STUB] 旧模式整帧 TX 输出精确匹配", got_tx == exp_tx, f"got={got_tx.hex()} exp={exp_tx.hex()}")

            got_rx = rsp.read_mem(0x9F58D87C, 3)
            check("3. [STUB] 旧模式 RX 帧写入 0x9F58D87C 精确匹配", got_rx == rx_frame, f"got={got_rx.hex()} exp={rx_frame.hex()}")
            rsp.close()
        finally:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
            stop.set()
            srv.close()

        log_text = Path(log_path).read_text(errors="replace") if Path(log_path).exists() else ""
        check("4. [STUB] 负对照: 非 0x000B kick 留痕", "IPC kick +0x000 = 0x0001" in log_text)
        check("5. [STUB] 日志记录 TX #2 长度 5B", "IPC TX #2 hdr=0xa5 cmd=0x04 len=2 sent=5" in log_text)
        check("6. [STUB] 日志记录 RX 3B -> 0x9f58d87c", "IPC RX 3 B -> 0x9f58d87c (total=3)" in log_text)

    # ── Verify B3000111.bin vector table entries match TBR=0xEFC00 ──
    fw = Path(fwb).read_bytes()
    def vec_entry(vec: int) -> int:
        off = (0xEFFFC - vec * 4) - 0x40000
        return struct.unpack(">I", fw[off:off + 4])[0]
    check("7. [SPEC] B3000111 向量表 vec 0x1B == 0x12FDB4", vec_entry(0x1B) == 0x12FDB4, hex(vec_entry(0x1B)))
    check("8. [SPEC] B3000111 向量表 vec 0x20 == 0x12FE54", vec_entry(0x20) == 0x12FE54, hex(vec_entry(0x20)))
    check("9. [SPEC] B3000111 向量表 vec 0x2D == 0x12FE84", vec_entry(0x2D) == 0x12FE84, hex(vec_entry(0x2D)))

    # ── Verify UNMODIFIED native vec 0x1B (0x12FDB4) + 0x1BC490 state machine ──
    st, sm, pay, fid, fptn, svcid, cnt, tx = run_native_isr_case(qemu, fwb, bytes([0x02, 0x11, 0x22, 0xCA]))
    check(
        "10. [NATIVE] 原生 0x12FDB4 好帧推进 state 2->5, sum=0xFF, payload=1122",
        st == 0x05 and sm == 0xFF and pay == bytes([0x11, 0x22]) and cnt == 0,
        f"state=0x{st:02x} sum=0x{sm:02x} pay={pay.hex()} svc_cnt={cnt} tx={tx.hex()}",
    )
    st, sm, pay, fid, fptn, svcid, cnt, tx = run_native_isr_case(qemu, fwb, bytes([0x02, 0x11, 0x22, 0xCB]))
    check(
        "11. [NATIVE] 原生 0x12FDB4 坏校验重置 state=0 并调用 set_flg(3, 0x20)",
        st == 0x00 and sm == 0x00 and fid == 3 and fptn == 0x20 and svcid == 0xFFFFFFD0 and cnt == 1,
        f"state=0x{st:02x} sum=0x{sm:02x} flg=({fid},0x{fptn:x}) svc=0x{svcid:x} cnt={cnt}",
    )
    st, sm, pay, fid, fptn, svcid, cnt, tx = run_native_isr_case(qemu, fwb, bytes([0x02, 0x11, 0x22, 0xCA, 0x00, 0x00]))
    check(
        "12. [NATIVE] 原生 state 5->7->0 经 0x61 逐字节回发校验和 0xFF 并调用 set_flg(3, 0x10)",
        st == 0x00 and fid == 3 and fptn == 0x10 and svcid == 0xFFFFFFD0 and cnt == 1 and tx.endswith(b"\xff"),
        f"state=0x{st:02x} flg=({fid},0x{fptn:x}) svc=0x{svcid:x} cnt={cnt} tx={tx.hex()}",
    )

    # ── 13-15. Byte-mode socket RX -> d300_evt_set_rx_byte() -> 0x60/0x61 读回 ──
    with tempfile.TemporaryDirectory() as td:
        sock_path = os.path.join(td, "byte.sock")
        log_path = os.path.join(td, "byte.log")
        port = free_port()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(4)
        srv.settimeout(0.2)
        conns = []
        stop = threading.Event()

        def accept_loop():
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                    c.settimeout(0.2)
                    conns.append(c)
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=accept_loop, daemon=True).start()
        env = os.environ.copy()
        env.update({
            "D300_CTR5C_SOCK": sock_path,
            "D300_CTR5C_BYTE_MODE": "1",
            "D300_CTR5C_IRQ_VEC": "0",
            "D300_EVT": "1",
        })
        p = subprocess.Popen(
            [
                qemu, "-M", "d300-b", "-bios", fwb, "-display", "none",
                "-S", "-gdb", f"tcp:127.0.0.1:{port}",
                "-d", "unimp", "-D", log_path,
            ],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        rx_byte = 0x5A
        ev60 = ev61 = None
        try:
            rsp = RspClient(port)
            deadline = time.time() + 2.0
            while not conns and time.time() < deadline:
                time.sleep(0.05)
            rsp.write_mem(0x00040000, build_dual_kick_stub())
            conns[0].sendall(bytes([rx_byte]))
            rsp.cont_and_wait(0.45)
            ev60 = rsp.read_mem(0x60, 1)[0]
            ev61 = rsp.read_mem(0x61, 1)[0]
            rsp.close()
        finally:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
            stop.set()
            srv.close()
        log_text = Path(log_path).read_text(errors="replace") if Path(log_path).exists() else ""
        check(
            "13. [BYTE-STUB] 逐字节 RX 进入 EVT latched byte (0x61=0x5a)",
            ev61 == rx_byte and f"IPC RX byte=0x{rx_byte:02x}" in log_text,
            f"ev61={ev61 if ev61 is None else hex(ev61)}",
        )
        check(
            "14. [BYTE-STUB] rx_mode 下 0x60 高 3 位清 0（pending=false）",
            ev60 is not None and (ev60 & 0xE0) == 0,
            f"ev60={ev60 if ev60 is None else hex(ev60)}",
        )
        check(
            "15. [BYTE-STUB] 读 0x61 命中 d300_ctr5c 喂入路径并记录 RX 读取",
            f"FR-EVT: RX 读取 0x61 = 0x{rx_byte:02x}" in log_text,
        )

    # ── 16-17. 逐字节 TX 端到端：guest 写 EVT 0x61 -> kick 0x000B -> socket 收到该字节 ──
    tx16, log16 = run_tx_byte_case(qemu, fwb, 0x5A)
    check(
        "16. [BYTE-STUB] 逐字节 TX 端到端：写 EVT 0x61=0x5A + kick 0x000B -> socket 收到 0x5A",
        tx16 == bytes([0x5A]) and "IPC TX byte #1 val=0x5a sent=1" in log16,
        f"socket_rx={tx16.hex()} log={'IPC TX byte' in log16}",
    )
    tx17, log17 = run_tx_byte_case(qemu, fwb, 0xA5)
    check(
        "17. [BYTE-STUB] 负对照：换 guest 写值 0xA5，socket 收到 0xA5（非模型固定值）",
        tx17 == bytes([0xA5]) and "IPC TX byte #1 val=0xa5 sent=1" in log17,
        f"socket_rx={tx17.hex()} log={'IPC TX byte' in log17}",
    )

    print(f"RESULT: PASS={passed} FAIL={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
