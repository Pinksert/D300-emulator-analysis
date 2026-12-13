#!/usr/bin/env python3
"""ESP32-C3 并行 NOR 在线读取器 · 主机端

用法：
    python espnor.py list
    python espnor.py dump --port COM5 --addr 0 --len 0x800000 --out d300_flash_8m.bin
    python espnor.py verify --bin d300_flash_8m.bin --ref ../data/B3000111.bin --at 0x40000

协议见 firmware/main/main.c 顶部注释。
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
import time
import zlib

try:
    import serial
    from serial.tools import list_ports
except ImportError:  # 只有 dump/info 需要 pyserial，verify 不依赖它
    serial = None
    list_ports = None

MAX_CHUNK = 0x10000  # 与固件 MAX_CHUNK 一致


def _need_pyserial():
    if serial is None:
        sys.exit("需要 pyserial：pip install pyserial")


# --------------------------------------------------------------------------- #
# 串口
# --------------------------------------------------------------------------- #

def open_port(port: str, baud: int = 115200):
    _need_pyserial()
    ser = serial.Serial(port, baud, timeout=5, write_timeout=5)
    ser.reset_input_buffer()
    return ser


def ping(ser) -> None:
    ser.write(b"P" + b"\0" * 8)
    ack = read_exact(ser, 4)
    if ack != b"PONG":
        raise RuntimeError(f"ping 失败，收到 {ack!r}（固件没跑起来？）")


def read_exact(ser, n: int, tries: int = 3) -> bytes:
    out = bytearray()
    deadline = time.time() + 5.0 * tries
    while len(out) < n:
        chunk = ser.read(n - len(out))
        if not chunk:
            if time.time() > deadline:
                raise TimeoutError(f"只收到 {len(out)}/{n} 字节")
            continue
        out += chunk
    return bytes(out)


def cmd_dump(ser, addr: int, count: int) -> bytes:
    ser.write(b"D" + struct.pack("<II", addr, count))
    ack = read_exact(ser, 4)
    if ack != b"NOR1":
        raise RuntimeError(f"dump 应答异常：{ack!r}（addr=0x{addr:X}）")
    return read_exact(ser, count)


# --------------------------------------------------------------------------- #
# 命令
# --------------------------------------------------------------------------- #

def cmd_list(_args) -> int:
    _need_pyserial()
    ports = list(list_ports.comports())
    if not ports:
        print("没有串口。检查 USB 线、驱动，或先把相机/编程器拔掉排除干扰。")
        return 1
    for p in ports:
        print(f"{p.device:12s} {p.description}")
    return 0


def cmd_info(args) -> int:
    ser = open_port(args.port)
    ser.write(b"I" + b"\0" * 8)
    raw = read_exact(ser, 16)
    if raw[:4] != b"NORI":
        raise RuntimeError(f"info 应答异常：{raw!r}")
    print(f"协议 v{raw[4]}  链时钟 {raw[5]} MHz  最大块 {raw[12] << 16:#x}")
    print(f"SCK={raw[6]} MOSI={raw[7]} MISO={raw[8]} LATCH={raw[9]} LOAD={raw[10]}")
    return 0


def cmd_dump(args) -> int:
    addr = int(args.addr, 0)
    length = int(args.len, 0)
    if addr % 2 or length % 2:
        sys.exit("地址和长度必须是偶数（×16 器件按字寻址）")
    if addr + length > 0x800000:
        sys.exit("超出 8 MB 地址空间，确认片子容量后再来")

    ser = open_port(args.port)
    ping(ser)

    t0 = time.time()
    done = 0
    mode = "wb" if not args.resume else "r+b"
    with open(args.out, mode) as f:
        if args.resume:
            f.seek(addr)
        while done < length:
            n = min(MAX_CHUNK, length - done)
            chunk = cmd_dump(ser, addr + done, n)
            if args.swapbytes:
                chunk = bytearray(chunk)
                chunk[0::2], chunk[1::2] = chunk[1::2], chunk[0::2]
                chunk = bytes(chunk)
            f.write(chunk)
            done += n
            pct = done * 100.0 / length
            rate = done / max(time.time() - t0, 1e-6) / 1024
            print(f"\r{done:#09x}/{length:#09x}  {pct:5.1f}%  {rate:6.1f} KB/s", end="")
            if done % (MAX_CHUNK * 8) == 0:
                f.flush()
    print()

    with open(args.out, "rb") as f:
        f.seek(addr)
        blob = f.read(length)
    print(f"完成：{args.out}  {length} 字节  CRC32={zlib.crc32(blob):08X}  "
          f"{time.time() - t0:.1f}s")
    return 0


def cmd_verify(args) -> int:
    path = args.bin
    ref_path = args.ref
    at = int(args.at, 0)

    if not os.path.exists(path):
        sys.exit(f"没有文件：{path}")
    if not os.path.exists(ref_path):
        sys.exit(f"没有参考镜像：{ref_path}")

    with open(path, "rb") as f:
        got = f.read()
    with open(ref_path, "rb") as f:
        ref = f.read()

    if at + len(ref) > len(got):
        sys.exit(f"dump 只有 {len(got):#x} 字节，装不下 {at:#x}+{len(ref):#x}")

    seg = got[at:at + len(ref)]
    diffs = [i for i in range(len(ref)) if seg[i] != ref[i]]

    print(f"dump   {path}  {len(got)} 字节  CRC32={zlib.crc32(got):08X}")
    print(f"参考   {ref_path}  {len(ref)} 字节")
    print(f"比对   0x{at:X} .. 0x{at + len(ref):X}")

    if not diffs:
        print("结果   完全一致 ✓  flash 基址、字序、地址线都对")
        boot = got[:16]
        print(f"boot 区前 16 字节：{boot.hex(' ')}")
        if len(boot) >= 4 and boot[0] == 0x00 and boot[1] == 0x04:
            print("       ↑ 像 FR 复位向量 0x00040000，boot 区就在这颗片子上")
        else:
            print("       ↑ 不像 00 04 00 00，先别急着下结论（见 README §7）")
        return 0

    first, last = diffs[0], diffs[-1]
    print(f"结果   不一致 ✗  {len(diffs)} 字节 / {len(ref)}，首个 0x{at + first:X}")
    print(f"       期望 {ref[first:first + 8].hex(' ')}")
    print(f"       实得 {seg[first:first + 8].hex(' ')}")
    span = last - first + 1
    print(f"       不一致跨度 0x{span:X}")
    if (first % 2 == 0 and first + 1 < len(ref)
            and seg[first] == ref[first + 1] and seg[first + 1] == ref[first]):
        print("       → 典型高低字节互换：试 --swapbytes")
    elif len(diffs) == len(ref) // 2 and all(i % 2 == 0 for i in diffs[:64]):
        print("       → 只错了一半字节：像是高低位搞反，试 --swapbytes")
    elif span >= 0x100 and first % span == 0 and (span & (span - 1)) == 0 and len(diffs) > 32:
        print(f"       → 跨度是 2 的幂且对齐：查 A{span.bit_length() - 1} 那根地址线")
    elif len(diffs) <= 8:
        print("       → 零星几字节：先降时钟到 10 MHz 复读一遍，多半是夹子接触或时隙")
    return 1


# --------------------------------------------------------------------------- #

def main() -> int:
    ap = argparse.ArgumentParser(description="ESP32-C3 并行 NOR 读取器主机端")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="列出串口").set_defaults(func=cmd_list)

    p = sub.add_parser("info", help="读固件自报的引脚/时钟")
    p.add_argument("--port", required=True)
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("dump", help="读一段 flash 到文件")
    p.add_argument("--port", required=True)
    p.add_argument("--addr", default="0")
    p.add_argument("--len", default="0x800000")
    p.add_argument("--out", required=True)
    p.add_argument("--swapbytes", action="store_true", help="高低字节互换（字序搞反时用）")
    p.add_argument("--resume", action="store_true", help="续读：覆盖已存在文件对应区段")
    p.set_defaults(func=cmd_dump)

    p = sub.add_parser("verify", help="和已知镜像逐字节比对")
    p.add_argument("--bin", required=True)
    p.add_argument("--ref", required=True)
    p.add_argument("--at", default="0x40000")
    p.set_defaults(func=cmd_verify)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
