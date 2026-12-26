#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r48_b_ipc_poll.py — Round 48: B 侧 IPC 主循环 TX #24 (0x01) 来源与
c7c=0x01 / 0xFE 链路的静态+动态核对。

目标（全部默认不依赖新 C/H）：
  1. 统一交接口径：DeepSeek 交接包地址是 B3000111.bin 文件偏移（运行时基址
     0x40000），0x0EE162/0x0EE16E 对应运行时 0x12E162/0x12E16E。
  2. 定位 TX #24 (0x01) 的唯一直接 caller：B IPC 主任务 0x12DFAE 循环内的
     0x12DFBE call:d 0x12E162；全镜像直接 call / 指针字面量扫描无第二入口。
  3. 静态核对 RX 状态分发表 0x1BC490（st=0..20）与 sub 表 0x1BC480，核实
     st=1 handler 0x12F77A 把收到的首字节写入 0x9F58DA83，主循环 0x12E1EC
     把 0x9F58DA84 拷入 c7c (0x9F58DA7C)、把 0x9F58DA83 拷入 sum (0x9F58DA7D)。
  4. 动态 2 例（d300-b + CTR5C byte-mode）：
     A) FF 完成后送 cmd02：reglog 捕获 0x12DFBE 两次命中（TX #2 前与 TX #24
        前），D300_WATCH 捕获 DA83 0->02、c7c 97->01、sum 00->02、最终 TX FE。
     B) st=1 的 0x01 是“请求发下一帧”的 poll：回 0x00 后 B 继续发完整
        cmd01 载荷 03 31 31 31 68 00 00；回 0x02 则进入 st=2 收命令路径。

退出码：0 全部 PASS；1 有 FAIL；2 环境错误。
"""
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
EMU_DIR = os.path.join(REPO, "emu")
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

FWB = os.path.join(REPO, "data", "B3000111.bin")
B_BASE = 0x40000
ART_DIR = Path(REPO) / "results" / "analysis" / "artifacts" / "r48_b_ipc_poll"
JSON_OUT = ART_DIR / "r48_b_ipc_poll.json"

# 交接包文件偏移 -> 运行时地址
HANDOVER_CALLER_ENTRY = 0x0EE162
HANDOVER_CALLER_WRITE = 0x0EE16E
RUNTIME_ENTRY = 0x12E162
RUNTIME_WRITE_RANGE = 0x12E16E
MAINLOOP = 0x12DFAE
MAINLOOP_CALL_0F8 = 0x12DFBA
MAINLOOP_CALL_162 = 0x12DFBE
MAINLOOP_DELAY = 0x12DFC0

# 状态表及关键变量
ST_TABLE = 0x1BC490
SUB_TABLE = 0x1BC480
ST_HANDLER_1 = 0x12F77A
ST_HANDLER_2 = 0x12F798
ST_HANDLER_13 = 0x12FAEA
ST_HANDLER_20 = 0x12FD9E
ST14_SET_PC = 0x12E546
ST14_CLR_PC = 0x12FDA6
DA83 = 0x9F58DA83
DA84 = 0x9F58DA84
DA7C = 0x9F58DA7C
DA7D = 0x9F58DA7D
DA86 = 0x9F58DA86

CMD02 = bytes([0x02, 0x06, 0x01, 0x11, 0x00, 0x00, 0x00, 0x00, 0xE5, 0x00])
CMD01_BODY = bytes([0x03, 0x31, 0x31, 0x31, 0x68, 0x00, 0x00])


class Report:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, cond, detail=""):
        self.checks.append((name, bool(cond), detail))

    def info(self, topic, msg):
        self.infos.append([topic, msg])

    def static_info(self, key, value):
        self.static[key] = value

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Report()


def load_image(path, label):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as exc:
        print("ENV-ERR 无法读取 %s: %s" % (label, exc))
        sys.exit(2)


def recv_until(c, nbytes, timeout):
    buf = bytearray()
    end = time.time() + timeout
    while len(buf) < nbytes and time.time() < end:
        try:
            d = c.recv(nbytes - len(buf))
            if not d:
                break
            buf.extend(d)
        except socket.timeout:
            continue
    return bytes(buf)


def recv_for(c, timeout, maxbytes=64):
    """持续收包直到 timeout 结束（不因达到 nbytes 提前返回）。"""
    buf = bytearray()
    end = time.time() + timeout
    while time.time() < end and len(buf) < maxbytes:
        try:
            d = c.recv(min(maxbytes - len(buf), 64))
            if not d:
                break
            buf.extend(d[:maxbytes - len(buf)])
        except socket.timeout:
            continue
    return bytes(buf)


def run_qemu_case(mode, qemu, fwb):
    """启动 1 例 d300-b，返回 (events, qemu_log, watch_log)。"""
    td = tempfile.mkdtemp(prefix="d300_r48_")
    sock_path = os.path.join(td, "ctr.sock")
    log_path = os.path.join(td, "b.log")
    watch_path = os.path.join(td, "watch.log")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(1)
    srv.settimeout(8.0)
    result = {"events": [], "err": None}

    def serve():
        try:
            c, _ = srv.accept()
            c.settimeout(0.02)

            def ev(tag, data):
                result["events"].append([tag, data.hex(" ")])

            ev("B->A init", recv_until(c, 1, 6.0))
            c.sendall(b"\x00")
            ev("A->B ack01", b"\x00")
            time.sleep(0.1)
            ev("B->A cmd01", recv_for(c, 0.4, 16))
            c.sendall(b"\xff")
            ev("A->B ff", b"\xff")
            time.sleep(0.1)
            ev("B->A after_ff", recv_until(c, 2, 5.0))
            if mode == "ff_c02":
                c.sendall(CMD02)
                ev("A->B cmd02", CMD02)
                time.sleep(0.1)
                ev("B->A cmd02_resp", recv_for(c, 1.2, 32))
            else:
                c.sendall(b"\x00")
                ev("A->B ack_after_poll", b"\x00")
                time.sleep(0.1)
                ev("B->A after_ack", recv_for(c, 0.6, 16))
            c.close()
        except OSError as exc:
            result["err"] = "OSError: %s" % exc

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    env = os.environ.copy()
    env.update(dict(
        D300_DISPATCH="1", D300_EVT="1", D300_DONE="1",
        D300_CTR5C_SOCK=sock_path, D300_CTR5C_BYTE_MODE="1",
        D300_CTR5C_IRQ_VEC="0x1b", D300_CTR5C_VEC20="1",
        D300_CTR5C_VEC20_LVL="0x08", D300_CTR5C_TX_IRQ="1", D300_FW_DEV="1",
    ))
    if mode == "ff_c02":
        env["D300_WATCH"] = "0x9F58DA84,0x9F58DA83,0x9F58DA7C"
        env["D300_WATCH_LOG"] = watch_path
    cmd = [qemu, "-M", "d300-b", "-bios", fwb, "-display", "none",
           "-serial", "none", "-D", log_path, "-d", "unimp",
           "-global", "fr-cpu.reglog-on-pc=0x12DFBE",
           "-global", "fr-cpu.reglog-max=8"]
    try:
        pb = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    except OSError as exc:
        srv.close()
        shutil.rmtree(td, ignore_errors=True)
        raise RuntimeError("无法启动 QEMU: %s" % exc)
    try:
        th.join(timeout=14.0)
    finally:
        pb.terminate()
        try:
            pb.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pb.kill()
            pb.wait(timeout=3)
        srv.close()
    qemu_log = ""
    watch_log = ""
    try:
        with open(log_path, errors="ignore") as f:
            qemu_log = f.read()
    except OSError as exc:
        result["err"] = "读取 qemu log 失败: %s" % exc
    if os.path.exists(watch_path):
        try:
            with open(watch_path, errors="ignore") as f:
                watch_log = f.read()
        except OSError as exc:
            result["err"] = "读取 watch log 失败: %s" % exc
    shutil.rmtree(td, ignore_errors=True)
    return result, qemu_log, watch_log


def parse_ipc_log(qemu_log):
    """按行序返回 IPC/REG 事件列表和 TX 记录列表。"""
    seq = []
    txs = []
    rxs = []
    regs = []
    re_tx = re.compile(
        r"IPC TX byte #(\d+) val=0x([0-9a-f]+) sent=(-?\d+) "
        r"st=0x([0-9a-f]+) sub=0x([0-9a-f]+) idx=0x([0-9a-f]+) "
        r"cmd=0x([0-9a-f]+) c7c=0x([0-9a-f]+)")
    re_rx = re.compile(
        r"IPC RX byte=0x([0-9a-f]+) \(total=(\d+) remain=(\d+)\) -> vec 0x([0-9a-f]+)")
    re_reg = re.compile(
        r"FR: REG pc=0x([0-9a-f]+) .* r0=0x([0-9a-f]+).* r8=0x([0-9a-f]+)"
        r".*第 (\d+) 次 steps=(\d+)")
    for line in qemu_log.splitlines():
        m = re_tx.search(line)
        if m:
            rec = {
                "no": int(m.group(1)), "val": int(m.group(2), 16),
                "sent": int(m.group(3)), "st": int(m.group(4), 16),
                "sub": int(m.group(5), 16), "idx": int(m.group(6), 16),
                "b80": int(m.group(7), 16), "c7c": int(m.group(8), 16),
                "line": line,
            }
            txs.append(rec)
            seq.append(("TX", rec, line))
            continue
        m = re_rx.search(line)
        if m:
            rec = {"byte": int(m.group(1), 16), "total": int(m.group(2)),
                   "remain": int(m.group(3)), "vec": int(m.group(4), 16),
                   "line": line}
            rxs.append(rec)
            seq.append(("RX", rec, line))
            continue
        m = re_reg.search(line)
        if m:
            rec = {"pc": int(m.group(1), 16), "r0": int(m.group(2), 16),
                   "r8": int(m.group(3), 16), "n": int(m.group(4)),
                   "steps": int(m.group(5)), "line": line}
            regs.append(rec)
            seq.append(("REG", rec, line))
    return seq, txs, rxs, regs


def parse_watch(watch_log):
    rows = []
    re_w = re.compile(
        r"W step=(\d+) addr=0x([0-9a-f]+) size=(\d+) old=([0-9a-f]+) "
        r"new=([0-9a-f]+).*?pc=0x([0-9A-F]+)")
    for line in watch_log.splitlines():
        m = re_w.search(line)
        if m:
            rows.append({
                "step": int(m.group(1)), "addr": int(m.group(2), 16),
                "size": int(m.group(3)), "old": int(m.group(4), 16),
                "new": int(m.group(5), 16), "pc": int(m.group(6), 16),
                "line": line,
            })
    return rows


def static_checks(B, TABLE):
    def dec(pc):
        off = pc - B_BASE
        if off < 0 or off >= len(B):
            return None
        return TABLE.decode(B, off)

    def call_target(pc):
        d = dec(pc)
        if d is None or d[0] not in ("call", "call:d"):
            return None
        rel12 = d[2].get("rel12")
        if rel12 is None:
            return None
        return (pc + 2 + rel12 * 2) & 0xFFFFFFFF

    # 1. 交接包偏移 -> 运行时基址映射
    rep.check("映射:交接入口0x0EE162+0x40000=0x12E162",
              HANDOVER_CALLER_ENTRY + B_BASE == RUNTIME_ENTRY,
              "0x%X -> 0x%X" % (HANDOVER_CALLER_ENTRY, HANDOVER_CALLER_ENTRY + B_BASE))
    rep.check("映射:交接写点0x0EE16E+0x40000=0x12E16E",
              HANDOVER_CALLER_WRITE + B_BASE == RUNTIME_WRITE_RANGE,
              "0x%X -> 0x%X" % (HANDOVER_CALLER_WRITE, HANDOVER_CALLER_WRITE + B_BASE))
    d_entry = dec(RUNTIME_ENTRY)
    d_ld_sub = dec(RUNTIME_WRITE_RANGE - 2)
    imm_sub = B[RUNTIME_WRITE_RANGE - B_BASE:RUNTIME_WRITE_RANGE - B_BASE + 4]
    rep.check("0x12E162 是函数入口(enter #8)",
              d_entry is not None and d_entry[0] == "enter",
              repr(d_entry[:2]) if d_entry else "decode failed")
    rep.check("0x12E16E 是 ldi:32 #0x9F58DA85 的 4 字节立即数起点，不是指令/call 边界",
              d_ld_sub is not None and d_ld_sub[0] == "ldi:32" and
              d_ld_sub[2].get("i32") == 0x9F58DA85 and
              imm_sub == struct.pack(">I", 0x9F58DA85),
              "imm=%s dec=%s" % (imm_sub.hex(), repr(d_ld_sub[:2]) if d_ld_sub else None))

    # 2. 主循环 call 0x12E162 与全镜像直接 caller 扫描
    t_0f8 = call_target(MAINLOOP_CALL_0F8)
    t_162 = call_target(MAINLOOP_CALL_162)
    rep.check("主循环 0x12DFBA call 0x12E0F8", t_0f8 == 0x12E0F8, hex(t_0f8 or 0))
    rep.check("主循环 0x12DFBE call:d 0x12E162", t_162 == RUNTIME_ENTRY, hex(t_162 or 0))
    d_delay = dec(MAINLOOP_DELAY)
    rep.check("0x12DFC0 是 call:d 延迟槽 stb",
              d_delay is not None and d_delay[0] == "stb",
              repr(d_delay[:2]) if d_delay else "decode failed")

    callers = []
    for off in range(0, len(B) - 1, 2):
        if (B[off] & 0xF0) != 0xD0:
            continue
        d = TABLE.decode(B, off)
        if d is not None and d[0] in ("call", "call:d"):
            rel12 = d[2].get("rel12")
            if rel12 is None:
                continue
            tgt = (B_BASE + off + 2 + rel12 * 2) & 0xFFFFFFFF
            if tgt == RUNTIME_ENTRY:
                callers.append(B_BASE + off)
    rep.static_info("direct_callers_0x12E162", ["0x%X" % x for x in callers])
    rep.check("全镜像直接 call 0x12E162 唯一命中 0x12DFBE",
              callers == [MAINLOOP_CALL_162],
              "callers=%s" % ["0x%X" % x for x in callers])

    raw_ptr_hits = 0
    for addr in (RUNTIME_ENTRY, HANDOVER_CALLER_ENTRY,
                 RUNTIME_WRITE_RANGE, HANDOVER_CALLER_WRITE):
        raw_ptr_hits += B.count(struct.pack(">I", addr))
    rep.static_info("raw_ptr_literals_to_tx162_family", raw_ptr_hits)
    rep.check("镜像内无指向 0x12E162/0x0EE162/0x12E16E/0x0EE16E 的 i32 字面量",
              raw_ptr_hits == 0, "hits=%d" % raw_ptr_hits)

    # 3. 发送函数 0x12E162 写 st=1、读 DA84 发首字节
    d_ld = dec(0x12E1A4)
    d_st = dec(0x12E19A)
    d_dr = dec(0x12E1AA)
    rep.check("0x12E1A4 取 0x9F58DA84 (tx command byte)",
              d_ld is not None and d_ld[0] == "ldi:32" and
              d_ld[2].get("i32") == DA84,
              repr(d_ld[2].get("i32")) if d_ld else "decode failed")
    rep.check("0x12E19A 置 st=1 常量路径",
              d_st is not None and d_st[0] == "ldi:8",
              repr(d_st[:2]) if d_st else "decode failed")
    rep.check("0x12E1AA 读 [DA84] 到 r13 (后续 dmovb 发 DR)",
              d_dr is not None and d_dr[0] == "ldub",
              repr(d_dr[:2]) if d_dr else "decode failed")

    # 4. 状态分发表
    def tbl_entries(addr, cnt):
        off = addr - B_BASE
        return list(struct.unpack(">%dI" % cnt, B[off:off + 4 * cnt]))

    st_tbl = tbl_entries(ST_TABLE, 21)
    sub_tbl = tbl_entries(SUB_TABLE, 4)
    rep.static_info("st_table_0_20",
                    ["0x%X" % x for x in st_tbl])
    rep.static_info("sub_table_0_3",
                    ["0x%X" % x for x in sub_tbl])
    rep.check("st 表 entry[1]=0x12F77A (cmd 首字节)",
              st_tbl[1] == ST_HANDLER_1, hex(st_tbl[1]))
    rep.check("st 表 entry[2]=0x12F798 (长度字节)",
              st_tbl[2] == ST_HANDLER_2, hex(st_tbl[2]))
    rep.check("st 表 entry[13]=0x12FAEA (st=0x0d 收尾)",
              st_tbl[13] == ST_HANDLER_13, hex(st_tbl[13]))
    rep.check("st 表 entry[20]=0x12FD9E (st=0x14 放行)",
              st_tbl[20] == ST_HANDLER_20, hex(st_tbl[20]))
    rep.check("sub 表 entry[1]=0x12FE14 / entry[2]=0x12FE20 / entry[3]=0x12FE48",
              sub_tbl[1:] == [0x12FE14, 0x12FE20, 0x12FE48],
              [hex(x) for x in sub_tbl[1:]])

    d_st1 = dec(0x12F77A)
    d_st1_store = dec(0x12F780)
    d_st1_zero = dec(0x12F782)
    rep.check("st=1 handler 0x12F77A 先取 0x9F58DA83",
              d_st1 is not None and d_st1[0] == "ldi:32" and
              d_st1[2].get("i32") == DA83,
              repr(d_st1[2].get("i32")) if d_st1 else "decode failed")
    rep.check("0x12F780 stb 把收到字节 r4 写入 DA83",
              d_st1_store is not None and d_st1_store[0] == "stb",
              repr(d_st1_store[:2]) if d_st1_store else "decode failed")
    rep.check("0x12F782 置 r0=0 清 st",
              d_st1_zero is not None and d_st1_zero[0] == "ldi:8",
              repr(d_st1_zero[:2]) if d_st1_zero else "decode failed")

    # 5. 主循环 0x12E0F8 写 DA84；0x12E1EC 拷贝 DA84->c7c / DA83->sum
    d_f8 = dec(0x12E106)
    d_f8w1 = dec(0x12E112)
    d_f8w2 = dec(0x12E140)
    d_f8w3 = dec(0x12E158)
    rep.check("0x12E106 取 DA84 地址到 r8",
              d_f8 is not None and d_f8[0] == "ldi:32" and
              d_f8[2].get("i32") == DA84,
              repr(d_f8[2].get("i32")) if d_f8 else "decode failed")
    rep.check("0x12E0F8 三条 stb r8 写路径 (0x112/0x140/0x158)",
              all(x is not None and x[0] == "stb" for x in (d_f8w1, d_f8w2, d_f8w3)),
              repr([x[0] if x else None for x in (d_f8w1, d_f8w2, d_f8w3)]))
    d_c7c_ld = dec(0x12E2EE)
    d_c7c_st = dec(0x12E2F4)
    d_sum_ld = dec(0x12E2F8)
    d_sum_st = dec(0x12E2FE)
    rep.check("0x12E2EE 取 0x9F58DA7C (c7c)",
              d_c7c_ld is not None and d_c7c_ld[0] == "ldi:32" and
              d_c7c_ld[2].get("i32") == DA7C,
              repr(d_c7c_ld[2].get("i32")) if d_c7c_ld else "decode failed")
    rep.check("0x12E2F4 把 DA84 的值写入 c7c",
              d_c7c_st is not None and d_c7c_st[0] == "stb",
              repr(d_c7c_st[:2]) if d_c7c_st else "decode failed")
    rep.check("0x12E2F8 取 0x9F58DA7D (sum)",
              d_sum_ld is not None and d_sum_ld[0] == "ldi:32" and
              d_sum_ld[2].get("i32") == DA7D,
              repr(d_sum_ld[2].get("i32")) if d_sum_ld else "decode failed")
    rep.check("0x12E2FE 把 DA83 的值写入 sum",
              d_sum_st is not None and d_sum_st[0] == "stb",
              repr(d_sum_st[:2]) if d_sum_st else "decode failed")

    # 6. st=4 校验成功后的响应：0x12F85C c7c += [DA81]，最终 0x12F8C2 eor ~c7c
    d_ck = dec(0x12F84E)
    d_eor = dec(0x12F8C2)
    rep.check("0x12F84E checksum 字节与 0xFF 比较",
              d_ck is not None and d_ck[0] == "cmp",
              repr(d_ck[:2]) if d_ck else "decode failed")
    rep.check("0x12F8A6..0x12F8C2 st=5/6 路径含 ~c7c 计算",
              dec(0x12F8A6) is not None and dec(0x12F8A6)[0] == "ld" and
              d_eor is not None and d_eor[0] == "eor",
              repr([dec(0x12F8A6)[0] if dec(0x12F8A6) else None,
                    d_eor[0] if d_eor else None]))


def dynamic_case_ff_c02(B, qemu, fwb):
    res, qlog, wlog = run_qemu_case("ff_c02", qemu, fwb)
    seq, txs, rxs, regs = parse_ipc_log(qlog)
    watch = parse_watch(wlog)
    ev = dict((k, v) for k, v in res["events"])
    rep.dynamic["ff_c02"] = {
        "events": res["events"],
        "tx_count": len(txs),
        "rx_count": len(rxs),
        "reglog_count": len(regs),
        "watch_rows": len(watch),
        "error": res["err"],
    }
    rep.check("ff_c02: QEMU 正常交互无错误", res["err"] is None, str(res["err"]))
    rep.check("ff_c02: 初始 B->A 0x01", ev.get("B->A init") == "01",
              ev.get("B->A init"))
    rep.check("ff_c02: ACK 00 后收到 7 字节 cmd01 载荷",
              ev.get("B->A cmd01") == CMD01_BODY.hex(" "),
              ev.get("B->A cmd01"))
    rep.check("ff_c02: FF 后 B 发 00 01 (TX #22/#24)",
              ev.get("B->A after_ff") == "00 01", ev.get("B->A after_ff"))
    resp = bytes.fromhex(ev.get("B->A cmd02_resp", ""))
    rep.check("ff_c02: cmd02 响应尾字节 0xFE", resp[-1:] == b"\xfe",
              ev.get("B->A cmd02_resp", ""))
    rep.check("ff_c02: cmd02 收到 10 字节 (9x00 + FE)",
              len(resp) == 10 and resp == b"\x00" * 9 + b"\xfe",
              "len=%d hex=%s" % (len(resp), resp.hex(" ")))

    # REG 0x12DFBE：两次命中，说明 poll 0x01 来自主循环 call 0x12E162
    seq_tx = [i for i, e in enumerate(seq) if e[0] == "TX"]
    idx_first_tx = seq_tx[0] if seq_tx else -1
    idx_tx00 = seq_tx[8] if len(seq_tx) >= 9 else -1
    idx_txpoll = seq_tx[9] if len(seq_tx) >= 10 else -1
    reg_idx = [i for i, e in enumerate(seq) if e[0] == "REG"]
    rep.check("ff_c02: reglog 0x12DFBE 至少 2 次",
              len(regs) >= 2, "count=%d" % len(regs))
    rep.check("ff_c02: 第 1 次 0x12DFBE 在初始 TX 01 之前",
              bool(reg_idx) and idx_first_tx > 0 and reg_idx[0] < idx_first_tx,
              "reg=%s first_tx=%d" % (reg_idx[:2], idx_first_tx))
    rep.check("ff_c02: 第 2 次 0x12DFBE 位于 FF 后 00 与 poll 01 之间",
              len(reg_idx) >= 2 and idx_tx00 > 0 and idx_txpoll > 0 and
              idx_tx00 < reg_idx[1] < idx_txpoll,
              "tx00=%d reg=%s txpoll=%d" % (idx_tx00, reg_idx[:2], idx_txpoll))
    rep.check("ff_c02: 0x12DFBE 采样 r0=0x13 / r8=0x62",
              len(regs) >= 2 and all(r["r0"] == 0x13 and r["r8"] == 0x62
                                     for r in regs[:2]),
              [(hex(r["r0"]), hex(r["r8"])) for r in regs[:2]])
    rep.check("ff_c02: 两轮主循环间隔 >100k 步（阻塞等 A 字节）",
              len(regs) >= 2 and (regs[1]["steps"] - regs[0]["steps"]) > 100000,
              "steps=%s" % [r["steps"] for r in regs[:2]])

    # 按字节顺序归位（tx_kicks 含非 TX 的 0x0000 kick，不能用 #N 编号硬编码）：
    # [0]=初始 01，[1:8]=cmd01 载荷，[8]=FF 后 00，[9]=FF 后 poll 01，
    # [10]=cmd02 首字节 ACK 00，[11:19]=其余 8 个响应/ACK，[-1]=FE
    rep.check("ff_c02: TX 字节总数 20 (1 + 7 + 2 + 10)",
              len(txs) == 20, "count=%d vals=%s" % (
                  len(txs), [hex(t["val"]) for t in txs]))
    tx_init = txs[0] if len(txs) >= 1 else None
    tx_poll00 = txs[8] if len(txs) >= 9 else None
    tx_poll01 = txs[9] if len(txs) >= 10 else None
    tx_c02ack = txs[10] if len(txs) >= 11 else None
    tx_final = txs[-1] if txs else None
    rep.check("ff_c02: 第 1 个 TX 为 0x01 st=1 sub=2",
              tx_init is not None and tx_init["val"] == 0x01 and
              tx_init["st"] == 0x01 and tx_init["sub"] == 0x02,
              repr(tx_init and {k: tx_init[k] for k in ("val", "st", "sub", "c7c")}))
    rep.check("ff_c02: 第 2..8 个 TX 为 cmd01 载荷",
              len(txs) >= 8 and [t["val"] for t in txs[1:8]] == list(CMD01_BODY),
              [hex(t["val"]) for t in txs[1:8]])
    rep.check("ff_c02: FF 后第 1 个 TX = 0x00 st=0 sub=1 c7c=0x97",
              tx_poll00 is not None and tx_poll00["val"] == 0x00 and
              tx_poll00["st"] == 0x00 and tx_poll00["sub"] == 0x01 and
              tx_poll00["c7c"] == 0x97,
              repr(tx_poll00 and {k: tx_poll00[k] for k in ("val", "st", "sub", "c7c")}))
    rep.check("ff_c02: FF 后第 2 个 TX (poll 0x01) = 0x01 st=1 sub=2 c7c=0x97",
              tx_poll01 is not None and tx_poll01["val"] == 0x01 and
              tx_poll01["st"] == 0x01 and tx_poll01["sub"] == 0x02 and
              tx_poll01["c7c"] == 0x97,
              repr(tx_poll01 and {k: tx_poll01[k] for k in ("val", "st", "sub", "c7c")}))
    rep.check("ff_c02: cmd02 首字节 ACK = 0x00 st=2 sub=2 c7c=0x01",
              tx_c02ack is not None and tx_c02ack["val"] == 0x00 and
              tx_c02ack["st"] == 0x02 and tx_c02ack["sub"] == 0x02 and
              tx_c02ack["c7c"] == 0x01,
              repr(tx_c02ack and {k: tx_c02ack[k] for k in ("val", "st", "sub", "c7c")}))
    rep.check("ff_c02: 最终 TX = 0xFE st=7 sub=3 c7c=0x01",
              tx_final is not None and tx_final["val"] == 0xFE and
              tx_final["st"] == 0x07 and tx_final["sub"] == 0x03 and
              tx_final["c7c"] == 0x01,
              repr(tx_final and {k: tx_final[k] for k in ("val", "st", "sub", "c7c")}))

    # D300_WATCH：DA83=02 -> DA84=01 -> c7c=01/sum=02 -> st=0x14 -> sum=FF
    w_da83 = [w for w in watch if w["addr"] == DA83 and w["new"] == 0x02]
    w_da84 = [w for w in watch if w["addr"] == DA84 and w["new"] == 0x01]
    w_c7c = [w for w in watch if w["addr"] == DA7C and
             w["old"] == 0x97 and w["new"] == 0x01]
    w_sum = [w for w in watch if w["addr"] == DA7D and
             w["old"] == 0x00 and w["new"] == 0x02]
    w_st14_set = [w for w in watch if w["addr"] == DA86 and
                  w["new"] == 0x14 and w["old"] != 0x14]
    w_st14_clr = [w for w in watch if w["addr"] == DA86 and
                  w["old"] == 0x14 and w["new"] == 0x00]
    w_sum_ff = [w for w in watch if w["addr"] == DA7D and
                w["old"] == 0x1A and w["new"] == 0xFF]
    rep.check("ff_c02: watch DA83 0x00->0x02 (st=1 收到 cmd02)",
              len(w_da83) >= 1, "hits=%d" % len(w_da83))
    rep.check("ff_c02: watch DA84 在 TX #24 前被写回 0x01",
              len(w_da84) >= 2, "hits=%d" % len(w_da84))
    rep.check("ff_c02: watch c7c 0x97->0x01 由 0x12E2F4 写",
              len(w_c7c) >= 1 and w_c7c[0]["pc"] == 0x12E2F4,
              [(hex(w["step"]), hex(w["pc"])) for w in w_c7c[:2]])
    rep.check("ff_c02: watch sum 0x00->0x02 由 0x12E2FE 写",
              len(w_sum) >= 1 and w_sum[0]["pc"] == 0x12E2FE,
              [(hex(w["step"]), hex(w["pc"])) for w in w_sum[:2]])
    rep.check("ff_c02: watch st=0x14 由 0x12E48E(0x12E546) 置位",
              len(w_st14_set) >= 1 and w_st14_set[0]["pc"] == ST14_SET_PC,
              [(hex(w["step"]), hex(w["pc"])) for w in w_st14_set[:2]])
    rep.check("ff_c02: watch st=0x14 由 0x12FD9E(0x12FDA6) 清 0",
              len(w_st14_clr) >= 1 and w_st14_clr[0]["pc"] == ST14_CLR_PC,
              [(hex(w["step"]), hex(w["pc"])) for w in w_st14_clr[:2]])
    rep.check("ff_c02: watch 校验和累加到 0xFF (0x12F848)",
              len(w_sum_ff) >= 1 and w_sum_ff[0]["pc"] == 0x12F848,
              [(hex(w["step"]), hex(w["pc"])) for w in w_sum_ff[:2]])
    # c7c 写入顺序：DA83=02 -> DA84=01 -> c7c=01；st=0x14 清除在 c7c 写前
    order_ok = bool(w_da83 and w_da84 and w_c7c and w_st14_clr)
    if order_ok:
        order_ok = (w_da83[0]["step"] < w_c7c[0]["step"] and
                    w_da84[-1]["step"] < w_c7c[0]["step"] and
                    w_st14_clr[0]["step"] < w_c7c[0]["step"])
    rep.check("ff_c02: watch 时序 st14清0/DA83=02/DA84=01 均早于 c7c=01",
              order_ok,
              "st14clr=%s da83=%s da84=%s c7c=%s" % (
                  [w["step"] for w in w_st14_clr[:1]],
                  [w["step"] for w in w_da83[:1]],
                  [w["step"] for w in w_da84[-1:]],
                  [w["step"] for w in w_c7c[:1]]))
    # c7c 在 DA83=02 后不应出现回 0 的写
    c7c_after = [w for w in watch if w["addr"] == DA7C and
                 w_da83 and w["step"] > w_da83[0]["step"]]
    rep.check("ff_c02: DA83=02 后 c7c 未被清零（全程保持 0x01）",
              len(c7c_after) >= 1 and all(w["new"] == 0x01 for w in c7c_after),
              ["0x%02X" % w["new"] for w in c7c_after[:8]])
    rep.info("ff_c02", "TX 关键站=%s" % [
        "[%d] 0x%02x(st=%02x,c7c=%02x)" % (i, txs[i]["val"], txs[i]["st"], txs[i]["c7c"])
        for i in (0, 8, 9, 10, 18, 19) if i < len(txs)])
    rep.info("ff_c02", "reglog=%s" % [
        {"n": r["n"], "steps": r["steps"], "r0": hex(r["r0"]),
         "r8": hex(r["r8"])} for r in regs[:4]])


def dynamic_case_ff_ack(B, qemu, fwb):
    res, qlog, _wlog = run_qemu_case("ff_ack", qemu, fwb)
    seq, txs, rxs, regs = parse_ipc_log(qlog)
    ev = dict((k, v) for k, v in res["events"])
    rep.dynamic["ff_ack"] = {
        "events": res["events"],
        "tx_count": len(txs),
        "rx_count": len(rxs),
        "error": res["err"],
    }
    rep.check("ff_ack: QEMU 正常交互无错误", res["err"] is None, str(res["err"]))
    rep.check("ff_ack: FF 后 B 发 00 01",
              ev.get("B->A after_ff") == "00 01", ev.get("B->A after_ff"))
    rep.check("ff_ack: st=1 收到 00 后 B 继续发完整 cmd01 载荷",
              ev.get("B->A after_ack") == CMD01_BODY.hex(" "),
              ev.get("B->A after_ack"))
    rep.check("ff_ack: 0x00 ACK 触发的 TX 序列为续发 cmd01 载荷",
              len(txs) == 17 and
              [t["val"] for t in txs[10:17]] == list(CMD01_BODY),
              [hex(t["val"]) for t in txs])


def main():
    try:
        from fr_emu import TABLE
    except (ImportError, OSError) as exc:
        print("ENV-ERR 解码器不可用: %s" % exc)
        return 2
    B = load_image(FWB, "B 固件")
    if len(B) < 0x700000:
        print("ENV-ERR B 固件长度不足: 0x%X" % len(B))
        return 2
    qemu = os.environ.get("QEMU_FR",
                          os.path.expanduser("~/qemu/build-fr/qemu-system-fr"))
    if not os.path.exists(qemu):
        print("ENV-ERR QEMU 不存在: %s" % qemu)
        return 2

    static_checks(B, TABLE)
    dynamic_case_ff_c02(B, qemu, FWB)
    dynamic_case_ff_ack(B, qemu, FWB)

    print("PASS=%d FAIL=%d INFO=%d STATIC=%d" % (
        rep.n_pass, rep.n_fail, len(rep.infos), len(rep.static)))
    for name, ok, detail in rep.checks:
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                               (" — " + str(detail)) if detail and not ok else ""))
    for topic, msg in rep.infos:
        print("  [INFO] %s: %s" % (topic, msg))
    ART_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "round": "R48",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [{"name": n, "ok": ok, "detail": str(d)}
                   for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    try:
        with open(JSON_OUT, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
            f.write("\n")
    except OSError as exc:
        print("ENV-ERR 写 JSON 失败: %s" % exc)
        return 2
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())