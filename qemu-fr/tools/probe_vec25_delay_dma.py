#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_vec25_delay_dma.py —— 非零完成延迟 + 其它 DMA 通道块验证

    QEMU=/home/poohfch/qemu-w2/build-fr/qemu-system-fr \
        python3 qemu-fr/tools/probe_vec25_delay_dma.py [--keep]

覆盖 d300_lcd.c 在 D300_DISP_DONE_IRQ=1 下的三组新增行为：
  A/B/C 非零完成延迟（D300_DISP_DONE_DELAY_US / D300_DISP_DMA_DELAY_US）：
        500us 双延迟整链（0x21CB2C→0x17AC50→0x9F58BF88，记录区落盘）、
        500us reglog 命中 0x13341E 证明固件先进入 wai_flg 再被延迟 ISR 唤醒、
        100us 双延迟整链；延迟日志记录请求延迟/实际等待 ns。
  D     默认 0 回归：延迟日志零条，整链与 500us/100us 用例同计数。
  E     其它 DMA 通道（vec 0x27 共享）：0x400F0000(+0x0A bit0x8000)→flag4
        0x100000；0x401F0000(+0x0A bit0x8000)→flag4 0x200000；
        0x400B0000(+0x06 bit0x80)→flag6 0x20000（按 ISR 0x042C9E 实际地址，
        任务原始描述 0x400B000A 已纠正为 +0x06）；以及原主通道
        0x40021FFC 武装/0x40020000 启动→+0x1FFE bit0x8000→flag4 0x80000。
        每通道：gdb 设备级写触发→读状态位→cont 真实 vec27 ISR→flag 置位→
        W1C 状态归零，互不干扰；总受理 4 次，ISR 命中 4 次。
  F     默认关对照：不建任何 0x40060000/0x40020000/辅助窗口、无日志、
        无 vec27、flag 不变。
  G     忙中重装/停机取消/QOM reset 语义（100ms 延迟设备级）：
        忙中再次写命令合并完成位并重装定时器（0x24 一次到期）；
        写 0 停机取消 pending 对应位并 timer_del；
        HMP system_reset 触发 reset 钩子取消两个定时器、清状态，无到期日志。

退出码：0=PASS，1=FAIL，2=环境/用法错误。
"""
import hashlib
import os
import re
import shutil
import struct
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

try:
    import probe_ac50_vec25 as pv
    import probe_fw_update_full as pff
except Exception as exc:                    # pragma: no cover
    print("[dl] 环境错误：无法导入既有探针辅助模块: %s" % exc)
    sys.exit(2)

FW_PATH = pv.FW_PATH
QEMU_PATH = pv.QEMU_PATH
WORK_ROOT = pv.WORK_ROOT
VER_FILE_OFF = pv.VER_FILE_OFF
CRC_OFF = pv.CRC_OFF
HALT_PC = pv.HALT_PC
FW_SIZE = pv.FW_SIZE
FLASH_SIZE = pv.FLASH_SIZE
TASK7_TCB = pv.TASK7_TCB
TASK7_SP_AT_BOOT = pv.TASK7_SP_AT_BOOT
TASK7_STACK_LO = pv.TASK7_STACK_LO
TASK7_STACK_HI = pv.TASK7_STACK_HI
FLAG4_WORD = pv.FLAG4_WORD
FLAG6_WORD = 0x68000910
ISR_VEC25 = pv.ISR_VEC25
ISR_VEC27 = pv.ISR_VEC27
AC50 = pv.AC50

WAIT_PC = 0x00013341E
REC_A_OFF = pv.REC_A_OFF
REC_B_OFF = pv.REC_B_OFF
REC_NONFF = pv.REC_NONFF
REC_LEN = pv.REC_LEN
MK_A = pv.MK_A
MK_B = pv.MK_B
MKT_A_OFF = pv.MKT_A_OFF
MKT_B_OFF = pv.MKT_B_OFF

PASSES = []
FAILS = []


def log(msg):
    print("[dl] %s" % msg, flush=True)


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    if cond:
        PASSES.append(name)
    else:
        FAILS.append(name)
    return bool(cond)


def read_text(path):
    return pv.read_text(path)


def tail_of(path, base_len):
    txt = read_text(path)
    return txt[base_len:] if len(txt) > base_len else ""


# ------------------------- 日志解析 -------------------------
def parse_delay_cmds(text):
    pat = re.compile(
        r"FR-DISPDONE: 命令 #(\d+)（\+(0x80|0x180) <- 0x([0-9a-fA-F]+)）"
        r"→ 延迟 (\d+)us 后 status \|= 0x([0-9a-fA-F]+)（忙中重装=(\d+)，"
        r"pending 0x([0-9a-fA-F]+)），vec 0x([0-9a-fA-F]+) 级 0x([0-9a-fA-F]+)"
        r"（step=(\d+) pc=([0-9a-fA-F]+)）")
    return [{"n": int(m.group(1)), "reg": m.group(2),
             "cmd": int(m.group(3), 16), "req_us": int(m.group(4)),
             "bit": int(m.group(5), 16), "busy": int(m.group(6)),
             "pending": int(m.group(7), 16), "vec": int(m.group(8), 16),
             "lvl": int(m.group(9), 16), "step": int(m.group(10)),
             "pc": int(m.group(11), 16)} for m in pat.finditer(text)]


def parse_delay_dones(text):
    pat = re.compile(
        r"FR-DISPDONE: 延迟完成（完成位 0x([0-9a-fA-F]+)，现 status "
        r"0x([0-9a-fA-F]+)，请求延迟 (\d+)us，实际等待 (\d+)ns，step=(\d+) "
        r"pc=([0-9a-fA-F]+)），请求 vec 0x([0-9a-fA-F]+) 级 0x([0-9a-fA-F]+)")
    return [{"bits": int(m.group(1), 16), "status": int(m.group(2), 16),
             "req_us": int(m.group(3)), "actual_ns": int(m.group(4)),
             "step": int(m.group(5)), "pc": int(m.group(6), 16),
             "vec": int(m.group(7), 16), "lvl": int(m.group(8), 16)}
            for m in pat.finditer(text)]


def parse_dma_delay_cmds(text):
    pat = re.compile(
        r"FR-DISPDONE: DMA 命令 #(\d+)（0x40020000 <- 0x([0-9a-fA-F]+)）"
        r"→ 延迟 (\d+)us 后 status \|= 0x([0-9a-fA-F]+)（忙中重装=(\d+)），"
        r"vec 0x([0-9a-fA-F]+) 级 0x([0-9a-fA-F]+)（step=(\d+) "
        r"pc=([0-9a-fA-F]+)）")
    return [{"n": int(m.group(1)), "cmd": int(m.group(2), 16),
             "req_us": int(m.group(3)), "bit": int(m.group(4), 16),
             "busy": int(m.group(5)), "vec": int(m.group(6), 16),
             "lvl": int(m.group(7), 16), "step": int(m.group(8)),
             "pc": int(m.group(9), 16)} for m in pat.finditer(text)]


def parse_dma_delay_dones(text):
    pat = re.compile(
        r"FR-DISPDONE: DMA 延迟完成 #(\d+)（0x40020000 <- 0x([0-9a-fA-F]+)）"
        r"→ status \|= 0x([0-9a-fA-F]+)（现 0x([0-9a-fA-F]+)，请求延迟 "
        r"(\d+)us，实际等待 (\d+)ns，step=(\d+) pc=([0-9a-fA-F]+)），"
        r"请求 vec 0x([0-9a-fA-F]+) 级 0x([0-9a-fA-F]+)")
    return [{"n": int(m.group(1)), "cmd": int(m.group(2), 16),
             "bit": int(m.group(3), 16), "status": int(m.group(4), 16),
             "req_us": int(m.group(5)), "actual_ns": int(m.group(6)),
             "step": int(m.group(7)), "pc": int(m.group(8), 16),
             "vec": int(m.group(9), 16), "lvl": int(m.group(10), 16)}
            for m in pat.finditer(text)]


def parse_aux_cmds(text):
    pat = re.compile(
        r"FR-DISPDONE: DMA 辅助命令 (0x[0-9a-fA-F]+) #(\d+)"
        r"（0x([0-9a-fA-F]+) \+0x00 <- 0x([0-9a-fA-F]+)）→ "
        r"status@\+0x([0-9a-fA-F]+) \|= 0x([0-9a-fA-F]+)（现 0x([0-9a-fA-F]+)），"
        r"请求 vec 0x([0-9a-fA-F]+) 级 0x([0-9a-fA-F]+)"
        r"（ISR 置 flag(\d+) 0x([0-9a-fA-F]+)，step=(\d+) pc=([0-9a-fA-F]+)）")
    return [{"name": m.group(1), "n": int(m.group(2)),
             "base": int(m.group(3), 16), "wval": int(m.group(4), 16),
             "status_off": int(m.group(5), 16),
             "status_bit": int(m.group(6), 16),
             "status": int(m.group(7), 16), "vec": int(m.group(8), 16),
             "lvl": int(m.group(9), 16), "flag_id": int(m.group(10)),
             "flag_bit": int(m.group(11), 16), "step": int(m.group(12)),
             "pc": int(m.group(13), 16)} for m in pat.finditer(text)]


def parse_aux_acks(text):
    pat = re.compile(
        r"FR-DISPDONE: DMA 辅助应答 (0x[0-9a-fA-F]+) #(\d+)"
        r"（\+0x([0-9a-fA-F]+) 写 0x([0-9a-fA-F]+)，mask "
        r"0x([0-9a-fA-F]+)）status 0x([0-9a-fA-F]+) -> 0x([0-9a-fA-F]+)"
        r"（(?:armed=-?\d+ )?step=(\d+) pc=([0-9a-fA-F]+)）")
    return [{"name": m.group(1), "n": int(m.group(2)),
             "off": int(m.group(3), 16), "wval": int(m.group(4), 16),
             "wmask": int(m.group(5), 16), "old": int(m.group(6), 16),
             "new": int(m.group(7), 16), "step": int(m.group(8)),
             "pc": int(m.group(9), 16)} for m in pat.finditer(text)]


def cleanup_runner(r):
    if r is None:
        return
    if r.g is not None:
        try:
            r.g.close()
        except Exception:
            pass
        r.g = None
    pv.stop_proc(r.proc)
    try:
        Path(r.mon).unlink()
    except OSError:
        pass


def write16(g, addr, val):
    pv.write_mem(g, addr, struct.pack(">H", val))


def write32(g, addr, val):
    pv.write_mem(g, addr, struct.pack(">I", val))


def read16(g, addr):
    return struct.unpack(">H", g.read(addr, 2))[0]


def wait_until(fn, timeout=3.0, interval=0.02):
    dl = time.time() + timeout
    while time.time() < dl:
        if fn():
            return True
        time.sleep(interval)
    return bool(fn())


def check_flash_chain(prefix, r, mod, new_crc, fw):
    out = r["flash_out"]
    low7 = out[:FW_SIZE] if len(out) >= FW_SIZE else out
    check("%s.11 flash 8MB：低7MB=修改版源，记录区落盘且 CRC 正确" % prefix,
          len(out) == FLASH_SIZE and low7 == mod and
          sum(1 for x in out[FW_SIZE:] if x != 0xFF) > 40000 and
          out[VER_FILE_OFF:VER_FILE_OFF + 9] == b"Ver.1.13 " and
          struct.unpack(">H", out[CRC_OFF:CRC_OFF + 2])[0] == new_crc,
          "len=%d low7_sha=%s upper_nonff=%d" %
          (len(out), hashlib.sha256(low7).hexdigest()[:12],
           sum(1 for x in out[FW_SIZE:] if x != 0xFF)))
    recA = out[REC_A_OFF:REC_A_OFF + 0x10000]
    recB = out[REC_B_OFF:REC_B_OFF + 0x10000]
    mkA = out[MKT_A_OFF:MKT_A_OFF + 24]
    mkB = out[MKT_B_OFF:MKT_B_OFF + 24]
    diffs = [i for i in range(len(recA)) if recA[i] != recB[i]]
    check("%s.12 记录区两记录各 24100B（aa55 01/02）+索引表" % prefix,
          sum(1 for x in recA if x != 0xFF) == REC_NONFF and
          sum(1 for x in recB if x != 0xFF) == REC_NONFF and
          diffs == [REC_LEN - 1] and
          recA[REC_LEN - 4:REC_LEN] == bytes.fromhex("aa550001") and
          recB[REC_LEN - 4:REC_LEN] == bytes.fromhex("aa550002") and
          mkA == MK_A and mkB == MK_B,
          "nonff=%d/%d diffs=%s tailA=%s" %
          (sum(1 for x in recA if x != 0xFF),
           sum(1 for x in recB if x != 0xFF),
           [hex(d) for d in diffs[:3]], recA[REC_LEN - 4:REC_LEN].hex()))


def main():
    ap_keep = "--keep" in sys.argv[1:]
    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print("[dl] 环境错误：固件或 QEMU 不存在: FW=%s QEMU=%s" %
              (FW_PATH, QEMU_PATH))
        return 2
    fw = FW_PATH.read_bytes()
    if not check("P0. 原始固件版本串为 Ver.1.12 ",
                 fw[VER_FILE_OFF:VER_FILE_OFF + 9] == b"Ver.1.12 ",
                 repr(fw[VER_FILE_OFF:VER_FILE_OFF + 9])):
        return 1
    mod, old_crc, new_crc = pv.make_modified_fw(fw)
    check("P1. 修改版固件 Ver.1.13 且 CRC16/XMODEM 重算",
          old_crc == pff.crc16_xmodem(fw[:CRC_OFF]) and new_crc != old_crc and
          mod[VER_FILE_OFF:VER_FILE_OFF + 9] == b"Ver.1.13 ",
          "old=%04x new=%04x" % (old_crc, new_crc))

    base_tmp = WORK_ROOT if WORK_ROOT.exists() else Path(tempfile.gettempdir())
    workdir = Path(tempfile.mkdtemp(prefix="d300_delay_%d_" % os.getpid(),
                                    dir=str(base_tmp)))
    log("临时目录 %s" % workdir)
    ok = True
    try:
        env500 = {"D300_DISP_DONE_DELAY_US": "500",
                  "D300_DISP_DMA_DELAY_US": "500"}
        env100 = {"D300_DISP_DONE_DELAY_US": "100",
                  "D300_DISP_DMA_DELAY_US": "100"}
        env0 = {"D300_DISP_DONE_DELAY_US": "0",
                "D300_DISP_DMA_DELAY_US": "0"}

        # ---------------- A：500us 双延迟整链（AC50 命中） ----------------
        log("A：500us 显示/DMA 延迟，屏267 回调 0x21CB2C 整链→0x17AC50→0x9F58BF88")
        ra = pv.Runner(workdir, "a_500us_full").run_callback(
            mod, mode="success", disp_done=True, reglog_pc=AC50, timeout=60.0,
            extra_env=env500)
        if not check("A.0 500us 整链运行无异常", ra["ok"] and not ra["err"],
                     str(ra["err"])):
            raise RuntimeError("A aborted")
        la = ra["log"]
        ea = ra["end"]
        check("A.1 日志确认 显示完成延迟=500us、DMA 完成延迟=500us、写日志=on",
              "显示完成延迟=500us" in la and "DMA 完成延迟=500us" in la and
              "写日志=on" in la)
        dcmds = parse_delay_cmds(la)
        ddone = parse_delay_dones(la)
        acks = pv.parse_disppdone_acks(la)
        real_acks = [a for a in acks if a["old"] != 0]
        acc25 = pv.parse_accepts(la, 0x25)
        check("A.2 显示延迟计数：延迟命令==延迟完成==vec25受理==W1C应答 "
              "（全部请求500us、实际≥500us、级0x17）",
              len(dcmds) >= 4 and len(ddone) == len(dcmds) and
              len(acc25) == len(dcmds) and len(real_acks) == len(dcmds) and
              all(c["req_us"] == 500 and c["vec"] == 0x25 and
                  c["lvl"] == 0x17 for c in dcmds) and
              all(d["req_us"] == 500 and d["actual_ns"] >= 500000 and
                  d["vec"] == 0x25 and d["lvl"] == 0x17 for d in ddone) and
              all(a["lvl"] == 0x17 and a["vec_pc"] == ISR_VEC25
                  for a in acc25),
              "kicks=%d done=%d acc25=%d acks=%d min_wait_ns=%s" %
              (len(dcmds), len(ddone), len(acc25), len(real_acks),
               min((d["actual_ns"] for d in ddone), default=None)))
        dmcmds = parse_dma_delay_cmds(la)
        dmdone = parse_dma_delay_dones(la)
        dacks = pv.parse_dispdma_acks(la)
        real_dacks = [a for a in dacks if a["old"] != 0]
        acc27 = pv.parse_accepts(la, 0x27)
        check("A.3 DMA 延迟计数：延迟命令==延迟完成==vec27受理==W1C应答 "
              "（全部请求500us、实际≥500us、级0x17）",
              len(dmcmds) >= 1 and len(dmdone) == len(dmcmds) and
              len(acc27) == len(dmcmds) and len(real_dacks) == len(dmcmds) and
              all(c["req_us"] == 500 and c["vec"] == 0x27 and
                  c["lvl"] == 0x17 and c["bit"] == 0x8000 for c in dmcmds) and
              all(d["req_us"] == 500 and d["actual_ns"] >= 500000 and
                  d["vec"] == 0x27 and d["lvl"] == 0x17 and
                  d["bit"] == 0x8000 for d in dmdone) and
              all(a["lvl"] == 0x17 and a["vec_pc"] == ISR_VEC27
                  for a in acc27),
              "kicks=%d done=%d acc27=%d acks=%d min_wait_ns=%s" %
              (len(dmcmds), len(dmdone), len(acc27), len(real_dacks),
               min((d["actual_ns"] for d in dmdone), default=None)))
        regs_ac = pv.parse_reglog(la, AC50)
        check("A.4 延迟 500us 下仍自然 call 0x17AC50（1次，task7 栈）+ 停 0x9F58BF88",
              len(regs_ac) == 1 and
              TASK7_STACK_LO <= regs_ac[0]["regs"].get("r15", 0) < TASK7_STACK_HI and
              ea["pc"] == HALT_PC and ea["cur_tcb"] == TASK7_TCB and
              TASK7_STACK_LO <= ea["tcb7_sp"] < TASK7_STACK_HI and
              ea["state_end"] == 1,
              "hits=%d pc=%s sp=%#x cur_tcb=%#x state=%#x" %
              (len(regs_ac), hex(ea["pc"]) if ea["pc"] else None,
               ea["tcb7_sp"], ea["cur_tcb"], ea["state_end"]))
        check("A.5 flag4 0x20000000 由真实 vec25 ISR 置位",
              (ea["flag4_word"] & pv.FLAG4_BIT) != 0,
              "flag4=%#x" % ea["flag4_word"])
        check_flash_chain("A", ra, mod, new_crc, fw)
        ok = ok and not FAILS

        # ---------------- B：500us 下固件进入 wai_flg 后被延迟 ISR 唤醒 --
        log("B：500us 延迟 + reglog 命中 0x13341E（wai_flg int #0x40）证明"
            "先阻塞等待、后延迟完成")
        rb = pv.Runner(workdir, "b_500us_wait").run_callback(
            mod, mode="success", disp_done=True, reglog_pc=WAIT_PC,
            timeout=60.0, extra_env=env500)
        if not check("B.0 500us 等待链运行无异常", rb["ok"] and not rb["err"],
                     str(rb["err"])):
            raise RuntimeError("B aborted")
        lb = rb["log"]
        eb = rb["end"]
        c_b = parse_delay_cmds(lb)
        d_b = parse_delay_dones(lb)
        waits = [h["steps"] for h in pv.parse_reglog(lb, WAIT_PC)]
        first_wait = None
        if c_b and waits:
            later = [w for w in waits if w > c_b[0]["step"]]
            first_wait = min(later) if later else None
        check("B.1 500us 下 0x13341E 命中（固件真实进入 wai_flg 阻塞等待）",
              len(waits) >= 1 and len(c_b) >= 4,
              "wait_hits=%d display_cmds=%d" % (len(waits), len(c_b)))
        check("B.2 语义顺序：首条延迟命令 step < 0x13341E(阻塞) step < "
              "首个延迟完成 step",
              bool(c_b and d_b and first_wait is not None and
                   c_b[0]["step"] < first_wait < d_b[0]["step"]),
              "cmd=%s wait=%s done=%s" %
              (c_b[0]["step"] if c_b else None, first_wait,
               d_b[0]["step"] if d_b else None))
        seq_ok = bool(c_b and d_b and len(c_b) == len(d_b))
        if seq_ok:
            seq_ok = all(d_b[i]["step"] < c_b[i + 1]["step"]
                         for i in range(len(c_b) - 1))
        check("B.3 每条显示命令都在上一条延迟完成后才发出（完成 step < 下一条"
              "命令 step，固件同步等待整个延迟窗口）", seq_ok,
              "pairs=%d/%d" % (len(c_b), len(d_b)))
        check("B.4 500us 等待链同样到 0x9F58BF88 且 flag4 位已置",
              eb["pc"] == HALT_PC and (eb["flag4_word"] & pv.FLAG4_BIT) != 0,
              "pc=%s flag4=%#x" %
              (hex(eb["pc"]) if eb["pc"] else None, eb["flag4_word"]))
        check_flash_chain("B", rb, mod, new_crc, fw)
        ok = ok and not FAILS

        # ---------------- C：100us 双延迟整链 ----------------
        log("C：100us 显示/DMA 延迟整链（AC50 命中）")
        rc = pv.Runner(workdir, "c_100us_full").run_callback(
            mod, mode="success", disp_done=True, reglog_pc=AC50, timeout=60.0,
            extra_env=env100)
        if not check("C.0 100us 整链运行无异常", rc["ok"] and not rc["err"],
                     str(rc["err"])):
            raise RuntimeError("C aborted")
        lc = rc["log"]
        ec = rc["end"]
        cc = parse_delay_cmds(lc)
        dc = parse_delay_dones(lc)
        acc25c = pv.parse_accepts(lc, 0x25)
        dcmdc = parse_dma_delay_cmds(lc)
        ddonec = parse_dma_delay_dones(lc)
        acc27c = pv.parse_accepts(lc, 0x27)
        check("C.1 日志确认 100us 双延迟且全部实际等待≥100us",
              "显示完成延迟=100us" in lc and "DMA 完成延迟=100us" in lc and
              cc and dc and dcmdc and ddonec and
              all(x["req_us"] == 100 for x in cc + dcmdc) and
              all(x["actual_ns"] >= 100000 for x in dc + ddonec),
              "disp=%d/%d dma=%d/%d min_wait_ns=%s" %
              (len(cc), len(dc), len(dcmdc), len(ddonec),
               min((x["actual_ns"] for x in dc + ddonec), default=None)))
        check("C.2 100us 下 vec25/vec27 计数一致、AC50 命中、停 0x9F58BF88",
              len(cc) == len(dc) == len(acc25c) >= 4 and
              len(dcmdc) == len(ddonec) == len(acc27c) >= 1 and
              len(pv.parse_reglog(lc, AC50)) == 1 and
              ec["pc"] == HALT_PC and
              (ec["flag4_word"] & pv.FLAG4_BIT) != 0,
              "disp=%d dma=%d ac50=%d pc=%s" %
              (len(cc), len(dcmdc), len(pv.parse_reglog(lc, AC50)),
               hex(ec["pc"]) if ec["pc"] else None))
        check_flash_chain("C", rc, mod, new_crc, fw)
        ok = ok and not FAILS

        # ---------------- D：默认 0 回归 ----------------
        log("D：显式 0us 延迟回归（默认行为不变，无任何延迟日志）")
        rd = pv.Runner(workdir, "d_zero_regression").run_callback(
            mod, mode="success", disp_done=True, reglog_pc=AC50, timeout=60.0,
            extra_env=env0)
        if not check("D.0 0us 回归运行无异常", rd["ok"] and not rd["err"],
                     str(rd["err"])):
            raise RuntimeError("D aborted")
        ld = rd["log"]
        ed = rd["end"]
        zcmd = pv.parse_dispdone_cmds(ld)
        zdma = pv.parse_dispdma_cmds(ld)
        zacc25 = pv.parse_accepts(ld, 0x25)
        zacc27 = pv.parse_accepts(ld, 0x27)
        check("D.1 模型日志=0us 且零条延迟命令/延迟完成日志",
              "显示完成延迟=0us" in ld and "DMA 完成延迟=0us" in ld and
              not parse_delay_cmds(ld) and not parse_delay_dones(ld) and
              not parse_dma_delay_cmds(ld) and not parse_dma_delay_dones(ld),
              "delay_cmd=%d delay_done=%d dma_delay=%d" %
              (len(parse_delay_cmds(ld)), len(parse_delay_dones(ld)),
               len(parse_dma_delay_cmds(ld))))
        check("D.2 零延迟计数与 500us 用例同构（显示%d、DMA%d、AC50、停 0x9F58BF88）" %
              (len(zcmd), len(zdma)),
              len(zcmd) == len(cc) and len(zdma) == len(dcmdc) and
              len(zacc25) == len(zcmd) and len(zacc27) == len(zdma) and
              len(pv.parse_reglog(ld, AC50)) == 1 and
              ed["pc"] == HALT_PC and
              (ed["flag4_word"] & pv.FLAG4_BIT) != 0,
              "disp=%d dma=%d ac25=%d ac27=%d ac50=%d pc=%s" %
              (len(zcmd), len(zdma), len(zacc25), len(zacc27),
               len(pv.parse_reglog(ld, AC50)),
               hex(ed["pc"]) if ed["pc"] else None))
        check_flash_chain("D", rd, mod, new_crc, fw)
        ok = ok and not FAILS

        # ---------------- E：其它 DMA 通道（vec27 共享） ----------------
        log("E：辅助 DMA 通道 0x400F0000/0x401F0000/0x400B0000 + 主通道"
            " 0x40020000 顺序触发→真实 vec27 ISR→flag/W1C")
        rs = pv.Runner(workdir, "e_aux_dma")
        try:
            rs.start(mod, disp_done=True, reglog_pc=ISR_VEC27, reglog_max=8)
            boot = rs.boot_natural()
            if not check("E.0 自然启动就绪（辅助 DMA 会话）",
                         boot["ok"], "tick=%d" % boot["tick"]):
                raise RuntimeError("E boot failed")
            g = rs.g
            text0 = read_text(rs.logf)
            check("E.1 三块辅助通道模型日志：+0x0A/+0x06 状态位与 flag 映射正确",
                  all(s in text0 for s in (
                      "DMA 辅助通道 0x400F0000 +0x100 已建模（+0x00 写非 0 触发 "
                      "→ +0x0a 状态位 0x8000，写回 W1C；vec 0x27 级 0x17，"
                      "ISR 0x042C9E 置 flag4 0x100000）",
                      "DMA 辅助通道 0x401F0000 +0x100 已建模（+0x00 写非 0 触发 "
                      "→ +0x0a 状态位 0x8000，写回 W1C；vec 0x27 级 0x17，"
                      "ISR 0x042C9E 置 flag4 0x200000）",
                      "DMA 辅助通道 0x400B0000 +0x100 已建模（+0x00 写非 0 触发 "
                      "→ +0x06 状态位 0x0080，写回 W1C；vec 0x27 级 0x17，"
                      "ISR 0x042C9E 置 flag6 0x20000）")))
            base_acc27 = len(pv.parse_accepts(text0, 0x27))
            base_isr = pv.parse_reglog(text0, ISR_VEC27)
            pre_f4 = pv.read_u32(g, FLAG4_WORD)
            pre_f6 = pv.read_u32(g, FLAG6_WORD)
            specs = [
                ("F", "0x400F0000", 0x400F0000, 0x400F000A, 0x8000,
                 FLAG4_WORD, 0x00100000, "FR-DISPDONE: DMA 辅助应答 0x400F0000",
                 False),
                ("1F", "0x401F0000", 0x401F0000, 0x401F000A, 0x8000,
                 FLAG4_WORD, 0x00200000, "FR-DISPDONE: DMA 辅助应答 0x401F0000",
                 False),
                ("B", "0x400B0000", 0x400B0000, 0x400B0006, 0x0080,
                 FLAG6_WORD, 0x00020000,
                 "FR-DISPDONE: DMA 辅助应答 0x400B0000", False),
                ("MAIN", "0x40020000", 0x40020000, 0x40020000 + 0x1FFE,
                 0x8000, FLAG4_WORD, 0x00080000,
                 "FR-DISPDONE: DMA 应答", True),
            ]
            cur_f4 = pre_f4
            cur_f6 = pre_f6
            for idx, (tag, name, base, st_addr, st_bit, flag_addr, flag_bit,
                      ack_needle, is_main) in enumerate(specs):
                pre_text = read_text(rs.logf)
                if is_main:
                    write16(g, 0x40021FFC, 0x8000)
                    write16(g, 0x40020000, 0x00C8)
                else:
                    write16(g, base, 0x0001)
                # 暂停态读目标状态位与其它通道状态（隔离）
                st_val = read16(g, st_addr)
                if is_main:
                    others = [read16(g, 0x400F000A) == 0,
                              read16(g, 0x401F000A) == 0,
                              read16(g, 0x400B0006) == 0]
                else:
                    others = [read16(g, 0x40020000 + 0x1FFE) == 0]
                    for oth in (0x400F000A, 0x401F000A, 0x400B0006):
                        if oth != st_addr:
                            others.append(read16(g, oth) == 0)
                check("E.%s.1 写触发/启动后状态@+0x%02X=0x%04x，其它通道仍0" %
                      (tag, st_addr & 0xFFFF, st_val),
                      st_val == st_bit and all(others),
                      "st=0x%04x others=%s" % (st_val, others))
                pre_acc = len(pv.parse_accepts(pre_text, 0x27))
                pre_ack = pre_text.count(ack_needle)
                g.cont()
                done_wait = wait_until(
                    lambda: len(pv.parse_accepts(read_text(rs.logf), 0x27)) >
                    pre_acc and read_text(rs.logf).count(ack_needle) > pre_ack,
                    timeout=3.0)
                time.sleep(0.08)
                g.interrupt()
                time.sleep(0.03)
                text = read_text(rs.logf)
                new_fl = pv.read_u32(g, flag_addr)
                old_fl = cur_f4 if flag_addr == FLAG4_WORD else cur_f6
                diff = new_fl & ~old_fl
                if not is_main:
                    write16(g, base, 0x0000)  # 清触发寄存器影子，避免干扰
                st_after = read16(g, st_addr)
                check("E.%s.2 真实 vec27 受理+ISR 应答 W1C 状态归零" % tag,
                      done_wait and st_after == 0,
                      "wait=%s st_after=0x%04x" % (done_wait, st_after))
                check("E.%s.3 flag@%#x 新增 0x%06x（仅本通道位）" %
                      (tag, flag_addr, flag_bit),
                      diff == flag_bit,
                      "old=%#x new=%#x diff=%#x" % (old_fl, new_fl, diff))
                if flag_addr == FLAG4_WORD:
                    cur_f4 = new_fl
                else:
                    cur_f6 = new_fl
                # 日志日志元数据检查
                if is_main:
                    cmd_ok = any(
                        c["cmd"] == 0x00C8 and c["bit"] == 0x8000 and
                        c["vec"] == 0x27 and c["lvl"] == 0x17
                        for c in pv.parse_dispdma_cmds(text))
                    ack_ok = any(
                        a["old"] == 0x8000 and a["new"] == 0
                        for a in pv.parse_dispdma_acks(text))
                else:
                    acmds = parse_aux_cmds(text)
                    aacks = parse_aux_acks(text)
                    cmd_ok = any(
                        c["name"] == name and c["base"] == base and
                        c["status_off"] == (st_addr & 0xFF) and
                        c["status_bit"] == st_bit and
                        c["status"] == st_bit and c["vec"] == 0x27 and
                        c["lvl"] == 0x17 and c["flag_id"] ==
                        (4 if flag_addr == FLAG4_WORD else 6) and
                        c["flag_bit"] == flag_bit for c in acmds)
                    ack_ok = any(
                        a["name"] == name and a["old"] == st_bit and
                        a["new"] == 0 for a in aacks)
                check("E.%s.4 日志含触发命令与 W1C 应答（old 0x%04x→0）" %
                      (tag, st_bit), cmd_ok and ack_ok,
                      "cmd_ok=%s ack_ok=%s" % (cmd_ok, ack_ok))
            textE = read_text(rs.logf)
            acc_all = pv.parse_accepts(textE, 0x27)
            isr_hits = pv.parse_reglog(textE, ISR_VEC27)
            check("E.5 总 vec27 受理=4（级 0x17、ISR 0x042C9E），主通道计数一致",
                  len(acc_all) - base_acc27 == 4 and
                  all(a["lvl"] == 0x17 and a["vec_pc"] == ISR_VEC27
                      for a in acc_all),
                  "delta=%d lvl=%s" %
                  (len(acc_all) - base_acc27,
                   sorted(set(a["lvl"] for a in acc_all))))
            new_isr = isr_hits[len(base_isr):]
            check("E.6 vec27 ISR 0x042C9E reglog 命中=4（内核栈 r15）",
                  len(new_isr) == 4 and
                  all(0x00008000 <= h["regs"].get("r15", 0) < 0x00010000
                      for h in new_isr),
                  "hits=%d r15=%s" %
                  (len(new_isr),
                   ["%#x" % h["regs"].get("r15", 0) for h in new_isr[:4]]))
            check("E.7 flag4 累积=pre|0x380000（F 0x100000 + 1F 0x200000 + "
                  "主 0x80000），flag6=pre|0x20000 且原值保留",
                  cur_f4 == (pre_f4 | 0x00380000) and
                  cur_f6 == (pre_f6 | 0x00020000) and
                  (cur_f4 & pre_f4) == pre_f4 and (cur_f6 & pre_f6) == pre_f6,
                  "flag4=%#x pre=%#x flag6=%#x pre=%#x" %
                  (cur_f4, pre_f4, cur_f6, pre_f6))
        finally:
            cleanup_runner(rs)
        ok = ok and not FAILS

        # ---------------- F：默认关对照（辅助通道不建） ----------------
        log("F：默认关 D300_DISP_DONE_IRQ 对照（写各通道地址无设备/无 vec27）")
        rf = pv.Runner(workdir, "f_aux_off")
        try:
            rf.start(mod, disp_done=False)
            bootf = rf.boot_natural()
            if not check("F.0 默认关自然启动就绪", bootf["ok"],
                         "tick=%d" % bootf["tick"]):
                raise RuntimeError("F boot failed")
            g = rf.g
            f4a = pv.read_u32(g, FLAG4_WORD)
            f6a = pv.read_u32(g, FLAG6_WORD)
            write16(g, 0x400F0000, 0x0001)
            write16(g, 0x401F0000, 0x0001)
            write16(g, 0x400B0000, 0x0001)
            write16(g, 0x40021FFC, 0x8000)
            write16(g, 0x40020000, 0x00C8)
            g.cont()
            time.sleep(0.3)
            g.interrupt()
            time.sleep(0.03)
            lf = read_text(rf.logf)
            f4b = pv.read_u32(g, FLAG4_WORD)
            f6b = pv.read_u32(g, FLAG6_WORD)
            check("F.1 默认关零变化：无 FR-DISPDONE 日志、无 vec27 受理、flag 不变",
                  "FR-DISPDONE" not in lf and
                  len(pv.parse_accepts(lf, 0x27)) == 0 and
                  f4b == f4a and f6b == f6a,
                  "log=%d acc27=%d flag4=%#x/%#x flag6=%#x/%#x" %
                  (lf.count("FR-DISPDONE"), len(pv.parse_accepts(lf, 0x27)),
                   f4a, f4b, f6a, f6b))
        finally:
            cleanup_runner(rf)
        ok = ok and not FAILS

        # ---------------- G：忙中重装 / 停机取消 / reset 语义 ----------------
        log("G：100ms 延迟设备级语义：忙中重装合并、写 0 取消 pending、"
            "system_reset 取消定时器清状态")
        rg = pv.Runner(workdir, "g_delay_semantics")
        try:
            rg.start(mod, disp_done=True,
                     extra_env={"D300_DISP_DONE_DELAY_US": "100000",
                                "D300_DISP_DMA_DELAY_US": "100000"})
            bootg = rg.boot_natural()
            if not check("G.0 100ms 延迟会话自然启动就绪", bootg["ok"],
                         "tick=%d" % bootg["tick"]):
                raise RuntimeError("G boot failed")
            g = rg.g
            base_len = len(read_text(rg.logf))
            check("G.0b 模型日志=100000us，启动期间无显示/DMA 命令",
                  "显示完成延迟=100000us" in read_text(rg.logf) and
                  "DMA 完成延迟=100000us" in read_text(rg.logf) and
                  not parse_delay_cmds(read_text(rg.logf)) and
                  not parse_dma_delay_cmds(read_text(rg.logf)))
            # G.1 显示忙中重装：cmd1 后 30ms 再写 cmd2，合并 0x24 一次到期
            write16(g, 0x40060080, 0x4600)
            g.cont()
            time.sleep(0.03)
            g.interrupt()
            time.sleep(0.02)
            write16(g, 0x40060080 + 0x100, 0x4780)
            g.cont()
            wait_until(lambda: "延迟完成" in tail_of(rg.logf, base_len),
                       timeout=1.0)
            time.sleep(0.08)
            g.interrupt()
            time.sleep(0.02)
            t1 = tail_of(rg.logf, base_len)
            c1 = parse_delay_cmds(t1)
            d1 = parse_delay_dones(t1)
            check("G.1 显示忙中重装：第2条命令忙中重装=1、pending=0x0024，"
                  "合并为一次完成 0x0024，实际等待≥100ms",
                  len(c1) == 2 and c1[1]["busy"] == 1 and
                  c1[1]["pending"] == 0x0024 and len(d1) == 1 and
                  d1[0]["bits"] == 0x0024 and d1[0]["req_us"] == 100000 and
                  d1[0]["actual_ns"] >= 100000000,
                  "cmds=%d busy=%s pending=%s done=%d bits=%s wait_ns=%s" %
                  (len(c1), [c["busy"] for c in c1],
                   [hex(c["pending"]) for c in c1], len(d1),
                   [hex(d["bits"]) for d in d1],
                   d1[0]["actual_ns"] if d1 else None))
            # G.2 DMA 忙中重装
            base2 = len(read_text(rg.logf))
            write16(g, 0x40021FFC, 0x8000)
            write16(g, 0x40020000, 0x00C8)
            g.cont()
            time.sleep(0.03)
            g.interrupt()
            time.sleep(0.02)
            write16(g, 0x40021FFC, 0x8000)
            write16(g, 0x40020000, 0x00D0)
            g.cont()
            wait_until(lambda: "DMA 延迟完成" in tail_of(rg.logf, base2),
                       timeout=1.0)
            time.sleep(0.08)
            g.interrupt()
            time.sleep(0.02)
            t2 = tail_of(rg.logf, base2)
            c2 = parse_dma_delay_cmds(t2)
            d2 = parse_dma_delay_dones(t2)
            check("G.2 DMA 忙中重装：第2条启动忙中重装=1，合并为一次 DMA 延迟"
                  "完成 #2，实际等待≥100ms",
                  len(c2) == 2 and c2[1]["busy"] == 1 and len(d2) == 1 and
                  d2[0]["n"] == 2 and d2[0]["bit"] == 0x8000 and
                  d2[0]["req_us"] == 100000 and
                  d2[0]["actual_ns"] >= 100000000,
                  "cmds=%d busy=%s done=%d wait_ns=%s" %
                  (len(c2), [c["busy"] for c in c2], len(d2),
                   d2[0]["actual_ns"] if d2 else None))
            # G.3 停机取消 pending
            base3 = len(read_text(rg.logf))
            write16(g, 0x40060080, 0x4700)
            g.cont()
            time.sleep(0.02)
            g.interrupt()
            time.sleep(0.02)
            write16(g, 0x40060080, 0x0000)
            g.cont()
            time.sleep(0.25)
            g.interrupt()
            time.sleep(0.02)
            t3 = tail_of(rg.logf, base3)
            check("G.3 写 0 停机取消延迟中的完成位 0x20（剩余 pending 0），"
                  "无延迟完成/无 vec25 受理",
                  "停机取消延迟中的完成位 0x20（剩余 pending 0x0000）" in t3 and
                  not parse_delay_dones(t3) and
                  not pv.parse_accepts(t3, 0x25),
                  "cancel=%s done=%d acc25=%d" %
                  ("停机取消延迟中的完成位 0x20（剩余 pending 0x0000）" in t3,
                   len(parse_delay_dones(t3)), len(pv.parse_accepts(t3, 0x25))))
            # G.4 reset 取消两个定时器
            base4 = len(read_text(rg.logf))
            write16(g, 0x40060080, 0x4800)
            write16(g, 0x40021FFC, 0x8000)
            write16(g, 0x40020000, 0x00E0)
            tpre = tail_of(rg.logf, base4)
            hout = rg.hmp.cmd("system_reset", wait=0.25)
            if "unknown" in hout.lower() or "invalid" in hout.lower():
                hout += rg.hmp.cmd("reset", wait=0.25)
            reset_seen = wait_until(
                lambda: "FR-DISPDONE: reset（定时器取消" in
                tail_of(rg.logf, base4), timeout=1.0)
            # 恢复运行让未取消的定时器有机会到期（若无 reset 取消则应出现完成）
            cont_ok = False
            cont_err = ""
            try:
                g.cont()
                cont_ok = True
            except Exception as exc:
                cont_err = repr(exc)
            time.sleep(0.32)
            try:
                g.interrupt()
            except Exception:
                pass
            time.sleep(0.02)
            t4 = tail_of(rg.logf, base4)
            check("G.4 system_reset 触发 reset 钩子取消两定时器并清状态，"
                  "32 万 ns 内无延迟完成（display/DMA）",
                  cont_ok and reset_seen and
                  "撤销 vec 0x25/0x27" in t4 and
                  len(parse_delay_cmds(tpre)) == 1 and
                  len(parse_dma_delay_cmds(tpre)) == 1 and
                  not parse_delay_dones(t4) and
                  not parse_dma_delay_dones(t4),
                  "cont_ok=%s%s reset_seen=%s disp_pending=%d dma_pending=%d done=%d/%d hmp=%r" %
                  (cont_ok, (" cont_err=" + cont_err) if cont_err else "",
                   reset_seen, len(parse_delay_cmds(tpre)),
                   len(parse_dma_delay_cmds(tpre)),
                   len(parse_delay_dones(t4)),
                   len(parse_dma_delay_dones(t4)), hout[-60:]))
        finally:
            cleanup_runner(rg)
        ok = ok and not FAILS
    except Exception as exc:
        log("探针中止: %s: %s" % (type(exc).__name__, exc))
        ok = False
    finally:
        if not ap_keep:
            shutil.rmtree(str(workdir), ignore_errors=True)
        else:
            log("保留临时目录: %s" % workdir)

    print("")
    print("断言：PASS=%d FAIL=%d" % (len(PASSES), len(FAILS)))
    if FAILS or not ok:
        for name in FAILS:
            print("  FAIL: %s" % name)
        return 1
    print("PASS：非零延迟（500us/100us）下完整链与 wai_flg 顺序成立；"
          "默认0无回归；三块辅助 DMA + 主通道均经真实 vec27 ISR 置 flag/W1C；"
          "忙中重装/停机取消/reset 语义正确")
    return 0


if __name__ == "__main__":
    sys.exit(main())
