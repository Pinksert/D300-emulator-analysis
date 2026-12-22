#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_ac50_screen261.py —— 屏 261 回调 0x248D66 自然进入 0x17AC50

    QEMU=/home/poohfch/qemu-w2/build-fr/qemu-system-fr \
        python3 qemu-fr/tools/probe_ac50_screen261.py [--keep]

背景（results/analysis/fw_update_ac50_context.md / ac50_vec25_natural_entry.md）：
  `0x17AC50` 有两个真实调用点：屏 267 动作回调 `0x21CB2C`（C=0x9F5BCF20，
  探针 probe_ac50_vec25.py 已覆盖）与屏 261 动作回调 `0x248D66`（C=0x9F5BDA50，
  row0 指针 0x9F5BDA70）。本探针用 `D300_DISP_DONE_IRQ=1`（d300_lcd.c 的
  显示 0x40060000 + DMA 0x40020000 + 辅助通道模型）自然驱动屏 261 回调：
  - 自然启动（CF + FAT32 修改版 Ver.1.13）、屏 266 钩子 0x21C1D8→0x17A60E
    扫描置 0x9F59F8B8=1；
  - 切屏 261 上下文 C=0x9F5BDA50，任务 7 真实栈帧进入 `0x248D66`；
  - 回调自己发显示/DMA 命令 → 模型完成 → 真实 vec 0x25/0x27 ISR →
    wai_flg 返回 → 回调经 0x248E20→0x1616F0 绘制、0x14CD16/54 DMA 搬运，
    最后 `0x248E06 ldi #0x17AC50; 0x248E0C call r12` → 记录区落盘 → 主升级
    → 停 PC=0x9F58BF88。
  - 默认关对照（不设 D300_DISP_DONE_IRQ）：任务 7 真实阻塞在 wai_flg、
    无 vec 0x25/0x27 受理、无 FR-DISPDONE 日志、flash 保持原始固件。
  - 另跑 reglog 命中轮：vec25 ISR 0x042AD2、vec27 ISR 0x042C9E、回调入口
    0x248D66、调用点 0x248E0C、0x1203CC、0x14E614。

注入边界与 probe_ac50_vec25.py 相同（不改 ROM、不 poke/setflg 替身、不跳
wai_flg；只做 CF CIS 数据、屏上下文指针与任务 7 TCB/真实栈帧 PC 槽的上下文
替身）。退出码：0=PASS，1=FAIL，2=环境/用法错误。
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
    print("[s261] 环境错误：无法导入既有探针辅助模块: %s" % exc)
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
FLAG4_QUEUE = pv.FLAG4_QUEUE
FLAG4_WORD = pv.FLAG4_WORD
FLAG4_BIT = pv.FLAG4_BIT

# 屏 261 上下文 / 回调 / 调用点
SCREEN261_C = 0x9F5BDA50
CALLBACK261 = 0x248D66
CALL_AC50_SITE = 0x248E0C
DRAW_HELPER261 = 0x248E20
ISR_VEC25 = pv.ISR_VEC25
ISR_VEC27 = pv.ISR_VEC27
AC50 = pv.AC50
RECORD_FLUSH = pv.RECORD_FLUSH
UPGRADE_JUMP = pv.UPGRADE_JUMP
REC_A_OFF = pv.REC_A_OFF
REC_B_OFF = pv.REC_B_OFF
MKT_A_OFF = pv.MKT_A_OFF
MKT_B_OFF = pv.MKT_B_OFF
REC_NONFF = pv.REC_NONFF
REC_LEN = pv.REC_LEN
MK_A = pv.MK_A
MK_B = pv.MK_B
WRITERS = pv.WRITERS
WRAPPER_LEN = pv.WRAPPER_LEN

PASSES = []
FAILS = []


def log(msg):
    print("[s261] %s" % msg, flush=True)


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    if cond:
        PASSES.append(name)
    else:
        FAILS.append(name)
    return bool(cond)


def main():
    ap_keep = "--keep" in sys.argv[1:]
    if not FW_PATH.exists() or not QEMU_PATH.exists():
        print("[s261] 环境错误：固件或 QEMU 不存在: FW=%s QEMU=%s" %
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
    workdir = Path(tempfile.mkdtemp(prefix="d300_s261_%d_" % os.getpid(),
                                    dir=str(base_tmp)))
    log("临时目录 %s" % workdir)
    ok = True
    try:
        # ---------------- S1：屏 261 主成功轮 ----------------
        log("S1：自然启动→屏266扫描 state=1→屏261上下文 C=0x9F5BDA50→"
            "真实任务7执行回调 0x248D66（D300_DISP_DONE_IRQ=1）")
        r1 = pv.Runner(workdir, "s1_s261_on").run_callback(
            mod, mode="success", disp_done=True, reglog_pc=AC50, timeout=60.0,
            screen_c=SCREEN261_C, callback=CALLBACK261)
        if not check("S1.0 屏261成功轮运行无异常", r1["ok"] and not r1["err"],
                     str(r1["err"])):
            raise RuntimeError("S1 aborted")
        b1 = r1["boot"]
        check("S1.1 自然启动 tick≥800、A: FAT32 fs=3、CIS 0x22 自然置 D442 bit5",
              b1["ok"] and b1["g843e"] == 1,
              "tick=%d fs=%d D442=%#x 843E=%#x" %
              (b1["tick"], b1["fs"], b1["d442"], b1["g843e"]))
        p1 = r1["phase1"]
        check("S1.2 屏266钩子 0x21C1D8→0x17A60E 扫描置 state=1（任务7真实上下文）",
              p1["state"] == 1 and (p1["debb"] & 0x20) != 0 and
              p1["orig_sp"] == TASK7_SP_AT_BOOT,
              "state=%#x DEBB=%#x sp=%#x %.2fs" %
              (p1["state"], p1["debb"], p1["orig_sp"], p1["elapsed"]))
        log1 = r1["log"]
        e1 = r1["end"]
        check("S1.3 日志确认显示完成模型启用（vec 0x25 级 0x17）与延迟=0us",
              "FR-DISPDONE: 0x40060000 +0x400 已建模" in log1 and
              "vec 0x25 级 0x17" in log1 and "显示完成延迟=0us" in log1)
        check("S1.3b 日志确认 DMA 主块 vec 0x27 级 0x17 与三块辅助通道已建模",
              "FR-DISPDONE: DMA 0x40020000 +0x2000 已建模" in log1 and
              "vec 0x27 级 0x17" in log1 and
              all(("DMA 辅助通道 %s +0x100 已建模" % a) in log1
                  for a in ("0x400F0000", "0x401F0000", "0x400B0000")))
        cmds = pv.parse_dispdone_cmds(log1)
        acks = pv.parse_disppdone_acks(log1)
        real_acks = [a for a in acks if a["old"] != 0]
        dcmds = pv.parse_dispdma_cmds(log1)
        dacks = pv.parse_dispdma_acks(log1)
        real_dacks = [a for a in dacks if a["old"] != 0]
        acc25 = pv.parse_accepts(log1, 0x25)
        acc27 = pv.parse_accepts(log1, 0x27)
        cmd_sum = ",".join("%s=%x" % (c["reg"], c["cmd"]) for c in cmds[:8])
        check("S1.4 屏261回调自然发显示命令（+0x80→0x4600 等，全部 vec25/级0x17/位0x20）",
              len(cmds) >= 4 and cmds[0]["reg"] == "0x80" and
              cmds[0]["cmd"] == 0x4600 and
              any(c["cmd"] & 0x4700 == 0x4700 for c in cmds[1:]) and
              all(c["vec"] == 0x25 and c["lvl"] == 0x17 and
                  c["bit"] == 0x20 for c in cmds),
              "kicks=%d head=%s" % (len(cmds), cmd_sum))
        check("S1.5 vec25 计数：真实受理==显示命令==W1C 应答，ISR 0x042AD2 级 0x17",
              len(acc25) == len(cmds) and len(real_acks) == len(cmds) and
              len(acc25) >= 4 and
              all(a["lvl"] == 0x17 and a["vec_pc"] == ISR_VEC25
                  for a in acc25),
              "accepted=%d kicks=%d real_acks=%d(all=%d) ret=%s" %
              (len(acc25), len(cmds), len(real_acks), len(acks),
               ("%x" % acc25[0]["ret"]) if acc25 else None))
        check("S1.6 vec27 计数：真实受理==DMA 命令==W1C 应答，ISR 0x042C9E 级 0x17",
              len(dcmds) >= 1 and len(acc27) == len(dcmds) and
              len(real_dacks) == len(dcmds) and
              all(c["vec"] == 0x27 and c["lvl"] == 0x17 and
                  c["bit"] == 0x8000 for c in dcmds) and
              all(a["lvl"] == 0x17 and a["vec_pc"] == ISR_VEC27
                  for a in acc27),
              "dma_kicks=%d acc27=%d acks=%d lvl=%s" %
              (len(dcmds), len(acc27), len(real_dacks),
               sorted(set(a["lvl"] for a in acc27))))
        check("S1.7 flag4 0x20000000 被真实 ISR set_flg 置位",
              (e1["flag4_word"] & FLAG4_BIT) != 0,
              "flag4@%#x=%#x pre=%#x" %
              (FLAG4_WORD, e1["flag4_word"], r1["pre_flag4"]))
        regs_ac = pv.parse_reglog(log1, AC50)
        check("S1.8 屏261回调自然 call 0x17AC50（命中1次，task7 栈 r15∈0x9F805xxx）",
              len(regs_ac) == 1 and
              TASK7_STACK_LO <= regs_ac[0]["regs"].get("r15", 0) < TASK7_STACK_HI,
              "hits=%d%s" %
              (len(regs_ac),
               (" ps=%#x r15=%#x" % (regs_ac[0]["ps"],
                                     regs_ac[0]["regs"].get("r15", 0)))
               if regs_ac else ""))
        check("S1.9 升级例程到达 SDRAM 0x9F58BF88 终端自旋",
              e1["pc"] == HALT_PC,
              "pc=%s elapsed_phase2=%.2fs" %
              (hex(e1["pc"]) if e1["pc"] else None, r1["elapsed_phase2"]))
        check("S1.10 终态 current TCB=任务7 且真实 SP 未替换、state=1",
              e1["cur_tcb"] == TASK7_TCB and
              e1["tcb7_sp"] == TASK7_SP_AT_BOOT and e1["state_end"] == 1,
              "cur_tcb=%#x tcb7_sp=%#x state_end=%#x" %
              (e1["cur_tcb"], e1["tcb7_sp"], e1["state_end"]))
        out1 = r1["flash_out"]
        low7 = out1[:FW_SIZE] if len(out1) >= FW_SIZE else out1
        check("S1.11 flash 8MB：低7MB=修改版源，上1MB 记录区已落盘、CRC 正确",
              len(out1) == FLASH_SIZE and low7 == mod and
              sum(1 for x in out1[FW_SIZE:] if x != 0xFF) > 40000 and
              out1[VER_FILE_OFF:VER_FILE_OFF + 9] == b"Ver.1.13 " and
              struct.unpack(">H", out1[CRC_OFF:CRC_OFF + 2])[0] == new_crc,
              "len=%d low7_sha=%s upper_nonff=%d ver=%r" %
              (len(out1), hashlib.sha256(low7).hexdigest()[:12],
               sum(1 for x in out1[FW_SIZE:] if x != 0xFF),
               out1[VER_FILE_OFF:VER_FILE_OFF + 9]))
        recA = out1[REC_A_OFF:REC_A_OFF + 0x10000]
        recB = out1[REC_B_OFF:REC_B_OFF + 0x10000]
        mkA = out1[MKT_A_OFF:MKT_A_OFF + 24]
        mkB = out1[MKT_B_OFF:MKT_B_OFF + 24]
        diffs = [i for i in range(len(recA)) if recA[i] != recB[i]]
        check("S1.12 记录区 0x740000/0x750000 各 24100B（aa55 头 01/02）+索引表",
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
        exp_cb = fw[CALLBACK261 - 0x40000:CALLBACK261 - 0x40000 + 12].hex()
        exp_wrap = [fw[a - 0x40000:a - 0x40000 + WRAPPER_LEN].hex()
                    for a in WRITERS]
        check("S1.13 运行态 ROM 未改写：0x248D66 与记录区包装字节==原固件",
              e1["rom_cb"] == exp_cb and e1["rom_wrappers"] == exp_wrap and
              "FR: poke" not in log1 and "FR-CALL" not in log1,
              "cb=%s" % e1["rom_cb"][:12])
        er1 = len(re.findall(r"FR-FLASH: 擦除扇区", log1))
        pg1 = len(re.findall(r"FR-FLASH: 编程", log1))
        ign1 = len(re.findall(r"FR-FLASH: 忽略非命令写", log1))
        busy1 = log1.count("忙时写忽略") + log1.count("WARNING store while busy")
        check("S1.14 flash 日志含擦除/编程、8MB 模型启用且无忽略/失步",
              er1 > 0 and pg1 > 0 and ign1 == 0 and busy1 == 0 and
              "FR-FLASH: 模型启用 base=0x00040000 size=0x800000" in log1,
              "erase_log=%d prog_log=%d ignored=%d busy=%d" %
              (er1, pg1, ign1, busy1))
        ok = ok and not FAILS

        # ---------------- S2：默认关对照（D300_DISP_DONE_IRQ 未设） --------
        log("S2：同流程但默认关 D300_DISP_DONE_IRQ（屏261 回调阻塞对照）")
        r2 = pv.Runner(workdir, "s2_s261_off_stall").run_callback(
            mod, mode="stall", disp_done=False, reglog_pc=None, timeout=10.0,
            screen_c=SCREEN261_C, callback=CALLBACK261)
        if not check("S2.0 屏261默认关对照轮运行无异常",
                     r2["ok"] and not r2["err"], str(r2["err"])):
            raise RuntimeError("S2 aborted")
        check("S2.1 自然启动就绪且屏266扫描仍置 state=1",
              r2["boot"]["ok"] and r2["phase1"]["state"] == 1,
              "tick=%d state=%#x" %
              (r2["boot"]["tick"], r2["phase1"]["state"]))
        log2 = r2["log"]
        acc2 = pv.parse_accepts(log2, 0x25)
        check("S2.2 默认路径零变化：无 vec0x25/0x27 受理、无 FR-DISPDONE 日志",
              len(acc2) == 0 and "FR-DISPDONE" not in log2 and
              len(pv.parse_accepts(log2, 0x27)) == 0,
              "accepted=%d dispdone_log=%d" %
              (len(acc2), log2.count("FR-DISPDONE")))
        e2 = r2["end"]
        check("S2.3 任务7 真实阻塞在 flag4 等待队列（队首=任务7、waitpat=0x20000000、位未置）",
              e2["flag4_head"] == TASK7_TCB and
              e2["tcb7_waitpat"] == FLAG4_BIT and
              (e2["flag4_word"] & FLAG4_BIT) == 0,
              "queue_head=%#x waitpat=%#x flag4=%#x" %
              (e2["flag4_head"], e2["tcb7_waitpat"], e2["flag4_word"]))
        out2 = r2["flash_out"]
        check("S2.4 默认路径未进 0x17AC50：PC 未到 0x9F58BF88、state 仍1、flash 低7MB=原版",
              e2["pc"] != HALT_PC and e2["state_end"] == 1 and
              len(out2) >= FW_SIZE and out2[:FW_SIZE] == fw,
              "pc=%s state=%#x flash_len=%d" %
              (hex(e2["pc"]) if e2["pc"] else None, e2["state_end"],
               len(out2)))
        ok = ok and not FAILS

        # ---------------- S3–S8：关键 PC 命中轮 ----------------
        hit_specs = [
            ("S3", "042ad2_isr", ISR_VEC25,
             "S3.1 命中 vec25 ISR 0x042AD2（屏261真实流程，内核栈）", True),
            ("S4", "042c9e_dma_isr", ISR_VEC27,
             "S4.1 命中 vec27 DMA ISR 0x042C9E（屏261真实流程，内核栈）", True),
            ("S5", "248d66_cb", CALLBACK261,
             "S5.1 命中屏261 回调入口 0x248D66（task7 真实栈）", False),
            ("S6", "248e0c_call", CALL_AC50_SITE,
             "S6.1 命中 0x248E0C（rowptr 检查通过后 call r12→0x17AC50）", False),
            ("S7", "1203cc_flush", RECORD_FLUSH,
             "S7.1 命中 0x1203CC（屏261整链记录区落盘）", False),
            ("S8", "14e614_upg", UPGRADE_JUMP,
             "S8.1 命中 0x14E614（屏261整链主升级跳转）", False),
        ]
        for tag, name, pc, label, is_isr in hit_specs:
            log("%s：reglog 命中验证 0x%06X" % (tag, pc))
            r = pv.Runner(workdir, "%s_%s" % (tag.lower(), name)).run_callback(
                mod, mode="hit", disp_done=True, reglog_pc=pc, timeout=20.0,
                screen_c=SCREEN261_C, callback=CALLBACK261)
            regs = pv.parse_reglog(r.get("log", ""), pc)
            r15 = regs[0]["regs"].get("r15", 0) if regs else 0
            if is_isr:
                stack_ok = 0x00008000 <= r15 < 0x00010000
            else:
                stack_ok = TASK7_STACK_LO <= r15 < TASK7_STACK_HI
            check(label,
                  r["ok"] and r.get("hit") and len(regs) >= 1 and stack_ok,
                  "hits=%d%s err=%s" %
                  (len(regs), (" r15=%#x" % r15) if regs else "", r["err"]))
    except Exception as exc:
        log("探针中止: %s" % exc)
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
    print("PASS：屏 261 回调 0x248D66 自然跑完整条绘制/DMA 链并 call 0x17AC50，"
          "停 0x9F58BF88；默认关仍阻塞")
    return 0


if __name__ == "__main__":
    sys.exit(main())
