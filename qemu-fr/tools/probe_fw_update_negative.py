#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_fw_update_negative.py —— D300 B 段固件升级负路径 / 失败边界活体探针

    python3 qemu-fr/tools/probe_fw_update_negative.py

只新增本探针：不修改 QEMU、固件、既有探针与全局 fw_full_src.img。
每个用例都在独立临时目录内自建 4 GiB 稀疏 FAT32 CF 镜像与 8 MB 初始
flash 镜像（7MB 固件 + 1MB 0xFF 记录区），使用唯一端口 / monitor socket / 日志，结束只清理自己启动的
qemu-system-fr 进程与自己的临时文件。

覆盖（全部在 d300-b 客户机内真实执行，除非标注为镜像准备）：
  A. 缺升级文件（OR 0x20 放行预检后仍走完整 0x17A60E 扫描）：
       A1 根目录无 B300????.BIN（只有 NIKON001.DSC/DCIM）
       A2 根目录文件名小写 `b3000112.bin`
       A3 仅 B3000111.BIN（观察 B300????.BIN 通配与版本校验边界）
  B. CRC / 内容损坏：
       修改版 Ver.1.13 基础上把版本串改为 Ver.1.14 但不重算 CRC，
       走真实状态机 0x17A60E→0x17AC50：读包 0x17AE04 成功后 CRC 0x125A42 != 0，
       固件在 0x17ACEC 前跳到 0x17ADEC 退出，未进入 0x17AE82/0x14E614。
  C. 头部 / 版本异常：
       C1 目录大小字段为 0x6FFFFF（拒绝在 fs_open 之前，0 条升级 ATA）
       C2 签名字段翻转 1 字节（E300FirmwareSignature，2 条头读后拒绝）
       C3 版本串改为 Ver.9.99 且重算 CRC（观察更新器是否比较版本语义）
  D. 预检失败 + 正向对照：
       D1 忠实配置不 OR D442 bit5：0x17A71A=0 且 0x17A60E=0，零升级 ATA
       D2 OR D442 bit5 后同样注入到 CRC：0x17A60E=1 / 0x17AE04=1 / 0x125A42=0
  E. 所有用例共同安全断言：
       flash 镜像逐字节不变（diff=0）、日志无 FR-FLASH 擦除/编程、
       无 FR-FWPEER 应答 / FR-EXPEED-B 帧、PC 不进入 0x9F58BF88 升级自旋、
       本探针启动的子进程全部退出。

退出码：0=全部 PASS，1=存在 FAIL，2=环境/输入错误。
"""
import argparse
import binascii
import hashlib
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import probe_natural_fat32 as pnf     # noqa: E402
import probe_fw_update as pfu         # noqa: E402
import probe_fw_update_full as pf     # noqa: E402

SECTOR = pnf.SECTOR
BASE = 0x00040000
FW_SIZE = 0x00700000
FLASH_SIZE = 0x00800000             # 整颗 8MB 芯片（低 7MB 固件区 + 上 1MB 记录区）
SIG_PTR_OFF = pfu.SIG_OFF              # 0x0AFBF4：指向签名字符串的指针
VER_PTR_OFF = pfu.VER_OFF              # 0x0AFBF0：指向版本串的指针
VER_ADDR = 0x001C2C50
VER_FILE_OFF = VER_ADDR - BASE         # 0x182C50：版本串实际文件偏移
CRC_OFF = 0x006FFFFE
HALT_PC = pf.HALT_PC
TRAMP_BASE = pf.TRAMP_BASE
SLOT_BASE = pf.SLOT_BASE
SENTINEL = pf.SENTINEL
ACTIVE_PROFILE = "sst"      # main() 中按 --flash-profile / D300_FLASH_PROFILE 覆盖
D442_ADDR = 0x9F58D442
STATE_ADDR = 0x9F59F8B8
PATH_ADDR = 0x9F59F90A
VERBUF_ADDR = 0x9F59F8EA
STAGE_ADDR = 0x80000000
ROOT_LBA = pfu.cluster_to_lba(2)
FILE_LBA = pfu.cluster_to_lba(5)

CMD_RE = re.compile(r"FR-CF: ch0 CMD=0x([0-9A-Fa-f]+) LBA=(\d+) CNT=(\d+)")
REG_RE = re.compile(
    r"FR: REG pc=0x([0-9a-fA-F]+) ps=0x([0-9a-fA-F]+)(.*?)"
    r"（第 (\d+) 次 steps=(\d+)）")


def crc16(data):
    """CRC16/XMODEM（init=0），与 probe_fw_update_full / faults 一致。"""
    return binascii.crc_hqx(data, 0)


def sha12(data):
    return hashlib.sha256(data).hexdigest()[:12]


def patch_bytes(path, offset, data):
    with open(path, "r+b") as f:
        f.seek(offset)
        f.write(data)


def root_entry_off(index):
    return ROOT_LBA * SECTOR + index * 32


def build_image(path, payload):
    """按 probe_fw_update.build_fw_image 的固定布局构建 4 GiB 稀疏镜像。"""
    pfu.build_fw_image(path, payload)


def patch_root_name(path, name8, ext3=None):
    off = root_entry_off(2)
    if ext3 is None:
        patch_bytes(path, off, name8)
    else:
        patch_bytes(path, off, name8.ljust(8)[:8] + ext3.ljust(3)[:3])


def patch_root_size(path, size):
    patch_bytes(path, root_entry_off(2) + 28, struct.pack("<I", size))


def hide_root_file(path):
    patch_bytes(path, root_entry_off(2), b"\x00" * 32)


def make_flash_image(path):
    """用原始 B3000112.bin（7 MiB）预置 8MB 持久化 flash 初始内容（记录区 1MB 为 0xFF）。"""
    data = open(pnf.FW, "rb").read()
    assert len(data) == FW_SIZE, "初始固件大小异常: %#x" % len(data)
    data += b"\xFF" * (FLASH_SIZE - FW_SIZE)
    with open(path, "wb") as f:
        f.write(data)
    return data


def start_qemu(env, log, mon_sock, bios, port, reglog_pc=None):
    """与 probe_fw_update_full.start_qemu 同参数，仅额外支持 reglog 观测。"""
    try:
        os.remove(log)
    except OSError:
        pass
    try:
        os.remove(mon_sock)
    except OSError:
        pass
    cmd = [pnf.QEMU, "-M", "d300-b"]
    if bios is not None:
        cmd += ["-bios", bios]
    cmd += ["-S",
            "-gdb", "tcp:127.0.0.1:%d" % port,
            "-display", "none", "-serial", "none",
            "-monitor", "unix:%s,server=on,wait=off" % mon_sock,
            "-d", "unimp,guest_errors", "-D", log,
            "-global", "fr-cpu.setflg-on-pc=0x17AEC4",
            "-global", "fr-cpu.setflg-id=3",
            "-global", "fr-cpu.setflg-bits=0x4000"]
    if reglog_pc is not None:
        cmd += ["-global", "fr-cpu.reglog-on-pc=0x%08X" % reglog_pc,
                "-global", "fr-cpu.reglog-max=8"]
    return subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


class Mon(pf.Hmp):
    def words(self, addr, n, wait=0.08):
        txt = self.cmd("xp /%dwx 0x%x" % (n, addr), wait=wait)
        vals = []
        for line in txt.splitlines():
            vals += [int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{8})\b", line)]
        if vals and vals[0] == (addr & ~3) and len(vals) > n:
            vals = vals[1:]
        if len(vals) < n:
            time.sleep(0.1)
            txt = self.cmd("xp /%dwx 0x%x" % (n, addr), wait=0.15)
            vals = []
            for line in txt.splitlines():
                vals += [int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{8})\b", line)]
            if vals and vals[0] == (addr & ~3) and len(vals) > n:
                vals = vals[1:]
        return tuple(vals[:n]) + (0,) * max(0, n - len(vals))

    def u32(self, addr):
        return self.words(addr, 1)[0]

    def bytes(self, addr, n):
        start = addr & ~3
        end = (addr + n + 3) & ~3
        ws = self.words(start, (end - start) // 4)
        raw = b"".join(struct.pack(">I", w) for w in ws)
        return raw[addr - start:addr - start + n]

    def sentinel_set(self):
        return self.u32(SENTINEL) == 0xDEADBEEF

    def slots(self, n=8):
        vals = []
        txt = self.cmd("xp /%dwx 0x%x" % (n, SLOT_BASE), wait=0.1)
        for line in txt.splitlines():
            vals += [int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{8})\b", line)]
        if vals and vals[0] == SLOT_BASE:
            vals = vals[1:]
        return tuple(vals[:n]) + (0,) * max(0, n - len(vals))


def hijack_tid1(g, seq):
    pf.write_mem(g, TRAMP_BASE, pf.make_tramp(seq))
    for i in range(8):
        pf.write_u32(g, SLOT_BASE + i * 4, 0xAAAAAAAA)
    pf.write_u32(g, SENTINEL, 0)
    t1_sp = pf.read_u32(g, pf.TID1_TCB + 0x18)
    t1_tw0 = pf.read_u32(g, pf.TID1_TCB + 0x00)
    t1_tw1 = pf.read_u32(g, pf.TID1_TCB + 0x04)
    pf.write_u32(g, t1_tw1 + 0x00, t1_tw0)
    pf.write_u32(g, t1_tw0 + 0x04, t1_tw1)
    pf.write_u32(g, pf.TID1_TCB + 0x08, 1)
    pf.write_u32(g, t1_sp, TRAMP_BASE)
    pf.write_u32(g, pf.TID1_TCB + 0x00, pf.READY_HEAD_14)
    pf.write_u32(g, pf.TID1_TCB + 0x04, pf.READY_HEAD_14)
    pf.write_u32(g, pf.READY_HEAD_14 + 0x00, pf.TID1_TCB)
    pf.write_u32(g, pf.READY_HEAD_14 + 0x04, pf.TID1_TCB)
    pf.write_u32(g, pf.READY_BITMAP,
                 pf.read_u32(g, pf.READY_BITMAP) |
                 (0x80000000 >> (pf.TID1_PRI - 1)))
    pf.write_mem(g, 0x44, b"\x01")


def parse_reglog(text, pc):
    out = []
    for m in REG_RE.finditer(text):
        if int(m.group(1), 16) != pc:
            continue
        regs = {}
        for rm in re.finditer(r"\b(r\d+)=0x([0-9a-fA-F]+)", m.group(3)):
            regs[rm.group(1)] = int(rm.group(2), 16)
        out.append({"ps": int(m.group(2), 16), "regs": regs,
                    "nth": int(m.group(4)), "steps": int(m.group(5))})
    return out


def log_cmds(txt):
    return [(a.upper(), int(b), int(c)) for a, b, c in CMD_RE.findall(txt)]


def run_injected(name, img, flash_path, seq, tmpdir, or_d442=False,
                 reglog_pc=None, wait_s=45.0):
    """自然启动 800 tick →（可选 OR D442 bit5）→ 注入 seq → 等哨兵。"""
    log = os.path.join(tmpdir, name + ".log")
    mon_sock = os.path.join("/tmp", "d300_fwneg_%d_%s.sock" % (os.getpid(), name))
    port = pnf.free_port()
    env = pnf.base_env(
        D300_CF="1", D300_CF_IMG=img, D300_CF_LOG="1",
        D300_SER50_IRQ="1", D300_DISPATCH="1",
        D300_TIMER_TICK="1", D300_TIMER_MS="2", D300_TIMER_LVL="0x12",
        D300_TIMER_MAX="800",
        D300_FW_STAGE="1", D300_FLASH="1", D300_FLASH_LOG="1",
        D300_FLASH_IMG=flash_path,
        D300_FLASH_PROFILE=pfu.flash_profile_env(ACTIVE_PROFILE),
        D300_FW_PEER="1", D300_FW_PEER_LOG="1",
        D300_FW_DEV="1", D300_EXPEED="1", D300_EXPEED_BUS_OTHER="1",
        D300_COLD_RESET="1", D300_COLD_RESET_LOG="1",
    )
    t0 = time.time()
    proc = start_qemu(env, log, mon_sock, pnf.FW, port, reglog_pc=reglog_pc)
    pid = proc.pid
    g = None
    res = {"name": name, "pid": pid, "port": port, "elapsed": 0.0}
    try:
        g = pnf.Gdb(port)
        g.cont()
        done_boot = False
        dl = time.time() + 30.0
        while time.time() < dl:
            if proc.poll() is not None:
                raise AssertionError("QEMU 启动阶段提前退出 rc=%s" % proc.returncode)
            try:
                txt = open(log, encoding="utf-8", errors="replace").read()
            except OSError:
                txt = ""
            m = re.findall(r"FR-TICK:.*\(#(\d+)\)", txt)
            if m and int(m[-1]) >= 800:
                done_boot = True
                break
            time.sleep(0.05)
        if not done_boot:
            raise AssertionError("800 tick 未完成")
        g.interrupt()
        vol = g.read(0x9F5AF21C + 0x33, 1)[0]
        res["fs"] = vol
        if vol != 3:
            raise AssertionError("A: 未挂载为 FAT32 (fs=%d)" % vol)

        pre_txt = open(log, encoding="utf-8", errors="replace").read()
        pre_cmds = log_cmds(pre_txt)
        pre_writes = len(re.findall(r"DMA WRITE", pre_txt))
        res["pre_peer"] = pre_txt.count("FR-FWPEER: 应答")
        res["pre_expeed"] = pre_txt.count("FR-EXPEED-B: 帧")
        res["d442_before"] = pf.read_u32(g, D442_ADDR) >> 24

        if or_d442:
            pf.write_mem(g, D442_ADDR,
                         bytes([g.read(D442_ADDR, 1)[0] | 0x20]))

        hijack_tid1(g, seq)
        g.cont()

        hmp = Mon(mon_sock)
        hit = False
        dl = time.time() + wait_s
        while time.time() < dl:
            if proc.poll() is not None:
                raise AssertionError("注入期间 QEMU 退出 rc=%s" % proc.returncode)
            try:
                if hmp.sentinel_set():
                    hit = True
                    break
            except OSError:
                pass
            time.sleep(0.12)
        res["sentinel"] = hit
        if not hit:
            raise AssertionError("%.1fs 内未到达哨兵" % wait_s)
        time.sleep(0.15)

        res["final_pc"] = hmp.pc()
        res["slots"] = hmp.slots(len([x for x in seq if not isinstance(x, tuple)]))
        res["state"] = hmp.u32(STATE_ADDR)
        res["path"] = hmp.bytes(PATH_ADDR, 32).split(b"\x00")[0]
        res["ver"] = hmp.bytes(VERBUF_ADDR, 32).split(b"\x00")[0]
        res["stage_head"] = hmp.bytes(STAGE_ADDR, 32)
        res["d442_after"] = hmp.bytes(D442_ADDR, 1)[0]
    finally:
        if g is not None:
            try:
                g.close()
            except Exception:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    pass
        try:
            if os.path.exists(mon_sock):
                os.remove(mon_sock)
        except OSError:
            pass
        res["child_gone"] = proc.poll() is not None
        res["elapsed"] = time.time() - t0
        try:
            res["log"] = open(log, encoding="utf-8", errors="replace").read()
        except OSError:
            res["log"] = ""
        res["rc"] = proc.returncode

    post_txt = res["log"]
    post_cmds = log_cmds(post_txt)
    res["pre_cmds"] = pre_cmds
    res["new_cmds"] = post_cmds[len(pre_cmds):]
    res["new_writes"] = len(re.findall(r"DMA WRITE", post_txt)) - pre_writes
    res["new_peer"] = post_txt.count("FR-FWPEER: 应答") - res.get("pre_peer", 0)
    res["new_expeed"] = post_txt.count("FR-EXPEED-B: 帧") - res.get("pre_expeed", 0)
    return res


class Reporter:
    def __init__(self):
        self.total = 0
        self.failed = 0
        self.records = []

    def check(self, name, cond, detail=""):
        self.total += 1
        tag = "PASS" if cond else "FAIL"
        if not cond:
            self.failed += 1
        print("%s  %-62s%s" % (tag, name, ("  " + detail) if detail else ""))
        self.records.append((tag, name, detail))
        return bool(cond)


def flash_facts(rep, prefix, res, before_bytes, after_path):
    after = open(after_path, "rb").read()
    same = after == before_bytes
    diff = 0 if same else sum(1 for a, b in zip(before_bytes, after) if a != b) + abs(len(after) - len(before_bytes))
    log = res.get("log", "")
    erase = ("FR-FLASH: 擦除扇区" in log or "FR-FLASH: 整片擦除" in log or
             "FR-FLASH: 编程" in log)
    rep.check(prefix + " flash 模型启用且日志无擦除/编程",
              "FR-FLASH: 模型启用" in log and not erase,
              "erase_or_prog=%s" % erase)
    rep.check(prefix + " D300_FLASH_IMG 逐字节不变 (diff=0)",
              same,
              "diff=%d sha %s->%s" % (diff, sha12(before_bytes), sha12(after)))
    rep.check(prefix + " 注入后无新增 FR-FWPEER 应答 / FR-EXPEED-B 帧",
              res.get("new_peer", 0) == 0 and res.get("new_expeed", 0) == 0,
              "peer=%d expeed=%d" % (res.get("new_peer", -1), res.get("new_expeed", -1)))
    pc = res.get("final_pc")
    rep.check(prefix + " PC 未进入 0x9F58BF88 升级自旋（停在跳板自旋）",
              pc is not None and pc != HALT_PC and
              TRAMP_BASE <= pc < TRAMP_BASE + 0x200,
              "pc=%s" % (hex(pc) if pc is not None else None))
    rep.check(prefix + " 本探针 QEMU 子进程已退出（无残留）",
              bool(res.get("child_gone")),
              "pid=%s rc=%s" % (res.get("pid"), res.get("rc")))


def main():
    ap = argparse.ArgumentParser(description="D300 固件升级负路径探针")
    ap.add_argument("--flash-profile", default="",
                    help="sst（默认，不传 D300_FLASH_PROFILE）| spansion_gl064a")
    ap.add_argument("--only", default="", help="只跑指定用例（逗号分隔）")
    ap.add_argument("--keep", action="store_true", help="保留临时镜像/日志")
    args = ap.parse_args()

    global ACTIVE_PROFILE
    ACTIVE_PROFILE, _rest = pfu.parse_flash_profile(sys.argv[1:])
    if ACTIVE_PROFILE != "sst":
        print("INFO  flash profile = %s" % ACTIVE_PROFILE)

    if not os.path.exists(pnf.FW) or not os.path.exists(pnf.QEMU):
        print("缺少固件或 QEMU: FW=%s QEMU=%s" % (pnf.FW, pnf.QEMU))
        return 2
    fw = open(pnf.FW, "rb").read()
    if len(fw) != FW_SIZE:
        print("固件大小异常: %d" % len(fw))
        return 2
    os.makedirs(pnf.WORK, exist_ok=True)
    # 检查现成共享镜像存在（只读检查，不修改、不依赖）
    shared = os.path.join(pnf.WORK, "fw_full_src.img")
    print("INFO  共享镜像 %s: %s" % (shared, "存在（只读检查，不修改）" if os.path.exists(shared) else "不存在（本探针自建独立镜像）"))

    # 修改版 Ver.1.13（版本串 + 重算 CRC）
    mod = bytearray(fw)
    mod[VER_FILE_OFF:VER_FILE_OFF + 9] = b"Ver.1.13 "
    new_crc = crc16(bytes(mod[:CRC_OFF]))
    struct.pack_into(">H", mod, CRC_OFF, new_crc)
    mod = bytes(mod)
    assert binascii.crc_hqx(fw[:CRC_OFF], 0) == struct.unpack(">H", fw[CRC_OFF:CRC_OFF + 2])[0]

    # CRC 损坏：版本串改为 Ver.1.14 但不重算 CRC
    badcrc = bytearray(mod)
    badcrc[VER_FILE_OFF + 7] = ord("4")
    badcrc = bytes(badcrc)

    # 签名篡改：翻转签名字符串第 1 字节
    badsig = bytearray(mod)
    sig_ptr = struct.unpack(">I", mod[SIG_PTR_OFF:SIG_PTR_OFF + 4])[0]
    sig_off = sig_ptr - BASE
    badsig[sig_off] ^= 0x01
    badsig = bytes(badsig)

    # 版本语义不校验：任意 9 字节 + 重算 CRC
    badver = bytearray(mod)
    badver[VER_FILE_OFF:VER_FILE_OFF + 9] = b"Ver.9.99 "
    struct.pack_into(">H", badver, CRC_OFF, crc16(bytes(badver[:CRC_OFF])))
    badver = bytes(badver)

    stock111 = None
    if os.path.exists(pnf.STOCK_FW):
        d = open(pnf.STOCK_FW, "rb").read()
        if len(d) == FW_SIZE:
            stock111 = d
    if stock111 is None:
        print("WARN  缺少 data/B3000111.bin，将用 mod 内容作为 B3000111.BIN 载荷")

    tmp = tempfile.mkdtemp(prefix="fwneg_%d_" % os.getpid(), dir=pnf.WORK)
    print("INFO  临时目录: %s" % tmp)
    only = set(x.strip() for x in args.only.split(",") if x.strip())
    rep = Reporter()
    t_start = time.time()
    flash_initial = None
    try:
        # 预置 8 MiB 原始 flash 镜像模板（7MB 固件 + 1MB 0xFF 记录区）
        flash_tpl = os.path.join(tmp, "flash_initial.bin")
        flash_initial = make_flash_image(flash_tpl)

        def make_flash(tag):
            p = os.path.join(tmp, "flash_%s.bin" % tag)
            shutil.copyfile(flash_tpl, p)
            return p

        images = {}

        def prepare(tag, payload, patch=None):
            p = os.path.join(tmp, "cf_%s.img" % tag)
            build_image(p, payload)
            if patch:
                patch(p)
            images[tag] = p
            return p

        def want(tag):
            return not only or tag in only

        # ---------- A1. 缺文件：根目录无 B300????.BIN ----------
        if want("missing_none"):
            img = prepare("missing_none", mod, hide_root_file)
            fl = make_flash("missing_none")
            r = run_injected("missing_none", img, fl, [0x17A60E], tmp, or_d442=True)
            print("  [data] %s slots=%s state=%s path=%r new_cmds=%d writes=%d d442=%02x->%02x" %
                  ("missing_none", [hex(x) for x in r["slots"]], r["state"], r["path"],
                   len(r["new_cmds"]), r["new_writes"], r["d442_before"], r["d442_after"]))
            rep.check("A1. 无升级文件：0x17A60E 返回 0", r["slots"][0] == 0, "ret=%#x" % r["slots"][0])
            rep.check("A1. 无升级文件：状态 0x9F59F8B8 保持 0", r["state"] == 0, "state=%#x" % r["state"])
            rep.check("A1. 无升级文件：未拼接 B300 路径", b"B300" not in r["path"], repr(r["path"]))
            rep.check("A1. 无升级文件：未读取升级文件数据区 LBA>=%d 且零写" %
                      FILE_LBA,
                      all(lba < FILE_LBA for _, lba, _ in r["new_cmds"]) and
                      all(c == "20" for c, _, _ in r["new_cmds"]) and r["new_writes"] == 0,
                      "new_cmds=%r" % (r["new_cmds"][:4],))
            rep.check("A1. 无升级文件：D442 bit5 已由探针 OR 为 1 且预检输入满足",
                      (r["d442_after"] & 0x20) != 0, "D442=0x%02x" % r["d442_after"])
            flash_facts(rep, "A1.", r, flash_initial, fl)

        # ---------- A2. 大小写错误：小写 b3000112.bin ----------
        if want("missing_lower"):
            img = prepare("missing_lower", mod, lambda p: patch_root_name(p, b"b3000112"))
            fl = make_flash("missing_lower")
            r = run_injected("missing_lower", img, fl, [0x17A60E], tmp, or_d442=True)
            print("  [data] missing_lower slots=%s state=%s path=%r new_cmds=%d" %
                  ([hex(x) for x in r["slots"]], r["state"], r["path"], len(r["new_cmds"])))
            rep.check("A2. 小写文件名：0x17A60E 返回 0（大小写敏感）",
                      r["slots"][0] == 0, "ret=%#x" % r["slots"][0])
            rep.check("A2. 小写文件名：状态保持 0", r["state"] == 0, "state=%#x" % r["state"])
            rep.check("A2. 小写文件名：未读取升级文件数据区且零写",
                      all(lba < FILE_LBA for _, lba, _ in r["new_cmds"]) and r["new_writes"] == 0,
                      "new_cmds=%r" % (r["new_cmds"][:4],))
            flash_facts(rep, "A2.", r, flash_initial, fl)

        # ---------- A3. 仅 B3000111.BIN（记录通配/版本边界） ----------
        if want("only_b3000111"):
            img = prepare("only_b3000111", stock111 or mod,
                          lambda p: patch_root_name(p, b"B3000111"))
            fl = make_flash("only_b3000111")
            r = run_injected("only_b3000111", img, fl, [0x17A60E], tmp, or_d442=True)
            print("  [data] only_b3000111 slots=%s state=%s path=%r ver=%r new_cmds=%d" %
                  ([hex(x) for x in r["slots"]], r["state"], r["path"], r["ver"],
                   len(r["new_cmds"])))
            # 实测固件模式为 B300????.BIN 且 0x17B71A 不比较版本号：
            # 只要 7 MiB + 签名 + 9 字节版本可读，B3000111.BIN 也会被接受。
            rep.check("A3. 仅 B3000111.BIN：实测被通配模式接受（0x17A60E=1, state=1）",
                      r["slots"][0] == 1 and r["state"] == 1,
                      "ret=%#x state=%#x" % (r["slots"][0], r["state"]))
            rep.check("A3. 仅 B3000111.BIN：路径解析为 A:\\B3000111.BIN 且版本可读",
                      r["path"].upper().startswith(b"A:\\B3000111.BIN") and
                      r["ver"].startswith(b"Ver.1.1"),
                      "path=%r ver=%r" % (r["path"], r["ver"]))
            rep.check("A3. 仅 B3000111.BIN：仅扫描未触发写盘（零写、无擦写）",
                      r["new_writes"] == 0 and
                      all(c == "20" for c, _, _ in r["new_cmds"]),
                      "new_cmds=%r" % (r["new_cmds"][:6],))
            flash_facts(rep, "A3.", r, flash_initial, fl)

        # ---------- B. CRC 损坏：真实状态机 0x17A60E → 0x17AC50 ----------
        if want("bad_crc"):
            img = prepare("bad_crc", badcrc)
            fl = make_flash("bad_crc")
            # 先直接注入到 CRC 取得 0x17AE04 / 0x125A42 的明确返回值，
            # 再调用真实状态机 0x17AC50；0x17ACE0 是 0x125A42 返回后第一条，
            # reglog 采样 r4 复核状态机内部 CRC 结果，并验证 0x17AC50 自行退出。
            seq = [0x17A60E,
                   ("ldi", 4, 0x00700000), 0x17AE04,
                   ("ldi", 4, 0x00700000), ("ldi", 5, 0x80000000), 0x125A42,
                   0x17AC50]
            r = run_injected("bad_crc", img, fl, seq, tmp,
                             or_d442=True, reglog_pc=0x17ACE0, wait_s=60.0)
            regs = parse_reglog(r["log"], 0x17ACE0)
            crc_ret = regs[0]["regs"].get("r4") if regs else None
            print("  [data] bad_crc slots=%s state=%s reglog@17ACE0=%s ver=%r new_cmds=%d writes=%d" %
                  ([hex(x) for x in r["slots"]], r["state"],
                   ("%d hit r4=%#x" % (len(regs), crc_ret if crc_ret is not None else 0))
                   if regs else "0 hit", r["ver"], len(r["new_cmds"]), r["new_writes"]))
            rep.check("B1. CRC 损坏包：0x17A60E 扫描命中返回 1，状态=1",
                      r["slots"][0] == 1 and r["state"] == 1,
                      "scan=%#x state=%#x" % (r["slots"][0], r["state"]))
            rep.check("B2. 0x17AE04 整包读入成功返回 1",
                      r["slots"][1] == 1, "read_ret=%#x" % r["slots"][1])
            rep.check("B3. 0x125A42 返回非 0（CRC 错误）",
                      r["slots"][2] != 0, "crc_ret=%#x" % r["slots"][2])
            rep.check("B4. 状态机内部到达 0x17ACE0 且 CRC 返回值同为非 0",
                      len(regs) >= 1 and crc_ret is not None and crc_ret != 0 and
                      crc_ret == r["slots"][2],
                      "reglog_hits=%d r4=%s" % (len(regs),
                                                hex(crc_ret) if crc_ret is not None else None))
            rep.check("B5. 读包后 0x80000000 前 32 字节等于损坏包内容",
                      r["stage_head"] == badcrc[:32],
                      "stage=%s expect=%s" % (r["stage_head"][:8].hex(), badcrc[:8].hex()))
            rep.check("B6. 版本缓冲读到损坏版本串 Ver.1.14",
                      r["ver"].startswith(b"Ver.1.14 "), repr(r["ver"]))
            rep.check("B7. 未进入握手/擦写：零 DMA WRITE 且全为 ATA 读",
                      r["new_writes"] == 0 and
                      all(c == "20" for c, _, _ in r["new_cmds"]),
                      "new_cmds=%d writes=%d" % (len(r["new_cmds"]), r["new_writes"]))
            flash_facts(rep, "B.", r, flash_initial, fl)

        # ---------- C1. 头部大小异常（截断元数据） ----------
        if want("bad_size"):
            img = prepare("bad_size", mod, lambda p: patch_root_size(p, 0x006FFFFF))
            fl = make_flash("bad_size")
            r = run_injected("bad_size", img, fl, [0x17A60E], tmp, or_d442=True)
            print("  [data] bad_size slots=%s state=%s path=%r new_cmds=%r" %
                  ([hex(x) for x in r["slots"]], r["state"], r["path"], r["new_cmds"][:4]))
            rep.check("C1. 目录大小 0x6FFFFF：0x17A60E 返回 0 且状态=0",
                      r["slots"][0] == 0 and r["state"] == 0,
                      "ret=%#x state=%#x" % (r["slots"][0], r["state"]))
            rep.check("C1. 大小校验在 fs_open 前：无升级文件区 ATA（仅根目录扫描）且未拼路径",
                      all(lba < FILE_LBA for _, lba, _ in r["new_cmds"]) and
                      all(c == "20" for c, _, _ in r["new_cmds"]) and
                      r["new_writes"] == 0 and r["path"] == b"",
                      "cmds=%r path=%r" % (r["new_cmds"], r["path"]))
            flash_facts(rep, "C1.", r, flash_initial, fl)

        # ---------- C2. 签名篡改 ----------
        if want("bad_sig"):
            img = prepare("bad_sig", badsig)
            fl = make_flash("bad_sig")
            r = run_injected("bad_sig", img, fl, [0x17A60E], tmp, or_d442=True)
            print("  [data] bad_sig slots=%s state=%s path=%r ver=%r new_cmds=%r" %
                  ([hex(x) for x in r["slots"]], r["state"], r["path"], r["ver"],
                   r["new_cmds"][:4]))
            rep.check("C2. 签名篡改：0x17A60E 返回 0 且状态=0",
                      r["slots"][0] == 0 and r["state"] == 0,
                      "ret=%#x state=%#x" % (r["slots"][0], r["state"]))
            rep.check("C2. 签名篡改：拼出路径 A:\\B3000112.BIN 并读到 E300FirmwareSignature",
                      b"B3000112.BIN" in r["path"] and
                      r["ver"].startswith(b"E300FirmwareSignature"),
                      "path=%r ver=%r" % (r["path"], r["ver"]))
            rep.check("C2. 签名篡改：仅头读（读类型 0x20，零写）",
                      len(r["new_cmds"]) >= 1 and
                      all(c == "20" for c, _, _ in r["new_cmds"]) and r["new_writes"] == 0,
                      "new_cmds=%d" % len(r["new_cmds"]))
            flash_facts(rep, "C2.", r, flash_initial, fl)

        # ---------- C3. 版本串语义不校验（重算 CRC 后扫描接受） ----------
        if want("bad_ver"):
            img = prepare("bad_ver", badver)
            fl = make_flash("bad_ver")
            r = run_injected("bad_ver", img, fl, [0x17A60E], tmp, or_d442=True)
            print("  [data] bad_ver slots=%s state=%s path=%r ver=%r new_cmds=%d" %
                  ([hex(x) for x in r["slots"]], r["state"], r["path"], r["ver"],
                   len(r["new_cmds"])))
            rep.check("C3. 版本 Ver.9.99（CRC 已重算）：扫描仍接受返回 1/状态=1",
                      r["slots"][0] == 1 and r["state"] == 1,
                      "ret=%#x state=%#x" % (r["slots"][0], r["state"]))
            rep.check("C3. 版本缓冲读到任意版本串 Ver.9.99（无版本比较/降级拦截）",
                      r["ver"].startswith(b"Ver.9.99 "), repr(r["ver"]))
            rep.check("C3. 仅扫描不写盘（零写、无擦写）",
                      r["new_writes"] == 0 and
                      all(c == "20" for c, _, _ in r["new_cmds"]),
                      "new_cmds=%d" % len(r["new_cmds"]))
            flash_facts(rep, "C3.", r, flash_initial, fl)

        # ---------- D1. 预检失败（忠实配置，不 OR D442 bit5） ----------
        if want("precheck_fail"):
            img = prepare("precheck", mod)
            fl = make_flash("precheck_fail")
            r = run_injected("precheck_fail", img, fl,
                             [0x17A71A, 0x17A60E], tmp, or_d442=False)
            print("  [data] precheck_fail slots=%s state=%s D442=%02x->%02x new_cmds=%d writes=%d" %
                  ([hex(x) for x in r["slots"]], r["state"], r["d442_before"],
                   r["d442_after"], len(r["new_cmds"]), r["new_writes"]))
            rep.check("D1. 不 OR bit5：D442 bit5 保持 0（忠实配置）",
                      (r["d442_before"] & 0x20) == 0 and (r["d442_after"] & 0x20) == 0,
                      "before=%02x after=%02x" % (r["d442_before"], r["d442_after"]))
            rep.check("D2. 预检 0x17A71A 返回 0", r["slots"][0] == 0, "ret=%#x" % r["slots"][0])
            rep.check("D3. 0x17A60E 因预检返回 0，状态保持 0",
                      r["slots"][1] == 0 and r["state"] == 0,
                      "scan=%#x state=%#x" % (r["slots"][1], r["state"]))
            rep.check("D4. 预检失败：零新增升级 ATA（含根目录/文件读）且零写",
                      len(r["new_cmds"]) == 0 and r["new_writes"] == 0,
                      "new_cmds=%d" % len(r["new_cmds"]))
            rep.check("D5. 预检失败：未拼出 B300 路径", b"B300" not in r["path"], repr(r["path"]))
            flash_facts(rep, "D.", r, flash_initial, fl)

        # ---------- D2. 正向对照（OR 0x20 后进入读包/CRC） ----------
        if want("precheck_pos"):
            img = prepare("precheck", mod)
            fl = make_flash("precheck_pos")
            seq = [0x17A60E,
                   ("ldi", 4, 0x00700000), 0x17AE04,
                   ("ldi", 4, 0x00700000), ("ldi", 5, 0x80000000), 0x125A42]
            r = run_injected("precheck_pos", img, fl, seq, tmp,
                             or_d442=True, wait_s=60.0)
            print("  [data] precheck_pos slots=%s state=%s D442=%02x->%02x new_cmds=%d writes=%d" %
                  ([hex(x) for x in r["slots"]], r["state"], r["d442_before"],
                   r["d442_after"], len(r["new_cmds"]), r["new_writes"]))
            rep.check("D6. OR 0x20 正向对照：D442 bit5=1",
                      (r["d442_after"] & 0x20) != 0, "D442=0x%02x" % r["d442_after"])
            rep.check("D7. 正向对照：0x17A60E=1 / 0x17AE04=1 / 0x125A42=0",
                      r["slots"][0] == 1 and r["slots"][1] == 1 and r["slots"][2] == 0,
                      "slots=%s" % [hex(x) for x in r["slots"][:3]])
            rep.check("D8. 正向对照：0x80000000 前 32 字节等于合法升级包",
                      r["stage_head"] == mod[:32],
                      "stage=%s" % r["stage_head"][:8].hex())
            rep.check("D9. 正向对照：读包走 ATA 读且零 DMA WRITE",
                      len(r["new_cmds"]) > 0 and
                      all(c == "20" for c, _, _ in r["new_cmds"]) and r["new_writes"] == 0,
                      "new_cmds=%d" % len(r["new_cmds"]))
            flash_facts(rep, "D+.", r, flash_initial, fl)

    except Exception as e:
        rep.total += 1
        rep.failed += 1
        print("FAIL  %-62s  探针执行异常: %s" % ("用例执行中断", e))
    finally:
        if args.keep:
            print("INFO  保留临时目录（--keep）: %s" % tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)

    elapsed = time.time() - t_start
    print("\n%s：%d/%d 项断言 PASS，用时 %.1fs" %
          ("PASS" if rep.failed == 0 else "FAIL",
           rep.total - rep.failed, rep.total, elapsed))
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
