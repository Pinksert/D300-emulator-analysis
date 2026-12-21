#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_natural_fat32.py —— 自然启动挂载 FAT32 CF 镜像断言

    python3 qemu-fr/tools/probe_natural_fat32.py

用 B3000112.bin 从复位自然启动（不依赖 call-on-pc / 不改 CF 表 RAM），
在 800 tick 内让 RealOS → tid=21 → CF 识别/CIS/ATA 握手 → 挂载 A: 卷。
自建 4 GiB 稀疏 FAT32 测试镜像（与 cf_fat32_pad.img 格式扇区逐字节一致）。

断言分组 A–H：
  A. 只读模式（D300_CF_RW=0）：固件仍把卷表填成 FAT32（fs=3/spc=64/...），
     但在创建 NIKON001.DSC 的写命令（CMD 0x30 LBA=4256）处被拒
     （WRITE PROTECTED -> ERR/ABRT），镜像零改动、9F58D442=0x42000000。
  C. 状态字节负对照（D300_CF_STATUS=0x20，bits[3:2]=00）：0x001A36DA(0)=0，
     0x15CB76 挂载路径 bne 不成立 -> 84A2=0、卷表全 0、无任何 ATA 命令
     （对照 0x2C bits[3:2]=11 返回 1 才放行）。
  D. 64 GB FAT32（LBA28 大容量，BPB_FATSz32=15263 零填充）：B3000112 挂载成功，
     free16（0x9F5905CC）被 16 GiB 钳位成 0x3FFFFFFF，处理 493 条 ATA 命令。
  E. 内存布局对照（原版 B3000111.bin）：64 GB 同镜像 free16=0xEE77E800（有符号负数，
     与 D700 分析 §9 的 >32 GiB 卡 "FULL" 根因数值一致）；4 GB padded 镜像 free16=0x107ED800（比补丁版
     0x0FFED800 多算 32 个 padding FAT 扇区 = 0x800000 个 16B 单位）。
  G. 已初始化卡（预置 NIKON001.DSC + DCIM/100NCD30/DSC_0001.JPG）：挂载只读扫描目录
     4192→4320→4384，不读文件数据（4448）、零写入（幂等，日志与镜像前 5000 扇区
     逐字节双证）、free16=0x0FFEC800。
  H. 必需开关 A/B：关 D300_DISPATCH 或 D300_SER50_IRQ 时卷表为 0、无挂载写盘；
     同时验证 84A2=1 在未挂载（关 SER50_IRQ，卷表 0、仅 2 条 ATA）时也会出现，
     说明它只是卡检测早期标志、不是挂载完成判据。
  B. 可写模式（D300_CF_RW=1）：除卷表外，固件完成 A: 卷初始化：
     - FSInfo（LBA 2049）、FAT1/FAT2（2080/3136）、根目录（4192）、
       DCIM 簇（4320）、NIKON001.DSC 簇（4256）依次写入；
     - 根目录出现 NIKON001.DSC（attr 0x22, clus 3, 512 B）与 DCIM（attr 0x10, clus 4）；
     - DCIM 内有 . / ..，FAT[3]=FAT[4]=0x0FFFFFFF，FSInfo free=0x1FFDB,next=5；
     - 9F58D442=0xC0000000，0x84A2=1。
"""
import hashlib
import os
import re
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
QEMU = os.environ.get("QEMU", os.path.expanduser("~/qemu/build-fr/qemu-system-fr"))
FW = os.environ.get("BIOS", os.path.expanduser("~/d300work/B3000112.bin"))
STOCK_FW = os.environ.get("BIOS111", os.path.join(REPO, "data", "B3000111.bin"))
WORK = os.path.join(os.path.expanduser("~"), "d300work", "natfat32")

SECTOR = 512
PART_LBA = 2048
PART_SECTORS = 8388608          # 4 GiB 分区
IMG_SIZE = (PART_LBA + PART_SECTORS) * SECTOR
VBR_LBA = PART_LBA
FSINFO_LBA = PART_LBA + 1
BKBOOT_LBA = PART_LBA + 6
FAT1_LBA = PART_LBA + 32                 # 2080
FAT2_LBA = FAT1_LBA + 1056               # 3136
ROOT_LBA = PART_LBA + 2144               # 4192 (cluster 2)
CLUSTER_SECTORS = 64

# 4 GiB（带 32 扇区 FAT 尾部 padding：fat_sz=1056 vs 有效 1024）
GEOM4 = dict(part_lba=2048, tot_sec=8388608, rsvd=32, nfats=2, spc=64,
             fatsz=1056, label=b"NO NAME    ")
# 64 GB（零填充：fat_sz=15263 == ceil(1953537/128)，total_clusters=1953536）
GEOM64 = dict(part_lba=2048, tot_sec=125056862, rsvd=32, nfats=2, spc=64,
              fatsz=15263, label=b"NO NAME    ")

PASSED = []


def check(name, cond, detail=""):
    print("%s  %-66s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""))
    if not cond:
        raise AssertionError("%s: %s" % (name, detail))
    PASSED.append(name)


def build_fat32_image(path, geom=GEOM4):
    """新建稀疏 FAT32 测试镜像（MBR + VBR + FSInfo + 备份 VBR + FAT）。

    默认 4 GiB（GEOM4）；可传 GEOM64 生成 64 GB 零填充 FAT32 稀疏镜像。
    """
    try:
        os.remove(path)
    except OSError:
        pass
    part_lba = geom["part_lba"]
    tot_sec = geom["tot_sec"]
    rsvd = geom["rsvd"]
    nfats = geom["nfats"]
    fatsz = geom["fatsz"]
    size = (part_lba + tot_sec) * SECTOR
    with open(path, "wb") as f:
        f.truncate(size)
        mbr = bytearray(SECTOR)
        mbr[446:462] = (bytes.fromhex("000000000c000000") +
                        struct.pack("<II", part_lba, tot_sec))
        mbr[510:512] = b"\x55\xaa"
        f.seek(0)
        f.write(mbr)

        vbr = bytearray(SECTOR)
        vbr[:96] = bytes.fromhex(
            "eb58904d53444f53352e3000024020000200000000f800003f00ff000008000000"
            "0080002004000000000000020000000100060000000000000000000000000080"
            "0029785634124e4f204e414d45202020204641543332202020000000000000")
        struct.pack_into("<I", vbr, 28, part_lba)       # BPB_HiddSec
        struct.pack_into("<I", vbr, 32, tot_sec)        # BPB_TotSec32
        struct.pack_into("<I", vbr, 36, fatsz)          # BPB_FATSz32
        vbr[13] = geom["spc"]
        struct.pack_into("<H", vbr, 14, rsvd)
        vbr[16] = nfats
        vbr[71:82] = geom["label"]
        vbr[510:512] = b"\x55\xaa"
        f.seek(part_lba * SECTOR)
        f.write(vbr)
        f.seek((part_lba + 6) * SECTOR)
        f.write(vbr)

        fsi = bytearray(SECTOR)
        fsi[0:4] = b"RRaA"
        fsi[484:488] = b"rrAa"
        fsi[488:496] = b"\xff" * 8
        fsi[510:512] = b"\x55\xaa"
        f.seek((part_lba + 1) * SECTOR)
        f.write(fsi)

        fat = bytearray(SECTOR)
        fat[:12] = bytes.fromhex("f8ffff0fffffff0fffffff0f")
        f.seek((part_lba + rsvd) * SECTOR)
        f.write(fat)
        f.seek((part_lba + rsvd + fatsz) * SECTOR)
        f.write(fat)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Gdb:
    def __init__(self, port, timeout=10.0):
        dl = time.time() + timeout
        last = None
        while time.time() < dl:
            try:
                self.s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                break
            except OSError as e:
                last = e
                time.sleep(0.05)
        else:
            raise AssertionError("gdbstub 端口 %d 未起来: %s" % (port, last))
        self.s.settimeout(5.0)
        self.buf = b""
        r = self.xfer(b"Qqemu.PhyMemMode:1")
        if r != b"OK":
            raise AssertionError("gdbstub PhyMemMode 打开失败: %r" % r[:40])

    def _recv_pkt(self, timeout=10.0):
        dl = time.time() + timeout
        while time.time() < dl:
            if b"$" in self.buf:
                i = self.buf.index(b"$")
                if b"#" in self.buf[i:]:
                    j = self.buf.index(b"#", i)
                    if len(self.buf) >= j + 3:
                        body = self.buf[i + 1:j]
                        self.buf = self.buf[j + 3:]
                        self.s.sendall(b"+")
                        return body
            try:
                d = self.s.recv(8192)
            except socket.timeout:
                continue
            if not d:
                raise AssertionError("gdbstub 连接被关闭")
            self.buf += d
        raise AssertionError("gdbstub 超时: %r" % self.buf[:60])

    def xfer(self, body, timeout=10.0):
        ck = sum(body) & 0xFF
        self.s.sendall(b"$" + body + b"#" + ("%02x" % ck).encode())
        return self._recv_pkt(timeout)

    def read(self, addr, n):
        out = bytearray()
        while n > 0:
            k = min(n, 0x400)
            r = self.xfer(("m%x,%x" % (addr + len(out), k)).encode())
            out += bytes.fromhex(r.decode())
            n -= k
        return bytes(out)

    def cont(self):
        self.s.sendall(b"$c#" + ("%02x" % (sum(b"c") & 0xFF)).encode())

    def interrupt(self):
        self.s.sendall(b"\x03")
        try:
            return self._recv_pkt(10.0)
        except Exception as e:
            return ("ERR:%s" % e).encode()

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def base_env(**kw):
    env = {k: v for k, v in os.environ.items() if not k.startswith("D300_")}
    env.update({k: str(v) for k, v in kw.items() if v is not None})
    return env


def run_case(name, img, rw, ticks=800, status=None, fw=None, overrides=None):
    log = os.path.join(WORK, name + ".log")
    try:
        os.remove(log)
    except OSError:
        pass
    # 最小必需开关（A/B 见文档 §7.7/§7.8）：CF 模型 + 镜像 + SER50 中断 +
    # 调度器器件 + 虚拟定时器 tick。卡状态用模型默认 0x2C、向量用默认 0x18、
    # KICK 默认 0；DEV5C / EXPEED / CF_CD_IRQ 均不开启。
    # D300_CF_LOG/CF_RW 是观测与写使能；TIMER_MS=2 仅为加速（默认 5 也可完成）。
    env = base_env(
        D300_CF="1",
        D300_CF_IMG=img,
        D300_CF_STATUS=status,
        D300_SER50_IRQ="1",
        D300_DISPATCH="1",
        D300_TIMER_TICK="1",
        D300_TIMER_MS="2",
        D300_TIMER_MAX=str(ticks),
        D300_CF_LOG="1",
        D300_CF_RW=("1" if rw else None),
    )
    if overrides:
        for k, v in overrides.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = str(v)
    port = free_port()
    cmd = [QEMU, "-M", "d300-b", "-bios", fw or FW, "-S",
           "-gdb", "tcp:127.0.0.1:%d" % port,
           "-display", "none", "-serial", "none", "-monitor", "none",
           "-d", "unimp,guest_errors", "-D", log]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                         text=True, start_new_session=True)
    g = None
    try:
        g = Gdb(port)
        g.cont()
        dl = time.time() + 25.0
        done = False
        while time.time() < dl:
            try:
                txt = open(log, encoding="utf-8", errors="replace").read()
            except OSError:
                txt = ""
            m = re.findall(r"FR-TICK: vec=0x[0-9A-Fa-f]+ lvl=\d+ \(#(\d+)\)", txt)
            if m and int(m[-1]) >= ticks:
                done = True
                break
            time.sleep(0.05)
        if not done:
            raise AssertionError("%s: %d tick 未跑完" % (name, ticks))
        time.sleep(0.2)
        g.interrupt()

        def u32(a):
            return struct.unpack(">I", g.read(a, 4))[0]

        mem = {
            "cur_tcb": u32(0x68000000),
            "rdy": u32(0x68000004),
            "84a2": g.read(0x84A2, 1)[0],
            "84b0": u32(0x84B0),
            "84b4": g.read(0x84B4, 1)[0],
            "84bc": g.read(0x84BC, 1)[0],
            "sem22": u32(0x9F5A37E0),
            "d442": u32(0x9F58D442),
            "free16": u32(0x9F5905CC),   # g_free_16b：剩余空间（16 字节单位）
        }
        vols = []
        for vi in range(2):
            base = 0x9F5AF21C + vi * 0x60
            vb = g.read(base, 0x60)
            vols.append({
                "fs": vb[0x33],
                "spc": vb[0x31],
                "nfats": vb[0x32],
                "bps": struct.unpack_from(">H", vb, 0x34)[0],
                "eps": struct.unpack_from(">H", vb, 0x36)[0],
                "fatsec": struct.unpack_from(">I", vb, 0x40)[0],
                "totsec": struct.unpack_from(">I", vb, 0x44)[0],
                "fatstart": struct.unpack_from(">I", vb, 0x48)[0],
                "datastart": struct.unpack_from(">I", vb, 0x4C)[0],
                "fatents": struct.unpack_from(">I", vb, 0x58)[0],
            })
    finally:
        if g:
            g.close()
        try:
            p.wait(timeout=1)
        except subprocess.TimeoutExpired:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for stream in (p.stdin, p.stdout, p.stderr):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass
    return {"mem": mem, "vols": vols,
            "txt": open(log, encoding="utf-8", errors="replace").read()}


def make_dirent(name8, ext3, attr, clus, size):
    assert 1 <= len(name8) <= 8 and 0 <= len(ext3) <= 3, (name8, ext3)
    e = bytearray(32)
    e[0:8] = name8.ljust(8)[:8].encode("ascii")
    e[8:11] = ext3.ljust(3)[:3].encode("ascii")
    e[11] = attr
    struct.pack_into("<H", e, 20, (clus >> 16) & 0xFFFF)
    struct.pack_into("<H", e, 26, clus & 0xFFFF)
    struct.pack_into("<I", e, 28, size)
    return bytes(e)


def build_populated_image(path):
    """4 GiB FAT32 + 预置 NIKON001.DSC / DCIM/100NCD30/DSC_0001.JPG。"""
    build_fat32_image(path, GEOM4)
    root_clus2 = ROOT_LBA
    c3 = root_clus2 + 1 * CLUSTER_SECTORS
    c4 = root_clus2 + 2 * CLUSTER_SECTORS
    c5 = root_clus2 + 3 * CLUSTER_SECTORS
    c6 = root_clus2 + 4 * CLUSTER_SECTORS
    with open(path, "r+b") as f:
        f.seek(ROOT_LBA * SECTOR)
        f.write(make_dirent("NIKON001", "DSC", 0x22, 3, 512) +
                make_dirent("DCIM", "", 0x10, 4, 0))
        f.seek(c3 * SECTOR)
        f.write(b"NIKON-D300-DSC-MARKER" + b"\x00" * (SECTOR - 21))
        f.seek(c4 * SECTOR)
        f.write(make_dirent(".", "", 0x10, 4, 0) +
                make_dirent("..", "", 0x10, 0, 0) +
                make_dirent("100NCD30", "", 0x10, 5, 0))
        f.seek(c5 * SECTOR)
        f.write(make_dirent(".", "", 0x10, 5, 0) +
                make_dirent("..", "", 0x10, 4, 0) +
                make_dirent("DSC_0001", "JPG", 0x20, 6, 1024))
        f.seek(c6 * SECTOR)
        f.write(b"\xff\xd8\xff\xe0" + b"JFIF" + b"\x00" * 1020)
        for fat_lba in (FAT1_LBA, FAT2_LBA):
            f.seek(fat_lba * SECTOR + 3 * 4)
            f.write(struct.pack("<IIII", 0x0FFFFFFF, 0x0FFFFFFF,
                                0x0FFFFFFF, 0x0FFFFFFF))


def dir_entries(path, lba, nsec=64):
    with open(path, "rb") as f:
        f.seek(lba * SECTOR)
        data = f.read(nsec * SECTOR)
    out = []
    for i in range(0, len(data), 32):
        e = data[i:i + 32]
        if e[0] == 0:
            break
        if e[0] == 0xE5 or e[11] == 0x0F:
            continue
        name = e[0:8].decode("latin1").rstrip()
        ext = e[8:11].decode("latin1").rstrip()
        full = name + ("." + ext if ext else "")
        clus = (struct.unpack_from("<H", e, 20)[0] << 16) | \
            struct.unpack_from("<H", e, 26)[0]
        size = struct.unpack_from("<I", e, 28)[0]
        out.append((full, e[11], clus, size))
    return out


def fat_entry(path, lba, idx):
    with open(path, "rb") as f:
        f.seek(lba * SECTOR + idx * 4)
        return struct.unpack("<I", f.read(4))[0] & 0x0FFFFFFF


def fsinfo_fields(path):
    with open(path, "rb") as f:
        f.seek(FSINFO_LBA * SECTOR + 488)
        free, nxt = struct.unpack("<II", f.read(8))
    return free, nxt


def sector_is_zero(path, lba):
    with open(path, "rb") as f:
        f.seek(lba * SECTOR)
        return f.read(SECTOR) == b"\x00" * SECTOR


def check_vol(name, vol):
    check(name + " fs=3 (FAT32)", vol["fs"] == 3, str(vol["fs"]))
    check(name + " spc=64 nfats=2 bps=512 eps=128",
          vol["spc"] == 64 and vol["nfats"] == 2 and vol["bps"] == 512 and vol["eps"] == 128,
          "spc=%d nfats=%d bps=%d eps=%d" % (vol["spc"], vol["nfats"], vol["bps"], vol["eps"]))
    check(name + " fatsec=1056 totsec=8388608",
          vol["fatsec"] == 1056 and vol["totsec"] == 8388608,
          "fatsec=%d totsec=%d" % (vol["fatsec"], vol["totsec"]))
    check(name + " fatstart=32 datastart=2144 fatents=131039",
          vol["fatstart"] == 32 and vol["datastart"] == 2144 and vol["fatents"] == 131039,
          "fatstart=%d datastart=%d fatents=%d" %
          (vol["fatstart"], vol["datastart"], vol["fatents"]))


def main():
    if not os.path.isfile(QEMU):
        print("找不到 QEMU: %s" % QEMU)
        return 2
    if not os.path.isfile(FW):
        print("找不到固件: %s（可用 BIOS=... 指定 B3000112.bin）" % FW)
        return 2
    if not os.path.isfile(STOCK_FW):
        print("找不到原版对照固件: %s（可用 BIOS111=... 指定 B3000111.bin）" % STOCK_FW)
        return 2
    os.makedirs(WORK, exist_ok=True)
    ro_img = os.path.join(WORK, "ro.img")
    rw_img = os.path.join(WORK, "rw.img")

    # ---------- A. 只读 ----------
    build_fat32_image(ro_img)
    ro = run_case("ro", ro_img, rw=False)
    m = ro["mem"]
    txt = ro["txt"]
    check("A1. 只读：84A2 卡检测早期标志=1（非挂载完成判据，见 H4）",
          m["84a2"] == 1, "0x%02X" % m["84a2"])
    check_vol("A2. 只读卷表", ro["vols"][0])
    check("A3. 只读：无第二卷（D300 单卡槽）", ro["vols"][1]["fs"] == 0)
    check("A4. 只读：9F58D442=0x42000000", m["d442"] == 0x42000000, "0x%08X" % m["d442"])
    check("A5. 只读：日志含 WRITE PROTECTED lba=4256 (rw=0)",
          "WRITE PROTECTED (rw=0) lba=4256" in txt)
    check("A6. 只读：末条 ATA 命令是 0x30 LBA=4256",
          "FR-CF: ch0 CMD=0x30 LBA=4256 CNT=1" in txt)
    check("A7. 只读：没有任何 DMA WRITE", "DMA WRITE" not in txt)
    check("A8. 只读：根目录 LBA 4192 仍全 0（未创建目录项）",
          sector_is_zero(ro_img, ROOT_LBA))
    check("A9. 只读：FAT[3]=FAT[4]=0（未分配簇）",
          fat_entry(ro_img, FAT1_LBA, 3) == 0 and fat_entry(ro_img, FAT1_LBA, 4) == 0)
    check("A10. 只读：FSInfo 未改（free=next=0xFFFFFFFF）",
          fsinfo_fields(ro_img) == (0xFFFFFFFF, 0xFFFFFFFF))

    # ---------- C. 状态字节负对照 ----------
    pos = run_case("status20", ro_img, rw=False, status="0x20")
    txt20 = pos["txt"]
    check("C1. 负对照 84A2=0（卡未检出）", pos["mem"]["84a2"] == 0,
          "0x%02X" % pos["mem"]["84a2"])
    check("C2. 负对照卷表全 0（未识别文件系统）", pos["vols"][0]["fs"] == 0)
    check("C3. 负对照 9F58D442=0x80000000",
          pos["mem"]["d442"] == 0x80000000, "0x%08X" % pos["mem"]["d442"])
    check("C4. 负对照无任何 ATA 命令（FR-CF 有初始化日志）",
          "FR-CF: ch0 CMD=" not in txt20 and "FR-CF:" in txt20)
    check("C5. 负对照无 DMA READ/WRITE",
          "DMA READ" not in txt20 and "DMA WRITE" not in txt20)

    # ---------- B. 可写挂载 ----------
    build_fat32_image(rw_img)
    rw = run_case("rw", rw_img, rw=True)
    m = rw["mem"]
    txt = rw["txt"]
    check("B1. 可写：84A2 卡检测早期标志=1（挂载完成另见卷表/根目录/FAT）",
          m["84a2"] == 1, "0x%02X" % m["84a2"])
    check_vol("B2. 可写卷表", rw["vols"][0])
    check("B3. 可写：9F58D442=0xC0000000", m["d442"] == 0xC0000000, "0x%08X" % m["d442"])
    check("B4. 读 MBR LBA=0、VBR LBA=2048",
          "FR-CF: ch0 CMD=0x20 LBA=0 CNT=1" in txt and
          "FR-CF: ch0 CMD=0x20 LBA=2048 CNT=1" in txt)
    check("B5. 读根目录 LBA=4192 与 FAT LBA=2080",
          "FR-CF: ch0 CMD=0x20 LBA=4192 CNT=1" in txt and
          "FR-CF: ch0 CMD=0x20 LBA=2080 CNT=32" in txt)
    check("B6. 创建 NIKON001.DSC（CMD 0x30 LBA=4256）",
          "FR-CF: ch0 CMD=0x30 LBA=4256 CNT=1" in txt and
          "DMA WRITE" in txt and "lba=4256 (512 B)" in txt)
    check("B7. 读取/写入 DCIM 目录簇 LBA=4320",
          "FR-CF: ch0 CMD=0x20 LBA=4320 CNT=64" in txt and
          "FR-CF: ch0 CMD=0x30 LBA=4320 CNT=64" in txt)
    cmds = re.findall(r"FR-CF: ch0 CMD=0x([0-9A-F]+) LBA=(\d+) CNT=(\d+)", txt)
    check("B8. 末条 ATA 命令是 0x30 LBA=2049（FSInfo 更新）",
          cmds and cmds[-1] == ("30", "2049", "1"), repr(cmds[-1:] if cmds else cmds))
    check("B9. 无写拒绝/错误注入日志",
          "WRITE PROTECTED" not in txt and "INJECT ERR" not in txt)
    writes = re.findall(r"DMA WRITE 0x[0-9A-F]+ -> lba=(\d+) \((\d+) B\)", txt)
    check("B10. DMA WRITE 共 10 次，覆盖 4256/2080/3136/2049/4192/4320",
          len(writes) == 10 and
          {int(l) for l, _ in writes} == {4256, 2080, 3136, 2049, 4192, 4320},
          str(len(writes)))

    root = dir_entries(rw_img, ROOT_LBA)
    check("B11. 根目录出现 NIKON001.DSC (attr=0x22, clus=3, size=512)",
          ("NIKON001.DSC", 0x22, 3, 512) in root, repr(root))
    check("B12. 根目录出现 DCIM (attr=0x10, clus=4)",
          ("DCIM", 0x10, 4, 0) in root, repr(root))
    dcim = dir_entries(rw_img, ROOT_LBA + 2 * CLUSTER_SECTORS)
    check("B13. DCIM 内包含 . (clus=4) 与 .. (clus=0)",
          ("." , 0x10, 4, 0) in dcim and ("..", 0x10, 0, 0) in dcim, repr(dcim))
    check("B14. FAT[3]=FAT[4]=0x0FFFFFFF（已分配簇 3/4）",
          fat_entry(rw_img, FAT1_LBA, 3) == 0x0FFFFFFF and
          fat_entry(rw_img, FAT1_LBA, 4) == 0x0FFFFFFF)
    check("B15. FSInfo 更新（free=0x1FFDB, next=5）",
          fsinfo_fields(rw_img) == (0x1FFDB, 5), repr(fsinfo_fields(rw_img)))

    # ---------- D. 64 GB FAT32（B3000112 补丁版：16 GiB 钳位） ----------
    img64 = os.path.join(WORK, "rw64.img")
    build_fat32_image(img64, GEOM64)
    r64 = run_case("rw64", img64, rw=True, ticks=800)
    m = r64["mem"]
    v = r64["vols"][0]
    check("D1. 64G 84A2=1", m["84a2"] == 1, "0x%02X" % m["84a2"])
    check("D2. 64G 卷表 fs=3 spc=64 nfats=2 bps=512 eps=128",
          v["fs"] == 3 and v["spc"] == 64 and v["nfats"] == 2 and
          v["bps"] == 512 and v["eps"] == 128, repr(v))
    check("D3. 64G 卷表 fatsec=15263 totsec=125056862",
          v["fatsec"] == 15263 and v["totsec"] == 125056862, repr(v))
    check("D4. 64G 卷表 fatstart=32 datastart=30558 fatents=1953537",
          v["fatstart"] == 32 and v["datastart"] == 30558 and v["fatents"] == 1953537,
          repr(v))
    check("D5. 64G free16 被 16 GiB 钳位为 0x3FFFFFFF",
          m["free16"] == 0x3FFFFFFF, "0x%08X" % m["free16"])
    check("D6. 64G 9F58D442=0xC0000002（相对 4G 多 bit1；bit1 语义未定）",
          m["d442"] == 0xC0000002, "0x%08X" % m["d442"])
    cmds64 = re.findall(r"FR-CF: ch0 CMD=0x([0-9A-F]+) LBA=(\d+) CNT=(\d+)", r64["txt"])
    check("D7. 64G ATA 命令 493 条且末条 0x30 LBA=2049",
          len(cmds64) == 493 and cmds64[-1] == ("30", "2049", "1"),
          "n=%d last=%r" % (len(cmds64), cmds64[-1:]))
    check("D8. 64G 读/写 DCIM 簇 LBA=32734、FAT2 LBA=17343",
          "FR-CF: ch0 CMD=0x30 LBA=32734 CNT=64" in r64["txt"] and
          "FR-CF: ch0 CMD=0x30 LBA=17343 CNT=1" in r64["txt"])
    root64 = dir_entries(img64, PART_LBA + 30558, 64)
    check("D9. 64G 根目录出现 NIKON001.DSC / DCIM 且簇号 3 / 4",
          ("NIKON001.DSC", 0x22, 3, 512) in root64 and
          ("DCIM", 0x10, 4, 0) in root64, repr(root64))
    check("D10. 64G FAT1/FAT2 簇 3/4 均已分配 (0x0FFFFFFF)",
          fat_entry(img64, FAT1_LBA, 3) == 0x0FFFFFFF and
          fat_entry(img64, FAT1_LBA, 4) == 0x0FFFFFFF and
          fat_entry(img64, FAT1_LBA + 15263, 3) == 0x0FFFFFFF and
          fat_entry(img64, FAT1_LBA + 15263, 4) == 0x0FFFFFFF)
    check("D11. 64G FSInfo free=1953533 next=5",
          fsinfo_fields(img64) == ((1953536 - 3), 5), repr(fsinfo_fields(img64)))

    # ---------- E/F. 原版 B3000111 对照（复现两个已知 D300 v1.11 FAT32 缺陷） ----------
    if os.path.isfile(STOCK_FW):
        img64s = os.path.join(WORK, "rw64_111.img")
        build_fat32_image(img64s, GEOM64)
        s64 = run_case("rw64_111", img64s, rw=True, ticks=800, fw=STOCK_FW)
        m = s64["mem"]
        check("E1. 64G 原版仍可挂载（84A2=1、卷表同）",
              m["84a2"] == 1 and s64["vols"][0]["fs"] == 3 and
              s64["vols"][0]["fatsec"] == 15263)
        check("E2. 64G 原版 free16=0xEE77E800（有符号负数；对应 D700 分析 §9 的 FULL 根因）",
              m["free16"] == 0xEE77E800, "0x%08X" % m["free16"])
        check("E3. 64G 原版 9F58D442=0xC0000000（无大容量卷标志）",
              m["d442"] == 0xC0000000, "0x%08X" % m["d442"])

        img4s = os.path.join(WORK, "rw4_111.img")
        build_fat32_image(img4s, GEOM4)
        s4 = run_case("rw4_111", img4s, rw=True, ticks=800, fw=STOCK_FW)
        m = s4["mem"]
        check("F1. 4G padded 原版 free16=0x107ED800（多算 32 扇区 padding FAT）",
              m["free16"] == 0x107ED800, "0x%08X" % m["free16"])
        check("F2. 4G padded 补丁版 free16=0x0FFED800",
              rw["mem"]["free16"] == 0x0FFED800, "0x%08X" % rw["mem"]["free16"])

    # ---------- G. 已初始化卡（预置目录/文件） ----------
    pop_img = os.path.join(WORK, "pop4.img")
    build_populated_image(pop_img)
    with open(pop_img, "rb") as f:
        pop_before = hashlib.sha256(f.read(5000 * SECTOR)).hexdigest()
    pop = run_case("pop4", pop_img, rw=True, ticks=800)
    with open(pop_img, "rb") as f:
        pop_after = hashlib.sha256(f.read(5000 * SECTOR)).hexdigest()
    m = pop["mem"]
    v = pop["vols"][0]
    check("G1. 已初始化卡挂载：84A2=1、卷表 FAT32 同空卡",
          m["84a2"] == 1 and v["fs"] == 3 and v["spc"] == 64 and
          v["fatsec"] == 1056 and v["totsec"] == 8388608, repr(v))
    check("G2. 已初始化卡 free16=0x0FFEC800（5 簇已用：2/3/4/5/6）",
          m["free16"] == 0x0FFEC800, "0x%08X" % m["free16"])
    check("G3. 已初始化卡 9F58D442=0xC0000000",
          m["d442"] == 0xC0000000, "0x%08X" % m["d442"])
    txt = pop["txt"]
    check("G4. 挂载扫描目录 4192(根)→4320(DCIM)→4384(100NCD30)",
          "FR-CF: ch0 CMD=0x20 LBA=4192 CNT=1" in txt and
          "FR-CF: ch0 CMD=0x20 LBA=4320 CNT=64" in txt and
          "FR-CF: ch0 CMD=0x20 LBA=4384 CNT=64" in txt)
    check("G5. 挂载不读取文件数据簇 4448（未读取 DSC_0001.JPG 数据）",
          "LBA=4448" not in txt and "lba=4448" not in txt)
    check("G6. 已初始化卡挂载幂等：零 DMA WRITE / 无写拒绝",
          "DMA WRITE" not in txt and "WRITE PROTECTED" not in txt)
    root_p = dir_entries(pop_img, ROOT_LBA)
    dcim_p = dir_entries(pop_img, ROOT_LBA + 2 * CLUSTER_SECTORS)
    sub_p = dir_entries(pop_img, ROOT_LBA + 3 * CLUSTER_SECTORS)
    with open(pop_img, "rb") as f:
        f.seek((ROOT_LBA + 4 * CLUSTER_SECTORS) * SECTOR)
        jpg = f.read(8)
    check("G7. 预置目录/文件与数据保持完整",
          ("NIKON001.DSC", 0x22, 3, 512) in root_p and
          ("100NCD30", 0x10, 5, 0) in dcim_p and
          ("DSC_0001.JPG", 0x20, 6, 1024) in sub_p and jpg[:4] == b"\xff\xd8\xff\xe0")
    check("G8. 镜像前 5000 扇区逐字节未变（独立于日志的幂等证据）",
          pop_before == pop_after, pop_before[:12] + " -> " + pop_after[:12])

    # ---------- H. 必需开关 A/B（关掉关键开关应失败） ----------
    img_h = os.path.join(WORK, "h_noflags.img")
    build_fat32_image(img_h, GEOM4)
    nd = run_case("h_no_dispatch", img_h, rw=True, ticks=800,
                  overrides={"D300_DISPATCH": None})
    check("H1. 关 D300_DISPATCH：卷表全 0、无 ATA 命令、无挂载写盘",
          nd["vols"][0]["fs"] == 0 and "FR-CF: ch0 CMD=" not in nd["txt"] and
          "DMA WRITE" not in nd["txt"])
    check("H2. 关 D300_DISPATCH：未创建 NIKON001.DSC",
          ("NIKON001.DSC", 0x22, 3, 512) not in dir_entries(img_h, ROOT_LBA))

    build_fat32_image(img_h, GEOM4)
    ns = run_case("h_no_ser50", img_h, rw=True, ticks=800,
                  overrides={"D300_SER50_IRQ": None})
    cmds_ns = re.findall(r"FR-CF: ch0 CMD=0x([0-9A-F]+) LBA=(\d+) CNT=(\d+)", ns["txt"])
    check("H3. 关 D300_SER50_IRQ：仅 2 条 ATA 命令、卷表全 0、无挂载写盘",
          len(cmds_ns) == 2 and ns["vols"][0]["fs"] == 0 and
          "DMA WRITE" not in ns["txt"],
          "cmds=%r fs=%d" % (cmds_ns, ns["vols"][0]["fs"]))
    check("H4. 关 D300_SER50_IRQ 时 84A2=1 但卷表 0（84A2 非挂载完成判据）",
          ns["mem"]["84a2"] == 1 and ns["vols"][0]["fs"] == 0,
          "84a2=0x%02X fs=%d" % (ns["mem"]["84a2"], ns["vols"][0]["fs"]))

    print("\nPASS：自然启动 FAT32 挂载断言全部成立（%d 项）" % len(PASSED))
    return 0


if __name__ == "__main__":
    sys.exit(main())
