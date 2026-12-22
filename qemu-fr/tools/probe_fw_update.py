#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_fw_update.py —— FAT32 CF 卡搭载 B3000112.BIN 的自然启动与升级头契约验证

    python3 qemu-fr/tools/probe_fw_update.py

复用 probe_natural_fat32.py 的最小自然启动配置（不改固件/不注入函数调用），
验证两部分内容：
  A. 自然启动活体断言（QEMU d300-b，800 tick）：
     - 在 4 GiB 稀疏 FAT32 镜像根目录写入 NIKON001.DSC、DCIM 以及真实大小的
       B3000112.BIN（0x00700000 = 7,340,032 B，连续 224 个 32 KiB 簇）。
     - 确认自然启动挂载 A: 卷（fs=3, spc=64, fatents=131039），扫描根目录
       但不误删/改写 B3000112.BIN（零 DMA 写、前 18720 扇区 SHA-256 幂等）。
  B. 0x0017B52E -> 0x0017B71A 镜像级校验契约（FAT 簇链实读）：
     - 从镜像 FAT 链按真实偏移读取 B3000112.BIN：
       * size == 0x00700000（0x0017B53E）
       * seek 0x000AFBF4 -> ptr=0x001C2C38 -> 读 "D300FirmwareSignature"（0x0017B7B2）
       * seek 0x000AFBF0 -> ptr2=0x001C2C50 -> 读 9 字节 "Ver.1.12 "（0x0017B82C）
     - 负对照：翻转签名 1 字节的镜像必须被拒绝（不匹配）。
"""
import hashlib
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import probe_natural_fat32 as pnf  # noqa: E402

SECTOR = pnf.SECTOR
PART_LBA = pnf.PART_LBA
GEOM4 = pnf.GEOM4
BASE = 0x00040000
FW_SIZE = 0x00700000            # 7,340,032 B
SPC = GEOM4["spc"]              # 64 扇区 = 32 KiB
CLUS_BYTES = SPC * SECTOR       # 32768
DATA_START = PART_LBA + GEOM4["rsvd"] + GEOM4["nfats"] * GEOM4["fatsz"]  # 4192
FAT1_LBA = PART_LBA + GEOM4["rsvd"]                                      # 2080
FAT2_LBA = FAT1_LBA + GEOM4["fatsz"]                                     # 3136

SIG_OFF = 0x000EFBF4 - BASE     # 0x000AFBF4
VER_OFF = 0x000EFBF0 - BASE     # 0x000AFBF0

# flash 器件 profile 解析（与 QEMU d300_flash.c 的 D300_FLASH_PROFILE 对齐）。
# 探针默认 sst（保持既有行为/镜像输出逐字节不变）；可选 spansion_gl064a 实跑
# Spansion S29GL064A90BFIR3 profile（也可用环境变量 D300_FLASH_PROFILE 指定）。
FLASH_PROFILE_ALIASES = {
    "": "sst", "sst": "sst",
    "sst39vf6401b": "sst", "sst39vf6402b": "sst",
    "spansion_gl064a": "spansion_gl064a", "spansion": "spansion_gl064a",
    "s29gl064a": "spansion_gl064a", "s29gl064a90bfir3": "spansion_gl064a",
}


def flash_profile_default():
    v = os.environ.get("D300_FLASH_PROFILE", "").strip().lower()
    return FLASH_PROFILE_ALIASES.get(v, v or "sst")


def parse_flash_profile(argv, default=None):
    """解析 --flash-profile（或 --flash-profile=...）并返回 (profile, 其余参数)。"""
    prof = flash_profile_default() if default is None else default
    rest = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--flash-profile":
            if i + 1 >= len(argv):
                raise SystemExit("--flash-profile 缺少参数（sst | spansion_gl064a）")
            prof = argv[i + 1]
            i += 2
            continue
        if a.startswith("--flash-profile="):
            prof = a.split("=", 1)[1]
            i += 1
            continue
        rest.append(a)
        i += 1
    key = prof.strip().lower()
    resolved = FLASH_PROFILE_ALIASES.get(key, key)
    if resolved not in ("sst", "spansion_gl064a"):
        raise SystemExit("未知 flash profile: %s（支持 sst | spansion_gl064a）" % prof)
    return resolved, rest


def flash_profile_env(profile):
    """传给 QEMU 的 D300_FLASH_PROFILE 值；sst 返回 None（不传，默认路径零变化）。"""
    return None if profile == "sst" else profile


def cluster_to_lba(clus):
    return DATA_START + (clus - 2) * SPC


def build_fw_image(path, fw_bytes):
    assert len(fw_bytes) == FW_SIZE
    pnf.build_fat32_image(path, GEOM4)
    nclus_fw = (len(fw_bytes) + CLUS_BYTES - 1) // CLUS_BYTES
    assert nclus_fw == 224

    # 簇分配：2=root, 3=NIKON001.DSC, 4=DCIM, 5..228=B3000112.BIN
    fat_map = {2: 0x0FFFFFFF, 3: 0x0FFFFFFF, 4: 0x0FFFFFFF}
    for c in range(5, 5 + nclus_fw - 1):
        fat_map[c] = c + 1
    fat_map[5 + nclus_fw - 1] = 0x0FFFFFFF

    with open(path, "r+b") as f:
        for flba in (FAT1_LBA, FAT2_LBA):
            for c, nxt in fat_map.items():
                f.seek(flba * SECTOR + c * 4)
                f.write(struct.pack("<I", nxt))

        # 更新 FSInfo
        used = 3 + nclus_fw  # 簇 3, 4 + B3000112.BIN (root 簇 2 另计)
        tot_clusters = (GEOM4["tot_sec"] - (GEOM4["rsvd"] + GEOM4["nfats"] * GEOM4["fatsz"])) // SPC
        free_clus = tot_clusters - (1 + used)
        f.seek((PART_LBA + 1) * SECTOR + 488)
        f.write(struct.pack("<II", free_clus, 5 + nclus_fw))

        # 写根目录项
        f.seek(cluster_to_lba(2) * SECTOR)
        f.write(pnf.make_dirent("NIKON001", "DSC", 0x22, 3, 512))
        f.write(pnf.make_dirent("DCIM", "", 0x10, 4, 0))
        f.write(pnf.make_dirent("B3000112", "BIN", 0x20, 5, FW_SIZE))

        # 写 DCIM/. 和 ..
        f.seek(cluster_to_lba(4) * SECTOR)
        f.write(pnf.make_dirent(".", "", 0x10, 4, 0))
        f.write(pnf.make_dirent("..", "", 0x10, 0, 0))

        # 写 B3000112.BIN 数据到簇 5..228
        f.seek(cluster_to_lba(5) * SECTOR)
        f.write(fw_bytes)


def fat_read_file(path, start_clus, size):
    out = bytearray()
    c = start_clus
    with open(path, "rb") as f:
        while 2 <= c < 0x0FFFFFF8 and len(out) < size:
            f.seek(cluster_to_lba(c) * SECTOR)
            need = min(CLUS_BYTES, size - len(out))
            out += f.read(need)
            f.seek(FAT1_LBA * SECTOR + c * 4)
            c = struct.unpack("<I", f.read(4))[0] & 0x0FFFFFFF
    return bytes(out)


def validate_like_0017b71a(img_path, expected_sig):
    entries = pnf.dir_entries(img_path, cluster_to_lba(2))
    hit = [e for e in entries if e[0] == "B3000112.BIN"]
    if not hit:
        return False, "missing B3000112.BIN", None
    _, _, clus, size = hit[0]
    if size != FW_SIZE:
        return False, f"bad size {size:#x}", None
    data = fat_read_file(img_path, clus, size)
    if len(data) != FW_SIZE:
        return False, f"short read {len(data):#x}", None

    ptr = struct.unpack(">I", data[SIG_OFF:SIG_OFF + 4])[0]
    sig_file_off = ptr - BASE
    sig = data[sig_file_off:sig_file_off + 32].split(b"\x00")[0]
    if sig != expected_sig:
        return False, f"sig mismatch: {sig!r} != {expected_sig!r}", None

    ptr2 = struct.unpack(">I", data[VER_OFF:VER_OFF + 4])[0]
    ver_file_off = ptr2 - BASE
    ver9 = data[ver_file_off:ver_file_off + 9]
    return True, "ok", ver9


def main():
    if not os.path.exists(pnf.FW):
        print(f"找不到固件: {pnf.FW}（可用 BIOS=... 指定 B3000112.bin）")
        return 2
    if not os.path.exists(pnf.QEMU):
        print(f"找不到 QEMU: {pnf.QEMU}")
        return 2

    fw = open(pnf.FW, "rb").read()
    os.makedirs(pnf.WORK, exist_ok=True)
    good_img = os.path.join(pnf.WORK, "fw_good.img")
    bad_img = os.path.join(pnf.WORK, "fw_bad.img")

    build_fw_image(good_img, fw)
    fw_bad = bytearray(fw)
    sig_ptr = struct.unpack(">I", fw[SIG_OFF:SIG_OFF + 4])[0]
    fw_bad[sig_ptr - BASE] ^= 0x01
    build_fw_image(bad_img, bytes(fw_bad))

    # A. 自然启动挂载（带 B3000112.BIN 的 FAT32 卡）
    check_secs = cluster_to_lba(5 + 224)  # 覆盖前区 + 整个 B3000112.BIN (0..18719)
    h_before = hashlib.sha256(open(good_img, "rb").read(check_secs * SECTOR)).hexdigest()[:12]
    res = pnf.run_case("fw_good", good_img, rw=True, ticks=800)
    h_after = hashlib.sha256(open(good_img, "rb").read(check_secs * SECTOR)).hexdigest()[:12]

    vol = res["vols"][0]
    mem = res["mem"]
    txt = res["txt"]
    cmds = re.findall(r"FR-CF: ch0 CMD=0x([0-9A-F]+) LBA=(\d+) CNT=(\d+)", txt)
    dma_writes = len(re.findall(r"DMA WRITE", txt))

    pnf.check("A1. 带 B3000112.BIN 卡自然启动挂载 FAT32 (fs=3)", vol["fs"] == 3, str(vol))
    pnf.check("A2. 卷表 spc=64 fatents=131039", vol["spc"] == 64 and vol["fatents"] == 131039, str(vol))
    a84 = mem.get("84a2", mem.get("a84a2", -1))
    d442 = mem.get("9f58d442", mem.get("d442", -1))
    pnf.check("A3. 84A2(早期检测)=1 且 9F58D442=0xC0000000", a84 == 1 and d442 == 0xC0000000,
              f"mem={mem}")
    pnf.check("A4. 挂载扫描根目录 LBA 4192，零 DMA 写",
              any(l == "4192" for _, l, _ in cmds) and dma_writes == 0,
              f"cmds={len(cmds)} dma_writes={dma_writes}")
    pnf.check("A5. 前 18720 扇区（含完整 B3000112.BIN）SHA-256 一致（幂等）", h_before == h_after,
              f"{h_before} -> {h_after}")

    # B. FAT32 簇链读取与 0x0017B71A 头校验契约
    expected_sig = b"D300FirmwareSignature"  # 独立字面量，避免同源自我比对
    ok_good, msg_good, ver9 = validate_like_0017b71a(good_img, expected_sig)
    ok_bad, msg_bad, _ = validate_like_0017b71a(bad_img, expected_sig)

    pnf.check("B1. 镜像自检（非客户机执行）：FAT 链读取签名匹配", ok_good, msg_good)
    pnf.check("B2. 镜像自检（非客户机执行）：版本串前 9 字节为 Ver.1.12 ", ver9 == b"Ver.1.12 ", repr(ver9))
    pnf.check("B3. 镜像自检（非客户机执行）：篡改 1 字节签名不匹配", not ok_bad, msg_bad)

    print("\nPASS：FAT32 搭载 B3000112.BIN 自然启动与升级头契约全部成立（8 项）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
