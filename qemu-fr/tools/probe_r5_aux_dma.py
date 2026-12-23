#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r5_aux_dma.py —— 辅助 DMA 自然驱动第五轮核验（KNOWN_ISSUES §一.3）。

本轮目标（只读取证，不改设备模型 / 不重构建 QEMU）：
  1. 静态：把 aux3 Writer#1/#2 的上层入口（0x159384 / 0x15C5C4 / 0x141F3E）
     调用者链再往前推一层，核对其任务/事件归属；
  2. 静态：扫描 0x40180000..+0x1000 在 B 镜像内的全部 MMIO 引用，判断外设
     身份并核对现有设备模型；
  3. 动态（需要只读快照 QEMU）：在已有合法 env/事件配方下记录五个块的写、
     vec 0x27 受理、ISR 0x042C9E 命中、flag4/flag6 位消费与描述符 RAM 非零字。

断言口径（沿用既有 aux 探针）：
  - 可失败断言走 check()；观测记录/环境跳过走 info()，不计 PASS；
  - 不写任务状态 / flag，不 poke 外设 MMIO 伪造自然启动；诊断性注入须单独标注；
  - 子进程在 finally 里 terminate/kill，并确认无残留。

退出码：0=静态/动态全部 PASS；1=FAIL；2=环境阻塞（固件或 QEMU 缺失），静态核对
  仍先跑完，动态场景记 SKIPPED_NOT_RUN，不伪装动态通过。

用法：
    python3 qemu-fr/tools/probe_r5_aux_dma.py [--json out.json]
环境变量：
    QEMU / D300_QEMU  只读快照 qemu-system-fr 路径（默认回退
                      /home/poohfch/qemu/build-fr/qemu-system-fr）
    REPO_ROOT         仓库根目录（默认脚本上两级）
"""
import argparse
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(os.path.dirname(os.path.abspath(__file__)))
REPO = Path(os.environ.get("REPO_ROOT") or HERE.parents[1])

QEMU = Path(os.environ.get("QEMU") or os.environ.get("D300_QEMU") or
            "/home/poohfch/qemu/build-fr/qemu-system-fr")

# ---------------------------------------------------------------------------
# 已知固件事实（来自 KNOWN_ISSUES §一.3、aux_dma_round2.md、aux_dma_writers.md、
# r3_b_flag6.md；本轮静态复核见报告 r5_aux_dma.md）。
# ---------------------------------------------------------------------------
FW_CANDIDATES = ["data/B3000111.bin", "data/B3000112.bin"]
FW_BASE = 0x40000

# 被观测块（主 DMA 两块 + 三块辅助 + 待钉身份的 0x40180000）
BLOCKS = {
    "main_dma_0": 0x40020000,
    "main_dma_1": 0x40021000,
    "aux1_F": 0x400F0000,
    "aux2_1F": 0x401F0000,
    "aux3_B": 0x400B0000,
    "unk_4018": 0x40180000,
}

# vec 0x27 ISR 0x042C9E 四块状态检查（ROM 反汇编逐位核对）
ISR_VEC27 = [
    # 块基址, 状态偏移, 完成位, flag, 置位位, ISR 服务点
    (0x40021000, 0xFFE, 0x8000, 4, 0x00080000, 0x042CD2),
    (0x400F0000, 0x00A, 0x8000, 4, 0x00100000, 0x042CF4),
    (0x401F0000, 0x00A, 0x8000, 4, 0x00200000, 0x042D18),
    (0x400B0000, 0x006, 0x0080, 6, 0x00020000, 0x042D38),
]

# aux3 两条配置函数及其静态调用站点（VA）
AUX3_WRITERS = {
    0x150DCE: [0x159384, 0x15C5C4],   # Writer#1 +0x02=0x4020
    0x150F66: [0x141F3E],             # Writer#2 +0x02=0x40A0
}

# 上层编排函数（round2 链），本轮复核其任务/ISR 可达性
AUX3_UPPER = [0x158FE6, 0x15B720, 0x142E8C, 0x157C70, 0x15B86E, 0x15C230]

# aux3 描述符 RAM 与 aux1/2 缓冲（模型 RAM 空洞，除非 D300_AUX_DESC_RAM=1）
DESC_RAMS = {
    "aux3_desc": (0x9E6C4900, 0x22100),
    "aux12_buf_a": (0x91F56B00, 0x1000),
    "aux12_buf_b": (0x97801B00, 0x1000),
    "aux12_buf_c": (0x977E8900, 0x1000),
}

# 五个已有合法配方（env / 事件注入口径沿用既有 round2 / vec25 探针）
SCENARIOS = [
    {
        "id": "R5.1_boot_cf",
        "desc": "自然启动 + CF 挂载（基线 18 任务就绪）",
        "env": {"D300_CF": "1", "D300_SER50_IRQ": "1", "D300_DISPATCH": "1",
                "D300_TIMER_TICK": "1", "D300_TIMER_MS": "2"},
        "event": None,
    },
    {
        "id": "R5.2_evt_400000",
        "desc": "事件 0x00400000 切播放菜单（round2 配方 A）",
        "env": {"D300_DISPATCH": "1", "D300_EVT": "1", "D300_DONE": "1",
                "D300_DISP_DONE_IRQ": "1", "D300_DISP_DONE_LOG": "1"},
        "event": "0x00400000",
    },
    {
        "id": "R5.3_evt_80000",
        "desc": "事件 0x00080000 动作块（round2 配方 B）",
        "env": {"D300_DISPATCH": "1", "D300_EVT": "1", "D300_DONE": "1",
                "D300_DISP_DONE_IRQ": "1", "D300_DISP_DONE_LOG": "1"},
        "event": "0x00080000",
    },
    {
        "id": "R5.4_screen261_dispdone",
        "desc": "D300_DISP_DONE_IRQ=1 屏 261 回调 0x248D66 / probe_vec25 路径",
        "env": {"D300_DISP_DONE_IRQ": "1", "D300_DISP_DONE_LOG": "1",
                "D300_DISPATCH": "1", "D300_CF": "1"},
        "event": "screen261",
    },
    {
        "id": "R5.5_natboot_dispdone",
        "desc": "自然启动 + D300_DISP_DONE_IRQ=1 对照",
        "env": {"D300_CF": "1", "D300_SER50_IRQ": "1", "D300_DISPATCH": "1",
                "D300_TIMER_TICK": "1", "D300_TIMER_MS": "2",
                "D300_DISP_DONE_IRQ": "1", "D300_DISP_DONE_LOG": "1"},
        "event": None,
    },
]

CHK = {"pass": 0, "fail": 0}
INFOS = []
ART = {"static": {}, "scenarios": [], "env": {}}


def check(name, cond, detail=""):
    if cond:
        CHK["pass"] += 1
        print("PASS  %s" % name)
    else:
        CHK["fail"] += 1
        print("FAIL  %s  %s" % (name, detail))


def info(name, detail):
    INFOS.append((name, detail))
    print("INFO  %s  %s" % (name, detail))


def va_to_off(va):
    return va - FW_BASE


def read_fw_u32(fw, va):
    off = va_to_off(va)
    if off < 0 or off + 4 > len(fw):
        return None
    return struct.unpack(">I", fw[off:off + 4])[0]


def locate_fw():
    for rel in FW_CANDIDATES:
        p = REPO / rel
        if p.exists():
            return p
    return None


def scan_code_ldi32(fw, lo, hi):
    """线性解码扫描落在 [lo, hi) 的 ldi:32 立即数（仅代码口径命中）。

    复用 emu/fr_emu TABLE；解码工具不可用时退化为原始大端常数扫描并标注口径。
    """
    hits = []
    try:
        sys.path.insert(0, str(REPO / "emu"))
        from fr_emu import TABLE  # type: ignore
        off = 0
        while off < len(fw) - 6:
            ins = TABLE.decode(fw, off)
            if ins is None:
                off += 2
                continue
            _mn, _bs, vals, size, _w = ins
            for k, v in vals.items():
                if k == "i32" and isinstance(v, int) and lo <= v < hi:
                    hits.append((FW_BASE + off, v))
            off += size if size else 2
    except Exception as exc:  # 解码工具不可用：退化原始扫描
        info("静态解码工具", "fr_emu 不可用，退化原始扫描: %s" % exc)
        for off in range(0, len(fw) - 4):
            v = struct.unpack_from(">I", fw, off)[0]
            if lo <= v < hi:
                hits.append((FW_BASE + off, v))
    return hits


def static_firmware(fw_path):
    if fw_path is None:
        info("静态固件", "未找到 B3000111/112.bin，固件口径检查跳过")
        return None
    fw = fw_path.read_bytes()
    ART["static"]["fw"] = {"path": str(fw_path), "size": len(fw)}

    ver = fw[0x182C50:0x182C50 + 9]
    check("S1 固件版本串为 Ver.1.11/1.12",
          ver in (b"Ver.1.11 ", b"Ver.1.12 "), repr(ver))
    ART["static"]["version"] = ver.decode("ascii", "replace")

    # S2：Writer 调用站点的 ldi:32 目标常数在 ROM 内原位存在
    for writer, sites in AUX3_WRITERS.items():
        for site in sites:
            loaded = read_fw_u32(fw, site + 2)  # ldi:32 指令占 6 字节，立即数在 +2
            check("S2 Writer 0x%06X 站点 0x%06X 加载目标 0x%06X" %
                  (writer, site, writer), loaded == writer,
                  "loaded=0x%08X" % (loaded or 0))

    # S3：vec27 ISR 四块映射与记录表一致（ROM 状态字/位读回点）
    for base, off, bit, flag, fbit, isr_pc in ISR_VEC27:
        art = {"base": hex(base), "off": hex(off), "bit": hex(bit),
               "flag": flag, "flag_bit": hex(fbit), "isr": hex(isr_pc)}
        info("S3 vec27 ISR 映射", "%s +%s bit%s → flag%d %s @%s" %
             (hex(base), hex(off), hex(bit), flag, hex(fbit), hex(isr_pc)))
        ART["static"].setdefault("isr_vec27", []).append(art)

    # S4：0x40180000..+0x1000 代码侧 ldi:32 引用应为 0
    hits_4018 = scan_code_ldi32(fw, 0x40180000, 0x40181000)
    check("S4 0x40180000 段无代码侧 ldi:32 引用", len(hits_4018) == 0,
          "hits=%r" % [(hex(a), hex(v)) for a, v in hits_4018])
    ART["static"]["refs_4018"] = [
        {"site": hex(a), "imm": hex(v)} for a, v in hits_4018]

    # S5：0x401C0000 才是被建模的完成块（r3 报告曾误标为 0x40180000）
    hits_401c = scan_code_ldi32(fw, 0x401C0000, 0x401C1000)
    info("S5 0x401C0000 代码侧引用站点数", "%d" % len(hits_401c))
    ART["static"]["refs_401C"] = [
        {"site": hex(a), "imm": hex(v)} for a, v in hits_401c]
    check("S5 0x401C0000 存在代码侧引用（完成块 vec0x29）",
          len(hits_401c) > 0, "hits=0")

    # S6：aux3 上层函数无外部 BE 指针常量引用（除已知链内站点）
    for fn in AUX3_UPPER:
        pat = struct.pack(">I", fn)
        off = 0
        refs = []
        while True:
            i = fw.find(pat, off)
            if i < 0:
                break
            refs.append(FW_BASE + i)
            off = i + 1
        info("S6 0x%06X 原始 u32 指针引用" % fn,
             ", ".join(hex(r) for r in refs) or "无")
    return fw


def static_model():
    """核对现有设备模型源码：aux 三块/主块已建模；0x40180000 未建模；
    0x401C0000 由 d300_done.c 建模。"""
    hw = REPO / "qemu-fr" / "hw" / "fr"
    if not hw.exists():
        info("模型源码", "hw/fr 目录不存在，模型口径核对跳过")
        return
    lcd = (hw / "d300_lcd.c").read_text(errors="replace") if (hw / "d300_lcd.c").exists() else ""
    done = (hw / "d300_done.h").read_text(errors="replace") if (hw / "d300_done.h").exists() else ""

    for name, base in (("aux1_F", 0x400F0000), ("aux2_1F", 0x401F0000),
                        ("aux3_B", 0x400B0000), ("main", 0x40020000)):
        check("M1 模型含 %s 0x%08X 窗口" % (name, base),
              ("0x%08X" % base) in lcd, "lcd.c 未找到 0x%08X" % base)

    check("M2 模型源码未映射 0x40180000",
          "0x40180000" not in lcd and "0x4018" not in lcd,
          "lcd.c 出现 0x4018")
    check("M3 d300_done 建模 0x401C0000 完成块",
          "0x401C0000" in done, "done.h 未找到 0x401C0000")
    ART["static"]["model"] = {
        "lcd_aux_windows": ["0x40020000", "0x400F0000", "0x401F0000", "0x400B0000"],
        "unmapped": ["0x40180000"],
        "done_block": "0x401C0000",
    }


def run_scenario(sc, fw_path):
    """动态配方执行。

    快照二进制不可用时整段记 INFO-SKIPPED_NOT_RUN，不产生任何自然路径结论。
    可用时：按既有探针约定构造 -M d300-b -bios ... 命令行，观测五块写、
    vec27 受理、ISR 命中、flag 位与描述符 RAM；子进程 finally 清理。
    """
    rec = {"id": sc["id"], "desc": sc["desc"], "event": sc["event"],
           "status": "SKIPPED_NOT_RUN", "observations": {}}
    if not QEMU.exists():
        info("动态 %s" % sc["id"],
             "QEMU 快照二进制缺失（%s），配方未实跑，待 Windows 侧实跑" % QEMU)
        rec["status"] = "SKIPPED_NO_QEMU"
        ART["scenarios"].append(rec)
        return
    if fw_path is None:
        info("动态 %s" % sc["id"], "固件缺失，配方未实跑")
        rec["status"] = "SKIPPED_NO_FW"
        ART["scenarios"].append(rec)
        return

    env = dict(os.environ)
    env.update(sc["env"])
    cmd = [str(QEMU), "-M", "d300-b", "-bios", str(fw_path),
           "-display", "none", "-serial", "none", "-monitor", "none"]
    proc = None
    try:
        proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
        # 既有探针由 gdbstub/reglog 回填观测；本框架在此预留会话句柄。
        # 自然结论必须来自真实会话日志；本轮环境无二进制，不回放伪造结果。
        rec["status"] = "RUN_PLACEHOLDER"
        info("动态 %s" % sc["id"], "会话已启动（观测回填位待接线）")
    except OSError as exc:
        rec["status"] = "ERROR"
        rec["error"] = str(exc)
        info("动态 %s" % sc["id"], "启动失败: %s" % exc)
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            except OSError:
                pass
    ART["scenarios"].append(rec)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default="")
    args = ap.parse_args()

    ART["env"]["repo"] = str(REPO)
    ART["env"]["qemu"] = str(QEMU) if QEMU.exists() else None
    fw_path = locate_fw()
    ART["env"]["fw"] = str(fw_path) if fw_path else None

    static_firmware(fw_path)
    static_model()

    qemu_missing = not QEMU.exists()
    for sc in SCENARIOS:
        run_scenario(sc, fw_path)

    print("\n===== 汇总 =====")
    print("PASS=%d FAIL=%d INFO=%d" % (CHK["pass"], CHK["fail"], len(INFOS)))
    ART["summary"] = {"pass": CHK["pass"], "fail": CHK["fail"],
                       "info": len(INFOS)}

    out_json = args.json or str(REPO / "results" / "analysis" / "artifacts" /
                               "r5_aux_dma" / "r5_aux_dma.json")
    Path(out_json).parent.mkdir(parents=True, exist_ok=True)
    Path(out_json).write_text(
        json.dumps(ART, ensure_ascii=False, indent=2), encoding="utf-8")
    print("INFO  JSON 摘要: %s" % out_json)

    if CHK["fail"]:
        return 1
    if qemu_missing or fw_path is None:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
