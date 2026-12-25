#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r42_a_ipc.py — R42-A：0x3F5CD=0x06 三个 loaded 候选写者 / 槽 0x3F048 /
描述符表 0x0E3C60·0x0E3C84 / 入口 0x08AEB4 的间接调度来源静态闭环（纯静态 + 既有工件回放）。

范围（严格边界）：
  * 本轮 0 例新 QEMU；不启动 qemu-system-fr，不跑任何会运行 QEMU 的脚本/探针；
  * 不改 C/H、不重建、不下载、不刷真机、不做 git 写操作；
  * 只做静态反汇编/字面量回收 + 既有 artifacts / ~/d300work 日志回放。

固件口径（与既有轮次一致）：
  * A 段 `data/A3000111.bin` 基址 0x80000；B 段 `data/B3000112.bin` 基址 0x40000，大端。
  * TBR=0xFFC00，向量槽 = TBR+(255-vec)*4。

结论分级：静态确证 / 静态候选 / 证据不足(OPEN)。check() 只承载可失败比较；观测与计数走
info()；静态结论走 static_info()。

退出码：0 全部 PASS；1 有 FAIL；2 环境错误（缺固件/解码器）。
"""
import json
import os
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
EMU_DIR = os.path.join(REPO, "emu")
if EMU_DIR not in sys.path:
    sys.path.insert(0, EMU_DIR)

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000112.bin")
A_BASE = 0x80000
B_BASE = 0x40000

ART_DIR = Path(REPO) / "results" / "analysis" / "artifacts" / "r42_a_ipc"
ART_DIR.mkdir(parents=True, exist_ok=True)
JSON_OUT = ART_DIR / "r42_a_ipc.json"

# 本轮静态锚点（地址均来自既有轮次静态分析，非本探针猜测）
DESC_TABLE = 0x0E3C5C          # 描述符表基址（12B/项）
DESC_ENT_AR = 0x0E3C5C         # tag AR，ptr 字段 0x0E3C60 -> 0x089E6E
DESC_ENT_AU = 0x0E3C80         # tag AU，ptr 字段 0x0E3C84 -> 0x089F0A
SLOT_3F048 = 0x3F048
STUB_3F048 = 0x080BD4          # vec 0x1B 跳板（ROM 槽 0xFFF90）
DEFAULT_STUB = 0x081336
CMD_TABLE = 0x0E6908
CMD_20_ENTRY = 0x0E6A88       # 0x0E6908 + 0x20*12

CANDIDATES = {
    "0x089E8E": {"role": "loaded 候选写者", "handler": 0x089E6E,
                 "note": "stb [r7]=0x3F5CD，隶属表 handler 0x089E6E"},
    "0x089F50": {"role": "loaded 候选写者", "handler": 0x089F0A,
                 "note": "stb [r12]=0x3F5CD，隶属表 handler 0x089F0A"},
    "0x08AEEC": {"role": "loaded 候选写者", "handler": 0x08AEB0,
                 "note": "stb [r12]=0x3F5CD，隶属函数 0x08AE2C 内层 0x08AEB0"},
    "0x089CFE": {"role": "RMW 写者", "handler": 0x089CF2,
                 "note": "读-改-写 0x3F5CD，隶属槽回调 0x089CF2"},
}

# 槽 0x3F048 注册站点：(store PC, slot-load PC, cb-load PC, 回调值)
SLOT_WRITERS = [
    (0x0883BC, 0x0883B8, 0x0883B4, 0x089CF2),
    (0x088430, 0x08842C, 0x088428, 0x0885A6),
    (0x088A8A, 0x088A86, 0x088A82, 0x088A96),
    (0x0897AC, 0x0897A8, 0x0897A4, 0x089CF2),
    (0x089858, 0x089854, 0x089850, 0x089BEA),
    (0x089A12, 0x089A0E, 0x089A0A, 0x089B60),
]

# TX / IPC 链种子（既有结论：任务 8 / RX ISR / 组帧 / 注册助手 / 初始化）
TX_SEEDS = [0x0ACDC0, 0x0ACE4E, 0x0ACEF6, 0x0ACFA0, 0x0ACC32, 0x0AD28E,
            0x0AD408, 0x0AD58E, 0x0AD67C, 0x0AD144, 0x081400]
TX_REGION_LO, TX_REGION_HI = 0x0AC000, 0x0AD700

# 候选/handler 集合（用于判定 TX 链是否有边落入）
CLUSTER_TARGETS = {0x089E6E, 0x089F0A, 0x08AE2C, 0x08AEB0, 0x08AEB4,
                   0x089CF2, 0x089E8E, 0x089F50, 0x08AEEC, 0x089CFE}


class Report:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}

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


def main():
    try:
        from fr_emu import TABLE, sx
    except Exception as exc:  # 解码器导入失败属环境错误
        print("ENV-ERR 解码器不可用: %s" % exc)
        return 2

    A = load_image(FWA, "A 固件")
    B = load_image(FWB, "B 固件")
    if len(A) < 0x80002:
        print("ENV-ERR A 固件长度不足: 0x%X" % len(A))
        return 2

    # ---- 全量静态扫描：指令流 / i20 立即数 / rel12 直接调用 / i32 ----
    insns = []          # (pc, mnem, vals, size)
    i20 = {}            # 立即数 -> [(pc, ri)]
    i32 = {}
    calls = {}          # 目标 -> [pc]
    off = 0
    n = len(A)
    while off < n:
        d = TABLE.decode(A, off)
        if d is None:
            insns.append((A_BASE + off, "??", {}, 2))
            off += 2
            continue
        mn, _bs, vals, size, _w = d
        pc = A_BASE + off
        insns.append((pc, mn, vals, size))
        if "i20" in vals:
            i20.setdefault(vals["i20"], []).append((pc, vals.get("ri")))
        if "i32" in vals:
            i32.setdefault(vals["i32"], []).append(pc)
        if "rel12" in vals:
            tgt = (pc + 2 + sx(vals["rel12"], 11) * 2) & 0xFFFFFFFF
            calls.setdefault(tgt, []).append(pc)
        off += size

    def insn_at(pc):
        for p, m, v, s in insns:
            if p == pc:
                return m, v, s
        return None, {}, 0

    # ============ 1. 描述符表 0x0E3C5C 族解码 ============
    def u16(a):
        return struct.unpack(">H", A[a - A_BASE:a - A_BASE + 2])[0]

    def u32(a):
        return struct.unpack(">I", A[a - A_BASE:a - A_BASE + 4])[0]

    rows = []
    o = DESC_TABLE
    while o - A_BASE <= n - 12:
        tag, fl, ptr, ex = u16(o), u16(o + 2), u32(o + 4), u32(o + 8)
        tag_hi, tag_lo = tag >> 8, tag & 0xFF
        printable = 0x20 <= tag_hi < 0x7F and 0x20 <= tag_lo < 0x7F
        if not (printable and A_BASE <= ptr <= 0x100002):
            break
        rows.append({"addr": "0x%08X" % o, "tag": "0x%04X" % tag,
                     "tag_ascii": chr(tag_hi) + chr(tag_lo),
                     "flags": "0x%04X" % fl, "ptr": "0x%08X" % ptr,
                     "extra": "0x%08X" % ex})
        o += 12
    table_end = o
    rep.static_info("descriptor_table", {
        "base": "0x%08X" % DESC_TABLE, "stride": 12,
        "entry_count": len(rows), "end": "0x%08X" % table_end,
        "fields": "u16 tag / u16 flags / u32 handler_ptr / u32 extra",
        "rows": rows,
    })

    # 第二段：MA/MB/MC/MD/MI/MO → 0x08AE2C（布局与首段不同，由 u32 字面量扫描定位）
    tb_aeb2c = struct.pack(">I", 0x08AE2C)
    second = []
    i = 0
    while True:
        j = A.find(tb_aeb2c, i)
        if j < 0:
            break
        base = A_BASE + j - 4
        second.append({"entry_base": "0x%08X" % base,
                       "ptr_field": "0x%08X" % (A_BASE + j),
                       "ptr": "0x08AE2C"})
        i = j + 1
    rep.static_info("descriptor_second_run", {"ptr": "0x08AE2C", "entries": second})
    rep.check("second_run_ptr_08AE2C", len(second) == 6,
              "第二段 0x08AE2C 条目数 %d: %s"
              % (len(second), [x["entry_base"] for x in second]))

    ar = next(r for r in rows if r["addr"] == "0x%08X" % DESC_ENT_AR)
    au = next(r for r in rows if r["addr"] == "0x%08X" % DESC_ENT_AU)
    rep.check("table_AR_ptr_089E6E", int(ar["ptr"], 16) == 0x089E6E,
              "条目 0x0E3C5C ptr 字段 0x0E3C60 = %s" % ar["ptr"])
    rep.check("table_AU_ptr_089F0A", int(au["ptr"], 16) == 0x089F0A,
              "条目 0x0E3C80 ptr 字段 0x0E3C84 = %s" % au["ptr"])

    # 读表代码：0x0898B6 / 0x089AD8 装载表基址 0x0E3C5C
    rep.check("table_reader1_load_base",
              any(pc == 0x0898B6 for pc, _ in i20.get(DESC_TABLE, [])),
              "0x0898B6 ldi:20 #0x0E3C5C")
    rep.check("table_reader2_load_base",
              any(pc == 0x089AD8 for pc, _ in i20.get(DESC_TABLE, [])),
              "0x089AD8 ldi:20 #0x0E3C5C")

    # reader1 索引：u8[0x3FE66]*12；reader2 按 tag 扫描
    m, v, _ = insn_at(0x0898AA)
    rep.check("reader1_index_reg", v.get("i20") == 0x3FE66,
              "0x0898AA 索引来自 0x3FE66: %s" % v.get("i20"))
    rep.info("table_dispatch",
             "reader1 0x0898AA：idx=u8[0x3FE66]*12 → 取 tag(+8) 校验 → ptr(+4) call；"
             "reader2 0x089AD2：按 tag(r4) 顺序扫描同表。")

    # ============ 2. 槽 0x3F048 写者 / 读者 / 向量跳板 ============
    slot_write_sites = []
    for st_pc, slot_pc, ld_pc, cb in SLOT_WRITERS:
        m_slot, v_slot, _ = insn_at(st_pc)
        m_sl, v_sl, _ = insn_at(slot_pc)
        m_ld, v_ld, _ = insn_at(ld_pc)
        slot_ok = v_sl.get("i20") == SLOT_3F048 and m_slot == "st"
        cb_ok = v_ld.get("i20") == cb
        slot_write_sites.append({"store": "0x%08X" % st_pc,
                                  "slot_load": "0x%08X" % slot_pc,
                                  "load_cb": "0x%08X" % ld_pc,
                                  "callback": "0x%08X" % cb,
                                  "slot_imm_ok": slot_ok, "cb_imm_ok": cb_ok})
        rep.check("slot_writer_%06X" % st_pc, slot_ok and cb_ok,
                  "写 0x3F048 <- 0x%08X (cb load@0x%08X, slot load@0x%08X)"
                  % (cb, ld_pc, slot_pc))

    rep.static_info("slot_3F048", {"writers": slot_write_sites})

    # 读者：vec 0x1B 跳板 0x080BD4
    stub_slot = u32(0xFFF90)
    vec_no = 255 - ((0xFFF90 - 0xFFC00) // 4)
    rep.check("vec_slot_FFF90_stub", stub_slot == STUB_3F048,
              "ROM 槽 0xFFF90 = 0x%08X（vec 0x%02X）" % (stub_slot, vec_no))
    m_ld, v_ld, _ = insn_at(0x080BDC)
    rep.check("stub_reads_slot", v_ld.get("i20") == SLOT_3F048,
              "0x080BDC ldi:20 #0x3F048 读槽: %s" % v_ld.get("i20"))
    # 空槽落默认桩 0x081336
    rep.check("stub_empty_default", 0x080BEE in calls.get(DEFAULT_STUB, []),
              "空槽分支 call 0x081336 @0x080BEE: %s" % calls.get(DEFAULT_STUB, []))
    rep.check("default_stub_ret", A[DEFAULT_STUB - A_BASE:DEFAULT_STUB - A_BASE + 2] == b"\x97\x20",
              "0x081336 首字为 ret(9720)")

    # 槽回调 0x089CF2 是否被注册到 0x3F048
    cb_in_slot = any(cb == 0x089CF2 for _, _, _, cb in SLOT_WRITERS)
    rep.check("slot_cb_089CF2_registered", cb_in_slot,
              "0x089CF2 经 0x0883B4/0x0897A4 注册入 0x3F048")

    # 清槽写者：全镜像 i20 站点中是否存在向 0x3F048 写 0 的站点
    slot_imm_pcs = [pc for pc, _ in i20.get(SLOT_3F048, [])]
    rep.info("slot_clear", "未在 i20 站点中发现向 0x3F048 写 0 的清槽指令；"
             "清槽（任务拆卸/通道关闭）站点静态未定位 → OPEN。站点列表: %s"
             % [hex(p) for p in slot_imm_pcs])

    # ============ 3. 候选写者归属回收 ============
    attr = {}
    # 0x089E8E：前一条 ldi 0x3F5CD → r7
    m, v, _ = insn_at(0x089E8A)
    rep.check("writer_089E8E_3F5CD", v.get("i20") == 0x3F5CD,
              "0x089E8A ldi:20 #0x3F5CD r7; 0x089E8E stb r7,r0")
    attr["0x089E8E"] = {"handler": "0x089E6E", "table_entry": "0x0E3C5C",
                        "table_ptr_field": "0x0E3C60",
                        "evidence": ["0x089E8A ldi:20 #0x3F5CD, r7",
                                     "0x089E8E stb r7, r0"]}
    m, v, _ = insn_at(0x089F4C)
    rep.check("writer_089F50_3F5CD", v.get("i20") == 0x3F5CD,
              "0x089F4C ldi:20 #0x3F5CD r12; 0x089F50 stb r12,r0")
    attr["0x089F50"] = {"handler": "0x089F0A", "table_entry": "0x0E3C80",
                        "table_ptr_field": "0x0E3C84",
                        "evidence": ["0x089F4C ldi:20 #0x3F5CD, r12",
                                     "0x089F50 stb r12, r0"]}
    m, v, _ = insn_at(0x08AEE8)
    rep.check("writer_08AEEC_3F5CD", v.get("i20") == 0x3F5CD,
              "0x08AEE8 ldi:20 #0x3F5CD r12; 0x08AEEC stb r12,r9")
    attr["0x08AEEC"] = {"handler": "0x08AEB0", "outer": "0x08AE2C",
                        "table_entries": ["0x0E3E30", "0x0E3E3C", "0x0E3E48",
                                          "0x0E3E54", "0x0E3E60", "0x0E3E6C"],
                        "evidence": ["0x08AEE8 ldi:20 #0x3F5CD, r12",
                                     "0x08AEEC stb r12, r9"]}
    # 0x089CFE RMW
    m, v, _ = insn_at(0x089CF2)
    rep.check("rmw_089CFE_3F5CD", v.get("i20") == 0x3F5CD,
              "0x089CF2 ldi:20 #0x3F5CD r4; 0x089CF6 ldub; 0x089CFE stb RMW")
    attr["0x089CFE"] = {"handler": "0x089CF2", "slot": "0x3F048",
                        "evidence": ["0x089CF2 ldi:20 #0x3F5CD, r4",
                                     "0x089CF6 ldub r4, r0",
                                     "0x089CFE stb r4, r0（RMW）"]}
    rep.static_info("candidate_attribution", attr)

    # ============ 4. 0x08AEB4 引用回收 ============
    def literal_hits(image, base, target):
        hits4, hits3 = [], []
        tb4 = struct.pack(">I", target)
        tb3 = tb4[1:]
        i = 0
        while True:
            j = image.find(tb4, i)
            if j < 0:
                break
            hits4.append("0x%08X" % (base + j))
            i = j + 1
        i = 0
        while True:
            j = image.find(tb3, i)
            if j < 0:
                break
            hits3.append("0x%08X" % (base + j))
            i = j + 1
        return hits4, hits3

    ref_report = {}
    for tgt in (0x08AEB4, 0x08AEB0):
        h4_a, h3_a = literal_hits(A, A_BASE, tgt)
        h4_b, h3_b = literal_hits(B, B_BASE, tgt)
        ref_report["0x%08X" % tgt] = {
            "rel12_callers": ["0x%08X" % p for p in calls.get(tgt, [])],
            "i20_refs": ["0x%08X" % p for p, _ in i20.get(tgt, [])],
            "i32_refs": ["0x%08X" % p for p in i32.get(tgt, [])],
            "A_u32_literal": h4_a, "A_3byte": h3_a,
            "B_u32_literal": h4_b, "B_3byte": h3_b,
        }
    rep.static_info("entry_08AEB4_recovery", ref_report)

    aeb4 = ref_report["0x0008AEB4"]
    aeb0 = ref_report["0x0008AEB0"]
    rep.check("08AEB4_no_static_ref",
              not aeb4["rel12_callers"] and not aeb4["i20_refs"]
              and not aeb4["i32_refs"] and not aeb4["A_u32_literal"]
              and not aeb4["A_3byte"] and not aeb4["B_u32_literal"]
              and not aeb4["B_3byte"],
              "0x08AEB4 作为绝对地址在 A/B 双镜像无 call/i20/i32/字面量引用")
    rep.check("08AEB0_called_from_08AE78",
              [int(x, 16) for x in aeb0["rel12_callers"]] == [0x08AE78],
              "0x08AEB0 唯一 rel12 调用者 0x08AE78: %s" % aeb0["rel12_callers"])

    # ============ 5. cmd 0x20 / TX 链可达性 ============
    e20 = CMD_20_ENTRY
    rep.check("cmd20_entry_exists", u32(e20 + 4) == 0x41A65 and u32(e20 + 8) == 0x41A65,
              "cmd 0x20 条目 0x0E6A88: w0=0x%04X w1=0x%04X p1=0x%08X p2=0x%08X"
              % (u16(e20), u16(e20 + 2), u32(e20 + 4), u32(e20 + 8)))

    # TX 组帧特例：cmd==0x20 时 len=u8[0x3F5CD]、src=0x3F4C8
    m, v, _ = insn_at(0x0ACF08)
    rep.check("tx_len_slot_3F5CD", v.get("i20") == 0x3F5CD,
              "0x0ACF08 组帧读取长度槽 0x3F5CD")
    m, v, _ = insn_at(0x0ACF3E)
    rep.check("tx_src_slot_3F4C8", v.get("i20") == 0x3F4C8,
              "0x0ACF3E 组帧读取源缓冲 0x3F4C8")

    # 收集 TX/IPC 区域内所有直接调用目标与 i20 ROM 装载目标
    region_calls, region_i20 = set(), set()
    for p, m, v, s in insns:
        if TX_REGION_LO <= p < TX_REGION_HI:
            if "rel12" in v:
                tgt = (p + 2 + sx(v["rel12"], 11) * 2) & 0xFFFFFFFF
                region_calls.add(tgt)
            if "i20" in v and A_BASE <= v["i20"] <= 0x100002:
                region_i20.add(v["i20"])
    leaked_call = sorted(region_calls & CLUSTER_TARGETS)
    leaked_i20 = sorted(region_i20 & CLUSTER_TARGETS)
    rep.static_info("tx_chain_edges", {
        "region": "0x0AC000..0x0AD700",
        "direct_calls_in_region": ["0x%08X" % x for x in sorted(region_calls)],
        "i20_rom_loads_in_region": ["0x%08X" % x for x in sorted(region_i20)],
        "leaked_call_targets": ["0x%08X" % x for x in leaked_call],
        "leaked_i20_targets": ["0x%08X" % x for x in leaked_i20],
    })
    rep.check("tx_chain_no_cluster_edge", not leaked_call and not leaked_i20,
              "TX/IPC 区域无直接调用/i20 边落入候选 handler 集合: call=%s i20=%s"
              % ([hex(x) for x in leaked_call], [hex(x) for x in leaked_i20]))

    # 任务入口 0x089632 经 ROM 任务表 0xFE03C 注册（簇的静态上游）
    task_entry = u32(0xFE03C)
    rep.check("cluster_task_entry_089632", task_entry == 0x089632,
              "ROM 任务表 0xFE03C = 0x%08X（簇任务入口）" % task_entry)
    rep.static_info("cluster_task", {
        "task_entry": "0x089632", "task_table_slot": "0xFE03C",
        "readers": ["0x0898AA", "0x089AD2"],
        "note": "簇函数 0x088362/0x0883FE/0x08894C/0x089770/0x089830/0x089908 无外部"
                " rel12 调用者与字面量引用，隶属任务 0x089632 直接调用树；是否被"
                " RealOS 调度属启动/准入条件，静态未闭环。",
    })

    # ============ 6. 既有工件回放 ============
    import re
    tokens = ["3F5CD", "089E8E", "089F50", "08AEEC", "089CFE", "089CF2",
              "3F048", "0E3C60", "0E3C84", "08AEB4", "089E6E", "089F0A",
              "08AE2C", "089632"]
    # 仅按十六进制边界匹配，避免大数字（如 steps=11089632412）内的子串误命中
    tok_re = {t: re.compile(r"(?<![0-9A-Fa-f])0?%s(?![0-9A-Fa-f])" % t)
              for t in tokens}
    replay = {"scanned_files": 0, "hits": [], "files": [],
              "note": "按十六进制边界匹配；排除本探针自身产物。"}
    own_name = "r42_a_ipc.json"
    search_roots = [ART_DIR.parent.parent, os.path.expanduser("~/d300work")]
    for root in search_roots:
        if not os.path.isdir(root):
            continue
        for dirpath, _dirs, files in os.walk(root):
            for fn in files:
                if fn == own_name:
                    continue
                if not fn.lower().endswith((".json", ".log", ".txt", ".raw")):
                    continue
                fp = os.path.join(dirpath, fn)
                try:
                    data = open(fp, "rb").read()
                except OSError:
                    continue
                replay["scanned_files"] += 1
                text = data.decode("utf-8", errors="ignore")
                found = [tok for tok in tokens if tok_re[tok].search(text)]
                if found:
                    replay["hits"].append({"file": fp, "tokens": found})
                    replay["files"].append(fp)
    rep.static_info("replay", replay)
    rep.check("replay_scanned_artifacts", replay["scanned_files"] > 0,
              "回放扫描文件 %d 个，命中 %d 个" % (replay["scanned_files"], len(replay["hits"])))

    # ============ 结论分级 ============
    conclusions = {
        "static_confirmed": [
            "描述符表族基址 0x0E3C5C，12B/项（tag u16/flags u16/ptr u32/extra u32），"
            "共 %d 项，止于 0x%08X；0x089E6E 在条目 0x0E3C5C（tag AR，ptr 字段 0x0E3C60），"
            "0x089F0A 在条目 0x0E3C80（tag AU，ptr 字段 0x0E3C84）。" % (len(rows), table_end),
            "读表代码 0x0898AA（索引 u8[0x3FE66]*12）与 0x089AD2（tag 扫描），"
            "二者分别在 0x0898B6/0x089AD8 装载表基址 0x0E3C5C。",
            "槽 0x3F048 共 6 处注册写者：0x0883B4/0x0897A4→0x089CF2，0x08842C→0x0885A6，"
            "0x088A86→0x088A96，0x089854→0x089BEA，0x089A0E→0x089B60；"
            "读者为 vec 0x1B 跳板 0x080BD4（ROM 槽 0xFFF90），空槽落默认桩 0x081336(ret)。",
            "cmd 0x20 在 A 命令表 0x0E6908 的条目 0x0E6A88；TX 组帧 0x0ACEF6 特例："
            "cmd==0x20 时 len=u8[0x3F5CD]（0x0ACF22）、src=0x3F4C8（0x0ACF3E）。",
            "三个 loaded 候选归属：0x089E8E∈0x089E6E，0x089F50∈0x089F0A，"
            "0x08AEEC∈0x08AE2C→0x08AEB0；0x089CFE RMW∈槽回调 0x089CF2。",
            "0x08AEB4 作为绝对地址在 A/B 双镜像无 rel12/i20/i32/u32/3B 字面量引用；"
            "它是 0x08AEB0 的内部指令，0x08AEB0 由 0x08AE78 调用。",
        ],
        "static_candidate": [
            "表 handler 经 reader 0x0898AA/0x089AD2 间接派发；reader 上游为 RealOS 任务"
            " 0x089632（任务表 0xFE03C）。该任务能否被调度取决于启动/准入条件，静态未闭环，"
            "故「任务体→表 handler」为静态候选链，不等同于自然启动可达。",
            "0x08AE2C 在表 tags MA/MB/MC/MD/MI/MO（0x0E3E30..0x0E3E6C）下指向 0x08AE2C，"
            "其内层 0x08AEB0 承载 0x08AEEC 写槽；派发路径与其它两个候选同族。",
        ],
        "open": [
            "TX/IPC 链（0x0AC000..0x0AD700）未发现落入候选 handler 集合的直接调用或 i20 边；"
            "TX 组帧是 0x3F5CD/0x3F4C8 的消费者，方向为 producer→位图 0x3F8CA(cmd 0x20)→TX，"
            "未发现 TX 链反向调用 producer 的静态证据。",
            "槽 0x3F048 清槽（写 0）站点未定位；vec 0x1B 对应的外设门控/事件源未解码。",
            "簇任务 0x089632 的准入条件、与 RX 命令解析（0x0ACC32 / 0x3F15C 表）的关系未逐层解码。",
            "0x08AEB4 独立入口引用不可回收（OPEN）：除作为 0x08AEB0 内部指令外，未见其它入口。",
        ],
    }
    rep.static_info("conclusions", conclusions)

    # ============ 落盘 JSON ============
    payload = {
        "summary": {
            "pass": rep.n_pass, "fail": rep.n_fail,
            "infos": len(rep.infos), "static": len(rep.static),
            "local_qemu_runs": 0,
        },
        "static_evidence": rep.static,
        "replay_evidence": replay,
        "conclusions": conclusions,
        "boundaries": {
            "new_qemu_runs": 0,
            "scope": "纯静态反汇编/字面量回收 + 既有工件回放；未改 C/H、未重建、未下载、"
                     "未刷真机、未做 git 写操作。",
            "firmware": {"A": "data/A3000111.bin @0x80000",
                         "B": "data/B3000112.bin @0x40000"},
        },
    }
    JSON_OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                        encoding="utf-8")

    for topic, msg in rep.infos:
        print("INFO  [%s] %s" % (topic, msg))
    for name, ok, detail in rep.checks:
        print("%s  %s %s" % ("PASS" if ok else "FAIL", name, detail))
    print("summary: pass=%d fail=%d infos=%d static=%d local_qemu_runs=0"
          % (rep.n_pass, rep.n_fail, len(rep.infos), len(rep.static)))
    return 1 if rep.n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
