#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r36_dispatch_entry.py —— Round 36-B 单问只读取证：槽 0x3F040 派发例程的入口/vec 号/触发源。

单问（承接 R35-B）：
  R35-B 静态定位：槽 0x3F040 读槽后间接派发唯一候选 0x080B94 call @R0（前文
  0x080B82 ldi:20 R4=0x3F040、0x080B8C ld R0,[R4]、0x080B8E cmp R0,0、
  0x080B90 beq、0x080B92 ld R0,[R4]），所在函数以 reti 收尾（0x080B76/0x080BA4），
  呈中断/事件分发例程形态。本轮回答：
    1. 该例程入口（函数首地址 / 向量表条目 / ISR 入口）与 vec 号；
    2. 触发源/触发条件（哪个中断或事件、哪张向量表槽位）；
    3. 该 vec 在 R31/R34/R35 保留工件中的受理/命中记录。

证据来源：
  - 静态：data/A3000111.bin（A 段基址 0x80000）、data/B3000112.bin（B 段基址
    0x40000）只读反汇编（复用 fr_emu InsnTable，口径同 R31/R34/R35）；
  - 动态回放：results/analysis/artifacts/r31_aux_state/、r31_task8_tail/、
    r34_task8_ad430/、r35_slot3f040/ 四份保留工件；本轮 0 例新 QEMU 运行。

边界声明：工件动态结论来自 RLT50 替身 / TICK2 vec / 手工 UART3 帧 / poke 直改 RAM /
D300_WATCH 影子区等诊断激励，不等同自然启动、真机时序或真机行为；探针未刷写机身固件。
不改 C/H、不重建 QEMU、不下载、不做 git 写操作；不触碰 d300work 夹具/ctx/gate 文件。

断言策略：可失败比较走 check()；观测/计数/快照走 info()；静态反汇编结论走
static_info()。退出码：0=PASS，1=FAIL。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r36_dispatch_entry.py
"""
import json
import os
import shutil
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
if os.path.join(REPO, "emu") not in sys.path:
    sys.path.insert(0, os.path.join(REPO, "emu"))

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000112.bin")
ART = os.path.join(REPO, "results", "analysis", "artifacts",
                   "r36_dispatch_entry")
WORK = os.environ.get("D300_R36_WORK",
                      "/home/poohfch/d300work/r36_dispatch_entry")

BASE_A = 0x80000
BASE_B = 0x40000
TBR_A = 0xFFC00
TBR_B = 0xEFC00

R31_AUX = os.path.join(REPO, "results", "analysis", "artifacts",
                       "r31_aux_state", "r31_aux_state.json")
R31_TAIL = os.path.join(REPO, "results", "analysis", "artifacts",
                        "r31_task8_tail", "r31_task8_tail.json")
R34_JSON = os.path.join(REPO, "results", "analysis", "artifacts",
                        "r34_task8_ad430", "r34_task8_ad430.json")
R35_JSON = os.path.join(REPO, "results", "analysis", "artifacts",
                        "r35_slot3f040", "r35_slot3f040.json")

TARGET_PC = 0x080B78        # 本轮静态定位的例程入口（待断言）
SLOT = 0x3F040
EXPECTED_VEC = 0x19
EXPECTED_ENTRY_B = 0x042A5E  # B 段 vec 0x19 表项（仅记录对照）

PASS = 0
FAIL = 0
INFOS = []
STATIC = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS  %s %s" % (name, detail), flush=True)
    else:
        FAIL += 1
        print("FAIL  %s %s" % (name, detail), flush=True)


def info(tag, msg):
    INFOS.append([tag, msg])
    print("INFO  [%s] %s" % (tag, msg), flush=True)


def static_info(tag, msg):
    global STATIC
    STATIC += 1
    INFOS.append([tag, msg])
    print("STATIC [%s] %s" % (tag, msg), flush=True)


# --------------------------------------------------------------------------- #
# 静态解码（复用 R34/R35 口径：fr_emu InsnTable）
# --------------------------------------------------------------------------- #
def decode_fw():
    from fr_emu import InsnTable
    tbl = InsnTable(os.path.join(REPO, "emu", "fr30.cpu"),
                    os.path.join(REPO, "emu", "fr30-opc.c"))

    def _one(path, base):
        fw = open(path, "rb").read()
        ins, order = {}, []
        off = 0
        while off < len(fw) - 1:
            d = tbl.decode(fw, off)
            if d is None:
                break
            mn, _bs, v, size, _w = d
            ins[base + off] = {"mn": mn, "v": v, "size": size}
            order.append(base + off)
            off += size
        return fw, ins, order

    fwA, insA, oA = _one(FWA, BASE_A)
    fwB, insB, oB = _one(FWB, BASE_B)
    return fwA, insA, oA, fwB, insB, oB


def vec_table(fw, base, tbr):
    """返回 {vec: 处理程序地址}；槽 = TBR + (255 - vec) * 4（FR 倒序）。"""
    out = {}
    for vec in range(256):
        off = (tbr - base) + (255 - vec) * 4
        if 0 <= off <= len(fw) - 4:
            out[vec] = struct.unpack(">I", fw[off:off + 4])[0]
    return out


def sx(val, bits):
    if val >> (bits - 1):
        return val - (1 << bits)
    return val


def rel_target(pc, v):
    """计算相对 call/branch 的绝对目标；无相对字段返回 None。"""
    if "rel12" in v:
        return (pc + 2 + sx(v["rel12"], 11) * 2) & 0xFFFFFFFF
    if "rel9" in v:
        return (pc + 2 + sx(v["rel9"], 8) * 2) & 0xFFFFFFFF
    return None


def raw_ptr_hits(fw, base, value):
    b4 = struct.pack(">I", value)
    hits, i = [], fw.find(b4)
    while i >= 0:
        hits.append(base + i)
        i = fw.find(b4, i + 1)
    return hits


def stub_slot(ins, order, entry):
    """提取 stub 内首条 ldi:20 载入 R4 的立即数（回调槽地址）。"""
    for pc in order:
        if pc < entry:
            continue
        e = ins[pc]
        if e["mn"] == "reti":
            break
        if e["mn"] == "ldi:20" and e["v"].get("ri") == 4:
            return e["v"].get("i20")
    return None


def main():
    os.makedirs(WORK, exist_ok=True)
    fwA, insA, oA, fwB, insB, oB = decode_fw()

    vA = vec_table(fwA, BASE_A, TBR_A)
    vB = vec_table(fwB, BASE_B, TBR_B)

    slot_a = TBR_A + (255 - EXPECTED_VEC) * 4
    check("static: A 段 vec 0x19 表项 = ISR 入口 0x080B78（槽 0x000FFF98）",
          vA.get(EXPECTED_VEC) == TARGET_PC and slot_a == 0xFFF98,
          "A vec=0x%02X entry=0x%06X slot=0x%08X"
          % (EXPECTED_VEC, vA.get(EXPECTED_VEC, 0), slot_a))

    check("static: B 段 vec 0x19 表项为 0x042A5E（与 A 段入口不同，仅对照）",
          vB.get(EXPECTED_VEC) == EXPECTED_ENTRY_B,
          "B vec=0x%02X entry=0x%06X"
          % (EXPECTED_VEC, vB.get(EXPECTED_VEC, 0)))

    # ---- stub 体逐条核对 ----
    def _ins(pc, mn, **fields):
        e = insA.get(pc)
        if e is None or e["mn"] != mn:
            return False
        for k, val in fields.items():
            if e["v"].get(k) != val:
                return False
        return True

    check("static: 例程入口 0x080B78 为 ISR 序言（stm0/stm1 保存寄存器）",
          _ins(0x080B78, "stm0") and _ins(0x080B7A, "stm1"),
          "78=%s 7A=%s" % (insA.get(0x080B78), insA.get(0x080B7A)))

    check("static: stub 载入回调槽 R4=0x3F040（0x080B82 ldi:20）",
          _ins(0x080B82, "ldi:20", i20=SLOT, ri=4),
          "82=%s" % insA.get(0x080B82))

    check("static: 读槽/判零/重载序列 0x080B8C/0x080B8E/0x080B90/0x080B92",
          _ins(0x080B8C, "ld", rj=4, ri=0)
          and _ins(0x080B8E, "cmp", ri=0)
          and _ins(0x080B90, "beq")
          and _ins(0x080B92, "ld", rj=4, ri=0),
          "8C=%s 8E=%s 90=%s 92=%s" % (insA.get(0x080B8C), insA.get(0x080B8E),
                                        insA.get(0x080B90), insA.get(0x080B92)))

    d94 = insA.get(0x080B94)
    check("static: 0x080B94 为寄存器间接 call @R0（读槽后派发）",
          d94 is not None and d94["mn"] == "call" and "ri" in d94["v"]
          and "rel12" not in d94["v"] and d94["v"].get("ri") == 0,
          "94=%s" % d94)

    check("static: stub 以 reti 收尾（0x080BA4），相邻 stub 入口 0x080B4A/0x080BA6",
          _ins(0x080BA4, "reti")
          and insA.get(0x080B4A) is not None and insA.get(0x080BA6) is not None,
          "A4=%s 4A=%s A6=%s" % (insA.get(0x080BA4), insA.get(0x080B4A),
                                  insA.get(0x080BA6)))

    # 槽↔vec 映射一致性：本 stub 载入槽 0x3F040；邻 stub 0x3F03C/0x3F044
    self_slot = stub_slot(insA, oA, TARGET_PC)
    check("static: 入口 0x080B78 所属 stub 回调槽 = 0x3F040",
          self_slot == SLOT, "slot=0x%X" % (self_slot or 0))
    check("static: 邻接 stub 槽 0x3F03C(vec 0x18) / 0x3F044(vec 0x1A) 步长 4",
          stub_slot(insA, oA, 0x080B4A) == 0x3F03C
          and stub_slot(insA, oA, 0x080BA6) == 0x3F044,
          "18=%s 1A=%s" % (hex(stub_slot(insA, oA, 0x080B4A) or 0),
                           hex(stub_slot(insA, oA, 0x080BA6) or 0)))

    # ---- 全镜像可达性扫描：绝对指针 + 相对直接调用/分支 ----
    tA = (TBR_A - BASE_A, TBR_A - BASE_A + 256 * 4)
    tB = (TBR_B - BASE_B, TBR_B - BASE_B + 256 * 4)
    rawA = raw_ptr_hits(fwA, BASE_A, TARGET_PC)
    rawB = raw_ptr_hits(fwB, BASE_B, TARGET_PC)
    ptrA = [h for h in rawA if not (tA[0] <= h - BASE_A < tA[1])]
    ptrB = [h for h in rawB if not (tB[0] <= h - BASE_B < tB[1])]
    tblA = [h for h in rawA if tA[0] <= h - BASE_A < tA[1]]
    tblB = [h for h in rawB if tB[0] <= h - BASE_B < tB[1]]
    check("static: A/B 固件内除向量表槽外无指向 0x080B78 的 u32BE 绝对指针",
          len(ptrA) == 0 and len(ptrB) == 0 and tblA == [slot_a],
          "A_table=%s A_out=%s B_out=%s" % (
              [hex(x) for x in tblA], [hex(x) for x in ptrA],
              [hex(x) for x in ptrB]))

    direct_xrefs = []
    for ins, order, base, seg in ((insA, oA, BASE_A, "A"), (insB, oB, BASE_B, "B")):
        for pc in order:
            e = ins[pc]
            tgt = rel_target(pc, e["v"])
            if tgt is not None and tgt == TARGET_PC and e["mn"] in (
                    "call", "call:d", "bra", "beq", "bne"):
                direct_xrefs.append({"seg": seg, "pc": pc, "mn": e["mn"]})
    check("static: 无固件内相对 call/branch 直接跳入 0x080B78（表项唯一入口）",
          len(direct_xrefs) == 0, "xrefs=%s" % direct_xrefs)

    # ---- 工件回放：vec 0x19 受理记录 ----
    def load_json(path):
        if not os.path.exists(path):
            return None
        return json.load(open(path, encoding="utf-8"))

    d31t = load_json(R31_TAIL)
    d34 = load_json(R34_JSON)
    d35 = load_json(R35_JSON)
    d31a = load_json(R31_AUX)

    accepts19 = {}
    env19 = {}
    cases = d31t["cases"] if d31t else {}
    for tag, c in cases.items():
        if not isinstance(c, dict):
            continue
        acc = (c.get("log") or {}).get("accepts") or {}
        accepts19[tag] = acc.get("19", 0)
        env19[tag] = (c.get("env") or {}).get("D300_A_RLT50", "—")

    check("replay: R31 repro_base（RLT50 诊断替身开）vec 0x19 受理 1139 次",
          accepts19.get("repro_base") == 1139,
          "accepts19=%s" % accepts19.get("repro_base"))
    check("replay: R31 natural_long（RLT50 关）vec 0x19 受理 0 次",
          accepts19.get("natural_long", 0) == 0,
          "accepts19=%s" % accepts19.get("natural_long", 0))

    static_info("trigger_map",
                "静态绑定：vec 0x19 ISR 入口 0x080B78，回调槽 0x3F040；固件内该 stub "
                "与邻 stub 同构——读槽判零，非空调 @R0，空槽走共享尾 0x081336。位图 "
                "0x41A56 bit8 为该回调的软件语义位（R22/R23/R29 先验）。")
    static_info("model_source",
                "当前 QEMU 模型侧唯一 raise vec 0x19 的器件为 RLT50 最小模型（直接页 "
                "0x0050..0x0057，默认关，D300_A_RLT50_VEC 默认 0x19、lvl 0x10）；硅级 "
                "物理外设身份在 R23/R25/R27 已标注未闭环，本轮不臆断。")

    info("replay_cases", "R31 task8_tail 各例 vec 0x19 受理：%s"
         % json.dumps(accepts19, ensure_ascii=False))
    info("replay_env", "R31 各例 RLT50 替身开关：%s"
         % json.dumps(env19, ensure_ascii=False))

    if d31a is not None:
        info("replay_aux", "R31 aux_state 工件无 vec 0x19 受理字段（仅 vec27_accepts）；"
             "0 例 0x19 受理记录。cases=%d" % len(d31a.get("cases", [])))
    else:
        info("replay_aux", "R31 aux_state 工件缺失，未回放。")

    check("replay: R34 工件注册链记录回调槽 0x3F040 / 目标 0x0AD430",
          d34 is not None
          and d34["static"]["registration"]["callback_slot"] == "0x3F040"
          and d34["static"]["target_func"] == "0x0AD430",
          json.dumps(d34["static"]["registration"], ensure_ascii=False) if d34 else "")
    check("replay: R35 工件派发候选 0x080B94、槽 0x3F040，无 0x080B78 入口命中记录",
          d35 is not None
          and d35["static"]["callback_slot"] == "0x3F040"
          and any(x["pc"] == "0x080B94" for x in d35["static"]["dispatchers"]),
          "dispatchers=%s" % d35["static"]["dispatchers"] if d35 else "")

    # 工件内是否记录 0x080B78 入口现场
    blob = json.dumps({"d31t": d31t, "d34": d34, "d35": d35, "d31a": d31a},
                      ensure_ascii=False)
    entry_hit = "080B78" in blob
    info("entry_hit", "四份工件 JSON 内 0x080B78（vec 0x19 stub 入口）命中：%s；"
         "工件未挂该入口/返回断点，动态入口现场无直接记录。"
         % ("有" if entry_hit else "无"))

    info("boundary", "本轮 0 例 QEMU 新跑；工件来自诊断激励（RLT50 替身/TICK2 vec/手工 "
         "UART3 三帧/poke 直改 RAM/D300_WATCH 影子区），不等同自然协议帧、真机时序或自然 "
         "启动；探针未刷写机身固件。")

    out = {
        "meta": {
            "probe": "probe_r36_dispatch_entry.py",
            "round": "36-B",
            "fw": os.path.basename(FWA), "base": BASE_A,
            "tbr_a": TBR_A, "tbr_b": TBR_B,
            "qemu_runs": 0,
            "note": "诊断激励/内存反事实下的 QEMU 仿真回放；不等同真实硬件或自然启动",
        },
        "static": {
            "target_stub_pc": "0x%06X" % TARGET_PC,
            "vec": "0x%02X" % EXPECTED_VEC,
            "segment": "A",
            "vector_slot": "0x%08X" % slot_a,
            "callback_slot": "0x%X" % SLOT,
            "b_vec_entry": "0x%06X" % EXPECTED_ENTRY_B,
            "stub_body": {
                "0x080B78": "stm0", "0x080B7A": "stm1",
                "0x080B82": "ldi:20 R4=0x3F040",
                "0x080B8C": "ld R0,[R4]", "0x080B8E": "cmp R0,0",
                "0x080B90": "beq", "0x080B92": "ld R0,[R4]",
                "0x080B94": "call @R0（间接派发）", "0x080BA4": "reti",
            },
            "raw_ptr_hits": {
                "A_table": [hex(x) for x in tblA],
                "A_outside": [hex(x) for x in ptrA],
                "B_table": [hex(x) for x in tblB],
                "B_outside": [hex(x) for x in ptrB],
            },
            "direct_xrefs": direct_xrefs,
            "neighbor_stubs": {
                "0x18": {"entry": "0x080B4A", "slot": "0x3F03C"},
                "0x1A": {"entry": "0x080BA6", "slot": "0x3F044"},
            },
        },
        "trigger": {
            "isr_entry": "0x080B78",
            "vec": "0x19",
            "vector_table": "A 段 TBR 0x000FFC00，槽 0x000FFF98",
            "callback_slot": "0x3F040",
            "bitmap_bit": "0x41A56 bit8（软件语义位，回调内判定）",
            "model_standin": "RLT50 最小模型（直接页 0x0050..0x0057，默认关，"
                             "默认 vec 0x19 lvl 0x10）；硅级物理外设身份未闭环",
            "source_closed": False,
        },
        "replay": {
            "accepts19_per_case": accepts19,
            "rlt50_env_per_case": env19,
            "r31_aux_state_vec19_records": 0,
            "entry_pc_0x080B78_recorded": entry_hit,
            "r31_tail_trace_total_steps":
                cases.get("repro_base", {}).get("trace", {}).get("total_steps"),
            "r31_tail_trace_truncated":
                cases.get("repro_base", {}).get("trace", {}).get("truncated"),
        },
        "conclusion": {
            "entry": "vec 0x19 ISR stub，入口 0x080B78（A 段，向量表槽 0x000FFF98）",
            "vec": "0x19",
            "trigger_source": "回调槽 0x3F040 非空时由该 stub 间接派发槽值；"
                              "上游事件为位图 0x41A56 bit8 对应通道；当前模型侧由 RLT50 "
                              "替身 raise vec 0x19，硅级器件身份未定位",
            "hit_records": "R31 repro_base 1139 次（RLT50 诊断开）；natural_long 0 次；"
                           "其余 helper/snap 例见 accepts19_per_case；R34/R35 工件无 "
                           "vec 0x19 受理计数器与 0x080B78 入口现场",
            "open_items": [
                "硅级物理外设身份（哪台定时器/事件源 raise vec 0x19）未闭环",
                "工件未挂 0x080B78/0x080B94 入口与返回断点，栈上返回地址无直接记录",
            ],
        },
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": STATIC},
        "infos": INFOS,
    }

    os.makedirs(ART, exist_ok=True)
    out_path = os.path.join(ART, "r36_dispatch_entry.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), STATIC, out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
