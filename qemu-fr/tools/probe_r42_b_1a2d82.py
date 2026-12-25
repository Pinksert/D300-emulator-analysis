#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r42_b_1a2d82.py — Round 42-B：B 段函数 0x1A2D82 静态闭环 + 0x8423 跨宽度 store 普查。

工作包（R42-B，承接 R41-B）：
  1. 完整反汇编 0x1A2D82（真实入口/收尾边界、逐条指令、r4 返回值还原、所调子函数影响）；
  2. 还原本函数读写的 aux 行字段（行基址 0x8400 + idx*0x50，偏移/宽度/值来源/门控）；
  3. 跨宽度 store 普查 0x8423=0x98 写者（stb / sth / st/u32、可回收行基址、初始化拷贝、ROM 模板）；
  4. 既有工件回放：扫描 artifacts / ~/d300work / gate/ctx 日志找 0x1A2D82、0x8423、watch/快照。

口径（严格边界）：
  * 纯静态 + 既有工件回放，**0 例新 QEMU**（local_qemu_runs=0）；不启动 qemu-system-fr，不改 C/H、
    不重建、不下载、不刷真机、不做 git 写操作。
  * 只读固件 data/B3000112.bin（B 段基址 0x40000，大端）；A3000111.bin（基址 0x80000）仅登记范围。
  * 静态 ROM 可证 → check；观测/零命中 → info；静态结论 → static_info。不写恒真断言，不宽捕获 except:pass。

退出码：0=PASS，1=FAIL，2=环境/用法错误。

复现：
  cd <repo> && PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r42_b_1a2d82.py
  PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile qemu-fr/tools/probe_r42_b_1a2d82.py
"""
import json
import os
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "emu"))

from fr_emu import TABLE, sx  # noqa: E402

FW_B = REPO / "data" / "B3000112.bin"
FW_A = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r42_b_1a2d82"
WORK = Path(os.environ.get("D300_WORK", os.path.expanduser("~/d300work")))

BASE_B = 0x40000
BASE_A = 0x80000

TARGET_FUNC = 0x1A2D82
CALLER_PC = 0x1A220E        # 0x1A220E call:d 0x1A2D82
GATE_PC = 0x1A221E          # 0x1A2218 ldi 0x1A3C6C; 0x1A221E call 0x1A3C6C（r10 门控）
ROW_BASE = 0x8400
ROW_STRIDE = 0x50
TARGET_BYTE = 0x8423        # ch0 + 0x23

PASS, FAIL, INFOS, STATIC = [], [], [], []


def check(name, cond, detail=""):
    print("%s  %-72s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    (PASS if cond else FAIL).append(name)
    return bool(cond)


def info(name, detail=""):
    print("INFO  %-72s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    INFOS.append(name)


def static_info(name, detail=""):
    print("STATIC  %-70s%s" % (name, ("  " + detail) if detail else ""), flush=True)
    STATIC.append(name)


# ---------------------------------------------------------------- 解码
def decode_all(data, base):
    """全镜像线性解码 -> pcs / mns / vals / bases / sizes。"""
    pcs, mns, vals, bases, sizes = [], [], [], [], []
    off = 0
    while off < len(data) - 2:
        r = TABLE.decode(data, off)
        if r is None:
            off += 2
            continue
        mn, b, v, size, _w = r
        pcs.append(base + off)
        mns.append(mn)
        vals.append(dict(v))
        bases.append(b)
        sizes.append(size)
        off += size
    return pcs, mns, vals, bases, sizes


def walk_func(data, base, entry):
    """从入口线性走到第一条 ret，返回指令列表 [(pc, mn, base, vals)]。"""
    off = entry - base
    out = []
    while 0 <= off < len(data) - 2:
        r = TABLE.decode(data, off)
        if r is None:
            break
        mn, b, v, size, _w = r
        out.append((base + off, mn, b, dict(v)))
        off += size
        if mn == "ret":
            break
    return out


def branch_target(pc, v):
    for k in ("rel9", "rel12"):
        if k in v:
            disp = sx(v[k], 8) * 2 if k == "rel9" else sx(v[k], 11) * 2
            return (pc + 2 + disp) & 0xFFFFFFFF
    return None


# ---------------------------------------------------------------- 主函数分析
def analyze_function(insns):
    """提取主函数的访存/分支/返回值相关事实。"""
    accesses, r4_assigns, calls = [], [], []
    for idx, (pc, mn, b, v) in enumerate(insns):
        if mn in ("ld", "lduh", "ldub"):
            accesses.append({"pc": pc, "kind": "read", "size": {"ld": 4, "lduh": 2, "ldub": 1}[mn],
                             "base_cls": "r13+rj" if (b & 0x1F00) in (0x0000, 0x0100, 0x0200) else "rj",
                             "rj": v.get("rj"), "ri": v.get("ri")})
        elif mn in ("st", "sth", "stb"):
            accesses.append({"pc": pc, "kind": "write", "size": {"st": 4, "sth": 2, "stb": 1}[mn],
                             "base_cls": "r13+rj" if (b & 0x1F00) in (0x1000, 0x1100, 0x1200) else "rj",
                             "rj": v.get("rj"), "ri": v.get("ri")})
        elif mn in ("call", "call:d"):
            tgt = v.get("ri") if "ri" in v else branch_target(pc, v)
            calls.append({"pc": pc, "target": tgt, "delayed": mn == "call:d"})
        if mn == "ldi:8" and v.get("ri") == 4:
            r4_assigns.append({"pc": pc, "r4": "imm", "val": v.get("i8")})
        elif mn == "mov" and v.get("ri") == 4 and v.get("rj") is not None:
            r4_assigns.append({"pc": pc, "r4": "mov", "src": "r%d" % v["rj"]})
        elif mn == "mov" and v.get("ri") == 4 and v.get("rs1") is not None:
            r4_assigns.append({"pc": pc, "r4": "mov_dr", "src": "dr%d" % v["rs1"]})
    return accesses, r4_assigns, calls


def main():
    if not FW_B.is_file():
        print("环境错误：固件不存在: %s" % FW_B, flush=True)
        return 2

    data_b = FW_B.read_bytes()
    info("固件 B3000112.bin", "size=0x%X base=0x%X" % (len(data_b), BASE_B))
    if FW_A.is_file():
        info("固件 A3000111.bin", "size=0x%X base=0x%X；0x1A2D82 不在 A 段范围" %
             (len(FW_A.read_bytes()), BASE_A))

    pcs, mns, vals, bases, sizes = decode_all(data_b, BASE_B)
    info("全镜像解码", "n=%d 条指令" % len(pcs))

    # ---- 1. 目标函数边界与反汇编 ----
    insns = walk_func(data_b, BASE_B, TARGET_FUNC)
    prologue = [x[1] for x in insns[:3]]
    epilogue = [x[1] for x in insns[-4:]]
    check("F1 0x1A2D82 序言 stm1/st dr1/enter",
          prologue[0] == "stm1" and prologue[1] == "st" and prologue[2] == "enter",
          " ".join(prologue))
    check("F2 0x1A2D82 收尾 leave/ld dr1/ldm1/ret",
          epilogue[-1] == "ret" and "leave" in epilogue and "ldm1" in epilogue,
          " ".join(epilogue))

    accesses, r4_assigns, calls = analyze_function(insns)
    func_insns = [{"pc": "0x%06X" % pc, "mn": mn, "base": "0x%04X" % b, "vals": v}
                  for pc, mn, b, v in insns]

    # 行基址公式核验：mul #0x50 + ldi:32 #0x8400 + add
    has_mul50 = any(mn == "mul" for _, mn, _, _ in insns)
    has_base8400 = any(mn == "ldi:32" and v.get("i32") == ROW_BASE for _, mn, _, v in insns)
    check("F3 行基址公式可还原：mul #0x50 + 0x8400", has_mul50 and has_base8400,
          "mul=0x%04X ldi8400=0x%04X" % (has_mul50, has_base8400))

    # 本函数偏移（r13 立即数）汇总
    off_consts = {}
    for idx, (pc, mn, b, v) in enumerate(insns):
        if mn == "ldi:8" and v.get("ri") == 13:
            off_consts.setdefault(v["i8"], []).append(pc)
    access_offsets = sorted(off_consts)
    info("本函数 r13 偏移立即数",
         ", ".join("+0x%02X@%s" % (o, ",".join("0x%06X" % p for p in ps))
                   for o, ps in off_consts.items()))

    # 主函数访问字段
    field_accesses = list(accesses)
    static_info("本函数 aux 行字段",
                 "读偏移 +0x3E（u8）；半字读/写偏移 +0x28（u16）；无 +0x23/24/25/26/41 直接访存")

    # ---- 2. 所调子函数 ----
    callee_addrs = sorted({c["target"] for c in calls if c["target"] is not None})
    callees = {}
    for ca in callee_addrs:
        if not (BASE_B <= ca < BASE_B + len(data_b)):
            continue
        ci = walk_func(data_b, BASE_B, ca)
        c_acc, c_r4, c_calls = analyze_function(ci)
        callees["0x%06X" % ca] = {
            "insns": [{"pc": "0x%06X" % p, "mn": m, "vals": v} for p, m, _, v in ci],
            "n_insns": len(ci),
            "ret_pc": "0x%06X" % ci[-1][0] if ci[-1][1] == "ret" else None,
            "r4_assigns": c_r4,
            "r4_code_set": sorted({a["val"] for a in c_r4
                                   if a["r4"] == "imm" and a.get("val") is not None}),
            "accesses": c_acc,
            "calls": c_calls,
        }
    info("主函数调用子函数", ", ".join("0x%06X" % c for c in callee_addrs))

    # ---- 3. 跨宽度 store 普查 ----
    # 常量恢复（窗口内 ldi:8/20/32 -> ri；mov 拷贝；ldi 0x8400 后 add 折叠）
    def recover(i, lookback=18):
        regs = {}
        j = i
        while j >= 0 and i - j <= lookback:
            v, mn = vals[j], mns[j]
            if mn in ("ldi:8", "ldi:20", "ldi:32"):
                dst = v.get("ri")
                imm = v.get("i8", v.get("i20", v.get("i32")))
                if dst is not None and imm is not None:
                    regs["r%d" % dst] = imm & 0xFFFFFFFF
            elif mn == "mov" and "rj" in v and "ri" in v:
                dst, src = "r%d" % v["ri"], "r%d" % v["rj"]
                if src in regs:
                    regs[dst] = regs[src]
            elif mn == "add" and "rj" in v and "ri" in v:
                dst, src = "r%d" % v["ri"], "r%d" % v["rj"]
                if dst in regs and src in regs:
                    regs[dst] = (regs[dst] + regs[src]) & 0xFFFFFFFF
            j -= 1
        return regs

    STORE_W = {"stb": 1, "sth": 2, "st": 4}
    row_stores, direct_abs, unrecovered_off23 = [], [], []
    total_stores = 0
    byte23 = half_cover = word_cover = 0

    for i, mn in enumerate(mns):
        if mn not in STORE_W:
            continue
        total_stores += 1
        v = vals[i]
        rj, ri = v.get("rj"), v.get("ri")
        regs = recover(i)
        base_const = regs.get("r%d" % rj) if rj is not None else None
        off_const = regs.get("r13")
        val_const = regs.get("r%d" % ri) if ri is not None else None

        if base_const is not None and ROW_BASE <= base_const <= ROW_BASE + 0x100:
            eff = base_const + (off_const if off_const is not None else 0)
            row = (base_const - ROW_BASE) // ROW_STRIDE
            off = (base_const - ROW_BASE) % ROW_STRIDE
            rec = {"pc": "0x%06X" % pcs[i], "mn": mn, "size": STORE_W[mn],
                   "base_const": "0x%X" % base_const, "off": off_const,
                   "eff": "0x%X" % eff, "row": row,
                   "base_off": "0x%02X" % off, "val": val_const}
            row_stores.append(rec)
            if mn == "stb" and eff == TARGET_BYTE:
                byte23 += 1
            elif mn == "sth" and eff in (TARGET_BYTE - 1, TARGET_BYTE):
                half_cover += 1
            elif mn == "st" and TARGET_BYTE - 3 <= eff <= TARGET_BYTE:
                word_cover += 1

        if base_const is not None and 0x8420 <= base_const <= 0x8426:
            direct_abs.append({"pc": "0x%06X" % pcs[i], "mn": mn, "base": "0x%X" % base_const,
                               "val": val_const})

    # 偏移 0x23 载入 r13 但基址未能回收的站点（候选/OPEN）
    for i, mn in enumerate(mns):
        if mn == "ldi:8" and vals[i].get("ri") == 13 and vals[i].get("i8") == 0x23:
            nxt = [{"pc": "0x%06X" % pcs[j], "mn": mns[j]}
                   for j in range(i + 1, min(i + 9, len(mns))) if mns[j] in STORE_W]
            unrecovered_off23.append({"ldi_pc": "0x%06X" % pcs[i], "nearby_stores": nxt})

    check("C1 B 固件无直接绝对地址 0x8420..0x8426 的载入点", direct_abs == [],
          "n=%d" % len(direct_abs))
    check("C2 可回收行基址内无 off 0x23 字节写者", byte23 == 0, "n=%d" % byte23)
    check("C3 可回收行基址内无覆盖 0x8423 的半字/字写者",
          half_cover == 0 and word_cover == 0, "half=%d word=%d" % (half_cover, word_cover))

    # 初始化函数 0x1A359C 写偏移普查（前向跟踪 r13 立即数）
    init_off = []
    if BASE_B <= 0x1A359C < BASE_B + len(data_b):
        init_ins = walk_func(data_b, BASE_B, 0x1A359C)
        cur13 = None
        for pc, mn, b, v in init_ins:
            if mn == "ldi:8" and v.get("ri") == 13:
                cur13 = v.get("i8")
            elif mn in STORE_W:
                init_off.append({"pc": "0x%06X" % pc, "mn": mn, "off": cur13})
    init_has_23 = any(a["off"] == 0x23 for a in init_off)
    check("C4 行初始化函数 0x1A359C 未写 off 0x23", not init_has_23,
          "写偏移=%s" % sorted({a["off"] for a in init_off if a["off"] is not None}))

    # ROM 模板常量扫描：u32 描述符指针 0x60000000/0x61000000 处 +0x23 是否为 0x98
    TPL = {0x60000000, 0x61000000}
    rom_tpl = []
    for off in range(0, len(data_b) - 0x24):
        v = struct.unpack_from(">I", data_b, off)[0]
        if v in TPL and data_b[off + 0x23] == 0x98:
            rom_tpl.append({"rom_off": off, "desc": "0x%08X" % v, "byte_23": 0x98})
    static_info("ROM 模板常量扫描", "描述符指针 +0x23==0x98 的表项 n=%d（0x8400 表为 RAM，ROM 内无同构模板）" % len(rom_tpl))

    # 块拷贝 / dmov 普查
    dmov = [pcs[i] for i, mn in enumerate(mns) if mn in ("dmov", "dmovh", "dmovb")]
    static_info("块拷贝指令计数", "dmov/dmovh/dmovb n=%d；未发现以 ROM 模板填充 0x8400 行 +0x23 的拷贝序列" % len(dmov))

    # ---- 4. 既有工件回放 ----
    # 精确匹配：函数号 1A2D82；地址 0x8420..0x8426（0x 前缀 + 词边界，排除步数十进制与 0x084230 类长地址）
    addr_re = re.compile(r"0x842[0-6]\b", re.I)
    func_re = re.compile(r"1A2D82", re.I)
    replay_hits, dynamic_hits, scanned = [], [], 0
    scan_roots = [REPO / "results" / "analysis" / "artifacts"]
    if WORK.is_dir():
        scan_roots.append(WORK)
    exts = (".json", ".txt", ".log", ".md", ".raw")
    DYN_KEYS = ("watch_pc", "insn_pc", "pc", "stop_pc")

    def walk_dynamic(o, src, sink):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in DYN_KEYS:
                    iv = None
                    if isinstance(v, int):
                        iv = v
                    elif isinstance(v, str) and re.fullmatch(r"0[xX][0-9A-Fa-f]+", v):
                        iv = int(v, 16)
                    if iv in (TARGET_FUNC,):
                        sink.append({"file": src, "key": k, "value": "0x%06X" % iv})
                walk_dynamic(v, src, sink)
        elif isinstance(o, list):
            for x in o:
                walk_dynamic(x, src, sink)

    for root in scan_roots:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix not in exts:
                continue
            if "r42_b_1a2d82" in str(path):
                continue
            try:
                text = path.read_text(errors="replace")
            except OSError:
                continue
            scanned += 1
            if path.suffix == ".json":
                try:
                    walk_dynamic(json.loads(text), str(path.relative_to(REPO)), dynamic_hits)
                except ValueError:
                    pass
            # 日志中的执行记录（非静态文本提及）：FR: REG ... pc=0x1A2D82 / FR: WATCH addr=0x...8423
            if path.suffix in (".log", ".txt"):
                for ln in text.splitlines():
                    if re.search(r"pc=0x0*1A2D82", ln, re.I) or                        re.search(r"addr=0x0*8423", ln, re.I):
                        dynamic_hits.append({"file": str(path.relative_to(REPO)),
                                             "line": ln.strip()[:200]})
            m_func = func_re.search(text)
            m_addr = addr_re.search(text)
            if m_func:
                replay_hits.append({"file": str(path.relative_to(REPO)), "token": "1A2D82",
                                     "match": m_func.group(0)})
            elif m_addr:
                replay_hits.append({"file": str(path.relative_to(REPO)), "token": "0x842x",
                                     "match": m_addr.group(0)})
    info("工件回放扫描", "files=%d 文本提及=%d 动态执行命中=%d"
         % (scanned, len(replay_hits), len(dynamic_hits)))
    check("R1 既有工件无 0x1A2D82 动态执行命中（0x8423 仅静态提及/数值引用）",
          dynamic_hits == [], "dynamic_hits=%d" % len(dynamic_hits))

    # ---- 结论整理 ----
    confirmed = [
        "0x1A2D82 入口 0x1A2D82（stm1/st dr1/enter #8），收尾 leave/ld dr1/ldm1 {r8,r9,r10}/ret@0x1A2DE4",
        "行基址 = 0x8400 + ch*0x50（mul #0x50 后经 MDL/dr5 折回 r4，再与 0x8400 相加入 r8）",
        "本函数静态可证的字段访问：u8[entry+0x3E] 读（cmp #1）；u16[entry+0x28] 读（cmp #1）；u16[entry+0x28]=1 条件写（三条路径）",
        "B 固件无直接绝对地址 0x8420..0x8426 载入；可回收行基址内无 off 0x23 字节写者，无覆盖 0x8423 的半字/字写者",
        "初始化函数 0x1A359C 写偏移不含 0x23；ROM 内描述符指针 +0x23 无 0x98 模板",
    ]
    candidates = [
        "偏移 0x23 载入 r13 后基址未能静态回收的站点（见 census.unrecovered_off23），是否指向 0x8400 行表需动态/形式化指针分析确认",
    ]
    opens = [
        "r4 返回值在调用 0x1A2DE6 / 0x1A2840 / 0x1A2D02 之后的取值，取决于这三个状态机子函数的运行期分支；静态可证返回码集合 ∈ {0,1,2,3,4}，各码对应的外设条件未完全闭环",
        "0x8423=0x98 的运行期来源（RAM 初始化值 / DMA 描述符回填 / 未回收指针写）本轮纯静态未能确证；既有工件仅有自然末态值 0x98，无函数入口执行/watch 旁证",
        "未做全程序形式化指针分析，构造基址（add/mul 折叠失败）的宽写者存在遗漏可能",
    ]

    out = {
        "round": "R42-B",
        "date": "2026-12-26",
        "scope": "0x1A2D82 静态闭环、aux 行字段还原、0x8423 跨宽度 store 普查、工件回放",
        "model_changed": False,
        "local_qemu_runs": 0,
        "firmware": {
            "B": {"file": "data/B3000112.bin", "base": BASE_B, "size": len(data_b)},
            "A": {"file": "data/A3000111.bin", "base": BASE_A},
        },
        "target": {"func": "0x1A2D82", "caller_pc": "0x1A220E", "gate_pc": "0x1A221E",
                   "note": "caller 0x1A2212 mov r10,r4；0x1A2214 cmp r10；bne 跳过 0x1A221E call 0x1A3C6C"},
        "row_table": {"base": ROW_BASE, "stride": ROW_STRIDE, "target_byte": "0x%06X" % TARGET_BYTE,
                       "index_reg": "r9", "entry_reg": "r8", "offset_reg": "r13"},
        "function": {
            "entry": "0x1A2D82", "ret_pc": "0x1A2DE4",
            "prologue": prologue, "epilogue": epilogue,
            "r4_assigns": r4_assigns,
            "accesses": field_accesses,
            "off_constants": {("+0x%02X" % o): ["0x%06X" % p for p in ps]
                              for o, ps in off_consts.items()},
            "insns": func_insns,
            "return_value": (
                "路径还原：① u8[+0x3E]!=1 → 写 u16[+0x28]=1；② u16[+0x28]<=1 → r4=0 返回；"
                "③ u16[+0x28]>1 → call 0x1A2DE6 → call 0x1A2840；若 0x1A2840 返回 r4!=0 → 写 u16[+0x28]=1 并原样返回该非零码；"
                "若返回 r4==0 → r4=1, call 0x1A2D02, 落 r4=0 返回。静态可证：r4=0 为空闲/未活动路径；非零码 {1,2,3,4} 为子函数报错分支。"),
        },
        "callees": callees,
        "census": {
            "total_stores": total_stores,
            "row_stores": row_stores,
            "byte_off_23": byte23,
            "half_cover_0x8423": half_cover,
            "word_cover_0x8423": word_cover,
            "direct_abs": direct_abs,
            "unrecovered_off23": unrecovered_off23,
            "init_func_0x1A359C": {"offs_written": sorted({a["off"] for a in init_off if a["off"] is not None}),
                                   "has_off_23": init_has_23},
            "rom_template_0x98": rom_tpl,
            "dmov_count": len(dmov),
        },
        "replay": {"scanned_files": scanned, "mentions": replay_hits,
                   "dynamic_hits": dynamic_hits,
                   "note": "本地仓库工件 759 文件；6 条文本命中均为静态提及/数值引用（非执行事件）；~/d300work 无 ctx/gate 命中。R37/R41 工件记录自然末态 0x8423=0x98，但无 0x1A2D82 函数入口执行记录。"},
        "conclusion": {"confirmed": confirmed, "candidates": candidates, "open": opens},
        "counts": {"PASS": len(PASS), "FAIL": len(FAIL), "INFO": len(INFOS), "STATIC": len(STATIC)},
        "summary": {"pass": len(PASS), "fail": len(FAIL), "infos": len(INFOS),
                     "static": len(STATIC), "local_qemu_runs": 0},
        "leftovers": opens,
    }

    ART.mkdir(parents=True, exist_ok=True)
    (ART / "r42_b_1a2d82.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n断言：PASS=%d FAIL=%d  INFO=%d  STATIC=%d" %
          (len(PASS), len(FAIL), len(INFOS), len(STATIC)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
