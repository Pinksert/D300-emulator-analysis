#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r39_vec19_source.py —— Round 39-A：raise vec 0x19 的全部代码路径与身份判定（静态普查）。

窄单问：A 段 vec 0x19 的“硅级” raise 源身份。
  - 在 QEMU 源码 /home/poohfch/qemu（只读，不改）与仓库模型 qemu-fr/hw/fr/ 中，
    普查所有 fr_request_irq(...) 调用点，逐条记录：文件:行号、vec 表达式、外设身份、
    默认开关、vec 默认值；判定哪条路径能 raise vec 0x19。
  - 固件静态事实来自既有锚点（R34/R37/R38 解码地址），本探针只做只读字节普查复核，
    不反推真机时序。

边界：
  - 本轮 0 例 QEMU 动态运行（纯源码只读 + 固件只读）。
  - 观测/计数/快照走 info()/static()；可失败比较走 check()；禁止恒真断言。
  - 不改 C/H、不重建、不下载、不 git；临时目录收尾自删。
  - RLT50 是最小替身模型，不得表述为真实 D300 外设。

用法：
    PYTHONDONTWRITEBYTECODE=1 python3 -u qemu-fr/tools/probe_r39_vec19_source.py
"""
import json
import os
import re
import shutil
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
QEMU_FR = os.path.dirname(HERE)
REPO = os.path.dirname(QEMU_FR)
QEMU_SRC = os.environ.get("QEMU_SRC", "/home/poohfch/qemu")

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000112.bin")
ART = os.path.join(REPO, "results", "analysis", "artifacts", "r39_vec19_source")
WORK = os.environ.get("D300_R39_WORK", "/home/poohfch/d300work/r39_vec19_source")

PASS = 0
FAIL = 0
INFOS = []
STATIC = []


def check(name, cond, detail):
    global PASS, FAIL
    if cond:
        PASS += 1
        INFOS.append({"check": "PASS", "name": name, "detail": detail})
    else:
        FAIL += 1
        INFOS.append({"check": "FAIL", "name": name, "detail": detail})


def info(name, detail):
    INFOS.append({"check": "INFO", "name": name, "detail": detail})


def static(name, detail):
    STATIC.append({"name": name, "detail": detail})


def read_lines(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read().splitlines()


def main():
    os.makedirs(ART, exist_ok=True)
    os.makedirs(WORK, exist_ok=True)

    # ---------- 1. 固件夹具存在性（基线复核，非真机结论） ----------
    fwa_size = os.path.getsize(FWA) if os.path.exists(FWA) else -1
    fwb_size = os.path.getsize(FWB) if os.path.exists(FWB) else -1
    check("FWA size baseline", fwa_size == 524290,
          "A3000111.bin size=%d (expect 524290)" % fwa_size)
    check("FWB size baseline", fwb_size == 7340032,
          "B3000112.bin size=%d (expect 7340032)" % fwb_size)

    # ---------- 2. 普查 hw/fr 下所有 fr_request_irq 调用点 ----------
    hw_dir = os.path.join(QEMU_SRC, "hw", "fr")
    producers = []
    for fn in sorted(os.listdir(hw_dir)):
        if not fn.endswith(".c") or ".bak" in fn:
            continue
        p = os.path.join(hw_dir, fn)
        lines = read_lines(p)
        for i, l in enumerate(lines, 1):
            if "fr_request_irq(" in l and not l.lstrip().startswith(("*", "//")):
                producers.append({
                    "file": "hw/fr/" + fn,
                    "line": i,
                    "src": l.strip(),
                    "context": [x.strip() for x in lines[max(0, i - 3):i - 1]],
                })
    info("producer census", "hw/fr 下 fr_request_irq 调用点 %d 条" % len(producers))

    # 2.1 vec 表达式分类（按源码行号/设备归属复核）
    def vec_expr(src):
        m = re.search(r"fr_request_irq\([^,]+,\s*([^,]+),", src)
        return m.group(1).strip() if m else "?"

    producers_class = []
    for pr in producers:
        producers_class.append({
            "file": pr["file"], "line": pr["line"],
            "vec_expr": vec_expr(pr["src"]), "src": pr["src"],
        })

    # 2.2 哪些调用点直接传字面量 0x19
    lit19 = [p for p in producers_class
             if re.search(r"\b0x19\b", p["vec_expr"])]
    check("no literal vec 0x19 in irq call args", len(lit19) == 0,
          "字面量 0x19 直传调用点: %s" % ([(p["file"], p["line"]) for p in lit19] or "无"))

    # ---------- 3. RLT50（唯一 env 可配为 vec 0x19 的替身定时器） ----------
    nikon = os.path.join(hw_dir, "nikon_d300.c")
    nl = read_lines(nikon)

    rlt50_call = [i for i, l in enumerate(nl, 1)
                  if "fr_request_irq(s->env, s->vec, s->level)" in l]
    check("RLT50 timer_cb raises via s->vec", len(rlt50_call) >= 1,
          "nikon_d300.c:%s" % rlt50_call)

    rlt50_default = [l.strip() for l in nl if "s->vec" in l and "0x19u" in l]
    check("RLT50 default vec = 0x19", bool(rlt50_default),
          rlt50_default[0] if rlt50_default else "未找到 0x19u 默认值")

    rlt50_gate = [(i, l.strip()) for i, l in enumerate(nl, 1)
                  if "D300_A_RLT50" in l and ("env_on" in l or "add_a_rlt50" in l)]
    check("RLT50 gated by D300_A_RLT50 (default off)", len(rlt50_gate) >= 2,
          ["%d: %s" % (i, s) for i, s in rlt50_gate])

    rlt50_reset = [i for i, l in enumerate(nl, 1)
                    if "fr_cancel_irq(s->env, s->vec)" in l]
    info("RLT50 cancel", "reset 取消请求 nikon_d300.c:%s" % rlt50_reset)

    # ---------- 4. 其余生产者的 vec 默认值复核（源码常量/env） ----------
    # 4.1 d300_disp.c: DISP_VEC 0x3F
    disp = read_lines(os.path.join(hw_dir, "d300_disp.c"))
    disp_vec = [l.strip() for l in disp if "#define DISP_VEC" in l]
    info("disp producer", "d300_disp.c %s" % disp_vec)

    # 4.2 d300_lcd.c: 完成 vec 0x25 / DMA vec 0x27
    lcd = read_lines(os.path.join(hw_dir, "d300_lcd.c"))
    lcd_vecs = [l.strip() for l in lcd if "DISP_DONE_VEC" in l or "DISP_DMA_VEC" in l]
    info("lcd producer", "d300_lcd.c %s" % lcd_vecs)

    # 4.3 nikon_d300.c: B 侧 dev700 vec37/38；TICK t->vec；UART rx_vec；0x1E
    b3738 = [l.strip() for l in nl if "vec37" in l or "vec38" in l]
    info("dev700 producer", "nikon_d300.c %s" % b3738[:4])

    tick_call = [i for i, l in enumerate(nl, 1)
                 if "fr_request_irq(t->env, t->vec, t->lvl)" in l]
    info("tick producer", "D300ATick t->vec 配置化 nikon_d300.c:%s" % tick_call)

    uart_call = [i for i, l in enumerate(nl, 1)
                 if "fr_request_irq(u->env, u->rx_vec" in l]
    info("uart producer", "UART rx_vec 配置化 nikon_d300.c:%s" % uart_call)

    fixed1e = [l.strip() for l in nl if "fr_request_irq(d->env, 0x1E" in l]
    info("fixed 0x1E producer", "nikon_d300.c %s" % fixed1e)

    # 4.4 d300_cf.c: 0x3C+ch / tick_vec；d300_ser50.c: irq_vec / 0x1E / 0x1F
    cf = read_lines(os.path.join(hw_dir, "d300_cf.c"))
    cf_vecs = [l.strip() for l in cf if "fr_request_irq" in l]
    info("cf producer", "d300_cf.c %s" % cf_vecs)

    ser50 = read_lines(os.path.join(hw_dir, "d300_ser50.c"))
    ser_defs = [l.strip() for l in ser50 if "EDGE_VEC" in l and "#define" in l]
    info("ser50 producer", "d300_ser50.c %s" % ser_defs)

    dev5c = read_lines(os.path.join(hw_dir, "d300_dev5c.c"))
    dev5c_vec = [l.strip() for l in dev5c if "fr_request_irq" in l]
    info("dev5c producer", "d300_dev5c.c %s" % dev5c_vec)

    # ---------- 5. core 侧入口：fr_request_irq 与 inject 是两条路径 ----------
    helper = os.path.join(QEMU_SRC, "target", "fr", "helper.c")
    hl = read_lines(helper) if os.path.exists(helper) else []
    req_def = [(i, l.strip()) for i, l in enumerate(hl, 1)
               if re.match(r"\s*(static\s+)?void\s+fr_request_irq", l)]
    info("core irq entry", "target/fr/helper.c %s" % req_def)
    inject_lines = [(i, l.strip()) for i, l in enumerate(hl, 1)
                    if "inject_force" in l or "from_inject" in l]
    info("inject path separate", "helper.c inject/force 相关行 %d 条" % len(inject_lines))

    # ---------- 6. 固件只读字节普查（R34 基线复核） ----------
    with open(FWA, "rb") as f:
        a = f.read()
    ptr_430 = struct.unpack(">I", struct.pack(">I", 0x000AD430))[0]
    cnt_430 = a.count(struct.pack(">I", ptr_430))
    check("no u32BE 0x000AD430 in FWA (R34 baseline)", cnt_430 == 0,
          "A 段绝对指针 0x000AD430 出现 %d 次" % cnt_430)

    # 向量槽：R37/R38 记录 vec 0x19 ISR stub 入口 0x080B78，槽 0x000FFF98
    slot_va = 0xFFF98
    slot_off = slot_va - 0x80000  # A 段基址 0x80000，文件偏移 = 地址 - 基址
    slot_val = struct.unpack(">I", a[slot_off:slot_off + 4])[0]
    static("vec 0x19 vector slot",
           "槽 0x%06X 大端 u32 = 0x%08X（锚点 R37/R38：ISR stub 0x080B78）"
           % (slot_va, slot_val))

    # ---------- 7. 固件静态事实（锚点解码地址，引用 R34/R37/R38） ----------
    static("stub 0x080B78 派发体",
           "0x080B82 ldi:20 R4=0x3F040；0x080B8C ld R0,[R4]；0x080B94 call @R0；"
           "0x080BA4 reti（R37/R38 解码）")
    static("callback 0x0AD430 体",
           "0x0AD430 stm1；0x0AD43A ldi R8=0x41A56；0x0AD442 borl #0xC R8（mask 0xC，"
           "置 bit2/bit3）；0x0AD4CA ret（R34 解码）")
    static("注册链 0x0AD67C",
           "0x0AD67C：R6=0x3F040；R5≠0 且 R4≠0 时 0x0AD69C st [R6],R4；"
           "清槽站 0x0AD6EA/0x0AD6FE（R34 回放）")
    static("无直连调用",
           "A/B 段无相对 call 直连 0x0AD430，无 u32 表项指针；仅 0x0AD424 ldi:20 R4=0xAD430 "
           "后经 0x0AD428 call 0xAD67C 注册（R34 普查）")
    static("R38 动态回放",
           "注入 vec 0x19（force=1）+ 反事实槽 0x3F040=0x0AD430 下闭合："
           "0x080B78→0x080B94→0x0AD430→0x0AD442 位图写→ret→0x080BA4 reti；"
           "RLT50 arms=317/fires=317（R38 工件，诊断激励，非自然时序）")

    # ---------- 8. 身份判定 ----------
    conclusion = {
        "model_producers_total": len(producers_class),
        "vec19_model_paths": [
            {
                "path": "RLT50 最小重载定时器替身 timer_cb → fr_request_irq(env, s->vec, s->level)",
                "file": "hw/fr/nikon_d300.c",
                "call_line": rlt50_call[0] if rlt50_call else None,
                "vec_expr": "s->vec",
                "default_vec": "0x19",
                "default_level": "0x10",
                "gate": "D300_A_RLT50 环境变量，未设置时不建窗口（默认关）",
                "period_model": "cycle_ns=(TMRLR+1)*1000（1 拍=1µs），可用 D300_A_RLT50_DELAY_US 覆盖",
                "identity": "替身模型：8 字节寄存器影子（TMRLR 0x50..0x51 / TMCSR 0x56..0x57）"
                            "+ QEMU_CLOCK_VIRTUAL 虚拟定时器；非真机周期/优先级/中断链建模",
            }
        ],
        "other_producers_vecs": [
            "disp: vec 0x3F",
            "lcd: 完成 0x25 / DMA 0x27",
            "B 侧 dev700: vec 0x37/0x38",
            "tick: t->vec 配置化",
            "uart: rx_vec 配置化",
            "d592: 固定 vec 0x1E",
            "cf: 0x3C+ch / tick_vec",
            "ser50: irq_vec / 0x1E / 0x1F",
            "dev5c: s->vec 配置化",
            "ctr5c: irq_vec 配置化，默认 IPC_VEC_RX_SM 0x1B（!=0 才请求）",
        ],
        "core_note": "core 侧唯一受理入口 fr_request_irq（target/fr/helper.c）；inject-vec/force "
                     "是诊断注入路径，绕过 PS I/ILM 门槛，不等同外设自然请求",
        "firmware_note": "0x0AD430 是经槽 0x3F040 间接派发的注册回调；0x41A56 的写入站点 "
                         "0x0AD442 位于回调体内；静态面未定位到真实硬件事件源到 vec 0x19 的直接映射",
        "verdict": "模型源码中能 raise vec 0x19 的代码路径只有 RLT50 替身（默认关，env 可配 vec/lvl）；"
                   "其余生产者均指向别的 vec。固件静态只闭环了“回调注册→槽派发→位图写”的软件链，"
                   "未闭环“哪台硅级定时器/事件源自然 raise vec 0x19”。RLT50 不得表述为真实 D300 定时器/串口/CF/显示外设。",
    }

    out = {
        "round": "R39-A",
        "scope": "static-only; 0 QEMU dynamic runs",
        "fixtures": {"A3000111.bin": fwa_size, "B3000112.bin": fwb_size},
        "source_root": QEMU_SRC,
        "producers": producers_class,
        "core": {"req_def": req_def, "inject_lines": len(inject_lines)},
        "firmware_census": {
            "u32BE_0x000AD430_count": cnt_430,
            "vec19_slot": {"addr": "0x%06X" % slot_va, "value": "0x%08X" % slot_val},
        },
        "static_facts": STATIC,
        "conclusion": conclusion,
        "open_items": [
            "硅级物理外设身份（真实 FR30 定时器/事件源到 vec 0x19 的映射）未闭环",
            "RLT50 的 TMRLR 重载常数 1250/6250/25000/50000 对应的真机时钟节拍与中断优先级未标定",
            "0x0AD430 回调的完整业务语义与上层调用者（R4 实参来源）未追到",
            "R38 后续重复派发落到 0x0AD4F4/0x0ACAFE 等槽值，其注册/改写来源未逐条追踪",
        ],
        "counts": {"passed": PASS, "failed": FAIL, "info": len(INFOS),
                   "static": len(STATIC)},
        "infos": INFOS,
    }

    out_path = os.path.join(ART, "r39_vec19_source.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    shutil.rmtree(WORK, ignore_errors=True)
    print("PASS=%d FAIL=%d INFO=%d STATIC=%d -> %s"
          % (PASS, FAIL, len(INFOS), len(STATIC), out_path), flush=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
