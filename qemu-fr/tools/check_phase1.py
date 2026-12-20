#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段 1 交付物的静态自检（不需要 QEMU 源码树本身，只要它的 decodetree.py）。

用法：
    python3 tools/check_phase1.py [--qemu ~/qemu] [--decodetree PATH] [--emu PATH]

检查项：
  1. 生成器能否重跑，并对 fr30-opc.c + 65,536 半字扫描全绿
  2. 按 meson 的同款参数（--static-decode）跑 decodetree，全部通过
  3. 生成的 trans_* 原型与 insns-stubs.h 的定义一一对应且签名一致
  4. decode_insn16/32/48 都是 static；48 位带 _load 且被 translate.c 调用
  5. 8.2 头文件顺序与 helper 展开的硬性约束（首轮 5 类编译错误的护栏）
  6. 必填文件是否齐全

decodetree.py 的查找顺序：--decodetree → $QEMU_DECODETREE →
--qemu/scripts/decodetree.py → ~/qemu/scripts/decodetree.py →
tools/decodetree-8.2.py（本地开发用的副本，不随仓库提交）。
找不到就跳过 2/3/4，并明确打印 SKIP，不会假装通过。
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HWFR = os.path.join(ROOT, "hw", "fr")
TFR = os.path.join(ROOT, "target", "fr")

# 与 target/fr/meson.build 严格一致
DECODE_JOBS = (
    ("insns16.decode", ["-w", "16", "--static-decode=decode_insn16"]),
    ("insns32.decode", ["-w", "32", "--static-decode=decode_insn32"]),
    ("insns48.decode", ["-w", "64", "--varinsnwidth", "64",
                        "--static-decode=decode_insn48"]),
)


def run(cmd, **kw):
    print("$ " + " ".join(cmd))
    return subprocess.run(cmd, check=True, **kw)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def fail(msg):
    print("  [FAIL] " + msg)
    return 1


def find_emu(explicit):
    cands = []
    if explicit:
        cands.append(explicit)
    env = os.environ.get("FRBOX_EMU")
    if env:
        cands.append(env)
    # 开发布局：<work>/D300-emulator-analysis/emu
    # 仓库布局：<repo>/emu（本目录位于 <repo>/qemu-fr）
    cands += [
        os.path.join(ROOT, "..", "D300-emulator-analysis", "emu"),
        os.path.join(ROOT, "..", "emu"),
        os.path.join(ROOT, "emu"),
    ]
    for c in cands:
        c = os.path.abspath(c)
        if os.path.exists(os.path.join(c, "fr_emu.py")):
            return c
    raise SystemExit("找不到 fr_emu.py；用 --emu 指定 D300-emulator-analysis/emu")


def find_decodetree(explicit, qemu):
    cands = []
    if explicit:
        cands.append(explicit)
    if os.environ.get("QEMU_DECODETREE"):
        cands.append(os.environ["QEMU_DECODETREE"])
    if qemu:
        cands.append(os.path.join(qemu, "scripts", "decodetree.py"))
    cands.append(os.path.expanduser("~/qemu/scripts/decodetree.py"))
    cands.append(os.path.join(ROOT, "tools", "decodetree-8.2.py"))
    for c in cands:
        if c and os.path.exists(c):
            return os.path.abspath(c)
    return None


def directives(text):
    """只看行首预处理指令，忽略注释里出现的同样字样。"""
    out = []
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("#") and not s.startswith("# "):
            out.append(s)
    return out


def check_decode_static(texts):
    bad = 0
    for fn, _args in DECODE_JOBS:
        text = texts[fn]
        name = "decode_" + fn.split(".")[0].replace("insns", "insn")
        if not re.search(rf"^static bool {name}\(DisasContext \*ctx, "
                         rf"(uint16_t|uint32_t|uint64_t) insn\)", text, re.M):
            bad += fail(f"{fn}: 没有生成 static bool {name}()")
    if not re.search(r"^static uint64_t decode_insn48_load\(DisasContext \*ctx\)",
                     texts["insns48.decode"], re.M):
        bad += fail("insns48.decode: 没有生成 static decode_insn48_load()")
    tr = read(os.path.join(TFR, "translate.c"))
    if "decode_insn48(ctx, decode_insn48_load(ctx))" not in tr:
        bad += fail("translate.c 没有用 decode_insn48_load() 取 48 位指令")
    return bad


def check_headers():
    bad = 0
    h = read(os.path.join(TFR, "cpu.h"))
    i_param = h.find('#include "cpu-param.h"')
    i_defs = h.find('#include "exec/cpu-defs.h"')
    i_all = h.find('#include "exec/cpu-all.h"')
    if min(i_param, i_defs, i_all) < 0:
        bad += fail("cpu.h 缺 cpu-param.h / exec/cpu-defs.h / exec/cpu-all.h")
    elif not (i_param < i_all and i_defs < i_all):
        bad += fail("cpu.h 里 exec/cpu-all.h 必须在 cpu-param.h、cpu-defs.h 之后")
    if "FRCPUState" not in h:
        bad += fail("cpu.h 里 struct CPUArchState 的 typedef 名应为 FRCPUState")

    hh_dirs = directives(read(os.path.join(TFR, "helper.h")))
    if any(d.startswith("#include") or d.startswith("#ifndef") or
           d.startswith("#define") for d in hh_dirs):
        bad += fail("helper.h 必须是纯 DEF_HELPER 列表（无 guard、无 include）")

    tr_dirs = directives(read(os.path.join(TFR, "translate.c")))
    order = ['#include "exec/helper-proto.h"',
             '#include "exec/helper-gen.h"',
             '#define HELPER_H "helper.h"',
             '#include "exec/helper-info.c.inc"',
             '#undef HELPER_H']
    pos = -1
    for want in order:
        try:
            i = tr_dirs.index(want)
        except ValueError:
            bad += fail(f"translate.c 缺 {want}")
            break
        if i <= pos:
            bad += fail(f"translate.c 的 {want} 顺序不对")
            break
        pos = i

    tr = read(os.path.join(TFR, "translate.c"))
    if "target_ulong pc, void *host_pc)" not in tr:
        bad += fail("gen_intermediate_code 的 pc 参数必须是 target_ulong")

    cc = read(os.path.join(TFR, "cpu.c"))
    if '#include "hw/core/tcg-cpu-ops.h"' not in cc:
        bad += fail("cpu.c 缺 hw/core/tcg-cpu-ops.h")
    if "static void fr_restore_state_to_opc" in cc:
        bad += fail("cpu.c 不能重复定义 static fr_restore_state_to_opc")
    if "Property fr_cpu_props[]" not in cc:
        bad += fail("cpu.c 缺 fr_cpu_props 定义")

    # 语义原语：阶段 2 的所有 trans_* 都建在这四个函数上
    ops = read(os.path.join(TFR, "fr_ops.h"))
    for fn in ("fr_set_zn", "fr_add", "fr_sub", "fr_eit", "fr_reti",
               "fr_get_dr", "fr_set_dr"):
        if fn + "(" not in ops:
            bad += fail(f"fr_ops.h 缺 {fn}()")
    hc = read(os.path.join(TFR, "helper.c"))
    if "fr_eit(" not in hc:
        bad += fail("helper.c 的 do_interrupt 没有走 fr_eit()")

    # 8.2 的 accel/tcg/{cpu-exec,translate-all}.c 直接调 cpu_get_tb_cpu_state，
    # 每个 target 必须在自己的 cpu.h 里给出 static inline，否则 -Werror 下编不过。
    if "static inline void cpu_get_tb_cpu_state" not in h:
        bad += fail("cpu.h 缺 static inline cpu_get_tb_cpu_state()")
    if not re.search(r"static inline void cpu_get_tb_cpu_state\s*\(\s*"
                     r"CPUArchState\s*\*\s*env\s*,\s*vaddr\s*\*\s*pc\s*,\s*"
                     r"uint64_t\s*\*\s*cs_base\s*,\s*uint32_t\s*\*\s*flags\s*\)",
                     h):
        bad += fail("cpu_get_tb_cpu_state 必须是 "
                    "static inline void (CPUArchState *env, vaddr *pc, "
                    "uint64_t *cs_base, uint32_t *flags)")
    if not re.search(r"static inline int cpu_mmu_index\s*\(\s*"
                     r"CPUArchState\s*\*\s*env\s*,\s*bool\s*ifetch\s*\)", h):
        bad += fail("cpu.h 缺 static inline cpu_mmu_index(CPUArchState *, bool)"
                    "（cputlb.c 会调，-Werror 下编不过）")

    # 板级两个启动期陷阱（2026-12-06 在 WSL 上实跑撞到的）
    hw = read(os.path.join(ROOT, "hw", "fr", "nikon_d300.c"))
    if "memory_region_init_ram_nomigrate(" not in hw:
        bad += fail("hw/fr/nikon_d300.c 建 RAM 必须用 "
                    "memory_region_init_ram_nomigrate()；普通版本会 "
                    "DEVICE(owner) 断言：MachineState 不是 DeviceState")
    if "OBJECT(machine), name" in hw:
        bad += fail("hw/fr/nikon_d300.c 把 OBJECT(machine) 当 memory region "
                    "owner 了，启动即 abort")
    if "memory_region_init_rom(" not in hw:
        bad += fail("hw/fr/nikon_d300.c 的 ROM 区必须用 memory_region_init_rom()"
                    "建只读区（阶段 3 的边界，不要退回可写 RAM）")
    if "d300_map_rom(" not in hw:
        bad += fail("hw/fr/nikon_d300.c 缺 d300_map_rom()")
    if "d300_ui_create(machine" not in hw:
        bad += fail("hw/fr/nikon_d300.c 没有建屏显设备（d300_ui_create）")
    if "d300_map_erased_flash(" not in hw:
        bad += fail("hw/fr/nikon_d300.c 缺擦除态 flash 区（0x740000 起 1MB 全 0xFF）；"
                    "任务装配会扫那里的记录表，不建的话读回 0x00")

    # ---- 中断注入 / EIT 路径：三条都是实测踩出来的 ----
    hc = read(os.path.join(TFR, "helper.c"))
    if "FR_PS_I(env->ps)" not in hc:
        bad += fail("fr_cpu_exec_interrupt 没有检查 PS 的 I 位")
    if "FR_PS_ILM(env->ps)" not in hc:
        bad += fail("fr_cpu_exec_interrupt 没有按 ILM 阈值仲裁")
    exec_irq_body = hc.split("fr_cpu_exec_interrupt", 1)[1].split(
        "void fr_cpu_do_interrupt", 1
    )[0]
    if "env->insn_count += 1;" not in exec_irq_body:
        bad += fail("受理中断必须补 insn_count += 1（frbox 的 steps 同口径）")
    if "uint32_t ret_pc = " not in exec_irq_body or "env->pc" not in exec_irq_body:
        bad += fail("EIT 的返回地址必须先存下来再调 fr_eit，否则日志与压栈不一致")
    if "fr_cancel_irq(" not in read(os.path.join(TFR, "cpu.h")):
        bad += fail("target/fr/cpu.h 缺 fr_cancel_irq() 声明")
    if "void fr_cancel_irq(" not in hc:
        bad += fail("target/fr/helper.c 缺 fr_cancel_irq() 实现")
    disp = read(os.path.join(HWFR, "d300_disp.c")) if \
        os.path.exists(os.path.join(HWFR, "d300_disp.c")) else ""
    if "fr_cancel_irq(s->env, DISP_VEC)" not in disp:
        bad += fail("hw/fr/d300_disp.c 写 0 撤销调度请求时必须调用 fr_cancel_irq()")
    for dev_file in ("d300_disp.c", "d300_dev5c.c", "d300_evt.c",
                     "d300_done.c", "d300_dual60.c", "d300_cf.c",
                     "d300_ser50.c", "d300_watch.c"):
        dev_src = read(os.path.join(HWFR, dev_file))
        if "qemu_register_reset(" not in dev_src:
            bad += fail(f"hw/fr/{dev_file} 缺 qemu_register_reset() 复位回调")
    if "inject-at-step" not in read(os.path.join(TFR, "cpu.c")):
        bad += fail("cpu.c 缺 inject-at-step 属性")
    if "call-after-step" not in read(os.path.join(TFR, "cpu.c")):
        bad += fail("cpu.c 缺 call-after-step 属性")
    if "call-seq" not in read(os.path.join(TFR, "cpu.c")):
        bad += fail("cpu.c 缺 call-seq 属性")
    if "ZERO" not in hc:
        bad += fail("helper.c 缺 live-cmd ZERO 命令")
    tr_src = read(os.path.join(TFR, "translate.c"))
    if "inject_at" not in tr_src:
        bad += fail("translate.c 缺注入点")
    if "only_if" in tr_src:
        bad += fail("translate.c 出现了不该有的 only_if")
    # 注入点必须放在函数末尾（延迟槽还账之后），才能尊重指令自己的跳转
    tail = tr_src[tr_src.rindex("inject_at"):]
    inject_block = tail.split("tick_every", 1)[0]
    if "is_jmp == DISAS_NEXT" not in inject_block:
        bad += fail("注入点必须只在顺序执行时改写 pc（reti/jmp 已有目标，"
                    "覆盖会导致返回地址差半个指令）")

    # ---- 屏显设备（hw/fr/d300_ui.c）：三条都是实测踩出来的 ----
    ui = read(os.path.join(HWFR, "d300_ui.c")) if \
        os.path.exists(os.path.join(HWFR, "d300_ui.c")) else ""
    # ---- 0x50000000 位串行口：16 位帧 + 起始位 + 默认不驱动握手位 ----
    ser = read(os.path.join(HWFR, "d300_ser50.c")) if \
        os.path.exists(os.path.join(HWFR, "d300_ser50.c")) else ""
    if "BITS_PER_WORD 16" not in ser:
        bad += fail("d300_ser50.c 的帧长必须是 16 位")
    if "armed[ch]" not in ser:
        bad += fail("d300_ser50.c 缺起始位处理（CS 后第一个上升沿不计数据）")
    if "if (s->handshake)" not in ser:
        bad += fail("d300_ser50.c 的握手位必须可关（默认关闭才能与 oracle 逐位一致）")
    if "FR-SER50" not in ser:
        bad += fail("d300_ser50.c 收到 16 位字时必须打日志（否则抓不到帧）")
    if "d300_add_serial50(machine" not in hw:
        bad += fail("hw/fr/nikon_d300.c 没有挂 0x50000000 位串行口")
    if "D300_UI_TABS 6" not in ui:
        bad += fail("d300_ui.c 的选项卡必须是 6 个（实机：播放/拍摄/个人设定/设定/润饰/我的）")
    if "s->popup" not in ui:
        bad += fail("d300_ui.c 缺子选项浮层（popup）")

    if "graphic_console_init(" not in ui:
        bad += fail("d300_ui.c 没有建 QEMU 图形控制台")
    if "ldl_be_p(" not in ui:
        bad += fail("d300_ui.c 读客户机内存必须按大端转换（ldl_be_p）；"
                    "直接读进 uint32_t 会得到字节颠倒的值")
    if "pstrcpy(s->items[" in ui:
        bad += fail("d300_ui.c 的词条拷贝必须按长度 memcpy 并补 0；"
                    "pstrcpy 会读到上一条的残字")
    if "qemu_add_kbd_event_handler(" not in ui:
        bad += fail("d300_ui.c 没有注册键盘回调（方向键翻阅菜单）")
    if "ITEM_MAX  320" not in ui:
        bad += fail("ITEM_MAX 必须是 320：MY MENU 的色温词条实测 280 字符，"
                    "48 字节会截断（CUSTOM/MY 两个菜单的文本验收会挂）")
    if "tlen > 600" in ui:
        bad += fail("d300_ui.c 的窗口口径必须与 oracle 一致：找到下一个 "
                    "\" MENU\" 就截到那里，不能额外加 \">600 截断\"")
    font = read(os.path.join(HWFR, "font7x12.h")) if \
        os.path.exists(os.path.join(HWFR, "font7x12.h")) else ""
    if "fr_font7x12[95]" not in font:
        bad += fail("hw/fr/font7x12.h 必须是 95 个字形（32..126）；"
                    "改了就用 python tools/gen_font.py 重新生成")
    if "address_space_write_rom(" not in hw:
        bad += fail("hw/fr/nikon_d300.c 必须直接写内存装固件；"
                    "load_image_targphys 要等 rom_reset，CPU 复位时读不到向量")
    if "env->tbr + 0x3FC" not in read(os.path.join(TFR, "cpu.c")):
        bad += fail("cpu.c 复位向量槽必须是 TBR+0x3FC（= TBR+1020，"
                    "frbox machine.vector 的 255*4）")

    # 快照探针（阶段 2 的验收手段）：四个部件必须同时在位
    hh = read(os.path.join(TFR, "helper.h"))
    if "fr_dump" not in hh:
        bad += fail("helper.h 缺 DEF_HELPER_1(fr_dump, noreturn, env)")
    if "gen_helper_fr_dump(tcg_env" not in tr:
        bad += fail("translate.c 没有在目标 PC 处插入 fr_dump() 探针")
    if "tcg_gen_addi_i64(cpu_insn, cpu_insn, 1)" not in tr:
        bad += fail("translate.c 没有为 insn_count 自增（快照的 steps）")
    if tr.find("gen_helper_fr_dump(tcg_env, tcg_constant_i32(pc))") \
            > tr.find("tcg_gen_addi_i64"):
        bad += fail("fr_dump 探针必须在 insn_count 自增之前，"
                    "否则 steps 会多算目标那条指令")
    if "insn_count" not in h:
        bad += fail("cpu.h 缺 insn_count 字段")
    impl_c = read(os.path.join(TFR, "insns-impl.c")) if \
        os.path.exists(os.path.join(TFR, "insns-impl.c")) else ""
    # 延迟槽必须靠 env 里的 pending 状态跨 TB 传递（TB 可能因 MMIO 中途退出）
    if "pending_pc" not in h or "pending_valid" not in h:
        bad += fail("cpu.h 缺 pending_pc/pending_valid；延迟槽状态必须在 env 里")
    if "DISAS_TB_EXIT" not in tr:
        bad += fail("translate.c 缺 DISAS_TB_EXIT（:d 分支必须结束自己的 TB）")
    if "cpu_pending_valid" not in impl_c:
        bad += fail("insns-impl.c 的 :d 分支没有写 pending_valid")
    if "cpu_pending_valid" not in tr:
        bad += fail("translate.c 的延迟槽还账逻辑缺失")
    if "stop_pc" not in hc or "steps" not in hc:
        bad += fail("helper.c 的 fr_dump 没写出 parity_diff 需要的 stop_pc/steps")
    return bad


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--qemu", help="QEMU 源码树，用它的 scripts/decodetree.py")
    ap.add_argument("--decodetree", help="直接指定 decodetree.py")
    ap.add_argument("--emu", help="D300-emulator-analysis/emu 目录")
    args = ap.parse_args()

    emu = find_emu(args.emu)
    cpu = os.path.join(emu, "fr30.cpu")
    opc = os.path.join(emu, "fr30-opc.c")
    print(f"emu        = {emu}")

    dtree = find_decodetree(args.decodetree, args.qemu)
    print(f"decodetree = {dtree if dtree else '(未找到，跳过 2/3/4)'}")

    cmd = [sys.executable, os.path.join(HERE, "gen_decodetree.py"),
           "--cpu", cpu, "--opc", opc, "--emu", emu, "--out", TFR, "--verify"]
    if dtree:
        cmd += ["--decodetree", dtree]
    print("== 1. 重跑生成器并验证 ==")
    run(cmd)

    protos = set()
    if dtree is None:
        print("== 2/3/4. SKIP：没有 decodetree.py，无法校验生成的解码树 ==")
    else:
        print("== 2. decodetree（--static-decode，与 meson 同参数） ==")
        texts = {}
        for fn, dargs in DECODE_JOBS:
            out = tempfile.mktemp(suffix=".c.inc")
            run([sys.executable, dtree, os.path.join(TFR, fn)] + dargs +
                ["-o", out], capture_output=True)
            texts[fn] = read(out)
            os.unlink(out)
            protos |= set(re.findall(
                r"static bool (trans_\w+)\(DisasContext \*ctx, (arg_\w+) \*a\);",
                texts[fn]))
        print(f"  OK：三份 decode 全部通过，trans_* 原型 {len(protos)} 个")

        print("== 3. trans_* 原型 / 定义对齐 ==")
        stubs = read(os.path.join(TFR, "insns-stubs.h"))
        impl_path = os.path.join(TFR, "insns-impl.c")
        impl = read(impl_path) if os.path.exists(impl_path) else ""
        defs = set(re.findall(
            r"static bool (trans_\w+)\(DisasContext \*ctx, (arg_\w+) \*a\)", stubs))
        # 手写语义里既有直接写签名的，也有用宏生成的（FR_COND_BRANCH(name, ...)）
        defs |= set(re.findall(
            r"static bool (trans_[\w]+)\(DisasContext \*ctx, (arg_[\w]+) \*a\)", impl))
        for m in re.finditer(r"^FR_COND_BRANCH\((\w+),", impl, re.M):
            defs.add(("trans_" + m.group(1), "arg_" + m.group(1)))
        if protos != defs:
            print("  [FAIL] 缺失:", sorted(x[0] for x in protos - defs))
            print("  [FAIL] 多余:", sorted(x[0] for x in defs - protos))
            return 1
        n_stub = len(set(re.findall(r"static bool (trans_\w+)", stubs)))
        print(f"  OK：{len(protos)} 个 trans_* 全部对齐"
              f"（手写语义 {len(defs) - n_stub} 条，占位 {n_stub} 条）")

        print("== 4. static 解码器与 48 位取指 ==")
        if check_decode_static(texts):
            return 1
        print("  OK：decode_insn16/32/48 + decode_insn48_load 均为 static 且接好")

    print("== 5. 8.2 头文件/展开顺序护栏 ==")
    if check_headers():
        return 1
    print("  OK：包含顺序、helper 展开、TCGCPUOps、属性表全部符合")

    print("== 6. 文件清单 ==")
    need = [
        "configs/targets/fr-softmmu.mak",
        "configs/devices/fr-softmmu/default.mak",
        "target/fr/meson.build", "target/fr/Kconfig",
        "target/fr/cpu.h", "target/fr/cpu.c",
        "target/fr/cpu-param.h", "target/fr/cpu-qom.h",
        "target/fr/translate.c", "target/fr/helper.c", "target/fr/helper.h",
        "target/fr/fr_ops.h",
        "target/fr/insns16.decode", "target/fr/insns32.decode",
        "target/fr/insns48.decode", "target/fr/insn-width.h",
        "target/fr/insns-stubs.h", "target/fr/insns-meta.json",
        "hw/fr/meson.build", "hw/fr/Kconfig", "hw/fr/nikon_d300.c",
        "tools/gen_decodetree.py", "tools/install_into_qemu.py",
        "tools/check_phase1.py", "tools/parity_baseline.py",
        "tools/parity_diff.py", "tools/wsl_build.sh", "tools/wsl_smoke.sh", "tools/wsl_probe.sh",
        "tools/parity_run.sh", "tools/parity_pcs.py",
        "tools/parity_steps.py", "tools/parity_stepcmp.sh",
        "tools/parity_checkpoints.py", "tools/parity_checkpoints.sh",
        "tests/golden/checkpoints/index.json",
        "target/fr/implemented.txt", "target/fr/insns-impl.c",
        "hw/fr/d300_ui.c", "hw/fr/d300_ui.h", "hw/fr/font7x12.h",
        "hw/fr/d300_ser50.c", "hw/fr/d300_ser50.h",
        "tools/gen_font.py", "tools/parity_ui.py",
        "tools/irq_baseline.py", "tools/parity_irq.sh",
        "tests/golden/irq/index.json",
        "tools/parity_ui.sh",
        "tests/golden/d300-a.000fe50c.json",
        "tests/golden/d300-b.000407d8.json",
    ]
    missing = [p for p in need if not os.path.exists(os.path.join(ROOT, p))]
    if missing:
        return fail("缺: %s" % missing)
    inst = read(os.path.join(ROOT, "tools", "install_into_qemu.py"))
    if '"target/Kconfig"' not in inst:
        return fail("install_into_qemu.py 未注册 target/Kconfig；"
                    "缺 `source fr/Kconfig` 会让 configure 在 minikconf 处"
                    "报 undefined symbol FR")
    print(f"  OK：{len(need)} 个文件齐全")
    print("\n阶段 1 静态自检通过。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
