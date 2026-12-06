#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gen_decodetree.py — 把 binutils 的 CGEN 描述 emu/fr30.cpu 自动转换成 QEMU decodetree。

设计约束（对应阶段 1 的要求）
------------------------------------------------
* 唯一权威输入是 fr30.cpu（字段 dnF/df/dnmf、枚举 define-normal-insn-enum、
  操作数 dnop/define-operand、指令 dni/dnmi，以及全部 define-pmacro）。
  这里实现了一个最小 CGEN 展开器：能处理 fr30.cpu 里出现的
  define-pmacro / .str / .sym / begin 四种构造，把 8 个 pmacro 展开成
  与 fr30-opc.c 一致的具体编码。**没有任何手写的编码表**。
* fr30-opc.c 只用于 `--verify`：把生成结果与 CGEN 自己的产物逐条比对，
  任何一条对不上就非零退出，绝不放水。
* 48 位指令（ldi:32）单独落到 insns48.decode，由 decodetree 以
  `-w 64 --varinsnwidth 64` 处理 —— 因为 decodetree 的 --varinsnwidth
  只接受 16/32/64，不接受 48。
* 位号换算：CGEN 的 `(insn-lsb0? #f)` 表示位号从 MSB 起算，
  QEMU decodetree 用 LSB 位号，因此 lsb = width - msb - len。
  这与 emu/fr_emu.py 的 `(w >> (bitsize - st - ln))` 完全一致。

输出
------------------------------------------------
  target/fr/insns16.decode      (-w 16)
  target/fr/insns32.decode      (-w 32)
  target/fr/insns48.decode      (-w 64 --varinsnwidth 64)
  target/fr/insn-width.h        首字节 -> 指令长度 的 256 项表（生成，非手写）
  target/fr/insns-meta.json     每条指令的 name/mnemonic/width/mask/base/字段
  target/fr/insns-stubs.h       阶段 1 用的 trans_* 占位实现（阶段 2 替换）

用法
------------------------------------------------
  python3 tools/gen_decodetree.py \
      --cpu  <repo>/emu/fr30.cpu \
      --opc  <repo>/emu/fr30-opc.c \
      --emu  <repo>/emu \
      --out  target/fr \
      --verify
"""

import argparse
import json
import os
import re
import subprocess
import sys
from collections import OrderedDict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)          # target/fr、implemented.txt 都相对这里

# --------------------------------------------------------------------------- #
# S 表达式
# --------------------------------------------------------------------------- #


class Sym(str):
    __slots__ = ()


class Str(str):
    __slots__ = ()


class List(list):
    __slots__ = ()


class Num(int):
    __slots__ = ()


def parse_number(tok):
    t = tok
    neg = False
    if t.startswith("-"):
        neg, t = True, t[1:]
    if t.startswith("#x") or t.startswith("#X"):
        v = int(t[2:], 16)
    elif t.startswith("0x") or t.startswith("0X"):
        v = int(t[2:], 16)
    elif t.startswith("#b"):
        v = int(t[2:], 2)
    elif t.isdigit():
        v = int(t, 10)
    else:
        return None
    return -v if neg else v


def tokenize(text):
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == ";":
            while i < n and text[i] != "\n":
                i += 1
        elif c in " \t\r\n":
            i += 1
        elif c in "()":
            yield c
            i += 1
        elif c == '"':
            i += 1
            out = []
            while i < n and text[i] != '"':
                if text[i] == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                else:
                    out.append(text[i])
                    i += 1
            i += 1
            yield ("STR", "".join(out))
        else:
            j = i
            while j < n and text[j] not in ' \t\r\n();"':
                j += 1
            yield ("ATOM", text[i:j])
            i = j


def parse_sexpr(text):
    stack = [[]]
    for tk in tokenize(text):
        if tk == "(":
            stack.append([])
        elif tk == ")":
            if len(stack) < 2:
                raise SyntaxError("unbalanced ')'")
            done = List(stack.pop())
            stack[-1].append(done)
        elif isinstance(tk, tuple):
            kind, val = tk
            if kind == "STR":
                stack[-1].append(Str(val))
            else:
                num = parse_number(val)
                stack[-1].append(Num(num) if num is not None else Sym(val))
    if len(stack) != 1:
        raise SyntaxError("unbalanced '('")
    return stack[0]


# --------------------------------------------------------------------------- #
# CGEN 最小展开器
# --------------------------------------------------------------------------- #


class Macro:
    __slots__ = ("name", "params", "body")

    def __init__(self, name, params, body):
        self.name, self.params, self.body = name, params, body


def _as_text(v):
    if isinstance(v, Str):
        return str(v)
    if isinstance(v, Num):
        return str(int(v))
    if isinstance(v, Sym):
        return str(v)
    if isinstance(v, List):
        return " ".join(_as_text(x) for x in v)
    return str(v)


def expand_all(form, env, macros):
    """返回展开后的 form 列表（begin 会摊平）"""
    if isinstance(form, Sym):
        return [env.get(str(form), form)]
    if not isinstance(form, List):
        return [form]
    if not form:
        return [form]

    head = form[0]
    if isinstance(head, Sym) and str(head) in macros:
        m = macros[str(head)]
        args = [expand_value(a, env, macros) for a in form[1:]]
        if len(args) != len(m.params):
            raise ValueError(f"macro {m.name}: 参数个数 {len(args)} != {len(m.params)}")
        sub = dict(zip(m.params, args))
        out = []
        for b in m.body:
            out.extend(expand_all(b, sub, macros))
        return out

    if isinstance(head, Sym) and str(head) == "begin":
        out = []
        for b in form[1:]:
            out.extend(expand_all(b, env, macros))
        return out

    if isinstance(head, Sym) and str(head) == ".str":
        return [Str("".join(_as_text(expand_value(a, env, macros)) for a in form[1:]))]

    if isinstance(head, Sym) and str(head) == ".sym":
        return [Sym("".join(_as_text(expand_value(a, env, macros)) for a in form[1:]))]

    return [List([expand_value(x, env, macros) for x in form])]


def expand_value(x, env, macros):
    out = expand_all(x, env, macros)
    if len(out) == 1:
        return out[0]
    return List(out)


# --------------------------------------------------------------------------- #
# CPU 描述抽取
# --------------------------------------------------------------------------- #


class Device:
    def __init__(self):
        self.fields = {}          # name -> [(msb, len), ...] 首段为最高位
        self.field_order = {}     # name -> [part names]
        self.enums = {}           # SYMBOL -> (field, value)
        self.operands = {}        # operand name -> field name
        self.macros = {}
        self.insns = []           # dict

    # -- 字段 --
    def add_field(self, name, pos, length):
        self.fields[name] = [(pos, length)]

    def field_parts(self, name):
        return self.fields[name]


def parse_device(path):
    dev = Device()
    forms = parse_sexpr(open(path, encoding="utf-8", errors="replace").read())

    # 第一遍：pmacro / 字段 / 枚举 / 操作数
    for f in forms:
        if not isinstance(f, List) or not f:
            continue
        h = f[0]
        if not isinstance(h, Sym):
            continue
        if str(h) == "define-pmacro":
            spec = f[1]
            mname = str(spec[0])
            params = [str(p) for p in spec[1:]]
            dev.macros[mname] = Macro(mname, params, list(f[2:]))
        elif str(h) in ("dnf", "df"):
            dev.add_field(str(f[1]), int(f[4]), int(f[5]))
        elif str(h) == "dnmf":
            parts = [str(x) for x in f[5]] if isinstance(f[5], List) else []
            dev.field_order[str(f[1])] = parts
            # 多段字段的每段已在 dnf 里单独定义
        elif str(h) == "define-normal-insn-enum":
            prefix = str(f[4])
            fld = str(f[5])
            values = f[6]
            for idx, v in enumerate(values):
                dev.enums[prefix + _as_text(v)] = (fld, idx)
        elif str(h) == "dnop":
            dev.operands[str(f[1])] = str(f[5])
        elif str(h) == "define-operand":
            body = {str(x[0]): x[1] for x in f[1:] if isinstance(x, List) and len(x) >= 2}
            dev.operands[str(body["name"])] = str(body["index"])

    # 多段字段展开成 [(pos,len)...]
    for name, parts in dev.field_order.items():
        dev.fields[name] = []
        for p in parts:
            if p not in dev.fields or not dev.fields[p]:
                raise KeyError(f"dnmf {name}: 段 {p} 未定义")
            dev.fields[name].extend(dev.fields[p])

    # 第二遍：展开指令
    for f in forms:
        if not isinstance(f, List) or not f or not isinstance(f[0], Sym):
            continue
        if str(f[0]) in ("dni", "dnmi"):
            for out in expand_all(f, {}, dev.macros):
                dev._take_insn(out, alias=(str(f[0]) == "dnmi"))
        elif str(f[0]) != "define-pmacro":
            # 顶层宏调用（add/ldi/... 那批）
            if str(f[0]) in dev.macros:
                for out in expand_all(f, {}, dev.macros):
                    dev._take_insn(out, alias=False)
    return dev


def _take_insn(self, f, alias):
    if not isinstance(f, List) or len(f) < 7 or not isinstance(f[0], Sym):
        return
    if str(f[0]) != "dni":
        return               # dnmi 别名（NO-DIS）不进解码表
    name = str(f[1])
    syntax = str(f[4])
    opcode = f[5]
    if not isinstance(opcode, List) or not opcode:
        return
    self.insns.append({
        "name": name,
        "syntax": syntax,
        "opcode": [str(x) for x in opcode[1:]],
        "alias": alias,
    })


Device._take_insn = _take_insn


# --------------------------------------------------------------------------- #
# 编码计算
# --------------------------------------------------------------------------- #


def mask_of(pos, length, width):
    return ((1 << length) - 1) << (width - pos - length)


class Enc:
    __slots__ = ("name", "mnemonic", "syntax", "width", "mask", "base",
                 "fields", "groups")

    def __init__(self, name, mnemonic, syntax, width, mask, base, fields,
                 groups=None):
        self.name, self.mnemonic, self.syntax = name, mnemonic, syntax
        self.width, self.mask, self.base = width, mask, base
        self.fields = fields          # [(arg, msb, len)]
        self.groups = groups or []    # [(fr_name, [(msb,len),...])]


def build_encoding(dev, insn):
    fixed = []                 # (msb, len, value)
    var = []                   # (operand, msb, len)
    groups = []                # (fr_name, [(msb,len),...])
    maxbit = 0

    for tok in insn["opcode"]:
        if tok in dev.enums:
            fld, val = dev.enums[tok]
            for pos, ln in dev.field_parts(fld):
                fixed.append((pos, ln, val))
                maxbit = max(maxbit, pos + ln)
        elif tok in dev.operands:
            fld = dev.operands[tok]
            if fld in ("f-nil", "", "nil"):
                continue
            if fld not in dev.fields:
                raise KeyError(f"{insn['name']}: 操作数 {tok} -> 未知字段 {fld}")
            parts = dev.field_parts(fld)
            arg = arg_name(tok, parts)
            groups.append((fr_norm(fld), parts))
            if len(parts) == 1:
                var.append((arg, parts[0][0], parts[0][1]))
            else:
                for i, (pos, ln) in enumerate(parts):
                    var.append((f"{arg}{'hl'[i] if i < 2 else i}", pos, ln))
            for pos, ln in parts:
                maxbit = max(maxbit, pos + ln)
        else:
            raise ValueError(f"{insn['name']}: 无法解释的操作码成分 {tok!r}")

    width = ((maxbit + 15) // 16) * 16
    if width == 0 or width > 48:
        raise ValueError(f"{insn['name']}: 宽度 {width} 不支持")
    mask = base = 0
    for pos, ln, val in fixed:
        mask |= mask_of(pos, ln, width)
        base |= (val & ((1 << ln) - 1)) << (width - pos - ln)

    # 字段不得重叠（同一 bits 既是固定又是变量）
    taken = {}
    for pos, ln, _ in fixed:
        for b in range(pos, pos + ln):
            taken[b] = "opcode"
    for arg, pos, ln in var:
        for b in range(pos, pos + ln):
            if taken.get(b):
                raise ValueError(f"{insn['name']}: 位 {b} 重复（{arg} 与 opcode）")
            taken[b] = arg

    mnemonic = insn["syntax"].split()[0]
    return Enc(insn["name"], mnemonic, insn["syntax"], width, mask, base, var,
               groups)


def fr_norm(tok):
    n = tok.lower()
    for pre in ("f_", "f-"):
        if n.startswith(pre):
            n = n[2:]
            break
    return n.replace("_", "-")


def arg_name(tok, parts):
    n = tok.lower().replace("_", "")
    return n


# --------------------------------------------------------------------------- #
# 输出
# --------------------------------------------------------------------------- #


def sanitize(name):
    n = name.replace(":", "_")
    n = re.sub(r"[^0-9A-Za-z_]", "_", n)
    if n[0].isdigit():
        n = "i_" + n
    return n


def emit_decode(encs, width, decode_fn, path, extra_header):
    out = []
    out.append("# 由 tools/gen_decodetree.py 从 emu/fr30.cpu 自动生成，请勿手改。")
    out.append(f"# 指令宽度 {width} 位，共 {len(encs)} 条编码。{extra_header}")
    out.append("")

    for e in encs:
        fields = sorted(e.fields, key=lambda x: x[1])

        def walk(for_format):
            cells = []
            pos, fi = 0, 0
            while pos < width:
                if fi < len(fields) and pos == fields[fi][1]:
                    a, p_, l = fields[fi]
                    cells.append(("field", a, l))
                    pos += l
                    fi += 1
                    continue
                bit = width - pos - 1
                if not for_format and (e.mask >> bit) & 1:
                    cells.append(("bit", "1" if (e.base >> bit) & 1 else "0", 1))
                else:
                    cells.append(("bit", ".", 1))
                pos += 1
            assert fi == len(fields)
            toks, run = [], ""
            for kind, val, l in cells:
                if kind == "field" and for_format:
                    if run:
                        toks.append(run)
                        run = ""
                    toks.append(f"{val}:{l}")
                elif kind == "field":
                    run += "." * l
                else:
                    if run and run[-1] != val:
                        toks.append(run)
                        run = ""
                    run += val
            if run:
                toks.append(run)
            return toks

        fmt_toks = walk(True)
        pat_toks = walk(False)

        # 格式：只有字段布局，固定位一律 '.'（固定位由 pattern 提供）
        out.append(f"&fr_{sanitize(e.name)}  " + " ".join(a for a, _, _ in fields))
        out.append(f"@f_{sanitize(e.name)}  " + " ".join(fmt_toks)
                   + f"  &fr_{sanitize(e.name)}")
        out.append(f"{sanitize(e.name)}  " + " ".join(pat_toks)
                   + f"  @f_{sanitize(e.name)}")
        out.append("")

    open(path, "w", encoding="utf-8", newline="\n").write("\n".join(out))
    return None


def emit_width_table(encs, path):
    # 长度只由前 12 位（OP1/OP2/OP3）决定：索引 hw >> 4，共 4096 项。
    table = [0] * 4096
    for e in encs:
        sh = e.width - 16
        m16 = (e.mask >> sh) & 0xFFFF
        b16 = (e.base >> sh) & 0xFFFF
        for pref in range(4096):
            if ((pref << 4) & m16) == b16:
                w = e.width // 8
                if table[pref] and table[pref] != w:
                    raise ValueError(
                        f"前缀 0x{pref << 4:04X} 长度冲突: {table[pref]} vs {w}")
                table[pref] = w

    lines = ["/* 由 tools/gen_decodetree.py 自动生成，请勿手改。",
             " * 前 12 位（OP1+OP2+OP3）-> 指令长度（字节）。",
             " * 索引 = 取指半字 >> 4；0 表示 16 位空间里没有这条编码。",
             " * 依据 fr30.cpu 的字段位置推出，未手写任何编码。 */",
             "#ifndef FR_INSN_WIDTH_H", "#define FR_INSN_WIDTH_H", "",
             "static const uint8_t fr_insn_width[4096] = {"]
    for row in range(0, 4096, 32):
        vals = ", ".join(f"{v}" for v in table[row:row + 32])
        lines.append(f"    {vals},  /* 0x{row << 4:04X} */")
    lines += ["};", "", "#endif /* FR_INSN_WIDTH_H */", ""]
    open(path, "w", encoding="utf-8", newline="\n").write("\n".join(lines))


def load_implemented(root):
    """读 target/fr/implemented.txt：每行一个指令名，表示语义已手写在
    target/fr/insns-impl.c 里，生成器不要再产占位实现。

    这样「哪些指令已经真实现」是可数的数据，不藏在生成器代码里；
    新增一条语义只需把名字加进这个文件。
    """
    path = os.path.join(root, "target", "fr", "implemented.txt")
    if not os.path.exists(path):
        return set()
    names = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                names.add(line.split()[0])
    return names


def emit_stubs(encs16, encs32, encs48, path, implemented=()):
    impl = set(implemented)
    done = 0
    lines = ["/* 阶段 1 占位：由 tools/gen_decodetree.py 自动生成。",
             " * 语义已手写在 insns-impl.c 的指令不在这里生成"
             "（见 target/fr/implemented.txt），",
             " * 其余仍是占位，跑到就 LOG_GUEST_ERROR + 停机。 */",
             "#ifndef FR_INSNS_STUBS_H", "#define FR_INSNS_STUBS_H", ""]
    for w, encs in ((16, encs16), (32, encs32), (48, encs48)):
        for e in encs:
            name = sanitize(e.name)
            if name in impl:
                done += 1
                continue
            lines.append(f"static bool trans_{name}(DisasContext *ctx, "
                         f"arg_{name} *a)")
            lines.append("{")
            lines.append("    (void)a;")
            lines.append(f'    return fr_trans_unimplemented(ctx, a, "{e.mnemonic}", {w});')
            lines.append("}")
            lines.append("")
    lines += ["#endif /* FR_INSNS_STUBS_H */", ""]
    open(path, "w", encoding="utf-8", newline="\n").write("\n".join(lines))
    missing = impl - {sanitize(e.name) for e in (*encs16, *encs32, *encs48)}
    if missing:
        raise SystemExit(f"implemented.txt 里有不存在的指令名：{sorted(missing)}")
    print(f"占位 {len(lines)} 行，手写实现 {done} 条（implemented.txt）")


def emit_meta(encs, path):
    meta = []
    for e in encs:
        meta.append({
            "name": sanitize(e.name),
            "cgen_name": e.name,
            "mnemonic": e.mnemonic,
            "syntax": e.syntax,
            "width": e.width,
            "mask": f"0x{e.mask:012X}",
            "base": f"0x{e.base:012X}",
            "fields": [{"arg": a, "msb": p, "len": l,
                        "lsb": e.width - p - l} for a, p, l in e.fields],
        })
    json.dump(meta, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=1)


# --------------------------------------------------------------------------- #
# 验证：与 fr30-opc.c / fr_emu.py 对齐
# --------------------------------------------------------------------------- #


def verify(encs, emu_dir, cpu_path, opc_path):
    sys.path.insert(0, emu_dir)
    import fr_emu

    tab = fr_emu.InsnTable(cpu_path, opc_path)
    ok = True

    # opc 的 ifmt mask/base 只描述前 16 位（fr_emu 用 w16 匹配），
    # 这里把生成结果归一化到同样的口径再逐条比对。
    def norm(e):
        sh = e.width - 16
        return (e.width, (e.mask >> sh) & 0xFFFF, (e.base >> sh) & 0xFFFF)

    ours = {norm(e): e for e in encs}
    theirs = {}
    for k, (mnem, fs) in tab.idx.items():
        theirs[(k[0], k[1], k[2])] = (mnem, fs)

    print(f"  opc 编码条目 {len(theirs)}，生成条目 {len(ours)}")
    for k, (mnem, fs) in sorted(theirs.items()):
        e = ours.get(k)
        if e is None:
            print(f"  [缺] {k} {mnem}")
            ok = False
            continue
        if e.mnemonic != mnem:
            print(f"  [助记符不符] {k}: 生成 {e.mnemonic!r} / opc {mnem!r}")
            ok = False
    extras = []
    for k, e in sorted(ours.items()):
        if k not in theirs:
            extras.append(e.mnemonic)
    if extras:
        print(f"  [补充] 参考实现里额外存在的 FR80/81 指令：{', '.join(sorted(extras))}"
              f"（来自 fr_emu.FR80_ONLY，非手写编码）")

    # 全 65,536 半字扫描，口径与 emu/fr_cover.py 完全一致
    kind = {16: 0, 32: 0, 48: 0, 0: 0}
    by_width = {w: sorted([e for e in encs if e.width == w],
                          key=lambda e: -bin(e.mask).count("1"))
                for w in (16, 32, 48)}

    def our_decode(data):
        for w in (48, 32, 16):
            if len(data) * 8 < w:
                continue
            v = int.from_bytes(data[:w // 8], "big")
            for e in by_width[w]:
                if (v & e.mask) == e.base:
                    return e.mnemonic, w
        return None, 0

    PAD = b"\x00" * 10
    diff = 0
    for half in range(0x10000):
        data = half.to_bytes(2, "big") + PAD
        m, w = our_decode(data)
        ref = fr_emu.TABLE.decode(data, 0)
        kind[w if m else 0] += 1
        if ref is None:
            if m is not None:
                diff += 1
                if diff < 6:
                    print(f"  [扫描] 0x{half:04X} 生成 {m} 但参考未定义")
        else:
            if m != ref[0] or w != ref[3] * 8:
                diff += 1
                if diff < 6:
                    print(f"  [扫描] 0x{half:04X} 生成 {m}/{w} 参考 {ref[0]}/{ref[3] * 8}")

    total = 0x10000 - kind[0]
    print(f"  扫描结果：16 位 {kind[16]} / 32 位首字 {kind[32]} / 48 位首字 {kind[48]} / 未定义 {kind[0]}")
    print(f"  可解码合计 {total}（参考 64,682），逐字差异 {diff}")
    if kind[16] != 64346 or kind[32] != 320 or kind[48] != 16 or kind[0] != 854:
        print("  [FAIL] 分类计数与 fr_cover.py 的基线不符")
        ok = False
    if diff:
        ok = False
    return ok


def parse_decode_text(path):
    """回读 decodetree 文本：返回 [(pat_name, width, mask, base, fields)]"""
    argsets, fmts, pats = {}, {}, []

    def bits_of(tokens, width):
        pos, mask, val, fields = 0, 0, 0, []
        for t in tokens:
            if t.startswith("&") or t.startswith("@"):
                continue
            if ":" in t:
                fn, ln = t.split(":")
                ln = int(ln)
                fields.append((fn, width - pos, ln))
                pos += ln
                continue
            for ch in t:
                bit = width - pos - 1
                if ch in "01":
                    mask |= 1 << bit
                    if ch == "1":
                        val |= 1 << bit
                pos += 1
        if pos != width:
            raise ValueError(f"{path}: 行长 {pos} != {width}")
        return mask, val, fields

    for raw in open(path, encoding="utf-8"):
        line = raw.split("#")[0].strip()
        if not line:
            continue
        toks = line.split()
        if toks[0].startswith("&"):
            argsets[toks[0][1:]] = toks[1:]
            continue
        if toks[0].startswith("@"):
            name = toks[0][1:]
            fmts[name] = None
            w = _guess_width(toks[1:])
            m, v, f = bits_of([t for t in toks[1:] if not t.startswith("&")], w)
            fmts[name] = (w, m, v, f)
            continue
        name = toks[0]
        fmt = None
        body = []
        for t in toks[1:]:
            if t.startswith("@"):
                fmt = t[1:]
            else:
                body.append(t)
        w = _guess_width(body)
        m, v, f = bits_of(body, w)
        if fmt:
            fw, fm, fv, ff = fmts[fmt]
            if fw != w:
                raise ValueError(f"{path}: {name} 宽度与格式 {fmt} 不符")
            m |= fm
            v |= fv
            f = f + ff
        pats.append((name, w, m, v, f))
    return pats


def _guess_width(tokens):
    n = 0
    for t in tokens:
        if t.startswith("&") or t.startswith("@"):
            continue
        if ":" in t:
            n += int(t.split(":")[1])
        else:
            n += len(t)
    return n


def verify_emitted(out_dir, encs, emu_dir):
    """把生成出来的 .decode 文本重新解析，逐半字与 fr_emu 比对助记符+操作数"""
    sys.path.insert(0, emu_dir)
    import fr_emu

    pats = []
    for fn in ("insns16.decode", "insns32.decode", "insns48.decode"):
        pats.extend(parse_decode_text(os.path.join(out_dir, fn)))
    by_w = {16: [], 32: [], 48: []}
    for name, w, m, v, f in pats:
        by_w[w].append((name, m, v, f))
    for w in by_w:
        by_w[w].sort(key=lambda x: -bin(x[1]).count("1"))

    bad = 0
    PAD = b"\x00" * 10
    for half in range(0x10000):
        data = half.to_bytes(2, "big") + PAD
        got = None
        for w in (48, 32, 16):
            val = int.from_bytes(data[:w // 8], "big")
            for name, m, v, f in by_w[w]:
                if (val & m) == v:
                    got = (name, w, val, f)
                    break
            if got:
                break
        ref = fr_emu.TABLE.decode(data, 0)
        if ref is None and got is None:
            continue
        if ref is None or got is None:
            bad += 1
            if bad < 5:
                print(f"  [文本比对] 0x{half:04X} 参考={ref and ref[0]} 文本={got and got[0]}")
            continue
        mnem, _b, vals, size, _w = ref
        name, w, val, fields = got
        e = next(e for e in encs if sanitize(e.name) == name)
        if e.mnemonic != mnem or e.width != size * 8:
            bad += 1
            if bad < 5:
                print(f"  [文本比对] 0x{half:04X} 助记符 {e.mnemonic}/{size*8} vs {mnem}/{size*8}")
            continue
        fd = {f[0]: (f[1], f[2]) for f in fields}
        for gname, parts in e.groups:
            v = 0
            for pos, ln in parts:
                lsb = e.width - pos - ln
                v = (v << ln) | ((val >> lsb) & ((1 << ln) - 1))
            if vals.get(gname) != v:
                bad += 1
                if bad < 5:
                    print(f"  [文本比对] 0x{half:04X} {e.mnemonic}.{gname} "
                          f"文本 {v:#x} vs 参考 {vals.get(gname)!r}")
                break
    print(f"  文本回读比对：65,536 半字，差异 {bad}")
    return bad == 0


def decodetree_syntax_check(out_dir, decodetree_py):
    if not decodetree_py or not os.path.exists(decodetree_py):
        print("  (跳过 decodetree 语法检查：未提供 scripts/decodetree.py)")
        return True
    ok = True
    jobs = [("insns16.decode", ["-w", "16", "--decode=decode_insn16"]),
            ("insns32.decode", ["-w", "32", "--decode=decode_insn32"]),
            ("insns48.decode", ["-w", "64", "--varinsnwidth", "64",
                                "--decode=decode_insn48"])]
    for fn, extra in jobs:
        cmd = [sys.executable, decodetree_py, os.path.join(out_dir, fn)] + extra
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print(f"  [FAIL] decodetree 拒绝 {fn}:\n{r.stderr.strip()}")
            ok = False
        else:
            print(f"  decodetree OK  {fn}")
    return ok


# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cpu", required=True)
    ap.add_argument("--opc")
    ap.add_argument("--emu")
    ap.add_argument("--out", required=True)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--decodetree")
    a = ap.parse_args()

    dev = parse_device(a.cpu)
    encs = []
    for insn in dev.insns:
        encs.append(build_encoding(dev, insn))

    # FR80/FR81 专有的 3 条位检索指令不在 binutils 的 fr30.cpu 里，
    # 但 D300 固件真的执行（见 fr_emu.py FR80_ONLY 注释与 KI 记录）。
    # 从参考实现自动取，不手抄编码。
    if a.emu:
        sys.path.insert(0, a.emu)
        import fr_emu
        for code, mnem in sorted(fr_emu.FR80_ONLY.items()):
            enc = Enc(mnem, mnem, f"{mnem} $Ri", 16, 0xFFF0, code,
                      [("ri", 12, 4)])
            encs.append(enc)

    # 同名去重（除 ret:d 外不应发生）
    seen = {}
    for e in encs:
        s = sanitize(e.name)
        if s in seen:
            raise SystemExit(f"重复的指令名 {s}（{e.mnemonic}）")
        seen[s] = e

    for w in (16, 32, 48):
        encs_w = [e for e in encs if e.width == w]
        print(f"宽度 {w:2d}: {len(encs_w)} 条编码")

    os.makedirs(a.out, exist_ok=True)
    e16 = [e for e in encs if e.width == 16]
    e32 = [e for e in encs if e.width == 32]
    e48 = [e for e in encs if e.width == 48]
    emit_decode(e16, 16, "decode_insn16", os.path.join(a.out, "insns16.decode"), "")
    emit_decode(e32, 32, "decode_insn32", os.path.join(a.out, "insns32.decode"), "")
    emit_decode(e48, 48, "decode_insn48", os.path.join(a.out, "insns48.decode"),
                "由 -w 64 --varinsnwidth 64 承载（decodetree 不支持 48）。")
    emit_width_table(encs, os.path.join(a.out, "insn-width.h"))
    emit_stubs(e16, e32, e48, os.path.join(a.out, "insns-stubs.h"),
               load_implemented(ROOT))
    emit_meta(encs, os.path.join(a.out, "insns-meta.json"))

    rc = 0
    if a.verify:
        print("验证（对照 fr30-opc.c + 65,536 半字扫描）：")
        if not verify(encs, a.emu, a.cpu, a.opc):
            rc = 1
        if a.emu and not verify_emitted(a.out, encs, a.emu):
            rc = 1
        if not decodetree_syntax_check(a.out, a.decodetree):
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
