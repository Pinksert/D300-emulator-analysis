#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""audit_assertions.py —— 探针断言「射箭画靶子」静态审计（防线脚本）。

背景：2026-12-22 审计发现部分探针把恒真条件（`check(..., True, ...)`）当作 PASS
计数（probe_key_nav.py 15 条、probe_aux_dma_writers.py 2 条），把"观测记录"伪装成
"断言通过"。本脚本用 AST 扫描 qemu-fr/tools/*.py，发现以下模式即报 FAIL：

  V1  断言函数（check / chk / ok / verify / expect / assert_ok）的条件参数是真值
      字面量（True / 非零数值 / 非空字符串，含 `not False`）；
  V2  条件表达式恒真短路：`or True` / `or 1`；或恒假短路：`and 0` / `and False`；
  V3  `assert True` / `assert not False` 之类恒真 assert；
  V5  自比较恒真：`x == x`、`x is x`（两侧是同一变量/属性）；
  V6  方法式断言恒真：`assertTrue(True)`、`assertFalse(False)`。

WARN 级（不阻断闸门，`--strict` 下才失败）：

  W1  宽捕获 `except Exception/BaseException:`（含裸 `except:`）体只有 `pass`，吞掉
      异常失败路径（typed-exception 的 cleanup `except OSError: pass` 不在此列）；
  V4  断言条件是假值字面量（False / 0 / ""）：复核是否应为可失败断言；except 处理
      器内 `check(name, False)` 是合法负对照（异常一旦发生即判失败），自动放行。

合法用法：事实记录应走 `info()` / 注释，不得计入 PASS；真正断言必须依赖可失败的
比较或谓词。脚本只做静态检查，不代替对"期望值是否独立于被测模型"的人工审查
（见 results/analysis/test_tautology_audit.md）。

用法：
    python3 qemu-fr/tools/audit_assertions.py [tools_dir] [--strict]
退出码：0 = 未发现 FAIL（WARN 仅在 --strict 下判失败）；1 = 发现 FAIL/严格模式 WARN；
        2 = 用法/解析错误。
"""
import ast
import os
import sys

ASSERT_NAMES = {"check", "chk", "ok", "verify", "expect", "assert_ok"}
_TRUE_METHODS = {"assertTrue"}
_FALSE_METHODS = {"assertFalse"}
_BROAD_EXC_NAMES = {"Exception", "BaseException", None}


def _is_falsy_literal(node):
    if isinstance(node, ast.Constant):
        return node.value is False or node.value == 0 or node.value == ""
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        if isinstance(node.operand, ast.Constant) and node.operand.value is True:
            return True
    return False


def _is_truthy_literal(node):
    """条件为恒真字面量：True / 非零数值 / 非空字符串 / `not False`。"""
    if isinstance(node, ast.Constant):
        if node.value is True:
            return True
        if isinstance(node.value, (int, float)) and node.value != 0:
            return True
        if isinstance(node.value, str) and node.value != "":
            return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        if isinstance(node.operand, ast.Constant) and node.operand.value is False:
            return True
    return False


def _same_target(a, b):
    """两侧是否为同一变量/同一属性链（用于 x == x 自比较）。"""
    if isinstance(a, ast.Name) and isinstance(b, ast.Name):
        return a.id == b.id
    if isinstance(a, ast.Attribute) and isinstance(b, ast.Attribute):
        return a.attr == b.attr and _same_target(a.value, b.value)
    return False


def _cond_args(call, fname):
    """返回断言函数中承载条件的参数下标（按各探针既有签名惯例）。"""
    if fname in ("check", "verify", "expect"):
        return 1 if len(call.args) >= 2 else None
    # chk/ok/assert_ok 的第一个参数即条件
    return 0 if len(call.args) >= 1 else None


def _boolop_tautology(cond):
    """返回 (code, msg)：BoolOp 恒真/恒假短路；否则 None。"""
    if not isinstance(cond, ast.BoolOp):
        return None
    if isinstance(cond.op, ast.Or):
        if any(_is_truthy_literal(v) for v in cond.values):
            return ("V2", "条件含 or 真值字面量（恒真短路）")
    if isinstance(cond.op, ast.And):
        if any(_is_falsy_literal(v) for v in cond.values):
            return ("V2", "条件含 and 假值字面量（恒假短路）")
    return None


def _self_compare(node):
    if not isinstance(node, ast.Compare):
        return False
    if len(node.ops) != 1 or len(node.comparators) != 1:
        return False
    op = node.ops[0]
    if isinstance(op, (ast.Eq, ast.Is)) and _same_target(node.left, node.comparators[0]):
        return True
    return False


def _check_assert_call(node, fname, in_except):
    """对断言类调用返回 (fail_hits, warn_hits)。"""
    fails, warns = [], []
    idx = _cond_args(node, fname)
    if idx is None or idx >= len(node.args):
        return fails, warns
    cond = node.args[idx]
    if _is_truthy_literal(cond):
        fails.append(("V1", "恒真断言 %s(..., 真值字面量)" % fname))
    elif _is_falsy_literal(cond) and not in_except:
        # except 内 check(name, False) 是合法负对照；其余假值字面量待复核。
        warns.append(("V4", "字面量条件：复核是否应为可失败断言"))
    elif _self_compare(cond):
        fails.append(("V5", "自比较恒真（x == x / x is x）"))
    else:
        bo = _boolop_tautology(cond)
        if bo:
            fails.append(bo)
    return fails, warns


def _check_method_assert(node, fname, in_except):
    """assertTrue(x) / assertFalse(x) 方法式断言。"""
    fails, warns = [], []
    if not node.args:
        return fails, warns
    arg = node.args[0]
    if fname in _TRUE_METHODS:
        if _is_truthy_literal(arg):
            fails.append(("V6", "方法式断言恒真：%s(真值字面量)" % fname))
        elif _is_falsy_literal(arg) and not in_except:
            warns.append(("V4", "字面量条件：复核是否应为可失败断言"))
    elif fname in _FALSE_METHODS:
        if _is_falsy_literal(arg):
            fails.append(("V6", "方法式断言恒真：%s(假值字面量)" % fname))
        elif _is_truthy_literal(arg) and not in_except:
            warns.append(("V4", "字面量条件：复核是否应为可失败断言"))
    return fails, warns


def _check_assert(node):
    """裸 `assert` 语句的恒真/恒假命中。"""
    hits = []
    t = node.test
    if _is_truthy_literal(t):
        hits.append(("V3", "恒真 assert"))
    elif _self_compare(t):
        hits.append(("V5", "自比较恒真（x == x / x is x）"))
    else:
        bo = _boolop_tautology(t)
        if bo:
            hits.append(bo)
    return hits


def _except_is_broad(handler):
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Name):
        return handler.type.id in _BROAD_EXC_NAMES
    return False


def _except_swallow(handler):
    body = [n for n in handler.body if not isinstance(n, ast.Expr)]
    return bool(body) and all(isinstance(n, ast.Pass) for n in body)


def _walk(node, in_except, fails, warns):
    for child in ast.iter_child_nodes(node):
        child_except = in_except
        if isinstance(child, ast.ExceptHandler):
            if _except_swallow(child) and _except_is_broad(child):
                warns.append(("W1", child.lineno,
                              "宽捕获 except 仅 pass 吞掉异常失败路径（复核是否掩盖被测失败）"))
            child_except = True
        if isinstance(child, ast.Call):
            fn = child.func
            fname = fn.id if isinstance(fn, ast.Name) else (
                fn.attr if isinstance(fn, ast.Attribute) else "")
            low = fname.lower()
            if low in ASSERT_NAMES:
                f, w = _check_assert_call(child, low, child_except)
                for code, msg in f:
                    fails.append((code, child.lineno, msg))
                for code, msg in w:
                    warns.append((code, child.lineno, msg))
            elif fname in _TRUE_METHODS | _FALSE_METHODS:
                f, w = _check_method_assert(child, fname, child_except)
                for code, msg in f:
                    fails.append((code, child.lineno, msg))
                for code, msg in w:
                    warns.append((code, child.lineno, msg))
        elif isinstance(child, ast.Assert):
            for code, msg in _check_assert(child):
                fails.append((code, child.lineno, msg))
        _walk(child, child_except, fails, warns)


def scan_source(src):
    """扫描源码字符串，返回 (fail_hits, warn_hits)；元素 (code, lineno, msg)。"""
    fails, warns = [], []
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return [("PARSE", exc.lineno or 0, "语法错误：%s" % exc.msg)], warns
    _walk(tree, False, fails, warns)
    return fails, warns


def scan_file(path):
    src = open(path, encoding="utf-8", errors="replace").read()
    return scan_source(src)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    strict = "--strict" in sys.argv[1:]
    tdir = args[0] if args else here
    if not os.path.isdir(tdir):
        print("用法错误：%s 不是目录" % tdir)
        return 2
    files = sorted(f for f in os.listdir(tdir)
                   if f.endswith(".py") and not f.startswith("."))
    bad, warns = [], []
    for f in files:
        fail, warn = scan_file(os.path.join(tdir, f))
        for code, ln, msg in fail:
            bad.append((f, code, ln, msg))
        for code, ln, msg in warn:
            warns.append((f, code, ln, msg))
    for f, code, ln, msg in bad:
        print("FAIL  [%s] %s:%d  %s" % (code, f, ln, msg))
    if warns:
        for f, code, ln, msg in warns:
            print("WARN  [%s] %s:%d  %s" % (code, f, ln, msg))
    if bad:
        print("\n[audit] 发现 %d 条恒真/自证断言：请改成可失败断言，或改用 info() 记录。"
              % len(bad))
        return 1
    if warns and strict:
        print("\n[audit] --strict 下 %d 条 WARN 判失败。" % len(warns))
        return 1
    if warns:
        print("PASS：%d 个探针文件未发现恒真断言；%d 条 WARN 待人工复核（不阻断）。"
              % (len(files), len(warns)))
        return 0
    print("PASS：%d 个探针文件未发现恒真断言（check(..., True/1) / or True / "
          "assert True / x == x / 自比较等）。" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
