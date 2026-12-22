#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""audit_assertions.py —— 探针断言「射箭画靶子」静态审计（防线脚本）。

背景：2026-12-22 审计发现部分探针把恒真条件（`check(..., True, ...)`）当作 PASS
计数（probe_key_nav.py 15 条、probe_aux_dma_writers.py 2 条），把"观测记录"伪装成
"断言通过"。本脚本用 AST 扫描 qemu-fr/tools/*.py，发现以下模式即报 FAIL：

  V1  断言函数（check / chk / ok / verify / expect）的条件参数是字面量 True
      （含 `not False`）；
  V2  断言函数条件表达式里出现 `or True`（恒真短路）；
  V3  `assert True` / `assert not False` 之类恒真 assert。

合法用法：事实记录应走 `info()` / 注释，不得计入 PASS；真正断言必须依赖可失败的
比较或谓词。脚本只做静态检查，不代替对"期望值是否独立于被测模型"的人工审查
（见 results/analysis/test_tautology_audit.md）。

用法：
    python3 qemu-fr/tools/audit_assertions.py [tools_dir]
退出码：0 = 未发现恒真断言；1 = 发现（逐条列出 file:line）；2 = 用法/解析错误。
"""
import ast
import os
import sys

ASSERT_NAMES = {"check", "chk", "ok", "verify", "expect", "assert_ok"}


def _is_true_literal(node):
    if isinstance(node, ast.Constant) and node.value is True:
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        if isinstance(node.operand, ast.Constant) and node.operand.value is False:
            return True
    return False


def _cond_args(call, fname):
    """返回断言函数中承载条件的参数下标（按各探针既有签名惯例）。"""
    if fname in ("check", "verify", "expect"):
        return 1 if len(call.args) >= 2 else None
    # chk/ok/assert_ok 的第一个参数即条件
    return 0 if len(call.args) >= 1 else None


def scan_file(path):
    hits = []
    src = open(path, encoding="utf-8", errors="replace").read()
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return [("PARSE", exc.lineno or 0, "语法错误：%s" % exc.msg)]
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            fname = fn.id if isinstance(fn, ast.Name) else (
                fn.attr if isinstance(fn, ast.Attribute) else "")
            if fname.lower() in ASSERT_NAMES:
                idx = _cond_args(node, fname.lower())
                if idx is not None and idx < len(node.args):
                    cond = node.args[idx]
                    if _is_true_literal(cond):
                        hits.append(("V1", node.lineno,
                                     "恒真断言 %s(..., True)" % fname))
                    elif isinstance(cond, ast.BoolOp) and \
                            isinstance(cond.op, ast.Or) and \
                            any(_is_true_literal(v) for v in cond.values):
                        hits.append(("V2", node.lineno,
                                     "条件含 or True（恒真短路）"))
        elif isinstance(node, ast.Assert):
            t = node.test
            if _is_true_literal(t):
                hits.append(("V3", node.lineno, "恒真 assert"))
            elif isinstance(t, ast.BoolOp) and isinstance(t.op, ast.Or) and \
                    any(_is_true_literal(v) for v in t.values):
                hits.append(("V2", node.lineno, "assert 条件含 or True"))
    return hits


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    tdir = sys.argv[1] if len(sys.argv) > 1 else here
    if not os.path.isdir(tdir):
        print("用法错误：%s 不是目录" % tdir)
        return 2
    files = sorted(f for f in os.listdir(tdir)
                   if f.endswith(".py") and not f.startswith("."))
    bad = []
    for f in files:
        for code, ln, msg in scan_file(os.path.join(tdir, f)):
            bad.append((f, code, ln, msg))
    for f, code, ln, msg in bad:
        print("FAIL  [%s] %s:%d  %s" % (code, f, ln, msg))
    if bad:
        print("\n[audit] 发现 %d 条恒真断言/恒真记录：请改成可失败断言，或改用 info() 记录。" % len(bad))
        return 1
    print("PASS：%d 个探针文件未发现恒真断言（check(..., True) / or True / assert True）。" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main())