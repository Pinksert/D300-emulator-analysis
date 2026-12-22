#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""audit_assertions_selftest.py —— 断言审计器负对照/正对照自测。

用途：把已知坏样例（恒真/自比较/恒真短路/方法式恒真）喂给 audit_assertions 的
检测函数，断言全部能抓到；同时把合法样例（可失败比较、except 内负对照
`check(name, False)`）喂入，断言不误伤。另做临时目录端到端退出码验证：
坏样例目录必须 exit 1，干净目录必须 exit 0。

坏样例全部以字符串字面量保存（运行时 ast.parse 后再扫描），本文件自身不被
audit_assertions.py 误报为恒真断言。

用法：
    python3 qemu-fr/tools/audit_assertions_selftest.py
退出码：0 = 自测全部通过；1 = 有对照未达预期。
"""
import contextlib
import io
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import audit_assertions as aa  # noqa: E402


# (描述, 源码片段, 期望是否出现 FAIL 命中, 期望是否出现 WARN)
BAD_SAMPLES = [
    ("check(..., True)", 'check("t", True)', True, False),
    ("check(..., 1)", 'check("t", 1)', True, False),
    ("check(..., 非空串)", 'check("t", "x")', True, False),
    ("x == x 自比较", 'check("t", a == a)', True, False),
    ("x is x 自比较", 'check("t", a is a)', True, False),
    ("or True 短路", 'check("t", True or b)', True, False),
    ("or 1 短路", 'check("t", b or 1)', True, False),
    ("and 0 恒假短路", 'check("t", a and 0)', True, False),
    ("and False 恒假短路", 'check("t", a and False)', True, False),
    ("assertTrue(True)", 'self.assertTrue(True)', True, False),
    ("assertFalse(False)", 'self.assertFalse(False)', True, False),
    ("assert True", "assert True", True, False),
    ("assert not False", "assert not False", True, False),
]

# 合法样例：不应产生 FAIL（可失败比较 / 变量布尔 / 除除外负对照）。
CLEAN_SAMPLES = [
    ("check(..., a == b)", 'check("t", a == b)'),
    ("check(..., a > 0)", 'check("t", a > 0)'),
    ("check(..., a and b)", 'check("t", a and b)'),
    ("check(..., a or b)", 'check("t", a or b)'),
    ("assert 变量", "assert a"),
    ("assertTrue(a > 0)", "self.assertTrue(a > 0)"),
    ("except 内 check(name, False) 负对照",
     'try:\n    pass\nexcept Exception as e:\n    check("e", False)'),
]

# 假值字面量（非 except 上下文）→ 仅 WARN，不算 FAIL。
WARN_SAMPLES = [
    ("check(..., 0)", 'check("t", 0)'),
    ("check(..., False)", 'check("t", False)'),
]


def _run(src):
    return aa.scan_source(src)


def main():
    failures = []

    for desc, src, expect_fail, _expect_warn in BAD_SAMPLES:
        fails, warns = _run(src)
        if not fails:
            failures.append("坏样例未被抓到：%s -> %s" % (desc, src))

    for desc, src in CLEAN_SAMPLES:
        fails, warns = _run(src)
        if fails:
            failures.append("合法样例被误报 FAIL：%s -> %s（%s）"
                            % (desc, src, fails))

    for desc, src in WARN_SAMPLES:
        fails, warns = _run(src)
        if fails:
            failures.append("WARN 样例被误判 FAIL：%s -> %s（%s）"
                            % (desc, src, fails))
        if not warns:
            failures.append("WARN 样例未被标记：%s -> %s" % (desc, src))

    # 端到端：干净目录 exit 0，坏目录 exit 1。
    with tempfile.TemporaryDirectory() as td:
        clean = os.path.join(td, "clean")
        os.makedirs(clean)
        with open(os.path.join(clean, "probe_ok.py"), "w", encoding="utf-8") as f:
            f.write("check = lambda *a: None\ncheck('t', a == b)\n")
        old_argv = sys.argv
        sys.argv = ["audit_assertions.py", clean]
        buf_clean = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf_clean):
                rc_clean = aa.main()
        finally:
            sys.argv = old_argv
        if rc_clean != 0:
            failures.append("干净目录端到端 exit=%d（期望 0）" % rc_clean)
        if any(l.startswith(("FAIL", "[FAIL]")) for l in buf_clean.getvalue().splitlines()):
            failures.append("干净目录输出出现 FAIL 行")

        bad = os.path.join(td, "bad")
        os.makedirs(bad)
        with open(os.path.join(bad, "probe_bad.py"), "w", encoding="utf-8") as f:
            f.write("def check(n, c):\n    return c\ncheck('t', True)\n")
        sys.argv = ["audit_assertions.py", bad]
        buf_bad = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf_bad):
                rc_bad = aa.main()
        finally:
            sys.argv = old_argv
        if rc_bad != 1:
            failures.append("坏目录端到端 exit=%d（期望 1）" % rc_bad)
        # 坏目录的审计输出属预期负样，不能以裸 "FAIL ..." 行漏到闸门顶层
        # （gate_all.sh 会把输出行首 FAIL 当成该维失败）；这里只打印带前缀摘要。
        bad_lines = [l for l in buf_bad.getvalue().splitlines() if l.strip()]
        print("  [selftest-neg] 坏目录审计输出 %d 行（首行属预期失败，不向上透传）" % len(bad_lines))
        print("  [selftest-neg] " + (bad_lines[0] if bad_lines else "(空)"))

    if failures:
        print("SELFTEST FAIL：")
        for line in failures:
            print("  - " + line)
        return 1

    print("SELFTEST PASS：%d 条坏样例全部抓到，%d 条合法样例无误伤，"
          "端到端退出码正确。"
          % (len(BAD_SAMPLES), len(CLEAN_SAMPLES)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
