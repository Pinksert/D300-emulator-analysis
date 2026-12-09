#!/usr/bin/env python3
"""svcsites.py —— 全 ROM 扫 `int #0x40` 系统调用点，静态还原服务号与 r4 参数。

## 为什么

"哪条任务被谁 `sta_tsk` 起来"这个问题，前几轮每次都是临时 grep。这里把它做成
工具：线性扫 `int #0x40`（`0x1F40`），往前回溯最近的 `ldi:8/ldi:32` 写入 r12
（服务号）与 r4（第一个参数），就得到一张站点表。

## 编码（从实测指令里读出来的，不是猜）

```
ldi:8  #imm8, rN   = 0xC000 | (imm8 << 4) | N      e.g. 0xCE9C = ldi:8 #0xE9, r12
extsb  rN          = 0x9780 | N
int    #0x40       = 0x1F40
```

`ldi:8` 的立即数只有 8 位，服务号是负数时靠 `extsb r12` 扩符号（`0xE9` = −23 = sta_tsk）。

## 判据强弱（输出里分三档）

* `known`   ：回溯窗口里找到 r12 的 `ldi:8`，且 r4 也有立即数 → 站点可信；
* `svc-only`：r12 有，r4 没有（参数来自寄存器/内存，静态看不出来）；
* `unknown` ：r12 都没找到（多半是数据被当指令，或调用约定不是这套）。

## 用法

  python3 tools/svcsites.py                      # 按服务号汇总
  python3 tools/svcsites.py --svc -23            # 只看 sta_tsk
  python3 tools/svcsites.py --svc -23 --arg 24   # 谁 sta_tsk(24)
  python3 tools/svcsites.py --site 0x242B92 -v   # 某个站点附近反汇编
"""

import argparse
import os
import struct
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xref  # noqa: E402

# 名字来自 data/realos-systemcalls.properties（真表），不在这里手写。
# 手写过一版，把 -48 当成未知了 —— 它其实是 sys_set_flg（全 ROM 866 个站点，
# 最多的一条；这个数量本身就说明这套固件是事件驱动的）。
import svc_table  # noqa: E402

SVC_NAMES = {}
for _k, _v in svc_table.load_names().items():
    # load_names 的键是 (svc32 & 0xFF)：0xE9 → sta_tsk；要还原成有符号服务号
    _svc = _k - 256 if _k >= 128 else _k
    SVC_NAMES[_svc] = _v


def sxt8(v):
    return v - 0x100 if v & 0x80 else v


def sxt12(v):
    return v - 0x1000 if v & 0x800 else v


def scan(img):
    blob = img.blob
    n = len(blob)
    out = []
    for off in range(0, n - 2, 2):
        if struct.unpack_from(">H", blob, off)[0] != 0x1F40:
            continue
        pc = img.base + off
        svc = None
        arg = None
        arg2 = None
        why = []
        # 往回到本基本块的开头：48 字节窗口，遇到控制转移（call/ret/bra/jmp/int）
        # 就说明这是上一个块了，停。
        for back in range(2, 50, 2):
            if off - back < 0:
                break
            w = struct.unpack_from(">H", blob, off - back)[0]
            reg = w & 0xF
            if (w & 0xFFF0) == 0x9780:
                # extsb rN：不动数值，只扩符号，跳过（它几乎总在 int 前一位）
                continue
            top = w & 0xF000
            if (w & 0xF000) == 0xC000 and reg == 12:
                if svc is None:
                    svc = sxt8((w >> 4) & 0xFF)
            elif (w & 0xFFF0) == 0x9F80 and reg == 12:
                if svc is None:
                    svc = struct.unpack_from(">i", blob, off - back + 2)[0]
                    why.append("ldi32")
            elif reg == 12 and (w & 0xF000) != 0xC000 and (w & 0xFFF0) != 0x9F80:
                # 其他写 r12 的形态（mov/ld/...）：静态就算不出来，收工
                break
            elif reg == 5 and arg2 is None:
                if (w & 0xF000) == 0xC000:
                    arg2 = sxt8((w >> 4) & 0xFF)
                elif (w & 0xFFF0) == 0x9F80:
                    arg2 = struct.unpack_from(">I", blob, off - back + 2)[0]
            elif reg == 4 and arg is None:
                if (w & 0xF000) == 0xC000:
                    arg = sxt8((w >> 4) & 0xFF)
                elif (w & 0xFFF0) == 0x9F80:
                    arg = struct.unpack_from(">I", blob, off - back + 2)[0]
            # 控制转移：基本块边界（0xDxxx = call, 0xExxx = bra, 0x97x0 = 寄存器转移）
            if top == 0xD000 or top == 0xE000 or (w & 0xFFF0) in (0x9700, 0x9F00, 0x9710, 0x9F10):
                break
            if svc is not None and arg is not None:
                break
        # 有些站点 r4 由 `mov` 传来（如 0x242B92），静态定不出来，就留 None；
        # 但 0x137B06 那种 "ldi r4 / ldi r12 / extsb / int" 的短桩必须能读出来，
        # 所以上面找到 svc 后**不立刻 break**，继续往左找 r4。
        grade = "known" if (svc is not None and arg is not None) else (
            "svc-only" if svc is not None else "unknown")
        out.append({"pc": pc, "svc": svc, "arg": arg, "arg2": arg2,
                    "grade": grade, "note": "/".join(why)})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--svc", type=int)
    ap.add_argument("--arg", type=lambda s: int(s, 0))
    ap.add_argument("--site", type=lambda s: int(s, 0))
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    imgs = xref.load_images()
    sites = []
    for img in imgs:
        sites += scan(img)

    if a.site is not None:
        for s in sites:
            if s["pc"] == a.site:
                print("site 0x%08X svc=%s(%s) arg=%s grade=%s"
                      % (s["pc"], s["svc"], SVC_NAMES.get(s["svc"], "?"),
                         s["arg"], s["grade"]))
        return

    if a.svc is not None:
        sel = [s for s in sites if s["svc"] == a.svc]
        if a.arg is not None:
            sel = [s for s in sel if s["arg"] == a.arg]
        print("%s(%d) 站点 %d 个：" % (SVC_NAMES.get(a.svc, "?"), a.svc, len(sel)))
        for s in sel:
            fn = "?"
            img = imgs[0]
            fn = "0x%08X" % 0  # 函数边界交给 reach/xref，这里只给站点
            print("  0x%08X  r4=%s  grade=%s" % (s["pc"], s["arg"], s["grade"]))
        return

    bysvc = Counter(s["svc"] for s in sites)
    print("int #0x40 站点 %d 个；能静态定出服务号的 %d 个"
          % (len(sites), sum(v for k, v in bysvc.items() if k is not None)))
    print("\n服务号  名称        站点数")
    for svc, k in sorted(bysvc.items(), key=lambda kv: (-kv[1], kv[0] if kv[0] is not None else 0)):
        if svc is None:
            print("  ???    (未定)      %d" % k)
        else:
            print("%5d   %-10s  %d" % (svc, SVC_NAMES.get(svc, "?"), k))


if __name__ == "__main__":
    main()
