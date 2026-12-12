#!/usr/bin/env python3
"""reach.py —— 静态可达性（**函数级**）：某个代码地址，能从哪条任务入口走到？

## 为什么需要

这一轮（§68）反复问同一个问题："这段代码为什么没执行？" 手工往上找调用者太慢，
而且会漏掉**直接位移 call**（`0xDxxx`，编译器给小函数/局部桩用的那种），以及
**任务入口不是 call 目标**这件事 —— 任务 17 的入口 `0x137B12` 全 ROM 没有任何
call 指向它（它是被 `sta_tsk` 拉起来的），所以按"call 目标"当函数边界会把它的
函数体错记到前面那个 `sta_tsk(17)` 小桩（`0x137B06`）身上。

## 粒度：函数，不是指令

先把 ROM 切成函数：边界 = 所有 call 目标 ∪ 28 个任务入口。一条 call 指令属于
"它的函数"，于是边是 `func(site) -> target`，BFS 也在函数之间做。

所以本工具说"可达"= **该函数的某条 call 指令提到了目标**，**不保证**那条 call
在运行时会执行（它可能在 `if` 里面）。这正好是本工具的价值边界：

* 能回答"有没有静态链"（有 → 排除"根本没人调"；无 → 只可能是指针表/中断）；
* 不能回答"为什么没走进去"——那要靠 trace 对照和分支条件（见 §68）。

## 边界（输出里一直标着）

* 只认**静态**边。经函数指针表、`jmp` 到表项、`switch` blob 的派发不在图里；
* 线性扫描会把数据当指令，假边可能让"可达"变假。路径都原样打印，供人工核；
* 根只有任务表 28 条；内核复位路径和 ISR 不在内（ISR 见 `tools/isr_map.py`，
  或本工具的 `--isr`）。
* **"可达"只能证否不能证是**：函数边界 = call 目标 ∪ 任务入口，一个没人 call
  的函数会被并进前一个函数，于是它内部的 call 会被算到前一个函数头上（§71.7
  的 `0x41EDC` 就是这么被误判成"可达"的，实际它是死代码）。
  要确认一条路径是真的，用 `--audit ADDR` 查入口有没有引用/分支目标。

## 用法

  python3 tools/reach.py --to 0x14D418
  python3 tools/reach.py --to 0x14D418 --trace ~/d300work/native.tr
  python3 tools/reach.py --from 0x126454 --list 40
  python3 tools/reach.py --stats --trace ~/d300work/native.tr
"""

import argparse
import bisect
import os
import sys
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xref  # noqa: E402
import task_cover  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_task_entries():
    fw = os.path.join(ROOT, "..", "data", "B3000111.bin")
    tasks, _ = task_cover.load_tasks(fw)
    return sorted((tid, entry) for tid, _prio, _tcb, entry, _attr in tasks)


# 中断向量表：TBR + (255-vec)*4，每条 4 字节大端（docs §42.1）。
# 指向 0x404F8 的是"未处理"桩，不算真处理程序。
ISR_TBR = 0xEFC00
ISR_STUB = 0x404F8


def load_isr_entries():
    """返回 [(vec, handler), ...]：所有指向 ROM 里真代码的向量。"""
    fw = os.path.join(ROOT, "..", "data", "B3000111.bin")
    data = open(fw, "rb").read()
    base = 0x40000
    end = base + len(data)
    out = []
    for vec in range(256):
        off = ISR_TBR + (255 - vec) * 4 - base
        if off < 0 or off + 4 > len(data):
            continue
        h = int.from_bytes(data[off:off + 4], "big")
        if base <= h < end and h != ISR_STUB:
            out.append((vec, h))
    return out


class Graph:
    def __init__(self):
        imgs = xref.load_images()
        calls, refs = xref.build(imgs)
        self.tasks = load_task_entries()
        self.calls = sorted(set(calls))
        self.starts = sorted(set([t for _, t in self.calls]) |
                             set([e for _, e in self.tasks]) |
                             set([imgs[0].base]))
        self.adj = {}
        for site, tgt in self.calls:
            f = self.func_of(site)
            self.adj.setdefault(f, []).append(tgt)
        for f in self.adj:
            self.adj[f] = sorted(set(self.adj[f]))

    def func_of(self, addr):
        i = bisect.bisect_right(self.starts, addr) - 1
        return self.starts[i] if i >= 0 else addr

    def reach(self, root):
        seen = set()
        q = deque([root])
        while q:
            n = q.popleft()
            if n in seen:
                continue
            seen.add(n)
            q.extend(self.adj.get(n, ()))
        return seen

    def path(self, root, target):
        prev = {root: None}
        q = deque([root])
        while q:
            n = q.popleft()
            if n == target:
                out = []
                while n is not None:
                    out.append(n)
                    n = prev[n]
                return list(reversed(out))
            for m in self.adj.get(n, ()):
                if m not in prev:
                    prev[m] = n
                    q.append(m)
        return None

    def site_of(self, caller, target):
        """caller 函数里哪条 call 指向 target（给人看的证据）。"""
        lo = caller
        i = bisect.bisect_right(self.starts, caller)
        hi = self.starts[i] if i < len(self.starts) else caller + 0x10000
        for site, tgt in self.calls:
            if tgt == target and lo <= site < hi:
                return site
        return None


def count_branch_targets(imgs, target):
    """全 ROM 扫 12 位位移分支（bra/bra:d/b<cc>/b<cc>:d），数有多少条跳向 target。"""
    n = 0
    for img in imgs:
        blob = img.blob
        for off in range(0, len(blob) - 2, 2):
            w = (blob[off] << 8) | blob[off + 1]
            if (w & 0xF000) not in (0xE000, 0xF000):
                continue
            d = w & 0xFFF
            if d & 0x800:
                d -= 0x1000
            if img.base + off + 2 + d * 2 == target:
                n += 1
    return n


def load_trace_pcs(path):
    pcs = set()
    with open(path, "r", errors="replace") as f:
        for ln in f:
            p = ln.split()
            if len(p) >= 2:
                try:
                    pcs.add(int(p[1], 16))
                except ValueError:
                    pass
    return pcs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--to", type=lambda s: int(s, 0))
    ap.add_argument("--from", dest="src", type=lambda s: int(s, 0))
    ap.add_argument("--trace")
    ap.add_argument("--list", type=int, default=0)
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--audit", type=lambda s: int(s, 0),
                    help="查这个地址所在函数有没有入口引用（死代码判定）")
    ap.add_argument("--isr", action="store_true",
                    help="把中断处理程序也当根（配合 --to：哪条向量能到目标）")
    a = ap.parse_args()

    g = Graph()
    trace = load_trace_pcs(a.trace) if a.trace else None

    print("call 指令 %d 条；函数边界 %d 个；任务根 %d 条" %
          (len(g.calls), len(g.starts), len(g.tasks)))
    print("粒度=函数：\"可达\"表示该函数里有 call 指向目标，不保证运行时走进那条分支。")

    if a.src is not None:
        seen = g.reach(a.src)
        hit = sorted(p for p in seen if p in g.adj)
        print("\n从 0x%08X（函数 0x%08X）可达的**被调用函数**：%d 个"
              % (a.src, g.func_of(a.src), len(hit)))
        if trace is not None:
            ex = [p for p in hit if p in trace]
            print("  运行轨迹里出现过入口的：%d 个" % len(ex))
        if a.list:
            for p in hit[:a.list]:
                mark = ""
                if trace is not None:
                    mark = "  [跑过]" if p in trace else "  [没跑]"
                print("    0x%08X%s" % (p, mark))
        return

    if a.stats:
        print("\nid  entry        可达被调函数  其中跑过")
        tot = 0
        for tid, entry in g.tasks:
            hit = [p for p in g.reach(entry) if p in g.adj]
            tot += len(hit)
            if trace is None:
                print("%2d  0x%08X  %6d" % (tid, entry, len(hit)))
            else:
                print("%2d  0x%08X  %6d      %6d"
                      % (tid, entry, len(hit), sum(1 for p in hit if p in trace)))
        print("（合计 %d，含重复计数）" % tot)
        return

    if a.to is None and a.audit is None:
        ap.print_help()
        return

    if a.audit is not None:
        addr = a.audit
        fn = g.func_of(addr)
        imgs2 = xref.load_images()
        refs_all = xref.build(imgs2)[1]
        refs = sum(1 for _pc, imm in refs_all if imm == addr)
        calls = [pc for pc, t in g.calls if t == addr]
        brs = count_branch_targets(imgs2, addr)
        print("\n入口审计 0x%08X" % addr)
        if fn != addr:
            print("  注意：它不是 call 目标，按本工具的函数边界被并进了 0x%08X；"
                  "下面的数字是**这个地址本身**的。" % fn)
        print("  ldi:32 常量引用 %d 处；call 站点 %d 个；12 位位移分支目标 %d 条"
              % (refs, len(calls), brs))
        print("  例：call 站点 %s" % (", ".join("0x%08X" % c for c in calls[:6]) or "无"))
        if refs == 0 and not calls and brs == 0:
            print("  ⇒ **没有任何入口引用：这个地址在本 build 里进不去**"
                  "（死代码，或只经函数指针表/计算跳转，那种情况需另行证明）。")
        return

    if a.isr and a.to is not None:
        isrs = load_isr_entries()
        tgt_fn0 = g.func_of(a.to)
        print("\n中断根 %d 条里，能静态到达 0x%08X（函数 0x%08X）的："
              % (len(isrs), a.to, tgt_fn0))
        hit = 0
        for vec, h in isrs:
            p = g.path(h, tgt_fn0)
            if not p:
                continue
            hit += 1
            print("  vec 0x%02X（0x%08X）%d 跳：%s"
                  % (vec, h, len(p) - 1,
                     " -> ".join("0x%08X" % x for x in p)))
        if not hit:
            print("  一条都到不了。")
        return

    tgt = a.to
    tgt_fn = g.func_of(tgt)
    print("\n目标 0x%08X（所在函数 0x%08X）" % (tgt, tgt_fn))
    if trace is not None:
        print("  运行轨迹：%s" % ("跑过" if tgt in trace else "**从没执行**"))

    found = 0
    for tid, entry in g.tasks:
        # 目标可能落在函数中部（不是 call 目标），所以按"所在函数"搜
        p = g.path(entry, tgt_fn)
        if not p:
            continue
        found += 1
        print("  任务 %2d（入口 0x%08X）可到，%d 跳：" % (tid, entry, len(p) - 1))
        for i in range(len(p) - 1):
            site = g.site_of(p[i], p[i + 1])
            print("      0x%08X --call@0x%08X--> 0x%08X"
                  % (p[i], site if site else 0, p[i + 1]))
    if not found:
        print("  28 条任务入口里一条都静态不可达。")
        print("  ⇒ 只能由函数指针表 / 中断上下文 / 内核自身进入，或者扫描漏了边。")


if __name__ == "__main__":
    main()
