# -*- coding: utf-8 -*-
"""exp_7000_scan3.py —— 全镜像扫 0x7000_0000..0x7000_FFFF（含 r13 索引族）。

v2 漏了一族：`ldi:8 #off, r13` + `sth r8, r0`（base 0x1100，地址 = r13 + r8）。
0x14C0xx 那段显示参数初始化全部是这一族，v2 一条都没抓到。
"""
import os, pickle, sys
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(_ROOT, "emu"))
from fr_emu import sx
M32 = 0xFFFFFFFF
ins = pickle.load(open(os.path.join(_ROOT, "emu/probe/_exp7000_ins.pkl"), "rb"))
pcs = sorted(ins); nxt = {pc: pcs[i+1] for i, pc in enumerate(pcs[:-1])}
DISP = {0x2000: ("disp10",4), 0x4000: ("disp9",2), 0x6000: ("disp8",1),
        0x3000: ("disp10",4), 0x5000: ("disp9",2), 0x7000: ("disp8",1)}
IDX13 = {0x0000:4, 0x0100:2, 0x0200:1, 0x1000:4, 0x1100:2, 0x1200:1}
IDXRJ = {0x0400:4, 0x0500:2, 0x0600:1, 0x1400:4, 0x1500:2, 0x1600:1}
RMW = {"bandl","borl","beorl","bandh","borh","beorh","btstl","btsth"}
RETS = {"ret","ret:d","jmp","jmp:d"}
SZ = {"ld":4,"lduh":2,"ldub":1,"st":4,"sth":2,"stb":1}

def imm(v):
    for k in ("i32","i20","i8"):
        if k in v: return v[k]
    return None

anchors = {}
for pc,(s,mn,bs,v) in ins.items():
    if mn.startswith("ldi:32"):
        a = v.get("i32")
        if a is not None and 0x6FFFFF00 <= a <= 0x70010000:
            anchors[pc] = (v.get("ri"), a)

hits=[]
for apc,(reg,base) in anchors.items():
    const = {reg: base}
    p, steps = apc, 0
    while p is not None and steps < 300:
        if p != apc and p in anchors: break
        if p not in ins: break
        size,mn,bs,v = ins[p]; steps += 1
        m = mn.split(":")[0]
        # 传播
        if m == "mov" and bs == 0x8B00 and "ri" in v and "rj" in v:
            src,dst = v["rj"],v["ri"]
            if src in const: const[dst]=const[src]
            else: const.pop(dst,None)
        elif m == "add" and "ri" in v:
            dst=v["ri"]
            if "rj" in v and dst in const and v["rj"] in const:
                const[dst]=(const[dst]+const[v["rj"]])&M32
            elif "u4" in v and dst in const:
                const[dst]=(const[dst]+v["u4"])&M32
            else:
                const.pop(dst,None)
        elif m == "add2" and "ri" in v and v["ri"] in const:
            const[v["ri"]]=(const[v["ri"]]+((v.get("m4",0)-16)&M32))&M32
        elif m.startswith("ldi") and "ri" in v:
            im=imm(v); dst=v["ri"]
            if im is not None and 0x6FFFFF00 <= im <= 0x70010000: const[dst]=im
            elif dst != 13 or True:
                const.pop(dst,None)
                if im is not None and im < 0x10000: const[dst]=im
        # 访问
        addr=None
        if m in ("ld","lduh","ldub","st","sth","stb"):
            if bs in DISP:
                if 14 in const:
                    k,s = DISP[bs]; addr=(const[14]+sx(v[k],8)*s)&M32
            elif bs in IDX13:
                if 13 in const and v.get("rj") in const:
                    addr=(const[13]+const[v["rj"]])&M32
            elif bs in IDXRJ:
                if v.get("rj") in const: addr=const[v["rj"]]&M32
        elif m in RMW:
            if v.get("ri") in const: addr=const[v["ri"]]&M32
        if addr is not None and 0x70000000 <= addr <= 0x7000FFFF:
            kind = "r" if m.startswith("ld") else ("t" if m.startswith("btst") else ("m" if m in RMW else "w"))
            hits.append((p,addr,kind,SZ.get(m,1),mn,bs))
        if m in RETS: break
        p = nxt.get(p)

# 去重（同一 pc 可能被多个锚点覆盖）
seen=set(); uniq=[]
for h in sorted(hits):
    if h[0] in seen: continue
    seen.add(h[0]); uniq.append(h)
print("hits", len(uniq))
by={}
for h in uniq: by.setdefault(h[1]-0x70000000,[]).append(h)
for off in sorted(by):
    print("+0x%03X  %d 处" % (off, len(by[off])))
    for h in sorted(by[off]):
        print("     %08X  %s%-2d %-6s  (bs=%04X)" % (h[0],h[2],h[3],h[4],h[5]))
