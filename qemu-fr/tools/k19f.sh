#!/bin/bash
# k19f.sh — 修法验证：火焰点换成 idle 0x407DC（原来是 int 处理函数内部的 0x4068A）
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
rm -f k19f.tr
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=3000000 -global fr-cpu.dump-file=/tmp/k19f.json \
  -global fr-cpu.trace-insn=3000000 -global fr-cpu.trace-file=k19f.tr \
  -global fr-cpu.poke-on-pc=0x4068A -global fr-cpu.poke-set=68000972:0010 -global fr-cpu.poke-max=9000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -display none -serial none -monitor none -d unimp -D /tmp/k19f.log >/dev/null 2>&1

echo "=== EVTAT ==="
grep EVTAT /tmp/k19f.log | head -3
echo "=== 关键 PC ==="
python3 - <<'EOF'
want=[0x1756c2,0x1756da,0x1756e6,0x1756e8,0x1756f2,0x175708,0x175714,0x1961e0,0x1963ae,0x3a580,0x1f597e]
cnt={w:0 for w in want}; first={}
n=0
for line in open("k19f.tr"):
    p=line.split()
    if len(p)<2: continue
    try: pc=int(p[1],16)
    except: continue
    n+=1
    if pc in cnt: cnt[pc]+=1; first.setdefault(pc,int(p[0]))
for w in want: print("0x%08X %6d first=%s"%(w,cnt[w],first.get(w,"-")))
print("total",n)
EOF
