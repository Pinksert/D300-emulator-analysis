#!/bin/bash
# k19g.sh — 让门3的输入在求值那一刻非0（poke 0x9F58DEE2 的字节 = 0x01）
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
rm -f k19g.tr
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=3500000 -global fr-cpu.dump-file=/tmp/k19g.json \
  -global fr-cpu.trace-insn=3500000 -global fr-cpu.trace-file=k19g.tr \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=68000972:0010,9F58DEE2:0100 \
  -global fr-cpu.poke-max=9000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -display none -serial none -monitor none -d unimp -D /tmp/k19g.log >/dev/null 2>&1

echo "=== EVTAT ==="
grep EVTAT /tmp/k19g.log | head -3
echo "=== 关键 PC ==="
python3 - <<'EOF'
want=[0x137e9a,0x137e9e,0x242b96,0x1f597e,0x1f592a,0x1963ae,0x3a580]
cnt={w:0 for w in want}; first={}
f1=0
for line in open("k19g.tr"):
    p=line.split()
    if len(p)<2: continue
    try: pc=int(p[1],16)
    except: continue
    if 0x1E0000<=pc<0x200000:
        f1+=1
        if f1<=5: print("  0x1F 命中 step=%s pc=0x%08X"%(p[0],pc))
    if pc in cnt: cnt[pc]+=1; first.setdefault(pc,int(p[0]))
print("0x1E0000-0x200000 指令数:", f1)
for w in want: print("0x%08X %6d first=%s"%(w,cnt[w],first.get(w,"-")))
EOF
