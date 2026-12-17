#!/bin/bash
# k19h.sh — 打通之后下游还能走多远（8M 步）
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
rm -f k19h.tr
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=8000000 -global fr-cpu.dump-file=/tmp/k19h.json \
  -global fr-cpu.trace-insn=8000000 -global fr-cpu.trace-file=k19h.tr \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=68000972:0010,9F58DEE2:0100 \
  -global fr-cpu.poke-max=30000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -display none -serial none -monitor none -d unimp -D /tmp/k19h.log >/dev/null 2>&1

python3 - <<'EOF'
from collections import Counter
f1=0; first1=None; last1=None
pc1=Counter()
last14=None
aeb=0; aeb_first=None
n=0
for line in open("k19h.tr"):
    p=line.split()
    if len(p)<2: continue
    try: pc=int(p[1],16)
    except: continue
    n+=1
    if 0x1E0000<=pc<0x200000:
        f1+=1; pc1[pc]+=1
        if first1 is None: first1=int(p[0])
        last1=int(p[0])
    if pc==0x19AEBE and aeb==0: aeb=1; aeb_first=int(p[0])
print("total", n)
print("0x1F 区指令数:", f1, " first=", first1, " last=", last1)
print("0x1F 区 top PC:", [("0x%08X"%k,v) for k,v in pc1.most_common(6)])
print("0x19AEBE first:", aeb_first)
EOF
