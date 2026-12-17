#!/bin/bash
# k20.sh — 反事实：把 sta_tsk(23) 的闸门字节 u8[0x9F595AB3] 低 3 位置成 1
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
rm -f k20.tr
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=8000000 -global fr-cpu.dump-file=/tmp/k20.json \
  -global fr-cpu.trace-insn=8000000 -global fr-cpu.trace-file=k20.tr \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=68000972:0010,9F58DEE2:0100,9F595AB2:0001 \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -display none -serial none -monitor none -d unimp -D /tmp/k20.log >/dev/null 2>&1

python3 - <<'EOF'
want=[0x1F4E32,0x1F5468,0x1F51FA,0x1F5994,0x1F59B0,0x1F59B2,0x1F598C]
cnt={w:0 for w in want}; first={}
f1=0; n=0
for line in open("k20.tr"):
    p=line.split()
    if len(p)<2: continue
    try: pc=int(p[1],16)
    except: continue
    n+=1
    if 0x1E0000<=pc<0x200000: f1+=1
    if pc in cnt: cnt[pc]+=1; first.setdefault(pc,int(p[0]))
print("total", n, " 0x1F 区:", f1)
for w in want: print("0x%08X %5d first=%s"%(w,cnt[w],first.get(w,"-")))
EOF
