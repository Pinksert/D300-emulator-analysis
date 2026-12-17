#!/bin/bash
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
rm -f k38.tr
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 D300_DUAL60_RAM=1 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.trace-insn=1700000 -global fr-cpu.trace-file=k38.tr \
  -global fr-cpu.poke-on-pc=0x4068A -global fr-cpu.poke-set=60000100:8C00 \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -display none -serial none -monitor none 2>/tmp/k38.err >/dev/null

python3 - <<'EOF'
want=[(0x1A36DA,"就绪判据"),(0x1A3706,"启动装配"),(0x1A3760,"置忙=1"),(0x1A3762,"判不就绪支"),
      (0x1A376C,"清忙=0"),(0x1A3D68,"tick轮询"),(0x1A3D96,"出口A空闲"),
      (0x15C8DC,"循环头"),(0x15CBB2,"任务21有事件"),(0x15CFEC,"wai_flg(7)")]
cnt={a:0 for a,_ in want}; first={}
n=0
for line in open("k38.tr"):
    p=line.split()
    if len(p)<2: continue
    try: pc=int(p[1],16)
    except: continue
    n+=1
    if pc in cnt: cnt[pc]+=1; first.setdefault(pc,int(p[0]))
print("trace", n)
for a,nm in want: print("0x%08X %6d first=%-9s %s"%(a,cnt[a],first.get(a,"-"),nm))
EOF
