#!/bin/bash
# k36.sh — 门保持=3（让 0x15CBB2 跑），但持续清忙字节 0x844F，看 tick 能否被救出
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
rm -f k36.tr
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 D300_DUAL60_RAM=1 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.trace-insn=1300000 -global fr-cpu.trace-file=k36.tr \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=60000100:8C00 \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -display none -serial none -monitor none >/dev/null 2>&1

python3 - <<'EOF'
want=[(0x1A36DA,"就绪判据"),(0x1A3706,"启动装配"),(0x1A3760,"置忙=1"),(0x1A376C,"清忙=0"),
      (0x1A3D68,"tick轮询"),(0x1A3D4C,"循环头"),(0x1A3D94,"判忙继续"),(0x1A3D96,"出口A空闲通"),
      (0x1A3DBC,"出口C超时"),(0x1A37C0,"轮询返回1"),(0x1A1A58,"重入检查"),
      (0x15CBB2,"任务21有事件"),(0x15CF98,"去阻塞"),(0x15CFEC,"wai_flg(7)")]
cnt={a:0 for a,_ in want}; first={}
n=0
for line in open("k36.tr"):
    p=line.split()
    if len(p)<2: continue
    try: pc=int(p[1],16)
    except: continue
    n+=1
    if pc in cnt: cnt[pc]+=1; first.setdefault(pc,int(p[0]))
print("trace 条数", n)
for a,nm in want: print("0x%08X %6d first=%-9s %s"%(a,cnt[a],first.get(a,"-"),nm))
EOF
