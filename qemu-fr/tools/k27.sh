#!/bin/bash
# k27.sh — tick 加快 100 倍（tick-every=200），看 0x1A3D68 能否走到超时出口 C
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
    D300_DUAL60_RAM=1 D300_SER50_STS107=0x08 D300_SER50_STS104=0x04 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=200 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.trace-insn=4000000 -global fr-cpu.trace-file=k27.tr \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=68000972:0010,60000100:0C00 \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -display none -serial none -monitor none -d unimp -D /tmp/k27.log >/dev/null 2>&1

python3 - <<'EOF'
want=[(0x4046E,"vec0x18 节拍ISR"),(0x40A44,"节拍自增"),(0x1A3D68,"tick轮询"),
      (0x1A3D4C,"循环体头"),(0x1A3D94,"判忙继续"),(0x1A3D96,"出口A 空闲"),
      (0x1A3DA4,"出口B"),(0x1A3DBC,"出口C 超时"),(0x1A37C0,"返回1"),(0x1A37C4,"返回2"),
      (0x15CBB2,"任务21有事件"),(0x15CFEC,"wai_flg(7)"),(0x15CF98,"去阻塞途中")]
cnt={a:0 for a,_ in want}; first={}
n=0
for line in open("k27.tr"):
    p=line.split()
    if len(p)<2: continue
    try: pc=int(p[1],16)
    except: continue
    n+=1
    if pc in cnt: cnt[pc]+=1; first.setdefault(pc,int(p[0]))
print("trace 条数", n)
for a,nm in want: print("0x%08X %7d first=%-9s %s"%(a,cnt[a],first.get(a,"-"),nm))
EOF
