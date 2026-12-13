#!/bin/bash
# k23.sh — 任务21：把就绪位打到正确的器件 0x60000100（不是 SER50 的 0x50000100）
set -u
cd /home/poohfch/d300work
rm -f k23.tr
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
    D300_DUAL60_RAM=1 D300_SER50_STS100=0x0C D300_SER50_STS107=0x08 D300_SER50_STS104=0x04 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=8000000 -global fr-cpu.dump-file=/tmp/k23.json \
  -global fr-cpu.trace-insn=8000000 -global fr-cpu.trace-file=k23.tr \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=68000972:0010,9F58DEE2:0100,9F5A1068:8000,60000100:0C00 \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -display none -serial none -monitor none -d unimp -D /tmp/k23.log >/dev/null 2>&1

python3 - <<'EOF'
want=[(0x1A36DA,"就绪判据"),(0x15CBB2,"有事件分支"),(0x15CB8C,"同上"),
      (0x15CD20,"无事件支"),(0x137E96,"门3"),(0x137E9E,"call 0x242B96"),
      (0x1F597E,"0x1F 区"),(0x198694 if False else 0x198692,"记录链过一层"),
      (0x1986A4,"过二层"),(0x1986C8,"D08F判"),(0x1986DE,"r4=1支"),(0x198728,"r4=0支"),(0x19878C,"入0x1987F6"),(0x19894E,"搬记录"),(0x13846C,"sta_tsk(24)前")]
cnt={a:0 for a,_ in want}; first={}
n=0
for line in open("k23.tr"):
    p=line.split()
    if len(p)<2: continue
    try: pc=int(p[1],16)
    except: continue
    n+=1
    if pc in cnt: cnt[pc]+=1; first.setdefault(pc,int(p[0]))
print("total", n)
for a,name in want:
    print("0x%08X %6d first=%-9s %s"%(a,cnt[a],first.get(a,"-"),name))
EOF
