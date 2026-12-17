#!/bin/bash
# k40.sh — 用 trace（不是 reglog）验 k23.sh 同配置下任务21链是否跑通
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
rm -f k40.tr
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
    D300_DUAL60_RAM=1 D300_SER50_STS107=0x08 D300_SER50_STS104=0x04 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.trace-insn=1300000 -global fr-cpu.trace-file=k40.tr \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=68000972:0010,9F58DEE2:0100,9F5A1068:8000,60000100:0C00 \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -display none -serial none -monitor none 2>/tmp/k40.err >/dev/null

python3 - <<'EOF'
want=[(0x1200AC,"任务2主体"),(0x12049A,"wai_flg(3,0x80)"),(0x12DFAE,"任务5入口"),
      (0x12E630,"set_flg(3,0x80)"),(0x12013C,"取0x15C880"),(0x15C894,"sys_sta_tsk(21)"),
      (0x15C89A,"任务21入口"),(0x15C8DC,"任务21循环头"),(0x15CBB2,"有事件支"),(0x1A3706,"启动装配")]
cnt={a:0 for a,_ in want}; first={}
n=0
for line in open("k40.tr"):
    p=line.split()
    if len(p)<2: continue
    try: pc=int(p[1],16)
    except: continue
    n+=1
    if pc in cnt: cnt[pc]+=1; first.setdefault(pc,int(p[0]))
print("trace", n)
for a,nm in want: print("0x%08X %5d first=%-9s %s"%(a,cnt[a],first.get(a,"-"),nm))
EOF
