#!/bin/bash
# k24.sh — 结构验证：poke 5 个"无写者"字节，看记录链能否走到 0x19894E/0x198B88
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
rm -f k24.tr
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
    D300_DUAL60_RAM=1 D300_SER50_STS107=0x08 D300_SER50_STS104=0x04 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=8000000 -global fr-cpu.dump-file=/tmp/k24.json \
  -global fr-cpu.trace-insn=8000000 -global fr-cpu.trace-file=k24.tr \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=68000972:0010,9F58DEE2:0100,9F5A1068:8000,60000100:0C00,9F5A310A:0001,9F5A0D50:0002,9F5A0D00:0D00,9F5A0D28:0001,9F5A106A:0100 \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -global fr-cpu.reglog-on-pc=0x14EE88 -global fr-cpu.reglog-max=4 \
  -display none -serial none -monitor none -d unimp -D /tmp/k24.log >/dev/null 2>&1

python3 - <<'EOF'
want=[(0x198728,"r4=0支"),(0x19872C,"第一门310B"),(0x19878C,"入0x1987F6"),
      (0x1987F6,"第二层函数"),(0x19882C,"H3 +0x29"),(0x198838,"H4 +0x36A"),
      (0x198848,"早退beq"),(0x198890,"r11判"),(0x198892,"call 0x19894E"),
      (0x19894E,"搬记录"),(0x198B88,"入链0x9F5A0CE0"),
      (0x19AEBE,"插入显示队列"),(0x13846C,"sta_tsk(24)前"),(0x13852A,"sta_tsk(24)")]
cnt={a:0 for a,_ in want}; first={}
n=0
for line in open("k24.tr"):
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
