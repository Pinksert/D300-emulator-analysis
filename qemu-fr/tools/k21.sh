#!/bin/bash
# k21.sh — 决定性实验：同时打开 SER50 的三器件状态位
#   D300_SER50_STS100=0x0C  → 任务 21 的 0x1A36DA 走"有事件"分支
#   D300_SER50_STS107=0x08  → 记录链 0x198670 的第一道门
#   D300_SER50_STS104=0x04  → 记录链 0x198670 的第二道门（bit2）
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
rm -f k21.tr
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
    D300_SER50_STS100=0x0C D300_SER50_STS107=0x08 D300_SER50_STS104=0x04 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.dump-at-step=8000000 -global fr-cpu.dump-file=/tmp/k21.json \
  -global fr-cpu.trace-insn=8000000 -global fr-cpu.trace-file=k21.tr \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=68000972:0010,9F58DEE2:0100,9F5A1068:8000,9F5A10EE:0100 \
  -global fr-cpu.poke-max=40000000 \
  -global fr-cpu.evtat-on-pc=0x407DC -global fr-cpu.evtat-set=2AB000:C:80800000 \
  -display none -serial none -monitor none -d unimp -D /tmp/k21.log >/dev/null 2>&1
echo "=== SER50 读日志 ==="
grep "FR-SER50" /tmp/k21.log | head -6

python3 - <<'EOF'
want=[(0x15CBB2,"任务21 有事件分支"),(0x15CB8C,"同上"),(0x84A2 if False else 0x15CDCC,"0x84A2=0"),
      (0x1A36DA,"0x1A36DA(ch) 就绪判据"),
      (0x137E96,"门3 读取"),(0x137E9E,"call 0x242B96"),(0x1F597E,"0x1F 区入口"),
      (0x198670,"记录链总入口"),(0x198686,"第一层门 btstl#8"),(0x198692,"过第一层"),(0x198698,"第二道 btsth#8"),(0x1986A4,"过第二道"),(0x1986DE,"r4=0 旁支"),(0x19878C,"另一分支"),
      (0x1987F6,"第二层"),(0x19894E,"搬记录"),(0x198B88,"入链"),
      (0x19AEBE,"插入显示队列"),(0x13846C,"sta_tsk(24) 前")]
cnt={a:0 for a,_ in want}; first={}
n=0; f1=0
for line in open("k21.tr"):
    p=line.split()
    if len(p)<2: continue
    try: pc=int(p[1],16)
    except: continue
    n+=1
    if 0x1E0000<=pc<0x200000: f1+=1
    if pc in cnt: cnt[pc]+=1; first.setdefault(pc,int(p[0]))
print("total", n, "| 0x1F 区:", f1)
for a,name in want:
    print("0x%08X %6d first=%-9s %s"%(a,cnt[a],first.get(a,"-"),name))
EOF
