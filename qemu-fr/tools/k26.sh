#!/bin/bash
# k26.sh — 验证 SER50 中断三件套（poke-set 严格 ≤8 组）
set -u
mkdir -p "$HOME/d300work" && cd "$HOME/d300work"
rm -f k26.tr
env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 D300_SER50_RDY7=1 D300_DEV5C=1 \
    D300_DUAL60_RAM=1 D300_SER50_IRQ=1 D300_SER50_STS107=0x08 D300_SER50_STS104=0x04 \
  ~/qemu/build-fr/qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.tick-every=20000 -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000 -global fr-cpu.evt2-after=210000 -global fr-cpu.evt2-vec=0x29 \
  -global fr-cpu.trace-insn=1500000 -global fr-cpu.trace-file=k26.tr \
  -global fr-cpu.poke-on-pc=0x4068A \
  -global fr-cpu.poke-set=68000972:0010,60000100:0C00,60000102:0008 \
  -global fr-cpu.poke-max=40000000 \
  -display none -serial none -monitor none -d unimp -D /tmp/k26.log >/dev/null 2>&1

echo "=== 事件/中断日志 ==="
grep -E "FR-SER50: ch0 事件|受理中断|读事件字节|vec=0x2c" /tmp/k26.log | head -6
python3 - <<'EOF'
want=[(0x42E72,"vec 0x2C ISR"),(0x42E82,"读0x6B000034"),(0x42E9C,"call ch0 延迟槽"),
      (0x1A4902,"SER事件处理"),(0x1A49EA,"set_flg(7,bit31)"),(0x1A4A32,"ch!=0"),
      (0x1A3D68,"tick轮询"),(0x1A3D52,"轮询体"),(0x1A37C0,"轮询返回"),
      (0x15CBB2,"任务21有事件"),(0x15CFEC,"wai_flg(7)")]
cnt={a:0 for a,_ in want}; first={}
for line in open("k26.tr"):
    p=line.split()
    if len(p)<2: continue
    try: pc=int(p[1],16)
    except: continue
    if pc in cnt: cnt[pc]+=1; first.setdefault(pc,int(p[0]))
for a,n in want: print("0x%08X %7d first=%-9s %s"%(a,cnt[a],first.get(a,"-"),n))
EOF
