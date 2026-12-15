#!/bin/bash
# probe_expeed.sh —— d300_expeed（0x70000000 位串行 GPIO）断言闸门
#
#   配置与 expeed_ab.sh 相同（2M 步、tick=2000、全套测试器件开），只改 D300_EXPEED：
#     on : 设备在 → 日志必须出现 FR-EXPEED 建模行，且位串行真收发到命令：
#          "读命令" >= 1 且 "写命令" >= 1（2M 步实测 11 读 / 1 写）
#     off: 设备不在 → 同一步数下 FR-EXPEED 读/写命令都必须 == 0（反向对照）
#   两次都核对 dump steps == 2000000 且 trace 非空（防"没跑到"）。
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
QEMU=${QEMU:-$HOME/qemu/build-fr/qemu-system-fr}
BIOS=${BIOS:-$HOME/d300work/B3000111.bin}
OUTDIR=${OUTDIR:-$HOME/d300work/probe_expeed}
STEPS=${STEPS:-2000000}
TICK=${TICK:-2000}
VECS=${EVT2_VECS:-0x15,0x16,0x17,0x1E,0x1F,0x21,0x23,0x2F}
mkdir -p "$OUTDIR"
[ -f "$BIOS" ] || BIOS="$(cd "$HERE/../.." && pwd)/data/B3000111.bin"

for tag in off on; do
    O="$OUTDIR/$tag"
    rm -f "$O.tr" "$O.json" "$O.log"
    if [ "$tag" = on ]; then expeed=1; else expeed=; fi
    env D300_DISPATCH=1 D300_EVT=1 D300_DONE=1 \
        D300_SER50_RDY7=1 D300_SER50_STS104=0x30 \
        D300_EXPEED="$expeed" \
        "$QEMU" -M d300-b -bios "$BIOS" \
        -global "fr-cpu.tick-every=$TICK" -global fr-cpu.tick-after=200000 \
        -global fr-cpu.evt-every=20000 -global fr-cpu.evt-after=220000 \
        -global "fr-cpu.evt2-vecs=$VECS" -global fr-cpu.evt2-every=20000 \
        -global fr-cpu.evt2-after=210000 \
        -global "fr-cpu.dump-at-step=$STEPS" -global "fr-cpu.dump-file=$O.json" \
        -global "fr-cpu.trace-insn=$STEPS" -global "fr-cpu.trace-file=$O.tr" \
        -display none -serial none -monitor none -d unimp -D "$O.log" >/dev/null 2>&1
done

python3 - "$OUTDIR" "$STEPS" <<'EOF'
import sys, os, json
outdir, steps = sys.argv[1], int(sys.argv[2])
res = {}
for tag in ("off", "on"):
    o = os.path.join(outdir, tag)
    reads = writes = model = 0
    try:
        for ln in open(o + ".log", errors="replace"):
            if "FR-EXPEED: 读命令" in ln:
                reads += 1
            elif "FR-EXPEED: 写命令" in ln:
                writes += 1
            elif "FR-EXPEED: 70000000 已建模" in ln:
                model += 1
    except OSError:
        pass
    try:
        st = json.load(open(o + ".json")).get("steps")
    except Exception:
        st = None
    try:
        trn = sum(1 for _ in open(o + ".tr", errors="ignore"))
    except OSError:
        trn = 0
    res[tag] = (reads, writes, model, st, trn)
    print("%-3s 读命令=%-3d 写命令=%-3d 建模行=%d steps=%s 轨迹行=%d" %
          (tag, reads, writes, model, st, trn))

ok = True
ro, wo, mo, so, to = res["off"]
rn, wn, mn, sn, tn = res["on"]
a = so == steps and to > 0 and ro == 0 and wo == 0 and mo == 0
b = sn == steps and tn > 0 and rn >= 1 and wn >= 1 and mn == 1
print("A 关设备: 同 2M 步 FR-EXPEED 读/写命令=0（反向对照）: %s" % ("PASS" if a else "FAIL"))
print("B 开设备: 位串行真收到读/写命令且建模行=1             : %s" % ("PASS" if b else "FAIL"))
print("C 两次都跑到 %d 步且轨迹非空（防没跑到）              : %s" %
      (steps, "PASS" if (so == steps and to > 0 and sn == steps and tn > 0) else "FAIL"))
ok = a and b and so == steps and to > 0 and sn == steps and tn > 0
print("d300_expeed 断言通过。" if ok else "d300_expeed 断言失败。")
sys.exit(0 if ok else 1)
EOF
