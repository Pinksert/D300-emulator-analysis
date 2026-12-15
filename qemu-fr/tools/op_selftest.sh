#!/bin/bash
# op_selftest.sh —— op_sim.py 一键自检（固定场景 + 关键量断言；退出码 0/非零）
#
# 串行跑 2 个固定场景、共 3 次 QEMU（约 2-5s，另加等全局锁的时间）：
#   1) retouch(0x9F5B66D0) C+0x0C 光标 DOWN：S0->S1 选中行 D-ライ -> 赤目補正
#   2) quick_adjust(0x9F5B71F0) C+0x0E SET:2：标题 クイック調整/輪郭強調 -> コントラスト
# 断言：rc=0、fb0 非零像素/md5 前缀、变化像素数与包围盒、无残留 qemu-system-fr。
# 产物只写临时目录 $WSK/op_selftest_<pid> 并在结束时清理；不改共享文件。
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WSK="${D300_WORK:-/home/poohfch/d300work}"
OUT="$WSK/op_selftest_$$"
mkdir -p "$OUT" || exit 2
trap 'rm -rf "$OUT"' EXIT
FAIL=0

python3 "$HERE/op_sim.py" --ctx 0x9F5B66D0 --field 0x0C --ops 'DOWN' \
    --out "$OUT" --prefix st_retouch --timeout 12 >"$OUT/run1.log" 2>&1 || FAIL=1
python3 "$HERE/op_sim.py" --ctx 0x9F5B71F0 --field 0x0E --no-baseline --ops 'SET:2' \
    --out "$OUT" --prefix st_quick --timeout 12 >"$OUT/run2.log" 2>&1 || FAIL=1

python3 - "$OUT" "$FAIL" <<'PY' || exit 1
import json, os, sys
out, fail = sys.argv[1], int(sys.argv[2])
ok = (fail == 0)
def check(name, got, want):
    global ok
    good = (got == want)
    print("%s %-34s got=%r want=%r" % ("PASS" if good else "FAIL", name, got, want))
    ok = ok and good
try:
    r1 = json.load(open(os.path.join(out, "st_retouch_result.json")))
    st = r1["states"]
    d = r1["steps_out"][0]["diff"]
    check("retouch result.pass", bool(r1["pass"]), True)
    check("retouch runs", r1["runs"], 2)
    check("retouch base fb0_nonzero", st[0]["analysis"]["fb0_nonzero"], 206085)
    check("retouch after fb0_nonzero", st[1]["analysis"]["fb0_nonzero"], 205397)
    check("retouch base md5[:12]", st[0]["analysis"]["fb0_md5"][:12], "8e07ba77b2e5")
    check("retouch after md5[:12]", st[1]["analysis"]["fb0_md5"][:12], "f096f61dba3e")
    check("retouch changed_pixels", d["changed_pixels"], 51456)
    check("retouch bbox", d["bbox"], [52, 24, 587, 127])
    check("retouch ops", r1["steps_out"][0]["op"], "DOWN")

    r2 = json.load(open(os.path.join(out, "st_quick_result.json")))
    s2 = r2["states"][0]
    check("quick result.pass", bool(r2["pass"]), True)
    check("quick runs", r2["runs"], 1)
    check("quick cursor_value", s2["cursor_value"], 2)
    check("quick fb0_nonzero", s2["analysis"]["fb0_nonzero"], 165584)
    check("quick fb0_md5[:12]", s2["analysis"]["fb0_md5"][:12], "cad432ef21d8")
except Exception as e:
    print("FAIL 解析自检产物异常: %r" % (e,))
    ok = False
print("SELFTEST " + ("PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
PY
RC=$?

# 无残留 qemu-system-fr（在全局锁内确认，避免与其它合规用锁者并发）
if flock -w 120 "$WSK/qemu.lock" bash -c '! pgrep -x qemu-system-fr >/dev/null'; then
    echo "PASS 无残留 qemu-system-fr 进程"
else
    echo "FAIL 检测到残留 qemu-system-fr 进程"
    RC=1
fi
exit $RC
