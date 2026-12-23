#!/bin/bash
# gate_all.sh —— 一次跑完全部验收维度，每维一行结论（给"今天到底绿不绿"一个总账）
#   bash tools/gate_all.sh            # 全跑
#   SKIP_SLOW=1 bash tools/gate_all.sh  # 跳过 insn_diff(8s)+parity_mnem(40s) 之类
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
# ---- QEMU 二进制解析（不依赖交互 shell 的 PATH/环境变量）----
# 优先级：显式 QEMU → 本仓库并列 build-fr → 常见源码树 build-fr → PATH。
if [ -z "${QEMU:-}" ] || [ ! -x "${QEMU:-}" ]; then
    QEMU=""
    for _cand in "$PWD/build-fr/qemu-system-fr" \
                 "$PWD/../build-fr/qemu-system-fr" \
                 "$PWD/../qemu/build-fr/qemu-system-fr" \
                 "$PWD/../../qemu/build-fr/qemu-system-fr" \
                 "/home/poohfch/qemu/build-fr/qemu-system-fr"; do
        if [ -x "$_cand" ]; then QEMU="$_cand"; break; fi
    done
    if [ -z "$QEMU" ]; then
        QEMU=$(command -v qemu-system-fr 2>/dev/null || true)
    fi
    if [ -n "$QEMU" ]; then
        export QEMU
        echo "[gate_all] QEMU=$QEMU"
    else
        echo "[gate_all] 警告：未找到 qemu-system-fr（显式 QEMU=/path 或构建 build-fr）"
    fi
fi
TOTAL=0
FAILED=0
SKIPPED=0
KNOWN_FLAKY=0
KNOWN_FLAKY_PASS=0
CNT_SPEC=0; CNT_PARITY=0; CNT_BASELINE=0; CNT_STUB=0
run() {                       # $1=名字 $2...=命令  (可选 env TIER=SPEC|PARITY|BASELINE|STUB)
    local name="$1"; shift
    local tier="${TIER:-SPEC}"
    local out rc last
    out=$("$@" 2>&1)
    rc=$?
    last=$(printf '%s\n' "$out" | tail -2 | tr '\n' ' ')
    TOTAL=$((TOTAL+1))
    case "$tier" in
        PARITY)   CNT_PARITY=$((CNT_PARITY+1)) ;;
        BASELINE) CNT_BASELINE=$((CNT_BASELINE+1)) ;;
        STUB)     CNT_STUB=$((CNT_STUB+1)) ;;
        *)        CNT_SPEC=$((CNT_SPEC+1)) ;;
    esac
    # 退出码非 0，或输出出现行首 FAIL/[FAIL]，都算该维失败
    if [ "$rc" -ne 0 ] || printf '%s\n' "$out" | grep -qE '^(FAIL|\[FAIL\])'; then
        FAILED=$((FAILED+1))
        printf '[%-8s] %-22s %s [rc=%d]\n' "$tier" "$name" "$last" "$rc"
    else
        printf '[%-8s] %-22s %s\n' "$tier" "$name" "$last"
    fi
}
skip() {
    TOTAL=$((TOTAL+1))
    SKIPPED=$((SKIPPED+1))
    printf '%-22s SKIP（%s）\n' "$1" "$2"
}
run_known_flaky() {           # 已知非确定维度（见 KNOWN_ISSUES §一.5）：如实记录结果，永不计入通过/失败
    local name="$1"; shift
    local out rc last
    out=$("$@" 2>&1)
    rc=$?
    last=$(printf '%s\n' "$out" | tail -2 | tr '\n' ' ')
    KNOWN_FLAKY=$((KNOWN_FLAKY+1))
    if [ "$rc" -ne 0 ] || printf '%s\n' "$out" | grep -qE '^(FAIL|\[FAIL\])'; then
        printf '[%s] %-22s %s [rc=%d]（不计入通过）\n' "KFLAKY-F" "$name" "$last" "$rc"
    else
        KNOWN_FLAKY_PASS=$((KNOWN_FLAKY_PASS+1))
        printf '[%s] %-22s %s（不计入通过）\n' "KFLAKY-P" "$name" "$last"
    fi
}
TIER=PARITY run "35 字段中段"      bash --norc --noprofile "$PWD/tools/parity_run.sh"
TIER=PARITY run "13 检查点"        bash --norc --noprofile "$PWD/tools/parity_checkpoints.sh"
TIER=PARITY run "中断注入 12"      bash --norc --noprofile "$PWD/tools/parity_irq.sh"
TIER=STUB run "boot stub"        bash --norc --noprofile "$PWD/tools/parity_boot.sh"
run "未映射审计"       bash --norc --noprofile "$PWD/tools/parity_audit.sh"
run "除法定向"         python3 tools/div_semantics_test.py
run "逻辑/ZN 语义定向"  python3 tools/oracle_sem_test.py
run "Oracle 机器层定向" python3 tools/oracle_infra_test.py
run "A3 定向"          python3 tools/probe_a3_branch.py
TIER=PARITY run "指令分布+序列"    bash --norc --noprofile "$PWD/tools/parity_mnem.sh"
TIER=PARITY run "单指令差分"       bash --norc --noprofile "$PWD/tools/insn_diff.sh"
run "hw 设备边界定向"   python3 tools/hw_edge_test.py
TIER=PARITY run "条件分支差分"     python3 tools/branch_diff.py
TIER=PARITY run "控制流四条差分"   python3 tools/ctrl4_diff.py
TIER=PARITY run "协处理器差分"     python3 tools/cop_diff.py
TIER=STUB run "显示控制器断言"   bash --norc --noprofile "$PWD/tools/probe_lcd.sh"
TIER=STUB run "完成通道断言"     bash --norc --noprofile "$PWD/tools/probe_done.sh"
TIER=STUB run "双通道器件断言"   bash --norc --noprofile "$PWD/tools/probe_dual60.sh"
run "CF/IDE 控制器断言" python3 tools/probe_cf.py
run "自然启动 FAT32 挂载" python3 tools/probe_natural_fat32.py
TIER=STUB run "固件升级全流程" python3 tools/probe_fw_update_full.py
TIER=STUB run "Spansion升级全流程" python3 tools/probe_fw_update_full.py --flash-profile spansion_gl064a
run "复位 CPU/冷复位" python3 tools/probe_reset_cpu.py
run "设备复位清理" python3 tools/probe_reset_devices.py
run "UI266 菜单入口" python3 tools/probe_ui266_entry.py
run "Flash 模型命令/时序" python3 tools/probe_flash_model.py
TIER=STUB run "A-CPU UART 模型" python3 tools/probe_acpu_uarts.py
TIER=STUB run "SER50 位时序模型" python3 tools/probe_ser50_baud_timing.py
run "升级故障/掉电注入" python3 tools/probe_fw_update_faults.py
run "Spansion升级故障/掉电注入" python3 tools/probe_fw_update_faults.py --flash-profile spansion_gl064a
TIER=STUB run "Flash失败路径无回滚" python3 tools/probe_fw_failure_rollback.py
TIER=STUB run "Flash长忙虚拟时序" python3 tools/probe_flash_longbusy.py
TIER=STUB run "A/B 双 CPU 桥接" python3 tools/d300_ab_bridge.py --smoke-secs 1.2
TIER=STUB run "B-CPU IPC帧口/逐字节RX" python3 tools/probe_ctr5c_ipc.py
run "A-CPU 复位生命周期" python3 tools/probe_acpu_reset.py
run "D442 事件22自然链" python3 tools/probe_d442_event22_chain.py
run "固件升级负路径" python3 tools/probe_fw_update_negative.py
run "Spansion升级负路径" python3 tools/probe_fw_update_negative.py --flash-profile spansion_gl064a
run "物理按键输入线" python3 tools/probe_key_matrix.py
run "物理按键菜单导航" python3 tools/probe_key_nav.py
run "按键导航阻塞溯源" python3 tools/probe_key_nav2.py
TIER=STUB run "按键导航R3门控溯源" python3 tools/probe_key_nav3.py
TIER=STUB run "整体0x17AC50任务上下文" python3 tools/probe_fw_update_ac50.py
TIER=STUB run "Spansion升级(ac50)" python3 tools/probe_fw_update_ac50.py --flash-profile spansion_gl064a
run "0x17AC50自然入口(vec25)" python3 tools/probe_ac50_vec25.py
run "屏261回调自然入口" python3 tools/probe_ac50_screen261.py
TIER=STUB run "显示/DMA延迟+辅助通道" python3 tools/probe_vec25_delay_dma.py
TIER=STUB run "辅助DMA写者取证" python3 tools/probe_aux_dma_writers.py
TIER=STUB run "辅助DMA语义补全" python3 tools/probe_aux_dma_semantics.py
TIER=STUB run "辅助DMA自然路径R2" python3 tools/probe_aux_dma_round2.py
TIER=STUB run "门铃器件断言"     bash --norc --noprofile "$PWD/tools/probe_dev5c.sh"
TIER=STUB run "调度器器件断言"   bash --norc --noprofile "$PWD/tools/probe_disp.sh"
run "记录链门控"       bash --norc --noprofile "$PWD/tools/probe_record_chain.sh"
run "记录链写者"       bash --norc --noprofile "$PWD/tools/probe_record_writer.sh"
TIER=BASELINE run "帧缓冲绘制断言"   bash --norc --noprofile "$PWD/tools/probe_ui_fb.sh"
TIER=BASELINE run "帧缓冲镜像显示"   bash --norc --noprofile "$PWD/tools/probe_vram_window.sh"
run "0x60 事件裁定"    bash --norc --noprofile "$PWD/tools/probe_vec1b.sh"
run "位串行 GPIO 断言" bash --norc --noprofile "$PWD/tools/probe_expeed.sh"
TIER=BASELINE run "VNC 真实画面"     bash --norc --noprofile "$PWD/tools/probe_vram_vnc.sh"
if [ "${GATE_REQUIRE_CTX:-0}" = "1" ] || compgen -G "$HOME/d300work/ctx_*.raw" >/dev/null 2>&1; then
    TIER=BASELINE run "多上下文真实屏幕" bash --norc --noprofile "$PWD/tools/probe_ui_ctx.sh"
else
    skip "多上下文真实屏幕" "缺少 \$HOME/d300work/ctx_*.raw 夹具；设 GATE_REQUIRE_CTX=1 强制执行"
fi
TIER=BASELINE run "FB1/FB2 放大显示" bash --norc --noprofile "$PWD/tools/probe_ui_fb_src.sh"
run "实时操作事件"     python3 tools/live_op_selftest.py --port 0
run "可操作界面"       python3 tools/live_ui_selftest.py
run "相机 HUD 与复位"   python3 tools/test_d300_cam_qmp.py
run "自然启动 18 任务"  bash --norc --noprofile "$PWD/tools/probe_natural_boot_18.sh"
run "自然启动29任务溯源" python3 tools/probe_natural_boot_tasks.py
run "固件操作模拟"     bash --norc --noprofile "$PWD/tools/op_selftest.sh"
run "覆盖总账"         python3 tools/coverage_ledger.py
run "恒真断言审计"     python3 tools/audit_assertions.py
run "恒真断言审计自测" python3 tools/audit_assertions_selftest.py
run "夹具边界清点"     python3 tools/audit_boundaries.py

echo
if [ "$FAILED" -eq 0 ]; then
    if [ "${GATE_STRICT:-0}" = "1" ] && [ "$SKIPPED" -gt 0 ]; then
        echo "GATE_SUMMARY: $TOTAL 维中 $((TOTAL-SKIPPED)) 通过，$SKIPPED SKIP（GATE_STRICT=1 判失败）"
        exit 1
    fi
    echo "GATE_TIERS: SPEC=$CNT_SPEC PARITY=$CNT_PARITY BASELINE=$CNT_BASELINE STUB=$CNT_STUB"
    if [ "$KNOWN_FLAKY" -gt 0 ]; then
        echo "GATE_KNOWN_FLAKY: $KNOWN_FLAKY_PASS/$KNOWN_FLAKY 通过（已知非确定维度，不计入通过数/失败数；见 KNOWN_ISSUES §一.5）"
    fi
    echo "GATE_SUMMARY: $TOTAL 维中 $((TOTAL-SKIPPED)) 通过，$SKIPPED SKIP，0 失败"
    exit 0
fi
echo "GATE_KNOWN_FLAKY: $KNOWN_FLAKY_PASS/$KNOWN_FLAKY 通过（不计入通过数/失败数）"
echo "GATE_SUMMARY: $TOTAL 维中 $FAILED 失败（$SKIPPED SKIP）"
exit 1
