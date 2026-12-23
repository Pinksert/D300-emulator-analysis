#!/bin/bash
cd /mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis
ls qemu-fr/tools/ | grep -iE "natural|key|boot|gdb|probe"
echo ====
grep -nE "gdbstub|gdb|stdin|key|press|send|input" qemu-fr/tools/probe_r3_key_gate.py | head -30
