#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把阶段 1 的 fr-softmmu 目标装进 QEMU 8.2+ 源码树。

用法：
    python3 tools/install_into_qemu.py /path/to/qemu

做五件事（全部幂等，重复执行不会重复插入）：
  1. 复制 configs/targets/fr-softmmu.mak
  2. 复制 configs/devices/fr-softmmu/default.mak
  3. 复制 target/fr/（含 Kconfig）与 hw/fr/
  4. 在 target/meson.build、hw/meson.build、hw/Kconfig、target/Kconfig
     四处注册：target/Kconfig 里的 `source fr/Kconfig` 是必需的，否则
     meson 传给 minikconf 的 CONFIG_FR=y 是未定义符号，configure 会在
     "Configuring fr-softmmu-config-devices.mak" 失败（同一棵树里
     target/rx/Kconfig 就是 `config RX / bool`）。
  5. 在 include/sysemu/arch_init.h 里补 QEMU_ARCH_FR
     （meson 会把 TARGET_BASE_ARCH=fr 变成 QEMU_ARCH_FR 写进
      fr-softmmu-config-target.h，这个枚举不存在就编不过）

任何一处锚点找不到都会直接报错退出，不做"猜位置"式修改。
"""

import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def copy_file(src, dst):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copy2(src, dst)


def copy_tree(src, dst):
    os.makedirs(dst, exist_ok=True)
    for name in os.listdir(src):
        s = os.path.join(src, name)
        d = os.path.join(dst, name)
        if os.path.isdir(s):
            copy_tree(s, d)
        else:
            shutil.copy2(s, d)


def insert_line(path, line, anchor, where="after"):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if line in text.splitlines():
        print(f"  = {path}: 已存在 {line!r}")
        return
    lines = text.splitlines()
    if anchor not in lines:
        raise SystemExit(f"锚点 {anchor!r} 不在 {path} 里，拒绝盲改")
    idx = lines.index(anchor)
    if where == "after":
        idx += 1
    lines.insert(idx, line)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"  + {path}: 插入 {line!r}")


def patch_arch_init(qemu):
    """给 include/sysemu/arch_init.h 的匿名 enum 补一个 QEMU_ARCH_FR。"""
    path = os.path.join(qemu, "include/sysemu/arch_init.h")
    if not os.path.exists(path):
        raise SystemExit(f"缺 {path}，不像 QEMU 源码树")

    with open(path, encoding="utf-8") as f:
        text = f.read()

    if "QEMU_ARCH_FR" in text:
        print(f"  = {path}: 已存在 QEMU_ARCH_FR")
        return

    bits = [int(m.group(1)) for m in
            re.finditer(r"QEMU_ARCH_\w+\s*=\s*\(1\s*<<\s*(\d+)\)", text)]
    if not bits:
        raise SystemExit(f"{path} 里找不到任何 QEMU_ARCH_x = (1 << n)，拒绝盲改")
    new_bit = max(bits) + 1
    if new_bit >= 32:
        raise SystemExit("arch_init.h 的位号已用尽，需要改 arch_type 宽度")

    lines = text.splitlines()
    last = None
    for i, ln in enumerate(lines):
        if re.search(r"QEMU_ARCH_\w+\s*=\s*\(1\s*<<\s*\d+\)", ln):
            last = i
    assert last is not None
    lines.insert(last + 1, f"    QEMU_ARCH_FR = (1 << {new_bit}),")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"  + {path}: QEMU_ARCH_FR = (1 << {new_bit})")


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    qemu = os.path.abspath(sys.argv[1])
    for must in ("target/meson.build", "hw/meson.build", "hw/Kconfig",
                 "target/Kconfig", "scripts/decodetree.py",
                 "include/sysemu/arch_init.h"):
        if not os.path.exists(os.path.join(qemu, must)):
            raise SystemExit(f"{qemu} 不像 QEMU 源码树：缺 {must}")

    print("[1/5] configs/targets, configs/devices")
    copy_file(os.path.join(ROOT, "configs/targets/fr-softmmu.mak"),
              os.path.join(qemu, "configs/targets/fr-softmmu.mak"))
    copy_file(os.path.join(ROOT, "configs/devices/fr-softmmu/default.mak"),
              os.path.join(qemu, "configs/devices/fr-softmmu/default.mak"))

    print("[2/5] target/fr, hw/fr")
    copy_tree(os.path.join(ROOT, "target/fr"),
              os.path.join(qemu, "target/fr"))
    copy_tree(os.path.join(ROOT, "hw/fr"),
              os.path.join(qemu, "hw/fr"))

    print("[3/5] meson / Kconfig 注册")
    insert_line(os.path.join(qemu, "target/meson.build"),
                "subdir('fr')", "subdir('cris')")
    insert_line(os.path.join(qemu, "hw/meson.build"),
                "subdir('fr')", "subdir('cris')")
    insert_line(os.path.join(qemu, "hw/Kconfig"),
                "source fr/Kconfig", "source dma/Kconfig")
    insert_line(os.path.join(qemu, "target/Kconfig"),
                "source fr/Kconfig", "source cris/Kconfig")

    print("[4/5] arch_init.h 补 QEMU_ARCH_FR")
    patch_arch_init(qemu)

    print("[5/5] 完成。下一步：")
    print("  cd %s" % qemu)
    print("  ./configure --target-list=fr-softmmu")
    print("  ninja -C build")


if __name__ == "__main__":
    main()

