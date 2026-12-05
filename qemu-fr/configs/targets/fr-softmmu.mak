# FR30/FR60 target config (QEMU 8.2+)
#
# 与 emu/fr30.cpu 的 (define-cpu ... (endian big)) 一致。
# 注意：TARGET_BIG_ENDIAN=y 会让 cpu_ldl_data 等宏选用 *_be_* 实现，
# 与 fr_emu.py 的 int.from_bytes(..., "big") 逐位一致。
TARGET_ARCH=fr
TARGET_BIG_ENDIAN=y
