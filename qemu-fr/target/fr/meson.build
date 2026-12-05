#
# FR30/FR60 target (QEMU 8.2)
#
# 三个解码器都用 --static-decode：
#   decodetree 默认把 decode_insnNN 生成为**文件作用域非 static** 函数，
#   而 QEMU 全局开着 -Wmissing-prototypes -Werror，于是报
#   "no previous prototype for 'decode_insn16'"。
#   --static-decode=NAME 让生成器输出 "static bool NAME(...)"，
#   既解决告警，也避免与其它 target 的同名符号冲突。
#
# 注意 48 位：decodetree 的 --varinsnwidth 只接受 16/32/64（8.2
# scripts/decodetree.py:1526-1547），所以用 -w 64 的窗口承载，
# 由 translate.c 的 decode_insn48_load_bytes() 只读 6 字节。
#

gen = [
  decodetree.process('insns16.decode',
                     extra_args: ['-w', '16',
                                  '--static-decode=decode_insn16']),
  decodetree.process('insns32.decode',
                     extra_args: ['-w', '32',
                                  '--static-decode=decode_insn32']),
  decodetree.process('insns48.decode',
                     extra_args: ['-w', '64', '--varinsnwidth', '64',
                                  '--static-decode=decode_insn48']),
]

fr_ss = ss.source_set()
fr_ss.add(gen)
fr_ss.add(files(
  'cpu.c',
  'helper.c',
  'translate.c',
))

target_arch += {'fr': fr_ss}
target_system_arch += {'fr': ss.source_set()}
