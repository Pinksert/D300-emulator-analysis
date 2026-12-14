# 阶段 1 交付：QEMU 8.2+ `fr-softmmu` 骨架 + 自动 decodetree 生成器

来源仓库：`Pinksert/D300-emulator-analysis`（frbox 0.97.0）
目标：把纯 Python 的 FR30 模拟器迁到 QEMU 系统模拟器，**大端序**、`qemu-system-fr`。

本目录只包含阶段 1 的内容，可直接覆盖进 QEMU 8.2.x 源码树（见文末步骤）。

仓库内位置：`qemu-fr/`（阶段 2、3 会继续在这个目录里累加，不另开目录）。

> **2026-12-06 起：运行时只保留 QEMU。** `emu/frbox` 降级为「出题器 / oracle」，
> 只负责产出黄金快照；`qemu-system-fr` 是唯一被维护的模拟器。判定标准见 §7。

---

## 0. 先纠正三个会影响实现的事实（不是猜的，都从源码读出）

| 你的描述 | 源码实际 | 影响 |
|---|---|---|
| `emu/fr30.cpu` 含 64,682 个可执行编码 | 它是 **1863 行 CGEN Scheme 描述**（字段、枚举、`define-pmacro`、`dni`）；64,682 是 `fr_cover.py` 扫 65,536 个 16 位字的**统计口径**（16 位 64,346 + 32 位首字 320 + 48 位首字 16） | 生成器必须实现 CGEN 宏展开；64,682 被用作验收基线，而不是输入规模 |
| `machine.py` / `bus.py` / `icu.py` / `dev_timer.py` 在 `emu/` 下 | 它们在 `emu/frbox/` 包里；`emu/` 根下是 `fr_emu.py`、`fr30.cpu`、`fr30-opc.c`、`fr_selftest.py` 等 | 阶段 1 从 `frbox/machine.py` 取 TBR/SSP；阶段 3 再从 `bus.py`/`icu.py`/`dev_timer.py` 移植外设 |
| decodetree 可编译任意宽度 | `scripts/decodetree.py` 的 `--varinsnwidth` **只接受 16/32/64**（源码 1535-1547 行） | 48 位 `ldi:32` 用 `-w 64` 窗口承载，低 16 位不参与匹配；取指仍只读 6 字节 |

另外：`fr30.cpu` 里没有 `define-ifmt`，格式掩码是 CGEN 从 `(+ OP1_x OP2_y …)` 推出来的。生成器直接做同样的推导，再用 `fr30-opc.c` 交叉验证。

---

## 1. 目录与文件

```
qemu-fr-phase1/
├── configs/
│   ├── targets/fr-softmmu.mak            # TARGET_ARCH=fr, TARGET_BIG_ENDIAN=y
│   └── devices/fr-softmmu/default.mak    # CONFIG_FR_D300=y
├── target/fr/
│   ├── meson.build                       # 三棵 decodetree + translate/helper/cpu
│   ├── cpu-param.h                       # 32 位地址、4KB 页、无 MMU
│   ├── cpu-qom.h                         # TYPE_FR_CPU "fr-cpu"
│   ├── cpu.h                             # R0-R15/PC/PS/TBR/RP/SSP/USP/MDH/MDL + 换栈内联函数
│   ├── fr_ops.h                          # 语义原语：CCR / dr / EIT / reti（阶段 2 共用）
│   ├── cpu.c                             # 复位（ILM=0x1F、R15=SSP、PC=向量 0）、TCGCPUOps
│   ├── translate.c                       # 取指长度表 → 三棵解码树 → 阶段 1 占位 trans_*
│   ├── helper.c                          # HELPER(fr_illegal)、fr_cpu_do_interrupt（EIT 压栈）
│   ├── helper.h
│   ├── insns16.decode                    # 生成物：162 条
│   ├── insns32.decode                    # 生成物：5 条
│   ├── insns48.decode                    # 生成物：1 条（ldi:32）
│   ├── insn-width.h                      # 生成物：前 12 位 → 指令长度（4096 项）
│   ├── insns-stubs.h                     # 生成物：168 个 trans_* 占位（阶段 2 替换）
│   └── insns-meta.json                   # 生成物：name/mnemonic/width/mask/base/字段
├── hw/fr/
│   ├── meson.build
│   ├── Kconfig                           # FR_D300
│   └── nikon_d300.c                      # -M d300-a / d300-b：内存映射 + 固件装载
└── tools/
    ├── gen_decodetree.py                 # 核心：fr30.cpu → decodetree（含三重验证）
    ├── install_into_qemu.py              # 幂等装入 QEMU 源码树
    ├── check_phase1.py                   # 静态自检（不需要 QEMU 树；解码树校验用 QEMU 自带的 decodetree.py）
    ├── wsl_build.sh                      # WSL 一条命令：环境检查 → 装入 → configure → ninja
    ├── wsl_smoke.sh                      # 烟雾测试：跑 A 段，验证取指/解码链路
    ├── parity_baseline.py                # 用 frbox 采集黄金快照 → tests/golden/
    └── parity_diff.py                    # 逐字段比对快照（QEMU 验收判据）
```

```
tests/golden/
├── d300-a.000fe50c.json                  # 43,445 步 / 45 助记符 / 最终 35 个字段
└── d300-b.000407d8.json                  # 191,519 步 / 55 助记符
```

> 本目录不携带 `scripts/decodetree.py` 的副本（那是 QEMU 的 GPL-2.0 文件），
> 自检脚本会去 `--qemu` / `$QEMU_DECODETREE` / `~/qemu/scripts/decodetree.py` 找。


---

## 2. `gen_decodetree.py` 做了什么

输入只有 `emu/fr30.cpu`：

1. **S 表达式解析** + **CGEN 最小展开器**
   支持 `define-pmacro`、`.str`、`.sym`、`begin` 四种构造，把 `binary-int-op`、
   `cond-branch`、`cop-stub`、`ext-op` 等 8 个 pmacro 展开成具体指令。
2. **编码推导**：`(+ OP1_8 OP2_0 u4 Ri)` → 固定位写进 mask/base，变量位成为 decodetree 字段；
   位号按 `(insn-lsb0? #f)` 从 MSB 换算成 QEMU 的 LSB 位号：
   `lsb = width - msb - len`（与 `fr_emu.py` 的 `w >> (bitsize - st - ln)` 同一公式）。
3. **宽度分段**：16 / 32 / 48 位各出一份 `.decode`，避免 decodetree 的宽度限制。
4. **生成 `insn-width.h`**：长度只由前 12 位（OP1/OP2/OP3）决定，生成 4096 项表，**没有手写判断树**。
5. **生成 `insns-stubs.h`**：168 个 `trans_*` 占位，签名与 decodetree 生成的 `arg_<name>` 严格一致。

### 三重验证（`--verify`）

```
opc 编码条目 165，生成条目 168
[补充] FR80/81 指令：srch0, srch1, srchc（来自 fr_emu.FR80_ONLY，非手写编码）
扫描结果：16 位 64346 / 32 位首字 320 / 48 位首字 16 / 未定义 854
可解码合计 64682（参考 64,682），逐字差异 0
文本回读比对：65,536 半字，差异 0
decodetree OK  insns16.decode / insns32.decode / insns48.decode
```

- **165 条** 与 `fr30-opc.c` 的 `idx` 键 `(bitsize, mask, base)` 逐条对齐，助记符也一致；
  额外的 3 条是 `fr_emu.FR80_ONLY` 里的 `srch0/1/c`（binutils 的 fr30 表里没有，D300 固件真的执行）。
- **65,536 字扫描** 与 `fr_cover.py` 的基线分类完全一致，逐字差异 0。
- **文本回读**：把生成的 `.decode` 重新解析成掩码/字段，再和 `fr_emu.TABLE.decode`
  逐字比对**助记符 + 每个操作数的值**，差异 0 —— 这条能抓住"生成器内部对、写出来的文本错"。
- **decodetree 本身**（8.2 的 `decodetree.py`）接受三个文件，无警告。

---

## 3. 硬件事实（全部取自附加源码，未臆测）

| 项 | 值 | 出处 |
|---|---|---|
| 寄存器 | R0–R15、PC、PS、TBR、RP、SSP、USP、MDH、MDL | `fr_emu.py:189-206` |
| PS 布局 | `(ILM<<16) \| (SCR<<8) \| CCR`；CCR `C0 V1 Z2 N3 I4 S5`；SCR `T0 D0_1 D1_2` | `fr_emu.py:224-252` |
| S 位换栈 | 改 PS.S 时旧栈存回，R15 切到新栈；绕过 setter 会导致 REALOS 任务起不来 | `fr_emu.py:242-248` |
| 向量槽 | `TBR + (255 - vec) * 4`（倒序表） | `fr_emu.py:306-333` |
| EIT 压栈 | 旧 PS 先、PC 后；栈顶是 PC，`reti` 先弹 PC 再弹 PS | `fr_emu.py:310-333` |
| 中断受理 | 级别号小优先，受理条件 `lvl < ILM`（阈值型，ILM=0 一条都不收） | `fr_emu.py:339-359` |
| d300-a | ROM `0x00080000` 起 `0x80002`；RAM `0x1000–0x7FFFF`；TBR `0x000FFC00`；SSP `0x0007F000` | `machine.py:8, 959-966` |
| d300-b | ROM `0x00040000` 起 `0x700000`；RAM `0x1000–0x3FFFF`；TBR `0x000EFC00`；SSP `0x0003F000`；另加 `0x68000000` 64KB、`0x9F800000` 256KB | `machine.py:9, 975-982, README 关键数字` |
| 复位 | S=0、I=0、ILM=0x1F、R15=SSP、PC=向量 0 | `machine.py:264-290` |

---

## 4. 在 WSL2 (Ubuntu/Debian) 里编译

### 4.1 两条命令

```bash
# 依赖（只需一次）
sudo apt update
sudo apt install -y build-essential ninja-build pkg-config git \
                    libglib2.0-dev libpixman-1-dev python3-venv

# 装入 + configure + ninja（--clone 会在 ~/qemu 不存在时浅克隆 v8.2.0）
bash tools/wsl_build.sh --clone

# 烟雾测试：跑 A 段，看是否停在第一条 48 位 ldi:32
bash tools/wsl_smoke.sh
```

`wsl_build.sh` 做的事与手工步骤一一对应，只是把检查提到前面：

| 步骤 | 脚本内行为 |
|---|---|
| 环境 | 缺 `gcc/ninja/pkg-config` 或 glib/pixman 就**只打印 apt 命令**，不自动 sudo（避免卡密码） |
| 装目标 | `python3 tools/install_into_qemu.py $QEMU_SRC`（幂等，含 `QEMU_ARCH_FR` 与 `target/Kconfig` 注册） |
| configure | `--target-list=fr-softmmu --disable-docs`；默认**保留 -Werror**，`--no-werror` 才降级 |
| 编译 | `ninja -C $QEMU_SRC/build-fr -j$(nproc) qemu-system-fr` |

> **已实测（2026-12-06）**：Debian 13 trixie / gcc 14.2.0 / ninja 1.12.1 /
> glib 2.84.4 / pixman 0.44.0 / QEMU v8.2.0，`-Werror` 全绿，
> `qemu-system-fr -M d300-a` 启动 → 装固件 → 停在第一条 48 位 `ldi:32 @0x000fc000`。

从 Windows 侧调用 `wsl.exe` 时，Git Bash 会改写以 `/` 开头的参数
（`/mnt/d/...` 会被拼成 `D:/Soft/.../PortableGit/mnt/d/...`），先关掉：

```bash
export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1
wsl -- bash /mnt/d/.../qemu-fr/tools/wsl_smoke.sh
```

脚本内部还会做一次 PATH 清理：WorkBuddy / PortableGit 的 shim 目录会随 Windows
PATH 进入 WSL，让 `pkg-config`、`git` 抢先解析到 `/mnt/*` 下的 Windows 版本。

### 4.2 手工步骤（等价）

```bash
git clone -b v8.2.0 --depth 1 https://github.com/qemu/qemu.git ~/qemu
python3 tools/install_into_qemu.py ~/qemu

cd ~/qemu
./configure --target-list=fr-softmmu --disable-docs
ninja -C build qemu-system-fr

./build/qemu-system-fr -M d300-a \
    -bios /path/to/D300-emulator-analysis/data/A3000111.bin \
    -display none -serial none -monitor none \
    -d unimp,guest_errors -D qemu-fr.log
```

> `-d` 必须同时带 `guest_errors`：未实现指令走的是 `LOG_GUEST_ERROR`，
> 只开 `unimp` 看不到 `FR: ... 尚未实现` 那一行。


`install_into_qemu.py` 只做五处插入，锚点找不到就报错，绝不盲改：

```
target/meson.build : subdir('fr')      （插在 subdir('cris') 后）
hw/meson.build     : subdir('fr')      （插在 subdir('cris') 后）
hw/Kconfig         : source fr/Kconfig （插在 source dma/Kconfig 后）
target/Kconfig     : source fr/Kconfig （插在 source cris/Kconfig 后）
include/sysemu/arch_init.h : QEMU_ARCH_FR = (1 << 24)（插在最后一个 QEMU_ARCH_x 之后）
```

`target/Kconfig` 这一处不能省：meson 会把 `CONFIG_<TARGET_ARCH>=y` 直接喂给
minikconf（meson.build:3021-3027），没有 `config FR` 就会
`undefined symbol FR` + `ERROR: meson setup failed`。同一棵树里
`target/rx/Kconfig` 就是两行 `config RX / bool`。

### 4.3 2026-12-06 首次真编译撞到的 4 个问题（都已修，且写进自检）

静态自检能挡住前 5 类语法/头文件问题，但挡不住下面这些——只有真编译、真启动才暴露：

| # | 现象 | 根因 | 修复 |
|---|---|---|---|
| 6 | `configure` 报 `undefined symbol FR` / `meson setup failed` | 缺 `target/fr/Kconfig` 与 `target/Kconfig` 里的 `source fr/Kconfig` | 新增 `target/fr/Kconfig`；安装脚本补注册 |
| 7 | `implicit declaration of cpu_get_tb_cpu_state`、`cpu_mmu_index`（`-Werror` 直接失败） | 8.2 的 `accel/tcg/cpu-exec.c:416`、`cputlb.c:1604` 直接调这两个函数，每个 target 必须在自己的 `cpu.h` 里给出 `static inline` | `cpu.h` 补两个内联（无 MMU：`cpu_mmu_index` 恒返回 0） |
| 8 | 启动即 `qdev-core.h:77:DEVICE: Object ... is not an instance of type device` | `memory_region_init_ram()` 末尾做 `DEVICE(owner)` + `vmstate_register_ram()`，要求 owner 是 DeviceState；`MachineState` 只是 Object | 改用 `memory_region_init_ram_nomigrate(mr, NULL, ...)`（本机不迁移） |
| 9 | PC 停在 `0x00000000`，`in_asm` 里第一条 TB 是 `IN: 0x00000000` | `load_image_targphys()` 只是登记 ROM blob，字节要等 `qemu_devices_reset()` 的 `rom_reset()` 才落盘；CPU 在 `fr_cpu_realize()` 里就先 reset 并读向量，此时内存全 0 | 固件用 `g_file_get_contents` + `address_space_write_rom()` 直接写进 RAM 区（阶段 1 的 ROM 本来就是可写 RAM） |

> 复位向量槽是 `TBR + 0xFFC`（= `TBR + 255*4`），不是 `+0x3FC` 之外的别处；
> 对 A 段即 `0x000FFC00 + 0xFFC = 0x000FFFFC`，读到 `0x000FC000`。

### 4.4 阶段 1 首轮 5 类编译错误的根因（静态自检已覆盖）

| # | 报错 | 根因（8.2 源码依据） | 修复位置 |
|---|---|---|---|
| 1 | `QEMU_ARCH_FR undeclared`、`TARGET_LONG_SIZE not defined`、`TARGET_PAGE_BITS undeclared` | meson 用 `TARGET_BASE_ARCH=fr` 生成 `#define QEMU_ARCH QEMU_ARCH_FR`（meson.build:3008），枚举必须先存在；`cpu.h` 原先没有先包含 `exec/cpu-defs.h`，而 `TARGET_LONG_SIZE` 由它引入的 `exec/target_long.h` 定义，`cpu-all.h` 直接拿来用（cpu-all.h:41、167） | `arch_init.h` 补枚举（安装脚本自动插）；`cpu.h` 改为 cpu-param.h → cpu-defs.h → 结构体 → cpu-all.h |
| 2 | `fr_tcg_ops has initializer but incomplete type`、`static declaration follows non-static`、`fr_cpu_props undeclared` | `struct TCGCPUOps` 定义在 `hw/core/tcg-cpu-ops.h`（只有前向声明在 hw/core/cpu.h:93）；`fr_restore_state_to_opc` 在 cpu.h 已非 static 声明、cpu.c 又写 static；属性表被删了但 `device_class_set_props()` 还在用 | cpu.c 补三个 include、恢复 `fr_cpu_props[]`、删掉 static 定义（实体移到 translate.c） |
| 3 | `implicit declaration of gen_helper_fr_illegal`、`helper-info.c.inc:86 #include expects FILENAME` | `helper.h` 加了 `#ifndef` 又反向包含 `exec/helper-proto.h`：第二次（helper-gen）和第三次（helper-info）展开被 guard 跳过，且内层 helper-proto.h 的 `#undef HELPER_H` 把外层宏抹掉 | `helper.h` 改成纯 `DEF_HELPER_*` 列表；translate.c 保持 proto → gen → `#define HELPER_H` → info → `#undef` |
| 4 | `no previous prototype for decode_insn16/32/48/48_load` | decodetree 默认 `decode_scope = 'static '` 只有在 `--static-decode` 时才把函数名赋进去，用 `--decode` 反而生成**非 static** 函数（decodetree.py:1518-1531） | meson 三个 `extra_args` 全改 `--static-decode=` |
| 5 | `implicit declaration of tcg_gen_insn_start`、`gen_intermediate_code no previous prototype` | 8.2 起 `vaddr` 是 **uint64_t**（cpu-common.h:21），而 `gen_intermediate_code` 原型用 `target_ulong`（translator.h:36）；写成 `vaddr pc` 就是类型冲突，GCC 会连带报"没有原型" | translate.c 改成 `target_ulong pc`；`tcg_gen_insn_start(dcbase->pc_next)` 直接吃 target_ulong，不再 container_of，避免 unused-variable |

> 另外：`gen_intermediate_code` 的原型已在 `exec/translator.h`，**不要**在 cpu.h 再声明一遍——QEMU 默认开 `-Wredundant-decls` + `-Werror`，重复声明同样会失败。


### 阶段 1 的预期输出（重要）

A 段复位入口是 `0x000FC000`，第一条指令是 **`ldi:32 R15,0x0004616C`**（48 位）。
阶段 1 的 `trans_*` 全是占位，所以运行会停在：

```
FR: ldi:32（48 位）尚未实现 @0x000fc000
```

这条信息同时证明：**取指 → 长度表 → 48 位解码窗口 → trans 派发** 四段链路都是通的。
`-M d300-b` 同理（入口 `0x00040000`）。阶段 2 把 168 个 `trans_*` 换成真实语义后，
A 段应跑满 **43,446 步** 停在 `0x000FE50C`（`frbox` 的断点口径），与 Python 版对齐。

---

## 5. 阶段 1 的已知边界（都是显式选择，不是遗漏）

1. **`trans_*` 全是占位**：语义、延迟槽状态机、CCR、EIT 精确跳转属阶段 2。
   `fr_cpu_do_interrupt` 已按 `fr_emu.eit` 写好压栈顺序，但中断级别（ICR）留给阶段 3 的 ICU。
2. **ROM 区建成可写 RAM**：装固件直接 `address_space_write_rom()` 写入，CPU 复位
   立刻就能在 `TBR+0xFFC` 读到向量。阶段 3 换成
   `memory_region_init_rom` + `rom_add_file_fixed`（那时要自己保证 rom_reset
   先于 CPU 复位），并补直接页寄存器、`0x44` 软中断、
   优先级编码器、`INT 0x2B` 周期时钟、串口与 TCP 虚拟镜头。
3. **没有外设**：`0x00000000–0x00000FFF` 现在是普通 RAM（读 0、写保留），
   与 `fr_emu.Mem` 的"未建模外设读 0、写丢弃"在阶段 1 等价。
4. **48 位指令走 64 位窗口**：`decode_insn48_load_bytes()` 只读 6 字节，不会跨读下一页。

---

## 6. 自检

```bash
python3 tools/check_phase1.py --qemu ~/qemu
```

不需要 QEMU 源码树也能跑前 1、5、6 步；给了 `--qemu`（或 `$QEMU_DECODETREE`）才会
额外执行 decodetree 编译、`trans_*` 原型对齐、static 解码器三项。找不到就打印 SKIP，
不会假装通过。

它会重跑生成器、验证 65,536 字，并检查本轮 5 类编译错误的护栏（static 解码器、
48 位 `_load` 接线、`cpu.h` 包含顺序、`helper.h` 必须无 guard、`HELPER_H` 展开顺序、
`tcg-cpu-ops.h`、属性表、`target_ulong pc`）。
当前结果：`阶段 1 静态自检通过。`

---

## 7. 运行时契约：QEMU 唯一（2026-12-06 起）

### 7.1 决定

| | 之前 | 现在 |
|---|---|---|
| 运行时 | frbox（Python）为主，QEMU 移植并行 | **只有 `qemu-system-fr`** |
| frbox 的用途 | 模拟器 | **只做 oracle**：产快照、出题、对照 |
| 「跑通」的定义 | frbox 能跑到某个 PC | QEMU 跑到同一个 PC，且**逐字段相同** |

### 7.2 验收基准（实测，`tools/parity_baseline.py` 采集）

两台机器各自跑到固定断点，记录步数 / PC / R0–R15 / PS 每一位 / TBR·RP·SSP·USP·MDH·MDL：

| 机器 | 目标 PC | 步数 | 动态助记符 | 快照 |
|---|---|---|---|---|
| d300-a | `0x000FE50C`（空闲任务） | **43,445** | 45 | `tests/golden/d300-a.000fe50c.json` |
| d300-b | `0x000407D8`（复位链尽头） | **191,519** | 55 | `tests/golden/d300-b.000407d8.json` |

两段并集 **59 个助记符**，就是阶段 2 的 P2.1 必须覆盖的语义集合；
只差 4 / 14 个（A 独有：`bandh, blt:d, bnc, extub`；B 独有：`beorl, bgt:d, btstl,
enter, extsh, int, leave, lsr2, nop, orb, orh, reti, stm0, stm1`）。

比对方式：

```bash
python3 tools/parity_baseline.py                  # frbox → tests/golden/*.json
python3 tools/parity_diff.py tests/golden/d300-a.000fe50c.json <qemu 导出的快照>
```

`parity_diff.py` 逐字段比对 35 个值（`r0..r15` + `pc` + `steps` + PS 的 10 位 +
6 个专用寄存器），缺字段直接算失败，不做「读不到就算过」。退出码 0 才算 QEMU 赢。

### 7.3 语义底座

`target/fr/fr_ops.h` 把 fr_emu 的三个不变量做成 C 原语，后续每条 `trans_*` 只调用它们：

| 原语 | 对应 fr_emu | 说明 |
|---|---|---|
| `fr_add` / `fr_sub` | `_add` / `_sub`（322-335） | C 是**借位**；`_sub` 用 `a + (b^M32) + (1-bin)`，照抄不改 |
| `fr_set_zn` / `fr_set_c` / `fr_set_v` | `_set_zn` 等 | 只动指定位，其余保留 |
| `fr_get_dr` / `fr_set_dr` | `_dr` / `_set_dr`（402-414） | dr2/dr3 即 SSP/USP，绑当前 S 位 |
| `fr_eit` / `fr_reti` | `eit` / `reti`（306-333） | PS 先、PC 后；一律切系统栈；`level<0` 不改 ILM |

`fr_cpu_do_interrupt` 已改为调用 `fr_eit`，入栈口径与 fr_emu 的 IRQ 路径一致
（TB 边界把 `env->pc` 当返回地址，不再 `+2`）。

### 7.4 验收台：QEMU 侧快照导出（2026-12-06 已打通）

黄金数据一直是 frbox 出的题，但 QEMU 侧原先**没法导出同一份 JSON**，所以"语义写完了也验收不了"。
现在这个问题解决了，只用两个 CPU property，没改 QEMU 核心：

```
-global fr-cpu.dump-at=0x000fe50c      快照停机 PC（0 = 关闭）
-global fr-cpu.dump-file=/path/out.json 快照输出路径
```

实现分散在四处，都在 `target/fr/` 里：

| 位置 | 作用 |
|---|---|
| `cpu.h` | `insn_count`（放在复位清零区，每次 reset 归零）+ `dump_at` / `dump_file`（放在 `end_reset_fields` 之后，避免被复位清掉） |
| `cpu.c` | 两个 property：`dump-at` / `dump-file` |
| `translate.c` | 翻译到 `pc == dump_at` 那条指令时插入 `gen_helper_fr_dump()`；`insn_count` 每条指令自增一次 |
| `helper.c` | `HELPER(fr_dump)` 按 `parity_baseline.py` 的 schema 写 JSON 后 `exit(0)` |

两个容易踩的实现细节：

1. **探针必须插在 `insn_count` 自增之前**，否则 `steps` 会把目标那条指令算进去，
   与 frbox 的 `Machine.run(stop_pcs=...)` 差 1。
2. **探针那条 TB 必须推进 `pc_next`**。`translate-all.c:280` 有
   `assert(tb->size != 0)`，直接 `return` 会 abort —— 所以探针分支里仍写
   `ctx->base.pc_next = pc + len`（helper 是 noreturn，这个值不会被用到）。

一条命令跑完两段并比对：

```bash
bash tools/parity_run.sh              # A + B
TIMEOUT=8 bash tools/parity_run.sh d300-a
```

它按黄金快照里的 `stop_pc` 设 `dump-at`，跑完自动 `parity_diff.py`，退出码 0 = 35/35 全等。

**已验证的锚点**：用 `-global fr-cpu.dump-at=0xfc000` 在复位入口导出快照，
与 frbox 在同一 PC 的快照逐字段比 → **35/35 字段一致，差异 0**
（`pc=0x000FC000, steps=0, r15=0x0007F000, ssp=0x0007F000, tbr=0x000FFC00, ILM=31`）。
这证明导出器本身是可信的，剩下的差异只可能来自语义。

### 7.5 P2.1 的边界

- **做**：执行机制（延迟槽、CCR、换栈、EIT）+ 上述 59 条助记符。
- **不做**：另外 109 条编码仍走 `fr_trans_unimplemented`，遇到就 `LOG_GUEST_ERROR` + 停机。
- **判据**：两台机器跑满上表步数、命中目标 PC、`parity_diff.py` 差异为 0。
- **当前状态**：A 段停在 `0x000FC000` 的 `ldi:32`、B 段停在 `0x00040000`，
  `parity_run.sh` 会把这个位置直接打印出来（`[MISS] … 最后 3 条 FR: 日志`）。


---

## 8. 阶段 2 进展（2026-12-06）

### 8.1 已落地

- **168/168 条编码全部有手写语义**：`target/fr/insns-impl.c`（约 1100 行），
  名单在 `target/fr/implemented.txt`；生成器按名单跳过占位，
  `insns-stubs.h` 现在是空的（`fr_trans_unimplemented` 仍保留作降级路径）。
- **延迟槽**：`:d` 分支在 `translate.c` 里写成“目标入 `delay_tgt`、
  下一条指令翻译完再 `movcond` 收尾”，结构上保证延迟槽一定执行；
  条件分支同样走 `movcond`，不需要拆 TB。
- **时钟/PLL 设备**：`hw/fr/nikon_d300.c` 里的 `d300_clk_*`，
  按 frbox `dev_clk.py` 的口径（写 0x482 位3 启动 → 8 个 tick 后置位7，
  tick 每 256 条指令一次）建模，否则 A 段会永远停在 `0x8007C` 的 `btsth` 自旋。
- **调试/验收工装**：`dump-at`（按 PC）、`dump-at-step`（按步数）、
  `trace-insn`（逐指令 pc 轨迹），以及 `parity_run.sh` / `parity_pcs.py` /
  `parity_steps.py` / `parity_stepcmp.sh` / `parity_bisect_pcs.sh`。

### 8.2 验收结果：A/B 两段全部对齐（2026-12-06）

```
$ bash tools/parity_run.sh
== d300-a ==   steps = 43445    35/35 字段一致，差异 0
== d300-b ==   steps = 191519   35/35 字段一致，差异 0
全部用例 35/35 一致。
```

即阶段 2 的判据已经满足：两台机器跑满黄金步数、命中目标 PC、`parity_diff.py`
的 35 个字段逐位相同。中间修掉的两个根因，都是"只有真跑才看得见"的类型：

#### 根因 1：MMIO 指令让 `insn_count` 多计一次

QEMU 的 softmmu 快路径遇到 MMIO 或 TLB 缺失时，会**先退出 TB、再由主循环从
同一条指令重新进来**（第一次只是探路，设备回调还没发生）。逐指令 trace 里
表现为同一条 `stb`/`btsth` 连续两条记录，而纯 RAM 访问不会。

原来的计数放在指令**前面**，于是每条 MMIO 指令多记 1 次，A 段正好多 597 步；
时钟设备又是拿 `insn_count` 反推 tick 的，于是 PLL 就绪时刻漂移、自旋圈数变化，
`ps/rp/ssp` 全部跟着错。

修法：把 `insn_count` 自增和 trace 挪到指令**执行完**之后。副作用是
"执行第 k 条时 `insn_count == k-1`"，与 frbox 的 `step_count`（`c.step()` 之后
才自增）完全同口径 —— 时钟设备里的 `(insn_count - 1) / 256` 也就可以直接写成
`insn_count / 256`。

#### 根因 2：延迟槽状态存在 `DisasContext` 里，TB 中途退出就丢

`ret:d` 在 `0x0804F6`、延迟槽在 `0x0804F8`。原来的实现把"欠一次跳转"记在
`DisasContext.delay_tgt` 上，指望延迟槽和分支在同一个 TB 里。但 `0x0804F8`
是首次访问某地址的 `stb`，会触发 TLB 缺失 → TB 中途退出 → 从该指令重放，
`DisasContext` 已经换了新的，欠账丢失 → 落到 fall-through。

修法：把延迟槽状态搬进 `CPUArchState`：

| 字段 | 含义 |
|---|---|
| `pending_pc` | 延迟槽执行完后要跳的目标 |
| `pending_valid` | 0/1；条件分支不成立时写 0，等价于"不跳" |

`:d` 分支只做三件事：写 `pending_pc` / 写 `pending_valid` / **结束自己的 TB**
（`DISAS_TB_EXIT`）。于是延迟槽必然是某个 TB 的**首条指令**，执行完再"还账"：
条件为真就 `cpu_pc = pending_pc` 并退出到主循环，否则继续往下走。

代价是每条 `:d` 分支多一次 TB 边界，换来的是**与 TB 是否被中途打断无关**的
正确性 —— 这正是原来那 597 步和 `ret:d` 丢跳转的来源。

复现与定位工具（都在 `tools/`）：

```bash
bash tools/parity_run.sh                 # 两段一起验收
bash tools/parity_stepcmp.sh 60 600 2000 # 按步数逐点比，定位第一处分歧
```

用到的调试开关：`-global fr-cpu.dump-at-step=N`（按已执行指令数停机）、
`-global fr-cpu.trace-insn=N -global fr-cpu.trace-file=...`（逐指令 `step pc` 轨迹）。

### 8.3 阶段 3 起步：ROM 只读 + 多点回归闸门（2026-12-06）

**ROM 改成只读。** `hw/fr/nikon_d300.c` 新增 `d300_map_rom()`，用
`memory_region_init_rom()` 建区，固件对 ROM 的写入会落到 unassigned
（`-d guest_errors` 能看到），不再像阶段 1 那样是可写 RAM。

灌固件的代码没动：`address_space_write_rom()` 与 `rom_reset()` 走的是同一条
内部实现（对 `is_ram` 的区域直接 `memcpy` 到 `ram_ptr`），所以既能写进只读
ROM，又保持"装固件 → 读向量 → 取指"的确定顺序（`rom_add_file_fixed` 要等
`qemu_devices_reset()`，晚于 `fr_cpu_realize` 里的第一次复位）。

改之前先用 Oracle 查了边界：A/B 两段跑到验收断点都是 **0 次写 ROM**
（`frbox` 的 `bus.writes_to_rom`），所以这条约束不改变既有结果 ——
实测两段仍是 35/35。

**多点回归闸门。** 终点快照只能证明"最后一步对"，中间走了哪条路没有约束；
阶段 3 一改外设，路径变了终点也可能碰巧对上。所以新增：

| 工具 | 作用 |
|---|---|
| `tools/parity_checkpoints.py` | 用 Oracle 在 13 个 (机器, 步数) 点上生成快照 → `tests/golden/checkpoints/` |
| `tools/parity_checkpoints.sh` | 对每个点跑 `dump-at-step=N` 并逐字段比 |

当前覆盖：

```
d300-a  100 / 1000 / 5000 / 20000 / 43445 / 300000
d300-b  100 / 1000 / 10000 / 50000 / 100000 / 191519 / 300000
```

最后两个 300000 落在固件的 **idle 自旋**里：A 段 `0x000FE510`、B 段 `0x000407DC`，
都是 `bra` 到自己的单指令循环（`rel9 = -1`）。也就是说固件跑到验收断点后
就停在那儿等外部事件，**现有 golden 已经覆盖到它能走到的尽头**。
阶段 3 想验证外设/中断，只能靠注入事件让它走出 idle，不能靠"再多跑几步"。

结果：

```
$ bash tools/parity_checkpoints.sh
多点检查通过：13/13 个检查点 35/35 一致。
```

分工：`parity_run.sh` 管两个终点（含 `stop_pc`，判"是否真的到了"），
`parity_checkpoints.sh` 管沿途（判"是不是一路都对"）。外设改动前后各跑一次，
路径一旦偏移就会在某个中间点先暴露。

---

## 9. 屏显：现在能"出画面"到什么程度（2026-12-06）

![d300-ui 重建画面](docs/ui-reconstruction.png)

上图是 `qemu-system-fr -M d300-b` 在 QEMU 窗口里真正画出来的 640×480 画面。
**它是结构化重建，不是固件渲染的像素** —— 这个区别必须先说清楚。

### 9.1 为什么不是真像素（三条证据，可复核）

1. **固件里没有帧缓冲。** d300-b 的 7MB 里没有按 640×480 组织的连续区域。
2. **固件里没有字库。** 界面文字在 ROM 文案池（`0x3A7FC0` 起）里是字节串
   （`PLAYBACK MENU` / `Delete` / `Slide show` …），把它们变成点阵是外部显示
   控制器（EXPEED）的事。
3. **"绘制"只是改状态 + 发标志。** 描述符表 `0x1BC020`（70 条 × 16B）里的
   绘制函数实测只写几个字节 + `set_flg(3, 0x400)`，没有一条写像素；
   其中 `0x12E752` 就是一条裸 `ret`（空实现）。

真像素走 B↔EXPEED 位串行总线（`0x70000002` / `0x7000000A`）。整场 20 万步
运行里，那条总线的命令数是 **0**。

### 9.2 现在做的事情

`hw/fr/d300_ui.c`（设备名 `d300-ui`，只挂在 `d300-b` 上）：

| 步骤 | 数据来源 | 性质 |
|---|---|---|
| 描述符表 70 条统计（条数 / 非空 / 文本字节） | ROM `0x1BC020` | **固件数据** |
| 菜单名与词条清单 | ROM 文案池 `0x3A7FC0–0x3AD000` | **固件数据** |
| 点阵、坐标、配色、高亮 | `hw/fr/font7x12.h` + 本文件 | 重建侧补的 |

词条切分规则与 oracle（`emu/frbox/bdisp.py` 的 `split_items`）**逐字一致**：
大写字母前面跟着小写字母、右括号或数字，就认为新词条开始。两边同规则，
比对才有意义。

```bash
bash tools/parity_ui.sh                      # 跑 QEMU + 比文本
bash tools/parity_ui.sh                      # → 见下方输出
```

```
== 屏显文本一致性（PLAYBACK MENU）==
  OK   描述符条数      70
  OK   非空条目       65
  OK   文本字节       1644
  OK   词条 17 条逐条相同
```

即：**屏上该出现哪几行字，QEMU 与 Oracle 完全一致**。像素无法逐点对齐
（字体是我们补的，比的是我们的字体而不是固件），所以验收只卡文本。

### 9.2b 画面里每个元素从哪来

对照 D300 说明书「相机菜单」那页（左侧选项卡竖列 + 右侧选项列表 +
右下角 MENU/?），逐块标注来源：

| 元素 | 来源 | 说明 |
|---|---|---|
| 左侧 5 个选项卡 | 固件文案池的五段菜单名 | 图标是**合成方框**，实机是 EXPEED 画点阵 |
| 选项卡名字（PLAY/SHOOT/SETUP/CUSTOM/MY） | 固件 `* MENU` 字符串截断 | 截断只为塞进 68px 列宽 |
| 选项文本、条目数 | 固件 ROM 描述符表 + 文案池 | 与 Oracle 逐条 diff 通过 |
| 选中行反白 | 实机口径（浅底深字 + 边框） | 位置固定在第 0 行（尚无输入事件） |
| 右侧滚动条 | 条目数与可见行数算出 | 实机是「当前菜单位置」滑动块 |
| 右下 MENU / ? 角标 | 实机固定角标 | 合成，仅示意 |
| 底部两行小字 | 本设备 | 声明哪些是补的 |

多语言说明：说明书那页是中文界面（`个人设定菜单`），而本固件文案池里是英文
（`PLAYBACK MENU` / `Delete` / `Reset custom settings`）—— 语言是 SETUP MENU
里的 `Language` 项，运行时切换；现在只解析英文那一段。

```bash
# 换个菜单看（页面上的 CUSTOM 选项卡）
-global "d300-ui.menu=CUSTOM SETTING MENU"
```

### 9.3 三个只有真跑才暴露的坑

1. **大端序**：`address_space_read()` 给的是客户机字节序，直接读进 `uint32_t`
   数组会得到字节颠倒的值（文本长度 108 变成 `0x6C000000`，合计 1644 变
   `1811939328`）。必须 `ldl_be_p()`。
2. **`pstrcpy` 会读到残字**：词条缓冲区是复用的，`pstrcpy` 一直读到 NUL 为止，
   上一条更长的词条会在尾部留下残留 —— `Rotate tall` 被写成 `Rotate talllder`。
   按长度 `memcpy` 再补 0。
3. **`-global` 与机器赋值冲突**：`-global` 在设备创建时应用，机器随后再
   `qdev_prop_set_*` 会把它盖掉。所以 `dump-file` 只声明默认值、机器不显式设置。

三条都写进了 `check_phase1.py` 的护栏。

### 9.4 距离"真实画面"还差什么

| 层级 | 内容 | 状态 |
|---|---|---|
| L1 结构化重建 | 文案 + 描述符统计（本节） | **已完成**，文本 17/17 对齐 |
| L2 运行时界面 | 固件走出 idle 后高亮/翻页随状态变化 | 需要阶段 3 的中断注入 + 键盘/拨盘事件 |
| L3 真实像素 | EXPEED 位串行协议解码 → 真帧缓冲 | 未开始；需要协议逆向，无法给时间表 |

> **2026-12-14 修订（实测，见 `docs/display-controller.md`）**：这条路线里的
> "→ 真帧缓冲"这一步**不存在**，不要去找。
>
> * 把整块 SDRAM（2.5MB，字节级旧值/新值）挂上监视器跑 1000 万步：**350,421 笔写 / 205 页**，
>   但最终**只有 57,765 个非零字节**；没有 640 字节行缓冲，也没有 307,200 字节的帧区；
>   低端 RAM、`0x68000000` 内核区、`0x9F550000` 节点区、`0x9F800000` 任务栈区同样没有。
> * 显示控制器 `0x40040000` 的初始化**能完整跑到**（270 笔 / 266 个地址，几何 640×480、
>   640×320、720×480、480×640 四组），但**没有任何一笔写 RAM 指针**；
>   DMA 块 `0x40020000` 全窗口只被写 4 个 0。
> * 通道 A 在 300 万步里只有 **79 条命令**，73 条是 `read reg=0x26` 拿回 5 字节 0；
>   用 7 种应答回灌，命令数与通道 B 帧数**完全不变** ⇒ 它只是心跳，不是就绪门。
>
> ⇒ **像素从来不存在于这颗 CPU 的地址空间里**，只能由 EXPEED（或显示控制器自带 OSD）产生。
> L3 的正确形态是：**解码"要显示什么"的下发协议，然后由模型自己承担 EXPEED 的渲染职责**。
> 这与 `d300_ui.c` 现在做的事同构（它读 desc 表渲染菜单），缺的是保真度而不是帧缓冲。

L3 的入口后来**查清并修正**了：固件里有两条位串行通路，不是一条。

* `0x50000000` + `0x105`/`0x106`：**帧格式已实测确证**（见下）；
* `0x70000000` + `0x0D`（数据/时钟）、`0x0A`（片选，带影子 `0x9F58C730/34`）：
  只发不收，调用点前在写 `0x8000/0x800E/0x4100` 这类常量，形态像**面板初始化**。

**A 通路的帧格式（实测，不是推断）：**

| 项 | 值 |
|---|---|
| 片选 | `+0x06` bit2，**上升沿**开始一次事务（事务期间不保持高） |
| 时钟 | `+0x05` bit5 |
| 数据出 / 入 | `+0x05` bit3 / bit1 |
| 帧结构 | **17 拍 = 1 起始位（0） + 16 数据位，MSB first** |
| 事务起点 | 写 `[0x50000014] = 0x14` |
| 接收应答 | `asr #5` + `& 0x3FF` → 有效 10 位（0…1023） |

判定靠三方对齐：调用点 `0x1262E8` 传入 `r4=0x2000`，线上逐位序列为
`0,0,0,1,0…`（b13），设备解出 **`0x2000`** —— 入参、位序、解码完全一致。
早先按 `+0x06` bit1 当时钟是错的（0 帧），按 16 拍采会把起始位当 b15、
`0x2000` 被解成 `0x1000`（差一位）。

完整证据链与踩坑记录见 [`docs/expeed-link.md`](docs/expeed-link.md) §10。

### 9.5 完整显示输出（2026-12-07）

上一版只能画"第一屏"：24 条的菜单只显示前 12 条，选中第 13 条以后高亮就
看不见了。这一轮把它补成完整可用：

| 项 | 之前 | 现在 |
|---|---|---|
| 标题栏 | 无 | 菜单名（固件字符串）+ 右侧 `n/N` 位置 |
| 滚动 | **没有**，`i < visible` 硬截断 | 首行由 `sel` 反推，高亮永远在可见区内 |
| 滚动条 | 滑块跟 `sel` 走（一屏内移动也动） | 滑块跟**首行**走，两端箭头指示还能不能翻 |
| 翻页 | 只有上下 | 加 `PgUp/PgDn/Home/End` |
| 浮层 | 直接盖在列表上，文字从边缘漏出 | 先 `dim_rect` 把背景压到 1/3，再画浮层 |

**滚动规则**（`d300_ui_render` 里三条，缺一条都会出现"高亮跑出屏幕"）：

```
if (sel < first)                  first = sel;                  // 往上越界
if (sel >= first + visible)       first = sel - visible + 1;    // 往下越界
if (first > n_items - visible)    first = n_items - visible;    // 尾部不留白
```

#### 只有真跑才暴露的坑：字体是**底对齐**的

12 行字形里只有第 **4–11** 行有墨（`font7x12.h` 里 `'M'` 的位图前四行全 0）。
按"格子高度"居中会让文字整体偏下 8px，最后一行正好压在行带底部的分隔线上，
看上去像被裁掉。改成按墨水高度居中后，高亮条内上/下余量各 6px：

```
#define FONT_INK_TOP   4
#define FONT_INK_ROWS  (FR_FONT_H - FONT_INK_TOP)
ty = y + (ROW_H - FONT_INK_ROWS * 2) / 2 - FONT_INK_TOP * 2;
```

#### 画面闸门：`tools/ui_shots.sh`

文本一致性（`parity_ui.sh`）只能证明"该有哪几行字"，证明不了"画布真画上了"
—— 渲染函数静默失效时，文本 dump 依然全对。所以另加一道像素级断言：

```
OK   play0    640x480  颜色 7      非主色 24.7%
OK   my20     640x480  颜色 7      非主色 25.1%
OK   mypop    640x480  颜色 14     非主色 57.3%
OK   setup0   640x480  颜色 7      非主色 25.9%
```

判据是尺寸 640x480、颜色数 ≥ 4、非主色像素 ≥ 3%。产物落在
`results/ui/*.ppm`（可直接用看图工具打开）。

**仍然不是真像素**：L3 没变，字体/配色/坐标还是重建侧补的。这一轮补的是
"重建层的显示完整性"，不是"还原相机画面"。

四个状态的实际画面（`tools/ui_shots.sh` 产出，PNG 存 `docs/`）：

| 状态 | 画面 | 看什么 |
|---|---|---|
| PLAYBACK 第 1 行 | ![playback](docs/ui-playback.png) | 标题栏 + `1/17`、滚动条在顶 |
| MY MENU 第 21 行 | ![scrolled](docs/ui-scrolled.png) | 列表已滚到第 10–21 条，高亮在末尾仍完整可见 |
| 浮层打开 | ![popup](docs/ui-popup.png) | 背景压到 1/3，浮层成为焦点 |
| SETUP 第 1 行 | ![setup](docs/ui-setup.png) | 页签跟随菜单切换 |

### 9.6 画面"看得见"：这版 QEMU 没有 gtk/sdl，但有 VNC（2026-12-07）

上面那些图都是 `-display none` 下导出文件得到的。要**真的开窗口**，先查后端：

```bash
$ qemu-system-fr -display help
Available display backend types:
none
dbus
```

**没有 gtk、也没有 sdl** —— 所以 `qemu-system-fr` 默认根本开不出窗口。
这是"显示输出不完整"的真实原因之一，不是渲染的问题。

但 `CONFIG_VNC=y` 是编进去的。VNC **不是 `-display` 的后端**，而是独立的
`-vnc` 选项，所以 `-display help` 里看不到它 —— 很容易误判成"没有图形支持"。

验证过：`-vnc :1` 正常监听 5901，`screendump` 出来的 640x480 与
`d300-ui.dump-file` 逐像素一致。

#### 两个脚本

| 脚本 | 作用 |
|---|---|
| `tools/run-ui.sh` | 起模拟器：有 gtk/sdl 就直接开窗，否则退回 `-vnc :1` 并打印连接方法 |
| `tools/d300_view.py` | **自带极简 RFB 客户端**（3.8 握手 + None 认证 + Raw 编码）。默认起本地 HTTP + 浏览器页面（零 GUI 依赖），`--tk` 才用 Tk 窗口 |

```bash
# 终端 1（WSL）
bash tools/run-ui.sh

# 终端 2（Windows，WSL2 会把 localhost:5901 转发出来）
python qemu-fr/tools/d300_view.py                    # 默认开浏览器
python qemu-fr/tools/d300_view.py --grab shot.png    # 只抓一张，不开窗口
```

**为什么默认走浏览器而不是 Tk**：本机 Windows 的 Python（WorkBuddy 自带的
那个）**没有 tkinter**，`import tkinter` 直接 `ModuleNotFoundError`。浏览器
方案只用标准库 + Pillow，任何机器都能跑，键盘也不需要额外处理。

#### 只有真跑才暴露的坑

请求像素格式时按 `r=16 g=8 b=0` 要，再按 `"BGRX"` 解，Pillow 13 直接
`ValueError: unrecognized image mode` —— 它不认这个 raw 模式。改成请求
`r=0 g=8 b=16`（32 位值 `0x00BBGGRR` 小端存成 `R,G,B,X`），用标准的
`"RGBX"` 就对了，还顺带避免了通道顺序搞反。

> 依赖：`pip install pillow`。VNC 无认证，只适合本机/内网；要暴露到别处请
> 给 `-vnc` 加密码或用 `-vnc unix:` 走本地 socket。

### 9.7 帮助浮层与六个页签图标（2026-12-07）

这一轮把"显示输出"从**菜单列表**扩到**帮助界面**，而且帮助正文是固件自己的。

#### 固件里原来还有一张帮助表

之前只知道文案池 `0x3A7FC0`（菜单词条）。继续找字符串引用时，在它**紧前面**
发现三张指针表，全都结束于 `0x3A7FC0`：

| 地址 | 项数 | 指向 | 是什么 |
|---|---|---|---|
| `0x3A6478` | 59 | `0x3AB958…` | 帮助正文（第一组） |
| `0x3A6564` | 204 | `0x3AE067…` | 帮助正文（第二组） |
| `0x3A6894` | 1483 | `0x3A7FC0…` | 标签字符串 |

因为相邻指针之差就是上一条字符串的**精确长度**，标签边界不需要猜分隔符 ——
这一点比原来的"找下一个 ` MENU` 截窗口"可靠得多。字符串首字节是样式字节
（`0x01`/`0x02`…），正文从第二字节开始；帮助正文里还夹着按键图标标记
（`0xd8 0xd9` + `0x18`），渲染侧画不出图标，生成时去掉。

#### 为什么只链接 79 条，而不是全部 263 条

263 条帮助 vs 1483 条标签，**没有**并列的索引数组（长度不对齐，也没找到
u8/u16 帮助号表）。用"标签出现在正文里"做模糊匹配会张冠李戴，实测：

```
'Interval timer shooting' → "Store SHOOTING MENU settings..."   ← 其实是 Shooting menu bank
'Multiple exposure'       → "Take photographs at the specified interval..."  ← 其实是 Interval timer
```

所以 `tools/gen_help.py` 只接受**正文以该标签开头**（后面跟冒号或空格）的
条目：这类对应关系由文字自身保证。结果 79 条，逐条核对无错配。匹配不上的
项在界面上**如实说没有**，不编说明：

![help](docs/ui-help.png)

没有帮助时显示的是这段（不是空白，也不是假文本）：

> No help text for this item.
> The firmware ships help for 263 entries; this build links only the ones whose
> text begins with the item name. Unlinked does not mean unsupported.

#### 六个页签改成六个不同图标

之前六个页签画的是同一个方框，等于没有图标。现在按语义各画一个（**合成
图形，不是还原 EXPEED 的原图元**）：播放=三角、拍摄=相机、个人设定=滑杆、
设定=齿轮、润饰=笔、我的菜单=文件夹。

![tabs](docs/ui-tabs.png)

#### 帮助正文用 2 倍字号，放不下自动退回 1 倍

字体是 7x6 点阵撑到 12 行（`font7x12.h` 里墨只在第 6–11 行），1 倍在
640x480 上偏小。现在先按 2 倍折行（每行 31 字符、行距 24），超过 10 行
再退回 1 倍（每行 62 字符、行距 16）—— 长条目不会溢出面板。

#### 新增

* `tools/gen_help.py`：解析三张表，生成 `hw/fr/d300_help.h`（79 条）。
  `--list` 只打印匹配结果，便于复核。
* `d300-ui` 新属性 `help=true`：realize 时直接打开帮助浮层，供截图/闸门用。
* 键位：`H` 或 `F1` 开关帮助（实机是 `?` 键；PS/2 上 `?` 需要 shift，
  查看器转发 keysym 时拿不到组合键，所以绑字母键）。
* `tools/ui_shots.sh` 增加第五张状态图 `help`。

实测：`parity_ui` 6/6、`parity_run` A/B 35/35、`parity_audit` 无未映射读/
无未实现指令、`ui_shots` 5/5（help 图 12 色 / 非主色 38.5%）。

---

## 10. 中断注入：第一次让固件"被叫醒"（2026-12-06）

### 10.1 为什么先做这个

固件跑到验收断点后就进了 **idle 自旋**（A `0x000FE510`、B `0x000407DC`，
都是 `bra` 到自己）。它不是在算东西，是在等外部事件。所以：

- 想验证 ICU / 定时器 / 按键 / 界面刷新，**只能注入事件让它走出去**，
  多跑几步只是重复 idle 循环；
- 屏显想从"一张静态图"变成"能翻页、能高亮移动"，同样卡在这里。

### 10.2 怎么注入（三个 CPU property，不改 QEMU 核心）

```bash
qemu-system-fr -M d300-b -bios B3000111.bin \
  -global fr-cpu.inject-at-step=191520 \   # 执行完第 N 条后请求一次
  -global fr-cpu.inject-vec=0x3F \         # 向量号
  -global fr-cpu.inject-level=0x1E \       # 级别号（受理条件是 level < ILM）
  -global fr-cpu.dump-at-step=191620 \
  -global fr-cpu.dump-file=out.json
```

注入走的是**真实中断路径**，不是"调试器改 PC"：

```
TCG: 第 N 条执行完 → gen_helper_fr_raise_irq（只置 CPU_INTERRUPT_HARD）
主循环 → fr_cpu_exec_interrupt：查 I 位 → 查 level < ILM → fr_eit → insn_count += 1
```

`fr_cpu_exec_interrupt` 与 `fr_emu._accept_irq` 逐条对齐，包括那条反直觉的约定：
**ILM 是阈值不是"屏蔽到几级"**，`lvl >= ILM` 才挡掉（`ILM=0x1F` 受理 0..30）。

### 10.3 验收：12/12 个用例 35/35 字段一致

```bash
python tools/irq_baseline.py     # Oracle 出题（含"被挡掉"的用例）
bash tools/parity_irq.sh         # QEMU 对答
```

| 用例 | 结果 |
|---|---|
| d300-a vec=0x3F lvl=0x1E +1/+2/+5/+20/+100 | 全部 35/35 |
| d300-b vec=0x3F lvl=0x1E +1/+2/+5/+20/+100 | 全部 35/35 |
| 两段 vec=0x3F lvl=0x1F +50（**应当被 ILM 挡掉**） | 全部 35/35（两边都还在 idle） |

受理后的样子（B 段 `+1`）：`pc 0x000407DC → 0x00040D32`，
`PS 0x01F0030 → 0x01E0000`（I 清零、ILM=30、切系统栈，USP 存进 dr3），
`steps 191520 → 191521`（**进入中断本身算一步**）。

跑到 `+100` 时 A 段已经到 `0x000459C2`、ILM 降到 4 —— 调度器真的被叫醒并切了任务。

### 10.4 三个只有真跑才暴露的坑

1. **注入点会覆盖指令自己的跳转。** 最早把注入块放在"计数自增之后"，
   对 `reti` 就会先让 `fr_reti` 把 `env->pc` 改成弹栈值 `0x407DC`，
   随后注入块又写 `pc + len = 0x407DA` —— 返回地址差 2，往后 36 步才在
   一条 `ld @R1,R0` 上暴露，而且表现为 `r0` 差 2 这种极难认的形态。
   修法：注入块放到翻译函数**最末尾**，只有 `is_jmp == DISAS_NEXT`
   （顺序执行）才主动改写 `pc` 结束 TB；`reti/jmp/分支` 只置中断位。

2. **漏了一块擦除态 flash。** `0x00740000` 起 1MB 在 frbox 里是
   `extra_rom`（全 `0xFF`、只读），是镜像没提取到的标定/参数区；
   QEMU 早先没建，这里读回 `0x00`。表现：注入后第 99 条 `ldub @R0,R12`
   得到 `0x00` 而不是 `0xFF`，下游 `r1`、`ps.c`、`ps.n` 全错。
   修法：`d300_map_erased_flash()`，只读区 + `address_space_write_rom` 预填 `0xFF`。

3. **受理中断要多算一步。** frbox 的 `step()` 在受理分支里是
   `steps += 1; return`——不执行当前指令。QEMU 侧少这一步，注入后所有
   `steps` 会系统性偏 1；`fr_cpu_exec_interrupt` 里补 `env->insn_count += 1`。

三条都进了 `check_phase1.py` 的护栏（含"注入点必须在 `DISAS_NEXT` 时才写 pc"）。

### 10.5 这一层还没做到的

- **界面仍不会动**：注入只让固件走进调度器/任务代码，还没有"按键/拨盘事件"
  接到固件的输入队列，也没有把描述符表的变化读回来重绘。下一步是把
  `0x44`（请求锁存）与直接页键码接上，做 L2 的输入路径。
- **中断源还是"注入"不是"设备"**：真正的 ICU（48 个向量 + ICR 级别表）在
  frbox 侧已有十年数据（`dev_prio` / `icu`），QEMU 侧还没建；现在只能按
  指定 vec/level 单发。
- `+100` 之外的更远路径会碰到 `0x50000000` / `0x40000000` 这些外设窗口，
  目前仍是"未映射 → 读 0"，所以注入用例只截到 +100。

---

## 11. 键盘导航与五段菜单文本验收（2026-12-06）

### 11.1 文本验收扩到全部五个菜单

`tools/parity_ui.sh` 现在默认跑五段，每段都要求「描述符统计 3 项 + 词条逐条」0 差异：

```
== 菜单 1/5：PLAYBACK MENU ==        OK  词条 17 条逐条相同
== 菜单 2/5：SHOOTING MENU ==        OK  词条 23 条逐条相同
== 菜单 3/5：SETUP MENU ==           OK  词条 15 条逐条相同
== 菜单 4/5：CUSTOM SETTING MENU ==  OK  词条 24 条逐条相同
== 菜单 5/5：MY MENU ==              OK  词条 24 条逐条相同
屏显验收通过：5/5 个菜单的文本与 Oracle 完全一致。
```

扩到五段时抓到两个**只在特定菜单才暴露**的 bug：

| 菜单 | 现象 | 根因 |
|---|---|---|
| CUSTOM / MY | 第 5、9 条差出几十个字符 | 词条缓冲 `ITEM_MAX` 只有 48，而 MY MENU 的色温词条实测 **280 字符**（`Choose color temp.` 后面跟 2500 K…10000 K 整张取值表）。改成 320 |
| MY | 只有 22 条（oracle 24 条），最后一条被截成 `Sub-command di` | 窗口口径写错：我加了「下一个 ` MENU` 超过 600 字节就截断」，而 oracle 是**找到就截到那里**（MY MENU 的下一段在 3761 字节外）。去掉那个条件 |

另外 `parity_ui.py` 改成按 **latin-1** 读 QEMU 导出的 `.txt`：固件文案里有
`Espa¤`、`Info Ø` 这种 0xA0 以上的字节，oracle 侧也是 latin1 解码，用 UTF-8 读会
被替换成 `\ufffd`，两边永远差一个字符。

### 11.2 键盘导航（现在就能用）

```bash
./build/qemu-system-fr -M d300-b -bios B3000111.bin -display gtk
```

| 键 | 行为 |
|---|---|
| ↑ / ↓ | 移动反白选中行（到顶/到底停住） |
| ← / → | 切换左侧五个选项卡（同时重新解析该段文案） |
| Esc | 选中行回到第 1 行 |
| Enter | 保留位置（子菜单内容不在描述符表/文案池里，不伪造下一页） |

实现：`qemu_add_kbd_event_handler()`（PS/2 set-1 扫描码，只在按下时动作），
改的是 `d300-ui` 自己的 `sel` / `tab`，然后重绘。`-global d300-ui.sel=N`
可以直接指定初始选中行，用于截图对照（`sel=0` vs `sel=1` 的差异包围盒是
`(76, 7, 634, 315)`，即列表区与滚动条，文本区不动）。

**必须说清楚**：键盘现在操作的是**重建层的界面**，不是固件。
依据是固件在这套模型里没有任何按键寄存器 —— frbox 二十多个设备模型里
搜不到 key/btn/switch，B 段跑到 idle 后只是 `bra` 自旋，没有轮询输入的路径。
所以把键码写进任何"GPIO"都只是伪造地址，固件不会读。

### 11.3 待接线：EXPEED 串行口的 MMIO 规范（未实现，不编地址）

等逆向出真实按键寄存器/串行口地址后，按下面这组接口接线即可（**地址待定**，
本文不填猜测值；基址确定后在 `nikon_d300.c` 里 `memory_region_init_io` 挂上）：

| 偏移 | 名称 | 访问 | 位定义 |
|---|---|---|---|
| +0x00 | `DATA` | RW | 写：发送字节（进移位器）；读：最近收到的 16 位字的低 8 位 |
| +0x01 | `DATAH` | RO | 最近收到的 16 位字的高 8 位（MSB-first 拼装） |
| +0x02 | `STAT` | RO | bit0 `TXE`（发送空）、bit1 `RXNE`（收到新字）、bit2 `BSY`（移位中）、bit3 `ERR`（CS 中途撤销） |
| +0x03 | `CTRL` | RW | bit0 `EN`、bit1 `CS`、bit2 `IRQEN`（RXNE 时置中断） |
| +0x04 | `CLKCNT` | RO | 当前窗口已收到的时钟数（0..17），调试用 |

握手时序（防死锁的四条硬约束）：

1. **复位后 `TXE=1`**：固件第一次写 `DATA` 前若轮询 `TXE`，必须立刻通过，
   否则 boot 卡死在第 1 个字；
2. 写 `DATA` → `TXE=0`、`BSY=1`；16 个时钟移完后 `TXE=1`、`BSY=0`；
3. **`RXNE` 只在读 `DATA` 时清**（读 `DATAH` 不清），否则固件连续读两次
   会丢字；
4. `CS` 下降沿：若 `CLKCNT` 不是 17 的整数倍，置 `ERR` 并把 `CLKCNT` 归零，
   但**不清 `RXNE`** —— 半帧不能当成新数据，也不能把已收到的字吞掉。

帧格式（与 §10 的实测一致）：`CS↑` → 1 个起始位（不计数据）→ 16 个数据位
（MSB first）→ `CS↓`。固件侧 `0x125812` 的循环正是 `r4=0x8000; lsr #1` 走 16 圈，
所以「17 时钟一帧」是硬约束，不是约定。

接线后 `d300_ui_kbd()` 里加两行即可让界面改由固件驱动：把键码写进
`KEY_STATE` 并置 `IRQEN` 对应的中断位，然后照常 `dpy_gfx_update_full()`。

---

## 12. 位串行口实测与界面补全（2026-12-06）

### 12.1 抓包结论：整场只有 1 个 16 位字

按 `emu/probe/probe_expeed_serial.py` 在两种配置下各抓一遍：

| 配置 | `0x50000000` +05 写 | CS 写 | 上升沿 | 16 位帧 | `0x70000000` |
|---|---|---|---|---|---|
| `create("d300-b")` 跑到 200,000 步 | 3 | 3 | 1 | **0** | 8 写 / 0 窗口 |
| `create(dispatch=True)` 跑到 320,000 步 | 54 | 6 | 19 | **1** | 250 写 / 2 窗口 |

唯一那一帧：

```
ch0  CS↑ 第 292,649 步
     起始位 292,652（不计数据）
     16 个数据位 292,668 … 292,909，值 = 0001 0000 0000 0000
     → MSB-first 0x2000 / LSB-first 0x0004（LSB 解释与固件位序矛盾，仅作对照）
```

同一时间窗里 ch1、ch2 各有一次 CS 拉高，但**没有任何时钟**（空窗口）。

**因此不存在"命令流"可解**：没有清屏、设置窗口坐标、写文本 ID、切换高亮、
更新滚动条这些操作码 —— 那些状态是固件写 RAM（描述符表 `0x1BC020` 的 70 个槽位、
槽位缓冲 `0x9F58D5xx`）完成的，不是走这根线。所谓"菜单初始化"只发了 1 个字
（`0x2000`，最像"使能/开窗"这类单比特命令），没有后续载荷。

像素流同样不成立：19 个上升沿 = 1 帧 + 2 个杂散边沿，谈不上按 240/320 宽折叠。

### 12.2 QEMU 侧补上这块地址（真实缺口）

此前 `0x50000000` 在 QEMU 里**完全没建**，固件的每一笔写都落到 unassigned
（`Invalid write ... rejected`），读回恒 0；而 oracle 有 `dev_ctrl50`，读回是
"写入值 + 状态位"。`hw/fr/d300_ser50.c` 按 `dev_ctrl50.py` 逐条对齐：

| 偏移 | 行为 |
|---|---|
| `+0x00–0x0E` | 全局配置，如实回读 |
| `+0x04`（每通道） | 配置位回读，bit1/bit6 由器件驱动（默认 0） |
| `+0x05` | **回显 CLK/DATA 控制位**（固件靠 RMW 叠加，不回显就会把 DATA 冲掉）；bit6/7 默认 0 |
| `+0x06` | 片选，bit2 变化计数 |
| 位引擎 | CS↑ 后第一个上升沿 = 起始位；之后 16 个上升沿 MSB-first 拼字，收满打印 `FR-SER50` |

**握手位（TXE/RXNE）默认关闭**：oracle 的状态位恒 0，固件也不轮询它们；
一旦默认驱动 bit6/7，读回值就与 golden 不一致。需要"防忙等"时用
`d300_ser50_set_handshake(s, true)` 打开，`+05` 的 bit7 = TXE、bit6 = RXNE
（复位后 TXE=1，收满 16 位后 TXE=0/RXNE=1）。默认关 = 与 oracle 逐位一致。

实测效果：`0x5000` 段的 `Invalid write` 从几十笔降到 **0**，13 点闸门仍 13/13。

### 12.3 界面补全（对照实机）

| 区块 | 实现 |
|---|---|
| 左侧选项卡 | **6 个**，按实机顺序：PLAY / SHOOT / CUSTOM / SETUP / RETOUCH / MY；当前项反白 + 左缘强调线 |
| 条目文字 | 来自固件文案池（六段全对：17/23/24/15/24/24 条） |
| 右侧设定值栏 | 右对齐 `--`（实机"该项无值"的合法显示）。**真值不在描述符表也不在文案池里**，不编造 |
| 滚动条 | 轨道 + 滑块，位置随选中行（`(track-thumb) * sel / (n-visible)`） |
| 底部提示栏 | 分隔线 + 左下角 `?` 帮助图标 + `up/down select left/right tab OK: open ESC: back` |
| 子选项浮层 | Enter 打开，浅底黑字；内容为**固件真实字段**（槽位号 / 描述符 type / 绘制函数）+ 一行说明"子选项在 EXPEED 侧" |

截图：`docs/ui-reconstruction.png`（第 1 行）、`docs/ui-selection-row2.png`（第 2 行）、
`docs/ui-popup.png`（浮层）、`docs/ui-retouch.png`（第 5 个选项卡）。

### 12.4 键盘：能用，但驱动的仍是重建层

↑↓ 移动、←→ 切六页、Enter 开浮层、Esc 关浮层/回首行。
`-global d300-ui.sel=N`、`-global d300-ui.popup=on` 可直接摆出截图状态。

固件侧仍**没有**按键寄存器：frbox 二十多个设备模型里没有 key/btn/switch，
idle 之后只是 `bra` 自旋。要让"按键 → 固件 → 画面"闭环，还缺两件事：

1. **0x44 请求锁存**（frbox 的 `dev_dispatch`）：写 1 挂 `vec 0x3F`，固件调度器才会跑；
   QEMU 侧没建，所以任务 5 的显示初始化 `0x12E006` 在 QEMU 里根本不会执行
   —— 这也正是 QEMU 抓不到那个 16 位字的原因；
2. **按键寄存器地址与位定义**：目前无实证，`README §11.3` 只给了待接线的接口规范。

### 12.5 三条回归（退出码 0）

```
bash tools/parity_checkpoints.sh   → 13/13 检查点 35/35，exit 0
bash tools/parity_irq.sh           → 12/12 用例 35/35，exit 0
bash tools/parity_ui.sh            → 6/6 菜单文本一致，exit 0
```

---

## 13. 静态分析三件套（2026-12-09）：先问"谁调它"，再问"为什么没跑"

前 68 节里"追调用链"失败过四次（没看见 `r13`、没看见 `r14` 相对寻址、
没看见直接位移 `call`、把任务入口当成普通函数）。这版把它们做成工具，
全部**只读 ROM、不跑模拟器**，秒级出结果：

```bash
python3 tools/xref.py --callers 0x14D418 --depth 3   # 谁 call 它（顺着往上追）
python3 tools/xref.py --refs 0x9F5A31EC              # 谁引用了这个常量（35 处）
python3 tools/reach.py --to 0x14D418                 # 28 条任务入口里谁能走到
python3 tools/reach.py --to 0x14D418 --trace x.tr    # 顺带标"静态可达但没跑"
python3 tools/reach.py --to 0x19B368 --isr           # 哪条中断能到（48 个中断根）
python3 tools/reach.py --audit 0x41EDC               # 入口有没有引用（死代码判定）
python3 tools/svcsites.py                            # 服务号画像（set_flg 866 处最多）
python3 tools/svcsites.py --svc -23 --arg 24         # 谁 sta_tsk(24) → 0x1985B2
```

粒度是**函数**：边是"函数里的某条 call 提到了目标"，所以"可达"不等于
"运行时一定会走进那条分支"。这条边界在 `reach.py` 的文档串里写死了。

它给出的结论（细节见 `docs/realos-dispatch.md` §69）：

* `0x14D418` 是**显示请求提交泵**（结构判读）：清 `0x9F58C4C0` 忙标志、
  `set_flg(6,0x1E0)`、三回调 + `dly_tsk(50)` 重试；
* 静态入口两条：任务 17 的 7 跳、任务 2 的 25 跳；第三实例在 `0x1Fxxxx`（中断上下文）；
* 任务 17 那条链是"队列 > 40 才冲刷"，实测计数为 0 —— 它**本来就不该跑**；
* 能拉起显示任务的是 `sta_tsk(24)`，唯一站点 `0x1985B2`，卡在
  `wai_sem(34)` + `twai_flg(17,bit1)`（设备互斥 + 完成事件），缺的是器件。

---

## 14. 0x5C002000 门铃器件（2026-12-09）：任务 24 第一次上台

```bash
D300_DEV5C=1 ./build/qemu-system-fr -M d300-b -bios ../data/B3000111.bin \
  -global fr-cpu.tick-every=20000  -global fr-cpu.tick-after=200000 \
  -global fr-cpu.evt-every=20000   -global fr-cpu.evt-after=220000 \
  -global fr-cpu.evt2-every=20000  -global fr-cpu.evt2-after=210000 \
  -global fr-cpu.evt2-vec=0x29 -display none -serial none
```

* 窗口 `0x5C002000 + 0x1000`；`+0` 写 `0x52` = 门铃 → `fr_request_irq(vec 0x33, 级 0x12)`；
  `+0` 读回状态字（0x08）、`+1` 读状态字节（0x30）；其余是 RAM 背影。
* 依据：`isr_map.py` 的 `vec 0x33 → 0x1A4C3E`，那个 ISR 自己就 `set_flg(17,0x2)`；
  等待方 `0x1A4B88` 的 `wai_sem(34) → twai_flg(17,2)` 在同一模块。
* 默认**不建**（35/35 闸门只在默认配置下成立）。
* 新探针：`regset-on-pc / regset-reg / regset-val / regset-max`（寄存器反事实）。
  注意它们和其它探针一样**插在指令之后** —— 要改"下一条要读的寄存器"，PC 得给
  前一条（详见 `docs/realos-dispatch.md` §70.5）。
