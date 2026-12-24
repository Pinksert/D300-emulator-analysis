# 权限门 `0x9F59EE68` 追踪 + boot stub 复现

日期：2026-12-06
前置：[`results/ptp/ptp_probe_report.md`](../../results/ptp/ptp_probe_report.md)（真机 PTP 探测）
工具：`hw/fr/d300_watch.c`（新增）、`tools/parity_boot.sh`（新增）

---

## 0. 结论先说

| 问题 | 答案 |
|---|---|
| 谁写 `0x9F59EE68`？ | **只有固件自己的 BSS 清零**：`0x4036E` 起的 `memset(0x9F58C470, 0, 0x23368)`，写进去的值恒为 **0** |
| boot 期间门被置 1 吗？ | **没有**。整个 191,519 步只观察到 2 次写，都是清零 |
| 那 0x90E8 为什么在真机上 stall？ | **不是门的问题**。是传输层按 DeviceInfo 宣告的 44 条操作码做过滤，不在表里就 stall |
| 门是干什么的？ | 它是 PTP 会话上下文结构体里的一个字节；被拒时 handler 回 `0x200F AccessDenied` |
| boot stub | 已实现并验收：复位 → 桩（4 条指令）→ 固件，34/34 字段一致，步数 +4 可解释 |

**最重要的结论**：把门置 1 并不能解锁 `0x90E8`。真机对它的 stall 发生在**路由之前**
—— 命令压根没被宣告出去。要找服务模式，得找"谁改 DeviceInfo 的操作码表"，
而不是找"谁写这个字节"。

---

## 1. 前置修复：QEMU 漏了 `0x9F580000` 这块 SDRAM

`0x9F59EE68` 落在 `0x9F580000` 起 2.5MB 的 SDRAM 里。oracle 侧建了这块
（`emu/frbox/machine.py:1029` 的 `extra_ram "ram-sdram"`），**QEMU 侧一直没建**：
所有写入落 unassigned 被丢弃、读回恒 0。不补上，"谁写门"在 QEMU 里根本观察不到。

```c
/* hw/fr/nikon_d300.c */
#define D300B_SDRAM_BASE 0x9F580000
#define D300B_SDRAM_SIZE 0x00280000   /* 上界 0x9F800000 正好接 ustk */
```

补上后 `parity_run.sh` 仍然 A/B 两段 35/35，说明这是纯补齐、不改语义。

---

## 2. 静态：161 处引用，没有一处是直接写

`0x9F59EE68` 在 `B3000111.bin` 里被引用 **161 次**（A 段 0 次，所以这结构只属于 B）。
用 `emu/fr_dis.py` 逐条解码，按"`ldi:32 #0x9F59EE68, rN` 后面紧跟什么"严格判定：

| 类别 | 数量 | 说明 |
|---|---|---|
| 严格读（`ldub @rN`） | 7 | 取门字节后 `cmp #1` / `cmp #0` |
| 严格写（`st/stb @rN`） | **0** | 一条都没有 |
| 其它 | 154 | 地址装进寄存器后当参数传给函数，或当结构体基址用（`+0x3C/+0x40/+0x44/+0x62/...`） |

**0 处直接写**是关键线索：说明写入一定走"基址+偏移"或"把指针传进函数"。
继续用数据流窗口扫（跟踪 r13 索引、寄存器被重写就放弃）依然是 0。

结论：静态这条路走不通，必须动态。

---

## 3. 动态：新增字节级写入监视器

`hw/fr/d300_watch.c`。设计上刻意不碰 `translate.c`：

* 在目标地址盖一个 **4 字节 MMIO 子区域**，靠"同容器内后加入者优先"压在 SDRAM 上；
  底下 4092 字节仍是 RAM，读写路径一行没改，也没有性能开销。
* `impl.max_access_size = 1` → QEMU 把**任何宽度**的访问拆成字节回调。
  这一条同时解决两件事：端序（FR 大端 / x86 宿主小端走 MMIO 会拧）和
  日志的字节级精度。
* 日志记 `insn_count`（每条指令执行完后自增），配合
  `-global fr-cpu.trace-insn=N` 的 `step pc` 轨迹，把命中点**精确**映射回 PC。
  MMIO 回调里拿不到当前指令 PC（`env->pc` 是 TB 起点），所以走"步数 → trace 行"。

开关走环境变量，默认完全不启用：

```bash
D300_WATCH=0x9F59EE68 D300_WATCH_LEN=8 D300_WATCH_LOG=/tmp/gate.log \
D300_WATCH_READ=1 ./qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.dump-at=0x407d8 -global fr-cpu.dump-file=/tmp/o.json \
  -display none -serial none -monitor none
```

实测输出（全 191,519 步，读写都记）：

```
# d300-watch base=0x9f59ee68 len=8 (write 记录；步数=已执行指令数，写指令 = 步数+1)
W step=51212 addr=0x9f59ee6c size=1 old=00 new=00 (同值)
W step=51212 addr=0x9f59ee6d size=1 old=00 new=00 (同值)
W step=51212 addr=0x9f59ee6e size=1 old=00 new=00 (同值)
W step=51212 addr=0x9f59ee6f size=1 old=00 new=00 (同值)
W step=51215 addr=0x9f59ee68 size=1 old=00 new=00 (同值)
W step=51215 addr=0x9f59ee69 size=1 old=00 new=00 (同值)
W step=51215 addr=0x9f59ee6a size=1 old=00 new=00 (同值)
W step=51215 addr=0x9f59ee6b size=1 old=00 new=00 (同值)
```

两次都是 32 位写零，拆成 4 个字节回调。**读 0 次** —— 说明 boot 阶段连读都没读过它。

把步数映射回 PC：`step 51212 → 0x40382`，`step 51215 → 0x40382`，同一条指令。

---

## 4. 写入点是什么：固件自己的 BSS 清零

`0x40382` 在固件入口 `0x40000` 之后不远，是个三指令紧循环：

```
0004036E  ldi:8    #0x0, r0            ; 值 = 0
00040370  ldi:32   #0x23368, r1        ; 长度 144,232 字节
00040376  ldi:32   #0x9F58C470, r13    ; 基址
0004037C  cmp      #0x0, r1
0004037E  beq      *6
00040380  add2     #-4, r1
00040382  bne:d    *-4
00040384  st       r1, r0              ; [r13 + r1] = 0
```

即 `memset(0x9F58C470, 0, 0x23368)`，范围到 `0x9F5AF7D8` —— `0x9F59EE68` 正在其中。

### 4.1 顺带得到完整的启动期内存初始化表

同一段代码里还有 7 个同构循环，合起来就是这颗固件的 C 运行时启动：

| PC | 动作 | 源 | 目的 | 长度 |
|---|---|---|---|---|
| `0x4036E` | 清零（字） | — | `0x9F58C470` | `0x23368` |
| `0x40386` | 清零（字节） | — | `0x9F5AF7D8` | `0x0`（空） |
| `0x40398` | 清零（字） | — | `0x8400` | `0xA4` |
| `0x403B0` | 清零（字节） | — | `0x84A4` | `0x0`（空） |
| `0x403C2` | 拷贝（字） | `0x26F534` | `0x9F5AF7D8` | `0x11C48` |
| `0x403E6` | 拷贝（字） | `0x2819CC` | `0x84A4` | `0x20` |
| `0x4040A` | 拷贝（半字） | `0x28117C` | `0x9F58BC20` | `0x84E` |
| `0x40428` | 拷贝（半字） | `0x2819CC` | `0x6800B984` | `0x0`（空） |

这张表有两个直接用处：

1. **验证了 SDRAM 尺寸选择**：清零/拷贝的目标全部落在
   `0x9F58C470–0x9F5AF7D8`、`0x8400–0x84A4`、`0x6800B984`，
   都在已建模区域内（SDRAM 2.5MB、kern 64KB）。
2. **界定了 bootloader 的职责**：BSS 清零和 `.data` 拷贝都是**固件自己**做的，
   所以 boot 区对固件而言只需保证"SDRAM 可读写 + TBR/栈就位"。

---

## 5. 那真机为什么 stall？—— 卡在传输层，不在门

既然门恒为 0，且 161 处引用里 7 处是读，理论上 0x90E8 若被执行到，会读到 0
然后回 `0x200F`。但真机回的是 **stall**（端点停住），不是 0x200F。

固件里确实有厂商路由。顶层分发在 `0x1642D0`，按操作码高字节分流：

```
001642DC  ldi:20 #0x9000, r0
001642E0  cmp    r0, r4
001642E2  beq    *54              → 0x16431A（0x90xx 段）
...
0016431A  ldi:20 #0x90E8, r0      ; 段内再按 0x90E8 切一刀
0016431E  cmp    r0, r5
0016432C  ldi:32 #0x17D06C, r12   ; → 厂商分发
00164332  call   r12
```

`0x17D06C` 干的事：

```
0017D070  ldi:32 #0x9F59EE68, r8   ; 会话上下文
0017D076  ldi:8  #0x62, r13
0017D078  lduh   r8, r4            ; r4 = [ctx+0x62] = 请求操作码
0017D07A  ldi:32 #0x1CADB0, r5     ; 厂商表
0017D080  ldi:32 #0x16BD86, r12    ; 通用查表器
0017D086  call   r12
0017D088  cmp    #0x0, r4
0017D08C  ldi:20 #0x2005, r4       ; 查不到 → OperationNotSupported
```

也就是说：**固件里 0x90E8 的路径是完整的**（路由 → 查表 → handler → 门判断）。
真机却连 0x2005 都没回，而是 stall —— 说明命令在**到达这个分发器之前**就被拒了。

唯一与实测 100% 吻合的解释：**传输层按 `GetDeviceInfo` 宣告的 44 条操作码做过滤，
不在表里就 stall bulk 端点**。证据是 500 多个探测码的完整相关性：

| 探测结果 | 是否在 DeviceInfo 的 44 条里 |
|---|---|
| `0x1001–0x100F`、`0x1014–0x1016`、`0x101B` 应答 | 在 |
| `0x90C0–0x90CF` 应答 | 在 |
| `0x9200–0x9206`、`0x9801/02/03/05` 应答 | 在 |
| `0x1000`（PTP 1.0 保留码）stall | 不在 |
| `0x90E8–0x90F8`（16 条）stall | 不在 |
| `0x9000–0x90BF`、`0x90D0–0x90FF`、`0x9100–0x91FF` stall | 不在 |

无例外。所以：

> **服务模式的"开关"不是 `0x9F59EE68`，而是"DeviceInfo 里宣告哪些操作码"。**
> 把门置 1 也没用 —— 命令根本进不来。

这也解释了为什么 `0x1CADB0` 那张表静态存在、真机却全 stall：
表在代码里，但对应操作码**故意不宣告**。

### 5.1 后续（2026-12-07 补）：DeviceInfo 的拼装已经找齐，结论更硬

上一版这里写的是"下一步该找 DeviceInfo 的构造函数"。已经找到并验完了。

构造函数在 `0x1644F0` 附近，Operations 那一段是 `0x16BC7E`，它**依次走三张表**：

```
0016BC84  ldi:32 #0x1CA028, r8    ; 第一段：标准 19 条
0016BCDE  ldi:32 #0x1C9F78, r8    ; 第二段：厂商 21 条
0016BD12  ldi:32 #0x1C9F50, r8    ; 第三段：厂商 4 条
```

每段都是 stride 8、大端 `u16 opcode` + 大端 `u32 handler`、遇 `op==0` 结束。
**19 + 21 + 4 = 44**，与真机条数一致。

新增 `emu/probe/verify_deviceinfo.py` 做逐项复现比对，结果：

```
0x1CA028 标准   19 条：0x1001 … 0x101B
0x1C9F78 厂商   21 条：0x90C0 0x90C1 0x90C2 0x90C3 0x90C4 0x90C7 0x90C8 0x90C9
                     0x90CA 0x90CB 0x90CC 0x90CD 0x90CE 0x90CF 0x9200 … 0x9206
0x1C9F50 厂商    4 条：0x9801 0x9802 0x9803 0x9805
✔ 与真机逐条同序，完全一致

0x1CADB0（0x90E8 块）16 条
✔ 一条都没出现在真机的 44 条里 —— 这张表对本通道是死表

✔ Events 集合一致（同序）
✔ CaptureFormats 命中模式=0 的表 0x1CA15C → 真机上模式字节为 0
✔ ImageFormats  命中模式=0 的表 0x1CA14A → 真机上模式字节为 0
```

**这比上一版的结论更硬**：不是"没找到开启服务模式的办法"，而是
**这版固件的 DeviceInfo 构造函数被写死成三张表，结构上就不可能宣告
`0x90E8–0x90F8`**。所以：

* `0x1CADB0` 那 16 条对本 USB-PTP 通道是**死表**，无论怎么操作都不会被接受；
* 想让它活，只有换通道（别的物理接口/协议栈）或换固件，
  在 USB-PTP 这一侧没有"开关"可拨。

### 5.2 顺带确认：模式字节 `0x9F59EF14` 也不是服务模式开关

它（BSS，boot 清零 → 默认 0）被 7 处 `ldub` 读，全部用于两件事：

1. **剔除两条标准命令**：`0x16BC9E` 判 `mode==1` 时跳过 `0x100C`/`0x100D`；
2. **选格式表**：Capture/ImageFormats 在 A/B 两张表间二选一。

它**只会减少**宣告的条目，不会增加任何厂商码。真机的格式列表命中 B 表，
反证真机上它就是 0 —— 与 BSS 清零一致。

> 这条也很重要：`0x9F59EF14` 看起来像"模式开关"，很容易被误当成服务模式入口。
> 实测数据（格式表命中）证明它在真机上是 0，且它的语义只到"剔两条 + 选格式"。

---

## 6. boot stub：把"跳过 boot"变成显式的替身

### 6.1 为什么做

原状态：QEMU 直接把 PC 设成固件入口，TBR 一开始就是固件自己的 `0xEFC00`
—— 等于**假设** boot 已经做完了一切，但这个假设在代码里看不见、也没法验。

### 6.2 做法

`hw/fr/nikon_d300.c` 里加 16 字节桩，放在擦除态 flash 的 `0x7F0000`（TBR）处：
向量表占 `0x7F0000–0x7F03FF`，代码从 `0x7F0400` 起，复位槽 255
（`TBR+0x3FC`）指向它。

```
007F0400  9f80000efc00   ldi:32  #0xEFC00, r0     ; 固件期望的 TBR
007F0406  b300           mov     r0, TBR
007F0408  9f8000040000   ldi:32  #0x40000, r0     ; 固件入口
007F040E  9700           jmp     @r0
```

开关：`D300_BOOT_STUB=1`。默认关闭，既有行为不变。

**它明确是替身，不是逆向结果。** 价值在三处：

1. 复位链变成 `复位 → 向量 → 桩 → 固件`，可以逐条 trace 看到；
2. 将来真拿到 boot 区，放到同一位置即可替换，机器模型不用动；
3. 用 parity 证明"多走这一跳"对固件的可观测状态零影响。

### 6.3 验收（`tools/parity_boot.sh`）

```
== d300-b boot stub 验收 ==
  -- 复位链 --
     007f0400  OK
     007f0406  OK
     007f0408  OK
     007f040e  OK
     00040000  OK
  -- 34 字段（忽略 steps）--
34/34 字段一致，差异 0
  -- 步数 --
     golden=191519  stub=191523  delta=4
  boot stub 验收通过：链完整、34/34 字段一致、步数 +4 可解释。
```

`delta=4` 是**可解释的定值**（桩的 4 条指令），不是"差一点"。
其余 34 个字段（pc、r0–r15、PS 的 10 位、6 个专用寄存器）逐位相同。

---

## 7. 改动清单

| 文件 | 改动 |
|---|---|
| `qemu-fr/hw/fr/d300_watch.c` / `.h` | 新增：字节级写入监视器（MMIO 覆盖 + `max_access_size=1`） |
| `qemu-fr/hw/fr/nikon_d300.c` | 补 `0x9F580000` SDRAM；接监视器；加 boot stub 与 `D300_BOOT_STUB` |
| `qemu-fr/hw/fr/meson.build` | 注册 `d300_watch.c` |
| `qemu-fr/tools/parity_boot.sh` | 新增：boot stub 三条断言 |

回归状态（改完复跑）：`parity_run.sh` A/B 35/35、`parity_checkpoints.sh` 13/13、
`parity_irq.sh` 12/12、`parity_ui.sh` 6/6、`parity_boot.sh` 通过。

---

## 8. 复现命令

```bash
# 追门的写入点
D300_WATCH=0x9F59EE68 D300_WATCH_LEN=8 D300_WATCH_LOG=/tmp/gate.log \
D300_WATCH_READ=1 qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.dump-at=0x407d8 -global fr-cpu.dump-file=/tmp/o.json \
  -display none -serial none -monitor none

# 把命中步数映射回 PC
qemu-system-fr -M d300-b -bios data/B3000111.bin \
  -global fr-cpu.dump-at=0x407d8 -global fr-cpu.dump-file=/tmp/o.json \
  -global fr-cpu.trace-insn=51220 -global fr-cpu.trace-file=/tmp/tr.txt \
  -display none -serial none -monitor none

# boot stub 验收
bash tools/parity_boot.sh
```
