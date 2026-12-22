# `0x9F58D442` bit5 自然置位链实测：CF CIS `CISTPL_FUNCE`(0x22) → `0x843E` → 卡检测 `0x15CD3A`

日期：2026-12-22　固件：`data/B3000112.bin`（MD5 `ea018ff5c0e3dc9f9443a320eaffa115`，基址 `0x40000`）
QEMU：`/home/poohfch/qemu/build-fr/qemu-system-fr`（HEAD `9c8093b`，未重编）
范围：只读静态分析 + 受控 QEMU 实验；未修改现有源码/既有工具/文档/闸门，未 commit/push。
新增文件仅：
- `qemu-fr/tools/probe_d442_event22_chain.py`（独立探针，退出码 0/1/2）
- `results/analysis/d442_event22_chain.md`（本报告）

---

## 0. 结论摘要

1. **旧报告所称的“事件队列 `0x9F5A36DC`”不是固件事件队列。** `0x9F5A3254/58/5C..32D3` 与 `0x9F5A36DC` 是 `0x1A1C16` 每次进入时重建的 **CF 卡 Attribute Memory（CIS）tuple 遍历状态与单条 tuple 紧凑暂存区**：
   - 当前 tuple 地址来自 `u32[0x8400 + 0x50*ch + 0x04]`（由 `0x1A359C` 在开机填为 `base+0x1000`，ch0=`0x60001000`、ch1=`0x61001000`）；
   - `0x1A1D28` 按 CF 属性内存的 **偶地址步进 2** 读取 `[code, len, data0, data1, ...]`，复制 `len+2` 字节到 `0x9F5A36DC`（压缩掉奇数 pad 字节）；
   - **类型 `0x22` 是 CIS tuple code `CISTPL_FUNCE`**，不是 A-CPU/UART/EXPEED/PTP 产生的固件事务事件；其自然生产者是 **CF 卡的 CIS 属性内存数据**。
2. **修正旧报告对 tuple 0x22 判定条件的读反。** 动态实测 `[scratch+2] == 2` 且 **`(scratch[3] & 4) != 0`** 时 `0x1A1DD4` 返回 1（不是 `&4==0`）；旧报告把 `0x1DE4 bne:d` 的延迟槽 `0x1DE6 ldi r5=1` 读反。payload `02 04` → `0x843E=1`、payload `02 00` → `0x843E=0` 已做正/负对照。另发现异常路径：`data0 != 2` 时 `0x1A1DD4` 会返回调用者 `r5` 的低字节（实测 `data0=1` 时把 `0x7A` 写进 `0x843E`）。
3. **自然链路已实证打通：** 仅在 `-S` 暂停态用 gdbstub 往 CF 属性内存 `0x60001072` 起偶地址注入一条合法 `CISTPL_FUNCE(0x22)` tuple `22 02 02 04 FF 00`（模拟带该 tuple 的 CF 卡）后，固件自然执行：
   `0x14F034@0x14F066 → 0x1A1B08 → 0x1A1C16 → 0x1A1D28 → 0x1A1CC0 → 0x1A1DD4 → 0x1A1CD8` 真实写入 `u8[0x843E]=1`；
   随后自然卡检 `0x15CB52 → 0x15CD0C(0x1A36DA) → 0x15CD2C 读 0x843E → 0x15CD3A borh #2,r9` 将 `D442(0x9F58D442)` bit5 由 0→1。**同轮 PC/步数对齐证据：** `reglog@0x15CD3A steps=321952126`，`D300_WATCH` 观测 `42→62` 写入 `step=321952126`；`logw@0x15CD2C steps=321952121` 已读到 `0x01000000`（`u8[0x843E]=1`）。
   - 当前自然 CF 配置下实际执行的是 **`0x15CD3A`** 置位（`0x42→0x62`，因 bit1 已先由 `0x15DC62` 置位；后续终值 `D442=0xE0`），不是旧报告预期的 `0x15CE38`；`0x15CE28/2A/36/38/3C` 在该自然配置中 0 命中。`0x15CE38` 属于同一 `0x843E` 门控的另一分支，旧报告的单点 live-cmd 反事实不能代表当前自然卡状态路径。
4. **屏幕 266 预检已因 bit5=1 真实放行：** 同一自然 800 tick 配置（实际等到 tick 803、A: FAT32 `fs=3`）下进入屏幕 266 外壳 `0x1FB206 → 0x21C1D8 → 0x17A60E → 0x17A71A`：
   - `0x17A76E`（cond5 测试点）命中，`r0=0x9F58D442`；
   - `0x17A776`（cond6 测试点）命中，说明 cond5 已通过并继续求值 cond6；
   - `0x17A772`（cond5 失败分支）0 命中；
   - `0x17A61E`（预检返回后）命中且 **`r4=1`**；
   - 无 tuple 对照：`D442=0xC0`、`0x843E=0`、`0x17A61E r4=0`。
   - `0x17A71A` 返回 1 后 `0x17A60E` 继续执行；空 FAT32 镜像无 `B300????.BIN`，2.5 s 限时观察窗内 `0x17B52E` 0 命中、`new_cmds=1, new_writes=0`，探针立即中断/终止，未做刷写。
5. 探针 `probe_d442_event22_chain.py` 实跑结果：**PASS=28 FAIL=0**，退出码 0，无残留 `qemu-system-fr`，临时目录已清理。

---

## 1. 静态/动态结构与调用链

### 1.1 `0x8400` 通道描述符与 CIS 遍历状态（不是事件队列）

`0x1A359C`（由 `0x1A1A58` 在 `0x1A1A78` 调用，任务 2 开机装配）填 `0x8400 + 0x50*ch`：

| 偏移 | ch0 实测值 | ch1 实测值 | 用途 |
|---|---|---|---|
| `+0x00` | `0x60000000` | `0x61000000` | 通道器件基址 |
| `+0x04` | `0x60001000` | `0x61001000` | `base+0x1000`：CF Attribute Memory / CIS 起始地址 |
| `+0x08` | `0x60002000` | `0x61002000` | `base+0x2000`：ATA taskfile |
| `+0x0C` | `0x60000200` | `0x61000200` | I/O mode ATA 别名 |
| `+0x18` | `0x00000DC0` | `0x00000DE0` | FR30 片上 DMAC |
| `+0x3E` | `0x843E` | `0x848E` | FUNCE 配置结果字节（ch0 即 `u8[0x843E]`） |
| `+0x42/+0x4F` | `0` | `0` | 通道忙/状态字节（既有文档） |

`0x1A1C16` 进入时的实际遍历状态（实测 tick 800 基线自然启动后）：

| 地址 | 实测值/内容 | 说明 |
|---|---|---|
| `0x9F5A3254` | 例：`0x6000107E`（注入 tuple 后） | 当前 CIS tuple 地址游标；每轮初值 = `u32[entry+4]` |
| `0x9F5A3258` | 调用内计数 | 已遍历 tuple 计数（上限 30） |
| `0x9F5A325C..32D3` | 30×u32 临时指针表 | `0x1A1D28` 在 `0x1A1D42` 把 compact scratch 指针写入表项；`0x1A1C98` 取回 |
| `0x9F5A36DC` | 例：`FF 00 02 04 A1 01 55 08` | 单条 tuple 的 compact 暂存区：`[0]=code, [1]=len, [2..]=data`（不逐条清零，后一条只覆盖前 `len+2` 字节） |
| `0x9F5A32D8` | `0xFFFFFFFF`（初值） | `CISTPL_CONFIG(0x1A)` 解析结果写入点（`0x1A1CBC`） |

**`0x1A1D28`（取/复制一条 CIS tuple）实测反汇编行为：**

- 输入 `r4` = 当前 tuple 地址（偶地址，如 `0x60001000`）；`r7 = u8[rec+2]` 为 tuple length；
- `0x9F5A3258` 计数加 1，并在 `0x9F5A325C + 4*count` 记录 `0x9F5A36DC`；
- 循环 `0x1A1D58..0x1A1D68`：
  - `0x1A1D5A ldub r5,r1`：读 `[r5]`（偶地址处的 CIS 数据字节）；
  - `0x1A1D5E stb r0,r1`：写入 `0x9F5A36DC + offset`；
  - **关键延迟槽：** `0x1A1D68 blt:d` 的延迟槽是 `0x1A1D6A add #2,r5`，所以每次迭代源地址 `r5 += 2`（CF Attribute Memory 偶地址步进）；循环 `len+2` 次；
- 返回：`ret:d` 延迟槽 `0x1A1D76 ldub r2,r4`，`r2=0x9F5A36DC`，故**返回 tuple code 在 `r4`**；
- 同时 `0x1A1D72 st r12,r5` 把 `r5`（已前进 `2*(len+2)`）写回全局游标 `[0x9F5A3254]`。

实测例（注入 `22 02 02 04 FF 00`，tick 150）：

- `0x9F5A3254` 最终变为 `0x6000107E`：`0x22` tuple 起点 `0x1072`、`len=2` → 前进 `2*(2+2)=8` 到 `0x107A`；随后 `0xFF`（END，`len=0`）前进 4 到 `0x107E`；
- `0x9F5A36DC` 起始字节为 `FF 00`（END tuple 覆盖前 2 字节），后面残留上一条 `0x22` 的 `02 04` 及更早 `0x1B` tuple 的数据，验证了“按 len+2 覆盖、不逐条清零”。

### 1.2 `0x1A1C16`、tuple 0x22 消费与 `0x1A1DD4` 实际条件

`0x1A1C16`（入口先 `st r4` 保存参数，`enter #16`）：

- 通过帧偏移 `ldub #27,r8` 取通道号（实测 ch0=0），`r0=0x50*ch`，取 `entry = 0x8400+0x50*ch`；
- 清 30×4B 指针表，`[0x9F5A3258]=0`，`[0x9F5A3254]=u32[entry+4]`；
- 最多 30 轮 `call 0x1A1D28(ptr)`，返回值（tuple code）放入 `r8`：
  - `0x21`（CISTPL_FUNCID）：`0x1A1CA8` 读 `scratch+2`（tuple data0）存局部；
  - `0x1A`（CISTPL_CONFIG）：`0x1A1CB0` 调 `0x1A1D78` 解析，结果写 `u32[0x9F5A32D8]`；
  - **`0x22`（CISTPL_FUNCE）：`0x1A1CC0` 分支**：
    - `r0 = channel`（帧 #27，实测 0）；`r1=0x50`；`mul` 得 `0x50*ch`；`r12=0x8400`；`add` 得 `entry`；
    - 调用 `call:d 0x1A1DD4`，`r4 = 0x9F5A36DC`（compact tuple 指针，由 `0x1A1C98 ld r10,r4` 获得），延迟槽 `0x1A1CD2 st #-12,r0` 保存 `entry`；
    - 返回后 `0x1A1CD4 ld #-12,r0` 重载 `entry`，`0x1A1CD6 ldi r13=0x3E`，**`0x1A1CD8 stb r0,r4` 写 `u8[entry+0x3E] = r4`**；
  - `0xFF`：循环退出条件（`0x1A1CE2..CE6` 比较 `r8==0xFF` 回跳）。

**`0x1A1DD4` 实际判定（`r4` = scratch 指针，`r5` = 调用者传入的下一 tuple 指针）：**

```
1DD4  ldi  r13=2
1DD6  ldub r4,r0          ; r0 = scratch[2] = tuple data0
1DD8  cmp  #2,r0
1DDA  bne  -> 0x1DEA      ; data0!=2：跳过判定，直接 ret（r5 未初始化！）
1DDC  ldi  r13=3
1DDE  ldub r4,r0          ; r0 = scratch[3] = tuple data1
1DE0  ldi  r1=4
1DE2  and  r1,r0          ; 测试 data1 bit2
1DE4  bne:d -> 0x1DEA     ; bit2!=0 才跳；延迟槽 1DE6 ldi r5=1（无论跳不跳都执行）
1DE8  ldi  r5=0           ; bit2==0 才执行
1DEA  ret:d
1DEC  mov  r5,r4          ; 延迟槽：返回值 r4 = r5
```

- 因此 **`data0==2 && (data1 & 4)!=0` → 返回 1**；`data0==2 && (data1 & 4)==0` → 返回 0。
- 若 `data0!=2`，`1DDA` 直接跳到 `1DEA`，`1DEC` 把调用者 `r5` 当返回值；实测 `data0=1,data1=0` 时 `r5=0x6000107A`，`0x843E` 被写成 `0x7A`。这是一个固件异常路径（畸形 CIS 可能污染 `+0x3E`），正常卡不应触发。
- 旧报告写成 `[+3]&4==0` 是漏看 `1DE4` 延迟槽/条件取反；本报告以动态正负对照为准。

### 1.3 调用链与函数签名/参数寄存器（实测）

**自然路径入口：`0x14F034 → 0x1A1B08 → 0x1A1C16 → ...`**

- `0x14F034`（函数体 `0x14F034..0x14F09E`）：
  - 在 `0x14F066` 处 `ldi r12=0x1A1B08; call:d r12`；延迟槽 `0x14F06E lduh r0,r4`；调用前 `r4=0`（实测 reglog@0x14F066：`r4=0, r8=0, r9=0, r10=0x9f8176b8, r14=0x9f8176a0`），即传入 `ch0`。
  - `0x14F034` 未见 `ldi:32+call`/相对 call 直接调用点；全镜像 4 字节常量 `0x0014F034` 仅出现在 ROM `0x26F7BC`（疑似回调表指针），上游入口未完全静态解析。
- `0x1A1B08`（channel close / 事件后处理）：
  - 入口 `mov r4,r9`（`r9=r4=ch`），`0x50*ch + 0x8400` 算 `entry`；`0x1A1B26 call 0x1A36DA`；`0x1A1B44` 清 `entry+0x34`；依次调 `0x1A378E`、`0x1A363A`、`0x1A37CA`；
  - `0x1A1B64 call:d *176 → 0x1A1C16`，延迟槽 `0x1A1B66 mov r9,r4`（`r4=r9=ch`）；
  - 实测 reglog@0x1A1B64：`r8=0x84A2, r9=0, r10=0x8400, r4=0x60000000, steps=319361152`；进入 `0x1A1C16` 实测：`r4=0（ch0）, r5=0x8400, r8=0x84A2, r10=0x8400, r14=0x9f817688`。
  - 静态调用者：`0x14F066`（上文，自然命中 1 次）与 `0x1A4546`（位于 `0x1A4516`，本自然 CF 运行 0 命中）。
- `0x1A1C16` 入口参数 `r4 = 通道号`；`0x1A1CC0` 时实测 `r8=0x22, r4=0x9F5A36DC, r5=0x6000107A, r12=0x9F5A3254`；`0x1A1DD4` 入口实测 `r4=0x9F5A36DC, r5=0x6000107A, r8=0x22, r13=2`；`0x1A1CD8` 实测 `r0=0x8400, r4=1, r5=1, r8=0x22, r13=0x3E`（`r4` 为 `0x1A1DD4` 返回值，经 `mov r5,r4` 传出）。

**`0x15CB52` 卡检测路径（`0x843E=1` 时实际分支）：**

- `0x15CB52` 早期经 `0x1A36DA` 门控后，在 `0x15CC1E` 等调用事件等待/处理；`0x15CD0C` 再次 `call 0x1A36DA`（参数 `r4=0` 由延迟槽 `0x15CD14 ldi r4=0` 设置）。本自然配置有卡就绪（`D300_CF_STATUS=0x2C`，bits[3:2]=3），`0x1A36DA` 返回 1：
  - `0x15CD16 cmp #0,r4`；`0x15CD18 bne → 0x15CD24`，跳过 `0x15CD1A ldi r8,0x2710`；
  - `0x15CD24 cmp #0,r8`；实测 `r8=0`，`0x15CD26 bne` 不跳，落入 `0x15CD28` 块；
  - `0x15CD28 borh #4,r9`（bit6 已为 1，`42→42`）；`0x15CD2A bandl #3,r9`（`42→42`）；`0x15CD2C ldi r12=0x843E`；`0x15CD30/32 ldub` 读 `u8[0x843E]`；`0x15CD34 ldi r13=1`；`0x15CD36 and`；`0x15CD38 beq` 不跳（bit0=1）；
  - **`0x15CD3A borh #2,r9`**（`r9=0x9F58D442`）→ `D442 |= 0x20`；`0x15CD3C..42 jmp 0x15CE5C` 收尾。
- 实测 reglog@0x15CD3A：`r0=1, r1=1, r2=0x10000000, r3=0x17, r4=1, r5=0x60000000, r8=0, r9=0x9F58D442, r10=0x9F5905C0, r11=0x9F5905BC, r12=0x843E, r13=1`。
- **同轮步数对齐：** `logw@0x15CD2C`（读前采样）steps=`321952121` 值 `0x01000000`；`reglog@0x15CD3A` steps=`321952126`；`D300_WATCH` 同轮 `D442` 写序列包含 `42→62 @ step=321952126`，与 `0x15CD3A` 完全对齐。
- 该轮 `0x15CE28 / 0x15CE2A / 0x15CE36 / 0x15CE38 / 0x15CE3C` 辅助 reglog 均为 0 命中；即本自然 CF 就绪状态走的是 `0x15CD28..0x15CD3A` 分支，不是 `0x15CE00` 分支。两者都由同一 `u8[0x843E]&1` 门控（`0x15CE38` 为 `borh #2,r9` 的对称块；旧报告已用 `0x15CE28` 前 live-cmd 注入 `0x843E=1` 反事实证明其可置位，但那不是自然卡检测路径）。
- `D442` 写序列（A1 轮 watch）：`00→00 ×3, 00→40(0x15CBB0), 40→42(0x15DC62), 42→42, 42→42, 42→62(0x15CD3A), 62→62, 62→e2(0x15DF52), e2→e0`；因自然路径先把 bit1 置位，置 bit5 的实际迁移是 **`0x42→0x62`**，最终 `0xE0`（bit7/6/5=1）。

---

## 2. 探针实测证据（`probe_d442_event22_chain.py`，PASS=28 / FAIL=0）

运行命令：

```bash
MSYS_NO_PATHCONV=1 wsl.exe bash -c 'cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr" && timeout 180 python3 -u tools/probe_d442_event22_chain.py'
```

输出：`断言：PASS=28 FAIL=0`，退出码 0。

### 2.1 A 组：CIS tuple 0x22 → `0x843E=1` → `D442 bit5=1`（自然 CF 启动）

所有正例仅在 `-S` 暂停态用 gdbstub 向 CF 属性内存 `0x60001072` 起偶地址写 `22 02 02 04 FF 00` 并回读校验 `22020204ff00`（奇地址 pad 字节为 0）；之后固件自然执行。等待采用 `D300_WATCH` 里程碑（D442 bit5 0→1）而非固定 tick 停机，避免宿主快慢造成停表误差（`D300_TIMER_MAX=2000` 仅作安全上限）。

| 轮次 | reglog / logw / watch 配置 | 实测证据（代表运行） |
|---|---|---|
| A1 | reglog `0x1A1B64` + logw `0x843E@0x15CD2C` + watch `D442` | `0x1A1B64` 命中 1 次，`r8=0x84A2,r9=0,r10=0x8400,r4→ch0`；logw `0x15CD2C val=0x01000000`；watch 出现 `42→62`；终值 `D442=0xE0, 0x843E=0x01` |
| A2 | reglog `0x1A1C16` | 命中 1 次（`r4=0,r5=0x8400,r8=0x84A2`）；终值 `843E=1, D442=0xE0` |
| A3 | reglog `0x1A1CC0` | 命中 1 次：`r8=0x22, r4=0x9F5A36DC, r5=0x6000107A, r12=0x9F5A3254` |
| A4 | reglog `0x1A1DD4` | 命中 1 次：`r4=0x9F5A36DC, r5=0x6000107A, r8=0x22, r13=2` |
| A5 | reglog `0x1A1CD8` + logw + watch | 命中 1 次：`r0=0x8400, r4=1, r5=1, r8=0x22, r13=0x3E`（`stb` 写 `0x843E=1`）；同轮 logw `0x01000000`；watch `42→62`；终值 `D442=0xE0, 843E=1` |
| A6 | reglog `0x15CD3A` + logw + watch | 命中 1 次：`r0=1, r9=0x9F58D442, r12=0x843E, r13=1, r8=0`；同轮 logw steps=`321952121`（早于 reglog），watch `42→62 @ step=321952126` 与 reglog steps=`321952126` **完全相等**；终值 `D442=0xE0` |
| A7 | 负对照：不注入 tuple；reglog `0x1A1CD8` + watch | `0x1A1CD8` 0 命中；`0x843E=0x00`；`D442=0xC0`（bit5=0）；watch 无 bit5 写 |
| A8 | 负对照：tuple `22 02 02 00 FF 00`；reglog `0x1A1CD8` + watch | `0x1A1CD8` 命中 1 次但 **`r4=0`**；`0x843E=0x00`；`D442=0xC0`（bit5=0）；watch 无 bit5 写 |

补充人工核对（同模型、同配置，不属探针断言）：`data0=1,data1=0` 的畸形 tuple 使 `0x1A1CD8` 写入 `0x843E=0x7A`（`r5` 低字节旧值），与 §1.2 延迟槽/未初始化返回值分析一致。

### 2.2 B 组：屏幕 266 预检放行（同一自然 800 tick 配置）

配置：`D300_CF=1 + FAT32 镜像 + D300_SER50_IRQ=1 + D300_DISPATCH=1 + D300_TIMER_TICK=1/MS=2`；先注入 CIS tuple，等到 `tick≥800` 且 A: FAT32 已挂载（`fs=3`）、`D442 bit5=1` 后，经 gdbstub 只写 `u32[0x9F5A3118]=0x9F5BCF60` 与 SDRAM 跳板、劫持 tid1 TCB 调用真实外壳 `0x1FB206`（与 `probe_ui266_entry.py` 相同替身；不修改 `D442/0x843E/D453/84A2` 等预检输入）。

| 轮次 | 观察点 | 实测结果（代表运行） |
|---|---|---|
| B1 | 预检前快照 + `0x17A61E`（预检返回后） | tick=803，`fs=3, D442=0xE0, 843E=1`；`31EC/31F4/31F8=0, D453=0x00, 84A2=0x01, 106B=0x00`；`0x17A61E` 命中 `r4=1`；预检后 `D442 bit5` 保持 1；`elapsed_wait=0.08s, new_cmds=1, new_writes=0`（随后立即中断） |
| B2 | `0x17A76E`（cond5 测试点） | 命中 1 次，`r0=0x9F58D442`（cond1..4 已过） |
| B3 | `0x17A776`（cond6 测试点） | 命中 1 次，`r0=0x9F58D442, r12=0x9F5A106B`（cond5 通过后才会到达） |
| B4 | `0x17A772`（cond5 失败分支） | 0 命中；`elapsed_wait=1.51s` 限时停止，`new_cmds=1` |
| B5/B5a | `0x17B52E`（升级扫描入口） | 2.5 s 观察窗内 0 命中；`new_cmds=1, new_writes=0`，`post_D442=0xE0`；已中断/终止，未长时间刷写 |
| B6 | 无 tuple 对照 `0x17A61E` | `pre_D442=0xC0 (bit5=0), 843E=0`；`0x17A61E` 命中且 **`r4=0`**（同一配置仅缺 tuple 即预检失败） |

步数随宿主真实时间定时器在轮次间有波动（例如 B1 steps≈2.456e9），但相对顺序与返回值稳定；探针以限时轮询 + 立即中断停止，B5 未触发任何升级写操作。

---

## 3. 注入边界：自然驱动 vs 替身

**真实/自然固件执行：**

- QEMU `d300-b` 自然冷启动、RealOS 调度、CF 模型、真实定时器中断、任务 21 卡检任务、全部固件函数调用链：
  `0x14F034@0x14F066 → 0x1A1B08 → 0x1A1C16 → 0x1A1D28 → 0x1A1CC0 → 0x1A1DD4 → 0x1A1CD8`，以及 `0x15CB52 → 0x15CD0C/0x15CD2C/0x15CD3A`、`0x1FB206 → 0x21C1D8 → 0x17A60E → 0x17A71A`。
- 探针未直接写 `0x843E`，未直接写 `D442`；`0x843E` 与 `D442` 的变化均由固件指令真实产生（reglog/logw/watch/dump 交叉证明）。

**注入替身（明确标注，不是自然硬件）：**

1. **CF 属性内存 CIS tuple 注入（外部卡数据替身）**：在 `-S` 暂停态用 gdbstub 写 `0x60001072..0x6000107C`（偶地址）加入 `CISTPL_FUNCE(0x22)` tuple `22 02 02 04 FF 00`。当前 QEMU `d300_cf.c` 的 `cf_build_cis()` 默认 CIS 只有 `0x01/0x15/0x20/0x21/0x1A/0x1B/0xFF`，**不含 0x22**；真实 D300 所用 CF 卡是否提供该 tuple 未在硬件上核对。此注入模拟“CF 卡 CIS 对外声明该 FUNCE tuple”，不是固件事件队列入队，也不是 QEMU 已有设备路径。
2. **屏幕 266 入口替身（上下文/调度层）**：沿用 `probe_ui266_entry.py` 做法，gdbstub 改 `u32[0x9F5A3118]=0x9F5BCF60`、写 SDRAM 跳板并劫持 tid1 就绪队列调用外壳 `0x1FB206`；不是物理按键扫描矩阵（QEMU 无按键矩阵硬件模型）。
3. 探针为避免宿主快慢导致固定 tick 停表，使用 `D300_WATCH`/`logw`/gdb 周期读 RAM 等待真实里程碑；`D300_TIMER_MAX=2000/4000` 仅为安全上限，实际在 bit5 置位 / A: 挂载后即中断继续。未使用 `live-cmd`，未修改任何既有源码/模型/文档/闸门。

---

## 4. 仍未覆盖的边界

1. **`0x22` tuple 的真实自然生产者未在硬件上确认。** 结构上它来自 **CF 卡 Attribute Memory CIS**（`0x60001000` 偶地址），而非 A-CPU/UART/EXPEED/PTP 的固件信箱；真实 Nikon D300 所用 CF 卡（或其它介质/转接卡）是否含 `CISTPL_FUNCE(0x22, data=02 04)` 仍未知。现有 QEMU 默认 CIS 没有该 tuple，`D300_CF` 模型也没有 0x22；若要“零注入完全自然”，需要真实 CF 卡 CIS 抓包或扩展设备的默认 CIS 数据（但本次禁止改源码/重编，未做）。
2. **`0x1A1DD4` 的 `data0!=2` 异常返回**：返回调用者 `r5` 低字节（实测 `0x7A` 写入 `0x843E`），可能使畸形 CIS 污染 `+0x3E`；不同 tuple 顺序/长度下 `r5` 值不同，未穷举，也不清楚固件本意是否应有 `r5=0`。
3. **卡检测分支选择**：本自然 CF 配置（`D300_CF_STATUS=0x2C`、卡就绪）走 `0x15CD28..0x15CD3A`；`0x15CE28..0x15CE38` 分支在该配置 0 命中。`0x15CE38` 在 `0x843E=1` 时置 bit5 仅有静态/旧 `live-cmd` 反事实证据，未在本自然配置动态复现；两条分支的前置 `0x1A36DA/r8` 状态转换未完全形式化。
4. **`0x17B52E` 与升级 ATA/Flash 路径未走完**：空 FAT32 镜像无 `B300????.BIN`，预检放行后 2.5 s 内未命中 `0x17B52E`，仅记录 `new_cmds=1,new_writes=0` 并立即停止；真实升级扫描/头校验/擦写未覆盖，按任务要求避免长时刷写。
5. **`0x14F034` 的上游调用者未完全解析**：无直接静态 call 点，ROM `0x26F7BC` 有指针常量（疑似回调表）；自然运行只观测到 `0x14F066` 路径，`0x1A4546` 路径未命中。
6. **真实按键进入屏幕 266 仍未打通**：仍是上下文 C + 外壳/跳板替身；物理按键矩阵未建模。
7. **低 RAM watch 限制**：未使用 `D300_WATCH=0x843E`（既有已知低 RAM watch 严重降速/可能 fatal），改用 `logw@0x15CD2C`、`reglog@0x1A1CD8/0x15CD3A`、`D300_WATCH D442` 与 gdb dump 内存交叉验证。

---

## 5. 关键地址速查

| 地址 | 作用 |
|---|---|
| `0x8400+0x50*ch` | 通道描述符表项；`+0x04` = CF Attribute Memory 基址（CIS 起始），`+0x3E` = ch0 `0x843E` |
| `0x9F5A3254/58/5C/36DC` | CIS tuple 游标 / 计数 / 临时指针表 / compact tuple 暂存（不是事件队列） |
| `0x1A1D28` | 读一条 CIS tuple（偶地址步进 2、len+2 复制、返回 code） |
| `0x1A1C16` | CIS tuple 遍历与分发（`0x21/0x1A/0x22/0xFF`） |
| `0x1A1CC0` | tuple 0x22 分支：算 `entry`，调 `0x1A1DD4`，准备写 `+0x3E` |
| `0x1A1DD4` | FUNCE 判定：`scratch[2]==2 && (scratch[3]&4)!=0` → 1 |
| `0x1A1CD8` | `stb` 写 `u8[entry+0x3E] = r4`（ch0 → `0x843E`） |
| `0x15CD2C/0x15CD30/0x15CD32` | 读 `u8[0x843E]` |
| `0x15CD3A` | `borh #0x2,r9`（`r9=0x9F58D442`）→ `D442 |= 0x20`（本自然配置实际置位点） |
| `0x15CE38` | 另一卡检测分支的 `borh #0x2,r9`（同受 `0x843E bit0` 门控；本次自然配置未走） |
| `0x17A60E → 0x17A71A` | 屏幕 266 预检；`0x17A726/760/76E/772/776` 为 6 项条件观察点 |
| `0x17A61E` | `0x17A71A` 返回后；`r4=1` 表示预检放行 |
| `0x17B52E` | 升级文件扫描/校验入口（本次未命中） |
