# Round 45-B/45-C：B 侧 SER50 握手位与 0x14E622 恢复循环纯静态

- 日期：2026-12-26
- 探针：`qemu-fr/tools/probe_r45_bc_static.py`（18 PASS / 0 FAIL / 4 STATIC；0 例新 QEMU）
- 工件：`results/analysis/artifacts/r45_bc_static/r45_bc_static.json`
- 口径：只读 `data/B3000112.bin`、`data/realos-systemcalls.properties`、既有工件 `results/analysis/artifacts/r44_a_bdyn/r44_a_bdyn.json` 回放，并只读 QEMU 源 `hw/fr/d300_ser50.c` 作模型侧对照；未改 C/H、未重建。

## B 路：`0x17ABA2` / `0x17AC2E` 到底测哪一位、什么条件下自然触发

### 位口径更正

`btsth #u4` 的掩码是 `(u4<<4)&0xFF`，所以 `btsth #4` 测的是 **`0x40` = bit6**，不是 bit4；`btsth #8` 才是 bit7（掩码 `0x80`）。R43-B 报告把后两处写成“bit4”，本轮按 `emu/fr_emu.py` 语义与模型源码双重复核后更正。

### 两个函数

- `0x17AB8E`：`st dr1; enter #8` → `r4=0x80, r12=0xAB` → `sys_dly_tsk(128)` → 轮询 `0x50000104`：`btsth #4`（bit6）`beq 0x17ABB2` 才离开轮询，bit6==1 时 `dly_tsk(1)` 再回到 `0x17AB9C`。离开轮询后：`bandh #0xD` 清 `0x9F58F2EA` bit5 → `call 0x14CCE6` → `sys_clr_flg(0x11,0xEF)` → 读 `0x9F58D452` `btsth #8`（bit7）；bit7 非 0 则 `sys_twai_flg(flag_id=0x11, pattern=0x10, mode=2, timeout=0x64)` 循环；随后 `dly_tsk(17)` → 清 `0x7000000A` bit4（`bandh #0xE` mask `0xEF`）→ 进入 `0x17AC04 dly_tsk(10)` 无限循环，**不返回**（`0x17AC4E ret` 不可达）。
- `0x17AC10`：`r5=0x70000000 → r0=r5+0xA=0x7000000A` → 清 `0x7000000A` bit4（`bandh #0xE`）→ `dly_tsk(128)` → 轮询 `0x50000104` `btsth #4`（bit6）：bit6==0 时 `dly_tsk(1)` 回到 `0x17AC28`；bit6!=0 时 `bne:d` 到 `0x17AC40`（延迟槽把 `r4` 置 `0x80`）→ `dly_tsk(128)` → `r5=0x7000000A` 并 `borh #1`（mask `0x10` **置 bit4**）→ `call 0x17AB8E` → `ret`（被调方不返回）。
- 合起来是四相握手：`0x17AC10` 清 GPIO bit4 → 等 SER50 ch1 bit6=1 → 置 GPIO bit4 → 调 `0x17AB8E`；`0x17AB8E` 等 SER50 ch1 bit6=0 → 清事件标志/可选等事件 → 清 GPIO bit4 → 停在 dly(10) 循环。全程用 `sys_dly_tsk` 轮询，不是中断等待。

### 模型侧佐证（只读 QEMU 源）

`/home/poohfch/qemu/hw/fr/d300_ser50.c` 的 `D300_FW_DEV=1` 分支注释与实现同口径：读 `0x50000104` 时取 `gpio=ldub(0x7000000A)`，`gpio bit4=0 -> 置 0x40`、`gpio bit4=1 -> 清 0x40`。该分支属模型开关，默认关闭；真机未验证。

### 调用上下文与自然触发条件

- 直接 `call 0x17AB8E` 的站点恰为 `{0x17AC4A, 0x17AD54, 0x17AD9C}`；直接 `call 0x17AC10` 恰为 `{0x17ADEA}`；两函数无 `ldi:32/ldi:20` 绝对字面量引用。
- 它们都在 `0x17AC50` 函数体内：该函数读 `u32[0x9F59F8B8]` 做 state 1..4 的 switch，跳表 `0x1CAD94 = [0x17ACAA, 0x17AD06, 0x17AD58, 0x17ADA0]`；state2 在 `0x17AD54` call `0x17AB8E`、state3 在 `0x17AD9C` call `0x17AB8E`、state4 在 `0x17ADEA` call `0x17AC10`（每个 state 先经 `0x17A71A`/`0x17A78C` 等前置检查）。
- `0x17AC50` 是 UI 动作表回调（既有 `fw_update_ac50_context.md`：只有 UI 当前屏幕行匹配 + 用户确认动作才调用）。R44-A 既有工件回放：自然 B 启动 10,855,765 步（未截断）中 `0x17ABA2`/`0x17AC2E` 命中均 0；终态 `0x50000104=0x7F`（bit6=1）、`0x7000000A=0x0A`（bit4=0）。**结论：自然启动不触发；需要 UI 进入 `0x17AC50` 对应状态且前置检查通过，属物理按键/菜单导航 OPEN 项边界。**

## C 路：`0x14E622` 比较/扫描循环的业务含义

### 静态事实

1. **入口**：`stm1`；`r8=0x9F58F4A4`（28B flag 数组）、`r9=0x1C2AA0`（ROM 表）、`r10=0x9F58F3C0`（bank A，bank B=`+0x70=0x9F58F430`）；先以 `r4=0`、`r4=1` 两次 `call 0x14E834`（初始化/装载两套槽，函数体细节不在本问）。
2. **ROM 表**：`0x1C2AA0..0x1C2B80` 恰 28 项 × 8B（`u32 dst / u16 len / u16 0`），dst 全在 B 侧 SDRAM `0x9F58C000..0x9F800000`，len 1..0x2000；表后 `0x1C2B80` 即默认模板区。
3. **主/备 bank 选择**：读 `u16[0x9F58F4A0]` 与 `u16[0x9F58F4A2]`，相减取低 16 位（`extuh`），与 `0x8000` 做 signed `cmp/bge`：
   - 差值 `< 0x8000` → `r6=0x9F58F3C0`、`r5=0x9F58F430`；
   - 差值 `>= 0x8000` → `r6=0x9F58F430`、`r5=0x9F58F3C0`。
   这是 16 位序号半周回绕安全的新旧判定；两 bank 各 0x70B = 28 个 `u32` 指针。
4. **28 项循环**（`r7=0..27`，`r6/r5` 每轮 `+4`，`r4` 每轮 `+8`，`bc:d cc=4` 回 `0x14E674`）：先看主 bank `u32[r6]`，非 0 则从该指针源复制表项 `len` 字节到 `u32[r4]` 目标；否则看备 bank `u32[r5]` 同样复制；两者都为 0 时把 `u8[0x9F58F4A4+r7]` 置 1（`flag[i]=1`）。复制为逐字节（`len-1..0`）。
5. **循环后按 flag 做缺省初始化**（本探针核对到 `0x14E7BE`）：
   - `flag[1]`（注意 `0x14E6C4 ldi:8 #1,r13` 后 `0x14E6C6 ldub [r13+r8]` 读的是 `0x9F58F4A5`，**不是** `0x9F58F4A4`）：`0x9F595AB0 |= 0x08`、`|= 0x01`，`0x9F595AAC |= 0x04`。
   - `flag[2]`：从 ROM `0x1C2BA1` 复制 0x12 字节到 `0x9F596EC8+r4+0x1D`，`r4` 步长 0x38 共 4 次（到 0xE0）。
   - `flag[3]`：从 `0x1C2B80` 复制 0x21 字节到 `0x9F596DEE+r4+0x15`，步长 0x36 共 4 次（到 0xD8）。
   - `flag[9]/[0xA]`：各清 0x44 字节于 `0x9F77FE60`/`0x9F77EE1C`；`flag[0xC]`：`sth 0 -> 0x9F7D405A`；`flag[0xD..0x15]`：`0x9F7D2BE0` 起 9 个 0x242 块清零（止于 0x1452）。
6. **调用者**：唯一静态字面量引用 `0x1200DA ldi:32 r12=0x14E622` + `0x1200E0 call r12`，位于任务 2 开机初始化路径。

### R44-A 既有工件回放与标签更正

- `0x14E6B4`（`stb [r13+r8]=1`）在 step 220,551 写 `0x9F58F4A4` `00->01` → 28 项循环第 0 项两 bank 都无指针，`flag[0]=1`。
- `0x14E6C6`（读 `flag[1]`）与 `0x14E6E2 borl #1`（flag[1] 分支）各命中 1 次 → 自然 B 启动中 `flag[1]` 也非 0，并走了 `0x9F595AB0`/`0x9F595AAC` 缺省置位路径（与 R44-A 观测到的 `0x9F595AB0` bit3/bit0 置位一致）。
- **R44-A 标签更正**：R44-A 把 `0x14E6C6` 的 `ldub` 锚点命名为 `ldub_9f58f4a4`；该指令 `r13=1`、`rj=8`、索引基址模式，实际地址是 `0x9F58F4A5`（`flag[1]`）。该锚点命中证明 flag[1] 非 0，不是直接读 flag[0]。

### 业务含义（区分事实与推断）

- **事实**：`0x14E622` 是按 16 位序号半周判定从两个 28 槽指针 bank 选主/备，逐区把指针源内容拷到 ROM 表固定的 28 个 SDRAM 目标；两 bank 都空的目标置 flag 并在随后按 flag 恢复门控位/默认记录模板/清零区域。
- **推断**：它是“28 区域双 bank 指针表恢复 + 缺省默认值初始化”例程（可理解为参数/校准区覆盖层恢复，开机任务 2 调用）；不是实时流比较算法。各区域具体业务名未定，不写成已证结论。

## 边界与遗留

- 0 例新 QEMU；B 路触发条件只静态闭环到 `0x17AC50` UI 回调 state2/3/4，UI 按键序列自然驱动未做（属 P1 物理按键/菜单导航 OPEN 项边界）。
- `0x14E834` 两次调用的 bank 装载/校验细节、`0x14E7C0` 之后剩余 flag 默认分支、`0x9F58F4A0/A2` 两序号的写者未在本轮定位。
- 模型源码 `D300_FW_DEV=1` 读回整形仅作对照，不代表真机或开关关闭配方。