# Round 46 A/B/C：B 侧记录头 helper 与序号写者、A 侧 0x0AD4F4/0x0ACAFE 函数体回放、B 侧 0x17A71A/0x17A78C 门判据与状态字写者

- 日期：2026-12-26
- 探针：`qemu-fr/tools/probe_r46_triple_static.py`（254 PASS / 0 FAIL / 4 INFO；0 例新 QEMU）
- 工件：`results/analysis/artifacts/r46_triple_static/r46_triple_static.json`
- 口径：只读 `data/B3000112.bin`、`data/A3000111.bin`、`data/realos-systemcalls.properties` 与既有工件 `r41_slot3f040_watch.json`、`r45_a_task8_tcb.json` 回放；未改 C/H、未重建。

## R46-A：B 侧 `0x14E834` helper 与 `0x9F58F4A0/A2` 序号写者（承接 R45-C 遗留）

### `0x14E834` 结构

- 入口 `ldi:32 r3=0x9F58F350`、`r13=0x1C2A98`、`r0=arg` → `lsl #2` 索引参数表 `0x1C2A98[arg]`，`ld r0,r5` 取指针存入 `0x9F58F348+4*arg`（`ldi:32 r10=0x9F58F348` + `st r10,r5`）；随后 `ldi #0,r0`、`r13=0x70` 以 `add2 #-4` 循环把 `0x9F58F350` 起 0x70 字节缓冲清零（`0x14E858..0x14E85E`）。
- `0x14E860` 起循环读记录流：`0x14E862 lduh r0,r7` 读首字，`0x14E864 add #2,r5` 推进，`0x14E868 lduh r0,r6` 读第二字；`0x14E86E cmp` 判首字 `0xFFFF` → `beq:d 0x14E8EE` 终止。
- 首字 `==0xAA55`（`0x14E874/0x14E878`）→ `0x14E886 lsl #1,r0` 按 arg×2 索引、`0x14E888 ldi:32 r13=0x9F58F4A0`、**`0x14E88E sth r0,r6` 把记录头第二字（序号 u16）写入 `u16[0x9F58F4A0+2*arg]`**；接着 `0x14E890 ldi #1,r0`、`0x14E892 ldi:32 r13=0x9F58F4DC`、`0x14E898 stb r4,r0` 把 `u8[0x9F58F4DC+arg]` 置 1 作 bank 有效标记，再把 `0x9F58F3C0+arg*0x70` 缓冲指针挂入 `0x9F58F348+4*arg` 对应槽（0x14E89A..0x14E8B0）。
- 非 `0xAA55` 分支：首字 `>=0x100` 由 `0x14E8BA bge -> 0x14E8EE` 终止；`<=0x1C` 时按 `0x1C2AA0+首字*8` 取 8 字节表项（`lsl #3`、`lduh` 校验序号），否则只做累加；`0x14E8DC..0x14E8E8` 对序号 `add #1`、`&0xFE`/`extuh` 并更新 `r2=0x10000` 递减计数与 `r5` 指针，`0x14E8EC bgt -> 0x14E860` 继续读下一条，`0x14E8EE ret:d`。
- 调用关系：全镜像仅有 `0x14E622` 内两条 `call:d` 调 `0x14E834`——`0x14E638`（延迟槽 `0x14E63A ldi #0,r4`）与 `0x14E63C`（延迟槽 `0x14E63E ldi #1,r4`），即 `arg=0/1` 装载两个 bank；`0x14E622` 自身唯一静态调用者为 `0x1200DA ldi:32 r12=0x14E622` + `0x1200E0 call r12`（任务 2 开机）。

### `0x9F58F4A0` 及其余字面量普查

| 地址 | 全镜像 `ldi:32/ldi:20` 字面量命中 PC | 性质 |
|---|---|---|
| `0x9F58F4A0` | `0x14E640`, `0x14E888`, `0x14E8FE`, `0x14EA1E`, `0x14EA50`, `0x14EB3E`, `0x14EB70` | `0x14E888` 写路径；`0x14E640`/`0x14E8FE` 读比较 |
| `0x9F58F4A2` | `0x14E648` | 仅读 |
| `0x9F58F4DC` | `0x14E892`, `0x14E8F4`, `0x14EA5E`, `0x14EB7E` | bank 有效标记字节 |
| `0x1C2A98` | `0x14E83A`, `0x14E970`, `0x14EBBE` | 两 bank 参数表基址 |
| `0x9F58F348` | `0x14E846`, `0x14EA42`, `0x14EA9E`, `0x14EB62`, `0x14EBB2` | 槽指针表 |
| `0x9F58F350` | `0x14E834`, `0x14E99C`, `0x14E9E0`, `0x14EA72`, `0x14EAB0`, `0x14EB00`, `0x14EB92` | 0x70B 槽缓冲 |

### 序号 `sth` 写站点（共 3 处，不断言唯一写者）

- `0x14E88E`：`0x14E834` 头路径直写，值来自 `0x14E868` 读入的 `r6`（记录第二字）。
- `0x14EA5C`（`0x14E966` 函数内）：`0x14EA1C ldi #1,r1` + `0x14EA24 eor` 选另一 bank 序号，`0x14EA28 lduh` 读旧值、`0x14EA2C add #1`、`0x14EA5A lsl #1`、`0x14EA5C sth r0,r1` 提交；提交前 `0x14EA34 ldi:32 #0x14E602,r12` + `call:d`（Round 47 更正：`0x14E602` 是调用 SDRAM `0x9F58C012` 的 flash 记录区**编程包装**，不是校验算法），`0x14EA3E cmp #0,r4` 后 `0x14EA40 beq -> 0x14EA82`（编程返回 0 则不写）；写后 `0x14EA5E..0x14EA66` 同样把 `0x9F58F4DC+idx` 置 1。
- `0x14EB7C`（`0x14EA8C` 同构函数内）：`0x14EB3C..0x14EB7C` 与上者逐指令同构（`0x14EB44 eor`、`0x14EB48 lduh`、`0x14EB4C add #1`、`0x14EB54 ldi #0x14E602`、`0x14EB5E cmp #0,r4`、`0x14EB60 beq -> 0x14EBA2`、`0x14EB7C sth`、`0x14EB7E..0x14EB86 stb`）。

**结论（证据分级）**：静态可证 `0x9F58F4A0` 区有三个序号写站点；`0x14E834` 按 `arg=0/1` 从 `0xAA55` 记录头取序号写入对应 bank，`0x14E966`/`0x14EA8C` 在两个 bank 间做旧序号+1 的提交更新并配合 `0x9F58F4DC` 有效位。`0x14E602` 是 ROM 薄包装，调用 SDRAM `0x9F58C012` 的 flash 记录区编程例程（Round 47 口径更正，见 `r47_reconcile_static.md`）；运行期自然启动时两个序号的实际值与跨 bank 切换未动态观测（本轮 0 例新 QEMU），不写成已证运行结论。

## R46-B：A 侧 `0x0AD4F4` / `0x0ACAFE` 函数体执行与返回路径（承接 R41-C 遗留）

### `0x0AD4F4` 函数体（A 段 1.11）

1. `st dr1`；`0x0AD4F6 ldi:8 #2,r4` → `0x0AD4F8 call:d 0x0AD4CC`（延迟槽 `r5=0`）；`0x0AD4FC ldi:20 #0xACBDA,r6`、`0x0AD500 ldi:8 #1,r4` → `0x0AD502 call:d 0x0AD58E`（延迟槽 `r5=1`）。即先用参数 2 调 `0x0AD4CC`，再以 `(r4=1,r5=0,r6=0xACBDA)` 调 `0x0AD58E` 注册回调。
2. `0x0AD506 ldi:20 #0x3F8C6,r4`、`0x0AD50A lduh`、`0x0AD50C cmp #0,r0`、`0x0AD50E bne -> 0x0AD53A`；随后 `r13=2/4/6/8` 依次 `lduh [r13+r4]` + `cmp #0` + `bne -> 0x0AD53A`（`0x0AD510..0x0AD52E`），即 5 个 u16（`0x3F8C6+0/2/4/6/8`）任一非 0 就跳 0x0AD53A。
3. 五字全 0 时 `0x0AD530 ldi:20 #0x41A5F,r12`、`ldub`、`cmp #0`、`0x0AD538 beq -> 0x0AD544`：
   - 非 0（或前面任一 u16 非 0）→ `0x0AD53A ldi:20 #0xACAFE,r4`、`0x0AD53E call:d 0x0AD67C`、延迟槽 `0x0AD540 ldi:8 #1,r5`、`bra 0x0AD54C`；
   - 全 0 → `0x0AD544 ldi:20 #0xACAFE,r4`、`0x0AD548 call:d 0x0AD67C`、延迟槽 `0x0AD54A ldi:8 #2,r5`；
   - `0x0AD54C ld dr1; 0x0AD54E ret`。
   即按 `0x3F8C6` 五字与 `u8[0x41A5F]` 是否全 0，把 `0xACAFE` 以 `r5=1` 或 `r5=2` 注册/重置到 vec 0x19/0x1A 槽位。全镜像 `0x0AD4F4` 字面量仅 `0x0AD4E8` 一处（绝对指针间接调用），`0x0AD4CC` 无字面量（仅 rel12 调用）。

### `0x0ACAFE` 函数体（A 段 1.11）

- `st r8; st dr1; enter #16`；`0x0ACB04 ldi:20 #0x41A56,r8`、`0x0ACB08 btsth #8,r8`（掩码 `0x80`=bit7）、`0x0ACB0A beq -> 0x0ACB3E`。
- **bit7=1 路径**：`0x0ACB0C..0x0ACB16` 以 `r12=0xEC`、`r5=8`、`r4=r14-12` `int #0x40`（`sys_ref_tsk(8)`）；`0x0ACB18 ld #-4,r0`、`0x0ACB1A ldi #0x10,r1`、`cmp`、`0x0ACB1E bne -> 0x0ACB30`。
  - 等于 `0x10`：`0x0ACB20 borh #2,r8`（掩码 `0x20`=bit5）、`0x0ACB22 bandh #3,r8`（掩码 `0x3F`=清 bit6/7）、`r4=8,r5=0,r12=0xE9`、`0x0ACB2C int #0x40`（`sys_sta_tsk(8,0)`）、`0x0ACB2E bra -> 0x0ACBD2` 返回。
  - 不等于 `0x10`：`0x0ACB30 ldi:20 #0xACAFE,r4`、`0x0ACB34 ldi:20 #0xAD67C,r12`、`call:d r12`、延迟槽 `r5=2`、`bra 0x0ACBD2`（重注册自身）。
- **bit7=0 路径**（`0x0ACB3E..`）：同样检查 `0x3F8C6` 五字与 `u8[0x41A5F]`；任一非 0 才走 `0x0ACB72 ldi:20 #0xAD56C,r12` + `call:d r12`、`r4=0`、`cmp #1,r4`、`bne -> 0x0ACBC6` 失败重注册；通过后 `0x0ACB7E btsth #2,r8`（bit5）须为 0（`bne -> 0x0ACBC6`），`0x0ACB82 mov r8,r0; add #1,r0; 0x0ACB86 btstl #8,r0`（掩码 `0x08`=bit3 of r8+1）须为 0，`0x0ACB8A btsth #4,r8`（bit6）须为 0；随后 `0x0ACB8E..0x0ACB98` 再 `sys_ref_tsk(8)`（`r12=0xEC,r5=8`），`0x0ACB9C cmp r1(0x10),r0`、`0x0ACBA0 bne -> 0x0ACBB8`。
  - 等于 `0x10`：`0x0ACBA2 ldi:20 #0xAD56C,r12; call:d`（延迟槽 `0x0ACBA8 ldi #3,r4`）→ `0x0ACBAA ldi #1,r4` → `0x0ACBAC ldi:20 #0xAD408,r12; call:d`（延迟槽 `0x0ACBB2 ldi #3,r5`）→ `0x0ACBB4 borh #4,r8`（掩码 `0x40`=bit6）→ `bra 0x0ACBD2`。
  - 全 0 判据不成立（`0x0ACB70 beq -> 0x0ACBC6`）或校验/ref_tsk 失败（`0x0ACBB8`）→ 均以 `r4=0xACAFE,r12=0xAD67C` 重注册自身，延迟槽 `r5=2`。
- 结尾 `0x0ACBD2 leave; 0x0ACBD4 ld dr1; 0x0ACBD6 ret:d`。

### 既有工件回放

- `r41_slot3f040_watch.json`：`fn_0xAD4F4` `entry_hits=1`、`pcs_hit` 29 个（`0x0AD4F4..0x0AD530`，不含 0x0AD53A/0x0AD544 分支），`called_by_call_site=true`、`body_executed=true`；`fn_0x0ACAFE` `entry_hits=316`、`pcs_hit` 24 个（`0x0ACAFE..0x0ACB2E`，含 `0x0ACB08/0x0ACB16/0x0ACB2C`），`called_by_call_site=true`、`body_executed=true`。注意该回放只证明函数体执行到 `0x0AD530`，**未记录** `0x0AD4F4` 走了 r5=1 还是 r5=2 分支。
- `r45_a_task8_tcb.json`：`fn_acafe_entry=315`、`bit7_btsth=315`、`bit7_path=1`（首步 15,061,548）、`ref_tsk_trap=1`（15,061,553）、`ldi_svcE9=1`（15,061,644）、`sta_tsk_trap=1`（15,061,646）、`after_sta_trap=1`（15,061,756）、`task8_entry=1`（15,061,848）；`0x0ACB2E` reglog `r0=0x10,r1=0x10,r4=8,r5=0,r12=0,ps=0x100004`。与静态 bit7=1 成功路径逐指令吻合。

**结论**：R41-C 遗留的“0x0AD4F4/0x0ACAFE 函数体执行与返回路径”由静态译码 + 两份既有工件回放闭环：`0xAD4F4` 是 `0xACAFE` 的注册入口（按 5 字+1 字节判据选 r5=1/2），`0xACAFE` 两条主分支及重注册/成功返回均逐指令定位；R45-A 的受控注入实证了 bit7=1 成功路径到 `task8_entry`。bit7=0 路径（0xAD56C/0xAD408/borh#4）尚无动态命中工件，保留为遗留。

## R46-C：B 侧 `0x17A71A`/`0x17A78C` 门判据与 `0x9F59F8B8` 状态字写者（承接 R45-B 遗留）

### gate A `0x17A71A`（返回 r4=1 通过 / 0 失败）

| 序 | 条件（按控制流顺序） | 指令锚点 |
|---|---|---|
| 1 | `call 0x120F44` 返回 `r4==0` | `0x17A71E ldi:32 #0x120F44,r12; call r12; cmp #0,r4; beq -> 0x17A72E; bra:d -> 0x17A786`（延迟 `r4=0`） |
| 2 | `u8[0x9F58D453]` bit6 == 0 | `0x17A72E ldi:32 #0x9F58D453; 0x17A734 btsth #4`（掩码 `0x40`）；`beq -> 0x17A73C` 过，否则 `bra:d 0x17A786` |
| 3 | `u8[0x84A2] != 0` | `0x17A73C ldi:32 #0x84A2; ldub; cmp #0; 0x17A746 beq:d -> 0x17A786` |
| 4 | `sys_pol_flg(flag_id=7,wai=2,mode=2)` 返回 `r4==0` | `0x17A74E..0x17A758 ldi #7,r5/#2,r6/#2,r7/#0x96,r12; extsb; int #0x40`；`0x17A760 cmp #0,r4; beq -> 0x17A768`，否则 `bra:d 0x17A786` |
| 5 | `u8[0x9F58D442]` bit5 == 1 | `0x17A768 ldi:32 #0x9F58D442; 0x17A76E btsth #2`（掩码 `0x20`）；`bne -> 0x17A776` 过，否则 `bra:d 0x17A786` |
| 6 | `u8[0x9F5A106B] != 2` | `0x17A776 ldi:32 #0x9F5A106B; ldub; 0x17A77E cmp #2,r0; 0x17A780 beq:d -> 0x17A786`（延迟 `0x17A782 ldi #0,r4`）；不等才落 `0x17A784 ldi #1,r4` |

### gate B `0x17A78C`（返回 r4=1 通过 / 0 失败）

| 序 | 条件 | 指令锚点 |
|---|---|---|
| 1 | `u8[0x9F5A0D00+0x36B] = u8[0x9F5A106B] == 2` | `0x17A790 ldi:32 #0x9F5A0D00,r4; 0x17A796 ldi:20 #0x36B,r13; ldub; cmp #2; 0x17A79E beq -> 0x17A7A4`，否则 `bra:d 0x17A7EE`（延迟 `r4=0`） |
| 2 | `u8[0x9F5A0D00+0x3EE] = u8[0x9F5A10EE] == 0` | `0x17A7A4 ldi:20 #0x3EE,r13; ldub; cmp #0; 0x17A7AC beq -> 0x17A7B2`，否则 `bra:d 0x17A7EE` |
| 3 | `call 0x120F44` 返回 `r4==0` | `0x17A7B2 ldi:32 #0x120F44,r12; call r12; cmp #0,r4; beq -> 0x17A7C2`，否则 `bra:d 0x17A7EE` |
| 4 | `u8[0x84A2] != 0` | `0x17A7C2 ldi:32 #0x84A2; ldub; cmp #0; 0x17A7CC beq:d -> 0x17A7EE` |
| 5 | `sys_pol_flg(7,2,2)` 返回 `r4==0` | `0x17A7D4..0x17A7DE int #0x40`；`0x17A7E6 cmp #0,r4; 0x17A7E8 bne:d -> 0x17A7EE`（延迟 `r4=0`），否则 `0x17A7EC ldi #1,r4` |

**地址更正**：`0x9F5A0D00+0x3EE = 0x9F5A10EE`（不是 `0x9F5A0EEE`）；`0x9F5A0D00+0x36B = 0x9F5A106B`。gate A 与 gate B 在 `[0x9F5A106B]` 上互补（A 要求 `!=2`，B 要求 `==2`），两者都要求 `0x120F44()==0`、`u8[0x84A2]!=0`、`sys_pol_flg(7,2,2)==0`；gate A 另要求 `0x9F58D453` bit6==0 与 `0x9F58D442` bit5==1，gate B 另要求 `u8[0x9F5A10EE]==0`。

### 调用点与 `u32[0x9F59F8B8]` 状态字

- `0x17A71A` 直接 `call` 4 处：`0x17A61C`、`0x17ACAA`（state1 分支）、`0x17AD06`（state2 分支）、`0x17AD58`（state3 分支）。
- `0x17A78C` 直接 `call` 2 处：`0x17A6C4`、`0x17ADA0`（state4 分支）。
- `0x9F59F8B8` 全镜像 `ldi:32` 字面量 9 处：`0x17A614`, `0x17A6BC`, `0x17A868`（getter，`ret:d` 返回指针）, `0x17A91E`（读 u32 按 1..4 分派）, `0x17AC80`（`0x17AC50` 的 switch 读）, `0x17B84C`, `0x17B8A6`, `0x17B95E`, `0x17BA2A`。
- u32 写站点 6 处（均为 `ldi:32 0x9F59F8B8,r12` + `st r12,r0`）：
  - `0x17A61A` 写 0：`0x17A60E` 包装函数 `0x17A612 ldi #0,r0` → 写 0 → `0x17A61C call gate A`；gate A 失败返回 0（`0x17A620 beq:d -> 0x17A6B0`）。
  - `0x17A6C2` 写 0：`0x17A6B6` 包装函数 `0x17A6BA ldi #0,r0` → 写 0 → `0x17A6C4 call gate B`。
  - `0x17B852` 写 1：前 `0x17B840 ld #-8,r0; 0x17B842 cmp #9,r0`，相等才 `0x17B84A ldi #1,r0` 写 1 并 `r4=1` 返回。
  - `0x17B8AC` 写 2：前 `0x17B86C ldi:32 #0x14F67E` `call:d`、`0x17B87E ldi:32 #0x9F59F8E4,r5` + `0x17B884 ldi #6,r6` + `0x17B888 ldi:32 #0x14F59A` `call:d`、`0x17B89C cmp #6,r0`，相等才 `0x17B8A4 ldi #2,r0` 写 2。
  - `0x17B964` 写 3：前 `0x17B94A..0x17B956` 位测试（`ldi #1,r12; ldi #0x23,r13; lsl r0,r12; ldub r9,r1; mov r12,r0; and r1,r0; bne`），通过才 `0x17B95C ldi #3,r0` 写 3。
  - `0x17BA4C` 写 4：前 `0x17BA18 cmp #4,r0` 相等，`0x17BA20..0x17BA48` 把栈上 4 个字节 `-16..-13` 与 1 个 0 字节写入状态结构（`stb` ×5），最后 `0x17BA4A ldi #4,r0` + `0x17BA4C st` 写 u32=4。

**结论**：`0x17A71A`/`0x17A78C` 是 `0x17AC50` state1/2/3 与 state4 的前置门，分别检查双门标志位、`0x120F44`、`0x84A2`、`sys_pol_flg(7,2,2)` 及互补的 `[0x9F5A106B]` 值；`u32[0x9F59F8B8]` 状态值 0..4 的写站点、两个先写 0 再过门的包装函数、以及 state1..4 的 4 个 setter 均已静态定位。未做新的运行期回放（0 例新 QEMU），自然启动/按键下门与 state 的命中值未在本轮观测。

## 边界与遗留

- 本轮未改 C/H，未重建；`audit_assertions.py qemu-fr/tools`：217 个探针 0 FAIL / 75 条既有 WARN；干净 `gate_all.sh` 复跑结果见 `gate_r46.log` 与 KNOWN_ISSUES 基线。
- R46-A 遗留：`0x14E602` flash 记录区编程包装的 SDRAM `0x9F58C012` 内部实现/返回码（Round 47 口径更正）、`0x9F58F4A0/A2` 运行期实际数值与跨 bank 切换；`0x14E834` 的 0x1C 表项累加分支业务含义。
- R46-B 遗留：`0xACAFE` bit7=0 路径（0xAD56C/0xAD408/borh#4）无动态命中工件；`0x0AD4F4` 的 r5=1/2 分支选择未在 R41-C 回放 pcs_hit 中记录；`0x0AD4CC`/`0x0AD58E`/`0x0AD67C` 内部实现未展开。
- R46-C 遗留：`0x120F44` 被调函数语义、`0x9F58D453` bit6/`0x9F58D442` bit5 及 `u8[0x9F5A106B]`/`u8[0x9F5A10EE]` 写者未定位；gate A/B 与 state setter 的自然命中未动态回放。

---

## Round 47 口径更正（2026-12-26，见 `r47_reconcile_static.md`）

- **`0x14E602` 不是校验算法**：ROM wrapper 只做 `ldi:32 #0x9F58C012,r12; call r12`（SDRAM 记录区 flash 编程，源 ROM `0x28156E`）；兄弟 `0x14E5F0` 调 `0x9F58BF8A`（擦除，源 ROM `0x2814E6`）。R46-A 中“校验返回/校验算法”均指该 flash 编程包装的返回码。
- **R46-C 的 4 项遗留已在 R47 回查/补齐**：`0x120F44` 四条件返回逻辑静态冻结；D442 bit5 写者既有 `probe_d442_event22_chain.py` 28/28 与 `d442_event22_chain.md` 已动态闭环（自然置位点 `0x15CD3A borh #2,r9`，`0x42→0x62`）；A106B=2 写者定位 `0x1644CA`（`r10=D00+r13=0x36B`，`u16[0x9F5B4A98]==0x90F0` 分支写 2/1）；A10EE 写者 `0x17D010=1`（`u32[0x9F59EEC4]==0xC`）与 `0x199042=0` 分支条件已补齐。D453 bit6 直接写者仍未定位（直接字面量写者 `0x18C88C`/`0x18C890` 只动 bit0）。