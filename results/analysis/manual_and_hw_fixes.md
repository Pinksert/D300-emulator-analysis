# 手册裁定（A2/A3/A5/向量公式）+ §2.9 设备层核实 + §4.7 poke/watch 修复（2026-12-16 中午）

依据：`qemu-fr/docs/code-review-handover.md` §9.1（A2/A3/A5）、§9.2、§9.3、§2.9、§4.7。

## 1. 手册来源与裁定

- **Fujitsu FR Family 32-bit Microcontroller Instruction Manual CM71-00101-5E**
  （archive.org `manualsbase-id-412454`；ManualsLib `Fujitsu-Fr-Family` 镜像）
- **Fujitsu MB91F109 FR30 Hardware Manual §2.8.6**（EIT Vector Table）

| 项 | 手册原文/语义 | 修复 |
|---|---|---|
| A2 DIV1 Z | §7.40：Z = step division 结果（余数）为 0；"Set according to remainder of division results, not according to quotient"；仅 `(D0 eor D1 eor C)==0` 时 `temp→MDH` | 条件提交后判 `MDH==0`（Oracle `fr_emu.py`、QEMU `helper.c fr_op_div1`）；DIV2 保持 `z=temp==0`（一致） |
| A3 MULH/MULUH Z,N | §7.36/§7.37：N=MDL bit31，Z=(MDL==0)，V/C Unchanged | Oracle/QEMU 改 `z=(mdl==0)`，N 不变 |
| A5 XCHB @Rj,Ri | §7.135：`Ri低8位→(Rj)；extu((Rj))→Ri`（零扩展整字替换），N/Z/V/C Unchanged | Oracle/QEMU 改为零扩展整字写回 Ri；`emu/fr_selftest.py` 旧判据同步反转 |
| 向量公式 | §2.1.2 Figure 2.1-3（FFh→+000h … 00h→+3FCh）；MB91F109 `vctadr = TBR + (3FC_H - 4×vct)` | 现状倒序 `TBR+(255-vec)*4` 正确；仅补注释引用（脚注：TBR 改写时 reset 向量固定 000FFFFCh） |
| A1/A4 复核 | §7.16/17/20/21/25/26、§7.73 | 与上轮修改一致（h/b 宽度 N/Z；ST Ri,@-R15 减前值） |
| DIV0S/DIV0U | N/Z/V/C 全 Unchanged | 与现状一致，未改 |

测试：`qemu-fr/tools/oracle_sem_test.py` 扩为 **200/200 PASS**（A1 110 + A4 2 + A2 32 + A3 40 + A5 18）；
`div_semantics_test.py` 12006/0；`insn_diff.sh` 2624/2624；`emu/fr_selftest.py` 全过；黄金未改。

## 2. §2.9 设备层逐条核实与修复

| 项 | 结论 | 修复与证据 |
|---|---|---|
| iolog / lcd 同优先级重叠 | **是 bug，已修** | 窗口均 0x40020000/0x40040000 且 priority 1，LCD 后 add 遮住 iolog；`nikon_d300.c` 两 env 同开 `error_report`+`exit(1)`，单开对照正常 |
| expeed 奇数偏移/size 分流 | **是 bug，已修** | `impl.max_access_size=1` 按大端拆字节；影子 `uint8_t lat[16]`；boot `sth` 实测 `+0c=31 +0d=fa +08=57 +09=ff +0a=3e +0b=0a` |
| expeed_read 丢 dout | **是 bug（B 端口），已修** | `EXP_B_OFF` 读回 bit5=`b_din||b_dout`；A 端口与 Oracle 一致不改；默认 `ports_on=0` 保持基线；新 `D300_EXPEED_PORTLOG=1` 调试日志 |
| expeed 通道 B EN/CLK 极性（同族） | **是 bug，已修** | 旧 `if(!b_en) return` 与"EN 低=事务中"相反；改 `clk && !old_clk && !en`；`call 0x126124(0x1234)` 实测解出 `0x1234`，不开 `D300_EXPEED_PORTS` 反向对照失败 |
| dev5c 门铃只认 size==1 | 固件只做 stb；**健壮性已修** | 改 `off==DEV5C_CMD && size>=1`（取大端最高字节）；gdbstub 写 2 字节 `0x5200` 实测触发门铃 |
| ser50_new_txn 不碰 cs[] | **不是 bug，不修** | Oracle `dev_ctrl50` 无独立 cs 字段；清 cs 会导致紧随 CS=1 重复触发；仅补注释 |
| 三个 SysBusDevice 缺 reset | **是 bug，已修** | `d300_expeed`/`d300_iolog`/`d300_lcd` 注册 legacy `dc->reset`；monitor `system_reset` 实测日志：FR-LCD/FR-IOLOG/FR-EXPEED reset |
| d300_ui 浮层把 sel 当描述符槽位 | **是 bug（仅重建层），已修** | 70 条描述符按固件游标槽位号索引，与 items 无对应；删 `desc_type/desc_fn`，浮层显示 `row/总行 + desc table 规模`；`--vram` 未动 |

新测试：`qemu-fr/tools/hw_edge_test.py`（**5.1s，ALL PASS 17 项**），已接入 `gate_all.sh`。
既有 `probe_lcd/disp/dev5c/dual60/expeed` 全 PASS。

## 3. §4.7 poke + D300_WATCH 同址 fatal

- 根因：`fr_poke` 调无 `_ra` 的 `cpu_lduw_data`/`cpu_stw_data`（retaddr 固定 0）；地址被
  `D300_WATCH` 覆盖成 MMIO 后，在 `can_do_io=0` 的 TB 中走 `cpu_io_recompile(cpu, 0)`，
  `tcg_tb_lookup(0)` 找不到 TB → `pc=(nil)` abort。
- 修复：`helper.c` 的 poke 读写改 `address_space_lduw_be`/`address_space_stw_be`
  （奇地址保持原字节拆分语义；内存/MMIO(watch) 均生效，不触发 CPU 回编）。
- 实测：`poke-on-pc=0x407DC` + `poke-set=9F59EE68:0001` + `D300_WATCH=0x9F59EE68`：
  rc=0；QEMU 日志 `FR: poke-set 1 组 ... steps=191521`；watch 日志
  `W step=191521 addr=0x9f59ee69 size=1 old=00 new=01`（修复前同配置 rc=134）。

## 4. 总闸门

`bash qemu-fr/tools/gate_all.sh`：**31 行全绿**（新增 `hw 设备边界定向` 行）。
文档同步：`qemu-fr/docs/code-review-handover.md` §9.9/§9.10、`realos-dispatch.md` §129、根 `README.md`。
