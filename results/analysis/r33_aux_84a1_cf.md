# Round 33-C（aux_84a1_cf）：poke-on-pc 强制 `[0x84A1]=1` 的分支/aux 反事实取证

- 日期：2026-12-25
- 固件：`data/B3000112.bin`（B 段基址 `0x40000`，版本串 `Ver.1.12 `，只读复核）
- 探针：`qemu-fr/tools/probe_r33_aux_84a1_cf.py`
- 工件：`results/analysis/artifacts/r33_aux_84a1_cf/r33_aux_84a1_cf.json`
- 口径：**单变量诊断激励（poke-on-pc），不是自然启动、不是真机结果**。静态 ROM 只读；动态复用 R31 自然配方，对照例只读复用 R31 自然例。未改 C/H、未重建 QEMU、未做 git 写操作。

## 结论

**PASS=7，FAIL=0，INFO=8，STATIC=2；本地 QEMU 运行 1 例（poke 例），另只读复用 R31 自然例作无 poke 对照。**

1. **poke 钩子在读者 PC `0x1A3656` 成功触发，且落到了该 SDRAM 字节。** 日志：`FR: poke-set 1 组（本拍改了 1 组）pc=0x001a3656 第 1 次 steps=1524745`。poke-set=`84A0:0001`（按大端对齐字 `0x84A0` 的低字节 OR，即只置 `[0x84A1]=1`）。末态兄弟字节：`0x84A0=0, 0x84A1=1, 0x84A2=1, 0x84A3=0`；对照 R31 自然例 `0x84A0=0, 0x84A1=0, 0x84A2=1, 0x84A3=0` —— 仅 `0x84A1` 由 0 变 1，邻近字节未被该 16 位写改动。
2. **`0x1A3660` 的 `bne` 走了 `[0x84A1]==1` 的 fall-through。** 分支 PC 命中（poke 例，首达步号）：

   | PC | 标签 | 命中 | 首达步号 |
   |---|---|---|---|
   | `0x1A3656` | reader（ldi r12=0x84A1） | 1 | 1524745 |
   | `0x1A365E` | cmp r0,#1 | 1 | 1524747 |
   | `0x1A3660` | bne:d | 1 | 1524748 |
   | `0x1A3662` | 相等路径（ldi r13=0xC） | 1 | 1524749 |
   | `0x1A3666` | 相等路径（ldi r13=0x10） | 1 | 1524751 |
   | `0x1A3668` | 相等路径（st r0,[r5]） | 1 | 1524752 |
   | `0x1A3670` | else 块首条（stb r0,[r5]） | 1 | 1524756 |
   | `0x1A36DA` | helper | 3 | 254232 |

   仅相等路径才会执行的 `0x1A3662/666/668` 各命中一次，且紧接 `bne` 之后，说明比较时 `r0==1`、分支未跳，落入相等 fall-through。
3. **但 aux 仍未被武装/GO，相等分支没有打通 aux 链路。** 三个 aux 端口写分类（poke 例）：

   | 端口 | arm | go | zero | other |
   |---|---|---|---|---|
   | aux1 `0x400F0000` | 0 | 0 | 2 | 0 |
   | aux2 `0x401F0000` | 0 | 0 | 2 | 0 |
   | aux3 `0x400B0000` | 0 | 0 | 1 | 0 |

   全部写均为早期（步号约 191k）零值写；`vec27_accepts=0`；三个 desc/缓冲窗口（`0x9E6C4000`/`0x91F56000`/`0x977E8000`）非零计数均为 0；器件状态字节 `0x60000100=0x2C(44)`、`0x61000100=0x80(128)`，与自然例一致（模型只读）。对照 R31 自然例 arm/go 同样全 0。
4. **desc 字段 / `r0` 写入未能干净钉死（边界）。** reglog 在相等入口 `0x1A3662` 捕获一次，寄存器解码存在已知错位（标签与取值偏移对不齐，参见 R31 记录）；`desc` 基址寄存器未从本次 reglog 稳定读出。`desc_follow` 对落在 RAM/窗内的寄存器追读 `+0x08/+0x0C/+0x10/+0x24`：`r15=0x9F817688` 时 `+0x08=0x0014F088`、`+0x24=0x9F5905BC`，其余候选寄存器 `+0x24=0`；不能据此确认 `r0=1 -> desc+0x24` 已按静态判读写回。

## 静态判读（与 R32 一致，本轮复核）

`0x1A3656 ldi:32 #0x84A1,r12` → `0x1A365C ldub r0,[r12]` → `0x1A365E cmp r0,#1` → `0x1A3660 bne:d`。

- **`[0x84A1]==1`（不跳）**：`0x1A3662/666/668`，`r13=0xC/0x10` 选择 desc+0xC/+0x10，随后 `r0=1` 写 `desc+0x24`。
- **`!=1`（跳 `0x1A3670`）**：`0x1A3672/676/678`，`r13=0x08/0x10` 选择 desc+0x8/+0x10，`r0=0` 写 `desc+0x24`。

本轮 poke 后相等路径指令被执行；`0x1A3670` 在同一次调用中于相等块之后紧接着记录一次。静态译码中 `0x1A366E` 为无条件 `bra`，按目标计算应跳过 `0x1A3670` 起的 else 块；仅凭 PC 命中轨迹不能完全排除“共享尾续 / 二次经过”的解释，**else 入口未被单独证据证实**。该点列为遗留，不影响“aux 未武装/GO”的下游结论。

## 与自然例对照（只读复用 R31 `r31_nat`）

| 项 | R31 自然（无 poke） | R33 poke 例 |
|---|---|---|
| 步数 | 10,703,985 | 10,417,495 |
| 截断 | 否 | 否（< 15,000,000） |
| `[0x84A1]` 末态 | 0 | 1 |
| aux arm / go | 0 / 0 | 0 / 0 |
| desc 窗口非零 | 0 | 0 |
| 器件状态 `0x60000100/0x61000100` | `0x2C/0x80` | `0x2C/0x80` |

## 遗留

1. `0x1A3670` 与相等块的先后关系（共享尾续还是 else 二次进入）未由 PC 轨迹完全钉死；如需闭环，可在 `0x1A366E`/`0x1A3670` 各挂 reglog 做第二次单例取证（本轮按 ≤1 例约束未做）。
2. reglog 寄存器解码错位，`desc` 基址寄存器与 `desc+0x24` 的 `r0=1` 写回未干净确认；`r5` 作为 desc 基址的归属待后续循环/栈帧分析钉死。
3. 即使强制 `[0x84A1]=1` 进入相等 desc 分支，aux 器件仍未就绪：`desc+0x100` 状态字节在 CF/dual60 模型内只读，自然固件无法翻转为服务所需新值；aux desc 缓冲窗口全零，arm/GO 写位仍 0。阻塞点仍在器件就绪状态/下游派发，不在 `0x84A1` 这一旁证字节。

## 复现与校验

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis"
python3 -m py_compile qemu-fr/tools/probe_r33_aux_84a1_cf.py
python3 -u qemu-fr/tools/probe_r33_aux_84a1_cf.py
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

- `py_compile`：通过。
- 断言审计：0 FAIL；184 个探针未发现恒真断言；WARN 维持既有 75 条，本轮新增探针无新增 WARN。

## 产物

- 探针：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_r33_aux_84a1_cf.py`
- 报告：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/r33_aux_84a1_cf.md`
- 工件：`/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/results/analysis/artifacts/r33_aux_84a1_cf/r33_aux_84a1_cf.json`
