# 按键/事件注入动态实测（key_event_injection）

固件 `data/B3000111.bin`；QEMU `~/qemu/build-fr/qemu-system-fr`（未重建）。所有运行均单进程串行
（`flock -w 120 ~/d300work/qemu.lock timeout --foreground 25 bash …`），单次 20s 超时 +
`start_new_session + killpg`，共 20 次 QEMU 运行（2 次 20s 超时，其余 0.47–1.92s），收尾
`pgrep qemu-system-fr` 为空。

---

## 0. 三条结论（先看这个）

1. **成功：把事件字写进 `0x9F58DEA4`（事件等待回退槽）+ 在 `0x1FB2A4` 设 `C`，即可让真实固件
   屏幕 step `0x1FB206` 走完事件分派**。实测注入事件 `0x00400000`：
   - `0x1FB5C4` 命中（REG 采样 `r8=0x00400000`，step 6,153,996）；
   - 固件自己把 `u32[0x9F5A3118]` 切成 `0x9F5B6C30` 并重入 `0x1FB206`；
   - FB0 由播放列表对话框「-- 未登録 [OK]」（`md5=88b08e86f9d4`，非零 136,361）变成
     **播放菜单「削除 / プリント指定(DPOF) / 非表示設定 / 再生画面設定 / …」**
     （`md5=2569c1470806`，非零 222,976，差异 182,594 px，bbox `(52,66)-(587,477)`）。
   - 证据图：`screens/keyevt_playlist_fb0.png` → `screens/keyevt_evt400000_switch_fb0.png`。

2. **事件字 `FP-4` 不是直接派发源：`0x1FB30E call:d 0x138D4C` 把 `[FP-4]` 当实参传给
   `0x138D4C`，后者走事件队列等待循环 `0x139076`。** 在本环境里 `twai_sem(14,-1)` 返回
   `0xFFFFFFEF`（−17，信号量/对象错误），`0x138CA0` 出队永远走失败分支，返回
   `u32[0x9F58DEA4]` 当“事件”；`[0x9F58DEA0]` 与 `[0x9F58DEA4]` 6.2M 步时都是 `0xFE000000`，
   所以默认会在 `0x138CA0/0x139076` 里空转（8M trace：`0x1FB316` 后直到 8M 全在
   `0x138CA0` 轮询，`0x1FB318` 不返回）。直接把 `FP-4` 写非零（`0x9F7EFFE4`）**不能**派发，
   只会在 `0x138D4C` 里绕进同一个空转（FB 不变，12M/20M 实测）。

3. **成功事件链（动作级）**：注入 `0x00080000` 后 `0x1FB472` 命中（step 6,153,991），继续走到
   动作回调 `0x24A4E6` 入口（step 6,347,844，r8=`0x00080000`，r4=0x32）。该路径下最终 FB
   与基线相同（`88b08e86f9d4`），因为回调入口的对话状态门字节 `u8[0x9F5A01E3/E4]` 此时为 0
   （`0x2497E0` 绘制会重置），回调按门直接退出、无状态写入；要写状态需绕过该门（op_sim 的
   直接调用方案已证）或把门 poke 放到 `0x2497E0` 之后（当前单 `poke-on-pc` 机制做不到）。

---

## 1. 机理（静态 + 本次动态核实）

### 1.1 `0x1FB206` 的“事件字”实际入口

```
0x1FB220..0x1FB22A  局部 FP-4 = 0
0x1FB2A4            取 C=u32[0x9F5A3118]，call 方法表 idx=u16[C+0x12] 的 +4（0x2497E0）
0x1FB2C6..0x1FB2DE  call 0x1FB1D8(0x60/0x80/0x10)  ← 真正耗时的大段 blit（0x1619xx）
0x1FB30E            ldi r12=0x138D4C
0x1FB314            call:d r12          ; 返回点 0x1FB318
0x1FB316            ld #-4(FP), r4      ; ★ 延迟槽：r4 = [FP-4]，作为 0x138D4C 的实参
0x1FB318            mov r4, r8          ; r8 = 0x138D4C 的返回值 = 本轮事件
0x1FB31A..0x1FB406 按 r8 分派（0x1000000/0x80000/0x4000000/0x40000000/…）
```

- 帧地址实测确认：`call-sp=0x9F7F0000`、`TARGET=0x1FB206`（`FRAME=0`）时，
  `stm1`(−16) + `st dr1`(−4) + `enter #28` 压旧 FP(−4) ⇒ **FP=0x9F7EFFE8，FP-4=0x9F7EFFE4**
  （栈 dump `0x9F7EFFB0..0x9F7F0008` 可见 `[0x9F7EFFD8..DF]={0,0,0x140,0xF0}` 矩形、
  `[0x9F7EFFEC]=0x407DC`；8M trace 显示 `0x1FB316` 在 step 6,153,601 首次执行）。
- 每轮耗时几乎全在绘制：`0x1FB2A4` 首次到 step 2,347,262，`0x1FB30E` 首次到 step 6,153,599；
  因此 **STEPS 至少 ~6.2M 才看得到事件读取，切屏后重绘建议 20–25M**。

### 1.2 `0x138D4C` / `0x139076` / `0x138CA0` 的真实行为

- `0x138D4C(r4=事件字)`：
  - 实参非 0 → 0x138D78：先调 `0x138CA0`（出队）一次；
  - 实参为 0（本固件正常初值）→ 0x138D6C..0x138D76 后直接 `0x138E1C call 0x139076`。
- `0x139076` 是“等事件”：循环调 `0x138CA0`，直到取到事件（`0x01000000` 或满足条件的非零事件）。
- `0x138CA0` 出队：`twai_sem(14, timeout=-1)`，成功返回环中事件；失败返回 `u32[0x9F58DEA4]`。
- **实测失败**：REG 采样 `pc=0x138CB4`（`mov r12,r4` 后）得 `r4=0xFFFFFFEF`（−17），
  `r5=0xFFFFFFFF`（−1，TMO_FEVR）；`0x138CB8 bne` 成立走失败分支。
  ⇒ 本环境 sem 14 不可用（`sig_sem(14)` 同样不可用），**真实 16 项事件环没法经信号量唤醒**。
- 6.2M 步内存实测（`0x9F58DE90..DEF0`）：`[0x9F58DEA0]=0xFE000000`、
  `[0x9F58DEA4]=0xFE000000`；`0x139076` 在 0x13909E..0x1390AA 的判断为
  `r0 = event & (event ^ [DEA0])`，为 0 就回去再出队：
  - 失败返回的事件 == `[DEA0]` ⇒ `event ^ DEA0 = 0` ⇒ **永久空转**（默认态实测 8M trace 全在
    `0x138CA0`，`0x1FB318` 不出现）。
  - 令 `[DEA4]=E` 且 `E & (E ^ [DEA0]) != 0`：`0x139076` 把 `[DEA0]=E` 并**返回 r4=E**；
    `0x138D4C` 末尾 `mov r8,r4` 再 `mov r8,r4` 传回，`0x1FB318 mov r4,r8` 即拿到事件。

### 1.3 因此在 sem14 失效环境下的注入点

- **事件注入 = poke `u32[0x9F58DEA4]`**（在 `0x1FB30E` 之前生效即可）。
  - 事件 `0x00400000`/`0x00080000`/`0x00800000`/`0x04000000` 等位 22..25 不在
    `0xFE000000` 里，`E & (E ^ 0xFE000000) = E != 0`，**不需要清 DEA0**（省 poke 组数）。
  - 事件含 bit25..31（如 `0x20000000`/`0x40000000`）：必须同时清
    `0x9F58DEA0/0x9F58DEA2`（否则 `E & (E^DEA0)==0` 空转）。
- 单次 `poke-on-pc` 放在 `0x1FB2A4`（`0x1FB22A` 清 FP-4 之后、第一次读 C 之前）：
  同时写 `C=u32[0x9F5A3118]` 与 `DEA4`，共 6 组 poke（≤8）：
  1. `9F5A3118:!FFFF`、2. `9F5A3118:9F5B`、3. `9F5A311A:!FFFF`、4. `9F5A311A:DD30`
  5. `9F58DEA4:!FFFF`、6. `9F58DEA4:0040`（事件 0x00400000）。
- `call-ret=0x1FB206`：当事件分派以 `r9=2` 退出 `0x1FB206` 后，`ret` 回到 `0x1FB206` 重入，
  用新 `C` 再绘制一遍（切屏画面由此出现）。若用默认 `ret=0x407DC`，退出后不会再画。

---

## 2. 可直接复用的配方

### 2.1 脚本

`qemu-fr/tools/probe_key_evt.sh`（本次新增，通用：STEPS/TAG/CTX/TARGET/ARG4/RET/FRAME/
POKE_ON_PC/POKE_SET/POKE_MAX/EVTAT_ON_PC/EVTAT_EXTRA/MEMADDR/MEMLEN/REGLOG_PC/TRACE_INSNS）。
调用时必须外层全局锁 + timeout（脚本内部另有 20s Python killpg 超时）：

```bash
MSYS_NO_PATHCONV=1 wsl.exe bash -c "flock -w 120 /home/poohfch/d300work/qemu.lock \
 timeout --foreground 25 bash \
 '/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_key_evt.sh' \
 25000000 keyevt_demo - 0x1FB206 0 0x1FB206 0 0x1FB2A4 \
 '9F5A3118:!FFFF,9F5A3118:9F5B,9F5A311A:!FFFF,9F5A311A:DD30,9F58DEA4:!FFFF,9F58DEA4:0040' \
 1 0x407DC - 0x9F3E2B20 0x4B000 0 0"
```

### 2.2 配方 A（推荐，已验证）：事件 → 真实切屏

- 位置/值/时序：
  - `call-on-pc=0x407DC` → `TARGET=0x1FB206`、`ARG4=0`、`RET=0x1FB206`、
    `call-sp=0x9F7F0000`、`call-frame=0`、`call-max=1`、`call-noint=1`；
  - `poke-on-pc=0x1FB2A4`、`poke-max=1`、`poke-set` 同上 6 组；
  - steps 25,000,000（实测 1.12s）；dump `0x9F3E2B20` len `0x4B000`。
- 结果：`0x1FB5C4` 命中（`r8=0x00400000`，step 6,153,996）；FB0
  `88b08e86f9d4`(136,361) → `2569c1470806`(222,976)；切到播放菜单「削除」高亮屏。
- 换成 `0x00800000`/`0x00080000`/`0x04000000`：分派到动作块 `0x1FB472`；其中 `0x00080000`
  实测命中 `0x1FB472`（step 6,153,991）→ `0x24A4E6`（step 6,347,844）。

### 2.3 配方 B：事件 → 动作块（`0x00080000`）

- 与 A 相同，仅 poke 第 6 组改 `9F58DEA4:0008`（事件 `0x00080000` 高半字），仍 6 组。
- 结果：`0x1FB472`、`0x24A4E6` 均命中；最终 FB 与基线相同（进入回调后因 `E3/E4=0` 退出）。
- 若要让动作回调真正写 `0x9F5A1375=6`：需保证回调时 `E3=1、E4=0x0A、E6[0]=0`。但
  `0x2497E0` 会重置 `E3/E4`（实测 25M dump `u8[0x9F5A01E3..]=0`），单 poke 点无法兼顾；
  可直接用 `op_sim.py` 路径 B（直接调 `0x24A4E6`）。

### 2.4 注意（易踩）

- `0x20000000` 经 `0x207FC0` 的 `0x208138` 处理器执行（REG 命中，step 6,154,035），但若
  `DEA0` 被写成同事件，下一轮 `0x139076` 会空转 ⇒ **实测 20s 超时 rc=124**（无 dump）。
  不要用非终止事件反复进循环；如需试 `0x20000000/0x40000000`，同时清
  `9F58DEA0:!FFFF,9F58DEA2:!FFFF`（总 poke 8 组），且优先让事件以 `r9=2` 退出。
- `0x40000000` 清 DEA0 后：`0x20810A` 命中（step 6,154,041），25M 内正常结束（1.27s），
  但在 playlist C 上 FB 与基线相同。
- `call-ret=0x407DC`（不重入）时切屏事件只改 `C`、不重画；要看到新画面必须 `RET=0x1FB206`。

---

## 3. 实验矩阵摘要（20 次 QEMU，2 次 20s 超时）

| # | tag | 关键配置（事件/注入点/步数） | 观测 | 结论 |
|---|---|---|---|---|
| 1 | keyevt_base_play（首次，错参） | call-ret 误为 1 | 20.0s 超时 rc=124，无 raw | 配置纠错，作废 |
| 2 | keyevt_base_play | C=0x9F5BDD30，无事件，12M | FB0 md5 `88b08e86f9d4`，非零 136,361，0.77s | 基线（与 ctx_playlist 一致） |
| 3 | keyevt_evt80000_play | poke@0x1FB2A4 写 FP-4=0x00800000，12M | FB0 仍 `88b08e86f9d4`；poke 改了 3 组 | 直接写 FP-4 **无效** |
| 4 | keyevt_stack_evt80000 | 同上，dump 栈 0x9F7EFFB0.. | `[0x9F7EFFE4]=0x00800000`，FP=0x9F7EFFE8；FB 不变 | 确认 FP-4 地址/未被消费 |
| 5 | keyevt_evt400000_switch | 直接 FP-4=0x00400000 + RET=0x1FB206，12M | FB 仍 `88b08e86f9d4` | 直接写 FP-4 不派发；0x1FB5C4 未到 |
| 6 | keyevt_tr80000 | 2.36M trace，FP-4=0x00800000 | 6.15M 前只在绘制；0x1FB30E 未到 | 定位绘制耗时 |
| 7 | keyevt_evt80000_20M | FP-4=0x00800000，20M | FB 仍 `88b08e86f9d4`，无 REG@0x1FB318 | 同上（20M 仍未派发） |
| 8 | keyevt_base_play_20M | 基线 20M | FB 仍 `88b08e86f9d4`，终态 pc=0x4069c | 基线稳定 |
| 9 | keyevt_tr400000 | 8M trace，FP-4=0x00400000 | `0x1FB30E/314/316` @6,153,599..601 → `0x138D4C` → `0x138CA0` 循环到 8M；`0x1FB318` 从未出现 | 证明 `0x138D4C` 阻塞点 |
| 10 | keyevt_mem_62 | 6.2M dump 0x9F58DE90.. | `[DEA0]=[DEA4]=0xFE000000`；DE40/DE44 等原值 | 找到回退槽 |
| 11 | keyevt_natc | 不 poke C，1.45M dump | `u32[0x9F5A3118]=0x00000000` | 自然 C=0，必须先写 C |
| 12 | **keyevt_dea4_400000** | C=playlist + `DEA4=0x00400000`，RET=0x1FB206，25M | **REG@0x1FB5C4** `r8=0x00400000` step 6,153,996；FB0 `2569c1470806`(222,976) | **成功：真实事件→切屏** |
| 13 | keyevt_act80000 | `DEA4=0x00080000`，25M | REG@0x1FB472 `r8=0x00080000` step 6,153,991；FB 仍基线 | 成功：事件→动作块 |
| 14 | keyevt_evt40000000 | `DEA4=0x40000000`（未清 DEA0），25M | 0x208138 未命中；FB 仍基线 | 被 `E&(E^DEA0)=0` 门挡住 |
| 15 | keyevt_act80000_gate | 事件 0x80000 + poke E3/E4=01/0A，25M | REG@0x24A4E6 step 6,347,844；dump 0x9F5A1360：`FF FF FF FF` + 全 0 | 回调入口命中；状态写未发生 |
| 16 | keyevt_evt20000000 | `DEA4=0x20000000`（未清 DEA0），25M | 0x208138 未命中；FB 基线 | 同上被门挡 |
| 17 | keyevt_sem14err | 6.17M，REG@0x138CB4 | **r4=0xFFFFFFEF(−17)**，r5=−1 | sem14/twai_sem 失败 |
| 18 | keyevt_evt20000000b | 事件 0x20000000 + 清 DEA0=0，25M | REG@0x208138 `r10=0x20000000` step 6,154,035；随后 20.0s 超时 rc=124 | 处理器命中后进入 `0x139076` 空转（DEA0=DEA4） |
| 19 | keyevt_evt40000000b | 事件 0x40000000 + 清 DEA0=0，25M | REG@0x20810A `r10=0x40000000` step 6,154,041；FB 仍基线；1.27s | 事件被处理但画面不变 |
| 20 | keyevt_act80000_dlgstate | 事件 0x80000，dump 0x9F5A01E0，25M | E3=0、E4=0（其余全 0，0x9F5A01EF=0x80） | 解释回调为何无状态写 |

---

## 4. 未定 / 边界

- **真实按键矩阵/扫描状态机**未注入：QEMU 侧无 key/btn/switch 器件模型；`0x137C72/0x1381F6/
  0x1382B2` 的硬件输入来源与 `0x9F58D42C` 等状态字节的写者未在本轮追完。本报告打通的是
  “屏幕 step 的事件字层 + 事件等待回退槽层”，不是物理按键层。
- **事件队列环（0x9F58DE44/48/4C + sem 14）**：`twai_sem(14,-1)` 实测失败 −17，环本身无法经
  信号量取出；`0x138C72` 入队（`sig_sem(14)`）因此也无法唤醒。要打通真环需先修内核 sem 14
  （创建/对象表）或代写内核对象，本轮未做。
- **事件码语义**：本回合只证明了 `0x00400000` = 切到 `C=0x9F5B6C30`（播放菜单），
  `0x00080000`/`0x00800000`/`0x04000000` = 动作块 `0x1FB472`；`0x20000000`/`0x40000000`
  在 `0x207FC0` 的 `0x208138`/`0x20810A` 处理器到底对应哪种导航（上/下/左/右），以及为何
  在 playlist C 上无像素变化，未定（可能作用于别的 `C` 或需配套标志）。
- `0x1FB60C` 的 `0x01000000` “键位变化”事件未单独跑（逻辑上 `DEA4=0x01000000` 可使
  `0x138D4C` 从 `0x138DAE` 直接返回），只在本轮机理里覆盖，未列为成功交付。
- 回调 `0x24A4E6` 经事件路径的完整状态写入未打通（见 §1/§2.3，门字节被重绘重置）。

---

## 5. 复现命令（实际执行版）

```bash
MSYS_NO_PATHCONV=1 wsl.exe bash -c "flock -w 120 /home/poohfch/d300work/qemu.lock \
 timeout --foreground 25 bash \
 '/mnt/d/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/qemu-fr/tools/probe_key_evt.sh' \
 25000000 keyevt_dea4_400000 - 0x1FB206 0 0x1FB206 0 0x1FB2A4 \
 '9F5A3118:!FFFF,9F5A3118:9F5B,9F5A311A:!FFFF,9F5A311A:DD30,9F58DEA4:!FFFF,9F58DEA4:0040' \
 1 0x407DC - 0x9F3E2B20 0x4B000 0x1FB5C4 0"

# 动作块 0x00080000：
#   POKE_SET 末组换成 9F58DEA4:0008，REGLOG_PC=0x1FB472 或 0x24A4E6
```

产物：
- 脚本：`qemu-fr/tools/probe_key_evt.sh`
- 数据：`results/analysis/artifacts/key_event_injection.json`、本文件
- 画面：`results/analysis/screens/keyevt_playlist_fb0.png`、`screens/keyevt_evt400000_switch_fb0.png`
- 临时运行产物：`~/d300work/keyevt_*`（trace 大文件已删除，无 qemu 残留）
