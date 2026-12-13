# `wai_flg` 参数 ABI：r7 是 wfmode，不是 timeout

固件 `data/B3000111.bin`，基址 `0x40000`，大端。反汇编用 `emu/fr_dis.py`，
服务表用 `qemu-fr/tools/svc_table.py`。本文所有地址都是**绝对地址**。

---

## 结论（先看这三条）

1. **`r7` 是 `wfmode`，不是 `timeout`。**
   最有力的一条证据：`0x198504` 是一条 **`sys_twai_flg`（−170）**，同一个调用点里
   同时出现 `r7 = 2` 和 `r13 = 0x50`（=80 tick，超时）；
   处理器对 `r7` 先做 `& 0xFC`（只允许 0..3），再用 **bit1 选 OR/AND、bit0 选“满足后清位”** ——
   这是两位枚举，不可能是任意 tick 数。超时值走的是 **`R13`**。
   ⇒ 之前按 `r4=ptr, r5=flgid, r6=waiptn, r7=wfmode` 读，**是对的**。

2. **`sys_wai_flg`（−46，handler `0x41B0A`）没有任何超时分支。**
   它不读超时入参、不与 `-1`/`0` 比较、不调用定时器例程 `0x40CBE`、也没有超时返回码；
   条件不满足时走的是**入等待队列 + 请求重调度**（`0x41EBA` / `0x4188E`）。
   ⇒ “`wai_flg(…, wfmode=2)` 会一直阻塞到 `set_flg`” 这个结论**成立**，
   不是“模拟器没实现 2 tick 超时”的误读。

3. **参数落点（实证，偏移已用 `TABLE.decode` 复核）：**
   `r5 = flgid`（只用于查对象，不入 TCB）、`r6 = waiptn → TCB+0x14`、
   `r7 = wfmode → TCB+0x0E`（半字）。`r4` 在 handler 里**根本没被读**（被 `mov r5,r4` 覆盖），
   它是调用侧的“结果指针”；`r8` 是纯 scratch。

> ⚠️ 需要更正一处前提：任务里说的 `0x198504` 的 `wai_flg(6,0x20)` **不是 wai_flg**，
> 那个 `int` 的 `r12 = 0xFFFFFF56 = −170`，是 **`twai_flg`**，参数是 `flgid=14, ptn=0x80000000, wfmode=2, timeout=0x50`。
> 真正的 `wai_flg(6,0x20)` 在 **`0x12215C`**（本文也用它作实证）。

---

## 一、`0x41B0A`（`sys_wai_flg`）参数表

先交代一个容易读错的地方：本内核里 `ld/st dispN, Ri` 短偏移形态的基址寄存器是 **`R14`**
（`emu/fr_emu.py:683-687` / `716-718`），不是 R13。所以下面 `st #20, r6` 是 `[r14+0x14] <- r6`。
handler 体内 `r14` 的含义会中途改变，已在注释里标出。

| 寄存器 | 用途 | 实证（指令 → 目标） |
|---|---|---|
| **r4** | **不入参**（调用侧结果指针） | `0x41B1E mov r5, r4` 直接用 flgid 覆盖 r4，**此前从未读 r4**；调用点惯例是 `int` 之后 `st r4, r13` 把返回位模式写回 `[r4]` |
| **r5** | **flgid** | `0x41B1E mov r5,r4` → `0x41B26 call 0x41840`（校验并返回对象指针到 r14）；`r14=[r14]` 取对象自指 |
| **r6** | **waiptn** | `0x41B14 cmp #0,r6`（为 0 走错）；`0x41B3E/0x41B46 and r6` 与位模式比较；阻塞时 `0x41B54 st → [TCB+0x14]` |
| **r7** | **wfmode** | `0x41B1A and #0xFC`（只许 0..3）；`0x41B34 and #2`（bit1 = OR/AND）；`0x41B76 and #1`（bit0 = 清位）；阻塞时 `0x41B56 sth → [TCB+0x0E]` |
| **r8** | **scratch（非入参）** | `0x41B0C ldub #0x4D` 读上下文检查字节 `[SP+0x4D]`（期望 `0x1F`）；`0x41B32 ld → r8=[obj+0x08]` 取当前位模式快照 |
| r12 | err_code（OUT） | 各处 `ldi:8 …, r12` |
| r13 | **不是超时** | 阻塞路径延迟槽 `0x41B62 ld [SP+0x34] → r13`，只交给入队例程存 `TCB+0x20`；**全程无比较**（见下） |

### 判定用的三段“store 证据”

* **waiptn 落 TCB+0x14**：`0x41B52 r14=[0x68000000]=CUR_TCB` →
  `0x41B54 st disp10=5 → [r14+0x14] <- r6`（`TABLE.decode`：`st base=3000 disp10=5 ri=6`）。
* **wfmode 落 TCB+0x0E**：`0x41B56 sth disp9=7 → [r14+0x0E] <- r7`（半字，正好装一个 0..3 的枚举）。
* **位模式在 flag 对象 +0x08**：`0x41B32 ld → r8=[obj+0x08]`；满足且 `wfmode.bit0` 时
  `0x41B7C st → [obj+0x08] <- 0`（清位）。`obj` 由 `0x41840` 返回、`0x41B2C ld r14,r14` 取自指指针。

### 主流程（带注释，已核对 base 与位移）

```
41B0A st dr1                       ; 保存 dr1
41B0C ldub #0x4D, r8               ; r8 = [SP+0x4D]  上下文字节，期望 0x1F
41B10 cmp r9(=0x1F), r8
41B12 bne -> 41BE4                 ; 非任务上下文 → 错误
41B14 cmp #0, r6 ; beq -> 41B88    ; waiptn==0 → 错误返回
41B1A and #0xFC, r7                ; ★ 只允许 r7 ∈ {0,1,2,3}
41B1C bne -> 41B88                 ;   (r7&0xFC)!=0 → 错误
41B1E mov r5, r4                   ; ★ 入参 flgid 来自 r5，r4 被覆盖
41B26 call 0x41840                 ; 校验 flgid（r4），返回对象指针 r14、err r12
41B2C ld r14, r14                  ; r14 = [obj] = obj（对象 +0 自指）
41B2E andccr #0xEF                 ; 关中断
41B32 ld -> r8 = [obj+0x08]        ; 当前位模式
41B34 and #2, r7 ; bne -> 41B44    ; ★ wfmode.bit1：1=OR 等待 / 0=AND 等待
41B3C eor r8, r9 ; and r6, r9      ;   AND: (waiptn & ~pat)==0 ?
41B40 beq -> 41B72                 ;     成立 → 已满足
41B46 and r6, r9 ; bne -> 41B72    ;   OR : (waiptn & pat)!=0 ? 成立 → 已满足
; -------- 不满足：阻塞 --------
41B52 r14 = [0x68000000] = CUR_TCB
41B54 st  -> [TCB+0x14] <- r6      ; ★ waiptn
41B56 sth -> [TCB+0x0E] <- r7      ; ★ wfmode
41B60 call:d 41EBA                 ; 入等待队列（尾链写入对象 +4 等）
41B62 (延迟槽) r13 = [SP+0x34]     ; 取回被压栈的 R13 —— 只用于保存，无任何超时比较
; -------- 已满足 --------
41B72 and #1, r7 ; beq:d           ; ★ wfmode.bit0：满足后是否清位
41B7C st -> [obj+0x08] <- 0        ;   清位
41B7E ret:d                        ;   返回（r12 = err）
```

**关键否定证据**：`0x41B0A..0x41BEA` 整段里
①没有任何 `cmp #-1` / `cmp #0` 针对超时入参；
②没有 `call 0x40CBE`（挂定时器）；
③没有 `0xBB`（本内核 `pol_flg` 的“未满足”返回码）之类的超时返回。
唯一的特别返回码是 `0x41B8C ldi #0xDF`（−33，参数/等待释放）与 `0x41BE8 ldi #0xBB`（属下一个函数 `0x41B92 pol_flg`）。
⇒ `wai_flg` 是**无超时**的阻塞等待。

---

## 二、与 `0x41BEA`（`sys_twai_flg`）对照

`0x41BEA` 的前导与 `0x41B0A` **逐字相同**：同样的上下文检查（`ldub #0x4D`）、
同样的 `cmp #0,r6`、同样的 `and #0xFC,r7`、同样的 `and #2`/`and #1` 分派，
**同样的两条落点**：

| 指令 | `wai_flg` | `twai_flg` |
|---|---|---|
| `st disp10=5 → [TCB+0x14] <- r6` | `0x41B54` | `0x41C58`（同编码 `0x3056`） |
| `sth disp9=7 → [TCB+0x0E] <- r7` | `0x41B56` | `0x41C5A`（同编码 `0x5077`） |

**唯一的多出来的东西，就是 `R13 = timeout`：**

```
41BFE r13 = [SP+0x34]            ; ★ 取回被压栈的 R13 = 超时值
41C08 r10 = [SP+0x28]            ;   取另一个被压栈的值
41C0A cmp2 #-1, r10 ; beq 41CA2  ;   -1 → 永久等待分支
41C0E cmp2 #-1, r13 ; blt 41B88  ;   <0（且非 -1）→ 参数错
41C24 cmp #0, r13 ; beq 41BB6    ;   0 → 轮询
41C28 blt 41B86                  ;   <0 → 另一分支
41C2A call 0x40CBE               ; ★ 挂定时器（超时时间队列 0x68000128）
41C32 (延迟槽) r4 = r13          ;   把超时值传给定时器
...
41C58 st  -> [TCB+0x14] <- r6    ;   waiptn（与 wai_flg 同）
41C5A sth -> [TCB+0x0E] <- r7    ;   wfmode（与 wai_flg 同）
```

也就是说：**`wai_flg` 与 `twai_flg` 的前 3 个入参完全相同（r5/r6/r7），
`twai_flg` 只是在 `R13` 上多一个超时，并把超时插进时间队列（`0x40CBE`），
而不是把 `r7` 改成超时。**

这条对照本身就能反推：如果 `r7` 在 `wai_flg` 里是超时，那 `twai_flg` 里同样位置的 `r7`
也该是超时；但 `twai_flg` 明显另取 `R13` 做超时，`r7` 仍走 `&0xFC`/`&2`/`&1` 那套模式判定
—— 所以 `r7` 在两者里都是 `wfmode`。

旁证：`sys_pol_flg`（−106，handler `0x41B92`）是同一族（无超时、只查一次），
它的 `r7` 也是同一套 `&0xFC`/`&2`/`&1` 分派 ⇒ `r7 = wfmode` 有三条独立实现互证。

---

## 三、站点实证（逐条反汇编调用点前的装入）

| 站点 | 服务 | r4 | r5 | r6 | r7 | r13 | 读法 |
|---|---|---|---|---|---|---|---|
| `0x12215C` | **wai_flg −46** | `r14-4`（FP−4，结果指针） | **6** | **0x20** | **2** | 未装入 | `wai_flg(6, 0x20, mode=2)` |
| `0x15CFEC` | **wai_flg −46** | `r10`（结果指针） | **7** | **0x88880018** | **2** | 未装入 | `wai_flg(7, 0x88880018, mode=2)` |
| `0x121F30` | **wai_flg −46** | `r14-4` | **6** | **0x2000** | **2** | 未装入 | `wai_flg(6, 0x2000, mode=2)` |
| `0x13014C` | **wai_flg −46** | `r14-4` | **3** | **0x10000** | **2** | 未装入 | `wai_flg(3, 0x10000, mode=2)` |
| `0x198504` | **twai_flg −170** | `r8`（结果指针） | **14** | **0x80000000** | **2** | **0x50** | `twai_flg(14, 0x80000000, mode=2, TMO=80)` |
| `0x175270` | **twai_flg −170** | `FP-12` | **12** | **0xA2A05E1C** | **2** | `r8`(=`-1`) | `twai_flg(12, 0xA2A05E1C, mode=2, TMO_FEVR)` |

代表性反汇编：

```
; ---- 0x12215C：干净的 wai_flg(6,0x20,wfmode=2)，无任何超时寄存器 ----
122152 ldi:8 #0x6, r5
122154 ldi:8 #0x20, r6
122156 ldi:8 #0x2, r7
122158 ldi:8 #0xD2, r12 ; extsb       ; -46 = wai_flg
12215C int #0x40

; ---- 0x198504：twai_flg，r7=2 与 r13=0x50 同框出现 ----
1984F0 mov  r8, r4                    ; r4 = 结果指针
1984F2 ldi:8 #0xE, r5                 ; flgid = 14
1984F4 ldi:32 #0x80000000, r6         ; waiptn
1984FA ldi:8 #0x2, r7                 ; wfmode = 2
1984FC ldi:8 #0x50, r13               ; ★ timeout = 80
1984FE ldi:32 #0xFFFFFF56, r12        ; -170 = twai_flg
198504 int #0x40

; ---- 0x175270：task7 的 twai_flg，timeout 明确在 R13 ----
175266 ldi:8 #0x2, r7                 ; wfmode = 2
175268 mov  r8, r13                   ; ★ R13 = R8 = timeout
17526A ldi:32 #0xFFFFFF56, r12        ; -170
175270 int #0x40
```

`0x198504` 是**一条最省事的判决**：手机里同一个 `int` 前，`r7` 装 2、`r13` 装 80。
若 `r7` 是超时，那超时=2 而 `r13=80` 无处安放；反过来（`r7`=模式、`r13`=超时）则与
`properties` 表、与 `0x41BEA` 实现、与 `0x175268 mov r8,r13` 三处全部吻合。

---

## 四、实证 / 推断 / 未定

**实证（可复现）**
* `r7 & 0xFC == 0` 的掩码门、`r7 & 2` 选 OR/AND、`r7 & 1` 选清位 —— 直接读 `0x41B0A`。
* `r6 → TCB+0x14`、`r7 → TCB+0x0E`（半字）—— `0x41B54`/`0x41B56`，`TABLE.decode` 复核过 base 与位移。
* `twai_flg` 在 `R13` 上取超时（`0x41BFE`/`0x41C0A`/`0x41C2A`），waiptn/wfmode 落点与 `wai_flg` 同。
* 六个站点的 `r4..r7`(及 `r13`) 实际装入值，全部逐条反汇编得到。

**推断（强，但属读代码而非实测执行）**
* `r4`：调用侧结果指针（`int` 后 `st r4,r13` 回填 `[r4]`；handler 不读 r4）。
* `TCB+0x20 <- R13`（`0x41EC8 sth`）：R13 在 `wai_flg` 里非超时，暂按“保存输出指针/等待上下文”理解。

**未定**
* `wai_flg` 满足路径把位模式写到 `[SP+0x38]`（`0x41B78`，R15 基址）—— 这一槽对应哪个
  被压栈寄存器未逐位核对（`stm0/stm1` 压栈次序未在本轮实测），因此“结果如何回到 r13”
  的具体回填路径未定；但**不影响 r7 的判定**。
* `0x41B64 ld [r14+0x28]` / `cmp2 #-1` 这段“唤醒后复查”读的 TCB 字段语义未定。
* `twai_flg` 里 `[SP+0x28]`（`0x41C08` 读进 r10 再与 -1 比）与 `[SP+0x34]`（r13）
  在 `0x175270` 站点因 `mov r8,r13` 两槽都等于 -1，无法据此区分两槽归属；超时=R13
  由 `properties` + `0x198504(r13=0x50)` + `0x175268(mov r8,r13)` 三点共同支持。

---

## 五、对“永久阻塞”判断的影响

* **定性不变**：`wai_flg(…, r7=2)` 就是 `wfmode=2`（OR 等待、不清位），
  条件不满足时会真正入等待队列（`0x41EBA` 把该 TCB 挂到对象 `+0x04` 链，
  `0x4188E` 更新就绪位图）并请求重调度。所以“一直阻塞到 `set_flg`”是对的，
  **不需要**把结论改写成“模拟器缺 2 tick 超时”。
* 真正要盯的模拟器缺口是**有没有实现这条入队 + 唤醒**（`emu/frbox/bflag.py` 已按
  “登记等待 → 请求重调度 → 复查”建模），而不是超时；`twai_flg` 的超时路径才涉及
  `0x40CBE` 时间队列。

---

## 复现

```bash
cd emu
python3 fr_dis.py 0x41B0A 0x41BEA      # sys_wai_flg
python3 fr_dis.py 0x41BEA 0x41C9A      # sys_twai_flg
python3 fr_dis.py 0x1984F0 0x19850A    # 0x198504 站点（twai_flg）
python3 fr_dis.py 0x12214C 0x122160    # 0x12215C 站点（wai_flg）

cd ../qemu-fr
python3 tools/svc_table.py ../data/B3000111.bin --svc 0xD2 0x56 0x96
```
