# 辅助 DMA 第二轮：自然路径核实与上游追踪（aux_dma_round2）

> 对应 KNOWN_ISSUES §一.3（辅助 DMA 通道只有设备级/模型级验证，运行期未自然驱动，P1）。
> 固件 `data/B3000112.bin`（基址 0x40000，大端）；私有构建树 `/home/poohfch/qemu-w3`。
> 本轮**未改设备模型**；所有运行期结论均可由下文命令复现。负结果如实记录，未把未接通说成通过。

---

## 0. 结论摘要

1. **基线两条探针复现成功**（私有树 qemu-w3，源码由 wt-p3 同步后重建）：
   - `probe_aux_dma_semantics.py`：**9 PASS + 10 INFO**；
   - `probe_aux_dma_writers.py`：**13 PASS + 2 INFO**。
2. **本轮新增** `probe_aux_dma_round2.py`：**5 PASS + 21 INFO**；12 个链 PC 在自然启动路径下
   reglog 命中 **0/12**（负证据，不是 PASS）。
3. **静态上游可达性**（`tools/reach.py --to <PC>`，28 条任务根）：
   - **aux3 链**（0x150DCE / 0x150F66 / 0x158FE6 / 0x15B720 / 0x142E8C）：5 个 PC 对全部任务根
     **静态不可达**；
   - **aux1/2 链**（0x13075C / 0x132986 / 0x130E16 / 0x131956 / 0x131C86 / 0x132364）：
     经**任务 2**（入口 0x1200AC）与**任务 4**（入口 0x126454）函数级静态可达；
     **0x14DDE6 静态不可达**。注意：函数级"可达"只证否不证是，不含函数指针表/计算跳转。
4. **自然触发尝试**（boot+CF 挂载、配方 A `0x00400000` 切播放菜单、配方 B `0x00080000` 动作块）：
   三场景辅助块 Wa 日志里只有启动期零写者留痕（0x120D10/0x120D18/0x120D20/0x120E6A…），
   **没有武装位（0x8000）/ GO 命令（0x4000/0x4004/0x4020/0x40A0）写**；aux3 描述符 RAM
   `0x9E6C4900..+0x22100` 非零 u32 **0 条**。
5. **模型改动**：证据不足，本轮**未改** `qemu-fr/hw/fr/d300_lcd.c` 或任何设备模型。
   零延迟完成近似的置信边界继续按既有模型注释诚实标注（见 §4.3）。

---

## 1. 复现命令与实测输出

### 1.1 环境与源码同步

私有 QEMU 树 `/home/poohfch/qemu-w3`；wt-p3 源码先同步再重建：

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/wt-p3/qemu-fr"
python3 tools/install_into_qemu.py /home/poohfch/qemu-w3
ninja -C /home/poohfch/qemu-w3/build-fr qemu-system-fr
```

### 1.2 semantics 探针（复现基线：9 PASS + 10 INFO）

```bash
cd "/mnt/d/Documents/Workbuddy/D300模拟器/wt-p3/qemu-fr"
QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
D300_QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
python3 -u tools/probe_aux_dma_semantics.py
```

实测尾部（完整日志 `results/analysis/round2_logs/semantics_r1.log`）：

```
PASS  C.1 真实序列：+0x06 武装(0x8080)→+0x02 GO(0x4020) 置完成位 0x0080；+0x02 影子留存  shadow2=4020 status=0080
PASS  [MODEL-STUB +0x00] C.2 写 +0x00 测试入口后 aux3 状态@+0x06=0x0080，其它两块仍 0  B=0080
PASS  [MODEL-STUB +0x00] C.3 真实 vec27 受理 → flag6 新增 0x20000（仅 aux3 位）  acc=1 pre=00000000 cur=00020000
PASS  [MODEL-STUB +0x00] C.4 ISR 应答后 aux3 状态 W1C 归零  st_after=0000
断言：PASS=9 FAIL=0  观测记录(INFO)=10
```

### 1.3 writers 探针（复现基线：13 PASS + 2 INFO）

```bash
QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
D300_QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
python3 -u tools/probe_aux_dma_writers.py
```

实测尾部（完整日志 `results/analysis/round2_logs/writers_r1.log`）：

```
PASS  D.0a 负对照：未武装写 +0x02=0x4020 不触发  st=0000
PASS  D.0b 负对照：武装后写 +0x02=0x0020 不触发  st=0000
PASS  D.1 0x150DCE 序列 +0x06=0x8080->+0x02=0x4020 置 status@+0x06=0x0080  B=0080
PASS  D.2 真实 vec27 受理 → flag6 新增 0x20000（仅 aux3 位）  acc=1 pre=00000000 cur=00020000
PASS  D.3 ISR 应答后 aux3 状态 W1C 归零  st_after=0000
PASS  D.4 0x150F66 序列 +0x06=0x8080->+0x02=0x40A0 经 vec27/flag6/W1C 闭环  B=0080 acc=1->2 f6=00020000 after=0000
PASS  D.5a 负对照：aux1/aux2 写 +0x02=0x0000 均不触发  F0=0000 1F0=0000
PASS  D.5b aux1 真实序列 +0x02=0x4000 经 vec27/flag4(0x100000)/W1C 闭环  F=8000 acc=2->3 pre_f4=00000000 f4=00100000 after=0000
PASS  D.5c aux2 真实序列 +0x02=0x4004 经 vec27/flag4(0x200000)/W1C 闭环  1F=8000 acc=3->4 f4=00300000 after=0000
断言：PASS=13 FAIL=0  观测记录(INFO)=2
```

### 1.4 本轮 round2 探针（5 PASS + 21 INFO）

```bash
QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
D300_QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
python3 -u tools/probe_aux_dma_round2.py
```

实测输出（完整日志 `results/analysis/round2_logs/round2_probe.log`）：

```
PASS  P0 固件版本串 = Ver.1.12
PASS  A.1 自然启动跑完 800 tick 且 fs=3 / D442 bit5
PASS  A.2 基线三块影子状态全 0
INFO  A.3 F 0x400F0000 自然启动 Wa 写笔数  2
INFO  A.3 1F 0x401F0000 自然启动 Wa 写笔数  2
INFO  A.3 B 0x400B0000 自然启动 Wa 写笔数  1
PASS  A.3 启动期零写者留痕：三块 +0x00 均有写 0 记录
INFO  A.4 aux3 描述符 RAM 0x9E6C4900..+0x22100 非零 u32 数  0
INFO  A.5 aux12_tab0 0x001BC7FC 通道基址表  0x00100000 0x00200000 0x400F0000
INFO  A.5 aux12_tab1 0x001BC804 通道基址表  0x400F0000 0x401F0000 0x9F3E2B20
INFO  B reglog 0x00150DCE 自然启动命中  hits=0 boot=True
INFO  B reglog 0x00150F66 自然启动命中  hits=0 boot=True
INFO  B reglog 0x00158FE6 自然启动命中  hits=0 boot=True
INFO  B reglog 0x0015B720 自然启动命中  hits=0 boot=True
INFO  B reglog 0x00142E8C 自然启动命中  hits=0 boot=True
INFO  B reglog 0x0013075C 自然启动命中  hits=0 boot=True
INFO  B reglog 0x00132986 自然启动命中  hits=0 boot=True
INFO  B reglog 0x00130E16 自然启动命中  hits=0 boot=True
INFO  B reglog 0x00131956 自然启动命中  hits=0 boot=True
INFO  B reglog 0x00132364 自然启动命中  hits=0 boot=True
INFO  B reglog 0x00131C86 自然启动命中  hits=0 boot=True
INFO  B reglog 0x0014DDE6 自然启动命中  hits=0 boot=True
INFO  B 链 PC 自然启动命中合计  hits=0/12 PC
PASS  B 自然启动会话均正常跑完
INFO  B 自然启动 0 命中（负证据）  zero_hits=True
汇总：PASS=5 FAIL=0 INFO=21
```

> 口径说明：A.2/A.3 是可失败断言（影子全 0、零写者留痕）；B 段 12 条命中数是观测记录（INFO），
> 0 命中代表"自然流程未触达"，不计 PASS。

---

## 2. 静态上游追踪

### 2.1 方法与口径

- 工具：`scripts/callers_aux.py --callers <PC>`（call 站点反查）、`scripts/callers_chain.py`
  （向上链遍历）、`tools/reach.py --to <PC>`（28 条任务根函数级可达性）、`emu/fr_dis.py`（反汇编核对）。
- 函数边界 = 所有 call 目标 ∪ 28 条任务入口；"可达"只表示函数体里有 call 指向目标，
  **不保证运行时走进那条分支**。静态图不含函数指针表/计算跳转/事件环。
- reach 跑在 `data/B3000111.bin`；111/112 仅版本串与末尾 CRC 两处字节不同（`cmp -l` 核实），
  代码结构一致。

### 2.2 aux3 链（5 个 PC 静态不可达）

| 链 PC | 直接调用站点（func） | reach 任务根 |
|---|---|---|
| 0x150DCE | 0x159384（func 0x158FE6）；0x15C5C4（func 0x15B720） | 不可达 |
| 0x150F66 | 0x159436（func 0x158FE6）；0x15C654（func 0x15B720） | 不可达 |
| 0x158FE6 | 0x15808A（func 0x158078；walker 归并到 0x157C70） | 不可达 |
| 0x15B720 | 内部自递归站点 0x15C028 / 0x15C378；无区外静态调用者 | 不可达 |
| 0x142E8C | 0x20015A（func 0x20015A）→ 0x1FECFA（↔ 0x1FECD6 循环，上层 0x1FF920） | 不可达 |

- 0x158FE6 反汇编：RAM 描述符/对象填表助手（向表 0x1C4xxx/0x1C3xxx 写字节、从对象 r11 拷贝字段），
  在函数尾部调 0x150DCE/0x150F66；它本身不是事件入口。
- 0x142E8C 反汇编：把 10 字节描述符从 RAM `0x9F58E000` 拷入对象，调 0x13A446 提交，
  再填对象 +0x0D/+0x34/+0x36/+0x38/+0x3A/+0x3C…（命令/状态字段）。
- **上游落点**：0x142E8C 的上层 0x1FECFA/0x1FF920/0x20015A 全部落在
  `results/analysis/dev1f_region.md` 已论证的 **0x1F/0x20 不可达子系统**；该区域在现有四份轨迹
  里一条指令都没执行（dev1f §一.1）。aux3 链在本构建运行期没有任何静态 call 链能从任务根走到。

### 2.3 aux1/2 链（任务 2/4 函数级可达，0x14DDE6 不可达）

直接调用站点（`callers_aux.py --callers`）：

| 链 PC | 直接调用者（site → func） |
|---|---|
| 0x13075C | 0x130E58/0x130E66（0x130E16）；0x131B54（0x131956）；0x131CE4（0x131C86）；0x1324D8（0x132364）；0x14DE76（0x14DDE6） |
| 0x132986 | 0x1307BE/0x130810/0x130832（0x13075C） |
| 0x130E16 | 0x13075C 侧；上层 0x145710（site 0x1457B8） |
| 0x131956 | 上层 0x13075C（site 0x1309E4） |
| 0x131C86 | 上层 0x130E16（site 0x130E3C） |
| 0x132364 | 上层 0x1332BC（site 0x1332FE） |
| 0x14DDE6 | 上层 0x14DF5E（site 0x14E0E8）；**reach 不可达** |

`reach.py --to` 给出的两条任务根链（函数级）：

```
任务 2  0x1200AC → 0x1203CC → 0x14FFB0 → 0x14F024 → 0x1A1B08 → 0x1A0E80
        → 0x1466CC → 0x145710 → 0x130E16 → 0x13075C → 0x132986
任务 4  0x126454 → 0x12714E → 0x120EB2 → 0x121838 → 0x12197C → 0x12E6F8 → 0x15DDCC
```

- 0x1466CC 反汇编：调 0x12590C/0x125992，内部 0x146710 直接写主 DMA `0x40020000/0x40021000`
  （武装 0x8000 → 命令 0）；这是一段显示/成像 DMA 编排例程。
- 0x13075C 反汇编：从两个源描述对象（r9/r8）打包三段描述符到本地帧，调 0x132986 三次提交。
- 0x130E16 反汇编：按 r0>>6 索引表 0x1BD3D0 取 u8，选择描述符偏移（+0x11/+0x1C 或 +0x14），
  引用缓冲 `0x91F56B00`。

### 2.4 触发源判定：任务/事件/命令/UI 状态

| 候选触发场景 | 现有自然路径是否覆盖 | 本轮证据 |
|---|---|---|
| 开机自启任务（任务 2 0x1200AC、任务 4 0x126454） | 已覆盖（自然启动跑完 800 tick） | aux1/2 链 0 命中；中间分派被 flag/事件门控，未走到 0x130E16 |
| 实时取景 / 预览搬运（EXPEED → LCD 帧缓冲） | 未覆盖：模型无实时取景/成像链路；record 链被外部设备位挡住（record_chain.md） | 无对应自然输入路径；aux 缓冲 0x91F56B00/0x97801B00/0x977E8900 未建模（§4.3） |
| 回放 / 菜单（事件 0x00400000 切播放菜单） | 已覆盖（配方 A，FB 2569c1470806） | 辅助块 Wa 仅启动零写者留痕，无武装/GO 写 |
| 动作块回调（事件 0x00080000 → 0x24A4E6 入口） | 已覆盖（配方 B，FB 88b08e86f9d4 基线） | 回调被对话状态门字节 E3/E4 挡住，无状态写；aux 链未触达 |
| USB 枚举 / Mass Storage / MTP-PTP 传输 | 未覆盖：模型无 USB/MTP/HDMI 器件；固件对应栈在 0x1F/0x20 不可达区 | 无自然事件注入入口；设备身份未闭环（§4.1） |
| HDMI 输出扫描 | 未覆盖：模型无 HDMI 器件 | 同上 |
| 固件升级流程 | 已由既有探针覆盖（probe_fw_update_full 等） | 既有结论：升级流程 aux 链 0 命中（KNOWN_ISSUES §一.3） |

---

## 3. 0 命中原因分析（三条，按证据强度排序）

1. **aux3 链在上游不可达子系统内。** 0x142E8C ← 0x20015A ← 0x1FECFA 落在 dev1f_region.md
   论证的 0x1F/0x20 区；该区域在现有轨迹里未执行过指令。0x158FE6/0x15B720 两条链在 28 条任务根
   上同样找不到静态 call 链。⇒ 本构建运行期 aux3 没有被任何自然路径调用，与 0 命中一致。
2. **aux1/2 链虽静态可达，但分派门未打开。** 任务 2/4 体到 0x130E16 之间隔着 0x14FFB0/0x14F024/
   0x1A1B08/0x1A0E80/0x1466CC/0x145710 一串分派函数；现有自然流程（启动、CF 挂载、菜单事件、动作事件、
   升级）没有把对应 flag/事件/对话状态置位。函数级"可达"不能推出"走过"。
3. **描述符缓冲不在模型 RAM 地图内（次要约束）。** 即便链跑通，aux3 描述符 RAM 0x9E6C4900 与
   aux1/2 缓冲 0x91F56B00/0x97801B00/0x977E8900 都落在未映射空洞（§4.3），描述符字段当前无法现抓。

> 反向排除：不是"探针没挂 reglog"——12 个 PC 各自独立会话、boot 均正常；不是"辅助块没建模"——
> 设备级序列（武装/GO/完成位/vec27/flag/W1C）在两条既有探针里已闭环验证。

---

## 4. 未闭环边界（继续保留，不降级为已验证）

### 4.1 辅助通道外设身份未确证（成像/预览搬运 vs USB MS vs MTP-PTP vs HDMI）

- 固件字符串含 USB Mass Storage / MTP(PTP) / HDMI 接口字样，但**没有代码侧闭环**指认
  0x400B0000 / 0x400F0000 / 0x401F0000 各属哪个外设族（writers §167、§233）。
- 静态线索：aux1/2 通道基址表 0x1BC804 = {0x400F0000, 0x401F0000, **0x9F3E2B20(FB0)**}，
  0x1BC7FC = {0x100000, 0x200000, 0x400F0000}；0x13075C 打包的描述符引用 0x91F56B00，
  0x132986/0x132B4A 通用助手引用 0x97801B00 / 0x977E8900。这些更像显示/成像缓冲搬运，
  但无运行期证据，**不能据此定性**。

### 4.2 描述符字段归属与命令字位级含义未解码

- 描述符字段（源地址 / 目的地址 / 长度 / 步长 / 突发 / 中断使能）归属未解码；
  0x13075C 帧内槽位 -20/-18/-16/-14/-12/-10 与对象偏移 +0x11/+0x14/+0x1C 的对应关系未核实。
- 命令字 0x20（完成回写）/ 0x40 / 0x80 的位级含义未解码；aux3 GO 0x4020/0x40A0 与 aux1/2
  GO 0x4000/0x4004 的位差未解释。

### 4.3 模型 RAM 地图与零延迟完成近似

- 已建模 RAM（`qemu-fr/hw/fr/nikon_d300.c`）：
  - 0x1000–0x3FFF000（D300B_RAM 0x3F000）；0x68000000–0x68020000（kern）；
  - 0x9F800000–0x9F840000（ustk）；0x9F550000–0x9F580000（nodes）；
  - 0x9F370000–0x9F550000（vram）；0x9F580000–0x9F800000（sdram）；
  - 0x80000000–0x80800000（fwstage）。
  - **0x9E6C4900 与 0x91F56B00/0x97801B00/0x977E8900 均在空洞内**；gdb/地址空间读回为 0，
    不能当作"描述符本来就是空的"。
- **零延迟完成近似**：辅助通道当前在"武装 + GO"后立即置完成位、走 vec27/flag/W1C；
  真实传输的延迟、突发节奏、源↔目的搬运与完成中断时序均未建模。该近似只在设备级语义上验证过，
  不代表真实 DMA 时序；后续若补自然触发路径，需重新核对完成位与搬运结果。

### 4.4 静态图固有缺口

- 静态 call 图不含函数指针表、计算跳转、事件环（0x9F58DE44/48/4C + sem 14）。
  不排除 aux 链经表进入；但 dev1f §一.1 已给出运行期轨迹证据说明 0x1F/0x20 区未执行。
- sem 14 在本环境返回 -17（key_event_injection.md §1.2），真实事件环无法经信号量唤醒；
  本轮配方 A/B 走的是屏幕 step 事件字 + 回退槽注入，不是物理按键层。

---

## 5. 模型改动与闸门建议

### 5.1 本轮模型改动

**无。** 三条 aux 链均未在自然路径跑通，描述符字段/设备身份/命令位都还没有运行期证据；
按"只有证据充分才改模型"的纪律，本轮未改 `d300_lcd.c` 或任何设备模型。

### 5.2 闸门建议（供 Organizer 整合；本轮未改 gate_all.sh）

- 保留既有 `probe_aux_dma_semantics.py` / `probe_aux_dma_writers.py` 作为设备级语义闸门；
  其断言口径（SPEC/PARITY/BASELINE/STUB/INFO）维持不变。
- 建议把新增 `probe_aux_dma_round2.py` 纳入自然路径回归：它断言"自然启动就绪 + 三块影子全 0 +
  零写者留痕 + 12 会话正常跑完"，链 PC 命中数作为 INFO 负证据；后续一旦打通某条 aux 链，
  应把该链 PC 的命中从 INFO 升级为可失败断言，并补描述符 RAM/搬运结果核对。
- 审计：`python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools` 本轮通过（无恒真断言）。

### 5.3 后续可推进方向（未在本轮执行）

1. 先打通事件环 sem 14（或代写内核对象），让真实按键/菜单事件能入队；再看 aux1/2 分派门是否打开。
2. 补 aux 描述符缓冲所在 RAM 窗口（0x91F5/0x977E/0x9780/0x9E6C 区段）建模，使描述符可现抓、可核对。
3. 在 USB/MTP-PTP/HDMI 器件建模前，aux 通道外设身份只能保持"未确证"，不要在模型注释里写死归属。

---

## 6. 复现命令清单

```bash
# 0. 源码同步 + 重建（私有树 qemu-w3）
cd "/mnt/d/Documents/Workbuddy/D300模拟器/wt-p3/qemu-fr"
python3 tools/install_into_qemu.py /home/poohfch/qemu-w3
ninja -C /home/poohfch/qemu-w3/build-fr qemu-system-fr

# 1. 基线探针（两条）
QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
D300_QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
python3 -u tools/probe_aux_dma_semantics.py
QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
D300_QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
python3 -u tools/probe_aux_dma_writers.py

# 2. 本轮 round2 自然路径探针
QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
D300_QEMU=/home/poohfch/qemu-w3/build-fr/qemu-system-fr \
python3 -u tools/probe_aux_dma_round2.py

# 3. 事件分派配方 A（0x00400000 切播放菜单）/ 配方 B（0x00080000 动作块）
flock -w 120 /home/poohfch/d300work/qemu.lock timeout --foreground 30 \
  bash /mnt/d/Documents/Workbuddy/D300模拟器/wt-p3/scripts/round2_keyevt.sh \
  r2_evt400000 0040 25000000
flock -w 120 /home/poohfch/d300work/qemu.lock timeout --foreground 30 \
  bash /mnt/d/Documents/Workbuddy/D300模拟器/wt-p3/scripts/round2_keyevt.sh \
  r2_evt80000 0008 25000000

# 4. 断言静态审计
python3 qemu-fr/tools/audit_assertions.py qemu-fr/tools
```

## 7. 本轮产物

- `qemu-fr/tools/probe_aux_dma_round2.py`：自然路径复测探针（5 PASS + 21 INFO）。
- `scripts/round2_keyevt.sh`：事件分派配方 A/B 受控包装（私有 QEMU/FW，FB0 窗口核对重绘）。
- `scripts/round2_reach.sh`：12 个链 PC 的 `reach.py --to` 批量可达性脚本。
- `results/analysis/round2_logs/`：
  - `semantics_r1.log` / `writers_r1.log`（基线复现完整日志）；
  - `round2_probe.log`（本轮探针完整日志）；
  - `keyevt_A.log`（配方 A）/ `keyevt_B.log`（配方 B）；
  - `reach_chain.txt` / `chain_aux3.txt` / `chain_aux12.txt`（静态可达性原始输出）。
