# 交互式操作前端 + QEMU 运行时控制通道（live-cmd）

日期：2026-12-16　仓库：`D300-emulator-analysis`

本工作给"只有显示"的 D300 QEMU 模拟器加了一条**运行时控制通道**：外部前端（Windows 侧
`d300_view.py --op`）把按键按外部可配置的 `op_keymap.json` 变成若干条 RAM 写命令，写入
`live-cmd` 文件；WSL 侧运行中的 QEMU（`fr-cpu.live-cmd-file`）在空闲点/按步数节流读取该文件，
在**不改 PC/寄存器、不碰 MMIO** 的前提下把命令应用到客户机 RAM。默认关闭，键位语义表默认
为空骨架（不编造任何未验证的 RAM 地址）。

> 只改仓库内 `qemu-fr/` 源码/工具与本文件；**未重建 QEMU、未运行 QEMU、未 git commit**。
> 已用 QEMU 既有 `build-fr/compile_commands.json` 的编译参数（`-Wall -Werror ...`）对修改的
> `cpu.c` / `helper.c` / `translate.c` 做 `-fsyntax-only` 检查，全部通过（见 §5）。

---

## 1. QEMU 侧：`fr-cpu.live-cmd-*` 探针

### 1.1 新增属性（`target/fr/cpu.h` 字段 + `target/fr/cpu.c` `DEFINE_PROP_*`）

| 属性 | 类型 | 默认值 | 含义 |
|---|---|---|---|
| `fr-cpu.live-cmd-file` | string | `NULL`（空） | 命令文件路径；`NULL`/空字符串 = **完全关闭** |
| `fr-cpu.live-cmd-pc` | uint32 | `0x407DC` | 命中该 PC 时检查命令（`0x407DC` 是空闲任务 `bra -1` 自旋点）；传 `0` 关闭按 PC 触发 |
| `fr-cpu.live-cmd-every` | uint64 | `0` | `>0` 时额外每 N 条指令检查一次（预算递减，0=只按 PC）；作按 PC 触发的兜底（固件停在别的循环里时也能在 N 步内看到命令） |
| `fr-cpu.live-cmd-poll-ms` | uint32 | `20` | 两次读文件的最小间隔（毫秒）；`0` = 每次命中都读（不推荐） |

对应 `FRCPUState` 运行字段：`live_cmd_budget`（按步轮询剩余预算；复位 `fr_cpu_reset_hold`
里置为 `live_cmd_every`，helper 每次进入也重置）。`live-cmd-*` 均在 `end_reset_fields` 之后，
属于命令行配置，不被复位 memset 清掉。

**默认关闭 / 零开销**：`translate.c` 只在翻译期判定
`live_cmd_file != NULL && *live_cmd_file != '\0'` 才插入 helper；未设该属性时新探针不产生任何
TCG 指令。既有 `poke`/`call`/`evtat`/`tick`/`evt`/`evt2`/`regset` 等探针属性语义未改。

### 1.2 生效时机（`target/fr/translate.c`）

- **按 PC**：在 `fr_tr_translate_insn()` 收尾的探针区（原 `poke-on-pc` 块之后）追加：
  ```c
  if (unlikely(ctx->env->live_cmd_file != NULL &&
               *ctx->env->live_cmd_file != '\0' &&
               ctx->env->live_cmd_pc != 0 &&
               pc == ctx->env->live_cmd_pc)) {
      gen_helper_fr_live_cmd(tcg_env, tcg_constant_i32(pc));
  }
  ```
  该 helper 位于本条指令已生成的语义 TCG 之后、TB 收尾之前；对 `0x407DC`（单指令自旋）
  就是每圈执行一次。
- **按步数**：在 `fr_tr_translate_insn()` 末尾（`evt2` 块之后）追加预算块（仅当
  `live_cmd_every != 0` 且文件非空时翻译进去）：
  `cpu_live_cmd_budget -= 1; if (budget > 0) skip; gen_helper_fr_live_cmd(env, pc_next);`
  不做 `exit_tb` —— helper 只写 RAM，不改变 PC/寄存器，不需要重取指；预算重置在 helper
  开头（**即使随后被节流/文件未变提前返回也先重置**，否则预算停在 ≤0 会变成每条指令都调用）。
- 也在 `fr_translate_init()` 注册了 `cpu_live_cmd_budget` 的 TCGv_i64 全局映射。

### 1.3 命令文件格式（`target/fr/helper.c`，`HELPER(fr_live_cmd)`）

纯文本，LF/CRLF 均可；`#` 起为本行注释；空行忽略；数字一律十六进制（可带 `0x`），32 位无符号范围内。
操作码大小写不敏感。

| 命令 | 语义 |
|---|---|
| `W8 ADDR VAL` / `W16 ADDR VAL` / `W32 ADDR VAL` | 直接赋值（大端） |
| `OR8 ADDR MASK` / `OR16 ADDR MASK` / `OR32 ADDR MASK` | 读-改-写：`old |= MASK`（大端） |
| `AND8 ADDR MASK` / `AND16 ADDR MASK` / `AND32 ADDR MASK` | 读-改-写：`old &= MASK`（大端） |
| `ADDR:VAL16` | 简写，等价 `OR16 ADDR VAL16` |

规则与限制：

- **宽度与掩码**：W8/OR8/AND8 写 1 字节（VAL 截低 8 位）；W16/OR16/AND16 写 2 字节（截低 16 位）；
  W32/OR32/AND32 写 4 字节。
- **对齐**：`W16/OR16/AND16` 要求 `ADDR % 2 == 0`；`W32/OR32/AND32` 要求 `ADDR % 4 == 0`；
  8 位操作无对齐要求。不满足时 `error_report` 并跳过。
- **大端**：所有多字节值按客户机大端序编码/解码。
- **只写可写 RAM**：先 `address_space_translate(&address_space_memory, addr, &xlat, &plen,
  is_write, MEMTXATTRS_UNSPECIFIED)`，要求返回的 `MemoryRegion *mr` 满足
  `memory_region_is_ram(mr) && !memory_region_is_rom(mr) && !memory_region_is_ram_device(mr)`
  且 `plen >= width`（不跨区），然后才 `address_space_read()` / `address_space_write()`。
  因此 ROM、MMIO 设备寄存器、未映射地址、跨区访问都会被拒绝并 `error_report`，不会触发设备回调
  或 TB 回编。
- **不改 PC / 寄存器 / 栈**：不调用 `cpu_loop_exit`，不 `exit_tb`；TB 内后续指令/下一 TB 直接
  看到新 RAM 值。
- **行长度**：单行 ≤511 字节；整文件 ≤16384 字节（`FR_LIVE_CMD_MAX`）；超长整批忽略/单行跳过并报错。
- **一批内的执行顺序**：命令行自上而下顺序执行；某行失败只跳过该行，其余继续；没有跨行回滚。

### 1.4 读文件节流与"只处理内容变化"

`HELPER(fr_live_cmd)` 流程：

1. 若 `live_cmd_every != 0` 先重置 `env->live_cmd_budget = env->live_cmd_every`。
2. `path == NULL || *path == '\0'` 直接返回。
3. `g_get_monotonic_time()` 取微秒时间；若 `live_cmd_poll_ms != 0` 且距上次检查 `< poll_ms*1000`，
   直接返回（默认 20ms → 最多约 50 次/秒文件读，避免在 TCG 热路径做重 IO）。
4. `g_file_get_contents(path, &contents, &len, &err)` 读整个小文件（≤16KB，整读后立刻
   `g_free`；不使用 mmap/长驻句柄，前端可原子替换文件）：
   - 读失败：最多每 1 秒 `error_report` 一次（避免文件暂缺时刷屏），本次返回。
   - 过大：整批忽略；`error_report` 一次（长度变化才再报）。
   - 与上次成功应用的内容（静态 `last[FR_LIVE_CMD_MAX+1]` + `last_len`）逐字节相同：直接返回。
   - 内容有变化：先更新缓存，再逐行解析/执行。
5. 有命令被处理时输出汇总（`error_report`，stderr 始终可见）：
   `FR-LIVE: 应用命令 N 条（成功 a / 失败 b）pc=0x... steps=...`
   - 失败行/非 RAM/对齐错误：逐条 `error_report("FR-LIVE: <file>:<line>: ...")`。
   - 每条命令成功细节：`qemu_log_mask(LOG_UNIMP, "FR-LIVE: 写/OR/AND [0x...] ...")`
     （与现有探针一致，需 QEMU `-d unimp` 才输出）。

> **为什么要求内容变化**：同一按键连按两次，如果前端写入相同字节，QEMU 第二次会认为"未变化"
> 而跳过。因此前端每次写文件都加一行内容不同的注释头
> `# d300-live-cmd seq=<n> ts=<纳秒时间> key=<TOKEN>`（QEMU 忽略 `#` 注释，但内容比较能识别）。
> 另外 `ts` 保证 viewer 重启后 `seq` 从 1 重新计数也不会与旧文件内容撞车。

### 1.5 修改的 C 文件与函数清单

| 文件 | 改动 |
|---|---|
| `qemu-fr/target/fr/cpu.h` | `FRCPUState` 新增 `live_cmd_file/live_cmd_pc/live_cmd_every/live_cmd_poll_ms/live_cmd_budget` 及注释 |
| `qemu-fr/target/fr/cpu.c` | `fr_cpu_reset_hold()` 重置 `live_cmd_budget`；`fr_cpu_props[]` 注册 4 个 `live-cmd-*` 属性 |
| `qemu-fr/target/fr/helper.h` | `DEF_HELPER_2(fr_live_cmd, void, env, i32)` |
| `qemu-fr/target/fr/helper.c` | 新增 `fr_live_skip_ws/fr_live_parse_hex/fr_live_encode/fr_live_decode/fr_live_ram_io/fr_live_apply_line` 与 `HELPER(fr_live_cmd)`；include `exec/memory.h` |
| `qemu-fr/target/fr/translate.c` | `cpu_live_cmd_budget` TCGv、`fr_translate_init()` 注册、按 PC 探针块、按步预算块 |

---

## 2. 前端接线：`run-ui.sh --op` 与 `d300_view.py --op`

### 2.1 `qemu-fr/tools/run-ui.sh`

新增：

```bash
bash qemu-fr/tools/run-ui.sh --op
# 等价于 --vram + 运行时操作通道：
#   - live-cmd 文件默认 qemu-fr/tools/op_live_cmd.txt（启动前清空，避免旧命令重放）
#   - 额外 -global fr-cpu.live-cmd-file=<path>
#              fr-cpu.live-cmd-pc=0x407DC
#              fr-cpu.live-cmd-every=4096
#              fr-cpu.live-cmd-poll-ms=20
# 原有 --vram 的设备/call-on-pc/poke/evtat 配置不变

bash qemu-fr/tools/run-ui.sh --op --live-cmd /tmp/op.txt --keymap path/to/keymap.json
# 自定义 live-cmd 文件与 keymap（--keymap/--keys-file 只可配 --op；run-ui 只校验/转告，
# 实际 keymap 由 d300_view.py 读取，二者路径需一致）
```

- `--op` 隐含 `--vram=1`；可与 `--ctx`、`--n`、`--a` 等原有选项组合。
- `--live-cmd`/`--keymap|--keys-file` 只允许与 `--op` 一起用（否则退出码 2）。
- --op 启动前 `mkdir -p` 父目录并 `: > "$LIVE_CMD"` 清空。
- VNC 提示新增：`python qemu-fr/tools/d300_view.py --op --port 5901`。
- `--help` 注释行范围从 `2,24p` 改为 `2,30p` 以包含新增说明。

### 2.2 `qemu-fr/tools/d300_view.py`

新增参数：

| 参数 | 说明 |
|---|---|
| `--op` | 开启操作通道（传了 `--live-cmd` 或 `--keymap` 也自动开启） |
| `--live-cmd PATH` | 默认 `qemu-fr/tools/op_live_cmd.txt`（与 run-ui.sh 默认一致） |
| `--keymap PATH` | 默认 `qemu-fr/tools/op_keymap.json` |
| `--op-min-interval SEC` | 写 live-cmd 的最小间隔，默认 `0.02` 秒（节流；0=不节流） |
| `--op-verbose` | 打印节流等细节 |

按键路径（web 与 Tk 共用 `OpChannel`）：

1. 浏览器页面 JS / Tk 把按键转成 X keysym（原有协议不变：web `/key` POST `ks,down`）。
2. `KEYSYM_TO_TOKEN` 把 keysym 映射到规范键名：

   | 物理键 | token | keysym |
   |---|---|---|
   | ↑ ↓ ← → | `UP` `DOWN` `LEFT` `RIGHT` | `0xFF52/0xFF54/0xFF51/0xFF53` |
   | Enter | `OK` | `0xFF0D` |
   | Esc | `BACK` | `0xFF1B` |
   | Backspace | `BS` | `0xFF08` |
   | M / m | `MENU` | `0x4D/0x6D` |
   | P / p | `PLAY` | `0x50/0x70` |
   | D / d | `DELETE` | `0x44/0x64` |
   | I / i | `INFO` | `0x49/0x69` |
   | T / t | `THUMB` | `0x54/0x74` |
   | PgUp/PgDn/Home/End/Tab/Space | `PAGEUP` `PAGEDOWN` `HOME` `END` `TAB` `SPACE` | 对应 keysym |

3. `OpChannel.on_key(keysym, down)`：
   - token 不在 `KEYSYM_TO_TOKEN` 或 keymap 中无命令（`cmds` 为空）：返回 `False`，调用方仍按原路
     发 VNC keysym（`d300_ui_kbd` 在 vram 模式目前直接 return，等价无操作）。
   - keymap 里有命令：按下时写 live-cmd 文件并返回 `True`（**不再发 VNC**）；抬起时若该 keysym
     在按下集合里则消耗掉并返回 `True`（不写文件、不发 VNC）。
4. 写文件（`OpChannel._write`）：
   - 内容 = `# d300-live-cmd seq=<n> ts=<time.time_ns()> key=<TOKEN>\n` +
     `\n`.join(cmds) + `\n`；UTF-8/LF（`newline="\n"`）。
   - 先写 `live_cmd.txt.tmp` 再 `os.replace()` 原子替换，QEMU 永远读不到半截内容。
   - `--op-min-interval` 节流（默认 20ms）：窗口内的第二次按键仍视为已处理（返回 True）但
     不重复写文件（`--op-verbose` 会打印"节流丢弃"）。
   - 写失败打印 `操作通道：写 live-cmd 失败（...）`。
5. 页面在 `--op` 下提示行追加 `M 菜单 P 播放 D 删除 I 信息`。
6. `OpChannel` 启动时若 keymap 为空会明确提示：`keymap 为空，按键不会写 live-cmd 文件`。

### 2.3 `qemu-fr/tools/op_keymap.json`（默认空骨架）

字段说明：

- 顶层可为 `{"keys": { ... }}` 或平铺 `{ "UP": ... }`；以下划线 `_` 开头的键（`_comment`、
  `_command_format`、`_tokens`、`_schema`、`_example_format`）会被忽略，可放说明。
- 每个键的值可为 `{"cmds": ["命令1", "命令2", ...]}` 或直接字符串数组；键名不区分大小写
  （加载时转大写）。命令中不允许内嵌换行（会被替换成空格）。
- **默认骨架里 18 个键（UP/DOWN/LEFT/RIGHT/OK/BACK/MENU/PLAY/DELETE/INFO/THUMB/PAGEUP/
  PAGEDOWN/HOME/END/TAB/SPACE/BS）的 `cmds` 全部为空**：不编造任何未经验证的 RAM 写入；
  符合"另一队正在确定按键注入语义"的要求。

---

## 3. 如何把 keysrc / opsim 的注入配方接进 `op_keymap.json`

当前 `results/analysis/operation_sim.md`（另一队，2026-12-16）给出的已验证事实可直接用来填表：

1. **路径 A（光标/状态机级，已 8/8 PASS）**：屏幕上下文 `C = u32[0x9F5A3118]`（`run-ui.sh --op
   --ctx <C>` 指定，默认 `0x9F5BDD30`）。对固定上下文，光标/项索引字段为：
   - 列表行光标：`u16[C + 0x0C]`（retouch `C=0x9F5B66D0`、display_opts `C=0x9F5B6ED0`、
     u7bc0 `C=0x9F5B7BC0` 等已验证）；
   - 标题/当前项索引：`u16[C + 0x0E]`（quick_adjust `C=0x9F5B71F0` 已验证；部分屏幕 `+0x0C`
     与 `+0x0E` 都有可见效果）。
   例：`C=0x9F5B66D0` 时 `C+0x0C = 0x9F5B66DC`、`C+0x0E = 0x9F5B66DE`，把 `DOWN` 映射为
   `W16 0x9F5B66DC 0x0001` 即可让上下文停在行 1 的状态（绝对 SET，而非相对 +1，见下面注意）。
2. **填入步骤**：
   a. 从 `operation_sim.md`/keysrc/opsim 结果里拿"某按键应造成的**已证实** RAM 变化"；
   b. 逐条翻译成 live-cmd 命令：
      - 置位语义 → 优先 `OR16 ADDR MASK`（等价 `ADDR:MASK`），保留其它位；
      - 清位语义 → `AND16 ADDR MASK`（`MASK` 为保留位掩码，例如清 bit0 用 `0xFFFE`）；
      - 精确赋值 → `W8/W16/W32 ADDR VAL`；
      - 顺序敏感就在 `cmds` 数组里按自上而下顺序写（QEMU 顺序执行整批）；
      - 地址/数值十六进制，注意大端；`W16` 地址必须偶数、`W32` 必须 4 字节对齐
        （不对齐的 32 位写入拆成两条 `W16`）。
   c. 写入 `op_keymap.json` 对应键（如 `"DOWN": {"cmds": ["W16 0x... 0x0002"]}`），保留其它键为空；
   d. 跑 `python3 qemu-fr/tools/test_live_cmd.py`（会校验默认骨架是否仍为空、`OpChannel` 行为；
      填入后也请确保命令都符合 §1.3 语法）；
   e. 起 `run-ui.sh --op --ctx <C>` + `d300_view.py --op`，QEMU stderr 应出现
      `FR-LIVE: 应用命令 N 条（成功 N / 失败 0）`；要看逐条细节可在 QEMU 参数加 `-d unimp`。
3. **限制与后续（需要下一轮补齐）**：
   - live-cmd 只做**绝对写/OR/AND**，不能做"读旧值 +1/-1"的相对操作；`DOWN` 键若每次要
     `cursor += 1`，静态 keymap 单条命令表达不了连续递增（除非每步改写 keymap 或后续通道支持
     读/加）。当前可先把某键映射为绝对 `SET:n` 的已验证状态。
   - 路径 A 只是改状态字节，固件未必自己重绘；`operation_sim.md` 的做法还需要调用屏幕 step
     `0x1FB206`（通过 QEMU 启动参数 `call-on-pc`）。live-cmd **刻意不提供函数调用**（只写 RAM），
     所以若要"按键后立即重绘"，需要另一队确定真实键扫描/事件队列语义（操作模拟的路径 C），
     或在后续扩展里给 live-cmd 增加受控的 call/重绘触发（不在本次范围）。
   - 若配方要求写 **MMIO 设备寄存器**（地址不在可写 RAM 范围），当前实现会按"只写可写 RAM"拒绝
     并 `error_report`；这类按键语义不属于本通道。
4. **QEMU 侧自测（未重建前也可做的部分）**：`test_live_cmd.py` 已覆盖命令语法/大端/对齐/
   OR-AND、keymap 骨架为空、`OpChannel` 写文件/seq/keyup/节流、源码接线；真实 QEMU 验证需等
   team-lead 统一重建注入后运行（本次按要求未重建/未跑 QEMU）。

---

## 4. 已知行为细节 / 风险点自查

- **默认零开销**：未传 `-global fr-cpu.live-cmd-file=...` 时 `translate.c` 两个插入条件都在翻译期
  为假，不生成任何 TCG 指令；`FRCPUState` 新字段都在 `end_reset_fields` 之后，原有复位/快照
  字段布局与 memset 范围不变。
- **预算重置在节流之前**：按步轮询被节流时也先重置 `live_cmd_budget`，不会出现"每步都调用 helper"。
- **不 exit_tb**：helper 只改 RAM，不改变 PC/寄存器/异常状态；不会覆盖同一 TB 后续探针
  （`evtat`/`callprobe`/`inject`/`tick`）的流程控制。
- **文件名/路径**：`run-ui.sh` 默认 `op_live_cmd.txt` 放在 `qemu-fr/tools/`（WSL 与 Windows 共用的
  `/mnt/d/...` 路径）；`--op` 启动时清空；如果同时手动在别处跑了旧 QEMU，旧进程不会读新文件
  （属性在启动时定死），重跑即可。运行期生成的 `qemu-fr/tools/op_live_cmd.txt` 是临时文件，
  可自行删除/忽略（本次未修改 `.gitignore` 等共享清单）。
- **QEMU 日志**：读失败/过大/命令错误/汇总都是 `error_report`（stderr 直接可见）；每条成功命令
  细节是 `qemu_log_mask(LOG_UNIMP)`（同既有探针，需要 `-d unimp`）。读失败日志 1 秒节流一次。
- **QEMU 日志语言**：全中文 + 十六进制，与仓库既有探针风格一致。
- **只做 RAM 的边界**：`address_space_translate` 在 helper 的 vCPU/BQL 上下文中调用（与
  `cpu.c:tlb_fill` 的用法一致；QEMU 8.2 可用），随后 `address_space_read/write` 走 RAM
  直接路径并维护 dirty 状态；ROM 判定用 `memory_region_is_rom(mr)`，避免误写 ROM。
- **行缓冲**：511 字节上限对正常命令足够；超长行报错并继续下一行。
- **静态状态**：`last`/`last_len`/节流时间/错误时间戳为单 CPU 静态变量（与 `fr_trace`/`fr_poke`
  等既有探针一致；机器只有 1 个 FR CPU）。若以后 CPU reset，文件内容未变不会重放（改文件/重写
  seq 即可重新触发）。

---

## 5. 自检结果（本机实际执行）

环境：Windows 侧 `python3`（3.13 + Pillow 13）与 WSL `python3`；QEMU 树在 WSL `~/qemu`
（只读使用其 `build-fr/compile_commands.json` 做语法检查，**未**运行 `ninja`/`rebuild.sh`/
`install_into_qemu.py`/QEMU 二进制）。

| 检查 | 结果 |
|---|---|
| `bash -n qemu-fr/tools/run-ui.sh` | 通过（LF） |
| `bash qemu-fr/tools/run-ui.sh --help` | 输出正常（含 `--op`/`--live-cmd`/`--keymap` 新说明，`-h` 在 QEMU 存在性检查前退出） |
| `python3 -m py_compile qemu-fr/tools/d300_view.py qemu-fr/tools/test_live_cmd.py` | 通过 |
| `python3 qemu-fr/tools/test_live_cmd.py`（Windows） | 4/4 PASS |
| WSL `python3 qemu-fr/tools/test_live_cmd.py`（无 Pillow，用 PIL 空壳） | 4/4 PASS |
| `json.load(op_keymap.json)` | 通过；默认所有 `cmds == []` |
| 换行符检查 | `run-ui.sh`/`d300_view.py`/`op_keymap.json`/`test_live_cmd.py`/C 文件均 LF |
| C `-fsyntax-only`（覆盖层 `/tmp/fr_overlay` + `build-fr` 的 `-Wall -Werror -std=gnu11 ...` 参数） | `cpu.c` RC 0、`helper.c` RC 0、`translate.c` RC 0（零警告） |

`test_live_cmd.py` 4 项：命令语法/大端/OR-AND 参考语义（含 7 个非法输入拒绝、CRLF、简写、
对齐）、默认 keymap 骨架为空且合法、`OpChannel` 按键→命令列表/原子写/seq+ts/keyup/未映射回退/
节流/空 keymap、源码接线静态检查（属性/helper/translate/脚本选项）。

---

## 6. 改动文件清单

- C 源：
  - `qemu-fr/target/fr/cpu.h`
  - `qemu-fr/target/fr/cpu.c`
  - `qemu-fr/target/fr/helper.h`
  - `qemu-fr/target/fr/helper.c`
  - `qemu-fr/target/fr/translate.c`
- 前端工具：
  - `qemu-fr/tools/run-ui.sh`（`--op`/`--live-cmd`/`--keymap|--keys-file`）
  - `qemu-fr/tools/d300_view.py`（`OpChannel`、`KEYSYM_TO_TOKEN`、`--op` 等参数、web/Tk 键盘路径）
  - `qemu-fr/tools/op_keymap.json`（新增，空骨架）
  - `qemu-fr/tools/test_live_cmd.py`（新增，离线自检）
- 文档：
  - `results/analysis/interactive_ops_design.md`（本文件）

未修改：`README.md`、`qemu-fr/README.md`、`artifacts/ui_gallery_manifest.json`、`probe_ui_ctx.sh`、
`gate_all.sh`、`install_into_qemu.py`、`rebuild.sh` 及其它共享文件。


---

## 5. 实测补记（team-lead 接入后，2026-12-16 凌晨）

本节覆盖前文“未重建前”的临时说明与已知问题，以这里为准：

1. **QEMU 已重建**（`tools/rebuild.sh`，`-Werror` 通过）。修掉 live-cmd 首个实测 bug：
   `fr_live_ram_io()` 里 `plen` 是 `address_space_translate()` 的入/出参，初版 `plen=0`
   会让 `*plen` 被 clamp 成 0、所有命令报“不是可写 RAM 或跨区”。现改为
   `hwaddr plen = width;` 并在 `rcu_read_lock()/rcu_read_unlock()` 内翻译；SDRAM/VRAM 写入实测成功。
2. **`run-ui.sh --op` 的 `call-ret` 改为 `0x1FB206`**（非 `--op` 的 `--vram` 仍 `0x407DC`）：
   固件事件分派（`0x1FB5C4` 改 C）后 `0x1FB206` 正常返回，必须重入自身才会绘制新上下文。
   改后实测：live-cmd 注入事件后 VNC 下一帧即为新屏幕（0.4-0.7s）。
3. **默认 `op_keymap.json` 已填入唯一实测键 `MENU`**：
   `["W32 0x9F58DEA0 0x00000000", "W32 0x9F58DEA4 0x00400000"]`
   （先清事件回退槽门槛 `0x9F58DEA0`，再写回退槽事件；`test_live_cmd.py` 改白名单校验）。
   其余键保持为空；不要填未验证地址。
4. **实时端到端自检**：`tools/live_op_selftest.py`（自动选空闲 VNC 端口、纯 Python RFB 抓帧、
   killpg）→ `results/analysis/artifacts/live_op_selftest.json` PASS：
   播放列表 `-- 未登録 [OK]`（136,361 / `88b08e86f9d4`）→ 按 MENU → 播放菜单
   （222,976 / `2569c1470806`）；已加入 `gate_all.sh`。
5. **前文“live-cmd 不能相对加减/触发重绘”的说明**：光标相对操作仍由 `op_sim.py` 离线验证；
   实时路径目前只实测了事件注入（MENU）。事件码语义见 `key_event_injection.md` /
   `live_operation.md`：`0x00400000`=切到播放菜单；`0x80000/0x800000` 在菜单屏上只会变暗；
   `0x40000000` 会跑飞（不要放进 keymap）。


---

## 6. 再补记（01:40）：相对算术命令 + 状态化 keymap + 真实 UP/DOWN

* live-cmd 新增 `ADD/SUB 8/16/32`（模宽度加减）与 `INC/ DEC 8/16/32 ADDR MAX/MIN`（饱和 ±1）；
  用于交互光标 0..16 不越界。
* `OpChannel` 支持状态化 keymap（`initial_state` + `states` + 条目 `goto`），平铺格式向后兼容；
  `op_keymap.json` 改为 `playlist`(MENU→goto menu) / `menu`(UP/DOWN) 两状态。
* `menu` 下 UP/DOWN 实测：`INC16 0x9F5B6C3C 0x0010` + 清 DEA0/写 DEA4=0x00400000 →
  md5 `3cbf21b1d7b4`（高亮第二项「再生フォルダー設定」）；`DEC16 ... 0x0000` 回到 `2569c1470806`。
* `live_op_selftest.py` 现在断言 4 步（before/MENU/DOWN/UP）全 PASS；`test_live_cmd.py` 5 项全 PASS。


---

## 7. 再补记（01:45）：OK/返回与 6 步自检

* 事件 `0x04000000` = 播放菜单确认键：光标 1 上打开文件夹子菜单（ND300/全てのフォルダー/記録中のフォルダー [OK]，
  `214,079/ed9bc2753d66`）；光标 0 上为变暗处理态。
* 子菜单中重发 MENU 事件 `0x00400000` 关闭子菜单回菜单（光标保留，`3cbf21b1d7b4`）。
* `op_keymap.json` menu 状态加入 `OK`/`MENU`；`live_op_selftest.py` 6 步全 PASS（README/文档同步）。


* **live-cmd 安全命中点（必读）**：`run-ui.sh --op` 与 `live_op_selftest.py` 现用
  `live-cmd-pc=0x139082`、`live-cmd-every=0`（屏幕事件等待循环内、call 0x138CA0 之前），
  替代旧的 `0x407DC`+每 4096 步；避免采样落到 `0x138CE0`（出队返回延迟槽）导致事件偶发被吞。
  连跑 8 次 6 步实时自检全 PASS。


---

## 8. 实测补记（03:00）：live-cmd 调用者过滤 `live-cmd-rp-lo/hi`

* 背景：`0x138CA0`（共享出队函数）是各屏幕等待包装器都会调用的点，但也被其它任务调用；
  无过滤时约 1/8 概率事件被非 UI 等待者抢先消费。`0x138D4C` 入口只执行一次（内部循环），
  不能作命中点；`0x139082` 只覆盖 `0x139076` 一条包装器，换屏/其它屏会漏。
* 机制：`translate.c` 在 `pc == live-cmd-pc` 时，若 `live_cmd_rp_lo|hi != 0`，用运行期
  `cpu_rp`（call 建立的返回地址 dr1）判断 `lo <= RP < hi` 才调用 `fr_live_cmd`。
  属性默认 0/0 = 行为与旧版完全一致；命中点变更仍只写 RAM、不改 PC/寄存器。
* `--op` 配置：`live-cmd-pc=0x138CA0`、`live-cmd-rp-lo=0x138D4C`、
  `live-cmd-rp-hi=0x139130`、`live-cmd-every=0`、`live-cmd-poll-ms=20`。
* 验证：`live_op_selftest.py` 6/6 PASS；`folder_select (0x9F5B7030)` 连续事件 3/3 应用；
  30 行 `gate_all.sh` 全绿。
