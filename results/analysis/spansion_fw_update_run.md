# Spansion S29GL064A profile 下固件升级全流程实跑

日期：2026-12-22　分支：`agent-upgspn`（工作树 `wt-upgspn`，基线 main@1da88c4）
固件：`data/B3000112.bin`（MD5 `ea018ff5c0e3dc9f9443a320eaffa115`，7MB，基址 `0x40000`）
QEMU：`/home/poohfch/qemu-w1/build-fr/qemu-system-fr`（main@1da88c4 已含 `D300_FLASH_PROFILE=spansion_gl064a`，本轮**未改** `qemu-fr/hw/fr/d300_flash.c/.h`）
测试镜像工作目录：`~/d300work`（4.3GB 稀疏 FAT32 镜像 + 8MB 稀疏 flash 镜像）

改动范围（仅探针与本报告，未改 ROM/镜像/模型/文档/闸门）：
- `qemu-fr/tools/probe_fw_update.py`：新增 `parse_flash_profile()` / `flash_profile_env()`（`--flash-profile` 或环境变量 `D300_FLASH_PROFILE`，默认 `sst` 时完全不传，行为零变化）。
- `qemu-fr/tools/probe_fw_update_full.py`：支持 `--flash-profile spansion_gl064a`；新增 6s1–6s3 三条 Spansion 分支断言（SST 默认路径断言与输出文本不变）。
- `qemu-fr/tools/probe_fw_update_ac50.py`：支持 `--flash-profile spansion_gl064a`；按 profile 切换 S1.10/S1.11/S1.12 期望（通用解锁地址、store PC、64KB 擦除日志），新增 S1.16；S1.9/S2.3 增加 profile 日志核对（SST 默认路径 27 项不变）。
- `results/analysis/spansion_fw_update_run.md`（本报告）。

---

## 1. 结论摘要

1. **固件升级全流程在 Spansion profile 下自然跑通，模型无需补语义**：
   - `probe_fw_update_full.py --flash-profile spansion_gl064a`：**18 行 PASS / 0 FAIL**（P0–P2 + 编号 1–11 + 6b + 6s1–6s3）。
   - `probe_fw_update_ac50.py --flash-profile spansion_gl064a`：**PASS=28 FAIL=0**（原 27 项 + S1.16）。
   - 两条流程均**未改 ROM、未改测试镜像语义**：ac50 S1.3 确认记录区 ROM 包装 `0x14E5F0/0x14E602` 运行态==原固件字节；S1.7 新 flash 8MB 镜像低 7MB 逐字节等于修改版源（`Ver.1.13 `，CRC `0xd3a6`），上 1MB 记录区自然落盘。
2. **静态路径与既有一致**：固件 `0x28119C` 的 ID 判断 `(read & 0xFFFF0000) == 0x00BF0000` 对 Spansion `0x0001227E` 为假，`0x9F58F344=0`；随后擦除（`0x2816C8`）与编程（`0x2817A6`）均转入 `0x40AAA/0x40554` 通用解锁 + `0x281832` DQ7/DQ5 轮询分支。模型既有低 11 位字地址别名同时命中 SST 字节地址 `0x4AAAA/0x45554`（ID 检查/F0 复位）与 AMD 通用地址 `0x40AAA/0x40554`（擦/写/复位），`0x30` 按 R3 top-boot 64KB 扇区布局擦除，**行为正确，无缺口**。
3. **SST 默认路径零回归**：
   - `probe_fw_update_full.py`（不加参数）：PASS，输出仍为“全部成立（12 项）”（15 行 PASS，文本与改前一致）。
   - `probe_fw_update_ac50.py`（不加参数）：**27/27 PASS**。
   - `probe_flash_model.py`：**98/98 PASS**（含 O21/O22 默认关负对照）。
   - `probe_fw_update.py`：**8/8 PASS**。
4. **关键运行证据（Spansion）**：
   - 启动日志：`器件 profile=spansion_gl064a（…ID=0001/227E/2210/2201，解锁 0x40AAA/0x40554，0x30 扇区=64KB+顶部8x8KB…）`；ID 读回 `0001/227e/2210/2201`（ac50 S1 轮共 3 次 ID 读，S1.16）。
   - 存储序列（ac50 S1.10）：`#1–#4 = 0x4AAAA:AA, 0x45554:55, 0x4AAAA:90, 0x40AAA:F0`（ID 检查/F0 复位）；`#5–#10 = 0x40AAA:AA, 0x40554:55, 0x40AAA:80, 0x40AAA:AA, 0x40554:55, 0x740000:30`（通用解锁 + 记录区 64KB 擦除）；后续编程为 `0x40AAA:AA, 0x40554:55, 0x40AAA:A0` → 数据写（`#13` PC `0x9F58C27C`，`#14` 数据写 PC `0x9F58C296`）。
   - store 来源 PC（S1.11）：ID 检查 `0x9F58BC3E` / `0x9F58BC72`，记录区擦除 `0x9F58C196`，编程解锁 `0x9F58C27C`，编程数据 `0x9F58C296`。
   - 擦除日志（Spansion，`len=0x10000`，64KB 扇区）：ac50 S1 前 16 条 = `0x740000/0x750000/0x760000/0x770000`（记录块 A/B + 索引表，各 1×64KB）→ `0xE0000` → `0x40000..0xD0000`（10 扇区）→ `0x120000`（第 16 条）；全流程合计 4 + 109 = 113 扇区（主升级 `0xE0000` 1 + `0x40000..0xE0000` 10 + `0x120000..0x740000` 98），日志按既有规则仅打印前 16 条（113<256）。full 探针首条为 `擦除扇区 0x000e0000 len=0x10000（Spansion，第 1 次）`。
   - 编程总量：2,162,688 次半字编程（与 SST 路径一致；记录区首条 `0x740000=0000`、`0x740002=00f0`，第 65536 次 `0x0013447a=1084`，第 2162688 次 `0x00044cf8=aa89`）。
   - 记录区（S1.14/S1.15）：`0x740000`/`0x750000` 各写入 24100B（`aa550001`/`aa550002` 仅末字节异），索引表 `0x760000/0x770000` 为 24B `aa550001/aa550002`；`upper_nonff=48248`。
   - 持久化重启（S2.0–S2.4）：8MB 镜像 `D300_FLASH_BOOT=1` 无 `-bios` 冷启动，复位 PC=0x40000、版本串 `Ver.1.13`、记录区可读、flash 文件保持 8MB。
   - 全程无 `FR-FLASH: 忽略非命令写`，无 `WARNING store while busy`/忙时写失步。

---

## 2. 静态证据（固件 B3000112.bin）

| 地址（ROM） | 逻辑 |
|---|---|
| `0x28117C`/`0x28119C` | ID 检查：`AA@0x4AAAA, 55@0x45554, 90@0x4AAAA` → 读 32 位 `0x40000` → `(read & 0xFFFF0000)==0x00BF0000` 置 `0x9F58F344=1`，否则为 0；随后 `F0@0x40AAA`。Spansion 读回 `0x0001227E` → 置 0。 |
| `0x2816C8` | 擦除入口：读 `0x9F58F344`；非 0 走 SST `0x4AAAA/0x45554` 分支（`0x28172C` 起，按 4KB 步进循环）；为 0 走 `0x40AAA/0x40554` 通用分支：`AA 55 80 AA 55 30@SA` → `call 0x281832`（DQ7 轮询）。 |
| `0x2817A6` | 编程入口：读 `0x9F58F344`；为 0 走通用分支：`AA@0x40AAA, 55@0x40554, A0@0x40AAA`，延时槽 `sth` 写数据 → `0x281832` 轮询（`flag!=0` 只看 DQ7；`flag==0` 在 DQ7 不匹配时查 DQ5 位 0x20、重读再判）。 |
| `0x281832` | DQ7/DQ5 轮询：读 `[r4]`，`(read & 0x80) == (r5 & 0x80)` 即完成；Spansion 分支（`0x9F58F344==0`）额外判 DQ5。同步模型下擦/写后立即返回最终数据（擦除为 0xFF、编程为目标字），DQ7=1 立即通过；失败注入时 `err_latched` 置 DQ5=1。 |

模型侧只需既有低 11 位字地址掩码 `0x7FF`（`0xAAAA→0x5555→0x555`、`0x5554→0x2AAA→0x2AA`；`0xAAA→0x555`、`0x554→0x2AA`）与 R3 top-boot 扇区布局（低 7MB 为 64KB 扇区）即可覆盖上述全部分支；实测亦验证无“忽略非命令写”，故 `d300_flash.c/.h` 本轮不改。

---

## 3. 复现命令

```bash
# Spansion profile 全流程实跑
QEMU=/home/poohfch/qemu-w1/build-fr/qemu-system-fr \
  python3 -u qemu-fr/tools/probe_fw_update_full.py --flash-profile spansion_gl064a
QEMU=/home/poohfch/qemu-w1/build-fr/qemu-system-fr \
  python3 -u qemu-fr/tools/probe_fw_update_ac50.py --flash-profile spansion_gl064a

# SST 默认路径回归（不传参数 / 不设 D300_FLASH_PROFILE）
QEMU=/home/poohfch/qemu-w1/build-fr/qemu-system-fr \
  python3 -u qemu-fr/tools/probe_fw_update_full.py
QEMU=/home/poohfch/qemu-w1/build-fr/qemu-system-fr \
  python3 -u qemu-fr/tools/probe_fw_update_ac50.py
QEMU=/home/poohfch/qemu-w1/build-fr/qemu-system-fr \
  python3 -u qemu-fr/tools/probe_flash_model.py
QEMU=/home/poohfch/qemu-w1/build-fr/qemu-system-fr \
  python3 -u qemu-fr/tools/probe_fw_update.py
```

也可用环境变量 `D300_FLASH_PROFILE=spansion_gl064a` 代替 `--flash-profile spansion_gl064a`（优先级：命令行 > 环境变量 > 默认 `sst`）；`sst` 时探针不向 QEMU 传 `D300_FLASH_PROFILE`，保持原默认路径完全不变。

---

## 4. 断言数与回归汇总

| 探针 | Spansion 实跑 | SST 默认回归 |
|---|---|---|
| `probe_fw_update_full.py` | **18 行 PASS / 0 FAIL**（P0–P2、1–11、6b、6s1–6s3） | PASS（15 行；编号 12 项，文本不变） |
| `probe_fw_update_ac50.py` | **PASS=28 FAIL=0**（原 27 + S1.16） | **PASS=27 FAIL=0** |
| `probe_flash_model.py` | —（模型未改，O17–O22 已覆盖 Spansion profile/时序语义） | **98/98 PASS** |
| `probe_fw_update.py` | — | **8/8 PASS** |

---

## 5. 遗留边界

1. **时序模式未做整流程实跑**：Spansion 下的 `D300_FLASH_TIMING=1` + `D300_FLASH_TIMING_PROFILE=spansion` 单算子语义已由 `probe_flash_model.py` 的 O 段断言覆盖；整流程同步模型无需等待，未再跑 0.5s×113 擦除 + 2.16M 半字编程的虚拟耗时全流程。固件 `0x281832` 的 DQ5 轮询分支在同步模型中不会进入 DQ5=1 子路径（仅在故障注入时置位），本轮未新增 Spansion 故障注入用例。
2. **故障/负路径探针未参数化 profile**：`probe_fw_update_faults.py` / `probe_fw_update_negative.py` 仍按 SST 默认路径运行（负路径不触达擦/写，故障用例的 DQ6 忙轮询为 SST 语义）；Spansion 的 `D300_FLASH_PROG_FAIL_AT`/`ERASE_FAIL_AT`/`POWEROFF_AT_ERASE` 组合未单独跑。
3. **既有边界沿用**：CFI 偏移按既有模型约定（固件升级流程不读 CFI）；8MB flash 模型仅覆盖 x16 字访问与命令子集，未扩展其它非升级路径命令。