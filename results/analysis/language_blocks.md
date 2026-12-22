# D300 固件 15 套界面语言资源盘点（语言切换第一阶段）

固件 `data/B3000111.bin`（基址 `0x40000`，大端）。全部结论为**静态解析 + 运行期探针**
双重取证；工具 `qemu-fr/tools/lang_blocks.py`（纯 Python，可重复生成
`results/analysis/artifacts/language_blocks.json`），动态探针 `qemu-fr/tools/probe_lang.sh`。

---

## 一、语言选择机制（已定位到函数级）

| 组件 | 地址 | 作用 |
|---|---|---|
| 语言表装载器 | `0x19C3A4` | 入参 `r4` = 语言槽 0..14；用 `jump table 0x1CFAB0`（15 项）分派；先检查首表首字节非零，然后把 **4 张字符串表基址**写入 `u32[0x9F5B65FC+4/+8/+0xC/+0x10]` |
| 设置读取包装 | `0x21A228` | 读设置字节 `u8[0x9F595AB0]`，取 bits 3..7（`>>3`，≥15 时强制改 bits 3..6=1），再经 `u16[0x1C8934 + (id*2)]` 映射成语言槽（15 项置换 `[2,3,4,...,14,0,1]`），调 `0x19C3A4` |
| 设置字段 | `0x9F595AB0` bits 3..6 | 4 位语言编号（设置界面写入口 `0x178B8A`：`(old & 0x87) | (r8 << 3)`，`r8` 为 0..15） |
| 映射表 | `0x1C8934`（u16×15） | `[2,3,4,5,6,7,8,9,10,11,12,13,14,0,1]`（设置编号→语言槽） |
| 当前生效四表 | `0x9F5B65FC +4..+0x10` | step 1.4M 的 RAM（`~/d300work/ram_5b.bin`）里是 `0x406BF0/0x406BD4/0x4067B8/0x406180` = **语言槽 13（日本語）** |

### 15 套语言（语言槽 → 4 张表）

| 槽 | 语言 | case 地址 | 4 张字符串表基址 | 首表首条样例 |
|---|---|---|---|---|
| 0 | Polski | `0x19C3EA` | `0x43A698`, `0x43A67C`, `0x43A260`, `0x439C28` | `MENU ODTWARZANIAUsuwanie zdj` |
| 1 | Suomi | `0x19C424` | `0x3CB220`, `0x3CB204`, `0x3CADE8`, `0x3CA7B0` | `TOISTOVALIKKOPoistaToistokan` |
| 2 | Deutsch | `0x19C45E` | `0x390B90`, `0x390B74`, `0x390758`, `0x390120` | `WIEDERGABEL..schenWiedergabe` |
| 3 | English | `0x19C498` | `0x3A68B0`, `0x3A6894`, `0x3A6478`, `0x3A5E40` | `PLAYBACK MENUDeletePlayback ` |
| 4 | Espanol | `0x19C4D2` | `0x3B760C`, `0x3B75F0`, `0x3B71D4`, `0x3B6B9C` | `MEN.. REPRODUCCI..NBorrarCar` |
| 5 | Francais | `0x19C50C` | `0x3DD8A8`, `0x3DD88C`, `0x3DD470`, `0x3DCE38` | `MENU VISUALISATIONEffacerDos` |
| 6 | Italiano | `0x19C546` | `0x3F2BE8`, `0x3F2BCC`, `0x3F27B0`, `0x3F2178` | `MENU DI VISIONE PLAYCancella` |
| 7 | Nederlands | `0x19C58C` | `0x428014`, `0x427FF8`, `0x427BDC`, `0x4275A4` | `WEERGAVEMENUWissenWeergavema` |
| 8 | Portugues | `0x19C5D2` | `0x44F0A4`, `0x44F088`, `0x44EC6C`, `0x44E634` | `MENU REPRODU....OEliminarPas` |
| 9 | Russkij | `0x19C618` | `0x4638C8`, `0x4638AC`, `0x463490`, `0x462E58` | `........ ............ ......` |
| 10 | Svenska | `0x19C65E` | `0x482B94`, `0x482B78`, `0x48275C`, `0x482124` | `VISNINGSMENYRaderaVisningsma` |
| 11 | Chinese-A | `0x19C69E` | `0x384828`, `0x38480C`, `0x3843F0`, `0x383DB8` | `.!...!.....!.!......... .!.!` |
| 12 | Chinese-B | `0x19C6D6` | `0x4947D4`, `0x4947B8`, `0x49439C`, `0x493D64` | `././.0.-.-.1./././.-.../.1.0` |
| 13 | Japanese | `0x19C70E` | `0x406BF0`, `0x406BD4`, `0x4067B8`, `0x406180` | `............................` |
| 14 | Korean | `0x19C746` | `0x418514`, `0x4184F8`, `0x4180DC`, `0x417AA4` | `...%.$ .$.#.$.%...%.$ .&.# .` |

- 每槽 4 张表：表 0/1/2/3 都是**字符串指针表**，指向该语言的文案池（控制前缀：
  `0x01/0x02/0x03` 分隔/样式；日/中/韩为 2 字节字形码 + `0x0f07` 转 ASCII）。
- 语言名辨认依据：各表首条文案（如槽 2 `WIEDERGABE`、槽 3 `PLAYBACK MENU`、槽 5
  `MENU VISUALISATION`、槽 10 `VISNINGSMENY`、槽 13 日文字形码、槽 11/12 CJK 字形码、
  槽 14 谚文字形码带空格分词）。槽 11/12 为简/繁两种中文变体，未进一步区分。
- 4 张表 + 表头校验规则：装载器先取首表表头指针 `u32[table0]` 指向的字符串的首字节，
  为 0 则不装载（保留旧表）。

---

## 二、动态验证（probe_lang.sh，单实例串行）

`probe_lang.sh` 沿 `call-on-pc` 机制：从空闲点 `0x407DC` 把 `TARGET`（`r4=ARG4`）
伪调用，返回地址设成 `RET=0x1FB206`（播放入口屏幕 step），12M 步后 dump 帧缓冲。
播放屏 `0x1FB206 + C=0x9F5BDD30`（标题 `-- 未登録 [OK]`，基线 FB0 非零 136,361，
md5 `2d0880ad6939`）：

| 调用 | 结果 | 结论 |
|---|---|---|
| `TARGET=0x19C3A4 r4=13` | **逐像素等于日文基线**（FB0 136,361，md5 相同） | 装载器 + 调用方式正确；槽 13 = 日本語 |
| `TARGET=0x19C3A4 r4=11` | 标题 `未登□`（FB0 136,399） | CJK 字形码可走同一渲染器；末字在日文字库缺字 |
| `TARGET=0x19C3A4 r4=12` | 标题 `未登□`（另一样式缺字，FB0 137,209，另存 `screens/lang_probe_idx12_cn_fb0.png`） | 同上，另一种中文变体 |
| `TARGET=0x19C3A4 r4=0/3/14` | 标题 `-- □□□`（FB0 136,220，三者逐像素相同，另存 `screens/lang_probe_idx3_tofu_fb0.png`） | 表确实换成了目标语言（见下），但拉丁/谚文字符未命中字体 → 缺字框 |
| `TARGET=0x21A228`，poke `9F595AB0:6800`（id=13） | dump `0x9F5B6000`：`+0x600..+0x60C` 四表变为 `0x43A698/0x43A67C/0x43A260/0x439C28`（槽 0 = Polski） | 设置字节 bits3..6 → 映射表 → 语言槽 全链路实证 |
| `TARGET=0x19C3A4 r4=0` 后 dump 同区 | 与上者字节完全一致（md5 `175b4bfccee7`） | 直接调用与包装路径结果一致 |

### 尚未打通：拉丁/韩文界面的字体渲染

- 换表后标题 3 个字形的像素与日文不同、且 0/3/14 三个不同语言的画面**逐像素相同**，
  说明字符串已变成对应语言（ASCII/谚文），但屏幕路径仍按 CJK 字形码取字模，取不到
  就画缺字框。要得到真正的英文界面，还缺**字体/编码模式切换**（另一个全局或初始化
  调用）；`0x19C3A4` 只切 4 张字符串表，`probe_lang.sh` 目前只改了表与设置字节。
- 观察：step 1.4M 的 RAM 里设置字节为 `0x09`（id=1 → 映射槽 3 = English），但当前
  生效四表是槽 13（日本語）——说明开机默认把日文表写进了 `0x9F5B65FC`，与该设置字节
  的读取路径并非同一时刻/同一来源，后续可从 `0x178B8A`（设置界面改语言）整链复现定位
  字体初始化。

---

## 三、文件

- `qemu-fr/tools/lang_blocks.py`（新增）→ `results/analysis/artifacts/language_blocks.json`
- `results/analysis/language_switch.md` / `artifacts/language_switch.json`（动态探针矩阵）
- 证据图：`screens/lang_probe_idx3_tofu_fb0.png`（拉丁/韩文未进字体）、`screens/lang_probe_idx12_cn_fb0.png`（CJK 可渲染）
