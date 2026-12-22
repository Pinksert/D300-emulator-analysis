# 语言切换动态探针（probe_lang.sh）结果

详见同目录 `language_blocks.md`（机制 + 15 语言表）与 `artifacts/language_switch.json`（机器可读矩阵）。

`qemu-fr/tools/probe_lang.sh STEPS TAG [CTX] [TARGET] [ARG4] [RET] [POKESET_EXTRA] [MEMADDR] [MEMLEN] [FRAME]`
在 `probe_call_ui_fb.sh` 的配置上加：可配 TARGET/ARG4/RET（做 call 链）、追加 poke-set
（≤8 组）、可 dump 任意 RAM 区；Python `start_new_session + killpg` 保证超时不遗留 QEMU。

## 关键结果

| tag | TARGET / ARG4 | 额外 poke/dump | fb0 非零 | 结果 |
|---|---|---|---|---|
| `lang_idx13` | `0x19C3A4` / 13 | — | 136,361 | 与日文基线 PNG 逐像素相同 → 装载器正确、槽13=日本語 |
| `lang_idx11` | `0x19C3A4` / 11 | — | 136,399 | 标题 `未登□`（中文 A；CJK 字形码可渲染，日文字库缺末字） |
| `lang_idx12` | `0x19C3A4` / 12 | — | 137,209 | 标题 `未登□`（中文 B） |
| `lang_idx0` | `0x19C3A4` / 0 | — | 136,220 | 标题 `-- □□□`（Polski 表已装载，拉丁字模缺） |
| `lang_en_test` | `0x19C3A4` / 3 | — | 136,220 | 同像素（English 表） |
| `lang_idx14` | `0x19C3A4` / 14 | — | 136,220 | 同像素（谚文表） |
| `lang_mem68` | `0x21A228` / 0 | poke `9F595AB0:6800`；dump `0x9F5B6000` | — | `0x9F5B6600..60C` = `43A698/43A67C/43A260/439C28`（槽0 Polski）→ 设置字节 bits3..6 路径实证 |
| `lang_mem0` | `0x19C3A4` / 0 | dump `0x9F5B6000` | — | 与上者内存完全一致（md5 `175b4bfccee7`） |

## 结论与开放项

- 已打通：语言槽装载（`0x19C3A4`）→ 4 张字符串表写入 `0x9F5B65FC`；设置字段
  (`0x9F595AB0` bits3..6) → `u16[0x1C8934]` 置换 → 槽号。
- 未打通：拉丁/韩文语言表装载后标题画成 3 个缺字框（0/3/14 逐像素相同且与日文/中文不同），
  说明屏幕 step 仍用 CJK 字形码取字模；还缺字体/编码模式切换（另一个全局或初始化调用）。
  证据图：`screens/lang_probe_idx3_tofu_fb0.png`、`screens/lang_probe_idx12_cn_fb0.png`。
