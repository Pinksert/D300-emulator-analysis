# `data/` 目录说明

本目录集中存放 D300 固件镜像、全版本固件存档和逆向分析资料。根目录保留当前开发基线的旧路径（仓库内 260+ 处脚本/文档/闸门引用，**请勿移动或改名**）；历史版本统一归档在 `firmware-archive/`。

## 目录结构

```text
data/
├── README.md                         # 本索引
├── SHA256SUMS                        # data/ 下全部 *.bin 的 SHA-256 清单
├── A3000111.bin                      # 当前开发基线：A 段 1.11
├── B3000111.bin                      # 当前开发基线：B 段 1.11
├── B3000112.bin                      # 1.11B 修改版（64GB FAT32 修复 v3）
├── d300_b.asm                        # B 段反汇编资料
├── realos-systemcalls.properties     # RealOS 系统调用编号表
└── firmware-archive/                 # 全版本固件存档（v1.02–v1.11）
    ├── README.md                     # 版本谱系、升级内容、来源与安装说明
    ├── versions.json                 # 机器可读版本清单（文件、大小、SHA-256）
    ├── SHA256SUMS                    # 存档内 *.bin 的 SHA-256 清单
    ├── v1.02/A3000102.bin            # 仅 A 段（B 段仍为 1.00）
    ├── v1.03/A3000103.bin、B3000103.bin
    ├── v1.10/A3000110.bin、B3000110.bin
    └── v1.11/A3000111.bin、B3000111.bin
```

## 当前开发基线（根目录，兼容路径）

| 文件 | 大小 | SHA-256 | 说明 |
| --- | ---: | --- | --- |
| `A3000111.bin` | 524,290 | `05a8e82da564e6efad7ba59737d764edd0b2c18e59da61e6d58c2ef9c9802311` | 官方 A 段 1.11，仅用于兼容性分析 |
| `B3000111.bin` | 7,340,032 | `21af31a47cb3b1d3137ed655da1c20cce9f6a1b53b4ee3a7f3ff2a4f0f91b574` | 官方 B 段 1.11，仅用于兼容性分析与差分审计 |
| `B3000112.bin` | 7,340,032 | `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61` | **1.12B 修改版**（64GB FAT32 修复 v3，相对 1.11B 改动 246 字节，CRC-16/XMODEM `0xA4A1`） |

> `B3000112.bin` 与 [d300-112b-v3](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3) 发布页文件一致；全量字节差异审计见 [`docs/b3000112-diff-audit.md`](../docs/b3000112-diff-audit.md)。

## 历史版本存档（`firmware-archive/`）

合并自 [D300-firmware-analysis/firmware-archive](https://github.com/Pinksert/D300-firmware-analysis/tree/main/firmware-archive)，完整更新说明见 [`firmware-archive/README.md`](firmware-archive/README.md)。

| 版本 | 发布日期 | A 段 | B 段 | 主要更新 |
| --- | --- | --- | --- | --- |
| 1.02 | 2008-02-18 | `A3000102.bin` | —（B 仍为 1.00） | 修复慢于 8 秒快门拍摄时的图像垂直条纹 |
| 1.03 | 2008-07-02 | `A3000103.bin` | `B3000103.bin` | 修复电池指示灯误闪 |
| 1.10 | 2008-10-30 | `A3000110.bin` | `B3000110.bin` | 21 项功能增强与问题修复 |
| 1.11 | 2013-05-21 | `A3000111.bin` | `B3000111.bin` | 末版，新增 AF-S 800mm f/5.6E FL ED VR 支持 |

**关于重复文件**：根目录的 `A3000111.bin` / `B3000111.bin` 与 `firmware-archive/v1.11/` 中的副本 SHA-256 完全一致。为了让存档自身保持“版本完整、可独立校验”，同时不破坏仓库内既有脚本对根目录旧路径的引用，两处均保留；如需节省空间可只保留一份，但必须同步更新所有引用。

## 校验

各清单使用标准 `sha256sum` 格式：

```bash
cd data
sha256sum -c SHA256SUMS

cd data/firmware-archive
sha256sum -c SHA256SUMS
```

`firmware-archive/versions.json` 为同一批文件的机器可读清单，便于批量差分、脚本遍历。

## 使用示例

同一版本 A/B 段应配套使用；1.02 仅有 A 段。

```bash
# 当前基线
~/qemu/build-fr/qemu-system-fr -M d300-b -bios data/B3000111.bin
~/qemu/build-fr/qemu-system-fr -M d300-a -bios data/A3000111.bin

# 历史版本（示例：1.10）
~/qemu/build-fr/qemu-system-fr -M d300-b -bios data/firmware-archive/v1.10/B3000110.bin
~/qemu/build-fr/qemu-system-fr -M d300-a -bios data/firmware-archive/v1.10/A3000110.bin
```

## 其他资料

| 文件 | 说明 |
| --- | --- |
| `d300_b.asm` | B 段反汇编资料 |
| `realos-systemcalls.properties` | RealOS 系统调用编号表 |

## 来源与合规

- `data/A3000111.bin`、`data/B3000111.bin` 及 `firmware-archive/` 内官方固件版权归尼康（Nikon）所有，仅用于兼容性分析、学习与研究，请勿用于商业或侵权行为；如需对外分发请自行评估并移除。
- `data/B3000112.bin` 为社区修改版，发布与更新信息以 [d300-112b-v3](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3) 为准。
- 上述 `data/**/*.bin` 仅用于本地 QEMU 探针与回归研究，不提供分发许可保证，合规性由使用者自行判断。