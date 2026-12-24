# `data/` 固件与逆向资料说明

| 文件 | 说明 | 来源 / 链接 |
| --- | --- | --- |
| `B3000112.bin` | **D300 1.12B 修改版固件**（7,340,032 字节；64GB FAT32 修复 v3，相对 1.11B 改动 246 字节；CRC-16/XMODEM `0xA4A1`；SHA-256 `5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`） | **[D300 1.12b - 64GB FAT32 patch v3 (B3000112) 发布页](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3)**（下载/版本说明以该 release 为准） |
| `B3000111.bin` | 官方 D300 B 段 1.11B 固件（7,340,032 字节） | 仅用于兼容性分析与差分审计 |
| `A3000111.bin` | 官方 D300 A 段固件（524,290 字节） | 仅用于兼容性分析 |
| `firmware-archive/` | **D300 全版本固件存档**：`v1.02`（仅 A 段）、`v1.03`、`v1.10`、`v1.11`（A/B 双段），含版本谱系、升级说明与来源 | 合并自 [D300-firmware-analysis/firmware-archive](https://github.com/Pinksert/D300-firmware-analysis/tree/main/firmware-archive)，详见 [`firmware-archive/README.md`](firmware-archive/README.md) |
| `d300_b.asm` | B 段反汇编资料 | 仓库分析资料 |
| `realos-systemcalls.properties` | RealOS 系统调用编号表 | 仓库分析资料 |

> `data/B3000112.bin` 与上述 release 中的 `B3000112.bin` 为同一修改版固件（SHA-256 一致）；
> 本仓库保留该文件用于本地 QEMU 探针与 `gate_all.sh` 回归，发布与更新信息以
> [d300-112b-v3](https://github.com/Pinksert/D300-64GB-FAT32-analysis/releases/tag/d300-112b-v3) 为准。
> 全量字节差异审计见 [`docs/b3000112-diff-audit.md`](../docs/b3000112-diff-audit.md)。
> 上述 `data/*.bin`（含 `B3000112` 修改版）仅用于本地 QEMU 探针与回归研究，不提供分发许可保证，合规性由使用者自行判断。
