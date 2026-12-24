# Nikon D300 真机 PTP 探测报告

日期：2026-12-06
目标：验证能否通过 USB PTP 从真机读出 `0x00000000–0x0003FFFF`（256 KB Bootloader）
脚本：`emu/probe/ptp_dump_d300.py`、`emu/probe/scan_ptp_opcodes.py`

---

## 0. 一句话结论

**读不到。** 这台 D300（V1.10）通过 PTP 只暴露 44 条命令，其中没有任何一条是
"参数=地址/长度 → 返回定长数据"的读内存命令。Bootloader 不在任何可读对象里，
也不在官方固件文件里，PTP 这条路到此为止。

同时纠正了上一轮静态分析的一个关键假设：固件里 `0x1CADB0` 那张
`0x90E8–0x90F8` 厂商表**不是活的 USB-PTP 分发表**，16 条全部 stall。

---

## 1. 环境

| 项 | 值 |
|---|---|
| 设备 | `NIKON DSC D300`，VID:PID `04b0:041a`，序列号 `000007019004` |
| 固件 | `V1.10`（DeviceInfo 自报），Manufacturer `Nikon Corporation` |
| USB | 全速/高速 Bulk，`bcdUSB 0x0200`，1 配置 1 接口 |
| 接口 | Class 6 / SubClass 1 / Protocol 1（Still Image / PTP） |
| 端点 | `0x81` Bulk IN（512B）、`0x02` Bulk OUT（512B）、`0x83` Interrupt IN（8B） |
| 驱动 | WinUSB（libusb 可直接 claim；`set_configuration` 成功） |
| 主机 | Windows + Python 3.13 + pyusb 1.3.1 + libusb-package |

> Windows 上 pyusb 默认找不到 `libusb-1.0.dll`。脚本里加了 `_usb_backend()`，
> 用 `libusb_package.find_library` 兜底，无需手工拷 DLL。

---

## 2. 方法

三轮，全部只读，不写内存、不删文件、不改设置：

1. **`--device-info`**：读真机自报的 `OperationsSupported` / `EventsSupported` /
   `DevicePropsSupported`，这是唯一权威的能力清单。
2. **`--sweep LO-HI --sweep-dry`**：逐码空参问"你认不认这条命令"。
   存在但参数不对会回 `0x2006 ParameterNotSupported` / `0x201D InvalidParameter`；
   不存在的码直接 stall bulk 端点。**空参先问**是刻意的：避免带参触发副作用。
3. **`--probe-opcodes`**：对存在的码发 `[0x00040000, 16]`，把返回内容和本地
   `data/B3000111.bin` 同偏移 16 字节逐字节比。**内容一致才算读内存成立**，
   `rc=OK` 和"长度对"都不算证据。

---

## 3. 发现一：本机是 PTP 1.0 编号，`0x1000` 是保留码

第一次探测时 `GetDeviceInfo (0x1000)` 稳定 stall，而 `GetStorageIDs (0x1004)`、
`GetDevicePropDesc (0x1014)` 都正常。扫描后定位原因：

| 命令 | MTP/PTP1.1 编号 | 本机实际 |
|---|---|---|
| GetDeviceInfo | 0x1000 | **0x1001** |
| OpenSession | 0x1001 | **0x1002** |
| CloseSession | 0x1002 | **0x1003** |
| GetStorageIDs | 0x1003 | **0x1004** |
| GetDevicePropDesc | 0x1013 | **0x1014** |

本机遵循 **PIMA 15740:2000（PTP 1.0）** 编号，比 MTP 整体 +1，`0x1000` 是保留码，
所以 stall 是规范行为，不是 bug。

这与静态扫描完全吻合：`B3000111.bin` 里的标准分发表 `0x1CA028` 正好是
**19 条 `0x1001–0x101B`**，一条 `0x1000` 都没有。静态与动态互相印证。

---

## 4. 发现二：真机自报的完整能力表

`GetDeviceInfo @0x1001` 返回 **321 字节**，按字段解析后**正好消费 321/321 字节**，
说明结构解释正确（Nikon 的字符串长度字段填的是"字符数"而非规范说的"字节数"，
按 `2*n` 取才对得上）。

```
StandardVersion    100        VendorExtensionID  0x00000006 (Microsoft/MTP)
VendorExtVersion   100        VendorExtDesc      "microsoft.com: 1.0"
FunctionalMode     0
Model              D300       DeviceVersion      V1.10      Serial 7019004
```

### 4.1 标准命令 19 条

```
0x1001 GetDeviceInfo      0x1008 GetObjectInfo     0x100F FormatStore
0x1002 OpenSession        0x1009 GetObject         0x1014 GetDevicePropDesc
0x1003 CloseSession       0x100A GetThumb          0x1015 GetDevicePropValue
0x1004 GetStorageIDs      0x100B DeleteObject      0x1016 SetDevicePropValue
0x1005 GetStorageInfo     0x100C SendObjectInfo    0x101B GetPartialObject
0x1006 GetNumObjects      0x100D SendObject
0x1007 GetObjectHandles   0x100E InitiateCapture
```

### 4.2 厂商命令 25 条

```
0x90C0 0x90C1 0x90C2 0x90C3 0x90C4 0x90C7 0x90C8 0x90C9
0x90CA 0x90CB 0x90CC 0x90CD 0x90CE 0x90CF
0x9200 0x9201 0x9202 0x9203 0x9204 0x9205 0x9206
0x9801 0x9802 0x9803 0x9805
```

### 4.3 事件 13 条 / 属性 21 条 / 格式

```
Events   0x4001 0x4002 0x4004 0x4005 0x4006 0x4008 0x4009 0x400A 0x400C 0x400D
         0xC101 0xC102 0xC104                       ← Nikon 私有事件
Props    0x5001 0x5003 0x5004 0x5005 0x5007 0x5008 0x500A 0x500B 0x500C 0x500D
         0x500E 0x500F 0x5010 0x5011 0x5013 0x5018 0x501C 0x501E 0x501F
         0xD406 0xD407                               ← Nikon 私有属性
Capture  0x3801 0x3000 0x380D
Image    0x3801 0x3000 0x3001 0x380D 0x3006 0x3002
```

---

## 5. 发现三：`0x1CADB0` 那张厂商表不是活表

静态扫描在 `B3000111.bin` 的 `0x1CADB0` 找到 16 条 `0x90E8–0x90F8` 带 handler
指针的表，上一轮推测它可能是厂商扩展分发表。真机实测：

* 16 条**全部 stall**（端点直接停住，等于"固件里没有这条命令"）；
* 16 条**一条都不在** DeviceInfo 的 44 条 `OperationsSupported` 里。

所以那张表在当前 USB-PTP 通道下不生效。合理的解释：它是另一套人格
（诊断/服务模式，或 PTPIP）的命令表 —— handler 里那个 `0x9F59EE68` 会话上下文
+ `0x200F AccessDenied` 的形态也支持这个判断：**命令实现了，但被权限门挡在
分发之前**。

---

## 6. 发现四：全空间扫描结果

| 范围 | 条数 | 存在 | 说明 |
|---|---|---|---|
| `0x1001–0x100F` | 15 | 15 | 全部应答（0x1010/0x1013 未测，无参即 Reset/PowerDown） |
| `0x9000–0x90BF` | 192 | 0 | 全 stall |
| `0x90C0–0x90CF` | 16 | 14 | `0x90C5/0x90C6` stall；其余存在 |
| `0x90D0–0x90FF` | 48 | 0 | 全 stall，**含静态表里的 0x90E8–0x90F8** |
| `0x9100–0x91FF` | 256 | 0 | 全 stall |
| `0x9200–0x9206` | 7 | 7 | 存在，但都不接受 (addr,len) |
| `0x9801–0x9805` | 5 | 4 | `0x9804` stall |

### 6.1 `0x90C0` 块的参数个数与行为

| 码 | 0 参 | 1 参 | 2 参 | 判读 |
|---|---|---|---|---|
| 0x90C0 | 0x2006 | **OK** | 0x2006 | 收 1 参的 getter |
| 0x90C1 | **OK** | 0x2006 | 0x2006 | 无参动作 |
| 0x90C2 | 0x2006 | **0xA003** | 0x2006 | 收 1 参，Nikon 私有码 0xA003 |
| 0x90C3 | 0x2006 | **OK** | 0x2006 | 收 1 参的 setter/getter |
| 0x90C4 | 0x2006 | **0x2010** NoThumbnailPresent | 0x2006 | 收对象句柄取缩略图 |
| 0x90C7 | **OK, 2 字节** | — | — | GetEvent |
| 0x90C8 | **0x2019** DeviceBusy | — | — | DeviceReady |
| 0x90CA | **OK, 378 字节** | — | — | GetVendorPropCodes（185 个 `0xD0xx`/`0xD4xx`） |
| 0x90CB | **0x2019** DeviceBusy | — | — | 同类就绪查询 |
| 0x90CC | 0x2006 | 0x2006 | 0x201D | 收 2 参以上 |
| 0x90CD | 0x2006 | 0x2006 | stall | 参数形态特殊 |
| 0x90CE/0x90CF | 0x2006 | 0x201D | 0x2006 | 收 1 参但值不合法 |

> **可靠性说明**：`0x90C9`、`0x90CE` 在两次独立运行里表现不一致
> （`0x90CE` 一次回 `0x2006`、一次 stall）。原因是设备被 stall 之后 PTP 状态
> 需要恢复，紧跟其后的几条结果会被污染 —— 脚本会 `clear_halt` 并按
> TransactionID 丢弃残留容器，但不能完全消除影响。**其余条目的结论在多次
> 运行中稳定**；"不存在读内存命令"这个结论不依赖这两条（它们无论哪种表现
> 都不返回数据）。

`0x90CA` 返回的 378 字节结构：`UINT32 count=185` + 185 个 `UINT16` 属性码
（`0xD010` 起，到 `0xD407`），这是 Nikon 的 `GetVendorPropCodes`。

### 6.2 `0x9200` / `0x9800` 块

```
0x9200 空参 0x2006      0x9201 空参 0xA004      0x9202 空参 OK（无数据）
0x9203 空参 0xA00B      0x9204 空参 0x2006      0x9205 空参 0xA00B
0x9206 空参 OK（无数据）
0x9801 stall            0x9802 带参 0xA802      0x9803 带参 stall
0x9804 stall            0x9805 空参 0x2006
```

对它们统一发 `[0x00040000, 16]`：**没有任何一条返回 16 字节**，
更没有一条的返回内容等于本地镜像同偏移的 `9f 80 50 00 00 00 c0 11`。

---

## 7. 发现五：唯一的 (offset, length) 命令只能读卡上对象

`0x101B GetPartialObject` 是全表唯一带偏移语义的命令，但它的参数是
`(ObjectHandle, Offset, MaxBytes)` —— 只能读**存储卡上的对象**，不能读地址空间。

存储卡内容（`GetObjectHandles` + `GetObjectInfo` 枚举，共 41 个对象）：

```
DCIM/                 目录
145ND300/             目录
DSC_7400.NEF … DSC_7438.NEF   38 张，11–15 MB
```

**没有 `A3000111.BIN` / `B3000111.BIN`**，卡上没有固件文件。

---

## 8. 结论

1. 这台 D300 的 PTP 命令面是 44 条，**全部已枚举**，不存在未知的读内存命令。
2. `0x00000000–0x0003FFFF` 这段 Bootloader 既不在卡上对象里，也不在官方
   固件文件里（`B3000111.bin` 覆盖 `0x40000–0x73FFFF`，`A3000111.bin` 是
   A 段 512 KB，两者都不含 boot 区）。
3. 因此 **PTP 无法无损读取 Bootloader**。任何声称"用某个私有码读内存"的说法，
   在实测面前都不成立。

---

## 9. 可行的替代路径（按可行性排序）

| # | 路径 | 可行性 | 说明 |
|---|---|---|---|
| 1 | **硬件直读 flash** | 高 | 拆机夹 SPI/NAND 读取，是唯一能拿到 boot 区全量的办法。风险：拆机。 |
| 2 | ~~服务模式~~ | **已排除** | 2026-12-07 复查（见 [`qemu-fr/docs/gate-and-boot-stub.md`](../../qemu-fr/docs/gate-and-boot-stub.md)）：DeviceInfo 的构造函数 `0x16BC7E` 被写死成三张表（`0x1CA028` 19 条 + `0x1C9F78` 21 条 + `0x1C9F50` 4 条 = 44 条），结构上不可能宣告 `0x90E8–0x90F8`。`0x1CADB0` 是死表，USB-PTP 侧没有开关可拨。 |
| 3 | **仿真器补全** | 高 | Bootloader 的**行为**可以在 QEMU 里用现有 A/B 镜像 + boot stub 复现，不必拿到原始字节。已落地：`D300_BOOT_STUB=1` + `tools/parity_boot.sh`。 |
| 4 | PTP 漏洞利用 | 低 | `SendObjectInfo` 伪造句柄指向内存属于漏洞利用，越界且不可控，不建议。 |

---

## 10. 复现命令

```bash
# 设备枚举
python emu/probe/ptp_dump_d300.py --list

# 真机能力表（权威）
python emu/probe/ptp_dump_d300.py --device-info

# 逐码扫描（空参，只判存在）
python emu/probe/ptp_dump_d300.py --sweep 0x90C0-0x90FF --sweep-dry

# 对存在的码带参试读，并与本地镜像比对
python emu/probe/ptp_dump_d300.py --probe-opcodes --probe-list 0x90C0-0x90CF

# 手工发一条看返回码
python emu/probe/ptp_dump_d300.py --raw 0x90CA

# 用固件里的三张表复现真机 DeviceInfo，并逐项比对
python emu/probe/verify_deviceinfo.py
```

原始输出存档：

```
results/ptp/ptp_device_info.txt        DeviceInfo 解析结果
results/ptp/ptp_deviceinfo_raw.bin     321 字节原始数据集
results/ptp/ptp_sweep_std.txt          0x1001–0x100F 扫描
results/ptp/ptp_sweep_9000.txt         0x9000–0x90BF 扫描
results/ptp/ptp_sweep_90c0.txt         0x90C0–0x90FF 扫描（含第二轮带参）
results/ptp/ptp_sweep_9100.txt         0x9100–0x91FF 扫描
results/ptp/ptp_probe_9200.txt         0x9200–0x9206 带参探测
results/ptp/ptp_probe_9800.txt         0x9801–0x9805 带参探测
results/ptp/ptp_probe_auto.txt         --probe-list auto（按真机能力表全量探测）
results/ptp/ptp_90ca_blob.bin          0x90CA 返回的 185 个厂商属性码
```
