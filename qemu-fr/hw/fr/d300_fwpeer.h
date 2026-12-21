#ifndef D300_FWPEER_H
#define D300_FWPEER_H

/*
 * 固件升级握手对端替身（D300_FW_PEER=1，默认关闭）。
 * 见 d300_fwpeer.c：B-CPU 升级状态机 0x17AE82 置 0x9F58D44E bit7 后，
 * 等 peer 把 0x9F58D44B bit7 置 1（真机由 A-CPU/外部器件经 A↔B IPC 表
 * 项 0x1BC100 → 回调 0x12EE6A 完成，本机没有 A-CPU/EXPEED）。
 */
void d300_fw_peer_start(void);

#endif
