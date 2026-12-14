/*
 * d300_env.h —— 环境变量"开/关"的唯一判据
 *
 * 坑的来历：`getenv()` 对**空串**也返回非 NULL。`tools/expeed_ab.sh` 那种
 * A/B 对照脚本正是 `D300_EXPEED="$expeed"`，off 轮传空串 —— 于是
 * `getenv(...) != NULL` 判法会把"关"读成"开"：
 *
 *   D300_EVT=        会真建事件通道、让 vec 0x1B 的 ISR 走"有事件"分支
 *   D300_DISPATCH=   会挂 vec 0x3F / 级 0x1E
 *   D300_DUAL60_RAM= 会把 0x60000000 变成可写 RAM
 *
 * 三者都会**静默改变 35/35 基线**，而日志看起来一切正常。
 *
 * 约定：**未设置 / 空串 / "0" 都是关**，其余（含 "00"?）都算开 —— 与
 * nikon_d300.c 里 D300_EXPEED/D300_DEV5C 原有的写法一致。
 */
#ifndef HW_FR_D300_ENV_H
#define HW_FR_D300_ENV_H

#include "qemu/osdep.h"

static inline bool d300_env_on(const char *name)
{
    const char *v = getenv(name);

    return v != NULL && *v != '\0' && *v != '0';
}

#endif /* HW_FR_D300_ENV_H */
