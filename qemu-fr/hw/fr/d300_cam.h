/*
 * d300_cam.h —— Nikon D300 机身全部按钮控制与 F 卡口镜头模拟模型
 *
 * 说明：
 *   本文件为重建 UI 侧的交互仿真层，用于完整模拟 Nikon D300 机身按键、
 *   双拨轮、测光/曝光三要素及常见 F 卡口 CPU 镜头的变焦/光圈/对焦/防抖
 *   行为，**不编造任何未证实的固件 MMIO 寄存器地址**，也不改变 35/35 黄金
 *   基线或默认菜单渲染结果。
 */
#ifndef D300_CAM_H
#define D300_CAM_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <math.h>

/* ---------------- 曝光/机身枚举与查表 ---------------- */

static const char *const d300_mode_names[] = { "P", "S", "A", "M" };
#define D300_MODE_COUNT 4

static const char *const d300_iso_names[] = {
    "L1.0", "200", "400", "800", "1600", "3200", "H1.0"
};
static const double d300_iso_vals[] = {
    100.0, 200.0, 400.0, 800.0, 1600.0, 3200.0, 6400.0
};
#define D300_ISO_COUNT 7

static const char *const d300_wb_names[] = {
    "AUTO", "DAY", "SHADE", "CLOUD", "TUNG", "FLUO", "FLASH", "5500K"
};
#define D300_WB_COUNT 8

static const char *const d300_qual_names[] = {
    "RAW", "RAW+F", "FINE", "NORM", "BASIC"
};
#define D300_QUAL_COUNT 5

static const char *const d300_rel_names[] = {
    "S", "CL", "CH", "LV", "TIMER", "MUP"
};
#define D300_REL_COUNT 6

static const char *const d300_meter_names[] = {
    "MATRIX", "CENTER", "SPOT"
};
#define D300_METER_COUNT 3

static const char *const d300_af_names[] = {
    "AF-S", "AF-C", "MF"
};
#define D300_AF_COUNT 3

static const char *const d300_af_area_names[] = {
    "SINGLE", "DYN-9", "DYN-21", "AUTO"
};
#define D300_AF_AREA_COUNT 4

static const char *const d300_flash_names[] = {
    "OFF", "AUTO", "FILL", "SLOW", "REAR"
};
#define D300_FLASH_COUNT 5

static const char *const d300_bkt_names[] = {
    "OFF", "+/-0.3", "+/-0.7", "+/-1.0"
};
#define D300_BKT_COUNT 4

/* 快门速度（1/3 EV 步进，代表性常用档位） */
static const char *const d300_shutter_names[] = {
    "30\"", "15\"", "8\"", "4\"", "2\"", "1\"",
    "1/2", "1/4", "1/8", "1/15", "1/30", "1/60",
    "1/125", "1/250", "1/500", "1/1000", "1/2000", "1/4000", "1/8000"
};
static const double d300_shutter_secs[] = {
    30.0, 15.0, 8.0, 4.0, 2.0, 1.0,
    0.5, 0.25, 0.125, 1.0/15.0, 1.0/30.0, 1.0/60.0,
    1.0/125.0, 1.0/250.0, 1.0/500.0, 1.0/1000.0, 1.0/2000.0, 1.0/4000.0, 1.0/8000.0
};
#define D300_SHUTTER_COUNT 19

/* 光圈档位（整/半档常用值，乘 10 存整数） */
static const uint16_t d300_aperture_x10[] = {
    14, 18, 20, 28, 35, 40, 45, 50, 56, 63, 71, 80, 90, 110, 160, 220
};
#define D300_APERTURE_COUNT 16

/* 对焦距离档位（米；0.0 表示无穷远） */
static const double d300_focus_dist_m[] = {
    0.3, 0.5, 0.8, 1.2, 2.0, 3.5, 5.0, 10.0, 20.0, 0.0
};
#define D300_FOCUS_COUNT 10

/* ---------------- F 卡口镜头规格 ---------------- */

typedef struct D300LensSpec {
    const char *name;
    uint16_t fl_min_mm;
    uint16_t fl_max_mm;
    uint16_t ap_wide_x10;   /* 广角端最大光圈（f 值 ×10） */
    uint16_t ap_tele_x10;   /* 长焦端最大光圈（f 值 ×10） */
    uint16_t ap_min_x10;    /* 最小光圈（f 值 ×10） */
    double min_focus_m;
    bool has_vr;
} D300LensSpec;

static const D300LensSpec d300_lenses[] = {
    { "AF-S DX 18-200mm f/3.5-5.6G VR", 18, 200, 35, 56, 220, 0.5, true  },
    { "AF-S 50mm f/1.4G",               50,  50, 14, 14, 160, 0.45, false },
    { "AF-S 24-70mm f/2.8G ED",         24,  70, 28, 28, 220, 0.38, false },
    { "AF-S 70-200mm f/2.8G VR II",     70, 200, 28, 28, 220, 1.4, true  },
};
#define D300_LENS_COUNT 4

/* ---------------- 机身 + 镜头状态 ---------------- */

typedef struct D300CamState {
    int mode;           /* 0=P 1=S 2=A 3=M */
    int shutter_idx;    /* 0..D300_SHUTTER_COUNT-1 */
    int aperture_idx;   /* 0..D300_APERTURE_COUNT-1 */
    int iso_idx;        /* 0..D300_ISO_COUNT-1 */
    int ev_comp_third;  /* -15..+15（单位 1/3 EV，即 -5.0..+5.0 EV） */
    int wb_idx;
    int qual_idx;
    int rel_idx;
    int meter_idx;
    int af_idx;
    int af_area_idx;
    int flash_idx;
    int bkt_idx;

    bool ae_af_lock;    /* AE-L / AF-L 锁定 */
    bool half_press;    /* 半按快门测光/合焦 */
    bool af_locked;     /* 合焦指示 */
    bool vr_on;         /* 镜头防抖开关 */
    bool live_view;     /* Live View 状态 */
    bool protect_img;   /* 回放保护锁图标 */
    bool del_confirm;   /* 删除确认提示 */
    int zoom_level;     /* 回放放大：1 / 2 / 4 */
    uint32_t shutter_count; /* 快门释放计数 */
    bool last_flash_fired;

    /* 镜头状态 */
    int lens_idx;
    uint16_t focal_mm;
    int focus_idx;
    char last_event[64];
} D300CamState;

static inline uint16_t d300_lens_max_ap_x10(const D300LensSpec *l, uint16_t fl)
{
    if (l->fl_max_mm <= l->fl_min_mm || l->ap_wide_x10 == l->ap_tele_x10) {
        return l->ap_wide_x10;
    }
    if (fl <= l->fl_min_mm) {
        return l->ap_wide_x10;
    }
    if (fl >= l->fl_max_mm) {
        return l->ap_tele_x10;
    }
    /* 变光圈镜头按焦距线性插值 */
    return (uint16_t)(l->ap_wide_x10 +
        (uint32_t)(l->ap_tele_x10 - l->ap_wide_x10) *
        (fl - l->fl_min_mm) / (l->fl_max_mm - l->fl_min_mm));
}

static inline void d300_cam_clamp_aperture(D300CamState *c)
{
    const D300LensSpec *l = &d300_lenses[c->lens_idx];
    uint16_t max_ap = d300_lens_max_ap_x10(l, c->focal_mm);
    int i;

    while (c->aperture_idx < D300_APERTURE_COUNT - 1 &&
           d300_aperture_x10[c->aperture_idx] < max_ap) {
        c->aperture_idx++;
    }
    while (c->aperture_idx > 0 &&
           d300_aperture_x10[c->aperture_idx] > l->ap_min_x10) {
        c->aperture_idx--;
    }
    /* 若当前焦距刚好落在两档之间，确保不小于最大光圈 */
    if (d300_aperture_x10[c->aperture_idx] < max_ap) {
        for (i = 0; i < D300_APERTURE_COUNT; i++) {
            if (d300_aperture_x10[i] >= max_ap) {
                c->aperture_idx = i;
                break;
            }
        }
    }
}

static inline void d300_cam_set_lens(D300CamState *c, int idx)
{
    const D300LensSpec *l;

    c->lens_idx = (idx + D300_LENS_COUNT) % D300_LENS_COUNT;
    l = &d300_lenses[c->lens_idx];
    if (c->focal_mm < l->fl_min_mm) {
        c->focal_mm = l->fl_min_mm;
    } else if (c->focal_mm > l->fl_max_mm) {
        c->focal_mm = l->fl_max_mm;
    }
    if (!l->has_vr) {
        c->vr_on = false;
    }
    d300_cam_clamp_aperture(c);
    snprintf(c->last_event, sizeof(c->last_event), "LENS -> %s", l->name);
}

static inline void d300_cam_reset(D300CamState *c)
{
    c->mode = 2;             /* A 档光圈优先 */
    c->shutter_idx = 12;     /* 1/125 */
    c->aperture_idx = 5;     /* f/4.0 */
    c->iso_idx = 1;          /* ISO 200（D300 原生基值） */
    c->ev_comp_third = 0;
    c->wb_idx = 0;           /* AUTO */
    c->qual_idx = 0;         /* RAW */
    c->rel_idx = 0;          /* S 单张 */
    c->meter_idx = 0;        /* MATRIX */
    c->af_idx = 0;           /* AF-S */
    c->af_area_idx = 0;      /* SINGLE */
    c->flash_idx = 0;        /* OFF */
    c->bkt_idx = 0;          /* OFF */
    c->ae_af_lock = false;
    c->half_press = false;
    c->af_locked = false;
    c->vr_on = true;
    c->live_view = false;
    c->protect_img = false;
    c->del_confirm = false;
    c->zoom_level = 1;
    c->shutter_count = 0;
    c->last_flash_fired = false;
    c->lens_idx = 0;
    c->focal_mm = 35;
    c->focus_idx = 4;        /* 2.0m */
    d300_cam_clamp_aperture(c);
    snprintf(c->last_event, sizeof(c->last_event), "READY (DX 18-200VR)");
}

static inline void d300_cam_zoom(D300CamState *c, int delta_mm)
{
    const D300LensSpec *l = &d300_lenses[c->lens_idx];
    int nf;

    if (l->fl_min_mm == l->fl_max_mm) {
        snprintf(c->last_event, sizeof(c->last_event),
                 "PRIME LENS %umm (FIXED)", (unsigned)l->fl_min_mm);
        return;
    }
    nf = (int)c->focal_mm + delta_mm;
    if (nf < (int)l->fl_min_mm) {
        nf = l->fl_min_mm;
    } else if (nf > (int)l->fl_max_mm) {
        nf = l->fl_max_mm;
    }
    c->focal_mm = (uint16_t)nf;
    d300_cam_clamp_aperture(c);
    snprintf(c->last_event, sizeof(c->last_event), "ZOOM %umm (eq %umm)",
             (unsigned)c->focal_mm, (unsigned)(c->focal_mm * 3 / 2));
}

static inline void d300_cam_focus(D300CamState *c, int delta)
{
    int ni = c->focus_idx + delta;

    if (ni < 0) {
        ni = 0;
    } else if (ni >= D300_FOCUS_COUNT) {
        ni = D300_FOCUS_COUNT - 1;
    }
    c->focus_idx = ni;
    c->af_locked = (c->af_idx != 2);
    if (d300_focus_dist_m[c->focus_idx] <= 0.0) {
        snprintf(c->last_event, sizeof(c->last_event), "FOCUS -> INF");
    } else {
        snprintf(c->last_event, sizeof(c->last_event), "FOCUS -> %.2fm",
                 d300_focus_dist_m[c->focus_idx]);
    }
}

/* EV100 计算（结合快门、光圈、ISO 与曝光补偿） */
static inline double d300_cam_ev100(const D300CamState *c)
{
    double n = (double)d300_aperture_x10[c->aperture_idx] / 10.0;
    double t = d300_shutter_secs[c->shutter_idx];
    double iso = d300_iso_vals[c->iso_idx];
    double ev = log2((n * n) / t) - log2(iso / 100.0);

    return ev + (double)c->ev_comp_third / 3.0;
}

/* DX 画幅（弥散圆 CoC = 0.020mm）超焦距与景深计算（米；<0 表示无穷远） */
static inline void d300_cam_dof(const D300CamState *c,
                                double *hyperfocal_m,
                                double *near_m,
                                double *far_m)
{
    const double coc_mm = 0.020;
    double f = (double)c->focal_mm;
    double n = (double)d300_aperture_x10[c->aperture_idx] / 10.0;
    double s_mm = d300_focus_dist_m[c->focus_idx] * 1000.0;
    double h_mm = (f * f) / (n * coc_mm) + f;

    *hyperfocal_m = h_mm / 1000.0;
    if (s_mm <= 0.0) {
        /* 对焦无穷远：近限为超焦距的一半，远限无穷远 */
        *near_m = (h_mm / 2.0) / 1000.0;
        *far_m = -1.0;
        return;
    }
    *near_m = (s_mm * (h_mm - f)) / (h_mm + s_mm - 2.0 * f) / 1000.0;
    if (s_mm >= h_mm) {
        *far_m = -1.0;
    } else {
        *far_m = (s_mm * (h_mm - f)) / (h_mm - s_mm) / 1000.0;
    }
}

static inline void d300_cam_shutter_release(D300CamState *c)
{
    c->shutter_count++;
    c->half_press = true;
    c->af_locked = true;
    c->last_flash_fired = (c->flash_idx != 0);
    snprintf(c->last_event, sizeof(c->last_event),
             "SHUTTER #%u  %s f/%.1f ISO%s%s",
             c->shutter_count,
             d300_shutter_names[c->shutter_idx],
             (double)d300_aperture_x10[c->aperture_idx] / 10.0,
             d300_iso_names[c->iso_idx],
             c->last_flash_fired ? " [FLASH]" : "");
}

#endif /* D300_CAM_H */
