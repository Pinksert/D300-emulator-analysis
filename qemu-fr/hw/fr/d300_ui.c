/*
 * D300 屏显（阶段 3 起步）—— 把固件自己的界面文案画进 QEMU 窗口。
 *
 * 先把话说清楚：**这不是固件渲染出来的像素**。
 *
 * 三条证据（`emu/frbox/bdisp.py` 的模块注释里量过，本轮又复核了一遍）：
 *   1. 固件里没有帧缓冲：d300-b 的 7MB 里没有按 640x480 组织的连续区域；
 *   2. 固件里没有字库：界面文字在 ROM 文案池（0x3A7FC0 起）里是字节串，
 *      变成点阵是外部显示控制器（EXPEED）的事；
 *   3. "绘制"只是改状态 + 发标志：描述符表 0x1BC020 的 70 条里，
 *      绘制函数实测只写几个字节 + set_flg(3, 0x400)，没有一条写像素。
 *
 * 所以真实像素必须等 EXPEED 位串行协议（0x70000002 / 0x7000000A）解出来。
 * 在那之前，这个设备做的是「结构化重建」：从 ROM 描述符表取条目数/文本长度/
 * 样式，从 ROM 文案池取固件自己的字符串，用本仓库自带的 7x12 点阵
 * （hw/fr/font7x12.h，由 tools/gen_font.py 生成）把它们摆到 640x480 的画布上。
 * 像素、字体、配色、布局都是重建侧补的 —— 屏幕底部那行字就是声明这一点。
 *
 * 为什么现在做：它把"QEMU 能出画面"这件事变成可验收的：
 *   - 窗口里能看见 PLAYBACK MENU 与固件的菜单项；
 *   - 解析出的条目清单会写进 dump 的 .txt，供 `tools/parity_ui.py`
 *     与 oracle 的 `bdisp.menu_items()` 逐条对比（文本一致性可 diff）。
 *
 * 标题栏与条目全部来自固件数据，只有坐标与颜色是我们定的。
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "hw/boards.h"
#include "hw/qdev-properties.h"
#include "ui/console.h"
#include "ui/surface.h"
#include "exec/address-spaces.h"

#include "font7x12.h"
#include "d300_ui.h"

#define D300_UI_W 640
#define D300_UI_H 480

#define RGB(r, g, b) (((r) << 16) | ((g) << 8) | (b))
#define COL_BG      RGB(16, 18, 22)
#define COL_BAR     RGB(28, 31, 38)
#define COL_INK     RGB(232, 234, 240)
#define COL_DIM     RGB(120, 128, 140)
#define COL_ACCENT  RGB(29, 111, 184)
#define COL_EDGE    RGB(60, 64, 72)
#define COL_SEL     RGB(236, 238, 242)  /* 实机选中行是反白：浅底黑字 */

#define MAX_ITEMS 24
#define ITEM_MAX  48

struct D300UIState {
    DeviceState parent_obj;

    QemuConsole *con;

    /* 固件数据的位置（d300-b：描述符表 0x1BC020、文案池 0x3A7FC0–0x3AD000） */
    uint32_t desc_base;
    uint32_t desc_count;
    uint32_t pool_base;
    uint32_t pool_end;

    char *menu;         /* 默认 "PLAYBACK MENU" */
    char *dump_file;    /* 非空则在 realize 时导出 PPM + .txt */

    /* 解析结果 */
    char items[MAX_ITEMS][ITEM_MAX];
    int n_items;
    uint32_t nonempty;  /* 描述符表里文本长度非 0 的条目数 */
    uint32_t text_bytes;
};

OBJECT_DECLARE_SIMPLE_TYPE(D300UIState, D300_UI)

/* ------------------------------- 取客户机内存 ------------------------------- */

static bool guest_read(uint32_t addr, void *buf, size_t len)
{
    MemTxResult r = address_space_read(&address_space_memory, addr,
                                       MEMTXATTRS_UNSPECIFIED, buf, len);

    return r == MEMTX_OK;
}

/*
 * 描述符表统计：70 条 × 16 字节 = { 文本指针, 长度, 样式, 绘制函数 }。
 * 文本指针实测指向未映射区（0x9F58Dxxx），所以文字只能从文案池按菜单名定位；
 * 这里只用长度与样式，正好是固件真正写过的东西。
 */
static void d300_ui_read_desc(D300UIState *s)
{
    uint32_t i;

    s->nonempty = 0;
    s->text_bytes = 0;
    for (i = 0; i < s->desc_count; i++) {
        uint8_t raw[16];
        uint32_t len;
        int k;

        if (!guest_read(s->desc_base + i * 16, raw, sizeof(raw))) {
            return;
        }
        /*
         * 目标是大端序：address_space_read 给的是客户机字节序，必须显式转换。
         * 直接读进 uint32_t 数组会得到字节颠倒的值（实测 108 变成 0x6C000000）。
         */
        (void)k;
        len = ldl_be_p(raw + 4);        /* 第 2 个字 = 文本长度 */
        if (len) {
            s->nonempty++;
            s->text_bytes += len;
        }
    }
}

/* ------------------------------ 文案切词 ------------------------------ */

static bool is_upper(unsigned char c) { return c >= 'A' && c <= 'Z'; }
static bool is_lower(unsigned char c) { return c >= 'a' && c <= 'z'; }
static bool is_print(unsigned char c)
{
    return (c >= 32 && c <= 126) || c >= 0xA0;
}

static void item_push(D300UIState *s, const char *buf, int len)
{
    if (s->n_items >= MAX_ITEMS || len <= 0) {
        return;
    }
    /*
     * 按长度拷、自己补 0：pstrcpy 会一直读到 NUL 为止，而这里的 buf
     * 是复用缓冲区，上一条更长的词条会在尾部留下残字
     * （实测 "Rotate tall" 被写成 "Rotate talllder"）。
     */
    len = MIN(len, ITEM_MAX - 1);
    memcpy(s->items[s->n_items], buf, len);
    s->items[s->n_items][len] = 0;
    s->n_items++;
}

/*
 * 固件把菜单项首尾相接存放（"DeletePlayback folderRotate tall…"，没有分隔符）。
 * 切词规则与 oracle（emu/frbox/bdisp.py 的 split_items）逐字一致：
 * **大写字母前面若跟着小写字母、右括号或数字，就认为新词条开始**。
 * 两边必须同规则，否则 parity_ui.py 的对比没有意义。
 */
static void d300_ui_split(D300UIState *s, const char *blob, int len)
{
    char buf[ITEM_MAX];
    int cur = 0;
    int i;

    for (i = 0; i < len; i++) {
        unsigned char c = blob[i];

        if (c == 0) {
            break;
        }
        if (!is_print(c)) {
            if (cur) {
                item_push(s, buf, cur);
                cur = 0;
            }
            continue;
        }
        if (cur && is_upper(c)) {
            unsigned char p = buf[cur - 1];

            if (is_lower(p) || p == ')' || p == ']' || (p >= '0' && p <= '9')) {
                item_push(s, buf, cur);
                cur = 0;
            }
        }
        if (cur < ITEM_MAX - 1) {
            buf[cur++] = c;
        }
    }
    if (cur) {
        item_push(s, buf, cur);
    }
}

static int find_bytes(const char *hay, int hlen, const char *needle, int nlen)
{
    int i;

    for (i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) {
            return i;
        }
    }
    return -1;
}

/*
 * 从文案池取菜单项：定位 "<MENU>"，尾部截到下一个 " MENU" 或 600 字节，
 * 再按上面的规则切词。600 这个上限来自 oracle，两边保持一致。
 */
static void d300_ui_parse(D300UIState *s)
{
    size_t pool_len = s->pool_end - s->pool_base;
    char *pool;
    const char *key;
    int klen, i, tlen;

    s->n_items = 0;
    if (pool_len == 0 || pool_len > (4u << 20)) {
        return;
    }
    pool = g_malloc0(pool_len + 1);
    if (!guest_read(s->pool_base, pool, pool_len)) {
        g_free(pool);
        return;
    }

    key = s->menu ? s->menu : "PLAYBACK MENU";
    klen = strlen(key);
    i = find_bytes(pool, pool_len, key, klen);
    if (i < 0) {
        g_free(pool);
        return;
    }
    i += klen;
    tlen = find_bytes(pool + i, pool_len - i, " MENU", 5);
    if (tlen < 0 || tlen > 600) {
        tlen = MIN(600, (int)(pool_len - i));
    }
    d300_ui_split(s, pool + i, tlen);
    g_free(pool);
}

/* -------------------------------- 画图 -------------------------------- */

static void fill_rect(DisplaySurface *sf, int x, int y, int w, int h,
                      uint32_t color)
{
    int width = surface_width(sf);
    int height = surface_height(sf);
    int stride = surface_stride(sf);
    uint8_t *base = surface_data(sf);
    int cx, cy;

    for (cy = y; cy < y + h; cy++) {
        uint32_t *row;

        if (cy < 0 || cy >= height) {
            continue;
        }
        row = (uint32_t *)(base + (size_t)cy * stride);
        for (cx = x; cx < x + w; cx++) {
            if (cx >= 0 && cx < width) {
                row[cx] = color;
            }
        }
    }
}

static void draw_text_clip(DisplaySurface *sf, int x, int y, const char *text,
                           int scale, uint32_t color, int max_x)
{
    int i;

    for (i = 0; text[i]; i++) {
        unsigned char c = text[i];
        const uint8_t *glyph;
        int gx, gy;

        if (x + FR_FONT_W * scale > max_x) {
            break;
        }
        if (c < FR_FONT_FIRST || c > FR_FONT_LAST) {
            x += (FR_FONT_W + 1) * scale;
            continue;
        }
        glyph = fr_font7x12[c - FR_FONT_FIRST];
        for (gy = 0; gy < FR_FONT_H; gy++) {
            uint8_t bits = glyph[gy];

            for (gx = 0; gx < FR_FONT_W; gx++) {
                if (bits & (1 << (FR_FONT_W - 1 - gx))) {
                    fill_rect(sf, x + gx * scale, y + gy * scale,
                              scale, scale, color);
                }
            }
        }
        x += (FR_FONT_W + 1) * scale;
    }
}

static void draw_text(DisplaySurface *sf, int x, int y, const char *text,
                      int scale, uint32_t color)
{
    draw_text_clip(sf, x, y, text, scale, color, D300_UI_W);
}

/*
 * 左侧小图标：实机是 EXPEED 画的点阵图元（每个菜单项一个），固件里没有对应
 * 数据，所以这里只是**合成标记** —— 把「这一行有图标位」画出来，不是还原图元。
 * 选中行画实心，其余画空心方框。
 */
static void draw_icon(DisplaySurface *sf, int x, int y, bool filled)
{
    if (filled) {
        fill_rect(sf, x, y, 12, 12, COL_BG);
        fill_rect(sf, x + 2, y + 2, 8, 8, COL_BG);
        return;
    }
    fill_rect(sf, x, y, 12, 12, COL_EDGE);
    fill_rect(sf, x + 2, y + 2, 8, 8, COL_BG);
}

/*
 * 五个选项卡的名字来自固件文案池（bdisp.MENUS 同五段）。实机选项卡是
 * EXPEED 画的点阵图标，固件里没有图元数据 —— 这里的图标是合成的方框，
 * 名字则是固件字符串的截断。
 */
static const char *const d300_ui_tabs[5] = {
    "PLAY", "SHOOT", "SETUP", "CUSTOM", "MY",
};

static void d300_ui_render(D300UIState *s)
{
    DisplaySurface *sf = qemu_console_surface(s->con);
    const char *menu = s->menu ? s->menu : "PLAYBACK MENU";
    char line[128];
    int tab_w = 68, tab_h = 62, tab_y0 = 8;
    int list_x = tab_w + 12, list_y = 10, row_h = 34;
    int visible, i, y, cur = 0;

    if (!sf) {
        return;
    }
    fill_rect(sf, 0, 0, D300_UI_W, D300_UI_H, COL_BG);

    /* 当前选项卡：按菜单名匹配固件里的五段之一 */
    if (g_str_has_prefix(menu, "SHOOTING")) {
        cur = 1;
    } else if (g_str_has_prefix(menu, "SETUP")) {
        cur = 2;
    } else if (g_str_has_prefix(menu, "CUSTOM")) {
        cur = 3;
    } else if (g_str_has_prefix(menu, "MY")) {
        cur = 4;
    }

    /*
     * 左侧选项卡竖列（对应说明书「选项卡」那一栏）：
     * 选中项反白并在左缘留一条强调线，其余为暗色图标 + 暗色小字。
     */
    for (i = 0; i < 5; i++) {
        int ty = tab_y0 + i * tab_h;

        if (i == cur) {
            fill_rect(sf, 0, ty, tab_w, tab_h - 4, COL_SEL);
            fill_rect(sf, 0, ty, 3, tab_h - 4, COL_ACCENT);
            /* 反白页上的图标要画深色，否则看不出有图标 */
            fill_rect(sf, 26, ty + 8, 12, 12, COL_EDGE);
            fill_rect(sf, 29, ty + 11, 6, 6, COL_BG);
            draw_text(sf, 6, ty + 30, d300_ui_tabs[i], 1, COL_BG);
        } else {
            fill_rect(sf, 2, ty, tab_w - 4, tab_h - 6, COL_BAR);
            draw_icon(sf, 26, ty + 8, false);
            draw_text(sf, 6, ty + 30, d300_ui_tabs[i], 1, COL_DIM);
        }
    }
    /* 选项卡列与列表之间的一条竖分隔线 */
    fill_rect(sf, tab_w - 2, 0, 2, D300_UI_H, COL_EDGE);

    /* 右侧选项列表：选中行反白（实机口径），文字按列表宽度裁剪 */
    visible = (D300_UI_H - 52 - list_y) / row_h;
    for (i = 0; i < s->n_items && i < visible; i++) {
        y = list_y + i * row_h;

        if (i == 0) {
            fill_rect(sf, list_x - 4, y - 3, D300_UI_W - list_x - 22,
                      row_h - 4, COL_SEL);
            fill_rect(sf, list_x - 4, y - 3, D300_UI_W - list_x - 22, 1, COL_EDGE);
            fill_rect(sf, list_x - 4, y + row_h - 8,
                      D300_UI_W - list_x - 22, 1, COL_EDGE);
        }
        draw_text_clip(sf, list_x + 6, y, s->items[i], 2,
                       i == 0 ? COL_BG : COL_INK, D300_UI_W - 30);
    }

    /* 右侧滚动位置（说明书「滑动块显示了当前菜单中的位置」） */
    if (s->n_items > visible) {
        int track_y = list_y - 3;
        int track_h = visible * row_h - 4;

        fill_rect(sf, D300_UI_W - 12, track_y, 6, track_h, COL_BAR);
        fill_rect(sf, D300_UI_W - 12, track_y,
                  6, MAX(8, track_h * visible / s->n_items), COL_DIM);
    }

    /* 右下角 MENU / ? 角标（实机固定显示） */
    draw_text(sf, D300_UI_W - 62, D300_UI_H - 62, "MENU", 1, COL_DIM);
    fill_rect(sf, D300_UI_W - 18, D300_UI_H - 64, 12, 12, COL_EDGE);
    draw_text(sf, D300_UI_W - 15, D300_UI_H - 63, "?", 1, COL_BG);

    /* 底部声明：文字来自固件，像素/字体/图标是我们补的 */
    snprintf(line, sizeof(line),
             "reconstruction: text from ROM pool 0x%08X; "
             "font+icons+layout synthesized", (unsigned)s->pool_base);
    draw_text(sf, 12, D300_UI_H - 20, line, 1, COL_DIM);
    snprintf(line, sizeof(line),
             "desc %u/%u non-empty, %u text bytes, %d items (split heuristic)",
             (unsigned)s->nonempty, (unsigned)s->desc_count,
             (unsigned)s->text_bytes, s->n_items);
    draw_text(sf, 12, D300_UI_H - 40, line, 1, COL_DIM);
}

/* ------------------------------- 导出 ------------------------------- */

static void d300_ui_dump_ppm(D300UIState *s, const char *path)
{
    DisplaySurface *sf = qemu_console_surface(s->con);
    int width = surface_width(sf);
    int height = surface_height(sf);
    int stride = surface_stride(sf);
    uint8_t *base = surface_data(sf);
    FILE *f;
    int x, y;

    f = fopen(path, "wb");
    if (!f) {
        warn_report("D300-UI: 无法写 %s", path);
        return;
    }
    fprintf(f, "P6\n%d %d\n255\n", width, height);
    for (y = 0; y < height; y++) {
        uint32_t *row = (uint32_t *)(base + (size_t)y * stride);

        for (x = 0; x < width; x++) {
            uint32_t p = row[x];

            fputc((p >> 16) & 0xFF, f);
            fputc((p >> 8) & 0xFF, f);
            fputc(p & 0xFF, f);
        }
    }
    fclose(f);
}

/*
 * 同时写一份 .txt：解析出的条目清单（含描述符统计）。
 * `tools/parity_ui.py` 拿它跟 oracle 的 bdisp.menu_items() 逐条比 ——
 * 像素无法逐点对齐（字体是我们补的），但「屏上该有哪几行字」必须一致。
 */
static void d300_ui_dump_txt(D300UIState *s, const char *ppm_path)
{
    g_autofree char *txt = g_strdup_printf("%s.txt", ppm_path);
    FILE *f = fopen(txt, "w");
    int i;

    if (!f) {
        return;
    }
    fprintf(f, "menu=%s\n", s->menu ? s->menu : "PLAYBACK MENU");
    fprintf(f, "desc_count=%u\n", (unsigned)s->desc_count);
    fprintf(f, "nonempty=%u\n", (unsigned)s->nonempty);
    fprintf(f, "text_bytes=%u\n", (unsigned)s->text_bytes);
    fprintf(f, "items=%d\n", s->n_items);
    for (i = 0; i < s->n_items; i++) {
        fprintf(f, "item %d %s\n", i, s->items[i]);
    }
    fclose(f);
    qemu_log_mask(LOG_UNIMP,
                  "D300-UI: %d 条菜单项（描述符 %u/%u 非空 / %u 字节文本）-> %s\n",
                  s->n_items, (unsigned)s->nonempty, (unsigned)s->desc_count,
                  (unsigned)s->text_bytes, txt);
}

static void d300_ui_dump(D300UIState *s, const char *path)
{
    d300_ui_dump_ppm(s, path);
    d300_ui_dump_txt(s, path);
}

/* ------------------------------ 设备生命周期 ------------------------------ */

static void d300_ui_gfx_update(void *opaque)
{
    D300UIState *s = opaque;

    /* 内存是只读 ROM，重画只是为了让窗口刷新时不去读旧内容 */
    d300_ui_read_desc(s);
    d300_ui_parse(s);
    d300_ui_render(s);
    dpy_gfx_update_full(s->con);
}

static void d300_ui_invalidate(void *opaque)
{
    d300_ui_gfx_update(opaque);
}

static const GraphicHwOps d300_ui_ops = {
    .invalidate = d300_ui_invalidate,
    .gfx_update = d300_ui_gfx_update,
};

static void d300_ui_realize(DeviceState *dev, Error **errp)
{
    D300UIState *s = D300_UI(dev);
    DisplaySurface *sf;

    s->con = graphic_console_init(dev, 0, &d300_ui_ops, s);
    sf = qemu_create_displaysurface(D300_UI_W, D300_UI_H);
    dpy_gfx_replace_surface(s->con, sf);

    d300_ui_read_desc(s);
    d300_ui_parse(s);
    d300_ui_render(s);
    dpy_gfx_update_full(s->con);

    if (s->dump_file) {
        d300_ui_dump(s, s->dump_file);
    }
}

static Property d300_ui_props[] = {
    /*
     * dump-file 刻意不在机器里显式设置，这样 `-global d300-ui.dump-file=`
     * 就能生效（-global 在设备创建时应用，机器随后再设值会把它盖掉）。
     */
    DEFINE_PROP_STRING("dump-file", D300UIState, dump_file),
    DEFINE_PROP_STRING("menu", D300UIState, menu),
    DEFINE_PROP_UINT32("desc-base", D300UIState, desc_base, 0x001BC020),
    DEFINE_PROP_UINT32("desc-count", D300UIState, desc_count, 70),
    DEFINE_PROP_UINT32("pool-base", D300UIState, pool_base, 0x003A7FC0),
    DEFINE_PROP_UINT32("pool-end", D300UIState, pool_end, 0x003AD000),
    DEFINE_PROP_END_OF_LIST(),
};

static void d300_ui_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = d300_ui_realize;
    /* 没有可迁移状态：屏幕内容全部由固件 ROM 决定，重算即可 */
    dc->user_creatable = false;
    device_class_set_props(dc, d300_ui_props);
}

static const TypeInfo d300_ui_info = {
    .name          = TYPE_D300_UI,
    .parent        = TYPE_DEVICE,
    .instance_size = sizeof(D300UIState),
    .class_init    = d300_ui_class_init,
};

static void d300_ui_register_types(void)
{
    type_register_static(&d300_ui_info);
}

type_init(d300_ui_register_types)

void d300_ui_create(MachineState *machine, uint32_t desc_base,
                    uint32_t pool_base, uint32_t pool_end)
{
    DeviceState *dev = qdev_new(TYPE_D300_UI);

    qdev_prop_set_uint32(dev, "desc-base", desc_base);
    qdev_prop_set_uint32(dev, "pool-base", pool_base);
    qdev_prop_set_uint32(dev, "pool-end", pool_end);
    object_property_add_child(OBJECT(machine), "d300-ui", OBJECT(dev));
    qdev_realize(dev, NULL, &error_fatal);
}
