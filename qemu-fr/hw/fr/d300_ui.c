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
/*
 * 280 来自实测：MY MENU 的色温词条是整串数字（"Choose color temp."
 * 后面跟着 2500 K..10000 K 的取值表），oracle 不截断，这里也不能截。
 * 48 字节时 CUSTOM/MY 两个菜单会在第 5/9 条上差出几十个字符。
 */
#define ITEM_MAX  320

struct D300UIState {
    DeviceState parent_obj;

    QemuConsole *con;

    /* 固件数据的位置（d300-b：描述符表 0x1BC020、文案池 0x3A7FC0–0x3AD000） */
    uint32_t desc_base;
    uint32_t desc_count;
    uint32_t pool_base;
    uint32_t pool_end;

    char *menu;         /* 默认 "PLAYBACK MENU"（命令行可改） */
    char *dump_file;    /* 非空则在 realize 时导出 PPM + .txt */

    /* 运行态：键盘导航改的是这两个 + cur_menu */
    char cur_menu[32];
    QEMUPutKbdEntry *kbd;
    int tab;            /* 0..4，对应五个选项卡 */
    uint32_t sel;       /* 当前选中行（property sel，默认 0） */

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

    key = s->cur_menu[0] ? s->cur_menu : "PLAYBACK MENU";
    klen = strlen(key);
    i = find_bytes(pool, pool_len, key, klen);
    if (i < 0) {
        g_free(pool);
        return;
    }
    i += klen;
    /*
     * 窗口口径必须与 oracle 完全一致（bdisp.menu_items）：
     *   找到下一个 " MENU" 就截到那里 —— **不管多远**；
     *   找不到才退化成 600 字节。
     * MY MENU 的下一段在 3761 字节外，早先多写了一个 ">600 就截断" 的
     * 条件，结果只切出 22 条（oracle 24 条），最后一条还被截成
     * "Sub-command di"。
     */
    tlen = find_bytes(pool + i, pool_len - i, " MENU", 5);
    if (tlen < 0) {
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
 * 五个选项卡：名字来自固件文案池（与 bdisp.MENUS 同五段）。实机选项卡是
 * EXPEED 画的点阵图标，固件里没有图元数据 —— 图标是合成的方框，
 * 列里的短名是固件字符串的截断。
 */
static const char *const d300_ui_tabs[5] = {
    "PLAY", "SHOOT", "SETUP", "CUSTOM", "MY",
};
static const char *const d300_ui_menus[5] = {
    "PLAYBACK MENU", "SHOOTING MENU", "SETUP MENU",
    "CUSTOM SETTING MENU", "MY MENU",
};

static void d300_ui_render(D300UIState *s)
{
    DisplaySurface *sf = qemu_console_surface(s->con);
    char line[128];
    int tab_w = 68, tab_h = 62, tab_y0 = 8;
    int list_x = tab_w + 12, list_y = 10, row_h = 34;
    int visible, i, y, cur = 0;

    if (!sf) {
        return;
    }
    fill_rect(sf, 0, 0, D300_UI_W, D300_UI_H, COL_BG);

    cur = s->tab;
    if (s->n_items && s->sel >= (uint32_t)s->n_items) {
        s->sel = s->n_items - 1;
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

        if (i == s->sel) {
            fill_rect(sf, list_x - 4, y - 3, D300_UI_W - list_x - 22,
                      row_h - 4, COL_SEL);
            fill_rect(sf, list_x - 4, y - 3, D300_UI_W - list_x - 22, 1, COL_EDGE);
            fill_rect(sf, list_x - 4, y + row_h - 8,
                      D300_UI_W - list_x - 22, 1, COL_EDGE);
        }
        draw_text_clip(sf, list_x + 6, y, s->items[i], 2,
                       i == s->sel ? COL_BG : COL_INK, D300_UI_W - 30);
    }

    /* 右侧滚动位置（说明书「滑动块显示了当前菜单中的位置」） */
    if (s->n_items > visible) {
        int track_y = list_y - 3;
        int track_h = visible * row_h - 4;

        int thumb = MAX(8, track_h * visible / s->n_items);
        int span = MAX(1, s->n_items - visible);
        int off = (track_h - thumb) * MIN(s->sel, span) / span;

        fill_rect(sf, D300_UI_W - 12, track_y, 6, track_h, COL_BAR);
        fill_rect(sf, D300_UI_W - 12, track_y + off, 6, thumb, COL_DIM);
    }

    /* 右下角 MENU / ? 角标（实机固定显示） */
    draw_text(sf, D300_UI_W - 62, D300_UI_H - 62, "MENU", 1, COL_DIM);
    fill_rect(sf, D300_UI_W - 18, D300_UI_H - 64, 12, 12, COL_EDGE);
    draw_text(sf, D300_UI_W - 15, D300_UI_H - 63, "?", 1, COL_BG);

    /* 底部声明：文字来自固件，像素/字体/图标是我们补的 */
    /*
     * 底部两行必须塞进 640px：7x12 点阵每字符 8px，两行各限 78 字符。
     * 早先那版把"keys + ROM 池地址 + synthesized"塞进一行，被右边界裁掉
     * （截图里能看到 0x0 就断了）。
     */
    snprintf(line, sizeof(line),
             "reconstruction: font+icons synthesized | desc %u/%u, %u text bytes",
             (unsigned)s->nonempty, (unsigned)s->desc_count,
             (unsigned)s->text_bytes);
    draw_text(sf, 12, D300_UI_H - 40, line, 1, COL_DIM);
    snprintf(line, sizeof(line),
             "keys: up/down select, left/right tab, esc reset | %d items",
             s->n_items);
    draw_text(sf, 12, D300_UI_H - 20, line, 1, COL_DIM);
}

/* ------------------------------ 键盘导航 ------------------------------ */

/*
 * 先说清楚这一层是什么：**键盘操作的是"重建层的界面"，不是固件**。
 *
 * 依据：固件在这套模型里没有任何按键寄存器 —— frbox 的 20 多个设备模型
 * （dev_*.py）里搜不到 key/btn/switch，B 段跑到 idle 后也只是 `bra` 自旋，
 * 没有轮询输入的代码路径。所以现在把键码写进任何"GPIO"都只会是伪造的地址，
 * 固件不会读它，界面也不会动。
 *
 * 因此这里做两件事：
 *   1. 现在可用：方向键改的是本设备的 sel/tab，直接重绘 —— 在 QEMU 窗口里
 *      能真正翻阅五段菜单、移动高亮、看滚动条跟着走；
 *   2. 预留：等逆向出真实的按键寄存器（地址 + 位定义）后，把同一个
 *      d300_ui_kbd() 里加两行"写寄存器 + 置中断"，界面就会改由固件驱动。
 *      寄存器规范写在 qemu-fr/README 的 §11.3，未接线前不编地址。
 */
#define K_ESC   0x01
#define K_RET   0x1C
#define K_UP    0x48
#define K_DOWN  0x50
#define K_LEFT  0x4B
#define K_RIGHT 0x4D

static void d300_ui_set_tab(D300UIState *s, int tab)
{
    s->tab = (tab + 5) % 5;
    snprintf(s->cur_menu, sizeof(s->cur_menu), "%s", d300_ui_menus[s->tab]);
    s->sel = 0;
    d300_ui_parse(s);
    d300_ui_render(s);
    dpy_gfx_update_full(s->con);
}

/* PS/2 set-1 扫描码：break code = make | 0x80，只在按下时动作 */
static void d300_ui_kbd(void *opaque, int keycode)
{
    D300UIState *s = opaque;
    int key = keycode & 0x7F;

    if (keycode & 0x80) {
        return;
    }
    switch (key) {
    case K_UP:
        if (s->sel > 0) {
            s->sel--;
        }
        break;
    case K_DOWN:
        if (s->sel + 1 < s->n_items) {
            s->sel++;
        }
        break;
    case K_LEFT:
        d300_ui_set_tab(s, s->tab - 1);
        return;
    case K_RIGHT:
        d300_ui_set_tab(s, s->tab + 1);
        return;
    case K_ESC:
        s->sel = 0;                 /* 菜单键：回到列表首行 */
        break;
    case K_RET:
        /*
         * 回车：实机是"进入子菜单"。子菜单内容不在描述符表/文案池里
         * （它们在 EXPEED 侧），所以这里只保留位置，不伪造下一页。
         */
        return;
    default:
        return;
    }
    d300_ui_render(s);
    dpy_gfx_update_full(s->con);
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
    fprintf(f, "menu=%s\n", s->cur_menu[0] ? s->cur_menu : "PLAYBACK MENU");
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

    /* 当前菜单：命令行给了就用它，否则第一页；同时定位选项卡 */
    if (s->menu) {
        snprintf(s->cur_menu, sizeof(s->cur_menu), "%s", s->menu);
    } else {
        snprintf(s->cur_menu, sizeof(s->cur_menu), "%s", d300_ui_menus[0]);
    }
    s->tab = 0;
    for (int i = 0; i < 5; i++) {
        if (!strcmp(s->cur_menu, d300_ui_menus[i])) {
            s->tab = i;
            break;
        }
    }
    s->kbd = qemu_add_kbd_event_handler(d300_ui_kbd, s);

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
    DEFINE_PROP_UINT32("sel", D300UIState, sel, 0),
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
