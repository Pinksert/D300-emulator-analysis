/*
 * D300 屏显 —— 两种画面来源：
 *
 *   默认（vram=false）：**结构化重建**，把固件 ROM 里的描述符表/文案池按
 *     7x12 点阵摆到 640x480 画布上。早先的证据只覆盖"自然运行的 1000 万步"
 *     （那时固件没跑到 UI 绘制代码），所以当时以为固件不产生像素；像素、字体、
 *     配色、布局都是重建侧补的。
 *
 *   vram=true（`-global d300-ui.vram=on` 或 D300_UI_VRAM=1）：**固件真实帧缓冲
 *     镜像**。`0x9F3E2B20` 是 640x480×1 字节的 8bpp 帧缓冲（FB0），由固件自己的
 *     绘制代码写入（见 results/analysis/ui_framebuffer.md）；这里在每次
 *     gfx_update 时读取它、按 值→灰 直读（8bpp 到 RGB 的真实映射仍未知）刷进
 *     QEMU 显示表面。这就是"窗口里看到的是固件画的像素"，没有重建成分。
 *     本次实验里画面是 call-on-pc 从空闲点伪调用 UI 入口后由固件画出来的
 *     （自然运行还没走到 UI 入口）。
 *
 * 重建模式下窗口里能看见 PLAYBACK MENU 与固件的菜单项，解析出的条目清单会
 * 写进 dump 的 .txt，供 `tools/parity_ui.py` 与 oracle 的 `bdisp.menu_items()`
 * 逐条对比。标题栏与条目全部来自固件数据，只有坐标与颜色是重建侧定的。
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
#include "d300_help.h"
#include "d300_lcd.h"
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
    int scroll;         /* 列表首行索引：让 sel 始终落在可见区内 */
    bool popup;         /* Enter 打开的子选项浮层（浅底黑字） */
    bool help;          /* ? 键打开的帮助浮层（正文来自固件帮助表） */

    /* 每个槽位的描述符字段（真实固件数据，用于浮层里显示） */
    uint32_t desc_type[MAX_ITEMS];
    uint32_t desc_fn[MAX_ITEMS];

    /* 解析结果 */
    char items[MAX_ITEMS][ITEM_MAX];
    int n_items;
    uint32_t nonempty;  /* 描述符表里文本长度非 0 的条目数 */
    uint32_t text_bytes;

    /* 固件帧缓冲镜像模式：读 fb_w×fb_h 8bpp 缓冲（默认 640x480）→ 640x480 表面 */
    bool vram;
    uint32_t fb_addr;
    uint32_t fb_w;      /* 源帧缓冲宽度（property fb-w，默认 640） */
    uint32_t fb_h;      /* 源帧缓冲高度（property fb-h，默认 480） */
    uint8_t *fb;        /* 源帧缓冲快照，长度 fb_w * fb_h */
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
        if (i < MAX_ITEMS) {
            s->desc_type[i] = ldl_be_p(raw + 8);    /* 样式 */
            s->desc_fn[i] = ldl_be_p(raw + 12);     /* 绘制函数 */
        }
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

static D300UIState *g_ui;

/*
 * 固件帧缓冲镜像（vram 模式）：源帧缓冲是 fb_w×fb_h、1 字节/像素的 8bpp
 * 缓冲（默认 FB0 640x480；也可配成 FB1/FB2 的 320x240），值 0=背景、
 * 255=白面板、24..238=字/图标/暗面板。真实性边界：
 *   - 像素来自客户机内存（固件绘制代码写的），逐字节照搬；
 *   - 值→RGB 的真实映射（调色板/LUT）未解出，这里按 灰度 直读。
 *   - 源比 640x480 表面小时按最近邻放大：目标 (x,y) 取源
 *     (x*fb_w/width, y*fb_h/height)；整除时即 2x2 块（320x240→640x480）。
 */
static void d300_ui_render_vram(D300UIState *s)
{
    DisplaySurface *sf = qemu_console_surface(s->con);
    int width = MIN(surface_width(sf), D300_UI_W);
    int height = MIN(surface_height(sf), D300_UI_H);
    int stride = surface_stride(sf);
    uint8_t *base = surface_data(sf);
    int x, y;

    if (s->fb == NULL || s->fb_w == 0 || s->fb_h == 0 ||
        width <= 0 || height <= 0 ||
        !guest_read(s->fb_addr, s->fb, (size_t)s->fb_w * s->fb_h)) {
        return;
    }
    for (y = 0; y < height; y++) {
        uint32_t *row = (uint32_t *)(base + (size_t)y * stride);
        const uint8_t *src = s->fb +
            (size_t)((uint64_t)y * s->fb_h / (uint64_t)height) * s->fb_w;

        for (x = 0; x < width; x++) {
            uint32_t v = src[(uint64_t)x * s->fb_w / (uint64_t)width];

            row[x] = (v << 16) | (v << 8) | v;
        }
    }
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

/*
 * 无 alpha 通道的"压暗"：逐像素把 RGB 各通道按 num/den 缩。
 * 浮层弹出时用来压暗背景 —— 否则底下的列表文字会从浮层左右边缘"漏"出来，
 * 看起来像文字叠字。QEMU 的 DisplaySurface 没有 alpha 混合，只能这么做。
 */
static void dim_rect(DisplaySurface *sf, int x, int y, int w, int h,
                     int num, int den)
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
            uint32_t p;
            int r, g, b;

            if (cx < 0 || cx >= width) {
                continue;
            }
            p = row[cx];
            r = (int)((p >> 16) & 0xFF) * num / den;
            g = (int)((p >> 8) & 0xFF) * num / den;
            b = (int)(p & 0xFF) * num / den;
            row[cx] = ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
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
 * 左侧页签图标。实机是 EXPEED 画的点阵图元，固件里没有图元数据 —— 这里是
 * **合成图形**：形状按实机页签的语义画（播放=三角、拍摄=相机、个人设定=滑杆、
 * 设定=齿轮、润饰=笔、我的菜单=文件夹），不是还原原图。
 * 之前六个页签画的是同一个方框，等于没有图标。
 */
static void draw_tab_icon(DisplaySurface *sf, int x, int y, int idx, uint32_t c)
{
    int i;

    switch (idx) {
    case 0:                     /* PLAY：右向三角 */
        for (i = 0; i < 7; i++) {
            fill_rect(sf, x + 4 + i, y + 1 + i, 1, 13 - 2 * i, c);
        }
        break;
    case 1:                     /* SHOOT：机身 + 镜头 + 顶部凸起 */
        fill_rect(sf, x + 1, y + 5, 14, 9, c);
        fill_rect(sf, x + 5, y + 2, 6, 3, c);
        fill_rect(sf, x + 5, y + 8, 6, 5, COL_BAR);
        fill_rect(sf, x + 7, y + 10, 2, 2, c);
        break;
    case 2:                     /* CUSTOM：三条滑杆，滑块位置不同 */
        for (i = 0; i < 3; i++) {
            int ky = y + 2 + i * 5;
            fill_rect(sf, x + 1, ky + 1, 14, 1, c);
            fill_rect(sf, x + 3 + i * 4, ky, 3, 3, c);
        }
        break;
    case 3:                     /* SETUP：齿轮（细环 + 四向齿） */
        fill_rect(sf, x + 3, y + 3, 10, 10, c);
        fill_rect(sf, x + 5, y + 5, 6, 6, COL_BAR);
        fill_rect(sf, x + 7, y + 1, 2, 2, c);
        fill_rect(sf, x + 7, y + 13, 2, 2, c);
        fill_rect(sf, x + 1, y + 7, 2, 2, c);
        fill_rect(sf, x + 13, y + 7, 2, 2, c);
        break;
    case 4:                     /* RETOUCH：笔杆 + 笔尖 */
        for (i = 0; i < 8; i++) {
            fill_rect(sf, x + 3 + i, y + 11 - i, 2, 2, c);
        }
        fill_rect(sf, x + 2, y + 12, 3, 3, c);
        fill_rect(sf, x + 11, y + 2, 3, 3, c);
        break;
    default:                    /* MY：文件夹 */
        fill_rect(sf, x + 1, y + 4, 14, 9, c);
        fill_rect(sf, x + 1, y + 2, 6, 2, c);
        fill_rect(sf, x + 3, y + 7, 10, 4, COL_BAR);
        break;
    }
}

/*
 * 五个选项卡：名字来自固件文案池（与 bdisp.MENUS 同五段）。实机选项卡是
 * EXPEED 画的点阵图标，固件里没有图元数据 —— 图标是合成的方框，
 * 列里的短名是固件字符串的截断。
 */
/*
 * 六个选项卡，顺序按实机：播放 / 拍摄 / 个人设定 / 设定 / 润饰 / 我的菜单。
 * 六段都能在固件文案池里定位到（RETOUCH MENU 也在池里，24 条）。
 */
#define D300_UI_TABS 6
static const char *const d300_ui_tabs[D300_UI_TABS] = {
    "PLAY", "SHOOT", "CUSTOM", "SETUP", "RETOUCH", "MY",
};
static const char *const d300_ui_menus[D300_UI_TABS] = {
    "PLAYBACK MENU", "SHOOTING MENU", "CUSTOM SETTING MENU",
    "SETUP MENU", "RETOUCH MENU", "MY MENU",
};

/*
 * 右侧"当前设定值"栏：实机上这一列是右对齐的短值（--、AUTO、OFF、A、简 …）。
 * 值不在描述符表里（描述符只有 文本指针/长度/样式/绘制函数），也不在文案池里
 * 可归属，所以这里只画占位 "--" —— 这是实机"该项当前无值"的合法显示，
 * 不是编造的具体设定。等 EXPEED 帧解出来后再填真值。
 */
static void draw_value(DisplaySurface *sf, int x_right, int y, const char *v)
{
    int w = (int)strlen(v) * (FR_FONT_W + 1);

    draw_text_clip(sf, x_right - w, y, v, 1, COL_DIM, x_right);
}

/*
 * 布局常量：一处定义，render 与翻页键共用 —— 否则"翻一页"和"画一页"
 * 各算各的行数，迟早对不上。
 *
 *   0 .. 44      标题栏（菜单名来自固件文案池 + 选中位置 n/N）
 *   44 .. 432    主体：左 68px 页签列，右侧列表（12 行）
 *   432 .. 480   底栏（? 帮助、按键提示、重建声明）
 */
#define TITLE_H   44
#define FOOT_H    48
#define TAB_W     68
#define ROW_H     30
#define LIST_X    (TAB_W + 12)
#define LIST_Y    (TITLE_H + 8)
#define LIST_H    (D300_UI_H - FOOT_H - LIST_Y - 8)
#define LIST_ROWS (LIST_H / ROW_H)

/*
 * 字体是**底对齐**的：12 行字形里只有第 4..11 行有墨（看 font7x12.h 里 'M'
 * 的位图，前四行全 0）。所以排版必须按"墨水高度"算，按格子高度居中会整体
 * 偏下 8px —— 之前最后一行看着像被裁掉，根因就在这里。
 */
#define FONT_INK_TOP   4
#define FONT_INK_ROWS  (FR_FONT_H - FONT_INK_TOP)

/* 右侧滚动条与箭头：宽 6px，贴右边留 8px 边距 */
#define SB_X      (D300_UI_W - 14)
#define SB_W      6

/* ---------------------------- 帮助浮层（? 键） ---------------------------- */

/*
 * 帮助正文来自固件自己的帮助表（hw/fr/d300_help.h，由 tools/gen_help.py
 * 从 data/B3000111.bin 抽出）。查表用菜单项文字精确匹配 —— 不做模糊匹配，
 * 匹配不上就如实说没有，不编一段说明出来。
 */
static const char *d300_help_lookup(const char *label)
{
    int i;

    for (i = 0; i < D300_HELP_COUNT; i++) {
        if (strcmp(d300_help_table[i].label, label) == 0) {
            return d300_help_table[i].text;
        }
    }
    return NULL;
}

/* 按字符数折行。字体等宽推进（FR_FONT_W + 1），所以字符数就是版面宽度。 */
static int wrap_text(const char *text, int max_chars, char lines[][160],
                     int max_lines)
{
    int n = 0;

    while (*text && n < max_lines) {
        int len = (int)strlen(text);
        int take = len;
        int i;

        if (take > max_chars) {
            take = max_chars;
            for (i = take; i > 0; i--) {
                if (text[i] == ' ') {
                    take = i;
                    break;
                }
            }
            if (take <= 0) {
                take = max_chars;
            }
        }
        if (take > 159) {
            take = 159;
        }
        memcpy(lines[n], text, take);
        lines[n][take] = '\0';
        n++;
        text += take;
        while (*text == ' ') {
            text++;
        }
    }
    return n;
}

static void d300_ui_render(D300UIState *s)
{
    DisplaySurface *sf = qemu_console_surface(s->con);
    char line[160];
    int body_y = TITLE_H;
    int body_h = D300_UI_H - FOOT_H - TITLE_H;
    int tab_h = body_h / D300_UI_TABS;
    int visible = LIST_ROWS;
    int first, i, y, cur, tw;

    if (!sf) {
        return;
    }
    fill_rect(sf, 0, 0, D300_UI_W, D300_UI_H, COL_BG);

    cur = s->tab;
    if (cur < 0 || cur >= D300_UI_TABS) {
        cur = 0;
    }
    if (s->n_items && s->sel >= (uint32_t)s->n_items) {
        s->sel = s->n_items - 1;
    }

    /*
     * 滚动位置：由 sel 反推首行，而不是让 sel 去迁就窗口。
     * 三条规则 —— 往上越界就顶到 sel、往下越界就把它放到最后一行、
     * 再夹一次不让尾部留白。这样无论键盘怎么跳，高亮永远在可见区内。
     */
    first = s->scroll;
    if (first < 0) {
        first = 0;
    }
    if ((int)s->sel < first) {
        first = (int)s->sel;
    }
    if ((int)s->sel >= first + visible) {
        first = (int)s->sel - visible + 1;
    }
    if (s->n_items > visible && first > s->n_items - visible) {
        first = s->n_items - visible;
    }
    if (first < 0) {
        first = 0;
    }
    s->scroll = first;

    /* ---- 标题栏：菜单名是固件字符串，不是我们起的名字 ---- */
    fill_rect(sf, 0, 0, D300_UI_W, TITLE_H, COL_BAR);
    fill_rect(sf, 0, TITLE_H - 2, D300_UI_W, 2, COL_ACCENT);
    draw_text_clip(sf, 14, (TITLE_H - FONT_INK_ROWS * 2) / 2 - FONT_INK_TOP * 2,
                   s->cur_menu, 2, COL_INK, D300_UI_W - 120);
    if (s->n_items) {
        snprintf(line, sizeof(line), "%d/%d", (int)s->sel + 1, s->n_items);
        tw = (int)strlen(line) * (FR_FONT_W + 1);
        draw_text(sf, D300_UI_W - 14 - tw, 16, line, 1, COL_DIM);
    }

    /* 左侧六个选项卡：选中项反白 + 左缘强调线，其余暗色 */
    for (i = 0; i < D300_UI_TABS; i++) {
        int ty = body_y + i * tab_h;

        if (i == cur) {
            fill_rect(sf, 0, ty, TAB_W, tab_h - 4, COL_SEL);
            fill_rect(sf, 0, ty, 3, tab_h - 4, COL_ACCENT);
            draw_tab_icon(sf, 24, ty + 8, i, COL_BG);
            draw_text(sf, 6, ty + 28, d300_ui_tabs[i], 1, COL_BG);
        } else {
            fill_rect(sf, 2, ty, TAB_W - 4, tab_h - 6, COL_BAR);
            draw_tab_icon(sf, 24, ty + 8, i, COL_DIM);
            draw_text(sf, 6, ty + 28, d300_ui_tabs[i], 1, COL_DIM);
        }
    }
    fill_rect(sf, TAB_W - 2, body_y, 2, body_h, COL_EDGE);

    /* 右侧列表：从 first 开始画，选中行反白，右端是设定值栏 */
    for (i = first; i < s->n_items && i < first + visible; i++) {
        int row = i - first;
        /*
         * 行带 = ROW_H 像素。文字是 2 倍字体（FR_FONT_H*2 = 24），
         * 上下各留 3/3 像素余量再画 —— 早先直接把文字顶在行带上沿，
         * 结果 24px 的字压到行带底部的分隔线上，最后一行看着像被裁掉。
         */
        int ty;

        y = LIST_Y + row * ROW_H;
        ty = y + (ROW_H - FONT_INK_ROWS * 2) / 2 - FONT_INK_TOP * 2;

        if (i == (int)s->sel) {
            fill_rect(sf, LIST_X - 4, y, D300_UI_W - LIST_X - 24,
                      ROW_H - 1, COL_SEL);
            fill_rect(sf, LIST_X - 4, y, D300_UI_W - LIST_X - 24, 1, COL_EDGE);
            fill_rect(sf, LIST_X - 4, y + ROW_H - 1,
                      D300_UI_W - LIST_X - 24, 1, COL_EDGE);
        }
        draw_text_clip(sf, LIST_X + 4, ty, s->items[i], 2,
                       i == (int)s->sel ? COL_BG : COL_INK, D300_UI_W - 96);
        draw_value(sf, D300_UI_W - 30, ty + 8, "--");
    }

    /* 滚动条：滑块位置跟 first 走（不是跟 sel 走 —— 一屏内移动时它不该动） */
    if (s->n_items > visible) {
        int track_y = LIST_Y - 2;
        int track_h = visible * ROW_H - 6;
        int thumb = MAX(10, track_h * visible / s->n_items);
        int span = MAX(1, s->n_items - visible);
        int off = (track_h - thumb) * MIN(first, span) / span;

        fill_rect(sf, SB_X, track_y, SB_W, track_h, COL_BAR);
        fill_rect(sf, SB_X, track_y + off, SB_W, thumb, COL_DIM);
        /* 两端箭头：还有内容的那一端点亮 */
        fill_rect(sf, SB_X, track_y - 6, SB_W, 4,
                  first > 0 ? COL_INK : COL_EDGE);
        fill_rect(sf, SB_X, track_y + track_h + 2, SB_W, 4,
                  (first + visible < s->n_items) ? COL_INK : COL_EDGE);
    }

    /*
     * 子选项浮层（Enter 打开）：实机是浅底黑字的弹出框。
     * 框里的"槽位 type/fn"是描述符表里的真实字段；子选项内容不在固件数据里，
     * 所以只写一行说明，不伪造选项列表。
     */
    if (s->popup && s->n_items) {
        /*
         * 浮层放在列表区正中偏右：左边留出 LIST_X 那一栏的宽度，
         * 否则列表文字会紧贴浮层左框，看着像文字漏出来。
         */
        int px = 132, py = 118, pw = 380, ph = 200;
        uint32_t idx = s->sel;

        /* 先把主体压暗，浮层才是视觉焦点；否则列表文字会从两侧漏出来 */
        dim_rect(sf, 0, TITLE_H, D300_UI_W, D300_UI_H - FOOT_H - TITLE_H, 1, 3);

        /* 浮层外再压一圈更暗的边，做出"抬起来"的层次 */
        fill_rect(sf, px - 6, py - 6, pw + 12, ph + 12, COL_BG);
        fill_rect(sf, px, py, pw, ph, COL_SEL);
        fill_rect(sf, px, py, pw, 2, COL_EDGE);
        fill_rect(sf, px, py + ph - 2, pw, 2, COL_EDGE);

        draw_text_clip(sf, px + 14, py + 14, s->items[idx], 2, COL_BG, px + pw - 14);
        snprintf(line, sizeof(line), "slot %u   type=%u   fn=0x%06X",
                 (unsigned)idx, (unsigned)s->desc_type[idx],
                 (unsigned)s->desc_fn[idx]);
        draw_text(sf, px + 14, py + 56, line, 1, COL_BG);
        draw_text(sf, px + 14, py + 76,
                  "submenu contents live on the EXPEED side", 1, COL_DIM);
        draw_text(sf, px + 14, py + 96,
                  "not in the descriptor table or the text pool", 1, COL_DIM);
        draw_text(sf, px + 14, py + ph - 30,
                  "OK / ESC to close", 1, COL_BG);
    }

    /* 底部：分隔线 + 左下角 ? 帮助图标 + 提示 */
    fill_rect(sf, 0, D300_UI_H - FOOT_H, D300_UI_W, 1, COL_EDGE);
    fill_rect(sf, 10, D300_UI_H - 40, 14, 14, COL_EDGE);
    draw_text(sf, 14, D300_UI_H - 39, "?", 1, COL_BG);
    draw_text(sf, 32, D300_UI_H - 38,
              "up/down select   left/right tab   PgUp/PgDn page   OK: open   ESC: back",
              1, COL_DIM);

    snprintf(line, sizeof(line),
             "reconstruction: synth font+icons | desc %u/%u, %u bytes",
             (unsigned)s->nonempty, (unsigned)s->desc_count,
             (unsigned)s->text_bytes);
    draw_text(sf, 12, D300_UI_H - 20, line, 1, COL_DIM);

    /*
     * 开了 D300_LCD=1 时显示固件真正编程的几何（显示控制器 +0x14/+0x16）。
     * 这行不是装饰：它证明模型里的寄存器确实收到了 0x14C07E 那 270 笔写。
     * 只写 "fw 640x480" —— 完整模式名太长，会和左边那句撞在一起。
     */
    if (d300_lcd_width() && d300_lcd_height()) {
        snprintf(line, sizeof(line), "fw %ux%u",
                 (unsigned)d300_lcd_width(), (unsigned)d300_lcd_height());
        draw_text(sf, D300_UI_W - 12 - 8 * (int)strlen(line), D300_UI_H - 20,
                  line, 1, COL_DIM);
    }

    /*
     * 帮助浮层：实机按 ? 键显示当前项的说明。正文是固件帮助表里的原文，
     * 只有"正文以该项文字开头"的条目才会被链接（见 tools/gen_help.py）。
     */
    if (s->help && s->n_items) {
        const char *text = d300_help_lookup(s->items[s->sel]);
        int px = 56, py = 48, pw = D300_UI_W - 112, ph = 384;
        char lines[15][160];
        int nl, li;

        dim_rect(sf, 0, 0, D300_UI_W, D300_UI_H, 1, 3);
        fill_rect(sf, px - 3, py - 3, pw + 6, ph + 6, COL_EDGE);
        fill_rect(sf, px, py, pw, ph, COL_BAR);

        draw_text(sf, px + 16, py + 12, "HELP", 1, COL_ACCENT);
        draw_text_clip(sf, px + 16, py + 26, s->items[s->sel], 2, COL_INK,
                       px + pw - 16);
        fill_rect(sf, px + 16, py + 54, pw - 32, 1, COL_EDGE);

        if (text) {
            /*
             * 优先 2 倍字号：字体实际只有 6 行墨（7x6 点阵撑到 12 行），
             * 1 倍在 640x480 上偏小。放不下（>10 行）再退回 1 倍。
             */
            int sc = 2, lh = 24;
            int maxc = (pw - 32) / ((FR_FONT_W + 1) * 2);

            nl = wrap_text(text, maxc, lines, 12);
            if (nl >= 11) {
                sc = 1;
                lh = 16;
                maxc = (pw - 32) / (FR_FONT_W + 1);
                nl = wrap_text(text, maxc, lines, 15);
            }
            for (li = 0; li < nl; li++) {
                draw_text(sf, px + 16, py + 70 + li * lh, lines[li], sc, COL_INK);
            }
        } else {
            draw_text(sf, px + 16, py + 70,
                      "No help text for this item.", 1, COL_INK);
            draw_text(sf, px + 16, py + 92,
                      "The firmware ships help for 263 entries; this build links",
                      1, COL_DIM);
            draw_text(sf, px + 16, py + 108,
                      "only the ones whose text begins with the item name.",
                      1, COL_DIM);
            draw_text(sf, px + 16, py + 124,
                      "Unlinked does not mean unsupported.", 1, COL_DIM);
        }

        draw_text(sf, px + 16, py + ph - 26,
                  "H / ESC to close      text: firmware help table", 1, COL_DIM);
    }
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
#define K_HOME  0x47
#define K_UP    0x48
#define K_PGUP  0x49
#define K_LEFT  0x4B
#define K_RIGHT 0x4D
#define K_END   0x4F
#define K_DOWN  0x50
#define K_PGDN  0x51
#define K_HELP  0x23    /* H：实机是 ? 键，PS/2 上 '?' 要 shift，这里绑 H/F1 */
#define K_F1    0x3B

static void d300_ui_set_tab(D300UIState *s, int tab)
{
    s->tab = (tab + D300_UI_TABS) % D300_UI_TABS;
    snprintf(s->cur_menu, sizeof(s->cur_menu), "%s", d300_ui_menus[s->tab]);
    s->sel = 0;
    s->scroll = 0;
    d300_ui_parse(s);
    d300_ui_render(s);
    dpy_gfx_update_full(s->con);
}

/* PS/2 set-1 扫描码：break code = make | 0x80，只在按下时动作 */
static void d300_ui_kbd(void *opaque, int keycode)
{
    D300UIState *s = opaque;
    int key = keycode & 0x7F;

    if (s->vram) {
        return;                     /* 帧缓冲镜像模式：键盘不改固件画面 */
    }
    if (keycode & 0x80) {
        return;                     /* break code：只在按下时动作 */
    }

    /* 帮助浮层：任意关闭键都只关它，不穿透到列表 */
    if (s->help) {
        if (key == K_ESC || key == K_RET || key == K_HELP || key == K_F1) {
            s->help = false;
            d300_ui_render(s);
            dpy_gfx_update_full(s->con);
        }
        return;
    }

    if (key == K_HELP || key == K_F1) {
        if (s->n_items) {
            s->help = true;
            d300_ui_render(s);
            dpy_gfx_update_full(s->con);
        }
        return;
    }

    /* 浮层打开时，方向键不再移动列表，避免"看着弹窗、底下在滚" */
    if (s->popup) {
        if (key == K_RET || key == K_ESC) {
            s->popup = false;
            d300_ui_render(s);
            dpy_gfx_update_full(s->con);
        }
        return;
    }

    switch (key) {
    case K_UP:
        if (s->sel > 0) {
            s->sel--;
        }
        break;
    case K_DOWN:
        if (s->sel + 1 < (uint32_t)s->n_items) {
            s->sel++;
        }
        break;
    case K_PGUP:
        s->sel = (s->sel > LIST_ROWS) ? s->sel - LIST_ROWS : 0;
        break;
    case K_PGDN:
        if (s->n_items) {
            s->sel = MIN(s->sel + LIST_ROWS, (uint32_t)s->n_items - 1);
        }
        break;
    case K_HOME:
        s->sel = 0;
        break;
    case K_END:
        if (s->n_items) {
            s->sel = s->n_items - 1;
        }
        break;
    case K_LEFT:
        d300_ui_set_tab(s, s->tab - 1);
        return;
    case K_RIGHT:
        d300_ui_set_tab(s, s->tab + 1);
        return;
    case K_ESC:
        s->sel = 0;                 /* MENU 键：回到列表首行 */
        s->scroll = 0;
        break;
    case K_RET:
        /*
         * OK 键：打开子选项浮层。框里只放固件真实拥有的字段
         * （槽位号 / 描述符 type / 绘制函数），子选项内容在 EXPEED 侧，
         * 不在这里编造。
         */
        if (s->n_items) {
            s->popup = true;
        }
        break;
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

    if (s->vram) {
        /* 每次刷新都重读客户机帧缓冲：固件画到哪，窗口就显示到哪 */
        d300_ui_render_vram(s);
        dpy_gfx_update_full(s->con);
        return;
    }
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
    for (int i = 0; i < D300_UI_TABS; i++) {
        if (!strcmp(s->cur_menu, d300_ui_menus[i])) {
            s->tab = i;
            break;
        }
    }
    s->kbd = qemu_add_kbd_event_handler(d300_ui_kbd, s);
    g_ui = s;

    {
        const char *v = getenv("D300_UI_VRAM");

        if (v != NULL && *v != '\0' && *v != '0') {
            s->vram = true;         /* 环境变量与 -global d300-ui.vram=on 等价 */
        }
    }
    s->fb = g_malloc0((size_t)s->fb_w * s->fb_h);
    if (s->vram) {
        d300_ui_render_vram(s);
        dpy_gfx_update_full(s->con);
        qemu_log_mask(LOG_UNIMP,
                      "D300-UI: vram 模式（镜像固件帧缓冲 0x%08x %ux%u 8bpp）\n",
                      s->fb_addr, (unsigned)s->fb_w, (unsigned)s->fb_h);
        return;
    }

    d300_ui_read_desc(s);
    d300_ui_parse(s);
    d300_ui_render(s);
    dpy_gfx_update_full(s->con);

    if (s->dump_file) {
        d300_ui_dump(s, s->dump_file);
    }
}

/*
 * 停机钩子（fr_dump 退出前调用）：把最后的固件帧同步到显示表面；
 * D300_UI_PPM 非空时把**显示表面**（不是客户机内存）导出成 PPM 供验收。
 */
void d300_ui_vram_on_stop(void)
{
    const char *snap;

    if (g_ui == NULL || !g_ui->vram) {
        return;
    }
    d300_ui_render_vram(g_ui);
    dpy_gfx_update_full(g_ui->con);
    snap = getenv("D300_UI_PPM");
    if (snap != NULL && *snap != '\0') {
        d300_ui_dump_ppm(g_ui, snap);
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
    DEFINE_PROP_BOOL("popup", D300UIState, popup, false),
    DEFINE_PROP_BOOL("help", D300UIState, help, false),
    DEFINE_PROP_UINT32("desc-base", D300UIState, desc_base, 0x001BC020),
    DEFINE_PROP_UINT32("desc-count", D300UIState, desc_count, 70),
    DEFINE_PROP_UINT32("pool-base", D300UIState, pool_base, 0x003A7FC0),
    DEFINE_PROP_UINT32("pool-end", D300UIState, pool_end, 0x003AD000),
    DEFINE_PROP_BOOL("vram", D300UIState, vram, false),
    DEFINE_PROP_UINT32("fb-addr", D300UIState, fb_addr, 0x9F3E2B20),
    DEFINE_PROP_UINT32("fb-w", D300UIState, fb_w, D300_UI_W),
    DEFINE_PROP_UINT32("fb-h", D300UIState, fb_h, D300_UI_H),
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
