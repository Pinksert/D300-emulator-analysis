#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ui_gallery_pages.py —— 分页总览 PNG + 单文件 HTML 画廊（纯 Python 标准库，不依赖 PIL）。

用法（仓库根目录或任意目录）：
    python3 qemu-fr/tools/ui_gallery_pages.py

输入（已存在）：
    results/analysis/artifacts/ui_gallery_manifest.json     真实固件屏幕条目：name / ctx / fb0_nonzero / source ...（当前 180 条）
    results/analysis/screens/ui_ctx_<name>_fb0.png        640x480 8bpp 灰度 PNG（每张屏幕）

输出：
    results/analysis/screens/ui_gallery_page_01.png ...   每页 20 张（4 列 x 5 行），每张 1/2 缩放 320x240，
                                                  画布 1320x1272（顶部 24px 标题条），顺序 = manifest 顺序
    results/analysis/artifacts/ui_gallery_pages.json      每页对应的索引区间 / name / ctx / 来源
    results/analysis/ui_gallery.html              单文件画廊（相对路径引用 screens/ 下 PNG，无外部依赖；界面支持
                                                  zh / en / ja 三语切换，localStorage 记忆 + 浏览器语言回退）

不修改 probe_ui_ctx.sh / manifest / ui_contact_sheet.py 及其产物。
"""
import json
import os
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))  # D300-emulator-analysis/
ANALYSIS = os.path.join(ROOT, "results", "analysis")
SCREENS = os.path.join(ANALYSIS, "screens")
ARTIFACTS = os.path.join(ANALYSIS, "artifacts")
MANIFEST = os.path.join(ARTIFACTS, "ui_gallery_manifest.json")

# ---- 分页/拼图参数 ----
PAGE_SIZE = 20
COLS, ROWS = 4, 5
FB_W, FB_H = 640, 480
TILE_W, TILE_H = FB_W // 2, FB_H // 2  # 320x240（2x2 取左上采样）
PAD = 8
HEADER = 24
BG = 24
HEADER_BG = 34
HEADER_FG = 220
HEADER_LINE = 64
W = PAD + COLS * (TILE_W + PAD)                        # 1320
H = HEADER + PAD + ROWS * (TILE_H + PAD)               # 1272


# ---------------------------------------------------------------- PNG 编解码
def decode_gray_png(path):
    """解码 8bpp 灰度 PNG（彩色类型 0，非隔行），支持 filter 0..4。返回 (w, h, bytes)。"""
    data = open(path, "rb").read()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("不是 PNG: %s" % path)
    pos = 8
    idat = bytearray()
    w = h = bd = ct = None
    while pos + 8 <= len(data):
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        typ = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + ln]
        pos += 12 + ln
        if typ == b"IHDR":
            w, h, bd, ct, cm, fm, im = struct.unpack(">IIBBBBB", body)
            if bd != 8 or ct != 0 or im != 0:
                raise ValueError("仅支持 8bpp 非隔行灰度 PNG: %s (bd=%s ct=%s im=%s)" % (path, bd, ct, im))
        elif typ == b"IDAT":
            idat += body
        elif typ == b"IEND":
            break
    if w is None:
        raise ValueError("缺少 IHDR: %s" % path)
    raw = zlib.decompress(bytes(idat))
    stride = w
    out = bytearray(w * h)
    prev = bytearray(stride)
    p = 0
    for y in range(h):
        ft = raw[p]
        p += 1
        line = bytearray(raw[p:p + stride])
        p += stride
        if ft == 0:
            pass
        elif ft == 1:
            for i in range(1, stride):
                line[i] = (line[i] + line[i - 1]) & 0xFF
        elif ft == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif ft == 3:
            for i in range(stride):
                a = line[i - 1] if i else 0
                line[i] = (line[i] + ((a + prev[i]) >> 1)) & 0xFF
        elif ft == 4:
            for i in range(stride):
                a = line[i - 1] if i else 0
                b = prev[i]
                c = prev[i - 1] if i else 0
                pa = abs(b - c)
                pb = abs(a - c)
                pc = abs(a + b - 2 * c)
                if pa <= pb and pa <= pc:
                    pr = a
                elif pb <= pc:
                    pr = b
                else:
                    pr = c
                line[i] = (line[i] + pr) & 0xFF
        else:
            raise ValueError("未知 PNG filter %d: %s" % (ft, path))
        out[y * stride:(y + 1) * stride] = line
        prev = line
    return w, h, bytes(out)


def make_png(path, w, h, gray):
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    rows = b"".join(b"\x00" + bytes(gray[y * w:(y + 1) * w]) for y in range(h))
    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(rows, 9))
           + chunk(b"IEND", b""))
    with open(path, "wb") as f:
        f.write(png)


# ---------------------------------------------------------------- 5x7 点阵字（仅标题条用，全部大写）
_GLYPHS = {
    "A": ".###.|#...#|#...#|#####|#...#|#...#|#...#",
    "B": "####.|#...#|#...#|####.|#...#|#...#|####.",
    "C": ".###.|#...#|#....|#....|#....|#...#|.###.",
    "D": "####.|#...#|#...#|#...#|#...#|#...#|####.",
    "E": "#####|#....|#....|####.|#....|#....|#####",
    "F": "#####|#....|#....|####.|#....|#....|#....",
    "G": ".###.|#...#|#....|#.###|#...#|#...#|.###.",
    "H": "#...#|#...#|#...#|#####|#...#|#...#|#...#",
    "I": ".###.|..#..|..#..|..#..|..#..|..#..|.###.",
    "J": "..###|...#.|...#.|...#.|...#.|#..#.|.##..",
    "K": "#...#|#..#.|#.#..|##...|#.#..|#..#.|#...#",
    "L": "#....|#....|#....|#....|#....|#....|#####",
    "M": "#...#|##.##|#.#.#|#...#|#...#|#...#|#...#",
    "N": "#...#|##..#|#.#.#|#..##|#...#|#...#|#...#",
    "O": ".###.|#...#|#...#|#...#|#...#|#...#|.###.",
    "P": "####.|#...#|#...#|####.|#....|#....|#....",
    "Q": ".###.|#...#|#...#|#...#|#.#.#|#..#.|.##.#",
    "R": "####.|#...#|#...#|####.|#.#..|#..#.|#...#",
    "S": ".####|#....|#....|.###.|....#|....#|####.",
    "T": "#####|..#..|..#..|..#..|..#..|..#..|..#..",
    "U": "#...#|#...#|#...#|#...#|#...#|#...#|.###.",
    "V": "#...#|#...#|#...#|#...#|#...#|.#.#.|..#..",
    "W": "#...#|#...#|#...#|#...#|#.#.#|##.##|#...#",
    "X": "#...#|#...#|.#.#.|..#..|.#.#.|#...#|#...#",
    "Y": "#...#|#...#|.#.#.|..#..|..#..|..#..|..#..",
    "Z": "#####|....#|...#.|..#..|.#...|#....|#####",
    "0": ".###.|#...#|#..##|#.#.#|##..#|#...#|.###.",
    "1": "..#..|.##..|..#..|..#..|..#..|..#..|.###.",
    "2": ".###.|#...#|....#|...#.|..#..|.#...|#####",
    "3": "####.|....#|....#|.###.|....#|....#|####.",
    "4": "...#.|..##.|.#.#.|#..#.|#####|...#.|...#.",
    "5": "#####|#....|####.|....#|....#|#...#|.###.",
    "6": ".###.|#....|#....|####.|#...#|#...#|.###.",
    "7": "#####|....#|...#.|..#..|.#...|.#...|.#...",
    "8": ".###.|#...#|#...#|.###.|#...#|#...#|.###.",
    "9": ".###.|#...#|#...#|.####|....#|....#|.###.",
    " ": ".....|.....|.....|.....|.....|.....|.....",
    ".": ".....|.....|.....|..#..|.....|.....|.....",
    ":": ".....|..#..|..#..|.....|..#..|..#..|.....",
    "/": "....#|....#|...#.|..#..|.#...|#....|#....",
    "#": ".#.#.|.#.#.|#####|.#.#.|#####|.#.#.|.#.#.",
    "-": ".....|.....|.....|#####|.....|.....|.....",
    "_": ".....|.....|.....|.....|.....|.....|#####",
    "(": "...#.|..#..|.#...|.#...|.#...|..#..|...#.",
    ")": ".#...|..#..|...#.|...#.|...#.|..#..|.#...",
    ",": ".....|.....|.....|.....|..#..|..#..|.#...",
    "=": ".....|.....|#####|.....|#####|.....|.....",
    "+": ".....|..#..|..#..|#####|..#..|..#..|.....",
    ">": "#....|.#...|..#..|...#.|..#..|.#...|#....",
    "?": ".###.|#...#|....#|...#.|..#..|.....|..#..",
    "!": "..#..|..#..|..#..|..#..|..#..|.....|..#..",
    "|": "..#..|..#..|..#..|..#..|..#..|..#..|..#..",
}
FONT = {}
for _ch, _pat in _GLYPHS.items():
    FONT[_ch] = _pat.split("|")


def draw_text(canvas, w, x, y, text, color):
    """在 canvas(w x h) 的 (x,y) 处用 5x7 点阵写字（字符间距 1px，不越界）。"""
    h = len(canvas) // w
    cx = x
    for ch in text.upper():
        g = FONT.get(ch)
        if g is None:
            g = FONT["?"]
        for gy in range(7):
            py = y + gy
            if 0 <= py < h:
                row = g[gy]
                base = py * w
                for gx in range(5):
                    if row[gx] == "#":
                        px = cx + gx
                        if 0 <= px < w:
                            canvas[base + px] = color
        cx += 6
        if cx >= w - 6:
            break


# ---------------------------------------------------------------- 分页生成
def load_manifest():
    with open(MANIFEST, encoding="utf-8") as f:
        m = json.load(f)
    entries = m["entries"] if isinstance(m, dict) else m
    return entries


def build_pages(entries):
    pages_meta = []
    page_count = (len(entries) + PAGE_SIZE - 1) // PAGE_SIZE
    for pno in range(page_count):
        chunk = entries[pno * PAGE_SIZE:(pno + 1) * PAGE_SIZE]
        out_name = "ui_gallery_page_%02d.png" % (pno + 1)
        out_path = os.path.join(SCREENS, out_name)
        canvas = bytearray([BG]) * (W * H)
        # 标题条底 + 分隔线
        for y in range(HEADER):
            canvas[y * W:(y + 1) * W] = bytes([HEADER_BG]) * W
        canvas[(HEADER - 1) * W:HEADER * W] = bytes([HEADER_LINE]) * W
        first_i = pno * PAGE_SIZE
        last_i = first_i + len(chunk) - 1
        label = "PAGE %02d/%02d  IDX %03d..%03d  CTX %s..%s  %s .. %s" % (
            pno + 1, page_count, first_i, last_i,
            chunk[0]["ctx"], chunk[-1]["ctx"], chunk[0]["name"], chunk[-1]["name"])
        draw_text(canvas, W, PAD, (HEADER - 7) // 2, label, HEADER_FG)

        tile_meta = []
        for slot, e in enumerate(chunk):
            name = e["name"]
            img_rel = "ui_ctx_%s_fb0.png" % name
            img_path = os.path.join(SCREENS, img_rel)
            w, h, fb = decode_gray_png(img_path)
            if w != FB_W or h != FB_H:
                raise ValueError("%s 尺寸 %dx%d != %dx%d" % (img_path, w, h, FB_W, FB_H))
            cx = slot % COLS
            cy = slot // COLS
            x0 = PAD + cx * (TILE_W + PAD)
            y0 = HEADER + PAD + cy * (TILE_H + PAD)
            for ty in range(TILE_H):
                src_row = fb[(ty * 2) * FB_W:(ty * 2 + 1) * FB_W]
                dst = (y0 + ty) * W + x0
                canvas[dst:dst + TILE_W] = src_row[0::2]
            idx = first_i + slot
            print("  tile %02d #%03d %-16s ctx=%s %s" % (
                slot, idx, name, e["ctx"], e.get("source", "")))
            tile_meta.append({
                "index": idx,
                "slot": slot,
                "name": name,
                "ctx": e["ctx"],
                "fb0_nonzero": e.get("fb0_nonzero"),
                "source": e.get("source"),
            })
        make_png(out_path, W, H, canvas)
        print("page %02d/%02d: idx %d..%d (%d 张) name %s..%s ctx %s..%s -> %s (%dx%d)" % (
            pno + 1, page_count, first_i, last_i, len(chunk),
            chunk[0]["name"], chunk[-1]["name"], chunk[0]["ctx"], chunk[-1]["ctx"],
            os.path.relpath(out_path, ROOT).replace(os.sep, "/"), W, H))
        pages_meta.append({
            "page": pno + 1,
            "file": out_name,
            "width": W,
            "height": H,
            "cols": COLS,
            "rows": ROWS,
            "tile_width": TILE_W,
            "tile_height": TILE_H,
            "header": HEADER,
            "first_index": first_i,
            "last_index": last_i,
            "count": len(chunk),
            "name_first": chunk[0]["name"],
            "name_last": chunk[-1]["name"],
            "ctx_first": chunk[0]["ctx"],
            "ctx_last": chunk[-1]["ctx"],
            "entries": tile_meta,
        })
    doc = {
        "generated_by": "qemu-fr/tools/ui_gallery_pages.py",
        "manifest": "results/analysis/artifacts/ui_gallery_manifest.json",
        "total_entries": len(entries),
        "page_size": PAGE_SIZE,
        "cols": COLS,
        "rows": ROWS,
        "tile_width": TILE_W,
        "tile_height": TILE_H,
        "page_width": W,
        "page_height": H,
        "page_count": page_count,
        "pages": pages_meta,
    }
    json_path = os.path.join(ARTIFACTS, "ui_gallery_pages.json")
    with open(json_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print("pages json -> %s (%d 页)" % (
        os.path.relpath(json_path, ROOT).replace(os.sep, "/"), page_count))
    return doc


# ---------------------------------------------------------------- HTML 画廊
# 界面文案词典（zh / en / ja）。屏幕图片/名称/ctx 等 manifest 数据不翻译。
# 占位符 {xxx} 由前端 T(key, params) 替换；缺失 key 回退 zh -> en -> key 本身。
I18N_TEXT = {
    "zh": {
        "doc_title": "D300 固件 UI 屏幕画廊（{total} 张）",
        "h1": "D300 固件 UI 屏幕画廊",
        "lang_aria": "界面语言",
        "intro_html": "共 <b>{total}</b> 张真实固件屏幕（640×480 灰度，FB0 帧缓冲原始像素）。顺序与 <code>results/analysis/artifacts/ui_gallery_manifest.json</code> 的 <code>entries</code> 索引一致（#000–#{last_idx}）。",
        "source_html": "来源：<code>qemu-fr/tools/probe_ui_ctx.sh</code> 的 <code>ITEMS</code> 列表经 call-on-pc 探针 dump 的帧缓冲，截图脚本 <code>ui_shots.sh</code> 转 PNG；像素为固件自己画进帧缓冲的真实界面，帧缓冲证据与说明见 <a href=\"ui_framebuffer.md\">ui_framebuffer.md</a>。",
        "overview_html": "静态总览：<a href=\"screens/ui_gallery_contact_sheet.png\">缩略总览图（174 张 1/4 缩放）</a> · 分页总览 PNG（每页 20 张，4×5）：{page_links} · <a href=\"artifacts/ui_gallery_pages.json\">ui_gallery_pages.json</a>",
        "stat_screens": "<b>{total}</b>张屏幕",
        "stat_existing": "<b>{n_existing}</b>existing（既有上下文）",
        "stat_ramsig": "<b>{n_ramsig}</b>ram_sig（RAM 签名扫描）",
        "stat_other": "<b>{n_other}</b>其他来源",
        "stat_pages": "<b>{pg_count}</b>页分页总览（{page_size} 张/页）",
        "stat_fmt": "<b>640×480</b>8bpp 灰度 FB0",
        "filter_aria": "筛选",
        "search_placeholder": "搜索 name / ctx，例如 iso、yesno、0x9F5B...",
        "search_field_aria": "搜索字段",
        "opt_all_fields": "全部字段（name + ctx）",
        "opt_name_only": "仅 name",
        "opt_ctx_only": "仅 ctx",
        "src_aria": "来源筛选",
        "opt_all_sources": "全部来源",
        "opt_existing": "existing（{n_existing}）",
        "opt_ramsig": "ram_sig（{n_ramsig}）",
        "reset_btn": "重置",
        "grid_aria": "屏幕缩略图网格",
        "empty": "没有匹配的条目，试试清空搜索或重置筛选。",
        "pages_summary": "分页总览图（{pg_count} 页，每页 20 张，4 列 × 5 行，320×240 / 张；点击看原图）",
        "footer_html": "由 <code>qemu-fr/tools/ui_gallery_pages.py</code> 生成 · 数据内嵌自 <code>results/analysis/artifacts/ui_gallery_manifest.json</code> · 图片经相对路径 <code>screens/ui_ctx_&lt;name&gt;_fb0.png</code> 引用 · 纯静态、无外部依赖、可离线打开。",
        "lightbox_aria": "放大查看",
        "close_aria": "关闭",
        "lb_raw": "打开原图 ↗",
        "lb_prev": "← 上一张",
        "lb_next": "下一张 →",
        "zoom_aria": "放大查看 {name}",
        "nz_short": "非零 {n}",
        "count_shown": "显示 {v} / {t} 张",
        "page_alt": "分页总览 第 {page} 页",
        "page_caption": "第 {page} 页 · #{first}–#{last} · {name_first} … {name_last}",
        "lb_ctx": "ctx",
        "lb_nonzero": "非零像素",
        "lb_source": "来源",
        "lb_hash": "hash",
        "lb_sheetpos": "sheet/pos",
        "lb_file": "文件",
    },
    "en": {
        "doc_title": "D300 Firmware UI Screen Gallery ({total} screens)",
        "h1": "D300 Firmware UI Screen Gallery",
        "lang_aria": "Interface language",
        "intro_html": "A total of <b>{total}</b> real firmware screens (640×480 grayscale, raw FB0 framebuffer pixels). The order matches the <code>entries</code> indices in <code>results/analysis/artifacts/ui_gallery_manifest.json</code> (#000–#{last_idx}).",
        "source_html": "Source: framebuffers dumped by the call-on-pc probe from the <code>ITEMS</code> list in <code>qemu-fr/tools/probe_ui_ctx.sh</code>, converted to PNG by the screenshot script <code>ui_shots.sh</code>; the pixels are the real screens drawn by the firmware into the framebuffer. See <a href=\"ui_framebuffer.md\">ui_framebuffer.md</a> for framebuffer evidence and notes.",
        "overview_html": "Static overview: <a href=\"screens/ui_gallery_contact_sheet.png\">contact sheet (174 screens at 1/4 scale)</a> · paged overview PNGs (20 screens per page, 4×5): {page_links} · <a href=\"artifacts/ui_gallery_pages.json\">ui_gallery_pages.json</a>",
        "stat_screens": "<b>{total}</b> screens",
        "stat_existing": "<b>{n_existing}</b> existing (existing contexts)",
        "stat_ramsig": "<b>{n_ramsig}</b> ram_sig (RAM signature scan)",
        "stat_other": "<b>{n_other}</b> other sources",
        "stat_pages": "<b>{pg_count}</b> overview pages ({page_size} screens/page)",
        "stat_fmt": "<b>640×480</b> 8bpp grayscale FB0",
        "filter_aria": "Filters",
        "search_placeholder": "Search name / ctx, e.g. iso, yesno, 0x9F5B...",
        "search_field_aria": "Search field",
        "opt_all_fields": "All fields (name + ctx)",
        "opt_name_only": "name only",
        "opt_ctx_only": "ctx only",
        "src_aria": "Source filter",
        "opt_all_sources": "All sources",
        "opt_existing": "existing ({n_existing})",
        "opt_ramsig": "ram_sig ({n_ramsig})",
        "reset_btn": "Reset",
        "grid_aria": "Screen thumbnail grid",
        "empty": "No matching entries. Try clearing the search or resetting the filters.",
        "pages_summary": "Paged overview images ({pg_count} pages, 20 screens per page, 4 cols × 5 rows, 320×240 each; click to view full size)",
        "footer_html": "Generated by <code>qemu-fr/tools/ui_gallery_pages.py</code> · Data embedded from <code>results/analysis/artifacts/ui_gallery_manifest.json</code> · Images referenced via relative paths <code>screens/ui_ctx_&lt;name&gt;_fb0.png</code> · Purely static, no external dependencies, works offline.",
        "lightbox_aria": "Enlarge view",
        "close_aria": "Close",
        "lb_raw": "Open full image ↗",
        "lb_prev": "← Prev",
        "lb_next": "Next →",
        "zoom_aria": "Enlarge {name}",
        "nz_short": "non-zero {n}",
        "count_shown": "Showing {v} / {t}",
        "page_alt": "Overview page {page}",
        "page_caption": "Page {page} · #{first}–#{last} · {name_first} … {name_last}",
        "lb_ctx": "ctx",
        "lb_nonzero": "Non-zero pixels",
        "lb_source": "Source",
        "lb_hash": "hash",
        "lb_sheetpos": "sheet/pos",
        "lb_file": "File",
    },
    "ja": {
        "doc_title": "D300 ファームウェア UI 画面ギャラリー（{total} 枚）",
        "h1": "D300 ファームウェア UI 画面ギャラリー",
        "lang_aria": "表示言語",
        "intro_html": "実機ファームウェアの画面 <b>{total}</b> 枚（640×480 グレースケール、FB0 フレームバッファの生ピクセル）。順序は <code>results/analysis/artifacts/ui_gallery_manifest.json</code> の <code>entries</code> インデックス（#000–#{last_idx}）と一致します。",
        "source_html": "出典：<code>qemu-fr/tools/probe_ui_ctx.sh</code> の <code>ITEMS</code> リストを call-on-pc プローブでダンプしたフレームバッファを、スクリーンショットスクリプト <code>ui_shots.sh</code> で PNG に変換。ピクセルはファームウェアがフレームバッファに描画した実際の画面です。フレームバッファの証拠と説明は <a href=\"ui_framebuffer.md\">ui_framebuffer.md</a> を参照。",
        "overview_html": "静的概要：<a href=\"screens/ui_gallery_contact_sheet.png\">サムネイル一覧（174 枚・1/4 縮小）</a> · ページ別一覧 PNG（1 ページ 20 枚、4×5）：{page_links} · <a href=\"artifacts/ui_gallery_pages.json\">ui_gallery_pages.json</a>",
        "stat_screens": "<b>{total}</b> 枚の画面",
        "stat_existing": "<b>{n_existing}</b> existing（既存コンテキスト）",
        "stat_ramsig": "<b>{n_ramsig}</b> ram_sig（RAM シグネチャスキャン）",
        "stat_other": "<b>{n_other}</b> その他の出典",
        "stat_pages": "<b>{pg_count}</b> ページ一覧（{page_size} 枚/ページ）",
        "stat_fmt": "<b>640×480</b> 8bpp グレースケール FB0",
        "filter_aria": "絞り込み",
        "search_placeholder": "name / ctx を検索（例: iso、yesno、0x9F5B...）",
        "search_field_aria": "検索対象フィールド",
        "opt_all_fields": "すべてのフィールド（name + ctx）",
        "opt_name_only": "name のみ",
        "opt_ctx_only": "ctx のみ",
        "src_aria": "出典フィルター",
        "opt_all_sources": "すべての出典",
        "opt_existing": "existing（{n_existing}）",
        "opt_ramsig": "ram_sig（{n_ramsig}）",
        "reset_btn": "リセット",
        "grid_aria": "画面サムネイル一覧",
        "empty": "一致する項目がありません。検索を空にするかフィルターをリセットしてください。",
        "pages_summary": "ページ別一覧画像（{pg_count} ページ、1 ページ 20 枚、4 列 × 5 行、320×240 / 枚、クリックで原寸表示）",
        "footer_html": "<code>qemu-fr/tools/ui_gallery_pages.py</code> により生成 · データは <code>results/analysis/artifacts/ui_gallery_manifest.json</code> から埋め込み · 画像は相対パス <code>screens/ui_ctx_&lt;name&gt;_fb0.png</code> で参照 · 完全に静的・外部依存なし・オフラインで表示可能。",
        "lightbox_aria": "拡大表示",
        "close_aria": "閉じる",
        "lb_raw": "元画像を開く ↗",
        "lb_prev": "← 前へ",
        "lb_next": "次へ →",
        "zoom_aria": "{name} を拡大表示",
        "nz_short": "非ゼロ {n}",
        "count_shown": "{v} / {t} 枚を表示",
        "page_alt": "一覧ページ {page}",
        "page_caption": "{page} ページ · #{first}–#{last} · {name_first} … {name_last}",
        "lb_ctx": "ctx",
        "lb_nonzero": "非ゼロ画素",
        "lb_source": "出典",
        "lb_hash": "hash",
        "lb_sheetpos": "sheet/pos",
        "lb_file": "ファイル",
    },
}


def build_html(entries, pages_doc):
    items = []
    for i, e in enumerate(entries):
        item = {
            "i": i,
            "name": e["name"],
            "ctx": e["ctx"],
            "fb0_nonzero": e.get("fb0_nonzero"),
            "source": e.get("source", ""),
            "img": "screens/ui_ctx_%s_fb0.png" % e["name"],
        }
        if "hash" in e:
            item["hash"] = e["hash"]
        if "sheet" in e:
            item["sheet"] = e["sheet"]
            item["pos"] = e.get("pos")
        items.append(item)
    n_existing = sum(1 for e in entries if e.get("source") == "existing")
    n_ramsig = sum(1 for e in entries if e.get("source") == "ram_sig")
    n_other = len(entries) - n_existing - n_ramsig
    pages_summary = [{
        "page": p["page"], "file": "screens/" + p["file"], "first": p["first_index"], "last": p["last_index"],
        "count": p["count"], "name_first": p["name_first"], "name_last": p["name_last"],
    } for p in pages_doc["pages"]]

    def js(obj):
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")

    data_json = js(items)
    pages_json = js(pages_summary)
    i18n_json = js(I18N_TEXT)
    total = len(entries)
    pg_count = pages_doc["page_count"]

    page_links = " ".join(
        '<a href="%s">%d</a>' % (p["file"], p["page"]) for p in pages_summary)

    html = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>D300 固件 UI 屏幕画廊（%(total)d 张）</title>
<style>
  :root {
    --bg: #121417; --panel: #1b1f24; --panel2: #22272e; --line: #2e353d;
    --fg: #e6edf3; --dim: #9aa7b4; --accent: #58a6ff; --warn: #d29922; --ok: #3fb950;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body {
    background: var(--bg); color: var(--fg);
    font-family: -apple-system, "Segoe UI", "Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC", sans-serif;
    line-height: 1.5; font-size: 14px;
  }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  code { background: var(--panel2); padding: 1px 5px; border-radius: 4px; font-size: 12px; }
  .wrap { max-width: 1560px; margin: 0 auto; padding: 18px 16px 40px; }
  header.top h1 { margin: 0 0 6px; font-size: 22px; font-weight: 650; letter-spacing: .3px; }
  .top-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px 14px; }
  .top-row h1 { margin: 0; flex: 1 1 auto; min-width: 200px; }
  .lang-switch {
    display: inline-flex; align-items: center; gap: 4px; flex: 0 0 auto;
    background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 3px;
  }
  .lang-switch button {
    background: transparent; color: var(--dim); border: 1px solid transparent; border-radius: 6px;
    padding: 4px 10px; font-size: 12px; cursor: pointer; font-family: inherit; line-height: 1.4;
  }
  .lang-switch button:hover { color: var(--fg); }
  .lang-switch button[aria-pressed="true"] {
    background: var(--panel2); color: var(--fg); border-color: var(--accent); font-weight: 600;
  }
  header.top p { margin: 3px 0; color: var(--dim); }
  .stats { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
  .stat {
    background: var(--panel); border: 1px solid var(--line); border-radius: 8px;
    padding: 5px 10px; font-size: 12px; color: var(--dim);
  }
  .stat b { color: var(--fg); font-size: 14px; margin-right: 3px; }
  .controls {
    position: sticky; top: 0; z-index: 20;
    display: flex; flex-wrap: wrap; align-items: center; gap: 8px;
    margin: 14px 0 12px; padding: 10px 12px;
    background: rgba(27,31,36,.96); border: 1px solid var(--line); border-radius: 10px;
    backdrop-filter: blur(4px);
  }
  .controls input[type=search], .controls select, .controls button {
    background: var(--panel2); color: var(--fg); border: 1px solid var(--line);
    border-radius: 7px; padding: 6px 10px; font-size: 13px; outline: none;
  }
  .controls input[type=search] { flex: 1 1 240px; min-width: 180px; }
  .controls input[type=search]:focus, .controls select:focus { border-color: var(--accent); }
  .controls button { cursor: pointer; }
  .controls button:hover { border-color: var(--accent); }
  .count { color: var(--dim); font-size: 12px; margin-left: auto; white-space: nowrap; }
  .grid {
    display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 12px;
  }
  .card {
    margin: 0; background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
    overflow: hidden; display: flex; flex-direction: column;
    transition: border-color .12s ease, transform .12s ease;
  }
  .card:hover { border-color: var(--accent); }
  .card[hidden] { display: none; }
  .thumb {
    display: block; width: 100%%; padding: 0; margin: 0; border: 0; background: #000;
    cursor: zoom-in; aspect-ratio: 4 / 3; overflow: hidden;
  }
  .thumb img {
    display: block; width: 100%%; height: 100%%; object-fit: contain;
    image-rendering: auto;
  }
  figcaption { padding: 8px 10px 9px; }
  .row1 { display: flex; align-items: center; gap: 6px; min-width: 0; }
  .idx { color: var(--dim); font-family: ui-monospace, Consolas, monospace; font-size: 11px; }
  .name { font-weight: 600; font-size: 14px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; flex: 1 1 auto; }
  .badge {
    flex: 0 0 auto; font-size: 10px; padding: 1px 6px; border-radius: 999px;
    border: 1px solid var(--line); color: var(--dim); text-transform: none;
  }
  .badge.ram_sig { color: var(--ok); border-color: rgba(63,185,80,.45); background: rgba(63,185,80,.08); }
  .badge.existing { color: var(--accent); border-color: rgba(88,166,255,.45); background: rgba(88,166,255,.08); }
  .meta {
    display: flex; justify-content: space-between; gap: 8px; margin-top: 3px;
    color: var(--dim); font-size: 12px; font-family: ui-monospace, Consolas, monospace;
  }
  .meta .nz { color: #c9d1d9; }
  .empty { color: var(--dim); text-align: center; padding: 40px 0; }
  details.pages {
    margin-top: 26px; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 10px 14px;
  }
  details.pages summary { cursor: pointer; color: var(--fg); font-weight: 600; }
  details.pages .pgrid {
    display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 10px; margin-top: 10px;
  }
  details.pages a.pcard { display: block; color: var(--dim); font-size: 12px; }
  details.pages a.pcard img { width: 100%%; height: auto; display: block; border-radius: 6px; border: 1px solid var(--line); background: #000; }
  details.pages a.pcard:hover img { border-color: var(--accent); }
  footer { margin-top: 26px; color: var(--dim); font-size: 12px; border-top: 1px solid var(--line); padding-top: 12px; }
  /* lightbox */
  dialog#lb {
    padding: 0; border: 1px solid var(--line); border-radius: 12px; background: #0d0f12; color: var(--fg);
    max-width: 96vw; max-height: 96vh; width: auto; overflow: hidden;
  }
  dialog#lb::backdrop { background: rgba(0,0,0,.78); }
  .lb-inner { display: flex; flex-direction: column; width: min(92vw, 1240px); max-height: 94vh; }
  .lb-top { display: flex; align-items: center; gap: 10px; padding: 8px 12px; border-bottom: 1px solid var(--line); }
  .lb-title { font-weight: 650; font-size: 15px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .lb-title small { color: var(--dim); font-weight: 400; margin-left: 8px; font-family: ui-monospace, Consolas, monospace; }
  .lb-close {
    margin-left: auto; background: var(--panel2); color: var(--fg); border: 1px solid var(--line);
    border-radius: 7px; padding: 3px 10px; font-size: 16px; cursor: pointer;
  }
  .lb-close:hover { border-color: var(--accent); }
  .lb-stage { flex: 1 1 auto; min-height: 0; display: flex; align-items: center; justify-content: center; background: #000; overflow: hidden; }
  .lb-stage img { max-width: 100%%; max-height: calc(94vh - 140px); width: auto; height: auto; display: block; object-fit: contain; }
  .lb-bar { display: flex; align-items: center; gap: 10px; padding: 8px 12px; border-top: 1px solid var(--line); flex-wrap: wrap; }
  .lb-info { color: var(--dim); font-size: 12px; font-family: ui-monospace, Consolas, monospace; }
  .lb-info b { color: var(--fg); }
  .lb-actions { margin-left: auto; display: flex; gap: 8px; align-items: center; }
  .lb-actions button {
    background: var(--panel2); color: var(--fg); border: 1px solid var(--line); border-radius: 7px;
    padding: 5px 12px; font-size: 13px; cursor: pointer;
  }
  .lb-actions button:hover { border-color: var(--accent); }
  .lb-actions button:disabled { opacity: .35; cursor: default; }
  .lb-actions a { font-size: 12px; }
  @media (max-width: 640px) {
    .wrap { padding: 12px 10px 30px; }
    .grid { grid-template-columns: repeat(auto-fill, minmax(160px, 1fr)); gap: 8px; }
    .meta { font-size: 11px; }
    .count { margin-left: 0; width: 100%%; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="top-row">
      <h1 data-i18n="h1">D300 固件 UI 屏幕画廊</h1>
      <div class="lang-switch" id="lang-switch" role="group" aria-label="界面语言" data-i18n-aria-label="lang_aria">
        <button type="button" data-lang="zh" lang="zh-CN" aria-pressed="true">中文</button>
        <button type="button" data-lang="en" lang="en" aria-pressed="false">English</button>
        <button type="button" data-lang="ja" lang="ja" aria-pressed="false">日本語</button>
      </div>
    </div>
    <p data-i18n-html="intro_html">共 <b>%(total)d</b> 张真实固件屏幕（640×480 灰度，FB0 帧缓冲原始像素）。顺序与 <code>results/analysis/artifacts/ui_gallery_manifest.json</code> 的 <code>entries</code> 索引一致（#000–#%(last_idx)03d）。</p>
    <p data-i18n-html="source_html">来源：<code>qemu-fr/tools/probe_ui_ctx.sh</code> 的 <code>ITEMS</code> 列表经 call-on-pc 探针 dump 的帧缓冲，截图脚本 <code>ui_shots.sh</code> 转 PNG；像素为固件自己画进帧缓冲的真实界面，帧缓冲证据与说明见 <a href="ui_framebuffer.md">ui_framebuffer.md</a>。</p>
    <p data-i18n-html="overview_html">静态总览：<a href="screens/ui_gallery_contact_sheet.png">缩略总览图（174 张 1/4 缩放）</a> · 分页总览 PNG（每页 20 张，4×5）：%(page_links)s · <a href="artifacts/ui_gallery_pages.json">ui_gallery_pages.json</a></p>
    <div class="stats">
      <span class="stat" data-i18n-html="stat_screens"><b>%(total)d</b>张屏幕</span>
      <span class="stat" data-i18n-html="stat_existing"><b>%(n_existing)d</b>existing（既有上下文）</span>
      <span class="stat" data-i18n-html="stat_ramsig"><b>%(n_ramsig)d</b>ram_sig（RAM 签名扫描）</span>
      %(other_stat)s
      <span class="stat" data-i18n-html="stat_pages"><b>%(pg_count)d</b>页分页总览（%(page_size)d 张/页）</span>
      <span class="stat" data-i18n-html="stat_fmt"><b>640×480</b>8bpp 灰度 FB0</span>
    </div>
  </header>

  <section class="controls" aria-label="筛选" data-i18n-aria-label="filter_aria">
    <input id="q" type="search" placeholder="搜索 name / ctx，例如 iso、yesno、0x9F5B..." autocomplete="off" spellcheck="false" aria-label="搜索 name / ctx" data-i18n-placeholder="search_placeholder" data-i18n-aria-label="search_placeholder">
    <select id="field" aria-label="搜索字段" data-i18n-aria-label="search_field_aria">
      <option value="all" data-i18n="opt_all_fields">全部字段（name + ctx）</option>
      <option value="name" data-i18n="opt_name_only">仅 name</option>
      <option value="ctx" data-i18n="opt_ctx_only">仅 ctx</option>
    </select>
    <select id="src" aria-label="来源筛选" data-i18n-aria-label="src_aria">
      <option value="all" data-i18n="opt_all_sources">全部来源</option>
      <option value="existing" data-i18n="opt_existing">existing（%(n_existing)d）</option>
      <option value="ram_sig" data-i18n="opt_ramsig">ram_sig（%(n_ramsig)d）</option>
    </select>
    <button id="reset" type="button" data-i18n="reset_btn">重置</button>
    <span id="count" class="count"></span>
  </section>

  <main id="grid" class="grid" aria-label="屏幕缩略图网格" data-i18n-aria-label="grid_aria"></main>
  <p id="empty" class="empty" hidden data-i18n="empty">没有匹配的条目，试试清空搜索或重置筛选。</p>

  <details class="pages">
    <summary data-i18n="pages_summary">分页总览图（%(pg_count)d 页，每页 20 张，4 列 × 5 行，320×240 / 张；点击看原图）</summary>
    <div class="pgrid" id="pgrid"></div>
  </details>

  <footer data-i18n-html="footer_html">
    由 <code>qemu-fr/tools/ui_gallery_pages.py</code> 生成 · 数据内嵌自 <code>results/analysis/artifacts/ui_gallery_manifest.json</code> · 图片经相对路径 <code>screens/ui_ctx_&lt;name&gt;_fb0.png</code> 引用 · 纯静态、无外部依赖、可离线打开。
  </footer>
</div>

<dialog id="lb" aria-label="放大查看" data-i18n-aria-label="lightbox_aria">
  <div class="lb-inner">
    <div class="lb-top">
      <div class="lb-title" id="lb-title"></div>
      <button class="lb-close" id="lb-close" type="button" aria-label="关闭" data-i18n-aria-label="close_aria">×</button>
    </div>
    <div class="lb-stage"><img id="lb-img" alt=""></div>
    <div class="lb-bar">
      <div class="lb-info" id="lb-info"></div>
      <div class="lb-actions">
        <a id="lb-raw" href="#" target="_blank" rel="noopener" data-i18n="lb_raw">打开原图 ↗</a>
        <button id="lb-prev" type="button" data-i18n="lb_prev">← 上一张</button>
        <button id="lb-next" type="button" data-i18n="lb_next">下一张 →</button>
      </div>
    </div>
  </div>
</dialog>

<script id="manifest-data" type="application/json">%(data_json)s</script>
<script id="pages-data" type="application/json">%(pages_json)s</script>
<script id="i18n-data" type="application/json">%(i18n_json)s</script>
<script>
(function () {
  "use strict";
  var DATA = JSON.parse(document.getElementById("manifest-data").textContent);
  var PAGES = JSON.parse(document.getElementById("pages-data").textContent);
  var I18N = JSON.parse(document.getElementById("i18n-data").textContent);
  var LANG_KEY = "d300_ui_gallery_lang";
  var SUPPORTED = ["zh", "en", "ja"];
  var LANG_ATTR = { zh: "zh-CN", en: "en", ja: "ja" };
  var grid = document.getElementById("grid");
  var qEl = document.getElementById("q");
  var fieldEl = document.getElementById("field");
  var srcEl = document.getElementById("src");
  var countEl = document.getElementById("count");
  var emptyEl = document.getElementById("empty");
  var cards = [];
  var thumbBtns = [];
  var nzSpans = [];
  var pageRefs = [];
  var visible = [];

  // 统计参数（供界面文案占位符替换）
  var nExisting = 0;
  var nRamsig = 0;
  DATA.forEach(function (it) {
    if (it.source === "existing") nExisting++;
    else if (it.source === "ram_sig") nRamsig++;
  });
  var pageLinks = PAGES.map(function (p) {
    return '<a href="' + p.file + '">' + p.page + "</a>";
  }).join(" ");
  var PARAMS = {
    total: DATA.length,
    last_idx: DATA.length - 1,
    n_existing: nExisting,
    n_ramsig: nRamsig,
    n_other: DATA.length - nExisting - nRamsig,
    pg_count: PAGES.length,
    page_size: 20,
    page_links: pageLinks
  };

  function detectLang() {
    try {
      var saved = localStorage.getItem(LANG_KEY);
      if (saved && SUPPORTED.indexOf(saved) !== -1) return saved;
    } catch (e) {}
    var navs = (navigator.languages && navigator.languages.length) ? navigator.languages : [navigator.language || ""];
    for (var i = 0; i < navs.length; i++) {
      var l = String(navs[i] || "").toLowerCase();
      if (l.indexOf("zh") === 0) return "zh";
      if (l.indexOf("ja") === 0) return "ja";
      if (l.indexOf("en") === 0) return "en";
    }
    return "zh";
  }

  var lang = detectLang();

  function fmt(s, params) {
    return String(s).replace(/\{(\w+)\}/g, function (m, k) {
      return Object.prototype.hasOwnProperty.call(params, k) ? String(params[k]) : m;
    });
  }

  function T(key, extra) {
    var d = I18N[lang] || {};
    var v = d[key];
    if (v === undefined || v === null || v === "") v = (I18N.zh || {})[key];
    if (v === undefined || v === null || v === "") v = (I18N.en || {})[key];
    if (v === undefined || v === null || v === "") return key;
    var p = {};
    var k;
    for (k in PARAMS) {
      if (Object.prototype.hasOwnProperty.call(PARAMS, k)) p[k] = PARAMS[k];
    }
    if (extra) {
      for (k in extra) {
        if (Object.prototype.hasOwnProperty.call(extra, k)) p[k] = extra[k];
      }
    }
    return fmt(v, p);
  }

  function pad3(n) { return ("000" + n).slice(-3); }

  // 构建卡片
  DATA.forEach(function (it) {
    var fig = document.createElement("figure");
    fig.className = "card";
    fig.dataset.i = String(it.i);

    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "thumb";
    btn.setAttribute("aria-label", T("zoom_aria", { name: it.name }));
    btn.title = it.name + " · " + it.ctx;

    var img = document.createElement("img");
    img.src = it.img;
    img.alt = it.name + " ctx=" + it.ctx;
    img.width = 640;
    img.height = 480;
    img.loading = "lazy";
    img.decoding = "async";
    btn.appendChild(img);
    btn.addEventListener("click", function () { openLightbox(it.i); });

    var cap = document.createElement("figcaption");
    var row1 = document.createElement("div");
    row1.className = "row1";
    var idx = document.createElement("span");
    idx.className = "idx";
    idx.textContent = "#" + pad3(it.i);
    var nm = document.createElement("span");
    nm.className = "name";
    nm.textContent = it.name;
    var badge = document.createElement("span");
    badge.className = "badge " + (it.source || "");
    badge.textContent = it.source || "unknown";
    row1.appendChild(idx);
    row1.appendChild(nm);
    row1.appendChild(badge);

    var meta = document.createElement("div");
    meta.className = "meta";
    var ctx = document.createElement("span");
    ctx.textContent = it.ctx;
    var nz = document.createElement("span");
    nz.className = "nz";
    nz.textContent = T("nz_short", { n: it.fb0_nonzero == null ? "-" : it.fb0_nonzero });
    meta.appendChild(ctx);
    meta.appendChild(nz);

    cap.appendChild(row1);
    cap.appendChild(meta);
    fig.appendChild(btn);
    fig.appendChild(cap);
    grid.appendChild(fig);
    cards.push(fig);
    thumbBtns.push(btn);
    nzSpans.push(nz);
  });

  // 分页总览区
  var pgrid = document.getElementById("pgrid");
  PAGES.forEach(function (p) {
    var a = document.createElement("a");
    a.className = "pcard";
    a.href = p.file;
    a.target = "_blank";
    a.rel = "noopener";
    var im = document.createElement("img");
    im.src = p.file;
    im.alt = T("page_alt", { page: p.page });
    im.loading = "lazy";
    im.width = 1320;
    im.height = 1272;
    var txt = document.createTextNode("");
    a.appendChild(im);
    a.appendChild(txt);
    pgrid.appendChild(a);
    pageRefs.push({ img: im, txt: txt, p: p });
  });

  function updatePageRefs() {
    pageRefs.forEach(function (r) {
      var p = r.p;
      r.img.alt = T("page_alt", { page: p.page });
      r.txt.nodeValue = T("page_caption", {
        page: p.page,
        first: pad3(p.first),
        last: pad3(p.last),
        name_first: p.name_first,
        name_last: p.name_last
      });
    });
  }

  function updateCardTexts() {
    DATA.forEach(function (it, i) {
      if (thumbBtns[i]) thumbBtns[i].setAttribute("aria-label", T("zoom_aria", { name: it.name }));
      if (nzSpans[i]) nzSpans[i].textContent = T("nz_short", { n: it.fb0_nonzero == null ? "-" : it.fb0_nonzero });
    });
    updatePageRefs();
  }

  // 筛选
  function applyFilter() {
    var q = qEl.value.trim().toLowerCase();
    var field = fieldEl.value;
    var src = srcEl.value;
    visible = [];
    DATA.forEach(function (it) {
      var ok = true;
      if (src !== "all" && it.source !== src) ok = false;
      if (ok && q) {
        var inName = it.name.toLowerCase().indexOf(q) !== -1;
        var inCtx = it.ctx.toLowerCase().indexOf(q) !== -1 ||
                    it.ctx.toLowerCase().replace(/^0x/, "").indexOf(q.replace(/^0x/, "")) !== -1;
        if (field === "name") ok = inName;
        else if (field === "ctx") ok = inCtx;
        else ok = inName || inCtx;
      }
      if (ok) visible.push(it.i);
      cards[it.i].hidden = !ok;
    });
    countEl.textContent = T("count_shown", { v: visible.length, t: DATA.length });
    emptyEl.hidden = visible.length !== 0;
    if (dialog.open) syncNav();
  }

  qEl.addEventListener("input", applyFilter);
  fieldEl.addEventListener("change", applyFilter);
  srcEl.addEventListener("change", applyFilter);
  document.getElementById("reset").addEventListener("click", function () {
    qEl.value = ""; fieldEl.value = "all"; srcEl.value = "all"; applyFilter(); qEl.focus();
  });

  // Lightbox
  var dialog = document.getElementById("lb");
  var lbImg = document.getElementById("lb-img");
  var lbTitle = document.getElementById("lb-title");
  var lbInfo = document.getElementById("lb-info");
  var lbRaw = document.getElementById("lb-raw");
  var lbPrev = document.getElementById("lb-prev");
  var lbNext = document.getElementById("lb-next");
  var cur = -1;

  function fillLightbox(i) {
    var it = DATA[i];
    cur = i;
    lbImg.src = it.img;
    lbImg.alt = it.name + " ctx=" + it.ctx;
    lbTitle.textContent = "#" + pad3(it.i) + " " + it.name;
    var sm = document.createElement("small");
    sm.textContent = it.ctx + " · " + (it.source || "");
    lbTitle.appendChild(sm);
    lbInfo.innerHTML = "";
    var parts = [
      [T("lb_ctx"), it.ctx],
      [T("lb_nonzero"), it.fb0_nonzero == null ? "-" : String(it.fb0_nonzero)],
      [T("lb_source"), it.source || "-"]
    ];
    if (it.hash) parts.push([T("lb_hash"), it.hash]);
    if (it.sheet != null) parts.push([T("lb_sheetpos"), it.sheet + "/" + it.pos]);
    parts.push([T("lb_file"), it.img]);
    parts.forEach(function (kv, n) {
      if (n) lbInfo.appendChild(document.createTextNode(" · "));
      lbInfo.appendChild(document.createTextNode(kv[0] + ": "));
      var b = document.createElement("b");
      b.textContent = kv[1];
      lbInfo.appendChild(b);
    });
    lbRaw.href = it.img;
    syncNav();
  }

  function syncNav() {
    var pos = visible.indexOf(cur);
    lbPrev.disabled = visible.length < 2;
    lbNext.disabled = visible.length < 2;
    if (pos === -1) {
      lbPrev.title = ""; lbNext.title = "";
    } else {
      lbPrev.title = visible[(pos - 1 + visible.length) %% visible.length];
    }
  }

  function openLightbox(i) {
    if (!visible.length) visible = DATA.map(function (d) { return d.i; });
    fillLightbox(i);
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
  }
  function step(delta) {
    if (!visible.length) return;
    var pos = visible.indexOf(cur);
    if (pos === -1) pos = 0;
    var np = (pos + delta + visible.length) %% visible.length;
    fillLightbox(visible[np]);
  }
  lbPrev.addEventListener("click", function () { step(-1); });
  lbNext.addEventListener("click", function () { step(1); });
  document.getElementById("lb-close").addEventListener("click", function () { dialog.close(); });
  dialog.addEventListener("click", function (e) {
    if (e.target === dialog) dialog.close();
  });
  document.addEventListener("keydown", function (e) {
    if (!dialog.open) return;
    if (e.key === "Escape") { e.preventDefault(); dialog.close(); return; }
    if (e.key === "ArrowLeft") { e.preventDefault(); step(-1); }
    else if (e.key === "ArrowRight") { e.preventDefault(); step(1); }
  });

  // 多语言
  var langBtns = document.querySelectorAll("#lang-switch button[data-lang]");

  function applyStaticTexts() {
    document.documentElement.lang = LANG_ATTR[lang] || "zh-CN";
    document.title = T("doc_title");
    var els = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < els.length; i++) {
      els[i].textContent = T(els[i].getAttribute("data-i18n"));
    }
    els = document.querySelectorAll("[data-i18n-html]");
    for (i = 0; i < els.length; i++) {
      els[i].innerHTML = T(els[i].getAttribute("data-i18n-html"));
    }
    els = document.querySelectorAll("[data-i18n-placeholder]");
    for (i = 0; i < els.length; i++) {
      els[i].setAttribute("placeholder", T(els[i].getAttribute("data-i18n-placeholder")));
    }
    els = document.querySelectorAll("[data-i18n-aria-label]");
    for (i = 0; i < els.length; i++) {
      els[i].setAttribute("aria-label", T(els[i].getAttribute("data-i18n-aria-label")));
    }
    for (i = 0; i < langBtns.length; i++) {
      langBtns[i].setAttribute("aria-pressed", langBtns[i].getAttribute("data-lang") === lang ? "true" : "false");
    }
  }

  function applyLang() {
    applyStaticTexts();
    updateCardTexts();
    if (dialog.open && cur >= 0) fillLightbox(cur);
    applyFilter();
  }

  for (var bi = 0; bi < langBtns.length; bi++) {
    langBtns[bi].addEventListener("click", function () {
      var nl = this.getAttribute("data-lang");
      if (!nl || SUPPORTED.indexOf(nl) === -1) return;
      lang = nl;
      try { localStorage.setItem(LANG_KEY, nl); } catch (e) {}
      applyLang();
    });
  }

  applyLang();
})();
</script>
</body>
</html>
""" % {
        "total": total,
        "last_idx": total - 1,
        "n_existing": n_existing,
        "n_ramsig": n_ramsig,
        "other_stat": ('<span class="stat" data-i18n-html="stat_other"><b>%d</b>其他来源</span>' % n_other) if n_other else "",
        "pg_count": pg_count,
        "page_size": PAGE_SIZE,
        "page_links": page_links,
        "data_json": data_json,
        "pages_json": pages_json,
        "i18n_json": i18n_json,
    }
    out = os.path.join(ANALYSIS, "ui_gallery.html")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(html)
    print("html gallery -> %s (%d bytes, %d 张)" % (
        os.path.relpath(out, ROOT).replace(os.sep, "/"), os.path.getsize(out), total))
    return out


def main(argv):
    entries = load_manifest()
    if not entries:
        print("manifest 为空: %s" % MANIFEST)
        return 1
    print("manifest: %d 条（%s）" % (len(entries), os.path.relpath(MANIFEST, ROOT).replace(os.sep, "/")))
    pages_doc = build_pages(entries)
    build_html(entries, pages_doc)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
