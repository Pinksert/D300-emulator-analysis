#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""audit_boundaries.py —— 测试夹具/替身/测试桩入口自动清点与文档交叉核对。

背景：KNOWN_ISSUES §一.7 要求区分 SPEC/PARITY/BASELINE/STUB/INFO，替身/夹具/测试桩
不能冒充规格证明。本工具自动扫描 `qemu-fr/hw`、`qemu-fr/target`、`qemu-fr/tools`
中所有环境变量入口（C `getenv`/`d300_env_on`、Python `os.environ*`/`os.getenv`、
shell 赋值/读取/export），与文档语料（README、KNOWN_ISSUES、qemu-fr/docs、
results/analysis、data/README、docs）逐一交叉核对，输出：

  - `documented`：代码读取且至少一篇文档提及；
  - `undocumented`：代码读取但文档语料中无任何记录（待补边界说明）；
  - `doc_only`：文档提及但代码未读取（可能是过期/残留声明）；
  - 每条记录附来源站点 file:line，便于人工分层（STUB/夹具/观测/模型特性）。

同时清点非环境变量的测试桩入口：QEMU `-global fr-cpu.*` 属性、`evtat-set` /
`call-on-pc` / `call-seq` 等注入开关，单列 `stub_entries`。

用法：
    python3 qemu-fr/tools/audit_boundaries.py [--json PATH] [--strict]
退出码：
    0 = 清点完成（默认不阻断；`--strict` 下存在未文档化夹具时退出 1）；
    1 = --strict 发现未文档化/未分层夹具；
    2 = 用法错误、扫描到零源码文件或内部断言失败（清点结果不可信）。
"""
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

SOURCE_ROOTS = ["qemu-fr/hw", "qemu-fr/target", "qemu-fr/tools"]
DOC_DIRS = ["qemu-fr/docs", "results/analysis", "docs"]
DOC_FILES = ["README.md", "KNOWN_ISSUES.md", "qemu-fr/README.md", "data/README.md"]

# C：任意调用里作为环境变量名传入的字符串字面量（getenv / d300_env_on /
# osd_env_u8 / flash_env_set / env_u8 / fr_env_on / ser50_env_u8 /
# osd_env_delay_ns，以及把名字串传给 helper 的场景）。
C_ENV = re.compile(r'"(D300_[A-Z0-9_]+)"')
PY_ENV = re.compile(
    r'os\.environ\.get\(\s*"([^"]+)"'
    r'|os\.environ\[\s*"([^"]+)"\]'
    r'|os\.getenv\(\s*"([^"]+)"')
SH_ASSIGN = re.compile(r'(?:^|[\s;])([A-Za-z_][A-Za-z0-9_]*)=')
SH_READ = re.compile(r'\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?')
# 脚本局部变量/ shell 内建不计入夹具清点。
SH_LOCAL_IGNORE = {
    "HOME", "PATH", "SRC", "FW", "QEMU", "STEP", "STEPS", "TAG", "SHELL",
    "ARGS", "BAK", "BASEENV", "CALL_RET", "COMMON", "CTXHEX", "CTX_SET",
    "DISPLAYS", "DISP_ENV", "DO_CLONE", "ENV_EXTRA", "EPORTS", "EVERY",
    "EVT2_AFTER", "EVT2_ARGS", "EVT_AFTER", "EVT_ARGS", "EVTAT_SET",
    "FAILED", "FWNAME", "FW_DIRS", "FW_NAME", "GOLDEN", "HERE", "HIJACK",
    "IFS", "JOBS", "KEYMAP_SET", "LIVE_CMD_SET", "LOGF", "MAXSTEP", "MENUS",
    "NEGCTL", "NOINT", "NO_DISP", "NPOKE", "OUTDIR", "PCS", "PIDF",
    "PIPESTATUS", "POKE_HOOK", "POPUP", "PPM1", "PPM2", "PPM_A", "PPM_B",
    "PYCLIENT", "QPID", "QSRC", "RUN_UI", "SETADDR", "SHOTS", "SKIPPED",
    "SSTEPS", "TAG_", "TICK_AFTER", "TICK_ARGS", "TIMEOUT_S", "TMP", "TOOL",
    "TRACE_ARGS", "VAR", "VDISP", "VDISPLAY", "VDISPLAY2", "VNCN", "VNC_PORT",
    "VPORT", "WSK", "ACTUAL", "ARGS", "CNT_BASELINE", "CNT_PARITY", "CNT_SPEC",
    "CNT_STUB", "AB_A_TIMER_MAX", "PRETTY_NAME", "QEMU_VER", "WERROR",
    "FORCE_GTK", "RUN_UI", "SKIP_SLOW", "EVERY", "EVT2", "EVTAT",
    "KEYEVT_TIMEOUT", "LANG_PROBE_TIMEOUT", "MAXSTEP", "NPOKE", "POKE_HOOK",
    "PRETTY_NAME", "QEMU_FR", "QEMU_LOCK", "QSRC", "WERROR", "WSK",
}
# 工具链路径/开关变量（非设备夹具），按名字归入 tooling。
TOOLING_NAMES = {
    "QEMU", "BIOS", "FWA", "FWB", "FRBOX_EMU", "QEMU_DECODETREE", "QEMU_LOCK",
    "D300_QEMU", "D300_WORK", "D300_BIOS", "D300_FLASH_IMG", "D300_CF_IMG",
    "D300_FLASH_BOOT", "D300_FLASH_LOG", "D300_CF_LOG", "D300_KEY_LOG",
    "D300_LCD_LOG", "D300_EXPEED_LOG", "D300_FW_PEER_LOG", "D300_WATCH_LOG",
    "D300_IOLOG_DISP_BASE", "D300_IOLOG_DISP_SIZE", "D300_IOLOG_DMA_BASE",
    "D300_IOLOG_DMA_SIZE", "D300_WATCH_LEN", "D300_WATCH_READ", "D300_WATCH",
    "D300_UI_PPM", "D300_UI_VRAM", "D300_UI_SECONDS", "D300_NO_BROWSER",
    "D300_A_UART_SOCK", "D300_A_UART1_SOCK", "D300_A_UART3_SOCK",
    "D300_CTR5C_SOCK", "D300_A_UART1_IRQ", "D300_A_UART3_IRQ",
    "D300_A_UART1", "D300_A_UART3", "D300_A_UART",
}
GLOBAL_PROP = re.compile(r'-global\s+([A-Za-z0-9_.-]+)')
# 已知注入/观测桩关键字（非 env），出现在命令行或脚本注释中即登记。
STUB_KEYWORDS = [
    "evtat-set", "evtat-on-pc", "call-on-pc", "call-after-step",
    "call2-target", "call2-after-step", "call-seq", "dump-at",
    "dump-at-step", "trace-insn", "setflg-on-pc", "poke-set",
    "poke-run", "tick-inject",
]

TIER_HINTS = ["替身", "桩", "夹具", "注入", "观测", "观测记录", "INFO", "stub", "STUB"]


def _iter_files(root, exts):
    base = os.path.join(REPO, root)
    if not os.path.isdir(base):
        return
    for dirpath, _dirs, files in os.walk(base):
        for name in files:
            if name.rsplit(".", 1)[-1] in exts:
                yield os.path.join(dirpath, name)


def _rel(path):
    return os.path.relpath(path, REPO).replace(os.sep, "/")


def _scope_of(name):
    if name in TOOLING_NAMES:
        return "tooling"
    return "device" if name.startswith("D300_") else "tooling"


MACRO_DEF = re.compile(r"#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)")
BAT_VAR = re.compile(r"%([A-Za-z_][A-Za-z0-9_]*)%|if defined ([A-Za-z_][A-Za-z0-9_]*)")


def collect_macros():
    macros = set()
    for path in list(_iter_files("qemu-fr/hw", {"c", "h"})) + \
            list(_iter_files("qemu-fr/target", {"c", "h"})):
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = MACRO_DEF.search(line)
                if m:
                    macros.add(m.group(1))
    return macros


def collect_env(macros):
    """返回 {name: {"sources": [(file, line)], "scope": ...}}。"""
    entries = {}

    def add(name, path, line):
        if name in macros:  # C 内部宏常量，不是环境变量
            return
        slot = entries.setdefault(name, {"sources": [], "scope": _scope_of(name)})
        slot["sources"].append((_rel(path), line))

    for path in list(_iter_files("qemu-fr/hw", {"c", "h"})) + \
            list(_iter_files("qemu-fr/target", {"c", "h"})):
        with open(path, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                for m in C_ENV.finditer(line):
                    add(m.group(1), path, i)

    for path in list(_iter_files("qemu-fr/tools", {"py"})):
        with open(path, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                for m in PY_ENV.finditer(line):
                    name = next(g for g in m.groups() if g)
                    add(name, path, i)

    for path in list(_iter_files("qemu-fr/tools", {"sh"})):
        with open(path, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                for m in SH_ASSIGN.finditer(line):
                    name = m.group(1)
                    if name in SH_LOCAL_IGNORE:
                        continue
                    add(name, path, i)
                for m in SH_READ.finditer(line):
                    name = m.group(1)
                    if name in SH_LOCAL_IGNORE or not name.startswith("D300_"):
                        continue
                    add(name, path, i)

    # Windows 启动批处理（start-d300.bat）里的环境变量。
    for bat in ("start-d300.bat",):
        path = os.path.join(REPO, bat)
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                for i, line in enumerate(f, 1):
                    for m in BAT_VAR.finditer(line):
                        add(next(g for g in m.groups() if g), path, i)
    return entries


def collect_stub_entries():
    """非 env 的注入/观测桩入口：`-global` 属性与关键字命中。"""
    props, kws = {}, {}
    roots = ["qemu-fr/hw", "qemu-fr/target", "qemu-fr/tools"]
    for root in roots:
        for path in _iter_files(root, {"c", "h", "py", "sh"}):
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
            for m in GLOBAL_PROP.finditer(text):
                props.setdefault(m.group(1), []).append(_rel(path))
            for kw in STUB_KEYWORDS:
                if kw in text:
                    kws.setdefault(kw, []).append(_rel(path))
    return {"global_props": props, "keywords": kws}


def _is_self_artifact(rel):
    """审计报告/JSON 产物不计入"文档已记录"语料，避免自证循环。"""
    return ("boundary_audit" in rel) or rel.startswith("results/analysis/artifacts/")


def collect_docs():
    docs = {}
    for rel in DOC_FILES:
        path = os.path.join(REPO, rel)
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                docs[rel] = f.read()
    for d in DOC_DIRS:
        for path in _iter_files(d, {"md"}):
            rel = _rel(path)
            if _is_self_artifact(rel):
                continue
            docs[rel] = open(path, encoding="utf-8",
                             errors="replace").read()
    return docs


def _tier_from_doc(text):
    return "STUB/夹具/观测" if any(h in text for h in TIER_HINTS) else "未分层"


def main():
    strict = "--strict" in sys.argv[1:]
    json_out = None
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if "--json" in sys.argv[1:]:
        i = sys.argv.index("--json")
        json_out = sys.argv[i + 1]
    elif args:
        json_out = args[0]

    macros = collect_macros()
    env = collect_env(macros)
    stubs = collect_stub_entries()
    docs = collect_docs()

    # 内部断言：清点必须覆盖到源码，且至少发现一个设备夹具入口，否则结果不可信。
    source_files = sum(len(v["sources"]) for v in env.values())
    if source_files == 0:
        print("[boundary] 错误：未扫描到任何环境变量入口，清点结果不可信。")
        return 2
    device_vars = [n for n, v in env.items() if v["scope"] == "device"]
    if not device_vars:
        print("[boundary] 错误：未发现 D300_* 设备夹具入口，清点结果不可信。")
        return 2

    doc_blob = {}
    for rel, text in docs.items():
        doc_blob[rel] = text

    documented, undocumented, doc_only = [], [], []
    for name, meta in sorted(env.items()):
        hits = [rel for rel, text in doc_blob.items() if name in text]
        if hits:
            tier = _tier_from_doc(" ".join(doc_blob[h] for h in hits))
            documented.append({
                "name": name, "scope": meta["scope"], "docs": hits,
                "tier": tier, "sources": meta["sources"],
            })
        else:
            undocumented.append({
                "name": name, "scope": meta["scope"], "sources": meta["sources"],
            })

    undoc_device = [e for e in undocumented if e["scope"] == "device"]
    undoc_tooling = [e for e in undocumented if e["scope"] == "tooling"]

    code_names = set(env)
    proposal_hints = ["例如", "建议", "未来", "方案", "拟", "proposed", "可以新增"]
    for rel, text in doc_blob.items():
        for token in re.findall(r"D300_[A-Z0-9]+(?:_[A-Z0-9]+)*", text):
            if token in code_names:
                continue
            if token in macros:
                kind = "internal_macro"
            elif "archive" in rel or "03-frbox" in rel:
                kind = "historical"
            elif any(h in text for h in proposal_hints):
                kind = "proposal"
            elif token + "(" in text or token + ".pdf" in text:
                kind = "filename"
            else:
                kind = "doc_only"
            entry = next((x for x in doc_only if x["name"] == token), None)
            if entry is None:
                doc_only.append({"name": token, "kind": kind, "docs": [rel]})
            elif rel not in entry["docs"]:
                entry["docs"].append(rel)

    result = {
        "summary": {
            "source_sites": source_files,
            "env_total": len(env),
            "device_vars": len(device_vars),
            "documented": len(documented),
            "undocumented": len(undocumented),
            "undocumented_device": len(undoc_device),
            "undocumented_tooling": len(undoc_tooling),
            "doc_only": len(doc_only),
            "stub_global_props": len(stubs["global_props"]),
            "stub_keywords": len(stubs["keywords"]),
        },
        "documented": documented,
        "undocumented": undocumented,
        "doc_only": doc_only,
        "stub_entries": stubs,
    }

    print("== 边界清点摘要 ==")
    for k, v in result["summary"].items():
        print("  %s: %s" % (k, v))
    if undoc_device:
        print("\n-- 未文档化设备夹具（代码读取，文档语料无记录）--")
        for e in undoc_device:
            src = ", ".join("%s:%d" % s for s in e["sources"][:3])
            print("  %s %s" % (e["name"], src))
    if undoc_tooling:
        print("\n-- 未文档化工具链变量（%d，非设备夹具，仅供参考）--"
              % len(undoc_tooling))
        for e in undoc_tooling[:20]:
            print("  %s" % e["name"])
    if doc_only:
        print("\n-- 文档提及但代码未读取（分类见 JSON）--")
        for e in doc_only:
            print("  %s [%s] <- %s" % (e["name"], e["kind"], ", ".join(e["docs"][:3])))

    if json_out:
        out_path = json_out
        if not os.path.isabs(out_path):
            out_path = os.path.join(REPO, out_path)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        print("\nJSON 产物：%s" % _rel(out_path))

    if strict and undoc_device:
        print("\n[boundary] --strict 下 %d 条未文档化设备夹具判失败。"
              % len(undoc_device))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
