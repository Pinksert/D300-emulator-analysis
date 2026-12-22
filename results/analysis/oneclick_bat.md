# D300 模拟器 Windows 一键启动脚本（`start-d300.bat`）

> 2026-12-17 · 对应 handover §9.16 / realos-dispatch §135

## 1. 用法

双击仓库根目录的 **`start-d300.bat`** 即可：

1. `[1/3]` 在 WSL 后台启动 QEMU：`bash qemu-fr/tools/run-ui.sh --op --n <N>`
   （`d300-b` 固件、VNC `5900+N`、live-cmd 运行时操作通道）；
2. `[2/3]` 等待 VNC 端口在 WSL 内监听；
3. `[3/3]` 在 Windows 侧启动 Web 控制台
   `python qemu-fr/tools/d300_view.py --op --port 5900+N --http-port 8764+N`，
   并自动打开浏览器 `http://127.0.0.1:8765/`（默认显示号 N=1）。

命令行用法：

| 命令 | 含义 |
|---|---|
| `start-d300.bat` | 显示号 1 → VNC 5901 / Web 8765 |
| `start-d300.bat 2` | 显示号 2 → VNC 5902 / Web 8766 |
| `start-d300.bat stop` | 停掉由本脚本启动的 QEMU 会话（按 `/tmp/d300_ui_*.pid`） |

行为细节：

- 关闭控制台窗口或按 `Ctrl+C`：Web 控制台退出后，脚本自动 `stop` 本次启动的 QEMU；
- 若 VNC 端口已在监听（例如上一个会话还在），脚本打印 `reusing running session` 并复用，
  退出时**不杀**已有会话（`start-d300.bat stop` 可统一清理）；
- 失败（WSL/QEMU 未就绪等）会保留窗口、打印 `/tmp/d300_ui_N.log` 尾部并 `pause`；
- 测试用环境变量：`D300_NO_BROWSER=1`（不开浏览器）、`D300_UI_SECONDS=n`（查看器 n 秒后自动退出）、
  `D300_KEYMAP=path`（备用 keymap）。

前置条件：WSL 中已构建 `~/qemu/build-fr/qemu-system-fr`；Windows PATH 有 Python 3
（浏览器模式不需要 Pillow，`d300_view.py` 的 `blit_rgb` 直接拼 RGB）。

## 2. 新增/修改文件

| 文件 | 说明 |
|---|---|
| `start-d300.bat`（新） | 一键启动入口：纯 ASCII + CRLF + `chcp 65001`，中文项目路径通过 `%~dp0`→`%CD%` 和 `wsl.exe --cd "%ROOT%"` 传递（实测正常） |
| `qemu-fr/tools/ui_session.sh`（新） | WSL 侧会话管理：`start N [timeout]` / `stop N` / `stop-all` / `logtail N` / `status N`。`start` 发现端口已监听返回退出码 **3**（REUSED）；否则 `setsid` 后台起 `run-ui.sh --op --n N`，PID 写 `/tmp/d300_ui_N.pid`、日志 `/tmp/d300_ui_N.log`，每 0.1s 轮询 VNC 端口；`stop` 只对 `comm == qemu-system-fr` 的 PID 发 TERM（30×0.1s 后仍在则 KILL），避免 PID 复用误杀 |
| `qemu-fr/tools/launcher_selftest.py`（新） | Windows Python 端到端自检（显示号 7 隔离），结果写 `results/analysis/artifacts/launcher_selftest.json`，日志写 `qemu-fr/tests/actual/launcher_selftest.log`（已忽略） |
| `qemu-fr/tools/d300_view.py` | `OpChannel._write` 修 Windows→WSL live-cmd 写入竞态（见 §3） |
| `README.md` | §3.1 增加一键启动说明，工具表增加 3 行 |

## 3. 实现中踩到并修复的两个问题

### 3.1 cmd → `wsl.exe bash -c "复杂一行式"` 的二次转义

最初把等待/清理直接写成 bat 里的 `wsl.exe bash -c "for i in $(seq 1 150); do ss -ltn ... | grep ... && exit 0; ..."`，
在真实 cmd 下实测报错：

```
bash: -c: line 2: syntax error near unexpected token `2'
```

即 cmd 把含 `|`、`&&`、`$(...)`、引号的命令串交给 `wsl.exe` 时被二次转义/拆散。
**修复**：把会话逻辑全部放进 WSL 侧脚本 `ui_session.sh`，bat 只传简单参数
（如 `wsl.exe --cd "%ROOT%" bash qemu-fr/tools/ui_session.sh start 1 20`），不再出现复杂引号。

### 3.2 Windows 侧写 live-cmd 与 WSL QEMU 轮询读的 `WinError 5`

一键流程里 `d300_view.py` 跑在 Windows，`op_live_cmd.txt` 位于 `/mnt/d/...`（drvfs），
QEMU（WSL）每 20ms 轮询读取。当 QEMU 恰好打开目标文件时，Windows 侧 `os.replace(tmp, live)`
偶发 `[WinError 5] 拒绝访问`（首次自检 17/19，仅 `OK` 一步失败，日志：
`写 live-cmd 失败 ... [WinError 5] 拒绝访问 ... op_live_cmd.txt.tmp -> op_live_cmd.txt`）。
**修复**：`_write` 中保留原子替换，失败后最多重试 **50×5ms**（QEMU 读完即关）；
重跑自检 19/19 通过。

## 4. 验证记录

### 4.1 自动自检（`python qemu-fr/tools/launcher_selftest.py`，Windows Python 3.9）

使用显示号 7（VNC 5907 / HTTP 8771）避开默认会话，`D300_NO_BROWSER=1 D300_UI_SECONDS=30`：

- 启动 `start-d300.bat 7`，约 4–5 秒内 `/status` 就绪：
  `op=true`、VNC `640x480 (QEMU)`、`state=playlist`、`available=["MENU"]`；
- `/frame` 长度 921,600（640×480×3）；
- `POST /op`：`MENU` → state `menu0`（prev `playlist`）、可用键 `[DOWN,MENU,OK,UP]`、
  画面变化；`LEFT` → `ok=false/mapped=false/reason=unmapped`（不伪造事件）；
  `DOWN` → state `menu1`、画面变化；`OK` → 保持 `menu1`、打开子菜单（画面变化）；
  `MENU` → 保持 `menu1`、关闭子菜单（画面回到 page2 内容）；
  （2026-12-17 播放菜单画面修复后，状态名从 `menu` 细化为 `menu0..menu8`，见 `menu_cleanup.md`。）
- viewer 到点退出后 launcher 退出码 0，日志含 `[cleanup] Stopping QEMU session` 与
  `STOPPED: display :7`，`ui_session.sh status 7` 返回 `NOT_RUNNING`；
- 结果 **19/19 PASS**（约 36 秒），已落盘 `results/analysis/artifacts/launcher_selftest.json`。

### 4.2 手工实测分支

- `start-d300.bat stop`（无会话）：正常输出 `STOPPED: 0 session(s)`，退出码 0；
- 复用：先用 `ui_session.sh start 1` 起会话，再运行 `start-d300.bat 1`（短时）→
  输出 `reusing running session` / `Pre-existing QEMU session left running.`，退出后会话仍在；
  `stop-all` 清理为 `STOPPED: 1 session(s)`；
- 运行中停：起 `start-d300.bat 1`，带 `D300_UI_SECONDS=14`；中途执行 `start-d300.bat stop`
  → `STOPPED: 1 session(s)`、`/tmp/d300_ui_1.pid` 消失、viewer 报“连接被对端关闭”正常退出。

### 4.3 隔离与边界

- 自检固定用显示号 7，不影响默认 5901/8765 以及其它显示号；
- 默认假定 WSL 默认发行版/默认用户（`poohfch`）里 `~/qemu/build-fr/qemu-system-fr` 存在且
  为最新构建；Windows `python` 不存在时回退 `py -3`；
- `start-d300.bat stop` 会停掉**所有**由本脚本启动的显示号会话（按 `/tmp/d300_ui_*.pid`），
  不影响手工启动的 QEMU。
