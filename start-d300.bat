@echo off
setlocal EnableExtensions
chcp 65001 >nul
title D300 Emulator - Web Console

rem ===========================================================================
rem  D300 emulator one-click launcher (Windows cmd)
rem
rem  Double-click:
rem    [1/3] starts QEMU in WSL (d300-b, VNC + live-cmd op channel)
rem    [2/3] waits until the VNC port is listening
rem    [3/3] starts the Web console (d300_view.py --op) and opens the browser
rem          at http://127.0.0.1:8765/
rem    Ctrl+C or closing this window stops the Web console; the QEMU session
rem    launched here is cleaned up as well (pre-existing sessions are reused
rem    and left running).
rem
rem  Usage:
rem    start-d300.bat          display 1 -> VNC 5901, web 8765
rem    start-d300.bat 2        display 2 -> VNC 5902, web 8766
rem    start-d300.bat stop     stop QEMU sessions started by this script
rem
rem  Optional env (mainly for tests):
rem    D300_NO_BROWSER=1       do not open the browser automatically
rem    D300_UI_SECONDS=5       viewer exits after N seconds
rem    D300_KEYMAP=path        alternate keymap json
rem ===========================================================================

set "ARG=%~1"
if "%ARG%"=="" set "ARG=1"
if /i "%ARG%"=="stop" goto :stop
if /i "%ARG%"=="--stop" goto :stop

rem ---- validate display number ---------------------------------------------
set "ISNUM=1"
for /f "delims=0123456789" %%A in ("%ARG%") do set "ISNUM=0"
if "%ISNUM%"=="0" goto :badarg
set "VNCN=%ARG%"
if %VNCN% LSS 1 set "VNCN=1"
if %VNCN% GTR 99 set "VNCN=99"
set /a VNC_PORT=5900 + VNCN
set /a HTTP_PORT=8764 + VNCN

cd /d "%~dp0"
if errorlevel 1 (
    echo [ERROR] cannot enter script directory: %~dp0
    goto :fail
)
set "ROOT=%CD%"

rem ---- preflight -----------------------------------------------------------
where wsl.exe >nul 2>nul
if errorlevel 1 (
    echo [ERROR] wsl.exe not found. Install WSL2 first.
    goto :fail
)

set "PY="
where python >nul 2>nul && set "PY=python"
if not defined PY (
    where py >nul 2>nul && set "PY=py -3"
)
if not defined PY (
    echo [ERROR] Python 3 not found on Windows PATH.
    echo         Install Python 3, or run the viewer inside WSL manually.
    goto :fail
)

rem ---- [1/3] start (or reuse) QEMU session in WSL --------------------------
rem  Session logic lives in qemu-fr/tools/ui_session.sh (simple args only:
rem  wsl.exe from cmd mangles quoted shell one-liners).
echo [1/3] Starting QEMU in WSL ^(d300-b, VNC :%VNCN% port %VNC_PORT%^) ...
wsl.exe --cd "%ROOT%" bash qemu-fr/tools/ui_session.sh start %VNCN% 20
set "START_RC=%ERRORLEVEL%"
set "REUSED=0"
if "%START_RC%"=="3" goto :reuse
if not "%START_RC%"=="0" goto :qmufail
echo [2/3] QEMU is ready on VNC port %VNC_PORT%.
goto :ready

:reuse
set "REUSED=1"
echo [2/3] VNC port %VNC_PORT% already listening in WSL - reusing running session.
goto :ready

:qmufail
echo [ERROR] QEMU did not become ready on VNC port %VNC_PORT%. Log tail:
wsl.exe --cd "%ROOT%" bash qemu-fr/tools/ui_session.sh logtail %VNCN% 25
wsl.exe --cd "%ROOT%" bash qemu-fr/tools/ui_session.sh stop %VNCN% >nul 2>nul
goto :fail

:ready
echo [3/3] Web console: http://127.0.0.1:%HTTP_PORT%/
echo       Keep this window open; press Ctrl+C or close it to stop.
echo.
set "VARGS="
if defined D300_NO_BROWSER set "VARGS=%VARGS% --no-browser"
if defined D300_UI_SECONDS set "VARGS=%VARGS% --seconds %D300_UI_SECONDS%"
if defined D300_KEYMAP set "VARGS=%VARGS% --keymap %D300_KEYMAP%"
%PY% "qemu-fr\tools\d300_view.py" --op --port %VNC_PORT% --http-port %HTTP_PORT% %VARGS%
set "VRC=%ERRORLEVEL%"

echo.
if "%REUSED%"=="0" (
    echo [cleanup] Stopping QEMU session on VNC :%VNCN% ...
    wsl.exe --cd "%ROOT%" bash qemu-fr/tools/ui_session.sh stop %VNCN%
) else (
    echo [info] Pre-existing QEMU session left running.
)
if not "%VRC%"=="0" (
    echo [warn] Web console exited with code %VRC%.
    pause
)
exit /b %VRC%

rem ---------------------------------------------------------------------------
:stop
cd /d "%~dp0"
set "ROOT=%CD%"
echo Stopping D300 QEMU sessions started by this launcher ...
wsl.exe --cd "%ROOT%" bash qemu-fr/tools/ui_session.sh stop-all
exit /b 0

:badarg
echo [ERROR] usage: start-d300.bat [display-number ^| stop]
goto :fail

:fail
echo.
echo Launcher failed. Press any key to close.
pause >nul
exit /b 1
