@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

python axhu_capture.py stop
if errorlevel 1 (
    echo.
    echo 没有正在运行的抓包会话, 或者已经停止了
)
echo.
pause
