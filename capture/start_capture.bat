@echo off
chcp 65001 >nul
setlocal

REM ============================================================
REM  AXHU 校园网认证抓包器 - 一键启动
REM  双击运行, 抓包进程转到后台, 关掉这个窗口也不影响
REM ============================================================

cd /d "%~dp0"

where python >nul 2>&1
if errorlevel 1 (
    echo [错误] 找不到 python, 请先安装 Python 3.9+ 并勾选 Add to PATH
    pause
    exit /b 1
)

if not exist "out" mkdir "out"

echo ============================================================
echo   启动抓包 (后台运行 + 自动挂系统代理)
echo ============================================================
python axhu_capture.py start --background --layers 0,1,2,3 --set-system-proxy

echo.
echo ------------------------------------------------------------
echo  现在去做这几件事:
echo   1. 切换 WiFi 到 AXHU-Student (或插宿舍网线)
echo   2. 浏览器访问一个 http 网页, 会自动跳到认证页
echo      跳不过去就直接输:  http://10.2.255.26:801/eportal/
echo   3. 正常输账号密码 + 选运营商 + 点登录
echo   4. 登录成功后, 双击  stop_capture.bat  收尾
echo ------------------------------------------------------------
echo  系统代理已自动挂到 127.0.0.1:8899, stop 时会自动还原.
echo  万一脚本被强杀导致没网, 运行:
echo      python axhu_capture.py proxy-off
echo ------------------------------------------------------------
echo.
pause
