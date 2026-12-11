# ============================================================
#  AXHU 抓包器 - 管理员模式启动 (额外开启 pktmon 全量 pcap)
#  用法: 右键 -> 使用 PowerShell 运行, 或
#        powershell -ExecutionPolicy Bypass -File start_capture_admin.ps1
# ============================================================

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

# --- 自提权 ---
$isAdmin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host "需要管理员权限, 正在请求提权..." -ForegroundColor Yellow
    $args = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass',
        '-File', ('"' + $MyInvocation.MyCommand.Path + '"')
    )
    Start-Process -FilePath 'powershell.exe' -ArgumentList $args -Verb RunAs
    exit
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  AXHU 抓包器 (管理员模式, pktmon 全量抓包已启用)" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# 先停掉可能在运行的普通会话, 避免端口冲突
if (Test-Path (Join-Path $here 'out\.active')) {
    Write-Host "检测到已有会话, 先停止..." -ForegroundColor Yellow
    python axhu_capture.py stop
}

python axhu_capture.py start --background --layers 0,1,2,3

Write-Host ""
Write-Host "已后台启动。查看状态:" -ForegroundColor Green
Write-Host "  python axhu_capture.py status"
Write-Host "登录完成后收尾:"
Write-Host "  python axhu_capture.py stop"
Write-Host ""
Write-Host "pktmon 说明: 若界面提示 packet 层 FAILED, 说明 pktmon 驱动不可用," -ForegroundColor DarkGray
Write-Host "L0/L1 两层仍然完整可用。" -ForegroundColor DarkGray
Write-Host ""
Read-Host "按 Enter 退出"
