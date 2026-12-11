# 一键注册计划任务: 开机登录后自动跑 axhu_login.py --daemon, 崩溃/重启自动拉起
# 用法(管理员 PowerShell): .\install_startup.ps1
# 卸载:                    .\install_startup.ps1 -Uninstall

param(
    [switch]$Uninstall,
    [string]$TaskName = "AXHU-CampusNet-AutoLogin"
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$pyScript  = Join-Path $scriptDir "axhu_login.py"

if ($Uninstall) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "[OK] 已删除计划任务 $TaskName" -ForegroundColor Green
    } else {
        Write-Host "[--] 计划任务不存在: $TaskName"
    }
    return
}

if (-not (Test-Path $pyScript)) { throw "找不到 $pyScript" }

# 找 pythonw.exe, 无控制台窗口
$python = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $python) {
    $python = (Get-Command python.exe -ErrorAction SilentlyContinue).Source
}
if (-not $python) { throw "未找到 Python, 请先安装 Python 3 并加入 PATH" }

$action = New-ScheduledTaskAction -Execute $python `
    -Argument "`"$pyScript`" --daemon --config `"$(Join-Path $scriptDir 'config.json')`"" `
    -WorkingDirectory $scriptDir

# 登录后启动 + 失败每分钟重试 + 无时长限制
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartInterval (New-TimeSpan -Minutes 1) -RestartCount 999 `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Settings $settings -Description "AXHU 校园网自动认证 (锐捷 ePortal)" -Force | Out-Null

Write-Host "[OK] 已注册计划任务: $TaskName" -ForegroundColor Green
Write-Host "     Python : $python"
Write-Host "     脚本   : $pyScript"
Write-Host "     立即试跑: Start-ScheduledTask -TaskName $TaskName"
Write-Host "     查日志  : Get-Content '$(Join-Path $scriptDir 'axhu_login.log')' -Tail 30"
