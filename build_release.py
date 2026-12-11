#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 dist/ 里的 exe 组装成可直接分发的发布包。

产物: release/AXHU-CampusNet/  (再打 zip 即可发给别人)
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
OUT = ROOT / "release" / "AXHU-CampusNet"
VERSION = "1.0.0"
ZIP = ROOT / "release" / ("AXHU-CampusNet-v%s-win64.zip" % VERSION)
ZIP_CAPTURE = ROOT / "release" / ("AXHU-CampusNet-v%s-capture.zip" % VERSION)

# --- 文本模板 --------------------------------------------------------------

# 开机自启: 直接用无控制台版 exe 注册计划任务。
# 不用 VBS 是因为 cscript/wscript 是常见被安全软件拦截的"脚本宿主",
# 而且 VBS 里嵌套引号极易出错; PowerShell 的 -Execute/-Argument 分离,
# 路径有空格也不用处理嵌套引号。
INSTALL_PS1 = r'''# 注册/卸载开机自启: 登录后隐藏运行 axhu_daemon.exe (无控制台版)
# 用法: powershell -ExecutionPolicy Bypass -File install_startup.ps1 [-Uninstall]
param(
    [switch]$Uninstall,
    [string]$TaskName = "AXHU-CampusNet-AutoLogin"
)

$ErrorActionPreference = "Stop"
$dir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe   = Join-Path $dir "axhu_daemon.exe"
$cfg   = Join-Path $dir "config.json"
$log   = Join-Path $dir "axhu_login.log"

if ($Uninstall) {
    $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -eq $t) {
        Write-Host "[--] 计划任务不存在: $TaskName"
    } else {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "[OK] 已卸载开机自启: $TaskName" -ForegroundColor Green
    }
    return
}

if (-not (Test-Path $exe)) { throw "找不到 $exe, 请确认本文件与 exe 在同一目录" }
if (-not (Test-Path $cfg)) { throw "找不到 $cfg" }

# 无控制台 exe, 任务里不会弹黑框
$action = New-ScheduledTaskAction -Execute $exe `
    -Argument "--daemon --config `"$cfg`"" `
    -WorkingDirectory $dir

$trigger = New-ScheduledTaskTrigger -AtLogOn

# 失败每分钟重试(最多 999 次), 不限时长, 不重复启动
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -RestartInterval (New-TimeSpan -Minutes 1) -RestartCount 999 `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
    -MultipleInstances IgnoreNew -DisallowHardTerminate:$false

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Settings $settings -Description "AXHU 校园网自动认证 (锐捷 ePortal)" `
    -Force | Out-Null

Write-Host "[OK] 已安装开机自启: $TaskName" -ForegroundColor Green
Write-Host "     程序: $exe"
Write-Host "     配置: $cfg"
Write-Host "     日志: $log"
Write-Host ""
Write-Host "立即试跑: Start-ScheduledTask -TaskName $TaskName"
Write-Host "查看日志: Get-Content '$log' -Tail 30 -Wait"
'''

BAT_HEAD = r'''@echo off
chcp 936 >nul
cd /d "%~dp0"
title %TITLE%
'''

BAT_TAIL = r'''
echo.
echo 按任意键关闭...
pause >nul
'''

BAT = {}

BAT["0-首次配置向导.bat"] = (BAT_HEAD.replace("%TITLE%", "AXHU 校园网 - 首次配置") + r'''
echo ============================================
echo   首次配置: 只问 账号 / 密码 / 运营商
echo   本机IP、MAC、认证服务器、AC 名称全自动探测
echo ============================================
echo.
axhu_login.exe --setup
''' + BAT_TAIL)

BAT["1-检查状态.bat"] = (BAT_HEAD.replace("%TITLE%", "AXHU 校园网 - 检查状态") + r'''
echo ============================================
echo   检查网络与认证状态 (只读, 不会断网)
echo ============================================
echo.
axhu_login.exe --status
''' + BAT_TAIL)

BAT["2-自动登录-单次.bat"] = (BAT_HEAD.replace("%TITLE%", "AXHU 校园网 - 自动登录") + r'''
echo ============================================
echo   单次认证
echo   已在线时会直接跳过, 一个包都不发
echo ============================================
echo.
axhu_login.exe --once --debug
echo.
echo 退出码 0 = 成功或已在线; 1 = 认证失败
''' + BAT_TAIL)

BAT["3-常驻守护.bat"] = (BAT_HEAD.replace("%TITLE%", "AXHU 校园网 - 常驻守护") + r'''
echo ============================================
echo   常驻守护: 在线就等着, 掉线自动重连
echo   关闭这个窗口即停止
echo ============================================
echo.
axhu_login.exe --daemon --debug
''' + BAT_TAIL)

BAT["4-安装开机自启-需管理员.bat"] = (BAT_HEAD.replace("%TITLE%", "AXHU 校园网 - 安装开机自启") + r'''
net session >nul 2>&1
if errorlevel 1 (
    echo 需要管理员权限, 正在提权...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo ============================================
echo   安装开机自启
echo   登录 Windows 后自动后台守护, 不弹窗口
echo ============================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_startup.ps1"
if errorlevel 1 (
    echo.
    echo [失败] 安装未完成, 请查看上面的报错
) else (
    echo.
    echo 卸载用: 5-卸载开机自启-需管理员.bat
)
''' + BAT_TAIL)

BAT["5-卸载开机自启-需管理员.bat"] = (BAT_HEAD.replace("%TITLE%", "AXHU 校园网 - 卸载开机自启") + r'''
net session >nul 2>&1
if errorlevel 1 (
    echo 需要管理员权限, 正在提权...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_startup.ps1" -Uninstall
''' + BAT_TAIL)

BAT["6-开始抓包.bat"] = (BAT_HEAD.replace("%TITLE%", "AXHU 校园网 - 开始抓包") + r'''
echo ============================================
echo   抓包器: 记录切 WiFi / 输账号密码的全过程
echo   会自动挂系统代理, 停止时自动还原
echo ============================================
echo.
axhu_capture.exe start --layers 0,1,2,3 --set-system-proxy --probe-interval 1.5
echo.
echo 抓完后运行 "7-停止抓包.bat"
''' + BAT_TAIL)

BAT["7-停止抓包.bat"] = (BAT_HEAD.replace("%TITLE%", "AXHU 校园网 - 停止抓包") + r'''
echo 正在停止抓包并还原系统代理...
axhu_capture.exe stop
''' + BAT_TAIL)

BAT["8-系统代理救急还原.bat"] = (BAT_HEAD.replace("%TITLE%", "AXHU 校园网 - 代理还原") + r'''
echo 强制还原系统代理 (抓包器被强杀后上网异常时用这个)
axhu_capture.exe proxy-off
''' + BAT_TAIL)

README_TXT = r'''========================================================
 AXHU 校园网自动认证  v1.0
 安徽新华学院 · 锐捷 ePortal 网页认证
========================================================

【快速开始】
  1. 先连上校园网 WiFi (AXHU-Student), 或插宿舍网线
  2. 双击 axhu_login.exe
       第一次 -> 自动进配置向导, 只问你三个东西:
                  账号 (手机号, 11 位)
                  密码 (显示星号, 输两遍)
                  运营商 (移动 / 电信 / 联通 / 不确定就选 4, 程序自己试)
       之后每次 -> 进菜单, 点 1 立即连接
  3. 菜单里点 6 装开机自启, 以后连上 WiFi 就自动认证, 不弹窗

  其余参数 (本机 IP / 网卡 MAC / 认证服务器 / AC 地址和名称 / VLAN)
  向导会自己从 AC 下发的 302 跳转里抓, 不需要你懂这些。

【换号 / 换运营商 / 换宿舍】
  双击 axhu_login.exe 进菜单:
    2) 切换账号   已保存过的账号, 选一个就切
    3) 添加账号   新增一个, 以后随时切 (存在 profiles.json)
    4) 改运营商   移动/电信/联通/不确定(自动试)
    7) 重新探测环境   换宿舍、换教学楼、换设备后点这个

  另外也可以用 0-首次配置向导.bat 或 axhu_login.exe --setup 重跑整个向导。

【开着代理/梯子怎么办】
  程序会检测到并提示。Clash / OpenVPN 这类工具会把去校园门户
  (10.2.255.x) 的流量也吞掉, 表现为"外网通但门户不可达", 认证必然失败。
  两个办法:
    1) 认证前先关掉梯子
    2) 在代理规则里把这两段设成直连 (推荐):
         IP-CIDR,10.2.255.0/24,DIRECT
         IP-CIDR,10.17.0.0/16,DIRECT

【运营商后缀为什么重要】
  账号本体是手机号, 登录时拼成 手机号@运营商 提交。
  后缀填错不会提示"运营商错", 而是直接报"密码错误", 很容易以为密码被人改了。
  不确定就选 4, 程序会把 电信/移动/联通/直连 都试一遍。

【重要: 关于断网】
  - 双击 1、3 任何时候都安全, 在线时不会发任何认证包
  - 已在线时强制重新认证会断网几秒, 所以程序默认拒绝 --force
    真要重连必须显式加 --yes, 正常用不到
  - 绝对不要在线时反复试运营商后缀
    ePortal 是"后登录踢前登录", 试三个后缀就断三次

【抓包 (一般不用, 出问题时才用)】
  6-开始抓包.bat  ->  切 WiFi、输账号密码登录  ->  7-停止抓包.bat
  结果在 out\session_*\ 里:
    SUMMARY.md        先看这个, 自动整理的认证参数表
    http\tx*\         每个请求的原始字节 + 可读文本 + hexdump
    portal_probes.jsonl  AC 下发的完整劫持 URL
    facts.jsonl       切网瞬间的 SSID/IP/网关/MAC
  ！抓包器会改系统代理, 停止时自动还原。
    如果被强制关机导致上不了网, 双击 8-系统代理救急还原.bat。

【常见问题】
  Q: 提示"已在线, 无事可做"
  A: 正常, 说明你现在就是通的, 不需要登录。

  Q: 登录失败, 提示"密码错误"
  A: 先确认 config.json 里 carrier 是不是 telecom。还错就是密码真的变了。

  Q: 提示"门户不可达"
  A: 你不在校园网里。先连 AXHU-Student 或插宿舍网线。

  Q: 两台设备互相踢
  A: ePortal 一个账号只能一处在线。建议一台电脑常驻, 手机需要时手动登录。

  Q: Windows"随机硬件地址" / iPhone"私有无线局域网地址"
  A: 一定要关掉, 否则每次都被当成新设备, 认证记录全乱。

【文件说明】
  axhu_login.exe    主程序 —— 双击它。没配过进向导, 配过进菜单
  axhu_daemon.exe   同样的程序, 但无控制台 —— 只给开机自启的计划任务用
                    双击它不会有任何反应, 这是正常的
  axhu_capture.exe  抓包器 (四层采集, 落盘原始字节), 一般用不到
  config.json       当前生效的账号配置 (向导自动写, 也可手改)
  profiles.json     多账号档案 (菜单 2/3 维护)。密码只是混淆不是加密, 别外传
  install_startup.ps1  开机自启的安装/卸载脚本(被 4、5 号 bat 调用)
  0-首次配置向导.bat  重跑配置向导, 等同 axhu_login.exe --setup
  1-8 号 .bat       双击就能用的操作入口 (高级用法, 平时双击 exe 就够)
  docs\             注意事项(先看这个) / 调研报告 / 抓包器说明

【日志】
  axhu_login.log    每次认证的完整记录, 排错看这个
'''

CAPTURE_DOC = r'''# 抓包器说明

## 四层采集, 任何一层失败不影响其他层

| 层 | 名称 | 需要管理员 | 抓什么 |
|---|---|---|---|
| L0 | 劫持轮询 | 否 | 每隔 1.5s 探测一次 204, 一断网立刻记录 AC 下发的完整劫持 URL |
| L1 | HTTP 代理 | 否 | 明文请求原文: 请求行/全部头/请求体/响应体 |
| L2 | pktmon | 是 | 系统自带抓包, 生成 .pcap (L0/L1 已够用, 这层是兜底) |
| L3 | 系统快照 | 否 | SSID/BSSID/IP/网关/DHCP/MAC/路由/ARP 的变化时间线 |

## 为什么用代理而不是网卡抓包

校园网认证是**明文 HTTP**, 走代理能拿到完整的 HTTP 语义(URL 参数、表单、
Cookie), 比裸 pcap 好读得多, 而且不需要 Npcap / scapy / 管理员权限。

代理会自动:
- 注入 `Accept-Encoding: identity`, 保证响应体是明文可读的
- 未认证时外网不通, 自动把你 302 送到认证门户(劫持穿透), 保证设了代理也能正常登录
- 内网地址不通时不重定向, 防止自己跳自己死循环

## 每笔事务落盘的文件

```
http/tx0001_10.2.255.26__eportal_portal_login/
├── request.head.txt      请求行 + 全部请求头
├── request.body.bin      请求体原始字节
├── request.body.txt      可读文本
├── request.hexdump.txt   十六进制 (排查编码/隐藏字符用)
├── response.head.txt     状态行 + 全部响应头
├── response.body.bin     响应体原始字节
├── response.body.txt     可读文本
└── response.hexdump.txt  十六进制
```

## 命令

```bat
axhu_capture.exe start --layers 0,1,2,3 --set-system-proxy --probe-interval 1.5
axhu_capture.exe status
axhu_capture.exe stop
axhu_capture.exe export --dir out\session_20261211_114117
axhu_capture.exe proxy-off      :: 系统代理救急还原
```
'''


def write_text(path: Path, content: str, encoding: str, crlf: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding=encoding, newline="\r\n" if crlf else "\n") as f:
        f.write(content)
    print("  + %-46s %-9s %6d B" % (str(path.relative_to(OUT)), encoding, os.path.getsize(path)))


def main() -> int:
    exes = ["axhu_login.exe", "axhu_daemon.exe", "axhu_capture.exe"]
    for e in exes:
        if not (DIST / e).exists():
            print("缺少 %s, 请先跑 PyInstaller" % e, file=sys.stderr)
            return 1

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "docs").mkdir(exist_ok=True)

    print("复制 exe:")
    for e in exes:
        dst = OUT / e
        shutil.copy2(DIST / e, dst)
        print("  + %-46s %6.1f MB" % (e, dst.stat().st_size / 1048576))

    print("复制配置:")
    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8-sig"))
    # 发布版必须干净: 账号 / 密码 / 运营商 / 本机 MAC 一律清空,
    # 只保留校园网侧的公共参数 (门户候选 / AC 地址与名称 / 探测地址)。
    # 账号为空会让首次双击直接进配置向导, 不会拿打包者自己的账号去登录。
    for k in ("username", "password", "carrier", "wlan_user_mac", "service"):
        if k in cfg:
            cfg[k] = ""
    cfg.setdefault("log_file", "axhu_login.log")
    # 发布版把日志路径改成相对, 免得写死原机器路径
    cfg["log_file"] = "axhu_login.log"
    write_text(OUT / "config.json", json.dumps(cfg, ensure_ascii=False, indent=2), "utf-8")
    if (ROOT / "config.example.json").exists():
        shutil.copy2(ROOT / "config.example.json", OUT / "config.example.json")
        print("  + config.example.json")

    print("生成启动器 (GBK, 保证 cmd 中文不乱码):")
    for name, body in BAT.items():
        write_text(OUT / name, body, "gbk", crlf=True)

    # PowerShell 5.1 读无 BOM 的 UTF-8 会按 GBK 解释, 中文必乱 -> 必须带 BOM
    write_text(OUT / "install_startup.ps1", INSTALL_PS1, "utf-8-sig", crlf=True)
    write_text(OUT / "使用说明.txt", README_TXT, "utf-8-sig", crlf=True)
    write_text(OUT / "docs" / "抓包器说明.md", CAPTURE_DOC, "utf-8")

    # 使用注意事项: 代理 / 随机MAC / 踢号 / 失败提示 / 卸载, Release 页只留三步上手
    notice = ROOT / "docs" / "注意事项.md"
    if notice.exists():
        shutil.copy2(notice, OUT / "docs" / notice.name)
        print("  + docs/%s" % notice.name)

    report = ROOT / "校园网自动连接调研_AXHU_2026-12-11.md"
    if report.exists():
        shutil.copy2(report, OUT / "docs" / report.name)
        print("  + docs/%s" % report.name)

    (OUT / "out").mkdir(exist_ok=True)

    total = sum(f.stat().st_size for f in OUT.rglob("*") if f.is_file())
    print("\n发布包: %s" % OUT)
    print("文件数: %d    总大小: %.1f MB" % (
        len([f for f in OUT.rglob("*") if f.is_file()]), total / 1048576))

    # 打 zip: 解压出来是 AXHU-CampusNet/ 一个文件夹, 不会把文件撒一地
    #
    # 分成两个包是因为 GitHub 网页端上传附件硬上限 25 MB:
    #   完整包 27.4 MB -> 直接被前端挡掉 ("File size too big: 25 MB are allowed")
    #   axhu_capture.exe 一个就 13.1 MB, 而它只是可选的抓包工具
    # 拆开后主包约 15 MB、抓包器包约 13 MB, 都能网页直传, 功能一个不少。
    all_files = [f for f in sorted(OUT.rglob("*")) if f.is_file()]
    capture_names = {"axhu_capture.exe", "抓包器说明.md"}
    main_files = [f for f in all_files
                  if f.name not in capture_names]
    cap_files = [f for f in all_files
                 if f.name in capture_names]

    ZIP.parent.mkdir(parents=True, exist_ok=True)
    for path, files in ((ZIP, main_files), (ZIP_CAPTURE, cap_files)):
        if path.exists():
            path.unlink()
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for f in files:
                z.write(f, "%s/%s" % (OUT.name, f.relative_to(OUT).as_posix()))

        h = hashlib.sha256()
        with open(path, "rb") as fp:
            for chunk in iter(lambda: fp.read(1048576), b""):
                h.update(chunk)
        digest = h.hexdigest()

        size_mb = path.stat().st_size / 1048576
        print("\nzip: %s" % path.name)
        print("  文件数: %d    体积: %.1f MB%s" % (
            len(files), size_mb,
            "  [超 25 MB, 网页端传不上去]" if size_mb > 25 else ""))
        print("  SHA256: %s" % digest)
        # 必须用 \n 而不是平台默认换行: CRLF 会让 sha256sum 把文件名带成 "xxx.zip\r"
        with open(path.parent / (path.name + ".sha256"), "w",
                  encoding="ascii", newline="\n") as f:
            f.write("%s  %s\n" % (digest, path.name))
    return 0


if __name__ == "__main__":
    sys.exit(main())
