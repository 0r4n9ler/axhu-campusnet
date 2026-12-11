# AXHU CampusNet Auto Login

安徽新华学院校园网自动认证工具 —— 锐捷 ePortal 网页认证，纯 HTTP 明文协议，无客户端依赖。

> 适用于 AXHU（安徽新华学院）`AXHU-Student` 无线与宿舍有线。其他学校若也用锐捷 ePortal，改一下门户地址和参数即可。

[![Python](https://img.shields.io/badge/python-3.8%2B-blue)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20OpenWrt-lightgrey)]()
[![License](https://img.shields.io/badge/license-MIT-green)]()
[![Release](https://img.shields.io/github/v/release/0r4n9ler/axhu-campusnet?label=download&color=brightgreen)](https://github.com/0r4n9ler/axhu-campusnet/releases/latest)

> **不想装 Python：直接下 exe** ——
> [**⬇ AXHU-CampusNet-v1.0.0-win64.zip**](https://github.com/0r4n9ler/axhu-campusnet/releases/latest)
> 解压 → 双击 `axhu_login.exe` → 填账号密码运营商，结束。

---

## 特性

- **双击就能用** —— 第一次打开只问 3 个问题（账号 / 密码 / 运营商），IP、MAC、认证服务器、AC 名称全部自动探测，不用手改 JSON
- **零依赖认证** —— 不用装锐捷客户端、不用 PPPoE 拨号，一个 HTTP GET 就跑完
- **204 无感探测** —— 每次先打 `generate_204`，在线时**一个认证包都不发**，不干扰现有会话
- **GET / POST 双协议** —— GET 接口被禁时自动回退到 `InterFace.do?method=login`
- **掉线自动重连** —— 常驻守护 + 指数退避（60/120/240/300s），断网期间不空转打爆认证服务器
- **多账号切换** —— `profiles.json` 存多份档案，小号 / 室友 / 换套餐随时切，密码可选不保存
- **防断网保护** —— 在线时强制重认证必须显式 `--yes`，运营商轮询在线时直接拒绝（ePortal 后登录踢前登录）
- **抓包器（可选）** —— 四层采集，把切 WiFi / 输密码的全过程原文落盘，方便对参数
- **单文件 exe** —— PyInstaller 打包，解压双击即用，不需要装 Python

### 速度

双击到菜单出来 **约 1.2 秒**（含 exe 解包），其中没有任何一项是白等的：

| 环节 | 做法 |
|---|---|
| 不再 `import requests` | 整个 HTTP 层换成标准库 `urllib`，省掉 1.1 秒的 import（urllib3 + ssl + charset_normalizer + certifi） |
| netsh 只调一次 | 原来"读 SSID"和"读 MAC"各调一次 `netsh wlan show interfaces`（360 + 550 ms）；现在一次解析同时拿 SSID / 状态 / 物理地址 |
| 五件事并发 | 无线状态、是否已认证、门户可达性、本机 IP、代理检测 同时跑，墙钟只等于最慢的那件 |
| 已在线就不抓 302 | AC 参数只在"没认证"时才下发的 302 里有，已在线时白跑 4 个探测点（350 ms） |
| 登录后立刻返回 | 原来是死等 3 秒再验一次外网，改成每 0.35 秒轮询，通了 0.4 秒就返回 |
| 门户探测分级超时 | 向导体检给 0.8 秒（局域网门户答不上来就是不可达），真要认证时才用完整超时 |
| 结果带缓存 | Wi-Fi 状态 / 本机 IP 缓存 20 秒，向导、菜单、诊断反复问也不重复调命令 |

实测（同一台机器，`--setup` 走到"已在线"分支）：**4.0 秒 → 1.2 秒**。

> 顺带修掉一个会导致登录失败的真 bug：开着 Clash / OpenVPN 时，去门户的包会走
> TUN 虚拟网卡，`UDP connect` 猜出来的本机 IP 是 `198.18.0.1` 这种假地址，
> 报给 AC 之后会话对不上，登录必失败。现在改成解析 `ipconfig` 挑真实无线网卡。

## 目录结构

```
axhu-campusnet/
├── axhu_login.py            主程序: 探测 / 认证 / 守护 / cURL 回放
├── interactive.py           交互层: 首次向导 / 主菜单 / 多账号(不碰协议)
├── config.example.json      配置模板(复制成 config.json 再填)
├── install_startup.ps1      注册/卸载 Windows 计划任务(开机自启)
├── build_release.py         组装发布包(exe + 启动器 + 文档)
├── assets/                  exe 图标
├── openwrt/
│   └── axhu-login.sh        路由器版(纯 curl + crontab, 适合全屋转发)
├── capture/
│   ├── axhu_capture.py      抓包器: L0 劫持轮询 / L1 HTTP代理 / L2 pktmon / L3 系统快照
│   ├── test_capture.py      抓包器端到端自测(起假 AC + 假门户)
│   └── README.md            抓包器详细说明
├── tests/
│   ├── mock_eportal_test.py 协议自测(假 ePortal 服务器, 不发包给学校)
│   ├── interactive_test.py  交互层自测(向导/菜单/多账号, 全 stub 不出网)
│   ├── daemon_smoke.py      守护模式冒烟(第 2 轮人为断网, 验证自动重连)
│   └── verify_against_capture.py  用真实抓包样本逐参数比对(样本不在仓库里)
└── 校园网自动连接调研_AXHU_2026-12-11.md   完整调研报告: 协议细节 / 踩坑清单 / 测试记录
```

## 快速开始

### 方式一：下载 exe（Windows，推荐）

**仓库里不放 exe** —— 三个 exe 加起来 27 MB，塞进 git 历史会让每次 clone 都很痛，
而且二进制进仓库没法看 diff。发布包统一挂在 Releases：

**<https://github.com/0r4n9ler/axhu-campusnet/releases/latest>**

下载两个包（主包就够用，抓包器是按需的）：

| 文件 | 体积 | 说明 |
|---|---|---|
| `AXHU-CampusNet-v1.0.0-win64.zip` | 14.4 MB | **主包**，解压得到 `AXHU-CampusNet\` |
| `AXHU-CampusNet-v1.0.0-capture.zip` | 13.0 MB | 可选，抓包器单独一个包 |

> 拆两个包是被逼的：GitHub 网页端上传附件上限 **25 MB**，完整包 27.4 MB 会被挡掉，
> 而 `axhu_capture.exe` 一个就占 13.1 MB。两个包解压到同一个目录即可合并。

解压后：

```
AXHU-CampusNet\
├── axhu_login.exe        ← 双击这个
├── axhu_daemon.exe          无控制台的同一程序，只给计划任务用（双击没反应是正常的）
├── axhu_capture.exe         抓包器（在 capture.zip 里，需要抓包时才补进来）
├── 0-首次配置向导.bat        重跑向导，等同 axhu_login.exe --setup
├── 1-检查状态.bat  …  8 号   高级操作用，平时双击 exe 就够
├── config.json              向导会自动写（发布包里是空账号，不会带别人的账号）
├── install_startup.ps1      开机自启脚本，被 4、5 号 bat 调用
└── 使用说明.txt  docs\      离线说明与调研报告
```

发布包里的 `config.json` 账号密码是**空的**，所以第一次运行一定会进向导。

> ⚠️ **用之前先看 [docs/注意事项.md](docs/注意事项.md)** —— 代理直连规则（最常见的连不上原因）、
> 关掉随机 MAC、一个账号同时只能登一处、失败提示对照表、开机自启与彻底卸载。
> 发布包 `docs\` 目录里也带了一份同名文件，离线可看。

> SHA256（GitHub 会显示在附件旁边，也可核对）：
>
> ```
> 87267d730acada07cdbc4336562dbda0d77c1a471c1593d579bfaa3d9d356cf1  win64.zip
> b911b67d8fed108e4ce09cdff6c03f35e6c855abd1739bfc40a11905af693df4  capture.zip
> ```
>
> 核对：`certutil -hashfile AXHU-CampusNet-v1.0.0-win64.zip SHA256`

#### 第一次使用（只有 3 个问题）

连上校园网 WiFi（`AXHU-Student` 或宿舍有线），双击 `axhu_login.exe`，跟着走：

```
[1/4] 环境体检（全自动，不用输入）
--------------------------------------------------------------------------
  Wi-Fi          已连接 (AXHU-Student)  ← 必须是校园网 SSID
  本机 IPv4        10.20.30.40           ← wlan_user_ip
  无线网卡 MAC       A1:B2:C3:D4:E5:F6    ← wlan_user_mac
  认证门户           10.2.255.26  可达    ← 自动发现
  认证 AC          10.2.255.105 / BRAS  ← wlan_ac_ip / wlan_ac_name
  当前状态           未认证 · 需要登录

[2/4] 校园网账号     → 手机号（11 位）
[3/4] 校园网密码     → 星号回显，输两遍
[4/4] 运营商         → 移动 / 电信 / 联通 / 不确定(自动试)
```

填完立刻真连一次，成功了就写盘；失败了会直接告诉你**是哪一环错了**（账号错 / 密码错 / 运营商选错 / 不在校园网），不会只甩一句"认证失败"。

之后每次双击进主菜单：

```
● 已连通   13800000000  中国电信
--------------------------------------------------------------------------
  1) 立即连接       已在线则跳过，不重复发包
  2) 切换账号       从已保存的账号里选一个
  3) 添加账号       新账号，可留着以后切
  4) 改运营商       移动 / 电信 / 联通 / 自动试
  5) 诊断信息       IP、MAC、门户、在线状态
  6) 开机自启       登录后自动连，不弹窗
  7) 重新探测环境     换宿舍/教室后用
  0) 退出
```

### 方式二：源码跑（任意平台）

**无第三方依赖**，标准库跑完，Python 3.8+ 即可，不用 `pip install` 任何东西：

```bash
python axhu_login.py                    # 双击等价：首次走向导，之后进菜单
python axhu_login.py --setup            # 强制重跑向导（换账号/换运营商）
python axhu_login.py --status           # 体检: 本机IP / 门户可达 / 是否在线
python axhu_login.py --once --debug     # 单次认证, 打印请求与 ePortal 原始响应
python axhu_login.py --daemon           # 常驻守护（计划任务用这个，不会卡菜单）
```

无参数、且 stdin 不是终端时（计划任务 / 重定向）自动走守护模式，不会挂在菜单上等回车。

### 方式三：OpenWrt 路由器（全屋覆盖）

```sh
# 把 openwrt/axhu-login.sh 传到路由器, 改掉文件头部的账号配置
scp openwrt/axhu-login.sh root@192.168.1.1:/root/
ssh root@192.168.1.1 "chmod +x /root/axhu-login.sh && /root/axhu-login.sh --status"

# crontab 每分钟检查一次
echo "* * * * * /root/axhu-login.sh --once >/dev/null 2>&1" >> /etc/crontabs/root
```

## 配置项

跑过向导就不用手改这个文件。想手动调再往下看。

```json
{
  "username":   "账号(手机号/学号)",
  "password":   "密码",
  "carrier":    "telecom | mobile | unicom | none",
  "portal_hosts": ["10.2.255.26", "10.2.255.25"],
  "portal_port":   801,
  "wlan_ac_ip":    "10.2.255.105",
  "wlan_ac_name":  "BRAS",
  "interval":      30,
  "probe_url":     "http://connect.rom.miui.com/generate_204",
  "timeout":       4,
  "max_backoff":   300
}
```

| 键 | 说明 |
|---|---|
| `carrier` | **最容易填错的一个**。填错不报"后缀错"，而是直接报**密码错误**，会让人以为密码改了。不确定就选"不确定/直连"，程序会四个后缀都试一遍 |
| `portal_hosts` | 认证服务器候选，第一个不通自动换下一个。向导会把探测到的门户插到最前面 |
| `wlan_ac_ip` / `wlan_ac_name` | 认证 AC，**不是**门户 IP。向导从未认证时的 302 跳转里自动抓，换宿舍/教学楼后点菜单 7 重新探测 |
| `interval` | 守护模式检测间隔，最小 15 秒 |
| `probe_url` | 204 探测地址，决定能否正确判断"在线" |
| `probe_timeout` | 探测专用超时（默认 3 秒），比 `timeout` 短，断网时能快点返回。填 0 或删掉就用 `timeout` |

### 多账号（`profiles.json`）

向导第一次跑完自动建这个文件，和 `config.json` 同目录：

```json
{
  "version": 1,
  "active": "13800000000",
  "profiles": [
    {
      "username": "13800000000",
      "carrier": "telecom",
      "save_password": true,
      "password": "b64:...",
      "last_ok_at": "2026-12-11 14:32"
    }
  ]
}
```

- 菜单 `2` 切换、`3` 新增，切换会自动写回 `config.json`
- `save_password: false` 时不存密码，切过去要现输一次（更安全）
- `password` 的 `b64:` 只是**避免记事本里一眼看全**，不是加密。文件已在 `.gitignore` 里排除，**别提交**
- `config.json` 始终是"当前生效配置"，守护进程只读它，所以切号不影响正在跑的守护（下次检查时生效）

不确定 `carrier` 就关掉 WiFi 后跑：

```bash
python axhu_login.py --try-carriers --save     # 依次试 电信→移动→联通, 命中即写回配置
```

## 命令行

| 参数 | 作用 |
|---|---|
| *(无参数)* | 双击行为：未配置→首次向导，已配置→主菜单。非终端环境自动转守护 |
| `--setup` | 强制重跑首次向导（换账号 / 换运营商 / 换宿舍后用） |
| `--menu` | 强制打开主菜单（管道、远程 shell 也能进） |
| `--status` | 打印本机 IP / MAC / 门户可达性 / 是否在线，**只读不发包** |
| `--once` | 单次认证；已在线直接返回，不发包 |
| `--daemon` | 常驻守护（计划任务用这个，绝不进菜单） |
| `--force --yes` | 已在线时强制重认证（**会断网几秒**，需双重确认） |
| `--try-carriers [--save]` | 轮询运营商后缀；**在线时拒绝执行**，避免连断三次 |
| `--capture` | 读当前 302 劫持 URL 里的认证参数并打印 |
| `--from-curl FILE` | 回放浏览器 F12 "Copy as cURL" 的登录请求（参数最可靠） |
| `--config PATH` | 指定配置文件；写回和 `profiles.json` 都跟着走，不会污染默认配置 |
| `--carrier X` / `--user` / `--password` | 临时覆盖配置 |

## 协议原理

认证是**明文 HTTP**，核心就一条 GET：

```
GET /eportal/portal/login?callback=dr1003&login_method=1
    &user_account=<账号>@<运营商>
    &user_password=<密码>
    &wlan_user_ip=<本机IP>
    &wlan_user_ipv6=
    &wlan_user_mac=<本机MAC大写无分隔>
    &wlan_ac_ip=<AC地址>
    &wlan_ac_name=<AC名称>
    &jsVersion=4.1.3&terminal_type=1&lang=zh-cn&v=<随机>&lang=zh
```

响应是 JSONP：

```
dr1003({"result":1,"msg":"Portal协议认证成功！"});
```

关键几点（都是实测踩出来的，详见调研报告）：

- `user_account` 直接是 `账号@telecom`，**没有** `,0,` 前缀
- `terminal_type=1`（PC），不是 `2`
- `lang` 参数出现**两次**（`zh-cn` 和 `zh`），服务端并不在意，但为了逐字节对齐可以照抄
- `wlan_user_mac` 必须**大写、无分隔符**；劫持页给的是 `AABB-CCDD-EEFF` 形式，要转换
- `wlan_ac_ip / wlan_ac_name / wlan_user_ip` 必须来自 **AC 下发的 302 劫持 URL**，自己猜没用

## 断网/被踢的几个真实场景

| 现象 | 原因 | 解法 |
|---|---|---|
| 提示"AC认证失败" | 本机不在该 AC 会话表里（比如在别的网络下测试） | 必须在校园网内、未认证状态才能登 |
| 提示"密码错误"但密码没错 | `carrier` 后缀填错 | `--try-carriers` 试出正确的 |
| 两台设备互相踢 | ePortal 后登录踢前登录，一个账号只能一处在线 | 一台常驻，其余按需手动登录 |
| 每次都被当新设备 | Windows"随机硬件地址" / iPhone"私有无线局域网地址" | **关掉**这两个开关 |
| 宿舍晚上断网后不恢复 | 认证会话超时 | 用守护模式 / 开机自启 |

### 开了代理 / 梯子会怎样（很重要）

Clash、sing-box、OpenVPN 这类工具会在 `198.18.0.0/15` 上起一块 TUN 虚拟网卡，
然后把**所有**流量（包括去 `10.2.255.x` 校园门户的）都接管过去。后果有两个：

1. **门户显示不可达**，认证一定失败 —— 因为你的登录请求根本没进学校内网
2. 更隐蔽的一个：`UDP connect` 猜出来的"本机 IP"变成 `198.18.0.1`，
   报给 AC 的 `wlan_user_ip` 是假地址，会话对不上 → 门户回"AC认证失败"

程序现在会自己识别这两种情况，在环境体检里直接提示：

```
认证门户           不可达  ← 可能不在校园网内

  ! 检测到代理/VPN 正在运行（TUN 虚拟网卡）。
    它会把去校园门户 10.2.255.x 的流量也一起吞掉，所以门户显示不可达。
    认证前先关掉梯子；或者在你的代理规则里把 10.2.255.0/24 设成直连。
```

本机 IP 也改成从 `ipconfig` 里挑**真实无线网卡**，虚拟网卡和 `169.254.x` 一律排除，
所以梯子开着时至少不会把假地址报给 AC。

最省事的做法是把这两条加进代理的直连规则（Clash：`rules` 里加）：

```yaml
- IP-CIDR,10.2.255.0/24,DIRECT
- IP-CIDR,10.17.0.0/16,DIRECT
```

加完重启代理，`axhu_login.py --status` 里"门户可达"就会变成 `10.2.255.26`。

## 测试

```bash
python tests/mock_eportal_test.py       # 协议自测: 起假 ePortal, 14 条断言
python tests/interactive_test.py        # 交互层自测: 向导/菜单/多账号, 69 条断言
python tests/fastpath_test.py           # 快路径自测: HTTP层/网卡解析/缓存, 47 条断言
python tests/daemon_smoke.py            # 守护冒烟: 第 2 轮人为断网, 验证自动重连
cd capture && python test_capture.py    # 抓包器端到端: 起假 AC + 假门户, 49 条断言
```

这些测试**全部本地运行**，不会向学校服务器发包。交互层测试把所有网络函数都
换成 stub，连 `netsh wlan` 都不调，所以在没有校园网的机器上也能跑绿。

`fastpath_test.py` 专门覆盖速度相关的那几处改动，避免以后改回去：`requests`
是否又溜回源码、`ipconfig` 里 TUN/链路本地地址是否被排除、MAC 命中配置时是否
真的不调 `netsh`、缓存是否生效、HTTP 层 302 是否仍不跟随、4xx 是否当响应返回。

`tests/verify_against_capture.py` 需要一份真实抓包样本才能逐参数比对：

```bash
# 自己抓一份, 然后指过去
python capture/axhu_capture.py start --layers 0,1
# 正常登录一次后 stop
set AXHU_CAPTURE_DIR=capture\out\session_xxxx
python tests/verify_against_capture.py
```

样本含真实账号密码，**不要提交到仓库**（已在 `.gitignore` 里排除 `out/`）。

## 打包 exe

```bash
pip install pyinstaller pillow     # 只有打包需要，运行不需要

# 有控制台版：双击进向导/菜单
python -m PyInstaller --onefile --console --name axhu_login \
    --hidden-import interactive --icon assets/axhu_login.ico \
    --distpath dist --workpath build --noconfirm axhu_login.py

# 无控制台版：只给计划任务用，无参数时直接进守护，不会卡菜单
python -m PyInstaller --onefile --noconsole --name axhu_daemon \
    --hidden-import interactive --icon assets/axhu_login.ico \
    --distpath dist --workpath build --noconfirm axhu_login.py

# 抓包器
python -m PyInstaller --onefile --console --name axhu_capture \
    --icon assets/axhu_capture.ico --paths . \
    --distpath dist --workpath build --noconfirm capture/axhu_capture.py

python build_release.py      # 组装发布包 + 打 zip + 出 SHA256
```

`build_release.py` 会做三件容易忘的事：

1. 把 `config.json` 里的**账号 / 密码 / 运营商 / 本机 MAC 清空**再放进发布包
   —— 发布版绝不能带打包者自己的凭据，空账号会让首次运行稳定进向导
2. 生成 GBK 编码的 `.bat`、带 UTF-8 BOM 的 `.ps1`（否则中文必乱）
3. 输出两个 zip 及各自的 `.sha256`
   - `release/AXHU-CampusNet-v1.0.0-win64.zip`（主包，约 14.4 MB）
   - `release/AXHU-CampusNet-v1.0.0-capture.zip`（抓包器，约 13.0 MB）

   为什么要拆：GitHub 网页端上传附件上限 25 MB，完整包 27.4 MB 会被前端直接拒绝
   （`File size too big: 25 MB are allowed`）。`axhu_capture.exe` 一个占 13.1 MB，
   拆出去后两个包都能网页直传。

`--hidden-import interactive` 建议显式加上。`interactive` 是在 `main()` 里延迟
import 的（避免和主模块循环引用），PyInstaller 静态分析通常能扫到，但加一行更保险。

打包时踩到的坑（都已在代码里处理）：单文件模式下 `__file__` 指向临时解压目录、
中文 Windows 控制台按 GBK 解码导致 exe 输出乱码、相对日志路径按 cwd 解析、
PowerShell 脚本必须带 UTF-8 BOM 而 bat 必须用 GBK、`noconsole` 版 `sys.stdout`
是 `None` 会让 `print` 抛异常。

## 致谢

协议细节参考了这些项目的实现：

- [Redlnn/Ruijie-ePorta-Tool](https://github.com/Redlnn/Ruijie-ePorta-Tool) — 配置化最彻底的 Python 实现
- [callmeliwen/RuijiePortalLoginTool](https://github.com/callmeliwen/RuijiePortalLoginTool) — 最简 POST 实现
- [7Ji/auto-whu-openwrt](https://github.com/7Ji/auto-whu-openwrt) — OpenWrt 方案
- [hackhy2020/axhu](https://github.com/hackhy2020/axhu) — AXHU 专属的抓包记录

## 免责声明

本项目仅用于**自动化替代手动点击登录**这一动作，不绕过、不破解、不共享任何认证机制。
账号密码保存在本地 `config.json`，不会上传到任何地方。

使用前请确认符合学校网络管理规定；因违规使用（如多设备同时在线、代他人认证）导致的
账号封禁、断网等后果由使用者自行承担。

## License

MIT
