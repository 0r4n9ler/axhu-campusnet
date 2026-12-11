#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AXHU 校园网自动认证 (安徽新华学院 / 锐捷 ePortal Web 认证)
============================================================
适用环境: 有线运营商宽带 + AXHU-Student 无线, 认证页为锐捷 ePortal
          (默认网关 http://10.2.255.26:801/eportal/)

功能:
  * 断网检测 (204 探测 + HTTPS 兜底), 已在线则什么都不做
  * 双协议自动尝试:
      1) GET  /eportal/portal/login?callback=...&user_account=,0,账号@运营商...
      2) POST /eportal/InterFace.do?method=login  (form: userId/password/queryString...)
  * queryString 自动从重定向/302 链接抓取 (wlanuserip / wlanacip / wlanacname)
  * 常驻守护: 间隔检测, 连续失败指数退避, 日志轮转
  * 非校园网环境(门户不可达)只记日志, 不向学校服务器发认证请求

用法:
  python axhu_login.py --once            # 只试一次(排错用)
  python axhu_login.py --status          # 打印当前网络/门户状态
  python axhu_login.py --daemon          # 常驻 (默认)
  python axhu_login.py --daemon --debug  # 打印每次请求细节
  配置: 同目录 config.json (见 config.example.json), 或环境变量覆盖

依赖: 无。纯标准库 (urllib / socket / subprocess), Python 3.8+ 直接跑。
      早年版本用 requests, 但它会把 urllib3 + ssl + charset_normalizer + certifi
      全拉进来, 单文件 exe 每次启动光 import 就 1.2 秒 —— 双击后等到菜单弹出
      要三秒多, 所以整个 HTTP 层改成了 urllib, 顺带不再需要 pip install。
仅供个人在自己账号上减少重复登录操作使用, 请遵守学校网络管理规定。
"""

import argparse
import http.cookiejar
import json
import os
import random
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from urllib.parse import urlencode, urlparse, parse_qs, unquote

def _ensure_utf8_console():
    """让 exe 的中文输出不乱码。

    PyInstaller 打包后 stdout 走 UTF-8, 而中文 Windows 的 cmd 控制台默认代码页
    是 936(GBK), 两边不一致 -> 中文全变问号。这里把本进程的控制台代码页切成
    65001, 退出时还原, 避免影响用户后续命令。
    """
    if os.name != "nt":
        return
    try:
        import ctypes
        import atexit
        k32 = ctypes.windll.kernel32
        old_out = k32.GetConsoleOutputCP()
        old_in = k32.GetConsoleCP()

        def _restore():
            try:
                k32.SetConsoleOutputCP(old_out)
                k32.SetConsoleCP(old_in)
            except Exception:
                pass

        if old_out and old_out != 65001:
            k32.SetConsoleOutputCP(65001)
            k32.SetConsoleCP(65001)
            atexit.register(_restore)
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    except Exception:
        pass


_ensure_utf8_console()


def app_dir():
    """程序数据目录。

    源码运行时 = 脚本所在目录;
    PyInstaller 打包后 = exe 所在目录 (不能用 __file__, 单文件模式下那是个
    临时解压目录, 程序一退出就被删, config 和日志会跟着丢)。
    """
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


BASE_DIR = app_dir()
DEFAULT_CONFIG = os.path.join(BASE_DIR, "config.json")

# ---------------------------------------------------------------- 默认配置
# 下面这些值来自 2026-12-11 在校园网内的一次真实抓包，不是猜的。抓包原文:
#   GET http://10.2.255.26:801/eportal/portal/login?callback=dr1003&login_method=1
#       &user_account=<账号>%40telecom&user_password=<密码>&wlan_user_ip=<本机IP>
#       &wlan_user_ipv6=&wlan_user_mac=<本机MAC>&wlan_ac_ip=10.2.255.105
#       &wlan_ac_name=BRAS&jsVersion=4.1.3&terminal_type=1&lang=zh-cn&v=2490&lang=zh
#   -> dr1003({"result":1,"msg":"Portal协议认证成功！"})
DEFAULTS = {
    "username": "你的身份证号或账号",
    "password": "你的密码",
    "carrier": "telecom",              # telecom 电信 / mobile 移动 / unicom 联通 / none 不加后缀
    "portal_hosts": ["10.2.255.26", "10.2.255.25"],   # 认证服务器候选, 第一个不通就换下一个
    "portal_port": 801,
    "portal_path": "/eportal",

    # --- 以下 6 项是 AXHU 实测值, 通常不用改 ---
    "account_prefix": "",              # 账号前缀: AXHU 实测为空(不是某些锐捷站的 ",0,")
    "terminal_type": "1",              # 实测 1 (不是 2)
    "wlan_ac_ip": "10.2.255.105",      # 实测 AC 地址, 注意不是门户 10.2.255.26
    "wlan_ac_name": "BRAS",            # 实测 AC 名称
    "wlan_user_mac": "",               # 留空=自动取本机 WLAN 网卡 MAC(大写无分隔)
    "js_version": "4.1.3",

    # --- 劫持页(未认证时 AC 把你弹到这里) ---
    "hijack_host": "10.2.255.26",      # 实测劫持页在 80 端口, 不是 801
    "hijack_port": 80,
    "hijack_path": "/a79.htm",

    "service": "",                     # POST 模式的服务名(部分学校必填), 如 "电信"
    "interval": 30,                    # 守护模式检测间隔(秒), 最小 15
    "probe_url": "http://connect.rom.miui.com/generate_204",
    "probe_expect_status": 204,
    "probe_timeout": 3,                # 探测专用超时(比认证超时短), 断网时快速返回
    "fallback_probe": "https://www.baidu.com/",
    "timeout": 4,
    "max_backoff": 300,
    "log_file": os.path.join(BASE_DIR, "axhu_login.log"),
    "log_max_bytes": 2 * 1024 * 1024,
}

CARRIER_SUFFIX = {"telecom": "telecom", "mobile": "mobile", "unicom": "unicom", "none": ""}

# 实测抓到的浏览器 UA (Edge 158), 与真实登录一致, 避免被门户判定为异常客户端
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0")

# ---------------------------------------------------------------- HTTP 层
# 只用标准库。语义刻意对齐 requests 的几个用法:
#   .status_code / .headers(大小写不敏感) / .text / .url
#   4xx/5xx 当正常响应返回(不抛), 只有连不上/超时才抛 HttpError
#   allow_redirects=False 时把 302 也当响应返回, Location 头照读


class HttpError(Exception):
    """连接失败 / 超时 / DNS 失败。等价 requests.RequestException。"""


class Response(object):
    __slots__ = ("status_code", "headers", "content", "url")

    def __init__(self, status_code, headers, content, url):
        self.status_code = status_code
        self.headers = headers or {}
        self.content = content or b""
        self.url = url

    @property
    def text(self):
        # ePortal 基本是 UTF-8, 少数网关回 GBK
        for enc in ("utf-8", "gbk"):
            try:
                return self.content.decode(enc)
            except UnicodeDecodeError:
                continue
        return self.content.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.text)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁止跟随跳转。返回 None 会让 urllib 抛 HTTPError, 被 _open 兜成普通响应。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _make_opener(follow):
    """每个 opener 带自己的 cookie jar(等价 requests.Session 的 cookies)。"""
    handlers = [urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())]
    if not follow:
        handlers.append(_NoRedirect())
    return urllib.request.build_opener(*handlers)


_OPENER_FOLLOW = _make_opener(True)
_OPENER_NO_FOLLOW = _make_opener(False)


def _open(url, data=None, timeout=None, allow_redirects=False, headers=None):
    if timeout is None:
        timeout = config.get("timeout", 4)
    if isinstance(data, dict):
        data = urlencode(data).encode("utf-8")
    elif isinstance(data, str):
        data = data.encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers or {})
    opener = _OPENER_FOLLOW if allow_redirects else _OPENER_NO_FOLLOW
    try:
        with opener.open(req, timeout=timeout) as r:
            return Response(r.status, r.headers, r.read(), r.geturl())
    except urllib.error.HTTPError as e:
        # 302 / 404 / 500 都当正常响应交出, 让调用方自己判状态码
        try:
            body = e.read()
        except Exception:
            body = b""
        return Response(e.code, e.headers, body, url)
    except (urllib.error.URLError, socket.timeout, OSError, ValueError) as e:
        raise HttpError(str(e))


def http_get(url, timeout=None, allow_redirects=False, headers=None):
    return _open(url, None, timeout, allow_redirects, headers)


def http_post(url, data, timeout=None, allow_redirects=False, headers=None):
    return _open(url, data, timeout, allow_redirects, headers)


# ---------------------------------------------------------------- 并发
def parallel(jobs, wait=15.0):
    """并发跑一组 (key, fn), 返回 {key: 结果}; 抛异常或超时的记 None。

    这些探测彼此独立(读网卡 / 打 204 / 试门户), 串行要几秒, 并发只等最慢那件。
    """
    out = {}
    lock = threading.Lock()

    def run(k, fn):
        try:
            v = fn()
        except Exception:
            v = None
        with lock:
            out[k] = v

    ts = [threading.Thread(target=run, args=(k, f), daemon=True) for k, f in jobs]
    for t in ts:
        t.start()
    for t in ts:
        t.join(wait)
    return out


# ---------------------------------------------------------------- 日志
def log(msg, level="INFO"):
    line = "[%s] %-5s %s" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), level, msg)
    # 无控制台的 windowed 版本 sys.stdout 是 None, print 会抛异常, 必须兜住
    try:
        print(line, flush=True)
    except Exception:
        pass
    path = config.get("log_file")
    if not path:
        return
    # 相对路径按程序目录解析, 否则从别的目录(如计划任务)启动会写错地方
    if not os.path.isabs(path):
        path = os.path.join(BASE_DIR, path)
    try:
        if os.path.exists(path) and os.path.getsize(path) > config.get("log_max_bytes", 2 * 1024 * 1024):
            os.replace(path, path + ".old")
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


# ---------------------------------------------------------------- 配置加载
config = dict(DEFAULTS)

# 当前生效的配置路径。--config 可以指向别处（测试/多份配置），
# save_config 必须以它为准，否则会把测试数据写进真实的 config.json。
# 用单元素列表而不是 global 变量，方便被其他模块读取。
ACTIVE_CONFIG = [DEFAULT_CONFIG]


def load_config(path):
    ACTIVE_CONFIG[0] = path
    if not os.path.exists(path):
        log("未找到配置文件 %s, 使用内置默认值" % path, "WARN")
        return
    with open(path, "r", encoding="utf-8-sig") as f:
        user_cfg = json.load(f)
    for k, v in user_cfg.items():
        if k in config:
            config[k] = v
    # 环境变量优先
    if os.environ.get("AXHU_USER"):
        config["username"] = os.environ["AXHU_USER"]
    if os.environ.get("AXHU_PASS"):
        config["password"] = os.environ["AXHU_PASS"]


def save_config(path=None):
    """把当前内存里的"用户可改字段"写回 JSON。

    只写用户级字段，其余保持文件里已有内容不动（避免把注释性键或别人手改的
    高级参数覆盖掉）。首次运行向导、切换账号、改运营商都走这里。
    """
    path = path or ACTIVE_CONFIG[0]
    data = {}
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError):
            data = {}
    for k in ("username", "password", "carrier", "portal_hosts", "wlan_ac_ip",
              "wlan_ac_name", "wlan_user_mac", "log_file"):
        if k in config:
            data[k] = config[k]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    return path


def portal_base(host=None):
    host = host or config["portal_hosts"][0]
    port = config.get("portal_port", 801)
    path = config.get("portal_path", "/eportal")
    host_part = host if (":" in host and host.count(":") > 1) else "%s:%s" % (host, port)
    return "http://%s%s" % (host_part, path)


# ---------------------------------------------------------------- 网络探测
# 虚拟 / 代理网卡: 开了 Clash、OpenVPN、VirtualBox 时这些会出现,
# 它们的 IP 绝对不能当 wlan_user_ip 报给 AC
_ADAPTER_SKIP = ("vmware", "virtualbox", "vethernet", "tap", "loopback", "bluetooth",
                 "meta", "hyper-v", "docker", "wsl", "teredo", "isatap", "openvpn")


def _bad_ip(ip):
    """链路本地 / 回环 / TUN 基准测试网段(198.18.0.0/15) 都不是真实校园网地址。"""
    if not ip:
        return True
    if ip.startswith(("127.", "169.254.", "0.", "255.")):
        return True
    if ip.startswith("198.18.") or ip.startswith("198.19."):
        return True
    return False


def adapters():
    """解析 ipconfig, 返回每块网卡的 name / ip / mac / gw / virtual。

    为什么不靠 UDP connect 猜: 开了 Clash 这类 TUN 代理后, 去门户的包会被
    路由进虚拟网卡, 猜出来的是 198.18.0.1 —— 而 ePortal 要求 wlan_user_ip
    就是无线网卡自己的 IP, 报错地址 AC 找不到你的会话, 登录直接失败。
    """
    try:
        r = subprocess.run(["ipconfig"], capture_output=True, timeout=8)
        txt = _smart_decode(r.stdout or b"")
    except Exception:
        return []

    items, cur = [], None
    for raw in txt.splitlines():
        if not raw.strip():
            continue
        head = raw.rstrip()
        starts_new = raw[:1] not in (" ", "\t") and head.endswith(":") and len(head) > 4
        if starts_new:
            name = head.rstrip(":")
            if "适配器" in name or "adapter" in name.lower():
                low = name.lower()
                cur = {"name": name, "ip": "", "mac": "", "gw": "",
                       "virtual": any(k in low for k in _ADAPTER_SKIP)}
                items.append(cur)
            else:
                cur = None
            continue
        if cur is None:
            continue
        if not cur["ip"]:
            m = re.search(r"IPv4[^:：]*[:：]\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3})", raw)
            if m:
                cur["ip"] = m.group(1)
                continue
        if not cur["mac"]:
            m = re.search(r"(?:物理地址|Physical Address)[^:：]*[:：]\s*([0-9a-fA-F-]{11,})",
                          raw, re.I)
            if m:
                cur["mac"] = normalize_mac(m.group(1))
                continue
        if not cur["gw"]:
            m = re.search(r"(?:默认网关|Default Gateway)[^:：]*[:：]\s*"
                          r"([0-9]{1,3}(?:\.[0-9]{1,3}){3})", raw, re.I)
            if m:
                cur["gw"] = m.group(1)
    return items


_IP_CACHE = {"at": 0.0, "val": ""}


def proxy_running():
    """检测是否有 TUN 型代理(Clash / sing-box / OpenVPN)在跑。

    它们在 198.18.0.0/15 上起虚拟网卡, 把去门户的流量也吞了 ——
    表现就是"外网通, 但校园网门户不可达", 认证必然失败。
    """
    for a in adapters():
        if a["ip"].startswith(("198.18.", "198.19.")) or (
                a["virtual"] and a["gw"] and a["ip"]):
            return True
    return False


def local_ip(force=False):
    """本机在校园网里的 IPv4。优先无线网卡, 其次有线, 都排除虚拟网卡。"""
    now = time.time()
    if not force and _IP_CACHE["val"] and now - _IP_CACHE["at"] < 20:
        return _IP_CACHE["val"]

    cands = [a for a in adapters() if a["ip"] and not _bad_ip(a["ip"])]

    def is_wlan(a):
        low = a["name"].lower()
        return ("无线" in a["name"]) or ("wlan" in low) or ("wi-fi" in low) or ("wireless" in low)

    pick = ""
    for group in ([a for a in cands if is_wlan(a) and not a["virtual"]],
                  [a for a in cands if is_wlan(a)],
                  [a for a in cands if not a["virtual"] and a["gw"]],
                  [a for a in cands if not a["virtual"]],
                  cands):
        if group:
            pick = group[0]["ip"]
            break

    if not pick:
        # 最后兜底: UDP connect 拿出口 IP, 但要排掉 TUN 假网段
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.5)
            s.connect((config["portal_hosts"][0], config.get("portal_port", 801)))
            ip = s.getsockname()[0]
            s.close()
            pick = "" if _bad_ip(ip) else ip
        except OSError:
            pick = ""

    _IP_CACHE["at"] = now
    _IP_CACHE["val"] = pick
    return pick


def _smart_decode(raw):
    """Windows 中文系统命令输出是 GBK, 先 UTF-8 再回退。"""
    for enc in ("utf-8", "gbk"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, AttributeError):
            continue
    return (raw or b"").decode("utf-8", "replace")


def normalize_mac(s):
    """统一成 AXHU 认证要的格式: 大写、无分隔符。 AABB-CCDD-EEFF -> AABBCCDDEEFF"""
    if not s:
        return ""
    h = re.sub(r"[^0-9a-fA-F]", "", s)
    return h.upper() if len(h) == 12 else ""


_WLAN_CACHE = {"at": 0.0, "val": None}
_WLAN_TTL = 20.0


def wlan_info(force=False):
    """一次 netsh 同时取 连接状态 / SSID / 网卡物理地址, 带 20 秒缓存。

    为什么要合并: 原来向导的 _wifi_info() 调一次 netsh(约 360ms),
    local_mac() 又调一次(约 550ms), 白白多花 900ms, 而这两次输出完全
    是同一条命令的结果。双击 exe 后等的就是这段时间。

    为什么要缓存: 同一次运行里向导 / 菜单 / 诊断信息会反复问同样的问题,
    而 Wi-Fi 状态在几秒内不会变。换网卡或切 WiFi 时用 force=True 重取。
    """
    now = time.time()
    if not force and _WLAN_CACHE["val"] is not None and now - _WLAN_CACHE["at"] < _WLAN_TTL:
        return _WLAN_CACHE["val"]

    val = {"connected": "", "ssid": "", "mac": ""}
    try:
        r = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                           capture_output=True, timeout=6)
        txt = _smart_decode(r.stdout or b"")
        # netsh 的输出语言跟着系统区域走: 中文系统是"已连接", 英文系统是
        # "State : connected"。注意 disconnected 里含 connected, 必须先判断开。
        low = txt.lower()
        if "断开" in txt or "disconnected" in low:
            val["connected"] = "未连接"
        elif "已连接" in txt or "connected" in low:
            val["connected"] = "已连接"
        m = re.search(r"^\s*SSID\s*[:：]\s*(\S.*)$", txt, re.M)
        if m:
            val["ssid"] = m.group(1).strip()
        m = re.search(r"(?:物理地址|Physical address)\s*[:：]\s*([0-9a-fA-F:-]{11,})",
                      txt, re.I)
        if m:
            val["mac"] = normalize_mac(m.group(1))
    except Exception:
        pass

    if not val["mac"]:
        val["mac"] = _mac_fallback()

    _WLAN_CACHE["at"] = now
    _WLAN_CACHE["val"] = val
    return val


def _mac_fallback():
    """无线网卡没给出 MAC 时的兜底: wmic -> uuid.getnode()"""
    try:
        r = subprocess.run(["wmic", "nic", "where", "NetEnabled=true",
                            "get", "MACAddress,NetConnectionID", "/format:csv"],
                           capture_output=True, timeout=8)
        txt = _smart_decode(r.stdout or b"")
        for line in txt.splitlines():
            if "WLAN" in line.upper() or "WI-FI" in line.upper():
                m = re.search(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", line)
                if m:
                    mac = normalize_mac(m.group(0))
                    if mac:
                        return mac
    except Exception:
        pass
    try:
        import uuid
        return normalize_mac("%012x" % uuid.getnode())
    except Exception:
        return ""


def local_mac():
    """本机 WLAN 网卡 MAC, 认证要的格式(大写无分隔)。

    配了 wlan_user_mac 就直接用配置, 连 netsh 都不用调 —— 老用户第一次
    跑完向导就把它写进 config 了, 之后启动是 0 毫秒。
    """
    fixed = config.get("wlan_user_mac") or ""
    if fixed:
        mac = normalize_mac(fixed)
        if mac and mac != "000000000000":
            return mac
    return wlan_info()["mac"]


def is_online():
    """204 探测 + 兜底, 任一通过即视为在线"""
    t = config.get("probe_timeout") or config["timeout"]
    try:
        r = http_get(config["probe_url"], timeout=t,
                     headers={"User-Agent": "Mozilla/5.0"})
        if r.status_code == config.get("probe_expect_status", 204):
            return True, ""
        # 302 到认证页 / 返回 WISP XML 都说明被劫持
        if r.status_code in (301, 302, 303, 307, 308):
            return False, r.headers.get("Location", "")
        if r.status_code == 200 and "generate_204" in r.url:
            body = r.text[:400]
            m = re.search(r"(http://[^\s\"'<>]+)", body)
            return False, m.group(1) if m else ""
    except HttpError:
        pass
    try:
        r = http_get(config["fallback_probe"], timeout=t,
                     headers={"User-Agent": "Mozilla/5.0"})
        return (r.status_code == 200), ""
    except HttpError:
        return False, ""


def portal_reachable(host=None, timeout=None):
    """门户主机能否连上, 判断是否真的在校园网里"""
    base = portal_base(host)
    try:
        r = http_get(base + "/", timeout=timeout or config.get("probe_timeout") or config["timeout"],
                     headers={"User-Agent": "Mozilla/5.0"})
        return r.status_code < 500
    except HttpError:
        return False


def current_portal_host(timeout=None):
    """并发试各个候选门户, 谁先答应用谁。

    串行最多要等 N×超时; 并发后墙钟只等于最慢的那个 —— 换校区门户 IP 变了时
    体感差别很明显。timeout 用于"只想显示状态"的场景(如向导的环境体检),
    给 1 秒就够: 校内门户是局域网, 答不上来基本就是不可达。
    """
    hosts = list(config["portal_hosts"])
    if not hosts:
        return None
    if len(hosts) == 1:
        return hosts[0] if portal_reachable(hosts[0], timeout) else None

    result = {}

    def _probe(h):
        try:
            if portal_reachable(h, timeout):
                result[h] = True
        except Exception:
            pass

    ts = [threading.Thread(target=_probe, args=(h,), daemon=True) for h in hosts]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=(timeout or config.get("probe_timeout") or config["timeout"]) + 1.5)
    for h in hosts:                      # 保持配置里的优先级
        if result.get(h):
            return h
    return None


def grab_querystring(location):
    """从重定向 URL 里截取 ePortal 需要的 queryString"""
    if not location:
        return ""
    p = urlparse(location)
    q = p.query
    if not q:
        return ""
    # 去掉 url= 自身, 保留 wlanuserip/wlanacip/wlanacname/mac/vlan 等
    pairs = parse_qs(q, keep_blank_values=True)
    keep = []
    for k, vs in pairs.items():
        if k.lower() in ("url", "nasip", "ssid"):
            continue
        keep.append((k, vs[0]))
    return urlencode(keep)


def discover_querystring():
    """主动访问 http 探测点, 读 302 Location 拿认证参数。

    只在"未认证"时才有意义 —— 已在线时探测点返回 204, 四个探测点会白跑
    四趟(约 350ms), 所以先花 90ms 判一次在线, 在线就直接返回空。
    认证前的典型耗时: 第一个探测点命中 302, 一次请求就够。
    """
    try:
        online, _ = is_online()
        if online:
            return "", ""
    except Exception:
        pass

    probes = []
    for p in (config.get("probe_url"), config.get("fallback_probe"),
              "http://connect.rom.miui.com/generate_204", "http://www.baidu.com/"):
        if p and p not in probes:
            probes.append(p)
    for probe in probes:
        try:
            r = http_get(probe, timeout=config.get("probe_timeout") or config["timeout"],
                         headers={"User-Agent": "Mozilla/5.0"})
        except HttpError:
            continue
        loc = r.headers.get("Location", "")
        qs = grab_querystring(loc)
        if qs:
            return qs, loc
        if r.status_code == 200 and "eportal" in r.text:
            m = re.search(r"http://[^\s\"'<>]*eportal[^\s\"'<>]*", r.text)
            if m:
                return grab_querystring(m.group(0)), m.group(0)
    return "", ""


def portal_params_from_qs(qs):
    d = parse_qs(qs or "", keep_blank_values=True)
    get1 = lambda *names: next((d[n][0] for n in names if d.get(n)), "")
    mac = get1("wlanusermac", "mac", "wlan_user_mac")
    return {
        "wlan_user_ip": get1("wlanuserip", "wlan_user_ip") or local_ip(),
        "wlan_user_ipv6": get1("wlanuserv6ip", "wlan_user_ipv6"),
        "wlan_ac_ip": get1("wlanacip", "wlan_ac_ip") or config.get("wlan_ac_ip", ""),
        "wlan_ac_name": get1("wlanacname", "wlan_ac_name") or config.get("wlan_ac_name", ""),
        # 真实抓包里劫持页给的是带横杠的 MAC, 但登录请求里必须是大写无分隔的形式
        "wlan_user_mac": (normalize_mac(mac)
                          or config.get("wlan_user_mac")
                          or local_mac()),
        "vlan": get1("vlan", "vlanid"),
    }


# ---------------------------------------------------------------- 认证
def account_string():
    user = config["username"].strip()
    if "@" in user:
        return user
    suffix = CARRIER_SUFFIX.get(config.get("carrier", "none"), "")
    return "%s@%s" % (user, suffix) if suffix else user


def parse_result(text):
    """ePortal 返回 {result:'1', msg:'...'} 或 dr1003({...})"""
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None, text.strip()[:200]
    try:
        j = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None, text.strip()[:200]
    ok = str(j.get("result", "")).strip() in ("1", "success", "ok")
    return ok, (j.get("msg") or j.get("message") or "")


def build_login_url(host, qs):
    """按 AXHU 实测报文构造 GET 登录 URL。抽成独立函数, 便于和真实抓包逐参数比对。"""
    p = portal_params_from_qs(qs)
    params = {
        "callback": "dr%d" % random.randint(1000, 9999),
        "login_method": "1",
        # AXHU 实测: user_account 就是 账号@运营商, 前面没有 ",0,"
        "user_account": config.get("account_prefix", "") + account_string(),
        "user_password": config["password"],
        "wlan_user_ip": p["wlan_user_ip"],
        "wlan_user_ipv6": p["wlan_user_ipv6"],
        "wlan_user_mac": p["wlan_user_mac"],
        "wlan_ac_ip": p["wlan_ac_ip"],
        "wlan_ac_name": p["wlan_ac_name"],
        "jsVersion": config.get("js_version", "4.1.3"),
        "terminal_type": str(config.get("terminal_type", "1")),
        "lang": "zh-cn",
        "v": str(random.randint(100, 99999)),
    }
    if p["vlan"]:
        params["vlan"] = p["vlan"]
    # 真实抓包里 lang 出现两次(zh-cn 和 zh), dict 存不下重复 key, 手工补上去
    query = urlencode(params, safe=",") + "&lang=zh"
    return portal_base(host) + "/portal/login?" + query, p


def login_get(host, qs, debug=False):
    url, p = build_login_url(host, qs)
    if debug:
        log("GET %s" % url.replace(config["password"], "******"), "DEBUG")
    try:
        r = http_get(url, timeout=config["timeout"],
                     headers={"User-Agent": UA,
                              "Referer": "http://%s/" % config.get("hijack_host", host)})
    except HttpError as e:
        return False, "GET 请求失败: %s" % e
    ok, msg = parse_result(r.text)
    if debug:
        log("GET 响应 %s: %s" % (r.status_code, r.text[:300]), "DEBUG")
    return ok, msg


def login_post(host, qs, debug=False):
    p = portal_params_from_qs(qs)
    data = {
        "userId": config["username"].strip(),
        "password": config["password"],
        "service": config.get("service", ""),
        "queryString": qs,
        "operatorPwd": "",
        "operatorUserId": "",
        "validcode": "",
        "passwordEncrypt": "false",
    }
    url = portal_base(host) + "/InterFace.do?method=login"
    if debug:
        log("POST %s queryString=%s" % (url, qs), "DEBUG")
    hdrs = {
        "User-Agent": UA,
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        "Referer": "http://%s/" % config.get("hijack_host", host),
    }
    try:
        # 独立 cookie 罐(等价 requests.Session): 先访问门户首页拿 JSESSIONID
        opener = _make_opener(True)
        try:
            with opener.open(urllib.request.Request(
                    portal_base(host) + "/?c=Portal&a=index", headers=hdrs),
                    timeout=config["timeout"]) as fp:
                fp.read()
        except Exception:
            pass                          # 拿不到 cookie 也继续, 很多部署不校验
        body = urlencode(data).encode("utf-8")
        with opener.open(urllib.request.Request(url, data=body, headers=hdrs),
                         timeout=config["timeout"]) as fp:
            r = Response(fp.status, fp.headers, fp.read(), url)
    except urllib.error.HTTPError as e:
        try:
            r = Response(e.code, e.headers, e.read(), url)
        except Exception:
            return False, "POST 请求失败: HTTP %s" % e.code
    except (urllib.error.URLError, socket.timeout, OSError) as e:
        return False, "POST 请求失败: %s" % e
    ok, msg = parse_result(r.text)
    if debug:
        log("POST 响应 %s: %s" % (r.status_code, r.text[:300]), "DEBUG")
    return ok, msg


def do_login(debug=False):
    host = current_portal_host()
    if not host:
        log("门户不可达 (%s), 判断当前不在校园网内, 跳过本次认证"
            % ",".join(config["portal_hosts"]), "WARN")
        return False, "portal unreachable"
    qs, loc = discover_querystring()
    if debug:
        log("抓取到 queryString: %s" % (qs or "(空)"), "DEBUG")
        if loc:
            log("来源 Location: %s" % loc, "DEBUG")
    last_msg = ""
    for name, fn in (("GET", login_get), ("POST", login_post)):
        ok, msg = fn(host, qs, debug)
        log("%s 模式: %s %s" % (name, "成功" if ok else "失败", msg))
        if ok:
            return True, msg
        last_msg = "%s: %s" % (name, msg)
    return False, last_msg


def verify_after_login(wait=3):
    """认证后确认外网真的通了。

    原来是死等 wait 秒再探一次 —— 每次登录成功都要白等 3 秒。改成
    每 0.35 秒探一次, 一通立刻返回: 顺利时 ~0.4 秒就进门, 只有真没通
    才熬满 wait 秒(和原来一样)。
    """
    deadline = time.time() + wait
    while True:
        try:
            ok, _ = is_online()
        except Exception:
            ok = False
        if ok:
            return True
        if time.time() >= deadline:
            return False
        time.sleep(0.35)


# ---------------------------------------------------------------- 命令
def cmd_status():
    # 四项互不依赖, 并发跑: 串行在门户不可达时要等 3+3+ 秒
    r = parallel([("ip", local_ip), ("online", is_online),
                  ("host", current_portal_host), ("mac", local_mac)])
    ip = r.get("ip") or ""
    online, loc = (r.get("online") or (False, ""))
    host = r.get("host")
    print("本机 IPv4      : %s" % (ip or "(未取到)"))
    print("本机 MAC       : %s" % (r.get("mac") or "(未取到)"))
    print("外网可达       : %s" % ("是" if online else "否"))
    if loc:
        print("重定向地址     : %s" % loc)
    print("门户可达       : %s" % (host or "否 (不在校园网或门户地址变了)"))
    print("账号           : %s" % config["username"])
    print("运营商后缀     : %s" % (CARRIER_SUFFIX.get(config.get("carrier"), "") or "(无)"))
    print("认证接口       : %s%s/portal/login" % (portal_base(host or config["portal_hosts"][0]), ""))


def cmd_once(debug=False, force=False, yes=False):
    online, _ = is_online()
    if online and not force:
        log("已在线, 无事可做 (本次不发任何包, 不会断网)")
        return 0
    if online and force and not yes:
        log("拒绝执行 --force: 已在线时强制认证会先把你踢下线再重连, 期间必然断网几秒", "WARN")
        log("如果确实要重连, 请显式加 --yes: python axhu_login.py --once --force --yes", "WARN")
        return 2
    if online and force and yes:
        log("按要求强制认证: 接下来会短暂断网", "WARN")
    else:
        log("检测到未认证, 开始认证")
    ok, msg = do_login(debug)
    if ok and verify_after_login():
        log("认证成功, 外网已通")
        return 0
    log("认证未成功: %s" % msg, "ERROR")
    return 1


# ---------------------------------------------------------------- 抓包回放
def parse_curl(text):
    """解析 Chrome/Edge DevTools『复制为 cURL(bash)』文本, 返回 url/method/headers/data"""
    import shlex
    s = text.replace("\\\r\n", " ").replace("\\\n", " ")
    s = s.replace("\r", " ").replace("\n", " ")
    toks = shlex.split(s, posix=True)
    if not toks or toks[0] != "curl":
        raise ValueError("不是 curl 命令: 第一段应为 curl")
    url, method, data, headers = "", "GET", None, {}
    i = 1
    while i < len(toks):
        t = toks[i]
        if t in ("-H", "--header") and i + 1 < len(toks):
            k, _, v = toks[i + 1].partition(":")
            headers[k.strip()] = v.strip()
            i += 2
            continue
        if t in ("-X", "--request") and i + 1 < len(toks):
            method = toks[i + 1].upper()
            i += 2
            continue
        if t in ("--data", "--data-raw", "--data-binary", "-d") and i + 1 < len(toks):
            data = toks[i + 1]
            if method == "GET":
                method = "POST"
            i += 2
            continue
        if t in ("--data-urlencode",) and i + 1 < len(toks):
            kv = toks[i + 1]
            if "=" in kv:
                k, v = kv.split("=", 1)
                from urllib.parse import quote
                data = (data + "&" if data else "") + k + "=" + quote(v, safe="")
            i += 2
            continue
        if t.startswith("-"):
            i += 2 if (i + 1 < len(toks) and not toks[i + 1].startswith("-") and
                       t in ("-b", "--cookie", "-A", "--user-agent", "-e", "--referer",
                             "--compressed", "-o")) else 1
            continue
        if not url and t.startswith("http"):
            url = t
        i += 1
    for drop in ("Content-Length", "content-length", "Host", "host", ":authority",
                 "Accept-Encoding", "accept-encoding"):
        headers.pop(drop, None)
    if not url:
        raise ValueError("curl 里没找到 http(s) URL")
    return {"url": url, "method": method, "headers": headers, "data": data}


def replay(request_dict, debug=False):
    url = request_dict["url"]
    headers = dict(request_dict["headers"])
    headers.setdefault("User-Agent", "Mozilla/5.0")
    if debug:
        show = url
        if config.get("password") and config["password"] in show:
            show = show.replace(config["password"], "******")
        log("REPLAY %s %s" % (request_dict["method"], show), "DEBUG")
    try:
        if request_dict["method"] == "POST":
            r = http_post(url, (request_dict.get("data") or ""), timeout=config["timeout"],
                          headers=headers)
        else:
            r = http_get(url, headers=headers, timeout=config["timeout"])
    except HttpError as e:
        return False, "请求失败: %s" % e
    if debug:
        log("REPLAY 响应 %s: %s" % (r.status_code, r.text[:300]), "DEBUG")
    ok, msg = parse_result(r.text)
    if ok is None and r.status_code == 200 and "eportal" in r.text:
        ok, msg = False, "返回的是登录页而不是认证结果, 参数未带全"
    return ok, msg


def cmd_from_curl(path, debug=False):
    with open(path, "r", encoding="utf-8-sig") as f:
        text = f.read()
    try:
        req = parse_curl(text)
    except ValueError as e:
        log("解析失败: %s" % e, "ERROR")
        return 2
    log("已解析: %s %s | 头 %d 个 | 表单 %d 字节"
        % (req["method"], urlparse(req["url"]).path, len(req["headers"]), len(req["data"] or "")))
    if debug:
        q = parse_qs(urlparse(req["url"]).query)
        for k in ("user_account", "wlan_user_ip", "wlan_ac_ip", "wlan_ac_name",
                  "wlan_user_mac", "jsVersion", "terminal_type"):
            if k in q:
                log("  参数 %s = %s" % (k, q[k][0]), "DEBUG")
    ok, msg = replay(req, debug)
    log("回放结果: %s %s" % ("成功" if ok else "失败", msg))
    if ok and verify_after_login():
        log("外网已验证连通")
        return 0
    return 1


def cmd_capture(save=False, debug=False):
    """在真实校园网环境(未认证状态)抓重定向参数, 打印并可直接尝试登录"""
    online, loc = is_online()
    print("外网可达   : %s" % ("是(已认证, 请先下线再抓包)" if online else "否"))
    if loc:
        print("重定向地址 : %s" % loc)
    qs, src = discover_querystring()
    print("queryString: %s" % (qs or "(空, 没抓到)"))
    if qs:
        p = portal_params_from_qs(qs)
        for k, v in p.items():
            print("  %-16s = %s" % (k, v))
    if not qs:
        print("\n没抓到认证参数, 通常意味着:")
        print("  1) 设备当前已在线(先点下线/换设备再试)")
        print("  2) 连的不是 AXHU-Student 或运营商宽带, 浏览器没被劫持")
        print("  3) 门户地址变了: 浏览器打开任意 http 站看跳转地址, 改 portal_hosts")
        return 1
    if save:
        path = DEFAULT_CONFIG
        data = {}
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8-sig") as f:
                data = json.load(f)
        host = urlparse(src).hostname if src else None
        if host:
            data["portal_hosts"] = [host] + [h for h in data.get("portal_hosts", []) if h != host]
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        print("\n已把门户 %s 写回 %s" % (host, path))
    return 0


def cmd_try_carriers(debug=False, save=False, yes=False):
    """依次尝试 电信/移动/联通 三个运营商后缀, 第一个成功即停

    安全闸: 已在线时默认拒绝。因为 ePortal 后登录踢前登录, 每试一个错误后缀
    都会让你当前的正常会话掉线, 三个都试 = 连断三次。
    """
    online, _ = is_online()
    if online and not yes:
        print("当前已在线 —— 拒绝轮询运营商。")
        print("")
        print("原因: ePortal 后登录踢前登录, 每试一个错误后缀都会把你现在的会话踢掉,")
        print("      试三个就断三次。你已经在线, 说明当前后缀(%s)就是对的, 没必要再试。"
              % config.get("carrier"))
        print("")
        print("真要试请显式加 --yes: python axhu_login.py --try-carriers --yes")
        return 2
    if online and yes:
        print("已在线但你要求轮询运营商, 期间会反复断线, 现在开始...")
    order = ("telecom", "mobile", "unicom")
    label = {"telecom": "中国电信", "mobile": "中国移动", "unicom": "中国联通"}
    rows = []
    winner = None
    for c in order:
        config["carrier"] = c
        log("尝试 %s (%s@%s)" % (label[c], config["username"], c))
        ok, msg = do_login(debug)
        rows.append((label[c], c, ok, msg))
        if ok and verify_after_login():
            winner = c
            break
        if ok:
            rows[-1] = (label[c], c, False, "接口返回成功但外网未通")
    print("\n运营商尝试结果")
    print("-" * 46)
    for lab, code, ok, msg in rows:
        print("  %-6s %-10s %s  %s" % (lab, code, "成功" if ok else "失败", msg))
    print("-" * 46)
    if not winner:
        print("  三个运营商后缀都失败: 多为账号/密码错误, 或本机不在校园网")
        return 1
    config["carrier"] = winner
    print("  最终可用运营商: %s (%s)" % (label[winner], winner))
    if save:
        path = DEFAULT_CONFIG
        data = {}
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8-sig") as f:
                data = json.load(f)
        data["carrier"] = winner
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        print("  已写回 %s" % path)
    return 0


def cmd_daemon(debug=False):
    interval = max(15, int(config.get("interval", 30)))
    max_backoff = int(config.get("max_backoff", 300))
    fails = 0
    log("守护模式启动, 间隔 %ds, 账号 %s" % (interval, config["username"]))
    while True:
        try:
            online, _ = is_online()
            if online:
                if fails:
                    log("网络已恢复")
                fails = 0
                sleep_s = interval
            else:
                log("未在线, 尝试认证")
                ok, _msg = do_login(debug)
                if ok and verify_after_login():
                    log("认证成功")
                    fails = 0
                    sleep_s = interval
                else:
                    fails += 1
                    sleep_s = min(max_backoff, interval * (2 ** min(fails, 4)))
                    log("认证失败 (连续 %d 次), %ds 后重试" % (fails, sleep_s), "WARN")
            time.sleep(sleep_s)
        except KeyboardInterrupt:
            log("收到中断, 退出")
            return 0
        except Exception as e:  # 守护进程不因单次异常退出
            log("未捕获异常: %r, 10s 后继续" % (e,), "ERROR")
            time.sleep(10)


def _is_background_entry():
    """当前进程是否应该"无交互直接干"（计划任务 / 无控制台 exe）。

    两道判断，任一成立就走守护模式：
      1. 可执行文件名里带 daemon  —— axhu_daemon.exe 是专门给开机自启的
      2. stdin 不是终端           —— 无控制台窗口 / 被管道调用
    这样双击 axhu_login.exe 能进向导，而计划任务里的 axhu_daemon.exe 不会
    卡在一个没人按回车的菜单上。
    """
    try:
        exe = os.path.basename(sys.executable or "").lower()
    except Exception:
        exe = ""
    if "daemon" in exe:
        return True
    try:
        if sys.stdin is None or not sys.stdin.isatty():
            return True
    except Exception:
        return True
    return False


def main():
    ap = argparse.ArgumentParser(description="AXHU 校园网自动认证 (锐捷 ePortal)")
    ap.add_argument("--config", default=DEFAULT_CONFIG, help="配置文件路径")
    ap.add_argument("--once", action="store_true", help="只认证一次")
    ap.add_argument("--status", action="store_true", help="打印网络与门户状态")
    ap.add_argument("--daemon", action="store_true", help="常驻守护 (无参数时的默认行为)")
    ap.add_argument("--menu", action="store_true", help="打开交互菜单 (双击 exe 的默认行为)")
    ap.add_argument("--setup", action="store_true", help="强制重跑首次配置向导")
    ap.add_argument("--force", action="store_true",
                    help="已在线也强制再认证一次 (会短暂断网, 需再加 --yes 才真正执行)")
    ap.add_argument("--yes", action="store_true",
                    help="对 --force / 在线时 --try-carriers 的断网风险确认放行")
    ap.add_argument("--try-carriers", action="store_true",
                    help="依次试 电信/移动/联通 三个后缀, 命中即停")
    ap.add_argument("--save", action="store_true", help="配合 --try-carriers/--capture, 写回 config.json")
    ap.add_argument("--from-curl", metavar="FILE", help="回放浏览器『复制为 cURL』得到的登录请求")
    ap.add_argument("--capture", action="store_true", help="抓当前重定向里的认证参数并打印")
    ap.add_argument("--debug", action="store_true", help="输出请求细节")
    ap.add_argument("--user", help="覆盖账号")
    ap.add_argument("--password", help="覆盖密码")
    ap.add_argument("--carrier", choices=list(CARRIER_SUFFIX), help="运营商")
    args = ap.parse_args()

    load_config(args.config)
    if args.user:
        config["username"] = args.user
    if args.password:
        config["password"] = args.password
    if args.carrier:
        config["carrier"] = args.carrier

    if args.status:
        cmd_status()
        return 0
    if args.capture:
        return cmd_capture(args.save, args.debug)
    if args.from_curl:
        return cmd_from_curl(args.from_curl, args.debug)
    if args.try_carriers:
        return cmd_try_carriers(args.debug, args.save, args.yes)
    if args.once:
        return cmd_once(args.debug, args.force, args.yes)

    # ---- 交互入口 ----
    # --setup / --menu 是显式要求，无条件进 UI（管道自动化、远程 shell 也要能测）。
    # 无参数时才有二义性：双击(有终端)进菜单，后台/计划任务(无终端)进守护。
    if args.setup or args.menu:
        import interactive
        return interactive.run(sys.modules[__name__], force_setup=args.setup)
    if args.daemon:
        return cmd_daemon(args.debug)
    if len(sys.argv) == 1 and not _is_background_entry():
        import interactive
        return interactive.run(sys.modules[__name__])

    return cmd_daemon(args.debug)



if __name__ == "__main__":
    sys.exit(main())
