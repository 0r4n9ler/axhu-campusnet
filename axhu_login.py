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

依赖: requests  (pip install requests)
仅供个人在自己账号上减少重复登录操作使用, 请遵守学校网络管理规定。
"""

import argparse
import json
import os
import random
import re
import socket
import subprocess
import sys
import time
from datetime import datetime
from urllib.parse import urlencode, urlparse, parse_qs, unquote

try:
    import requests
except ImportError:
    sys.stderr.write("缺少依赖 requests, 请先执行: pip install requests\n")
    sys.exit(2)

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
def local_ip():
    """取本机在校园网出口上的 IPv4 (不实际发包)"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect((config["portal_hosts"][0], config.get("portal_port", 801)))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return ""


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


def local_mac():
    """取本机 MAC。
    优先取 WLAN 网卡(真实抓包里 wlan_user_mac 就是 WLAN 网卡的 MAC),
    多网卡机器上 uuid.getnode() 取到的不一定是无线网卡, 所以不能只靠它。
    """
    # 1) netsh wlan show interfaces -> 物理地址
    try:
        r = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                           capture_output=True, timeout=6)
        txt = _smart_decode(r.stdout or b"")
        m = re.search(r"物理地址\s*[:：]\s*([0-9a-fA-F:-]{11,})", txt)
        if m:
            mac = normalize_mac(m.group(1))
            if mac:
                return mac
    except Exception:
        pass
    # 2) wmic 兜底
    try:
        r = subprocess.run(["wmic", "nic", "where", "NetEnabled=true",
                            "get", "MACAddress,NetConnectionID", "/format:csv"],
                           capture_output=True, timeout=8)
        txt = _smart_decode(r.stdout or b"")
        for line in txt.splitlines():
            if "WLAN" in line.upper() or "Wi-Fi" in line:
                m = re.search(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", line)
                if m:
                    mac = normalize_mac(m.group(0))
                    if mac:
                        return mac
    except Exception:
        pass
    # 3) 最后兜底
    try:
        import uuid
        return normalize_mac("%012x" % uuid.getnode())
    except Exception:
        return ""


def is_online():
    """204 探测 + HTTPS 兜底, 任一通过即视为在线"""
    try:
        r = requests.get(config["probe_url"], timeout=config["timeout"],
                         allow_redirects=False, headers={"User-Agent": "Mozilla/5.0"})
        if r.status_code == config.get("probe_expect_status", 204):
            return True, ""
        # 302 到认证页 / 返回 WISP XML 都说明被劫持
        if r.status_code in (301, 302, 303, 307, 308):
            return False, r.headers.get("Location", "")
        if r.status_code == 200 and "generate_204" in r.url:
            body = r.text[:400]
            m = re.search(r"(http://[^\s\"'<>]+)", body)
            return False, m.group(1) if m else ""
    except requests.RequestException:
        pass
    try:
        r = requests.get(config["fallback_probe"], timeout=config["timeout"],
                         headers={"User-Agent": "Mozilla/5.0"})
        return (r.status_code == 200), ""
    except requests.RequestException:
        return False, ""


def portal_reachable(host=None):
    """门户主机能否连上, 判断是否真的在校园网里"""
    base = portal_base(host)
    try:
        r = requests.get(base + "/", timeout=config["timeout"], allow_redirects=False,
                         headers={"User-Agent": "Mozilla/5.0"})
        return r.status_code < 500
    except requests.RequestException:
        return False


def current_portal_host():
    for h in config["portal_hosts"]:
        if portal_reachable(h):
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
    """主动访问 http 探测点, 读 302 Location 拿认证参数"""
    probes = []
    for p in (config.get("probe_url"), config.get("fallback_probe"),
              "http://connect.rom.miui.com/generate_204", "http://www.baidu.com/"):
        if p and p not in probes:
            probes.append(p)
    for probe in probes:
        try:
            r = requests.get(probe, timeout=config["timeout"], allow_redirects=False,
                             headers={"User-Agent": "Mozilla/5.0"})
        except requests.RequestException:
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
        r = requests.get(url, timeout=config["timeout"],
                         headers={"User-Agent": UA,
                                  "Referer": "http://%s/" % config.get("hijack_host", host)},
                         allow_redirects=False)
    except requests.RequestException as e:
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
    try:
        s = requests.Session()
        s.headers.update({
            "User-Agent": UA,
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "Referer": "http://%s/" % config.get("hijack_host", host),
        })
        s.get(portal_base(host) + "/?c=Portal&a=index", timeout=config["timeout"])
        r = s.post(url, data=data, timeout=config["timeout"])
    except requests.RequestException as e:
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
    time.sleep(wait)
    ok, _ = is_online()
    return ok


# ---------------------------------------------------------------- 命令
def cmd_status():
    ip = local_ip()
    online, loc = is_online()
    host = current_portal_host()
    print("本机 IPv4      : %s" % (ip or "(未取到)"))
    print("本机 MAC       : %s" % (local_mac() or "(未取到)"))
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
            r = requests.post(url, data=(request_dict.get("data") or ""),
                              headers=headers, timeout=config["timeout"], allow_redirects=False)
        else:
            r = requests.get(url, headers=headers, timeout=config["timeout"],
                             allow_redirects=False)
    except requests.RequestException as e:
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
