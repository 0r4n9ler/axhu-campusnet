# -*- coding: utf-8 -*-
"""AXHU 校园网助手 · 交互前端（学生端）

把"人机界面"从 axhu_login.py 里独立出来，只做三件事：

  1. 首次运行向导 —— 只问 3 个问题（账号 / 密码 / 运营商），
                    其余 7 个环境参数全部自动探测，不需要用户懂什么叫 AC。
  2. 主菜单       —— 立即连接 / 切换账号 / 改运营商 / 诊断 / 开机自启 / 重新探测。
  3. 多账号档案   —— profiles.json，随时切号，密码可以选不保存。

协议核心（build_login_url / do_login / discover_querystring 等）全在
axhu_login.py 里，本模块一行都不碰。所以：
    tests/mock_eportal_test.py      14 条协议断言
    capture/test_capture.py         49 条离线断言
    tests/verify_against_capture.py 29 条真实报文对齐
全部不受影响。

依赖：仅标准库（msvcrt / ctypes 为 Windows 专用，其余跨平台可降级）。
"""

from __future__ import annotations

import base64
import json
import os
import sys
from datetime import datetime

# ---------------------------------------------------------------- 颜色 / 终端
_COLOR = False


def _enable_vt():
    """Windows 10+ 打开 VT 转义序列；失败就退化成无色，不影响功能。"""
    global _COLOR
    if os.name != "nt":
        _COLOR = sys.stdout.isatty()
        return
    try:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)          # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not k.GetConsoleMode(h, ctypes.byref(mode)):
            return
        if k.SetConsoleMode(h, mode.value | 0x0004):   # ENABLE_VIRTUAL_TERMINAL_PROCESSING
            _COLOR = True
    except Exception:
        _COLOR = False


def c(code, s):
    return "\033[%sm%s\033[0m" % (code, s) if _COLOR else s


def bold(s):
    return c("1", s)


def dim(s):
    return c("2", s)


def green(s):
    return c("32", s)


def red(s):
    return c("31", s)


def yellow(s):
    return c("33", s)


def cyan(s):
    return c("36", s)


WIDTH = 74


def hr(ch="-"):
    print(dim(ch * WIDTH))


def banner():
    print("")
    print(bold("  AXHU 校园网助手") + dim("  ·  安徽新华学院 · 锐捷 ePortal"))
    hr("=")


def step(i, total, text):
    print("")
    print(cyan("[%d/%d] " % (i, total)) + bold(text))
    hr()


def say(msg=""):
    print(msg)


def ok(msg):
    print("  " + green("✓ ") + msg)


def warn(msg):
    print("  " + yellow("! ") + msg)


def err(msg):
    print("  " + red("× ") + msg)


# ---------------------------------------------------------------- 输入原语
# stdin 被关掉 / 被管道耗尽后，input() 会立刻抛 EOFError。如果此时还按"用默认值
# 重试"，菜单会无限自转（曾经就这么卡死过）。所以第一次碰到 EOF 就记下来，
# 之后所有输入函数立刻返回默认值，菜单看到标志直接退出。
_EOF_HIT = [False]


def reset_eof():
    _EOF_HIT[0] = False


def _hit_eof():
    _EOF_HIT[0] = True


def ask(prompt, default="", allow_empty=False):
    """普通文本输入。Ctrl+C 向上抛，由 run() 统一兜。"""
    if _EOF_HIT[0]:
        return default
    if default:
        prompt = "%s[%s]: " % (prompt, default)
    else:
        prompt = "%s: " % prompt
    while True:
        try:
            s = input(prompt)
        except EOFError:
            _hit_eof()
            return default
        s = s.strip()
        if not s and default:
            return default
        if s:
            return s
        if allow_empty:
            return ""
        warn("不能为空，请重新输入")


def ask_int(prompt, lo, hi, default=None):
    if _EOF_HIT[0]:
        return default if default is not None else lo
    while True:
        s = ask(prompt, str(default) if default is not None else "",
                 allow_empty=(default is not None))
        if _EOF_HIT[0]:
            return default if default is not None else lo
        if s == "" and default is not None:
            return default
        try:
            n = int(s)
        except ValueError:
            warn("请输入 %d-%d 之间的数字" % (lo, hi))
            continue
        if lo <= n <= hi:
            return n
        warn("请输入 %d-%d 之间的数字" % (lo, hi))


def ask_yes(prompt, default=True):
    if _EOF_HIT[0]:
        return default
    tail = "[Y/n]" if default else "[y/N]"
    while True:
        s = ask("%s %s" % (prompt, tail), allow_empty=True)
        if _EOF_HIT[0]:
            return default
        if s == "":
            return default
        s = s.lower()
        if s in ("y", "yes", "是", "1"):
            return True
        if s in ("n", "no", "否", "0"):
            return False
        warn("请回答 y 或 n")


def prompt_password(prompt="  密码: "):
    """星号回显的密码输入。

    Windows 用 msvcrt 逐键读（可控回显）；其它平台退回 getpass。
    非终端（stdin 被重定向 / 无控制台）时直接走普通输入，否则 getwch 会
    一直等键盘，管道自动化就卡死了。
    """
    tty = True
    try:
        tty = bool(sys.stdin and sys.stdin.isatty())
    except Exception:
        tty = False

    if os.name != "nt" or not tty:
        if tty:
            import getpass
            try:
                return getpass.getpass(prompt)
            except Exception:
                pass
        return ask(prompt.rstrip(": "))

    import msvcrt
    sys.stdout.write(prompt)
    sys.stdout.flush()
    buf = []
    while True:
        ch = msvcrt.getwch()
        if ch in ("\r", "\n"):
            sys.stdout.write("\n")
            sys.stdout.flush()
            return "".join(buf)
        if ch == "\x03":
            raise KeyboardInterrupt
        if ch == "\x08":                 # 退格
            if buf:
                buf.pop()
                sys.stdout.write("\b \b")
                sys.stdout.flush()
            continue
        if ch in ("\x00", "\xe0"):       # 方向键等双字节键
            msvcrt.getwch()
            continue
        if ch == "\x1b":
            continue
        buf.append(ch)
        sys.stdout.write("*")
        sys.stdout.flush()


# ---------------------------------------------------------------- 运营商
# (键, 内部码, 显示名, 说明)
CARRIERS = [
    ("1", "mobile",  "中国移动", "手机号@mobile"),
    ("2", "telecom", "中国电信", "手机号@telecom"),
    ("3", "unicom",  "中国联通", "手机号@unicom"),
    ("4", "none",    "不确定 / 直连", "不加运营商后缀"),
]

CARRIER_LABEL = {code: name for _, code, name, _ in CARRIERS}
CARRIER_LABEL[""] = "(未设置)"


def pick_carrier(current="telecom"):
    print("  你的校园网套餐运营商：")
    for key, code, name, note in CARRIERS:
        mark = green(" ← 当前") if code == current else ""
        print("    %s) %-12s %s%s" % (key, name, dim(note), mark))
    print("")
    print(dim("  说明：账号本身是手机号，登录时由程序自动拼成 手机号@运营商。"))
    print(dim("        填错了会提示『密码错误』，所以不确定就选 4，程序会自动试。"))
    print("")
    codes = [k for k, _, _, _ in CARRIERS]
    idx = ask_int("  请选择", 1, len(CARRIERS), default=codes.index(
        next((k for k, cc, _, _ in CARRIERS if cc == current), "2")) + 1)
    return CARRIERS[idx - 1][1]


# ---------------------------------------------------------------- 环境探测
def _blank_env():
    return {
        "online": None, "redirect": "", "ip": "", "mac": "",
        "ac_ip": "", "ac_name": "", "vlan": "",
        "portal_host": "", "portal_ok": False, "wifi": "", "ssid": "", "proxy": False,
    }


def _wifi_info(mod):
    """读当前 Wi-Fi 连接状态和 SSID。抽出来是为了测试能打桩，不去调 netsh。"""
    info = {"wifi": "", "ssid": ""}
    try:
        import re
        import subprocess
        r = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                           capture_output=True, timeout=4)
        txt = mod._smart_decode(r.stdout or b"")
        low = txt.lower()
        if "断开" in txt or "disconnected" in low:
            info["wifi"] = "未连接"
        elif "已连接" in txt or "connected" in low:
            info["wifi"] = "已连接"
        m = re.search(r"^\s*SSID\s*[:：]\s*(\S.*)$", txt, re.M)
        if m:
            info["ssid"] = m.group(1).strip()
    except Exception:
        pass
    return info["wifi"], info["ssid"]


def _read_wlan(mod):
    """无线状态 + SSID + 网卡 MAC。

    mod 提供 wlan_info() 时走它 —— 一次 netsh 同时拿到 SSID 和物理地址,
    比"读 SSID 一次 + 读 MAC 再一次"省掉一次进程启动(约 350ms)。
    测试里 _wifi_info 被打了桩, 走下面这条老路。
    """
    fn = getattr(mod, "wlan_info", None)
    if callable(fn):
        try:
            return dict(fn())
        except Exception:
            pass
    wifi, ssid = _wifi_info(mod)
    return {"connected": wifi, "ssid": ssid, "mac": ""}


def probe_env(mod, fresh=False):
    """一次性取全部环境参数。全部自动, 不需要用户输入任何东西。

    这四件事互相独立, 串行约 1.2 秒, 并发只等最慢的那件(约 0.55 秒) ——
    双击后到菜单出现的时间, 大头就在这一段:

      无线状态 / SSID / MAC   netsh wlan show interfaces  (~550ms)
      是否已认证               204 探测                     (~90ms)
      哪个门户活着             并发试候选门户                (~40ms)
      本机出口 IP              UDP connect, 不发包            (~0.4ms)

    AC 参数(ac_ip / ac_name / vlan)只在"在校园网但没认证"时能从 302 跳转里
    拿到; 已在线时 AC 不下发 302, 抓也抓不到, 直接沿用配置里的实测值,
    顺便省掉 350ms 的无用探测。
    """
    import threading

    env = _blank_env()
    out = {}
    lock = threading.Lock()

    def work(key, fn):
        try:
            v = fn()
        except Exception:
            v = None
        with lock:
            out[key] = v

    def _wlan_job():
        if fresh and callable(getattr(mod, "wlan_info", None)):
            info = mod.wlan_info(force=True)
        else:
            info = _read_wlan(mod)
        if not info.get("mac"):
            try:
                info["mac"] = mod.local_mac()
            except Exception:
                pass
        return info

    def _portal_job():
        # 体检只想知道"能不能通", 1.2 秒足够(校内门户是局域网, 答不上来就是不可达)。
        # 真要认证时 try_connect 会用完整超时再探一次。
        try:
            return mod.current_portal_host(timeout=0.8)
        except TypeError:
            return mod.current_portal_host()

    def _proxy_job():
        fn = getattr(mod, "proxy_running", None)
        try:
            return bool(fn()) if callable(fn) else False
        except Exception:
            return False

    _ip_fn = (lambda: mod.local_ip(force=True)) if fresh else mod.local_ip
    tasks = [("wlan", _wlan_job), ("online", mod.is_online), ("ip", _ip_fn),
             ("portal", _portal_job), ("proxy", _proxy_job)]
    threads = [threading.Thread(target=work, args=(k, f), daemon=True) for k, f in tasks]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    wlan = out.get("wlan") or {}
    env["wifi"] = wlan.get("connected", "") or ""
    env["ssid"] = wlan.get("ssid", "") or ""
    env["mac"] = wlan.get("mac", "") or ""
    env["ip"] = out.get("ip") or ""

    online = out.get("online")
    if isinstance(online, tuple) and len(online) == 2:
        env["online"], env["redirect"] = online[0], online[1]
    else:
        env["online"] = None

    host = out.get("portal")
    if host:
        env["portal_host"] = host
        env["portal_ok"] = True
    env["proxy"] = bool(out.get("proxy"))

    # 只有"在校园网里 + 还没认证"才有 302 可抓
    if env["online"] is False and env["portal_ok"]:
        try:
            qs, _loc = mod.discover_querystring()
            if qs:
                p = mod.portal_params_from_qs(qs)
                env["ip"] = env["ip"] or p.get("wlan_user_ip", "")
                env["mac"] = env["mac"] or p.get("wlan_user_mac", "")
                env["ac_ip"] = p.get("wlan_ac_ip", "") or ""
                env["ac_name"] = p.get("wlan_ac_name", "") or ""
                env["vlan"] = p.get("vlan", "") or ""
        except Exception:
            pass

    if not env["ac_ip"]:
        env["ac_ip"] = mod.config.get("wlan_ac_ip", "")
    if not env["ac_name"]:
        env["ac_name"] = mod.config.get("wlan_ac_name", "")

    # 重定向地址里带门户主机（换校区时门户 IP 可能变）
    if not env["portal_host"] and env["redirect"]:
        try:
            from urllib.parse import urlparse
            env["portal_host"] = urlparse(env["redirect"]).hostname or ""
            env["portal_ok"] = bool(env["portal_host"])
        except Exception:
            pass
    return env


def show_env(env, cfg=None):
    """把探测结果摊开给用户看。每一项都标了来源，方便自己判断。"""
    cfg = cfg or {}

    def line(label, val, note=""):
        print("  %-14s %s%s" % (label, val, dim("  " + note) if note else ""))

    ssid = env.get("ssid") or ""
    wifi_txt = env.get("wifi") or "未知"
    if ssid:
        wifi_txt = "%s (%s)" % (wifi_txt, ssid)
    line("Wi-Fi", wifi_txt, "← 必须是校园网 SSID")

    line("本机 IPv4", env.get("ip") or dim("未取到"), "← wlan_user_ip")

    mac = env.get("mac") or ""
    if mac and len(mac) == 12:
        mac_show = ":".join(mac[i:i + 2] for i in range(0, 12, 2))
    else:
        mac_show = mac or dim("未取到")
    line("无线网卡 MAC", mac_show, "← wlan_user_mac")

    if env.get("portal_ok"):
        line("认证门户", "%s  可达" % env.get("portal_host"), "← 自动发现")
    else:
        line("认证门户", red("不可达"), "← 可能不在校园网内")

    if env.get("proxy") and not env.get("portal_ok"):
        print("")
        print(yellow("  ! 检测到代理/VPN 正在运行（TUN 虚拟网卡）。"))
        print(dim("    它会把去校园门户 10.2.255.x 的流量也一起吞掉，所以门户显示不可达。"))
        print(dim("    认证前先关掉梯子；或者在你的代理规则里把 10.2.255.0/24 设成直连。"))

    ac = ""
    if env.get("ac_ip"):
        ac = env["ac_ip"]
        if env.get("ac_name"):
            ac += " / " + env["ac_name"]
    line("认证 AC", ac or dim("沿用上次实测值"), "← wlan_ac_ip / wlan_ac_name")

    if env.get("vlan"):
        line("VLAN", env["vlan"], "← 自动抓取")

    if env.get("online") is True:
        line("当前状态", green("已认证 · 外网已通"))
    elif env.get("online") is False:
        line("当前状态", yellow("未认证 · 需要登录"))
    else:
        line("当前状态", yellow("探测超时"))


def apply_env(mod, env):
    """把探测到的环境写回配置。只写非空值，不覆盖已有的实测值。"""
    cfg = mod.config
    if env.get("ac_ip"):
        cfg["wlan_ac_ip"] = env["ac_ip"]
    if env.get("ac_name"):
        cfg["wlan_ac_name"] = env["ac_name"]
    if env.get("portal_host"):
        hosts = list(cfg.get("portal_hosts") or [])
        if env["portal_host"] not in hosts:
            hosts.insert(0, env["portal_host"])
        cfg["portal_hosts"] = hosts
    return cfg


# ---------------------------------------------------------------- 账号档案
# 说明：base64 只是避免密码在记事本里一眼看全，不是加密。本地文件，谁拿到
# 电脑谁都能读。要真安全就别勾"保存密码"。
_XOR_KEY = b"axhu-campusnet-v1"


def _mask(pwd):
    if not pwd:
        return ""
    raw = pwd.encode("utf-8")
    out = bytes(b ^ _XOR_KEY[i % len(_XOR_KEY)] for i, b in enumerate(raw))
    return "b64:" + base64.b64encode(out).decode("ascii")


def _unmask(s):
    if not s:
        return ""
    if not s.startswith("b64:"):
        return s
    try:
        raw = base64.b64decode(s[4:])
        return bytes(b ^ _XOR_KEY[i % len(_XOR_KEY)] for i, b in enumerate(raw)).decode("utf-8")
    except Exception:
        return ""


def profiles_path(mod):
    """账号档案跟 config.json 放同一目录。

    这样用 --config 指向临时文件做测试时，档案也落在临时目录，
    不会把假账号写进主目录的 profiles.json。BASE_DIR 只用于从默认
    路径启动的常规情况（exe 同目录）。
    """
    try:
        cur = getattr(mod, "ACTIVE_CONFIG", None)
        cfg_path = cur[0] if cur else getattr(mod, "DEFAULT_CONFIG", "")
        if cfg_path:
            return os.path.join(os.path.dirname(os.path.abspath(cfg_path)), "profiles.json")
    except Exception:
        pass
    return os.path.join(mod.BASE_DIR, "profiles.json")


def load_profiles(mod):
    p = profiles_path(mod)
    if not os.path.exists(p):
        return {"version": 1, "active": "", "profiles": []}
    try:
        with open(p, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError
        data.setdefault("version", 1)
        data.setdefault("active", "")
        data.setdefault("profiles", [])
        return data
    except (OSError, ValueError, json.JSONDecodeError):
        return {"version": 1, "active": "", "profiles": []}


def save_profiles(mod, data):
    p = profiles_path(mod)
    try:
        with open(p, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return True
    except OSError as e:
        err("账号档案写入失败: %s" % e)
        return False


def upsert_profile(mod, data, username, password, carrier, save_pwd=True,
                  ok_result=None, label=""):
    """新增或更新一条账号档案，并设为当前。返回 (data, index)。"""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    rec = None
    for r in data["profiles"]:
        if r.get("username") == username and r.get("carrier") == carrier:
            rec = r
            break
    if rec is None:
        rec = {"username": username, "carrier": carrier}
        data["profiles"].append(rec)
    rec["save_password"] = bool(save_pwd)
    rec["password"] = _mask(password) if save_pwd else ""
    if label:
        rec["label"] = label
    if ok_result is True:
        rec["last_ok_at"] = now
        rec["last_error"] = ""
    elif ok_result is False:
        rec["last_fail_at"] = now
    data["active"] = username
    save_profiles(mod, data)
    return data, data["profiles"].index(rec)


def apply_profile(mod, rec):
    """把档案里的账号密码写进运行配置。"""
    mod.config["username"] = rec.get("username", "")
    mod.config["password"] = _unmask(rec.get("password", ""))
    mod.config["carrier"] = rec.get("carrier", "telecom")
    return mod.config


def find_active(data):
    act = data.get("active") or ""
    for r in data["profiles"]:
        if r.get("username") == act:
            return r
    return None


# ---------------------------------------------------------------- 认证 + 分诊
def _mask_account(mod):
    u = mod.config.get("username", "")
    if "@" in u:
        return u
    suf = mod.CARRIER_SUFFIX.get(mod.config.get("carrier", "none"), "")
    return "%s%s" % (u, ("@" + suf) if suf else "")


def try_connect(mod, quiet=False):
    """认证一次并验证外网。返回 (state, msg)。

    state: ok / already / bad_pass / bad_account / bad_carrier / no_portal / fail
    """
    try:
        online, _ = mod.is_online()
    except Exception:
        online = False

    if online:
        if not quiet:
            ok("当前已在线，无需重复认证（本次没有发出任何认证包，不会断网）")
        return "already", "已在线"

    if not mod.current_portal_host():
        if not quiet:
            err("找不到校园网认证门户")
            warn("八成是没连校园网 WiFi，或者不在学校网络里。")
            warn("先连上校园网 WiFi（手机连上也行，电脑开热点不算），再回来选 1。")
        return "no_portal", "门户不可达"

    if not quiet:
        print("  正在提交认证 ...")
        print(dim("  账号 %s" % _mask_account(mod)))
    okk, msg = mod.do_login(False)
    if okk:
        if mod.verify_after_login(3):
            if not quiet:
                ok("认证成功，外网已通")
            return "ok", msg
        if not quiet:
            warn("接口返回成功，但外网还没通（多半是刚认证完，等几秒）")
        return "fail", "接口成功但外网未通"

    m = msg or ""
    low = m.lower()
    if "在线" in m:
        return "already", m
    if ("密码" in m) or ("passwd" in low) or ("password" in low):
        return "bad_pass", m
    if ("账号" in m) or ("用户" in m) or ("account" in low) or ("user" in low):
        return "bad_account", m
    if ("运营商" in m) or ("后缀" in m) or ("domain" in low):
        return "bad_carrier", m

    # 门户回了非 JSON / 空，常见于 AC 拒绝或地址变了
    if not msg:
        return "no_portal", "门户无响应"
    return "fail", m


def scan_carrier(mod):
    """未认证状态下依次试 4 种运营商后缀。已在线时拒绝（会踢自己下线）。"""
    online, _ = mod.is_online()
    if online:
        warn("当前已在线 —— 跳过运营商扫描。")
        warn("原因：ePortal 后登录会踢前登录，每试错一个后缀都会让现在的会话掉线。")
        warn("你需要改运营商时，先断开再重连校园网 WiFi，然后点 4。")
        return None, "已在线，拒绝扫描"

    order = [("telecom", "中国电信"), ("mobile", "中国移动"),
             ("unicom", "中国联通"), ("none", "直连")]
    old = mod.config.get("carrier")
    print("  依次尝试（每个约 2-5 秒）：")
    for code, lab in order:
        mod.config["carrier"] = code
        print("    %-10s %s" % (lab, dim(_mask_account(mod))), end=" ... ")
        sys.stdout.flush()
        try:
            okk, msg = mod.do_login(False)
        except Exception as e:
            okk, msg = False, repr(e)
        if okk and mod.verify_after_login(2):
            print(green("成功"))
            return code, msg
        print(red("失败") + dim("  " + (msg or "无响应")))
    # 全败：把原后缀还回去，别留个错的在配置里
    if old:
        mod.config["carrier"] = old
    return None, "全部失败"


def diagnose_result(mod, state, msg, env=None):
    """把状态码翻译成学生看得懂的下一步动作。"""
    print("")
    if state == "ok":
        ok("已连上校园网")
        print(dim("  以后双击 axhu_login.exe 会直接进菜单，点 1 就自动连。"))
        return True
    if state == "already":
        ok("本来就在线，不用管")
        return True
    if state == "bad_pass":
        err("账号或密码不对（门户原话：%s）" % msg)
        print("  可做：")
        print("    · 回菜单选 3 重新填账号密码")
        print("    · 确认密码没有多余空格，学号别写成考号")
        print("    · 确认这个账号在自助服务里没被停机/欠费")
        return False
    if state == "bad_account":
        err("门户不认这个账号（%s）" % msg)
        print("    · 校园网账号一般是手机号，11 位")
        print("    · 首登账号可能就是手机号，初始密码问辅导员或营业厅")
        return False
    if state == "no_portal":
        err("连不上认证门户")
        print("    · 确认 WiFi 连着校园网，不是手机热点 / 家庭宽带")
        print("    · 换过宿舍或教学楼的话，回菜单选 7 重新探测环境")
        print("    · 门户 IP 变了就看 docs 里的 --capture 用法")
        return False
    if state == "bad_carrier":
        err("运营商不对（%s）" % msg)
        print("    · 回菜单选 4，改成正确的，或选 4=不确定 让程序自动试")
        return False
    err("认证没成功：%s" % (msg or "无返回"))
    print("    · 回菜单选 5 看诊断信息")
    print("    · 还不行就用 axhu_login.exe --once --debug 看请求细节")
    return False


# ---------------------------------------------------------------- 首次向导
# 账号允许的字符：ASCII 字母数字 + 少量分隔符。
# 注意不能用 str.isalnum() —— 它对中文也返回 True，会把默认占位符
# "你的身份证号或账号" 判定成合法账号。
_ACCOUNT_CHARS = set("abcdefghijklmnopqrstuvwxyz"
                     "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                     "0123456789_-.")


def _looks_like_account(s):
    s = (s or "").split("@")[0].strip()
    if len(s) < 6 or len(s) > 24:
        return False
    return all(ch in _ACCOUNT_CHARS for ch in s)


def first_run(mod):
    """首次运行向导：3 个问题 + 全自动环境探测。返回 True 表示配置可用。"""
    cfg = mod.config
    banner()
    print(bold("  第一次使用，只要回答 3 个问题。"))
    print(dim("  其余的参数（IP、MAC、认证服务器、AC 名称）程序自己抓，不用你填。"))
    hr()

    # ---- 1/4 环境
    step(1, 4, "环境体检（全自动，不用输入）")
    env = probe_env(mod)
    show_env(env, cfg)

    need_wifi_warn = False
    if env.get("online") is True:
        print("")
        ok("你现在就已经在校园网里了（已认证）")
        print(dim("  仍然建议把账号存下来，这样断线或重启后能自动重连。"))
    elif not env.get("portal_ok"):
        need_wifi_warn = True
        print("")
        warn("没探测到校园网认证门户。")
        print("  常见原因：")
        print("    · 还没连校园网 WiFi（要连学校那个 SSID，不是手机热点）")
        print("    · 连上了但 DHCP 还没拿到地址，等 5 秒重试")
        print("    · 不在学校（家里 / 校外），那就先存账号，回学校再连")
        print("")
        if not ask_yes("  要不要先保存账号密码，回学校再点『立即连接』？", default=True):
            warn("已取消，没有写入任何配置。")
            return False

    # ---- 2/4 账号
    step(2, 4, "校园网账号")
    cur = cfg.get("username", "")
    if not _looks_like_account(cur):
        cur = ""
    print(dim("  一般是手机号（11 位）。首次开通的初始密码问辅导员 / 营业厅。"))
    print("")
    while True:
        user = ask("  账号", cur)
        if _EOF_HIT[0]:
            err("输入已中断，本次没有写入任何配置")
            return False
        if "@" in user:                      # 用户自己带了 @telecom
            base, _, suf = user.partition("@")
            user = base
            for _, code, _, _ in CARRIERS:
                if code == suf.strip().lower():
                    cfg["carrier"] = code
            break
        if _looks_like_account(user):
            break
        warn("格式看着不对（6-20 位字母或数字），要重新输入吗？")
        if not ask_yes("  重新输入", default=True):
            break

    # ---- 3/4 密码
    step(3, 4, "校园网密码")
    print(dim("  输入时显示 * 号，不会明文出现在屏幕上。"))
    print("")
    pwd = ""
    for _ in range(3):
        p1 = prompt_password("  密码: ")
        if not p1:
            warn("密码不能为空")
            continue
        if ask_yes("  再输一遍确认", default=True):
            p2 = prompt_password("  再输一遍: ")
            if p1 != p2:
                warn("两次不一致，重来")
                continue
        pwd = p1
        break
    if not pwd:
        pwd = ask("  密码（可见输入）", allow_empty=True)
        if not pwd:
            err("没有密码就没法认证，向导中止")
            return False

    # ---- 4/4 运营商
    step(4, 4, "运营商")
    carrier = pick_carrier(cfg.get("carrier", "telecom"))

    # ---- 预览
    print("")
    hr()
    print(bold("  将要保存的配置"))
    print("    账号      : %s" % user)
    print("    密码      : %s" % (("*" * min(len(pwd), 12))))
    print("    运营商    : %s" % CARRIER_LABEL.get(carrier, carrier))
    print("    登录账号串: %s" % (user + ("@" + mod.CARRIER_SUFFIX.get(carrier, "") if mod.CARRIER_SUFFIX.get(carrier) else "")))
    if env.get("ac_ip"):
        print("    AC 地址   : %s / %s" % (env["ac_ip"], env.get("ac_name", "")))
    hr()

    # 写盘
    cfg["username"] = user
    cfg["password"] = pwd
    cfg["carrier"] = carrier
    apply_env(mod, env)
    try:
        mod.save_config()
        ok("已写入 config.json")
    except Exception as e:
        err("写 config.json 失败: %s" % e)
        return False

    # 档案
    data = load_profiles(mod)
    upsert_profile(mod, data, user, pwd, carrier, save_pwd=True)

    # ---- 实测
    if need_wifi_warn or env.get("online") is None:
        print("")
        warn("当前不在校园网，跳过实测。回学校后双击 exe，点 1 即可。")
        return True

    print("")
    hr()
    print(cyan("—— ") + bold("立刻试一次") + cyan(" ——"))
    hr()
    state, msg = try_connect(mod)
    if state in ("ok", "already"):
        upsert_profile(mod, data, user, pwd, carrier, save_pwd=True, ok_result=True)
        print("")
        ok("配置完成。以后双击 exe → 点 1，或者装开机自启就不用管了。")
        print("")
        if ask_yes("  现在装开机自启（登录后自动连，不弹窗）？", default=True):
            install_startup(mod)
        return True

    upsert_profile(mod, data, user, pwd, carrier, save_pwd=True, ok_result=False)
    diagnose_result(mod, state, msg, env)

    if state in ("bad_carrier", "fail", "bad_pass") and env.get("online") is not True:
        print("")
        if ask_yes("  要不要自动把 移动/电信/联通/直连 都试一遍？（约 10 秒）", default=False):
            winner, wmsg = scan_carrier(mod)
            if winner:
                cfg["carrier"] = winner
                mod.save_config()
                upsert_profile(mod, data, user, pwd, winner, save_pwd=True, ok_result=True)
                ok("找到能用的运营商：%s，已保存" % CARRIER_LABEL.get(winner, winner))
                return True
            err("四种都失败，基本可以确定是账号或密码问题")
    print("")
    print(dim("  配置已保存，改好后回菜单点 1 重试。"))
    return True


# ---------------------------------------------------------------- 开机自启
def install_startup(mod):
    """调同目录的 install_startup.ps1 注册/卸载计划任务。"""
    ps1 = os.path.join(mod.BASE_DIR, "install_startup.ps1")
    if not os.path.exists(ps1):
        warn("找不到 install_startup.ps1")
        warn("可以手动把 axhu_daemon.exe 的快捷方式放进 %%APPDATA%%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup")
        return False
    print(dim("  正在调用 PowerShell 注册计划任务（会弹 UAC 就点『是』）..."))
    try:
        import subprocess
        r = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1],
            capture_output=True, timeout=90)
        out = mod._smart_decode((r.stdout or b"") + (r.stderr or b""))
        for line in out.strip().splitlines()[-8:]:
            print("    " + line)
        if r.returncode == 0:
            ok("开机自启已安装")
            return True
        warn("安装脚本返回 %d，可能被安全软件拦了" % r.returncode)
    except Exception as e:
        err("调用失败: %r" % (e,))
    print(dim("  备选：Win+R 输入 shell:startup，把 axhu_daemon.exe 的快捷方式拖进去"))
    return False


# ---------------------------------------------------------------- 切换 / 新增账号
def switch_account(mod):
    data = load_profiles(mod)
    if not data["profiles"]:
        warn("还没有保存过任何账号，先添加一个。")
        return add_account(mod)

    print("")
    print(bold("  已保存的账号"))
    hr()
    act = data.get("active", "")
    for i, r in enumerate(data["profiles"], 1):
        mark = green(" ← 当前") if r.get("username") == act else ""
        lab = r.get("label") or ""
        car = CARRIER_LABEL.get(r.get("carrier"), r.get("carrier") or "")
        last = r.get("last_ok_at") or (dim("未成功过") if not r.get("last_fail_at") else r.get("last_fail_at"))
        haspwd = "" if r.get("password") else dim(" (未存密码)")
        print("  %d) %-14s %-10s %s%s%s" % (i, r.get("username", ""), car, last, haspwd, mark))
        if lab:
            print(dim("      备注: " + lab))
    print("  0) 返回")
    hr()
    n = ask_int("  选择要切换的账号", 0, len(data["profiles"]), default=0)
    if n == 0:
        return False

    rec = data["profiles"][n - 1]
    pwd = _unmask(rec.get("password", ""))
    if not pwd:
        warn("这个账号没保存密码，请输入一次（仅本次使用，不写盘）")
        pwd = prompt_password("  密码: ")
        if not pwd:
            return False
    apply_profile(mod, rec)
    mod.config["password"] = pwd
    data["active"] = rec["username"]
    save_profiles(mod, data)
    try:
        mod.save_config()
    except Exception:
        pass
    ok("已切换到 %s（%s）" % (rec["username"], CARRIER_LABEL.get(rec.get("carrier"), "")))

    if ask_yes("  现在就用这个账号连接？", default=True):
        state, msg = try_connect(mod)
        diagnose_result(mod, state, msg)
        upsert_profile(mod, data, rec["username"], pwd, rec.get("carrier"),
                       save_pwd=bool(rec.get("password")) or True,
                       ok_result=(state in ("ok", "already")))
    return True


def add_account(mod):
    print("")
    print(bold("  添加账号"))
    hr()
    cur = mod.config.get("username", "")
    user = ask("  账号", cur if _looks_like_account(cur) else "")
    pwd = prompt_password("  密码: ")
    if not user or not pwd:
        warn("账号或密码为空，已取消")
        return False
    carrier = pick_carrier(mod.config.get("carrier", "telecom"))
    label = ask("  备注（可留空，比如 主号 / 小号）", allow_empty=True)

    mod.config["username"], mod.config["password"], mod.config["carrier"] = user, pwd, carrier
    try:
        mod.save_config()
    except Exception as e:
        warn("写 config 失败: %s（账号档案仍然会保存）" % e)
    data = load_profiles(mod)
    upsert_profile(mod, data, user, pwd, carrier, save_pwd=True, label=label)
    ok("已添加并设为当前账号：%s" % user)
    if ask_yes("  现在连一下试试？", default=True):
        state, msg = try_connect(mod)
        diagnose_result(mod, state, msg)
    return True


# ---------------------------------------------------------------- 主菜单
MENU = [
    ("1", "立即连接", "已在线则跳过，不重复发包"),
    ("2", "切换账号", "从已保存的账号里选一个"),
    ("3", "添加账号", "新账号，可留着以后切"),
    ("4", "改运营商", "移动 / 电信 / 联通 / 自动试"),
    ("5", "诊断信息", "IP、MAC、门户、在线状态"),
    ("6", "开机自启", "登录后自动连，不弹窗"),
    ("7", "重新探测环境", "换宿舍/教室后用"),
    ("0", "退出", ""),
]


def _status_line(mod):
    try:
        online, _ = mod.is_online()
    except Exception:
        online = None
    if online is True:
        s = green("● 已连接")
    elif online is False:
        s = yellow("○ 未认证")
    else:
        s = red("○ 无网络")
    u = mod.config.get("username", "")
    if not u or u.startswith("你的"):
        u = "(未配置)"
    car = CARRIER_LABEL.get(mod.config.get("carrier"), mod.config.get("carrier") or "")
    return "%s   %s  %s" % (s, u, dim(car))


def menu(mod):
    first = True
    while True:
        if _EOF_HIT[0]:
            print("")
            warn("输入流已结束，退出菜单")
            return 0
        if not first:
            print("")
        first = False
        banner()
        print("  " + _status_line(mod))
        hr()
        for key, name, note in MENU:
            if key == "0":
                print("  " + dim("%s) %s" % (key, name)))
            else:
                print("  %s) %-10s %s" % (key, bold(name) if _COLOR else name, dim(note)))
        hr()

        choice = ask("  请选择", "1")
        if _EOF_HIT[0]:
            return 0

        if choice in ("0", "q", "quit", "exit"):
            return 0

        if choice == "1":
            state, msg = try_connect(mod)
            diagnose_result(mod, state, msg)
            if state in ("ok", "already"):
                data = load_profiles(mod)
                upsert_profile(mod, data, mod.config["username"], mod.config["password"],
                               mod.config.get("carrier"), save_pwd=True, ok_result=True)
            _pause()

        elif choice == "2":
            switch_account(mod)
            _pause()

        elif choice == "3":
            add_account(mod)
            _pause()

        elif choice == "4":
            cur = mod.config.get("carrier", "telecom")
            print("")
            print("  当前运营商：%s" % CARRIER_LABEL.get(cur, cur))
            print("")
            newc = pick_carrier(cur)
            if newc == "none":
                warn("选了『不确定』，下面会依次试 电信/移动/联通/直连 四种后缀。")
                if not ask_yes("  现在开始试？", default=True):
                    continue
                winner, _ = scan_carrier(mod)
                if winner:
                    mod.config["carrier"] = winner
                    mod.save_config()
                    data = load_profiles(mod)
                    upsert_profile(mod, data, mod.config["username"], mod.config["password"],
                                   winner, save_pwd=True, ok_result=True)
                    ok("可用运营商：%s，已保存" % CARRIER_LABEL.get(winner))
                else:
                    err("四种都不通，多半是账号或密码问题（点 3 改账号）")
            else:
                mod.config["carrier"] = newc
                mod.save_config()
                data = load_profiles(mod)
                upsert_profile(mod, data, mod.config["username"], mod.config["password"],
                               newc, save_pwd=True)
                ok("运营商已改为 %s" % CARRIER_LABEL.get(newc))
                if ask_yes("  现在连接测试？", default=True):
                    state, msg = try_connect(mod)
                    diagnose_result(mod, state, msg)
                    if state not in ("ok", "already"):
                        if ask_yes("  要不要自动试其它运营商？", default=True):
                            winner, _ = scan_carrier(mod)
                            if winner:
                                mod.config["carrier"] = winner
                                mod.save_config()
                                upsert_profile(mod, data, mod.config["username"],
                                               mod.config["password"], winner,
                                               save_pwd=True, ok_result=True)
                                ok("可用的是 %s，已改回来" % CARRIER_LABEL.get(winner))
            _pause()

        elif choice == "5":
            print("")
            env = probe_env(mod)
            show_env(env, mod.config)
            print("")
            print(dim("  配置文件 : %s" % mod.DEFAULT_CONFIG))
            print(dim("  运行日志 : %s" % mod.config.get("log_file", "")))
            print(dim("  账号档案 : %s" % profiles_path(mod)))
            print(dim("  登录串   : %s" % _mask_account(mod)))
            print(dim("  认证接口 : %s/portal/login" % mod.portal_base(env.get("portal_host") or mod.config["portal_hosts"][0])))
            _pause()

        elif choice == "6":
            print("")
            print("  1) 安装开机自启")
            print("  2) 卸载开机自启")
            print("  0) 返回")
            n = ask_int("  选择", 0, 2, default=0)
            if n == 1:
                install_startup(mod)
            elif n == 2:
                ps1 = os.path.join(mod.BASE_DIR, "install_startup.ps1")
                if os.path.exists(ps1):
                    try:
                        import subprocess
                        subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                                        "-File", ps1, "-Uninstall"], timeout=60)
                        ok("已卸载（如无效果，去任务计划程序里删 AXHU-CampusNet）")
                    except Exception as e:
                        err("调用失败: %r" % (e,))
                else:
                    warn("找不到 install_startup.ps1")
            _pause()

        elif choice == "7":
            print("")
            print("  重新探测环境 ...")
            env = probe_env(mod, fresh=True)     # 换 WiFi/宿舍后必须绕过缓存
            show_env(env, mod.config)
            apply_env(mod, env)
            try:
                mod.save_config()
                ok("环境参数已更新并写回 config.json")
            except Exception as e:
                err("写回失败: %s" % e)
            _pause()

        else:
            warn("没有这个选项")


def _pause():
    print("")
    try:
        input(dim("  按回车回菜单 ..."))
    except EOFError:
        _hit_eof()


# ---------------------------------------------------------------- 入口
def run(mod, force_setup=False):
    """交互总入口。mod 是 axhu_login 模块对象。"""
    reset_eof()
    _enable_vt()
    cfg = mod.config
    initialized = bool(cfg.get("username")) and not str(cfg.get("username")).startswith("你的") \
        and bool(cfg.get("password")) and not str(cfg.get("password")).startswith("你的")

    try:
        if force_setup or not initialized:
            done = first_run(mod)
            if not done:
                return 1
            print("")
            return menu(mod)
        return menu(mod)
    except KeyboardInterrupt:
        print("")
        print(dim("  已退出（配置不会丢）"))
        return 130
    finally:
        pass
