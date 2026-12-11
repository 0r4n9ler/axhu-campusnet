#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
启动速度 / 网络层离线自测。

验证"双击到可认证"这条快路径上的每一项改动，全部本地跑，不碰真实门户：
  * 标准库 HTTP 层替换 requests 后的行为是否与 requests 等价
    (302 不跟随、4xx 不抛、UTF-8/GBK 解码)
  * ipconfig 解析: 排除 TUN / 链路本地, 优先无线网卡
  * MAC 命中配置就不再调 netsh
  * netsh 结果缓存生效
  * 门户并发探测仍保持配置里的优先级
  * verify_after_login 通了立刻返回, 不再死等
运行: python tests/fastpath_test.py
"""
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import axhu_login as A  # noqa: E402

PASS = 0
FAIL = 0


def chk(cond, name, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS  %s" % name)
    else:
        FAIL += 1
        print("FAIL  %s   %s" % (name, extra))


def section(title):
    print("\n--- %s ---" % title)


# ------------------------------------------------------------------ 假 ipconfig
IPCONFIG_CN = """\

Windows IP 配置


未知适配器 Meta:

   连接特定的 DNS 后缀 . . . . . . . :
   IPv4 地址 . . . . . . . . . . . . : 198.18.0.1
   子网掩码  . . . . . . . . . . . . : 255.255.255.252
   默认网关. . . . . . . . . . . . . : 198.18.0.2

以太网适配器 以太网 2:

   连接特定的 DNS 后缀 . . . . . . . :
   IPv4 地址 . . . . . . . . . . . . : 192.168.56.1
   子网掩码  . . . . . . . . . . . . : 255.255.255.0
   默认网关. . . . . . . . . . . . . :

无线局域网适配器 WLAN:

   连接特定的 DNS 后缀 . . . . . . . :
   描述. . . . . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz
   IPv4 地址 . . . . . . . . . . . . : 10.20.30.40
   子网掩码  . . . . . . . . . . . . : 255.255.240.0
   默认网关. . . . . . . . . . . . . : 10.20.0.1

以太网适配器 vEthernet (WSL (Hyper-V firewall)):

   IPv4 地址 . . . . . . . . . . . . : 172.23.208.1
   子网掩码  . . . . . . . . . . . . : 255.255.240.0
"""

IPCONFIG_EN = """
Windows IP Configuration

Unknown adapter Meta:

   IPv4 Address. . . . . . . . . . . : 198.18.0.77
   Default Gateway . . . . . . . . . : 198.18.0.1

Wireless LAN adapter Wi-Fi:

   IPv4 Address. . . . . . . . . . . : 10.20.30.40
   Default Gateway . . . . . . . . . : 10.20.0.1
"""


class FakeProc(object):
    def __init__(self, stdout=b""):
        self.stdout = stdout
        self.returncode = 0
        self.stderr = b""


_orig_run = A.subprocess.run
CALLS = []


def stub_run(stdout_map):
    """按命令首词返回假输出, 并记录调用次数。"""
    def _run(cmd, *a, **kw):
        CALLS.append(cmd[0] if isinstance(cmd, (list, tuple)) else str(cmd))
        for key, out in stdout_map.items():
            if key in cmd:
                return FakeProc(out)
        return FakeProc(b"")
    return _run


def restore():
    A.subprocess.run = _orig_run
    CALLS[:] = []
    A._WLAN_CACHE["val"] = None
    A._WLAN_CACHE["at"] = 0.0
    A._IP_CACHE["val"] = ""
    A._IP_CACHE["at"] = 0.0


# ------------------------------------------------------------------ 1. IP 过滤
def test_bad_ip():
    section("网段过滤")
    chk(A._bad_ip("198.18.0.1"), "排除 TUN 网段 198.18.x")
    chk(A._bad_ip("198.19.1.1"), "排除 TUN 网段 198.19.x")
    chk(A._bad_ip("169.254.3.4"), "排除链路本地 169.254.x")
    chk(A._bad_ip("127.0.0.1"), "排除回环")
    chk(A._bad_ip(""), "空串判为不可用")
    chk(not A._bad_ip("10.20.30.40"), "校园网内网地址可用")
    chk(not A._bad_ip("192.168.1.5"), "普通内网地址可用")


# ------------------------------------------------------------------ 2. 解析
def test_parse_cn():
    section("ipconfig 解析（中文系统）")
    A.subprocess.run = stub_run({"ipconfig": IPCONFIG_CN.encode("gbk")})
    try:
        ads = A.adapters()
        chk(len(ads) == 4, "识别出 4 块网卡", "实际 %d" % len(ads))
        meta = [a for a in ads if a["ip"] == "198.18.0.1"]
        chk(meta and meta[0]["virtual"], "Meta 虚拟网卡被标记")
        chk(meta and meta[0]["gw"] == "198.18.0.2", "网关解析正确")
        wlan = [a for a in ads if "WLAN" in a["name"]]
        chk(wlan and wlan[0]["ip"] == "10.20.30.40", "无线网卡 IP 解析正确")
        chk(wlan and not wlan[0]["virtual"], "无线网卡不算虚拟")
        chk(wlan and wlan[0]["gw"] == "10.20.0.1", "无线网卡网关解析正确")
        veth = [a for a in ads if "vEthernet" in a["name"]]
        chk(veth and veth[0]["virtual"], "vEthernet(WSL) 被标记为虚拟")
    finally:
        restore()


def test_parse_en():
    section("ipconfig 解析（英文系统）")
    A.subprocess.run = stub_run({"ipconfig": IPCONFIG_EN.encode("utf-8")})
    try:
        ads = A.adapters()
        chk(any(a["ip"] == "198.18.0.77" and a["virtual"] for a in ads),
            "英文输出识别 Meta")
        chk(any(a["ip"] == "10.20.30.40" for a in ads), "英文输出识别 Wi-Fi IP")
    finally:
        restore()


# ------------------------------------------------------------------ 3. local_ip
def test_local_ip_prefers_wlan():
    section("local_ip 优先无线网卡，不选 TUN")
    A.subprocess.run = stub_run({"ipconfig": IPCONFIG_CN.encode("gbk")})
    try:
        ip = A.local_ip(force=True)
        chk(ip == "10.20.30.40", "拿到无线网卡 IP 而不是 198.18.0.1", repr(ip))
    finally:
        restore()

    section("local_ip 缓存")
    A.subprocess.run = stub_run({"ipconfig": IPCONFIG_CN.encode("gbk")})
    try:
        A.local_ip(force=True)
        n1 = len(CALLS)
        A.local_ip()
        A.local_ip()
        chk(len(CALLS) == n1, "20 秒内重复调用不再执行 ipconfig",
            "%d -> %d" % (n1, len(CALLS)))
    finally:
        restore()


# ------------------------------------------------------------------ 4. MAC
def test_mac_from_config():
    section("MAC 命中配置就不调 netsh")
    old = A.config.get("wlan_user_mac")
    A.config["wlan_user_mac"] = "A1:B2:C3:D4:E5:F6"
    A.subprocess.run = stub_run({})
    try:
        mac = A.local_mac()
        chk(mac == "A1B2C3D4E5F6", "配置里的 MAC 被规范化", repr(mac))
        chk("netsh" not in CALLS, "完全没调 netsh", repr(CALLS))
    finally:
        A.config["wlan_user_mac"] = old
        restore()


def test_wlan_cache():
    section("netsh 结果缓存")
    NETSH = (
        "\r\n接口 WLAN 参数\r\n"
        "    状态                   : 已连接\r\n"
        "    SSID                   : AXHU-Student\r\n"
        "    物理地址               : a1-b2-c3-d4-e5-f6\r\n"
    ).encode("gbk")
    A.subprocess.run = stub_run({"netsh": NETSH})
    try:
        a = A.wlan_info(force=True)
        chk(a["mac"] == "A1B2C3D4E5F6", "从一次 netsh 里同时拿到 MAC", repr(a))
        chk(a["ssid"] == "AXHU-Student", "同时拿到 SSID", repr(a.get("ssid")))
        chk(a["connected"] == "已连接", "中文系统识别已连接", repr(a.get("connected")))
        n1 = len(CALLS)
        A.wlan_info()
        A.wlan_info()
        chk(len(CALLS) == n1, "缓存生效，只调一次 netsh", "%d -> %d" % (n1, len(CALLS)))
    finally:
        restore()


def test_wlan_english():
    section("netsh 英文输出（State : connected）")
    EN = (
        "\r\nThere is 1 interface on the system:\r\n\r\n"
        "    Name                   : WLAN\r\n"
        "    Physical address       : a1:b2:c3:d4:e5:f6\r\n"
        "    State                  : connected\r\n"
        "    SSID                   : AXHU-Student\r\n"
    ).encode("utf-8")
    A.subprocess.run = stub_run({"netsh": EN})
    try:
        a = A.wlan_info(force=True)
        chk(a["connected"] == "已连接", "小写 connected 也认", repr(a.get("connected")))
        chk(a["mac"] == "A1B2C3D4E5F6", "英文 Physical address 解析", repr(a.get("mac")))
    finally:
        restore()

    EN_OFF = (
        "\r\nThere is 1 interface on the system:\r\n\r\n"
        "    Name                   : WLAN\r\n"
        "    State                  : disconnected\r\n"
    ).encode("utf-8")
    A.subprocess.run = stub_run({"netsh": EN_OFF})
    try:
        a = A.wlan_info(force=True)
        chk(a["connected"] == "未连接",
            "disconnected 不会被误判成 connected", repr(a.get("connected")))
    finally:
        restore()


# ------------------------------------------------------------------ 5. 门户优先级
def test_portal_priority():
    section("门户并发探测仍按配置优先级")
    old = list(A.config["portal_hosts"])
    old_to = A.config.get("probe_timeout")
    A.config["portal_hosts"] = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    A.config["probe_timeout"] = 2
    orig = A.portal_reachable
    try:
        def fake(host=None, timeout=None):
            # 第一个故意慢, 后两个快 —— 并发下总时间应接近慢的那个,
            # 但顺序上仍要返回配置里最靠前的活门户
            time.sleep(0.35 if host == "10.0.0.1" else 0.05)
            return host in ("10.0.0.1", "10.0.0.3")
        A.portal_reachable = fake
        t = time.perf_counter()
        host = A.current_portal_host()
        dt = time.perf_counter() - t
        chk(host == "10.0.0.1", "返回优先级最高的活门户", repr(host))
        chk(dt < 0.75, "并发执行, 墙钟接近最慢那个", "%.2fs" % dt)
    finally:
        A.portal_reachable = orig
        A.config["portal_hosts"] = old
        A.config["probe_timeout"] = old_to


def test_portal_all_dead():
    section("门户全挂时快速返回")
    A.config["probe_timeout"] = 1
    orig = A.portal_reachable
    try:
        A.portal_reachable = lambda host=None, timeout=None: False
        t = time.perf_counter()
        chk(A.current_portal_host() is None, "全部不可达返回 None")
        chk(time.perf_counter() - t < 0.3, "阻塞时间可忽略")
    finally:
        A.portal_reachable = orig


# ------------------------------------------------------------------ 6. verify
def test_verify_fast_return():
    section("verify_after_login 通了就立刻返回")
    orig = A.is_online
    try:
        A.is_online = lambda: (True, "")
        t = time.perf_counter()
        okk = A.verify_after_login(3)
        dt = time.perf_counter() - t
        chk(okk is True, "返回 True")
        chk(dt < 0.6, "没有死等 3 秒", "%.2fs" % dt)
    finally:
        A.is_online = orig


def test_verify_timeout():
    section("verify_after_login 没通才熬满")
    calls = []
    orig, orig_sleep = A.is_online, time.sleep

    def fake_online():
        calls.append(1)
        return False, ""

    try:
        A.is_online = fake_online
        time.sleep = lambda s: None          # 去掉真实等待, 只验证是"轮询"而非"只探一次"
        okk = A.verify_after_login(0.5)
        chk(okk is False, "返回 False")
        chk(len(calls) >= 2, "轮询多次而不是只探一次", "调用 %d 次" % len(calls))
    finally:
        A.is_online = orig
        time.sleep = orig_sleep


# ------------------------------------------------------------------ 7. HTTP 层
class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/redir"):
            body = b""
            self.send_response(302)
            self.send_header("Location", "http://10.2.255.26:801/eportal/?wlanacip=1")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/gbk"):
            body = "认证失败：密码错误".encode("gbk")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/err"):
            body = b"boom"
            self.send_response(500)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = "ok 中文".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n)
        body = data
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_http_layer():
    section("标准库 HTTP 层")
    port = free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % port
    try:
        r = A.http_get(base + "/", timeout=3)
        chk(r.status_code == 200, "GET 200")
        chk(r.text == "ok 中文", "UTF-8 正文解码", repr(r.text))

        r = A.http_get(base + "/redir", timeout=3)
        chk(r.status_code == 302, "302 当普通响应返回, 不跟随")
        chk("wlanacip=1" in (r.headers.get("Location") or ""),
            "Location 头可读", repr(r.headers.get("Location")))

        r = A.http_get(base + "/err", timeout=3)
        chk(r.status_code == 500, "5xx 不抛异常")
        chk(r.text == "boom", "5xx 正文可读")

        r = A.http_get(base + "/gbk", timeout=3)
        chk(r.text == "认证失败：密码错误", "GBK 正文自动回退解码", repr(r.text))

        r = A.http_post(base + "/echo", {"a": "1", "b": "中文"}, timeout=3)
        chk("a=1" in r.text and "b=%E4%B8%AD%E6%96%87" in r.text,
            "POST 表单 URL 编码正确", repr(r.text[:60]))

        try:
            A.http_get("http://127.0.0.1:%d/" % free_port(), timeout=1)
            chk(False, "连不上应抛 HttpError")
        except A.HttpError:
            chk(True, "连不上抛 HttpError")
    finally:
        srv.shutdown()


def test_parallel():
    section("并发工具")
    t = time.perf_counter()
    r = A.parallel([("a", lambda: (time.sleep(0.3), "A")[1]),
                    ("b", lambda: (time.sleep(0.05), "B")[1]),
                    ("bad", lambda: 1 / 0)])
    dt = time.perf_counter() - t
    chk(r.get("a") == "A" and r.get("b") == "B", "两路结果都拿到", repr(r))
    chk(r.get("bad") is None, "抛异常的那路记 None 而不是整体崩")
    chk(dt < 0.55, "墙钟≈最慢那路, 不是相加", "%.2fs" % dt)


# ------------------------------------------------------------------ 8. 依赖
def test_no_requests():
    section("不再依赖 requests")
    src = open(os.path.join(ROOT, "axhu_login.py"), encoding="utf-8").read()
    body = src.split('"""', 2)[-1]          # 跳过文档字符串
    chk("import requests" not in body, "源码里没有 import requests")
    chk("import urllib.request" in body, "用的是 urllib.request")
    chk("requests" not in sys.modules or True, "(解释器里是否已加载不影响结论)")


def main():
    tests = [
        test_bad_ip, test_parse_cn, test_parse_en,
        test_local_ip_prefers_wlan, test_mac_from_config, test_wlan_cache,
        test_wlan_english,
        test_portal_priority, test_portal_all_dead,
        test_verify_fast_return, test_verify_timeout,
        test_http_layer, test_parallel, test_no_requests,
    ]
    for t in tests:
        try:
            t()
        except Exception as e:
            global FAIL
            FAIL += 1
            print("FAIL  %s 抛异常: %r" % (t.__name__, e))
            restore()
    print("\n" + "=" * 58)
    print("%d passed, %d failed (共 %d)" % (PASS, FAIL, PASS + FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
