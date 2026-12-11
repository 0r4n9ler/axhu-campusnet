#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
抓包器端到端自测
=================

不碰学校任何设备: 本地起一个假 AC + 假 ePortal, 模拟"未认证时被 302 劫持,
然后用户通过代理提交登录"这个过程, 验证抓包器确实把内容全部落盘。

验证点:
  1. L0 劫持探测: 302 Location 被完整抓到, 四个接入参数全部解析出来
  2. L1 HTTP 代理: GET/POST 两条事务, 请求体(含账号密码)与响应体全部落盘
  3. 原始字节: .bin 与 .txt 双份, hexdump 可读
  4. 导出器: SUMMARY.md 里能提取出可用参数, 并生成 curl 夹具
"""

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
CAPTURE = HERE / "axhu_capture.py"
MOCK_PORT = 18011
PROXY_PORT = 18899
TEST_OUT = HERE / "out_test"

# 模拟 AC 下发的真实劫持 URL(参数名按锐捷 ePortal 口径)
HIJACK_URL = (
    "http://127.0.0.1:%d/eportal/?wlanuserip=10.20.30.40&wlanacip=10.2.255.26"
    "&wlanacname=AXHU-AC-01&wlanusermac=c03532177c89&nasip=10.2.255.26"
    "&vlanid=120&t=1765420000&url=http%%3A%%2F%%2Fconnect.rom.miui.com%%2Fgenerate_204"
) % MOCK_PORT

ACCOUNT = ",0,340100199901011234@telecom"  # 纯测试假账号
PASSWORD = "Test@123456"

results = []


def chk(cond, name, detail=""):
    results.append((bool(cond), name, detail))
    print(("PASS  " if cond else "FAIL  ") + name + (("   -> " + str(detail)) if detail and not cond else ""))
    return cond


# ------------------------------------------------------------------ 假门户

class MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body: bytes, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/generate_204":
            # 未认证 -> AC 302 劫持
            self._send(302, b"", extra={"Location": HIJACK_URL})
            return
        if path in ("/eportal/", "/eportal"):
            html = ("<html><head><title>EPortal</title></head><body>"
                    "<form method='post' action='/eportal/portal/login'>"
                    "<input name='user_account'><input name='user_password'>"
                    "<button>登录</button></form></body></html>")
            self._send(200, html.encode("utf-8"))
            return
        self._send(404, b"not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        path = urllib.parse.urlsplit(self.path).path
        if path == "/eportal/portal/login":
            form = dict(urllib.parse.parse_qsl(raw.decode("utf-8", "replace")))
            if form.get("user_account") == ACCOUNT and form.get("user_password") == PASSWORD:
                body = 'dr1003({"result":"1","msg":"认证成功","ret_code":"","portal_port":"801"});'
            else:
                body = 'dr1003({"result":"0","msg":"密码错误","ret_code":"2"});'
            self._send(200, body.encode("utf-8"), "application/javascript; charset=utf-8")
            return
        if path == "/ePortal/InterFace.do":
            body = json.dumps({"result": "success", "message": "认证成功",
                               "userIndex": "abc123"}, ensure_ascii=False)
            self._send(200, body.encode("utf-8"), "application/json; charset=utf-8")
            return
        self._send(404, b"not found")


def start_mock():
    srv = ThreadingHTTPServer(("127.0.0.1", MOCK_PORT), MockHandler)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


# ------------------------------------------------------------------ 通过代理发请求

def via_proxy_get(url):
    """手工走 HTTP 代理: 发 absolute-URI 形式的 GET。"""
    u = urllib.parse.urlsplit(url)
    s = socket.create_connection(("127.0.0.1", PROXY_PORT), timeout=8)
    req = ("GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: capture-test\r\n"
           "Connection: close\r\n\r\n" % (url, u.hostname, u.port or 80))
    s.sendall(req.encode())
    data = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        data += c
    s.close()
    return data


def via_proxy_post(url, form_text):
    u = urllib.parse.urlsplit(url)
    s = socket.create_connection(("127.0.0.1", PROXY_PORT), timeout=8)
    body = form_text.encode()
    req = ("POST %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: capture-test\r\n"
           "Content-Type: application/x-www-form-urlencoded\r\n"
           "Content-Length: %d\r\nConnection: close\r\n\r\n"
           % (url, u.hostname, u.port or 80, len(body))).encode() + body
    s.sendall(req)
    data = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        data += c
    s.close()
    return data


# ------------------------------------------------------------------ 主流程

def main():
    if TEST_OUT.exists():
        shutil.rmtree(TEST_OUT)
    TEST_OUT.mkdir(parents=True)

    mock = start_mock()
    print("假 AC/ePortal 已起在 127.0.0.1:%d" % MOCK_PORT)

    sess_dir = TEST_OUT / "session_selftest"
    cmd = [sys.executable, str(CAPTURE), "start",
           "--out", str(sess_dir),
           "--layers", "0,1,3",           # 不做 pktmon(需要管理员), 其余三层全测
           "--proxy-port", str(PROXY_PORT),
           "--probe-interval", "0.6",
           "--snap-interval", "3",
           "--probe-target", "http://127.0.0.1:%d/generate_204" % MOCK_PORT,
           "--portal", "http://127.0.0.1:%d/eportal/" % MOCK_PORT,
           "--quiet"]
    print("启动抓包: %s" % " ".join(cmd[1:]))
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            encoding="utf-8", errors="replace")

    child_log = []

    def drain():
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                child_log.append(line)
                print("  [child] " + line)

    threading.Thread(target=drain, daemon=True).start()

    # 等代理端口就绪
    ok_ready = False
    for _ in range(60):
        try:
            socket.create_connection(("127.0.0.1", PROXY_PORT), timeout=0.3).close()
            ok_ready = True
            break
        except OSError:
            time.sleep(0.2)
    chk(ok_ready, "代理端口 %d 已监听" % PROXY_PORT)
    if not ok_ready:
        proc.kill()
        return finish(mock)

    # 等 L0 至少抓到一次劫持
    time.sleep(2.0)

    # 通过代理访问门户首页(模拟用户打开认证页)
    r1 = via_proxy_get("http://127.0.0.1:%d/eportal/" % MOCK_PORT)
    chk(b"200" in r1.split(b"\r\n")[0], "代理转发 GET /eportal/ 返回 200",
        r1[:120])
    chk(b"EPortal" in r1, "响应体被完整回传给客户端", r1[:200])

    # 通过代理提交登录(模拟用户点登录)
    form = urllib.parse.urlencode({
        "callback": "dr1003", "login_method": "1",
        "user_account": ACCOUNT, "user_password": PASSWORD,
        "wlan_user_ip": "10.20.30.40", "wlan_ac_ip": "10.2.255.26",
        "wlan_ac_name": "AXHU-AC-01", "jsVersion": "4.1.3",
        "terminal_type": "2", "lang": "zh-cn",
        "passwordEncrypt": "false",
    })
    r2 = via_proxy_post("http://127.0.0.1:%d/eportal/portal/login?callback=dr1003" % MOCK_PORT, form)
    chk(b"200" in r2.split(b"\r\n")[0], "代理转发 POST 登录接口返回 200", r2[:120])
    chk("认证成功".encode("utf-8") in r2, "登录响应体(中文)完整回传", r2[:200])

    # POST 表单响应 InterFace
    via_proxy_post("http://127.0.0.1:%d/ePortal/InterFace.do?method=login" % MOCK_PORT,
                   "userId=340100199901011234&password=Test%40123456&service=mobile&queryString=&passwordEncrypt=false")

    # 未认证穿透: 请求一个不可达的外网主机, 应被 302 送回门户(而不是报 502)
    r3 = via_proxy_get("http://no-such-host.invalid/anything")
    chk(b"302" in r3.split(b"\r\n")[0], "外网不可达时返回 302 而不是 502", r3[:120])
    chk(("http://127.0.0.1:%d/eportal/" % MOCK_PORT).encode() in r3,
        "302 的 Location 指向门户, 用户能继续登录", r3[:250])

    # 内网/门户地址不可达时不能自己跳自己(防死循环): 用本机未监听端口, 立即被拒
    r4 = via_proxy_get("http://127.0.0.1:18099/eportal/")
    first_line = r4.split(b"\r\n")[0] if r4 else b""
    chk(b"302" not in first_line,
        "内网地址不可达时不会自我重定向死循环", first_line)

    time.sleep(1.5)

    # 检查状态文件
    st_file = sess_dir / "status.json"
    chk(st_file.exists(), "status.json 已生成")
    if st_file.exists():
        st = json.loads(st_file.read_text(encoding="utf-8"))
        layers = st.get("layers", {})
        chk(layers.get("portal_probe", "").startswith("RUNNING"), "L0 探测层在运行",
            layers.get("portal_probe"))
        chk(layers.get("http_proxy", "").startswith("RUNNING"), "L1 代理层在运行",
            layers.get("http_proxy"))
        chk(layers.get("system", "").startswith("RUNNING"), "L3 快照层在运行",
            layers.get("system"))

    # 停止
    (sess_dir / "STOP").write_text("1", encoding="utf-8")
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        chk(False, "抓包进程在 30s 内正常退出")
    mock.shutdown()

    # ---------------- 落盘内容校验 ----------------
    print("\n--- 落盘内容校验 ---")

    probes_file = sess_dir / "portal_probes.jsonl"
    chk(probes_file.exists(), "portal_probes.jsonl 存在")
    probes = [json.loads(l) for l in probes_file.read_text(encoding="utf-8").splitlines() if l.strip()]
    chk(len(probes) > 0, "L0 有探测记录", len(probes))
    hij = [p for p in probes if p.get("location")]
    chk(len(hij) > 0, "捕获到 302 劫持 Location", len(hij))
    if hij:
        params = hij[0].get("location_params") or {}
        chk(params.get("wlanacname") == "AXHU-AC-01", "解析出 wlanacname", params)
        chk(params.get("wlanacip") == "10.2.255.26", "解析出 wlanacip", params)
        chk(params.get("wlanuserip") == "10.20.30.40", "解析出 wlanuserip", params)
        chk(params.get("wlanusermac") == "c03532177c89", "解析出 wlanusermac", params)
        chk(params.get("vlanid") == "120", "解析出 vlanid", params)
        chk(params.get("url", "").startswith("http://connect.rom.miui.com"),
            "解析出原始 url 参数", params.get("url"))

    tx_file = sess_dir / "http" / "index.jsonl"
    chk(tx_file.exists(), "http/index.jsonl 存在")
    txs = [json.loads(l) for l in tx_file.read_text(encoding="utf-8").splitlines() if l.strip()]
    done = [t for t in txs if t.get("dir")]
    chk(len(done) == 3, "成功转发并落盘 3 条 HTTP 事务(GET + 2 POST)", len(done))
    errs = [t for t in txs if t.get("error")]
    chk(len(errs) == 2, "2 条不可达请求也被记录下来(含穿透的那条)", len(errs))

    login_tx = [t for t in txs if "/portal/login" in (t.get("url") or "")]
    chk(len(login_tx) == 1, "找到 portal/login 事务", len(login_tx))
    if login_tx:
        t = login_tx[0]
        # req_body 是 URL 编码后的原文（GET 是 query string）。账号里带 @ 和逗号
        # 会被编码成 %40 / %2C，所以先解码再比对，比的是"值有没有被截断/改写"。
        body_dec = urllib.parse.unquote(t.get("req_body") or "")
        chk(ACCOUNT in body_dec, "请求体里账号完整保留")
        chk(PASSWORD in body_dec, "请求体里密码完整保留")
        chk("wlan_ac_name=AXHU-AC-01" in body_dec, "请求体里 AC 参数完整保留")
        chk("认证成功" in (t.get("resp_body") or ""), "响应体中文完整保留")
        d = sess_dir / (t.get("dir") or "")
        chk((d / "request.head.txt").exists(), "请求头原文已落盘")
        chk((d / "request.body.bin").exists(), "请求体原始字节已落盘")
        chk((d / "request.body.txt").exists(), "请求体可读文本已落盘")
        chk((d / "request.hexdump.txt").exists(), "请求体 hexdump 已落盘")
        chk((d / "response.body.txt").exists(), "响应体可读文本已落盘")
        chk((d / "response.body.bin").exists(), "响应体原始字节已落盘")
        if (d / "request.body.bin").exists():
            raw = (d / "request.body.bin").read_bytes()
            chk(len(raw) == len(form.encode()), "原始字节长度与真实请求体一致",
                "%d vs %d" % (len(raw), len(form.encode())))
            raw_txt = raw.decode("latin-1", "replace")
            chk(ACCOUNT in raw_txt or urllib.parse.quote(ACCOUNT, safe="") in raw_txt,
                "原始字节里账号编码方式未变形")

    # 系统快照
    sys_files = list((sess_dir / "system").glob("*.txt"))
    chk(len(sys_files) >= 3, "系统快照已落盘(ipconfig/wlan/arp...)", len(sys_files))
    chk((sess_dir / "facts.jsonl").exists(), "facts.jsonl 网络关键信息已提取")

    # 汇总
    summary = sess_dir / "SUMMARY.md"
    chk(summary.exists(), "SUMMARY.md 已生成")
    if summary.exists():
        s = summary.read_text(encoding="utf-8")
        chk("AXHU-AC-01" in s, "SUMMARY 含从劫持 URL 提取的 wlanacname")
        chk(ACCOUNT in s, "SUMMARY 含认证请求里的账号")
        chk("## 一、AC 下发的接入参数" in s, "SUMMARY 结构完整")

    curl_files = list(sess_dir.glob("login_curl_*.txt"))
    chk(len(curl_files) >= 1, "生成了可直接回放的 curl 夹具", len(curl_files))
    if curl_files:
        texts = [f.read_text(encoding="utf-8") for f in curl_files]
        chk(all("curl" in c for c in texts), "curl 夹具格式正确")
        chk(any("user_account" in c for c in texts), "curl 夹具含 user_account 认证参数")
        chk(any("user_password" in c for c in texts), "curl 夹具含 user_password")
        chk(any("wlan_ac_name=AXHU-AC-01" in c for c in texts),
            "curl 夹具含 AC 接入参数")
        top = curl_files[0].read_text(encoding="utf-8")
        chk("portal/login" in top, "首选夹具是 AXHU 实际用的 /portal/login", top[:120])

    return finish(mock)


def finish(mock):
    try:
        mock.shutdown()
    except Exception:
        pass
    passed = sum(1 for r in results if r[0])
    total = len(results)
    print("\n" + "=" * 58)
    print("%d passed, %d failed" % (passed, total - passed))
    print("=" * 58)
    if total - passed:
        print("\n失败项:")
        for ok, name, detail in results:
            if not ok:
                print("  FAIL %s  %s" % (name, detail))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
