#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
axhu_login.py 离线自测: 起一个本地假 ePortal 服务器, 验证协议解析/登录/失败回退/在线判定。
不接触真实校园网认证服务器, 不发送任何真实账号。
运行: python tests/mock_eportal_test.py
"""
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import axhu_login as app  # noqa: E402

PORT = 18011
BASE = "http://127.0.0.1:%d/eportal" % PORT
USER = "340100199901011234"
PWD = "Test@123456"

STATE = {"authed": False, "reject_get": False, "last_get": None, "last_post": None}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", headers=None):
        self.send_response(code)
        headers = headers or {}
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/generate_204":
            if STATE["authed"]:
                self._send(204)
            else:
                loc = ("%s/portal/login?wlanuserip=10.2.1.55&wlanacip=10.2.255.1"
                       "&wlanacname=AXHU-AC-01&mac=000000000000&vlan=1024"
                       "&url=http%%3A%%2F%%2Fconnect.rom.miui.com%%2Fgenerate_204" % BASE)
                self._send(302, b"", {"Location": loc})
            return
        if u.path in ("/eportal/", "/eportal"):
            self._send(200, b"<title>EPortal</title>")
            return
        if u.path == "/eportal/portal/login":
            STATE["last_get"] = q
            if STATE["reject_get"]:
                self._send(200, 'dr1003({"result":"0","msg":"GET接口已禁用"});'.encode("utf-8"))
                return
            acc = (q.get("user_account") or [""])[0]
            pwd = (q.get("user_password") or [""])[0]
            ip = (q.get("wlan_user_ip") or [""])[0]
            # 2026-12-11 真实抓包口径: 账号就是 账号@运营商, 没有 ",0," 前缀
            if acc == USER + "@telecom" and pwd == PWD and ip:
                STATE["authed"] = True
                self._send(200, 'dr1003({"result":"1","msg":"认证成功"});'.encode('utf-8'))
            else:
                self._send(200, 'dr1003({"result":"0","msg":"密码错误"});'.encode('utf-8'))
            return
        self._send(404)

    def do_POST(self):
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "ignore")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if u.path == "/eportal/InterFace.do":
            STATE["last_post"] = form
            ok = (form.get("userId") == USER and form.get("password") == PWD
                  and "wlanuserip" in (form.get("queryString") or ""))
            if ok:
                STATE["authed"] = True
                self._send(200, b'{"result":"1","msg":"null"}', {"Content-Type": "application/json"})
            else:
                self._send(200, b'{"result":"0","msg":"passwordError"}', {"Content-Type": "application/json"})
            return
        self._send(404)


def reset(**kw):
    STATE.update({"authed": False, "reject_get": False, "last_get": None, "last_post": None})
    STATE.update(kw)


def apply_config():
    app.config.update({
        "username": USER,
        "password": PWD,
        "carrier": "telecom",
        "portal_hosts": ["127.0.0.1"],
        "portal_port": PORT,
        "portal_path": "/eportal",
        "service": "电信",
        "interval": 15,
        "probe_url": "http://127.0.0.1:%d/generate_204" % PORT,
        "probe_expect_status": 204,
        "fallback_probe": "http://127.0.0.1:%d/generate_204?x=1" % PORT,
        "timeout": 3,
        "max_backoff": 60,
        "log_file": os.path.join(ROOT, "tests", "test_run.log"),
        "log_max_bytes": 1 << 20,
    })


CASES = []


def case(fn):
    CASES.append(fn)
    return fn


def chk(cond, name, detail=""):
    if not cond:
        raise AssertionError("%s 失败 %s" % (name, detail))


@case
def test_portal_reachable():
    reset()
    chk(app.portal_reachable("127.0.0.1") is True, "门户可达性判定")


@case
def test_status_and_online():
    reset()
    ok, loc = app.is_online()
    chk(ok is False, "未认证时应判为离线", str(ok))
    chk("wlanuserip=10.2.1.55" in loc, "302 Location 应被返回", loc)
    STATE["authed"] = True
    chk(app.is_online()[0] is True, "认证后应判为在线")


@case
def test_querystring_parse():
    reset()
    qs, loc = app.discover_querystring()
    chk("wlanuserip=10.2.1.55" in qs, "queryString 缺 wlanuserip", qs)
    chk("wlanacname=AXHU-AC-01" in qs, "queryString 缺 wlanacname", qs)
    chk("url=" not in qs, "queryString 不应保留 url 参数", qs)
    p = app.portal_params_from_qs(qs)
    chk(p["wlan_ac_ip"] == "10.2.255.1", "wlan_ac_ip 解析错", str(p))
    chk(p["wlan_user_ip"] == "10.2.1.55", "wlan_user_ip 解析错", str(p))


@case
def test_get_login_success():
    reset()
    ok, msg = app.login_get("127.0.0.1", "wlanuserip=10.2.1.55&wlanacip=10.2.255.105&wlanacname=BRAS")
    chk(ok is True, "GET 登录应成功", msg)
    q = STATE["last_get"]
    chk(q["user_account"][0] == USER + "@telecom", "账号拼接错(应为 账号@运营商, 无前缀)", str(q))
    chk(q["login_method"][0] == "1", "login_method 错")
    chk(q["terminal_type"][0] == "1", "terminal_type 应为 1 (实测值)", str(q.get("terminal_type")))
    chk(q["wlan_ac_name"][0] == "BRAS", "wlan_ac_name 未透传", str(q.get("wlan_ac_name")))
    chk(q["wlan_ac_ip"][0] == "10.2.255.105", "wlan_ac_ip 未透传", str(q.get("wlan_ac_ip")))
    chk(q["wlan_user_mac"][0] != "", "wlan_user_mac 不应为空", str(q.get("wlan_user_mac")))
    chk(q["user_password"][0] == PWD, "密码未透传")
    chk(q["jsVersion"][0] == "4.1.3", "jsVersion 错")
    chk(q["wlan_user_ip"][0] == "10.2.1.55", "wlan_user_ip 未带上")


@case
def test_get_wrong_password():
    reset()
    app.config["password"] = "wrong-pass"
    ok, msg = app.login_get("127.0.0.1", "wlanuserip=10.2.1.55")
    chk(ok is False, "错误密码应失败")
    chk("密码错误" in msg, "应带回 msg", msg)
    app.config["password"] = PWD


@case
def test_post_fallback_success():
    reset(reject_get=True)
    ok, msg = app.do_login(debug=False)
    chk(ok is True, "GET 被拒后应回退 POST 成功", msg)
    f = STATE["last_post"]
    chk(f["userId"] == USER and f["password"] == PWD, "POST 表单字段错", str(f))
    chk(f["passwordEncrypt"] == "false", "passwordEncrypt 应为 false")
    chk(f["service"] == "电信", "service 未带上", str(f))


@case
def test_fail_when_portal_down():
    app.config["portal_hosts"] = ["127.0.0.2"]  # 不可达
    try:
        ok, msg = app.do_login(debug=False)
        chk(ok is False, "门户不可达时不应报成功", msg)
        chk(msg == "portal unreachable", "应返回 unreachable 标记", msg)
    finally:
        app.config["portal_hosts"] = ["127.0.0.1"]


@case
def test_once_flow():
    reset()
    rc = app.cmd_once(debug=False)
    chk(rc == 0, "cmd_once 应返回 0", str(rc))
    chk(STATE["authed"] is True, "cmd_once 后应处于已认证")


@case
def test_backoff_calc():
    iv, mx = 30, 300
    seq = [min(mx, iv * (2 ** min(n, 4))) for n in range(1, 7)]
    chk(seq == [60, 120, 240, 300, 300, 300], "退避序列不符合预期", str(seq))


CURL_POST = r"""curl 'http://127.0.0.1:18011/eportal/InterFace.do?method=login' ^
  -H 'Accept: */*' ^
  -H 'Content-Type: application/x-www-form-urlencoded; charset=UTF-8' ^
  -H 'User-Agent: Mozilla/5.0' ^
  --data 'userId=340100199901011234&password=Test%40123456&service=%E7%94%B5%E4%BF%A1&queryString=wlanuserip%3D10.2.1.55%26wlanacip%3D10.2.255.1%26wlanacname%3DAXHU-AC-01&operatorPwd=&operatorUserId=&validcode=&passwordEncrypt=false' ^
  --compressed"""

CURL_POST_BASH = CURL_POST.replace("^", "\\")


CURL_GET = ("curl 'http://127.0.0.1:18011/eportal/portal/login?callback=dr1003&login_method=1"
            "&user_account=340100199901011234%40telecom&user_password=Test%40123456"
            "&wlan_user_ip=10.2.1.55&jsVersion=4.1.3' -H 'Accept: */*' -H 'User-Agent: Mozilla/5.0'")


@case
def test_parse_curl_post():
    req = app.parse_curl(CURL_POST_BASH)
    chk(req["method"] == "POST", "应识别为 POST", req["method"])
    chk("InterFace.do" in req["url"], "URL 解析错", req["url"])
    chk(req["data"] and "userId=" in req["data"], "表单数据丢失", str(req["data"]))
    chk("Content-Length" not in req["headers"], "Content-Length 应被剔除")
    chk(req["headers"].get("Content-Type", "").startswith("application/x-www-form-urlencoded"),
        "Content-Type 头丢失")


@case
def test_parse_curl_windows_caret():
    req = app.parse_curl(CURL_POST)  # Windows cmd 用 ^ 续行, 同样要能解析
    chk(req["method"] == "POST", "^ 续行解析失败", req["method"])
    chk("userId=" in (req["data"] or ""), "^ 续行表单丢失", str(req["data"]))


@case
def test_curl_get_replay_success():
    reset()
    req = app.parse_curl(CURL_GET)
    ok, msg = app.replay(req, debug=False)
    chk(ok is True, "GET curl 回放应成功", msg)
    chk(STATE["authed"] is True, "回放后应已认证")


@case
def test_curl_post_replay_success():
    reset()
    req = app.parse_curl(CURL_POST_BASH)
    ok, msg = app.replay(req, debug=False)
    chk(ok is True, "POST curl 回放应成功", msg)
    f = STATE["last_post"]
    chk(f.get("service") == "电信", "form 中文 service 解码错", str(f))


@case
def test_curl_bad_input():
    try:
        app.parse_curl("wget http://x/")
    except ValueError:
        return
    raise AssertionError("非 curl 命令应抛 ValueError")


def main():
    srv = HTTPServer(("127.0.0.1", PORT), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    apply_config()
    time.sleep(0.2)
    passed, failed = 0, []
    for fn in CASES:
        name = fn.__name__
        try:
            fn()
            passed += 1
            print("PASS  %s" % name)
        except AssertionError as e:
            failed.append(name)
            print("FAIL  %s -> %s" % (name, e))
        except Exception as e:
            failed.append(name)
            print("ERROR %s -> %r" % (name, e))
    srv.shutdown()
    print("\n%d passed, %d failed (共 %d)" % (passed, len(failed), len(CASES)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
