#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
脚本生成报文 vs 真实抓包报文 —— 逐参数对齐验证
================================================

不联网、不发包给学校。只是拿抓包器录到的真实登录请求,
跟 axhu_login.py 自己构造的请求逐参数比, 确认改出来的东西真的对得上。

真实样本来源:
    <抓包会话>/http/tx*/request.head.txt   (由 capture/axhu_capture.py 产生)
    默认找 capture/out/session_20261211_114117,
    也可以用环境变量 AXHU_CAPTURE_DIR 指向任意会话目录。

注意: 抓包样本含真实账号密码, 不随仓库分发。
      本脚本不在源码里硬编码任何凭据, 全部从样本报文现场解析;
      样本不存在时直接 SKIP(退出码 0), 不影响其他人跑测试。
"""

import importlib.util
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CAPTURE_SESSION = Path(
    os.environ.get("AXHU_CAPTURE_DIR")
    or (ROOT / "capture" / "out" / "session_20261211_114117")
)

results = []


def chk(cond, name, detail=""):
    results.append((bool(cond), name, detail))
    print(("PASS  " if cond else "FAIL  ") + name + (("   -> " + str(detail)) if detail and not cond else ""))
    return cond


def load_module():
    spec = importlib.util.spec_from_file_location("axhu_login", ROOT / "axhu_login.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def find_real_request():
    """从抓包会话里找出那条登录请求的原始请求行。"""
    hits = []
    if not CAPTURE_SESSION.exists():
        return hits
    for d in (CAPTURE_SESSION / "http").glob("tx*"):
        head = d / "request.head.txt"
        if not head.exists():
            continue
        text = head.read_text(encoding="utf-8", errors="replace")
        first = text.splitlines()[0] if text else ""
        if "/portal/login" in first:
            body = d / "response.body.txt"
            resp = body.read_text(encoding="utf-8", errors="replace") if body.exists() else ""
            hits.append((first, resp, d.name))
    return hits


def main():
    if not CAPTURE_SESSION.exists():
        print("[SKIP] 找不到抓包会话: %s" % CAPTURE_SESSION)
        print("       这条用例需要一份真实抓包样本才能比对。")
        print("       自己抓一份: capture\\axhu_capture.py start --layers 0,1")
        print("       然后指向它: set AXHU_CAPTURE_DIR=<会话目录>")
        print("       (样本含真实账号密码, 不要提交到仓库)")
        return 0

    real = find_real_request()
    chk(len(real) >= 1, "抓包里有真实登录请求", len(real))
    if not real:
        return 1

    real_line, real_resp, real_dir = real[0]
    print("\n真实请求: %s" % real_dir)
    print("  %s" % real_line[:160])
    print("  响应: %s\n" % real_resp.strip()[:120])

    chk("Portal协议认证成功" in real_resp, "真实请求是成功的那一条(否则不能当基准)")

    # ---- 解析真实参数 ----
    real_url = "http://" + real_line.split()[1]
    real_q = dict(parse_qsl(urlsplit(real_url).query, keep_blank_values=True))
    real_path = urlsplit(real_url).path

    # ---- 脚本构造 ----
    # 账号/密码/运营商全部从真实报文现场解析, 源码里不落任何凭据
    real_account = real_q.get("user_account", "")
    if "@" not in real_account:
        print("[SKIP] 样本里的 user_account 不带运营商后缀, 无法比对: %r" % real_account)
        return 0
    acct_user, _, acct_carrier = real_account.partition("@")
    real_pwd = real_q.get("user_password", "")

    m = load_module()
    m.config = dict(m.DEFAULTS)
    m.config.update({
        "username": acct_user,
        "password": real_pwd,
        "carrier": acct_carrier,
    })
    m.load_config = lambda p: m.config  # 防止被 config.json 覆盖

    # 用真实劫持 URL 的 queryString 作为输入(同样来自样本, 不硬编码)
    hijack_qs = real_q.get("queryString", "") or (
        "wlanacname=%s&wlanusermac=%s&wlanuserip=%s&wlanacip=%s"
        % (real_q.get("wlan_ac_name", ""), real_q.get("wlan_user_mac", ""),
           real_q.get("wlan_user_ip", ""), real_q.get("wlan_ac_ip", ""))
    )
    qs = hijack_qs.split("?", 1)[-1]
    # 让本机探测函数返回样本里的值, 避免真的去读网卡
    m.local_ip = lambda: real_q.get("wlan_user_ip", "0.0.0.0")
    m.local_mac = lambda: real_q.get("wlan_user_mac", "")
    url, p = m.build_login_url("10.2.255.26", qs)

    mine = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
    my_path = urlsplit(url).path

    print("\n--- 逐参数比对 ---")
    chk(my_path == real_path, "接口路径一致", "%s vs %s" % (my_path, real_path))

    # 可能变化但仍然合法的参数
    volatile = {"callback", "v"}

    all_keys = sorted(set(real_q) | set(mine))
    for k in all_keys:
        rv = real_q.get(k, "<缺失>")
        mv = mine.get(k, "<缺失>")
        if k in volatile:
            chk(k in mine and mine[k] != "<缺失>", "参数 %s 存在(值可变: 真实=%s 我方=%s)" % (k, rv, mv))
            continue
        chk(rv == mv, "参数 %s 一致" % k, "真实=%r 我方=%r" % (rv, mv))

    print("\n--- 关键字段明确断言 ---")
    chk(mine.get("user_account") == real_account,
        "user_account = 账号@运营商, 与真实报文一致(无 ',0,' 前缀)", mine.get("user_account"))
    chk(not mine.get("user_account", "").startswith(","),
        "user_account 确实没有逗号前缀", mine.get("user_account"))
    chk(mine.get("wlan_ac_name") == real_q.get("wlan_ac_name", ""),
        "wlan_ac_name 与真实报文一致", mine.get("wlan_ac_name"))
    chk(mine.get("wlan_ac_ip") == real_q.get("wlan_ac_ip", ""),
        "wlan_ac_ip 与真实报文一致", mine.get("wlan_ac_ip"))
    chk(mine.get("wlan_user_mac") == m.normalize_mac(real_q.get("wlan_user_mac", "")),
        "wlan_user_mac = 大写无分隔", mine.get("wlan_user_mac"))
    chk(mine.get("terminal_type") == "1", "terminal_type = 1", mine.get("terminal_type"))
    chk(mine.get("jsVersion") == "4.1.3", "jsVersion = 4.1.3", mine.get("jsVersion"))
    chk(mine.get("login_method") == "1", "login_method = 1", mine.get("login_method"))
    chk(url.count("lang=") == 2 and url.endswith("&lang=zh"),
        "lang 参数出现两次(zh-cn + zh)", url[-70:])

    # ---- MAC 归一化 ----
    print("\n--- MAC 归一化 ---")
    chk(m.normalize_mac("AABB-CCDD-EEFF") == "AABBCCDDEEFF",
        "AABB-CCDD-EEFF -> AABBCCDDEEFF", m.normalize_mac("AABB-CCDD-EEFF"))
    chk(m.normalize_mac("aa:bb:cc:dd:ee:ff") == "AABBCCDDEEFF",
        "aa:bb:cc:dd:ee:ff -> AABBCCDDEEFF", m.normalize_mac("aa:bb:cc:dd:ee:ff"))
    chk(m.normalize_mac("") == "", "空值不炸")
    chk(m.normalize_mac("garbage") == "", "非法值返回空", m.normalize_mac("garbage"))

    passed = sum(1 for r in results if r[0])
    print("\n" + "=" * 58)
    print("%d passed, %d failed" % (passed, len(results) - passed))
    print("=" * 58)
    if len(results) - passed:
        print("失败项:")
        for ok, name, detail in results:
            if not ok:
                print("  FAIL %s  %s" % (name, detail))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
