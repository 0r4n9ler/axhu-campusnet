#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""守护模式冒烟测试: 假 ePortal + 伪造 sleep, 跑 3 个循环后退出。"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import mock_eportal_test as m  # 复用假服务器
import axhu_login as app
import threading
from http.server import HTTPServer


def main():
    srv = HTTPServer(("127.0.0.1", m.PORT), m.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    m.apply_config()
    app.config["interval"] = 15

    state = {"n": 0}
    real_sleep = app.time.sleep

    def fake_sleep(sec):
        state["n"] += 1
        real_sleep(0.05)
        if state["n"] >= 3:
            raise KeyboardInterrupt
        if state["n"] == 2:          # 第二轮模拟掉线, 触发重新认证
            m.STATE["authed"] = False

    app.time.sleep = fake_sleep
    try:
        rc = app.cmd_daemon(debug=False)
    finally:
        app.time.sleep = real_sleep
        srv.shutdown()
    print("[smoke] cmd_daemon 返回 %s, 循环 %d 次, 认证状态=%s"
          % (rc, state["n"], m.STATE["authed"]))
    ok = rc == 0 and state["n"] >= 3 and m.STATE["authed"] is True
    print("[smoke] %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
