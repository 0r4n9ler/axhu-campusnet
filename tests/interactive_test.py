# -*- coding: utf-8 -*-
"""交互层（首次向导 / 主菜单 / 多账号）离线测试。

全部用 stub 模块，不发一个真实网络包、不碰真实 config.json。
跑法:
    python tests/interactive_test.py
"""

import io
import json
import os
import sys
import tempfile
import contextlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import interactive as it  # noqa: E402

PASS = []
FAIL = []


def chk(cond, name, detail=""):
    if cond:
        PASS.append(name)
    else:
        FAIL.append("%s  %s" % (name, detail))


# ---------------------------------------------------------------- stub 模块
class StubMod:
    """模拟 axhu_login 模块对外暴露的那几个函数。"""

    CARRIER_SUFFIX = {"telecom": "telecom", "mobile": "mobile",
                      "unicom": "unicom", "none": ""}

    def __init__(self, workdir, online=False, portal=True, login_ok=True,
                 login_msg="Portal协议认证成功！", ac_ip="10.2.255.105",
                 ac_name="BRAS"):
        self.BASE_DIR = workdir
        self.DEFAULT_CONFIG = os.path.join(workdir, "config.json")
        self.online = online
        self.portal = portal
        self.login_ok = login_ok
        self.login_msg = login_msg
        self.ac_ip = ac_ip
        self.ac_name = ac_name
        self.login_calls = 0
        self.config = {
            "username": "你的身份证号或账号",
            "password": "你的密码",
            "carrier": "telecom",
            "portal_hosts": ["10.2.255.26", "10.2.255.25"],
            "portal_port": 801,
            "portal_path": "/eportal",
            "account_prefix": "",
            "terminal_type": "1",
            "wlan_ac_ip": "",
            "wlan_ac_name": "",
            "wlan_user_mac": "",
            "js_version": "4.1.3",
            "log_file": os.path.join(workdir, "axhu_login.log"),
            "timeout": 1,
        }

    # --- 网络探测
    def local_ip(self):
        return "10.20.30.40"

    def local_mac(self):
        return "A1B2C3D4E5F6"

    def _smart_decode(self, raw):
        try:
            return raw.decode("utf-8")
        except Exception:
            return raw.decode("gbk", "replace")

    def is_online(self):
        if self.online:
            return True, ""
        # 未认证时只有门户真的可达，302 里才会带主机；否则返回空
        return False, ("http://10.2.255.26:801/eportal" if self.portal else "")

    def current_portal_host(self):
        return "10.2.255.26" if self.portal else None

    def discover_querystring(self):
        if not self.portal:
            return "", ""
        return ("wlanuserip=10.20.30.40&wlanacip=%s&wlanacname=%s&vlan=101"
                % (self.ac_ip, self.ac_name), "http://10.2.255.26:801/eportal/x")

    def portal_params_from_qs(self, qs):
        import urllib.parse
        d = urllib.parse.parse_qs(qs or "")
        g = lambda k, dft="": (d.get(k) or [dft])[0]
        return {
            "wlan_user_ip": g("wlanuserip"),
            "wlan_user_mac": self.local_mac(),
            "wlan_ac_ip": g("wlanacip") or self.ac_ip,
            "wlan_ac_name": g("wlanacname") or self.ac_name,
            "vlan": g("vlan"),
        }

    def portal_base(self, host=None):
        return "http://%s:801/eportal" % (host or self.config["portal_hosts"][0])

    # --- 认证
    def do_login(self, debug=False):
        self.login_calls += 1
        return (self.login_ok, self.login_msg)

    def verify_after_login(self, wait=3):
        return self.login_ok

    # --- 持久化
    def save_config(self, path=None):
        path = path or self.DEFAULT_CONFIG
        data = {}
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8-sig") as f:
                data = json.load(f)
        for k in ("username", "password", "carrier", "portal_hosts",
                  "wlan_ac_ip", "wlan_ac_name"):
            if k in self.config:
                data[k] = self.config[k]
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return path

    def read_config(self):
        with open(self.DEFAULT_CONFIG, "r", encoding="utf-8") as f:
            return json.load(f)


def run_with_input(mod, inputs, fn, *a, **kw):
    """把 inputs 塞成 stdin，跑 fn，吃掉输出。返回 (ret, 输出文本)。"""
    buf = io.StringIO()
    old_stdin = sys.stdin
    sys.stdin = io.StringIO("\n".join(inputs) + "\n")
    # 非 tty，prompt_password 会退回 ask()，不会卡 msvcrt
    try:
        with contextlib.redirect_stdout(buf):
            ret = fn(mod, *a, **kw)
    finally:
        sys.stdin = old_stdin
    return ret, buf.getvalue()


# ---------------------------------------------------------------- 用例
def test_mask_roundtrip():
    for pwd in ("888888", "Test@123456", "中文密码", ""):
        enc = it._mask(pwd)
        chk(it._unmask(enc) == pwd, "密码掩码往返一致: %r" % pwd, enc[:20])
    chk(it._mask("888888").startswith("b64:"), "掩码带 b64: 前缀")
    chk("888888" not in it._mask("888888"), "掩码后看不到明文")
    chk(it._unmask("") == "", "空掩码返回空")
    chk(it._unmask("明文") == "明文", "非 b64 前缀按明文处理(兼容手改)")


def test_profiles(tmp):
    mod = StubMod(tmp)
    data = it.load_profiles(mod)
    chk(data["profiles"] == [] and data["active"] == "", "初始档案为空")

    data, i = it.upsert_profile(mod, data, "13800000000", "888888", "telecom",
                                save_pwd=True, ok_result=True, label="主号")
    chk(len(data["profiles"]) == 1, "新增一条档案")
    chk(data["active"] == "13800000000", "新增后设为当前")
    chk(data["profiles"][0]["last_ok_at"], "记录最后成功时间")

    # 同账号同运营商再存一次：应更新而不是新增
    data, i = it.upsert_profile(mod, data, "13800000000", "999999", "telecom",
                                save_pwd=True)
    chk(len(data["profiles"]) == 1, "同账号同运营商不重复新增")
    chk(it._unmask(data["profiles"][0]["password"]) == "999999", "密码被更新")

    # 同账号不同运营商：算两条（可能真的换了套餐）
    data, i = it.upsert_profile(mod, data, "13800000000", "888888", "mobile",
                                save_pwd=True)
    chk(len(data["profiles"]) == 2, "同账号不同运营商算两条")

    # 不保存密码
    data, i = it.upsert_profile(mod, data, "13900000000", "x", "unicom", save_pwd=False)
    rec = [r for r in data["profiles"] if r["username"] == "13900000000"][0]
    chk(rec["password"] == "" and rec["save_password"] is False, "可选不保存密码")

    # 落盘 + 重新读
    mod2 = StubMod(tmp)
    re = it.load_profiles(mod2)
    chk(len(re["profiles"]) == 3, "档案已落盘并可重读", len(re["profiles"]))

    # 应用到运行配置
    rec_telecom = [r for r in re["profiles"] if r["carrier"] == "telecom"][0]
    it.apply_profile(mod2, rec_telecom)
    chk(mod2.config["username"] == "13800000000", "apply_profile 写账号")
    chk(mod2.config["password"] in ("888888", "999999"), "apply_profile 写密码")
    chk(mod2.config["carrier"] == "telecom", "apply_profile 写运营商")

    # 损坏文件兜底
    with open(it.profiles_path(mod2), "w", encoding="utf-8") as f:
        f.write("{坏掉的 json")
    chk(it.load_profiles(mod2)["profiles"] == [], "损坏档案文件不崩，返回空")


def test_probe_and_apply(tmp):
    mod = StubMod(tmp)
    env = it.probe_env(mod)
    chk(env["ip"] == "10.20.30.40", "探测到本机 IP")
    chk(env["mac"] == "A1B2C3D4E5F6", "探测到 MAC")
    chk(env["ac_ip"] == "10.2.255.105", "从未认证 302 抓到 AC IP")
    chk(env["ac_name"] == "BRAS", "从未认证 302 抓到 AC 名称")
    chk(env["vlan"] == "101", "抓到 VLAN")
    chk(env["portal_ok"] is True, "门户可达判定")
    chk(env["online"] is False, "在线状态判定")

    it.apply_env(mod, env)
    chk(mod.config["wlan_ac_ip"] == "10.2.255.105", "apply_env 写 AC IP")
    chk(mod.config["wlan_ac_name"] == "BRAS", "apply_env 写 AC 名称")

    # 门户不可达时不覆盖已有 AC 值
    mod2 = StubMod(tmp, portal=False)
    mod2.config["wlan_ac_ip"] = "10.9.9.9"
    env2 = it.probe_env(mod2)
    chk(env2["portal_ok"] is False, "门户不可达被识别")
    chk(mod2.config["wlan_ac_ip"] == "10.9.9.9", "不可达时不乱改已有 AC")


def test_try_connect_states(tmp):
    # 已在线
    mod = StubMod(tmp, online=True)
    st, msg = it.try_connect(mod, quiet=True)
    chk(st == "already", "已在线 → already", st)
    chk(mod.login_calls == 0, "已在线时不发认证包(防断网)")

    # 门户不可达
    mod = StubMod(tmp, online=False, portal=False)
    st, msg = it.try_connect(mod, quiet=True)
    chk(st == "no_portal", "门户不可达 → no_portal", st)
    chk(mod.login_calls == 0, "门户不可达时不发认证包")

    # 成功
    mod = StubMod(tmp, online=False, portal=True, login_ok=True)
    st, msg = it.try_connect(mod, quiet=True)
    chk(st == "ok", "认证成功 → ok", st)

    # 密码错误分诊
    mod = StubMod(tmp, online=False, portal=True, login_ok=False,
                  login_msg="用户密码错误，请检查")
    st, msg = it.try_connect(mod, quiet=True)
    chk(st == "bad_pass", "密码错误 → bad_pass", "%s / %s" % (st, msg))

    # 账号错误分诊
    mod = StubMod(tmp, online=False, portal=True, login_ok=False,
                  login_msg="该账号不存在")
    st, msg = it.try_connect(mod, quiet=True)
    chk(st in ("bad_account", "bad_pass"), "账号错误被识别", st)

    # 接口成功但外网未通
    mod = StubMod(tmp, online=False, portal=True, login_ok=True)
    mod.verify_after_login = lambda wait=3: False
    st, msg = it.try_connect(mod, quiet=True)
    chk(st == "fail", "接口成功但外网未通 → fail", st)


def test_scan_carrier(tmp):
    # 已在线：拒绝扫描（防自己踢自己）
    mod = StubMod(tmp, online=True)
    winner, msg = it.scan_carrier(mod)
    chk(winner is None, "已在线时拒绝运营商扫描")
    chk(mod.login_calls == 0, "拒绝扫描时一个包都没发")

    # 未在线：第二个运营商命中
    mod = StubMod(tmp, online=False, portal=True, login_ok=False)
    calls = {"n": 0}
    real = mod.do_login

    def fake_login(debug=False):
        calls["n"] += 1
        if calls["n"] == 2:          # mobile 命中
            return True, "认证成功"
        return False, "密码错误"

    mod.do_login = fake_login
    mod.verify_after_login = lambda wait=2: True
    winner, msg = it.scan_carrier(mod)
    chk(winner == "mobile", "扫描命中第二个运营商", str(winner))
    chk(calls["n"] == 2, "命中即停，不多试", calls["n"])

    # 全败要把原运营商还回去
    mod = StubMod(tmp, online=False, portal=True, login_ok=False)
    mod.config["carrier"] = "telecom"
    mod.do_login = lambda debug=False: (False, "密码错误")
    mod.verify_after_login = lambda wait=2: False
    winner, msg = it.scan_carrier(mod)
    chk(winner is None, "全败返回 None")
    chk(mod.config["carrier"] == "telecom", "全败后运营商回滚到原值", mod.config["carrier"])


def test_first_run(tmp):
    mod = StubMod(tmp, online=False, portal=True, login_ok=True)
    it.install_startup = lambda m: True          # 打桩，别真去动计划任务

    out = io.StringIO()
    old = sys.stdin
    sys.stdin = io.StringIO("\n".join([
        "13800000000",   # 账号
        "888888",        # 密码
        "",              # 再输一遍确认? 回车=是
        "888888",        # 再输一遍
        "2",             # 运营商 → 电信
        "n",             # 不装开机自启
    ]) + "\n")
    try:
        with contextlib.redirect_stdout(out):
            ret = it.first_run(mod)
    finally:
        sys.stdin = old

    text = out.getvalue()
    chk(ret is True, "首次向导返回 True")
    chk("环境体检" in text, "向导有环境步骤")
    chk(mod.config["username"] == "13800000000", "向导写入账号")
    chk(mod.config["password"] == "888888", "向导写入密码")
    chk(mod.config["carrier"] == "telecom", "向导写入运营商")
    chk(mod.config["wlan_ac_ip"] == "10.2.255.105", "向导自动写入 AC IP")

    saved = mod.read_config()
    chk(saved["username"] == "13800000000", "config.json 已落盘账号")
    chk(saved["carrier"] == "telecom", "config.json 已落盘运营商")

    prof = it.load_profiles(mod)
    chk(len(prof["profiles"]) == 1, "向导自动建了账号档案")
    chk(prof["profiles"][0].get("last_ok_at"), "首次连接成功记了时间")


def test_first_run_bad_password(tmp):
    mod = StubMod(tmp, online=False, portal=True, login_ok=False,
                  login_msg="密码错误")
    it.install_startup = lambda m: True

    ret, text = run_with_input(mod, [
        "13800000000", "888888", "", "888888", "2", "n",
    ], it.first_run)
    chk(ret is True, "密码错也能把配置存下来")
    chk("账号或密码不对" in text, "密码错给出了分诊提示")
    chk(mod.login_calls >= 1, "密码错时确实尝试过认证")


def test_first_run_no_portal(tmp):
    mod = StubMod(tmp, online=False, portal=False)
    ret, text = run_with_input(mod, [
        "y",             # 先保存账号，回学校再连
        "13800000000", "888888", "", "888888", "2",
    ], it.first_run)
    chk(ret is True, "不在校园网时也能保存配置")
    chk("没探测到校园网认证门户" in text, "给出了不在校园网的提示")
    chk(mod.login_calls == 0, "不在校园网时不发认证包")
    chk(mod.read_config()["username"] == "13800000000", "离线也能落盘")


def test_menu_exit(tmp):
    mod = StubMod(tmp, online=True)
    ret, text = run_with_input(mod, ["0"], it.menu)
    chk(ret == 0, "菜单选 0 正常退出")
    chk("立即连接" in text, "菜单渲染出选项")

    # 选 1 且已在线：不进认证
    mod = StubMod(tmp, online=True)
    ret, text = run_with_input(mod, ["1", ""], it.menu)
    chk(mod.login_calls == 0, "菜单选 1 但已在线时不发认证包")
    chk("已经在线" in text or "本来就在线" in text, "提示已在线")


def test_entry_initialized_detect(tmp):
    """run() 应根据配置是否填过决定走向导还是菜单。"""
    from types import SimpleNamespace
    mod = StubMod(tmp)
    # 未初始化 + force_setup → 必须走向导
    ok_called = {"n": 0}

    def fake_first_run(m):
        ok_called["n"] += 1
        return False

    it._enable_vt()
    orig_fr, orig_menu = it.first_run, it.menu
    it.first_run = fake_first_run
    it.menu = lambda m: 0
    try:
        ret, _ = run_with_input(mod, [], it.run, force_setup=True)
    finally:
        it.first_run, it.menu = orig_fr, orig_menu
    chk(ok_called["n"] == 1, "未初始化时进首次向导")

    # 已初始化 → 直接菜单
    mod.config["username"] = "13800000000"
    mod.config["password"] = "888888"
    hit = {"n": 0}
    it.menu = lambda m: hit.__setitem__("n", hit["n"] + 1) or 0
    orig_fr = it.first_run
    it.first_run = lambda m: (_ for _ in ()).throw(AssertionError("不该进向导"))
    try:
        run_with_input(mod, [], it.run)
    finally:
        it.first_run = orig_fr
    chk(hit["n"] == 1, "已初始化时直接进菜单")


def main():
    it._enable_vt()
    # 不真去跑 netsh wlan（Windows 上单次可能要 1-3 秒，累计会拖垮测试）
    it._wifi_info = lambda m: ("已连接", "AXHU-Student")
    test_mask_roundtrip()
    for name, fn in (("profiles", test_profiles),
                     ("probe", test_probe_and_apply),
                     ("connect", test_try_connect_states),
                     ("scan", test_scan_carrier),
                     ("first_run", test_first_run),
                     ("first_run_bad", test_first_run_bad_password),
                     ("first_run_offline", test_first_run_no_portal),
                     ("menu", test_menu_exit),
                     ("entry", test_entry_initialized_detect)):
        with tempfile.TemporaryDirectory() as tmp:
            fn(tmp)

    print("=" * 58)
    for p in PASS:
        print("PASS  %s" % p)
    if FAIL:
        print("-" * 58)
        for f in FAIL:
            print("FAIL  %s" % f)
    print("=" * 58)
    print("%d passed, %d failed (共 %d)" % (len(PASS), len(FAIL), len(PASS) + len(FAIL)))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
