#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AXHU 校园网认证抓包器 (AxhuCapture)
=====================================

目的: 在后台常驻, 用户切换/连接校园网并点"登录"的整个过程, 把网络交互
      一个字节不丢地落到磁盘, 事后可完整复原认证请求。

四层采集, 互不依赖, 单层失败不影响其他层:

  L0 portal_probe   HTTP 204 探测轮询 (默认 2s)
                    捕获 AC 劫持下发的 302 Location, 里面含
                    wlanuserip / wlanacip / wlanacname / usermac / vlan /
                    nasip 等全部接入参数 —— 这是最关键的"包的内容"
                    无需任何权限。

  L1 http_proxy     HTTP 透明代理 (默认 127.0.0.1:8899)
                    完整记录请求行 / 全部请求头 / 请求体 / 全部响应头 /
                    完整响应体, 同时存 原始字节(.bin) + 可读文本(.txt) +
                    hexdump。认证账号密码是明文 HTTP, 这里 100% 拿到。
                    无需任何权限。
                    为了让响应体可读, 默认把 Accept-Encoding 改写为
                    identity (可用 --keep-encoding 关闭)。

  L2 packet         pktmon 全量抓包 (系统自带, 需管理员)
                    落 .etl 并转 .pcap, 可用 Wireshark 打开。
                    非管理员时本层自动 SKIP 并在摘要里标注。

  L3 system         网络状态快照 (ipconfig / netsh wlan / arp / route /
                    netstat / dns), 内容变化才落新文件并追加变更时间线。
                    无需任何权限。

用法:
    python axhu_capture.py start                 # 前台跑 (看得到进度)
    python axhu_capture.py start --background    # 后台跑 (推荐, 会自己脱离)
    python axhu_capture.py status                # 看当前会话在干什么
    python axhu_capture.py stop                  # 停止并收尾(转 pcap / 出摘要)
    python axhu_capture.py export                # 对最近一次会话生成完整报告

输出目录结构:
    out/session_YYYYmmdd_HHMMSS/
      ├── manifest.json          会话元信息 / 各层状态
      ├── status.json            实时计数器 (给 status 命令读)
      ├── session.log            主日志
      ├── portal_probes.jsonl    L0: 每次探测的完整请求+响应
      ├── http/
      │   ├── index.jsonl        L1: 每条 HTTP 事务一行 JSON
      │   └── tx0001_.../        每个事务一个目录: req/resp 的头和体
      ├── packets/               L2: pktmon.etl + capture.pcap
      ├── system/                L3: 各种快照
      ├── CHANGES.md             网络状态变化时间线
      └── SUMMARY.md             收尾时自动生成的汇总 (含提取出的认证参数)
"""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from collections import defaultdict
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

APP_NAME = "AxhuCapture"
VERSION = "1.0"

def _ensure_utf8_console() -> None:
    """exe 中文输出防乱码: 把控制台代码页切成 65001, 退出还原。"""
    if os.name != "nt":
        return
    try:
        import atexit
        import ctypes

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


def _app_dir() -> Path:
    """数据目录: 源码运行时是脚本目录; 打包成 exe 后是 exe 所在目录。

    单文件模式下 __file__ 落在临时解压目录, 抓包结果会写入即删, 必须区分。
    """
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


ROOT = _app_dir()
OUT_ROOT = ROOT / "out"
ACTIVE_FILE = OUT_ROOT / ".active"

# ------------------------------------------------------------------ 基础设施

_log_lock = threading.Lock()
logger = logging.getLogger(APP_NAME)


def setup_logging(session_dir: Path, echo: bool) -> None:
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S")

    fh = logging.FileHandler(session_dir / "session.log", encoding="utf-8")
    fh.setFormatter(fmt)
    fh.setLevel(logging.DEBUG)
    logger.addHandler(fh)

    if echo:
        ch = logging.StreamHandler(sys.stdout)
        ch.setFormatter(fmt)
        try:
            ch.setLevel(logging.INFO)
        except Exception:
            pass
        logger.addHandler(ch)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def now_iso() -> str:
    return datetime.now().isoformat(timespec="milliseconds")


def hexdump(data: bytes, width: int = 16, limit: int | None = None) -> str:
    """标准 hexdump; limit 为最多输出的字节数(超出部分标注省略)。"""
    if limit is not None and len(data) > limit:
        head = data[:limit]
        body = hexdump(head, width)
        return body + "\n... [省略 %d 字节, 完整内容见 .bin 文件]" % (len(data) - limit)
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hexs = " ".join("%02x" % b for b in chunk).ljust(width * 3 - 1)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append("%08x  %s  |%s|" % (i, hexs, asc))
    return "\n".join(lines)


def try_decode(raw: bytes) -> str | None:
    """尽力把字节解成可读文本, 解不出返回 None。"""
    if not raw:
        return ""
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def dechunk(raw: bytes) -> bytes:
    """把 chunked 传输编码的 body 还原成原始 body。"""
    out = bytearray()
    pos = 0
    n = len(raw)
    while pos < n:
        eol = raw.find(b"\r\n", pos)
        if eol < 0:
            break
        size_line = raw[pos:eol].split(b";")[0].strip()
        try:
            size = int(size_line, 16)
        except ValueError:
            return raw  # 不是 chunked, 原样返回
        if size == 0:
            break
        start = eol + 2
        out += raw[start:start + size]
        pos = start + size + 2
    return bytes(out) if out else raw


def decompress(raw: bytes, encoding: str) -> bytes:
    enc = (encoding or "").lower()
    try:
        if "gzip" in enc:
            import gzip
            return gzip.decompress(raw)
        if "deflate" in enc:
            import zlib
            try:
                return zlib.decompress(raw)
            except zlib.error:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
        if "br" in enc:
            return raw  # 没有 brotli 依赖, 保留原样
    except Exception:
        pass
    return raw


# ------------------------------------------------------------------ 会话

class Session:
    """管理一个采集会话的输出目录、计数器、jsonl 写入。全部线程安全。"""

    def __init__(self, outdir: Path, echo: bool = True):
        self.dir = outdir
        self.dir.mkdir(parents=True, exist_ok=True)
        OUT_ROOT.mkdir(parents=True, exist_ok=True)
        for sub in ("http", "packets", "system"):
            (self.dir / sub).mkdir(exist_ok=True)
        self.lock = threading.Lock()
        self.counters: dict[str, int] = defaultdict(int)
        self.layer_state: dict[str, str] = {}
        self.started = datetime.now()
        self.stop_event = threading.Event()
        self.notes: list[str] = []

        setup_logging(self.dir, echo)
        (OUT_ROOT / ".active").write_text(str(self.dir), encoding="utf-8")

    # -- 写入 ---------------------------------------------------------
    def jsonl(self, rel: str, obj: dict) -> None:
        obj = dict(obj)
        obj.setdefault("ts", now_iso())
        line = json.dumps(obj, ensure_ascii=False, default=str)
        with self.lock:
            with open(self.dir / rel, "a", encoding="utf-8") as f:
                f.write(line + "\n")
                f.flush()

    def write_bytes(self, rel: str, data: bytes) -> Path:
        p = self.dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        with self.lock:
            p.write_bytes(data)
        return p

    def write_text(self, rel: str, text: str) -> Path:
        p = self.dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        with self.lock:
            p.write_text(text, encoding="utf-8", errors="replace")
        return p

    def append_md(self, rel: str, text: str) -> None:
        with self.lock:
            p = self.dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(p, "a", encoding="utf-8") as f:
                f.write(text)
                f.flush()

    def bump(self, key: str, n: int = 1) -> None:
        with self.lock:
            self.counters[key] += n

    def set_layer(self, name: str, state: str) -> None:
        with self.lock:
            self.layer_state[name] = state
        logger.info("采集层 %s -> %s", name, state)

    def note(self, text: str) -> None:
        with self.lock:
            self.notes.append(text)
        logger.warning("NOTE: %s", text)

    # -- 状态 ---------------------------------------------------------
    def flush_status(self) -> None:
        with self.lock:
            payload = {
                "pid": os.getpid(),
                "session": str(self.dir),
                "version": VERSION,
                "started": self.started.isoformat(timespec="seconds"),
                "uptime_s": round((datetime.now() - self.started).total_seconds(), 1),
                "counters": dict(self.counters),
                "layers": dict(self.layer_state),
                "notes": list(self.notes),
            }
        try:
            self.write_text("status.json", json.dumps(payload, ensure_ascii=False, indent=2))
        except Exception:
            pass

    def should_stop(self) -> bool:
        return self.stop_event.is_set() or (self.dir / "STOP").exists()


# ------------------------------------------------------------------ L0 劫持探测

PROBE_TARGETS = [
    "http://connect.rom.miui.com/generate_204",
    "http://www.gstatic.com/generate_204",
    "http://captive.apple.com/hotspot-detect.html",
    "http://connectivitycheck.platform.hicloud.com/generate_204",
]

QS_KEYS = [
    "wlanuserip", "wlanacip", "wlanacname", "wlanusermac", "usermac",
    "mac", "vlan", "vlanid", "nasip", "nasid", "ssid", "apmac",
    "userip", "useripv6", "t", "url",
]


def parse_querystring(text: str) -> dict:
    """从任意 URL / queryString 里抽取认证参数。"""
    out = {}
    if not text:
        return out
    q = text
    if "://" in q:
        q = urllib.parse.urlsplit(q).query
    for k, v in urllib.parse.parse_qsl(q, keep_blank_values=True):
        if k.lower() in QS_KEYS or k.lower().startswith("wlan"):
            out[k] = v
    if not out:
        for k, v in urllib.parse.parse_qsl(q, keep_blank_values=True):
            out[k] = v
    return out


class PortalProbe(threading.Thread):
    """L0: 周期性打 204 探测接口, 一旦被 AC 劫持立刻抓到完整 Location。"""

    def __init__(self, sess: Session, interval: float = 2.0, save_portal_page: bool = True,
                 targets: list | None = None):
        super().__init__(daemon=True, name="portal-probe")
        self.sess = sess
        self.interval = interval
        self.save_portal_page = save_portal_page
        self.targets = list(targets) if targets else list(PROBE_TARGETS)
        self._last_loc = None
        self._hits = 0
        self._portal_seen = set()

    def run(self) -> None:
        import requests  # 只在需要时导入, 缺失也不影响其他层
        self.sess.set_layer("portal_probe", "RUNNING(每 %.1fs)" % self.interval)
        first = True
        while not self.sess.should_stop():
            for url in self.targets:
                if self.sess.should_stop():
                    break
                rec = {
                    "probe": url,
                    "method": "GET",
                    "req_headers": {"User-Agent": "Mozilla/5.0 (capture)"},
                }
                try:
                    r = requests.get(
                        url, timeout=5, allow_redirects=False,
                        headers={"User-Agent": "Mozilla/5.0 (capture)",
                                 "Cache-Control": "no-cache"},
                    )
                    rec.update({
                        "status": r.status_code,
                        "resp_headers": dict(r.headers),
                        "location": r.headers.get("Location", ""),
                        "content_type": r.headers.get("Content-Type", ""),
                        "elapsed_ms": int(r.elapsed.total_seconds() * 1000),
                    })
                    body = r.content or b""
                    rec["body_len"] = len(body)
                    txt = try_decode(body) or ""
                    rec["body_preview"] = txt[:2000]

                    loc = rec["location"]
                    if loc:
                        params = parse_querystring(loc)
                        rec["location_params"] = params
                        if loc != self._last_loc:
                            self._last_loc = loc
                            self._hits += 1
                            self.sess.bump("probe_hijack_new")
                            logger.warning("== 捕获到新的劫持 Location ==")
                            logger.warning(loc)
                            self.sess.append_md("CHANGES.md",
                                "\n### %s  AC 劫持重定向\n\n```\n%s\n```\n\n参数: `%s`\n"
                                % (now_iso(), loc, json.dumps(params, ensure_ascii=False)))
                            # 完整 Location 单存一份
                            self.sess.write_text(
                                "portal_location_%02d.txt" % self._hits, loc + "\n")
                    else:
                        self.sess.bump("probe_direct")

                    # 门户页: body 里出现 eportal 就整页存下来
                    if "eportal" in txt.lower() or "锐捷" in txt or "Ruijie" in txt:
                        self.sess.bump("probe_portal_body")
                        key = (url, r.status_code)
                        if key not in self._portal_seen:
                            self._portal_seen.add(key)
                            self.sess.write_text(
                                "portal_page_%d.html" % len(self._portal_seen),
                                txt)
                        m = re.findall(r"https?://[^\s\"'<>]*eportal[^\s\"'<>]*", txt)
                        if m:
                            rec["portal_urls"] = sorted(set(m))[:10]

                except Exception as e:
                    rec.update({"error": "%s: %s" % (type(e).__name__, e)})
                    self.sess.bump("probe_error")

                # 顺手记录本机地址, 便于定位是哪块网卡
                try:
                    rec["local_ip"] = socket.gethostbyname(socket.gethostname())
                except Exception:
                    pass

                self.sess.jsonl("portal_probes.jsonl", rec)
                self.sess.bump("probe_total")
                time.sleep(self.interval / len(PROBE_TARGETS))
            if first:
                first = False

        self.sess.set_layer("portal_probe", "STOPPED(%d 次探测, %d 次新劫持)"
                            % (self.sess.counters["probe_total"], self._hits))


# ------------------------------------------------------------------ L1 HTTP 代理

HOP_BY_HOP = {
    "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
}

_PATH_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AxhuCap/" + VERSION
    sys_version = ""

    # 关掉默认 stderr 日志, 全部走 session.log
    def log_message(self, fmt, *args):
        logger.debug("proxy: " + (fmt % args))

    def log_error(self, fmt, *args):
        logger.debug("proxy-err: " + (fmt % args))

    # -- 入口 ---------------------------------------------------------
    def do_CONNECT(self):
        self._tunnel()

    def do_GET(self):
        self._forward()

    do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_PATCH = do_GET

    # -- 读取请求体 ---------------------------------------------------
    def _read_request_body(self) -> bytes:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            buf = bytearray()
            while True:
                line = self.rfile.readline()
                if not line:
                    break
                buf += line
                try:
                    size = int(line.split(b";")[0].strip(), 16)
                except ValueError:
                    break
                if size == 0:
                    while True:
                        t = self.rfile.readline()
                        buf += t
                        if t in (b"\r\n", b"\n", b""):
                            break
                    break
                buf += self.rfile.read(size)
                buf += self.rfile.readline()
            return bytes(buf)
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    # -- 拆目标 -------------------------------------------------------
    def _split_target(self):
        raw = self.path
        if raw.startswith("http://") or raw.startswith("https://"):
            sp = urllib.parse.urlsplit(raw)
            if sp.scheme != "http":
                return None, None, None, "proxy 不支持非 CONNECT 的 https"
            port = sp.port or 80
            path = urllib.parse.urlunsplit(("", "", sp.path or "/", sp.query, ""))
            return sp.scheme, sp.hostname, port, path
        host_hdr = self.headers.get("Host") or ""
        if not host_hdr:
            return None, None, None, "缺少 Host 头"
        h, _, p = host_hdr.partition(":")
        try:
            port = int(p) if p else 80
        except ValueError:
            port = 80
        return "http", h, port, raw

    # -- 事务落盘 -----------------------------------------------------
    def _dump_tx(self, seq, scheme, host, port, path, req_head, req_body,
                 resp_status, resp_head, resp_body, extra=None):
        label = _PATH_SAFE.sub("_", (path or "/").split("?")[0])[:60] or "root"
        rel = "http/tx%04d_%s_%s" % (seq, _PATH_SAFE.sub("_", host or "x")[:40], label)
        sess: Session = self.server.sess

        sess.write_text(rel + "/request.head.txt", req_head)
        sess.write_bytes(rel + "/request.body.bin", req_body or b"")
        rtxt = try_decode(req_body or b"")
        if rtxt is not None:
            sess.write_text(rel + "/request.body.txt", rtxt)
        sess.write_text(rel + "/request.hexdump.txt",
                        hexdump(req_body or b"", limit=64 * 1024))

        if resp_head:
            sess.write_text(rel + "/response.head.txt", resp_head)
            sess.write_bytes(rel + "/response.body.bin", resp_body or b"")
            # 还原: 去 chunked + 解压, 得到真正可读的响应体
            body = dechunk(resp_body or b"")
            enc = ""
            for line in (resp_head or "").splitlines():
                if line.lower().startswith("content-encoding:"):
                    enc = line.split(":", 1)[1].strip()
            body = decompress(body, enc)
            btxt = try_decode(body)
            if btxt is not None:
                sess.write_text(rel + "/response.body.txt", btxt)
            sess.write_text(rel + "/response.hexdump.txt", hexdump(resp_body or b"", limit=64 * 1024))

        # 全文进 index.jsonl (便于 grep / 导出)
        body_txt = try_decode(dechunk(resp_body or b"")) or ""
        req_txt = rtxt or ""
        rec = {
            "seq": seq,
            "method": self.command,
            "scheme": scheme,
            "host": host,
            "port": port,
            "url": "%s://%s:%s%s" % (scheme, host, port, path),
            "path": path,
            "req_headers": dict(self.headers),
            "req_body": req_txt,
            "req_body_len": len(req_body or b""),
            "status": resp_status,
            "resp_headers": resp_head,
            "resp_body_len": len(resp_body or b""),
            "resp_body": body_txt[:512 * 1024],
            "dir": rel,
        }
        if extra:
            rec.update(extra)
        sess.jsonl("http/index.jsonl", rec)
        sess.bump("http_tx")

        # 命中认证接口时立刻高亮
        low = (path or "").lower()
        if any(k in low for k in ("login", "interface.do", "portal")):
            logger.warning("== 抓到认证相关请求: %s %s%s -> %s",
                           self.command, host, path[:160], resp_status)
            sess.append_md("CHANGES.md",
                "\n### %s  认证请求 %s %s%s\n\n```\n%s\n```\n\n状态 %s\n"
                % (now_iso(), self.command, host, path[:300], req_head[:2000], resp_status))
        return rec

    # -- 通用转发 -----------------------------------------------------
    @staticmethod
    def _is_internal(host: str) -> bool:
        """内网/门户地址: 连不上时不能再往门户跳, 否则死循环。"""
        if not host:
            return False
        h = host.lower()
        if h in ("localhost", "127.0.0.1", "::1"):
            return True
        for pfx in ("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
                    "172.2", "172.30.", "172.31.", "169.254."):
            if h.startswith(pfx):
                return True
        return False

    def _redirect(self, url: str):
        body = ("<html><meta charset='utf-8'><body style='font-family:system-ui;padding:24px'>"
                "<p>未认证, 正在跳转到校园网门户...</p>"
                "<p><a href='%s'>若没有自动跳转, 点这里</a></p></body></html>" % url).encode("utf-8")
        try:
            self.send_response(302)
            self.send_header("Location", url)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
        except Exception:
            pass
        self.close_connection = True

    def _forward(self):
        scheme, host, port, path = self._split_target()
        if scheme is None:
            self._fail(400, path or "bad target")
            return

        req_body = self._read_request_body()
        req_line = "%s %s HTTP/1.1\r\n" % (self.command, path)
        hdrs = []
        for k, v in self.headers.items():
            lk = k.lower()
            if lk in HOP_BY_HOP:
                continue
            if lk == "accept-encoding" and not self.server.keep_encoding:
                continue  # 下面统一注入 identity
            hdrs.append("%s: %s" % (k, v))
        if not self.server.keep_encoding:
            hdrs.append("Accept-Encoding: identity")
        hdrs.append("Connection: close")
        if req_body:
            hdrs.append("Content-Length: %d" % len(req_body))
        req_head = req_line + "\r\n".join(hdrs) + "\r\n\r\n"

        try:
            # 未认证时外网连接会一直挂着, 超时短一点, 免得浏览器像卡死
            sock = socket.create_connection((host, port), timeout=5)
        except OSError as e:
            # 未认证时外网不可达是正常现象
            sess: Session = self.server.sess
            sess.bump("http_unreachable")
            sess.jsonl("http/index.jsonl", {
                "method": self.command, "url": "%s://%s:%s%s" % (scheme, host, port, path),
                "req_headers": dict(self.headers), "req_body": try_decode(req_body),
                "error": "connect failed: %s" % e,
            })
            # 复刻 AC 的劫持行为: 外网不通就把你送到门户, 这样设了代理也能正常登录
            portal = getattr(self.server, "portal_url", "")
            if portal and not self._is_internal(host):
                sess.bump("http_portal_redirect")
                logger.warning("外网不可达(%s), 按未认证处理, 302 到门户", host)
                sess.append_md("CHANGES.md",
                    "\n### %s  未认证: 外网不可达, 已跳转门户\n\n`%s` -> `%s`\n"
                    % (now_iso(), host, portal))
                self._redirect(portal)
                return
            self._fail(502, "目标不可达: %s:%s  %s" % (host, port, e))
            return

        try:
            sock.sendall(req_head.encode("latin-1", "replace") + req_body)
            status, resp_head, resp_body = self._read_response(sock)
            sock.close()
        except Exception as e:
            try:
                sock.close()
            except Exception:
                pass
            self._fail(502, "转发失败: %s" % e)
            return

        seq = self.server.next_seq()
        self._dump_tx(seq, scheme, host, port, path, req_head, req_body,
                      status, resp_head, resp_body)

        # 回写给客户端: 头部原样(仅把 Connection 改 close), body 原样
        head_out = resp_head
        head_out = re.sub(r"(?im)^connection:.*$", "Connection: close", head_out)
        if not re.search(r"(?im)^connection:", head_out):
            head_out = head_out.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n", 1)
        try:
            self.wfile.write(head_out.encode("latin-1", "replace"))
            if self.command != "HEAD" and resp_body:
                self.wfile.write(resp_body)
            self.wfile.flush()
        except Exception:
            pass
        self.close_connection = True

    # -- 读响应 -------------------------------------------------------
    def _read_response(self, sock):
        """返回 (status:int, head:str, body:bytes)。支持 Content-Length / chunked / EOF 三种。"""
        sock.settimeout(15)
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(8192)
            if not chunk:
                break
            buf += chunk
            if len(buf) > 2 << 20:
                break
        idx = buf.find(b"\r\n\r\n")
        if idx < 0:
            head = bytes(buf).decode("latin-1")
            return 0, head, b""
        head = bytes(buf[:idx + 4]).decode("latin-1")
        body = bytearray(buf[idx + 4:])

        try:
            status = int(head.split(" ")[1])
        except Exception:
            status = 0

        hl = head.lower()
        if "transfer-encoding:" in hl and "chunked" in hl:
            # 一直读到 0 块结束
            while True:
                body += self._recv_more(sock)
                if self._chunk_complete(bytes(body)):
                    break
        else:
            cl = None
            for line in hl.split("\r\n"):
                if line.startswith("content-length:"):
                    try:
                        cl = int(line.split(":", 1)[1].strip())
                    except ValueError:
                        cl = None
            if cl is not None:
                while len(body) < cl:
                    more = self._recv_more(sock)
                    if not more:
                        break
                    body += more
            else:
                # 无长度: 读到对端关闭
                while True:
                    more = self._recv_more(sock)
                    if not more:
                        break
                    body += more
        return status, head, bytes(body)

    @staticmethod
    def _recv_more(sock) -> bytes:
        try:
            return sock.recv(65536)
        except socket.timeout:
            return b""
        except OSError:
            return b""

    @staticmethod
    def _chunk_complete(data: bytes) -> bool:
        pos = 0
        n = len(data)
        while pos < n:
            eol = data.find(b"\r\n", pos)
            if eol < 0:
                return False
            try:
                size = int(data[pos:eol].split(b";")[0].strip(), 16)
            except ValueError:
                return False
            if size == 0:
                return True
            nxt = eol + 2 + size + 2
            if nxt > n:
                return False
            pos = nxt
        return False

    # -- CONNECT 隧道 -------------------------------------------------
    def _tunnel(self):
        host, _, ps = self.path.partition(":")
        try:
            port = int(ps) if ps else 443
        except ValueError:
            port = 443
        sess: Session = self.server.sess
        seq = self.server.next_seq()
        started = time.time()
        try:
            up = socket.create_connection((host, port), timeout=10)
        except OSError as e:
            self._fail(502, "CONNECT 失败 %s:%s %s" % (host, port, e))
            sess.jsonl("http/index.jsonl", {
                "seq": seq, "method": "CONNECT", "host": host, "port": port,
                "error": str(e)})
            return

        self.send_response(200, "Connection Established")
        self.send_header("Proxy-Agent", self.server_version)
        self.end_headers()
        try:
            self.wfile.flush()
        except Exception:
            pass

        up_bytes = down_bytes = 0

        def pump(src, dst, counting):
            nonlocal up_bytes, down_bytes
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
                    if counting == "up":
                        up_bytes += len(data)
                    else:
                        down_bytes += len(data)
            except Exception:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except Exception:
                    pass

        t = threading.Thread(target=pump, args=(up, self.connection, "up"), daemon=True)
        t.start()
        pump(self.connection, up, "down")
        t.join(timeout=3)
        try:
            up.close()
        except Exception:
            pass
        sess.jsonl("http/index.jsonl", {
            "seq": seq, "method": "CONNECT", "host": host, "port": port,
            "tunnel": True, "up_bytes": up_bytes, "down_bytes": down_bytes,
            "duration_ms": int((time.time() - started) * 1000),
            "note": "TLS 隧道, 内容是加密的, 只记录字节量与目标; 不做中间人解密",
        })
        sess.bump("http_tunnel")
        self.close_connection = True

    # -- 错误页 -------------------------------------------------------
    def _fail(self, code: int, msg: str):
        body = (
            "<html><meta charset='utf-8'><body style='font-family:system-ui;padding:24px'>"
            "<h3>AXHU 抓包代理</h3><p>%s</p>"
            "<p style='color:#666'>该请求已记录到抓包会话目录。若你在校园网未认证状态,"
            "请直接在浏览器打开 <code>http://10.2.255.26:801/eportal/</code> 手动登录,"
            "代理会完整记录整个登录过程。</p></body></html>" % msg
        ).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
        except Exception:
            pass
        self.close_connection = True


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, sess: Session, keep_encoding: bool = False,
                 portal_url: str = ""):
        self.sess = sess
        self.keep_encoding = keep_encoding
        self.portal_url = portal_url
        self._seq = 0
        self._seq_lock = threading.Lock()
        super().__init__(addr, ProxyHandler)

    def next_seq(self) -> int:
        with self._seq_lock:
            self._seq += 1
            return self._seq


class HttpProxyLayer(threading.Thread):
    def __init__(self, sess: Session, host: str, port: int, keep_encoding: bool,
                 portal_url: str = ""):
        super().__init__(daemon=True, name="http-proxy")
        self.sess = sess
        self.host = host
        self.port = port
        self.keep_encoding = keep_encoding
        self.portal_url = portal_url
        self.server = None

    def run(self) -> None:
        try:
            self.server = ProxyServer((self.host, self.port), self.sess,
                                      self.keep_encoding, self.portal_url)
        except OSError as e:
            self.sess.set_layer("http_proxy", "FAILED(端口 %d 占用: %s)" % (self.port, e))
            self.sess.note("HTTP 代理启动失败(端口 %d): %s" % (self.port, e))
            return
        self.sess.set_layer("http_proxy", "RUNNING(监听 %s:%d)" % (self.host, self.port))
        logger.info("代理已就绪: 把浏览器/系统代理指向 %s:%d 即可完整抓认证包",
                    self.host, self.port)
        try:
            self.server.serve_forever(poll_interval=0.3)
        except Exception as e:
            logger.exception("代理异常: %s", e)
        finally:
            try:
                self.server.server_close()
            except Exception:
                pass
            self.sess.set_layer("http_proxy", "STOPPED(%d 事务)" % self.sess.counters["http_tx"])

    def shutdown(self) -> None:
        if self.server:
            try:
                self.server.shutdown()
            except Exception:
                pass


# ------------------------------------------------------------------ 系统代理开关

PROXY_BACKUP = OUT_ROOT / ".proxy_backup.json"


class SystemProxy:
    """改注册表挂载系统 HTTP 代理, 退出时还原。只动 HKCU, 不需要管理员。"""

    REG = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    NAMES = ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL")

    def __init__(self):
        self.backup: dict = {}
        self.active = False

    def _read(self) -> dict:
        import winreg
        out = {}
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.REG, 0, winreg.KEY_READ) as k:
                for name in self.NAMES:
                    try:
                        v, t = winreg.QueryValueEx(k, name)
                        out[name] = [v, t]
                    except OSError:
                        pass
        except Exception:
            pass
        return out

    def enable(self, server: str) -> bool:
        if os.name != "nt":
            return False
        try:
            import winreg
            self.backup = self._read()
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.REG, 0,
                                winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, server)
                winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, "<local>")
                try:
                    winreg.DeleteValue(k, "AutoConfigURL")
                except OSError:
                    pass
            self._refresh()
            self.active = True
            try:
                OUT_ROOT.mkdir(parents=True, exist_ok=True)
                PROXY_BACKUP.write_text(json.dumps(self.backup, ensure_ascii=False),
                                        encoding="utf-8")
            except Exception:
                pass
            return True
        except Exception as e:
            logger.error("设置系统代理失败: %s", e)
            return False

    def restore(self) -> bool:
        if os.name != "nt":
            return False
        backup = self.backup
        if not backup:
            try:
                backup = json.loads(PROXY_BACKUP.read_text(encoding="utf-8"))
            except Exception:
                backup = {}
                if not self.active:
                    # 没有任何可还原的东西, 且我们也没写过: 什么都不做
                    return True
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.REG, 0,
                                winreg.KEY_SET_VALUE) as k:
                # 先清掉我们可能写过的项
                for name in self.NAMES:
                    try:
                        winreg.DeleteValue(k, name)
                    except OSError:
                        pass
                for name, (val, typ) in backup.items():
                    winreg.SetValueEx(k, name, 0, typ, val)
                if "ProxyEnable" not in backup:
                    winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            self._refresh()
            self.active = False
            PROXY_BACKUP.unlink(missing_ok=True)
            return True
        except Exception as e:
            logger.error("还原系统代理失败: %s", e)
            return False

    @staticmethod
    def _refresh():
        try:
            ctypes.windll.wininet.InternetSetOptionW(0, 39, 0, 0)  # SETTINGS_CHANGED
            ctypes.windll.wininet.InternetSetOptionW(0, 37, 0, 0)  # REFRESH
        except Exception:
            pass


# ------------------------------------------------------------------ L2 pktmon

PKTMON_FILTERS = [
    ("cap-portal", ["-t", "TCP", "-p", "801"]),
    ("cap-http", ["-t", "TCP", "-p", "80"]),
    ("cap-http-alt", ["-t", "TCP", "-p", "8080"]),
    ("cap-dns", ["-t", "UDP", "-p", "53"]),
    ("cap-dhcp", ["-t", "UDP", "-p", "67"]),
    ("cap-dhcp2", ["-t", "UDP", "-p", "68"]),
]


class PktMonLayer(threading.Thread):
    """L2: 用系统自带 pktmon 抓全量包。需要管理员。"""

    def __init__(self, sess: Session, enabled: bool):
        super().__init__(daemon=True, name="pktmon")
        self.sess = sess
        self.enabled = enabled
        self.running = False
        self.etl = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "PktMon.etl"

    def _run(self, args, timeout=25):
        # 不指定 encoding, 走系统默认(中文 Windows = cp936), 避免中文报错信息乱码
        return subprocess.run(["pktmon"] + args, capture_output=True,
                              text=True, timeout=timeout, errors="replace")

    def run(self) -> None:
        if not self.enabled:
            self.sess.set_layer("packet", "SKIPPED(--no-packet)")
            return
        if not is_admin():
            self.sess.set_layer("packet", "SKIPPED(需管理员权限)")
            self.sess.note("pktmon 需要管理员权限。以管理员身份重跑可额外获得全量 pcap; "
                           "但认证包的全部明文内容 L0/L1 两层已经能拿到, 不影响分析。")
            return
        try:
            self._run(["filter", "remove"])
            added = []
            for name, args in PKTMON_FILTERS:
                r = self._run(["filter", "add", name] + args)
                if r.returncode == 0:
                    added.append(name)
            self.sess.write_text("packets/pktmon_filters.txt",
                                 "\n".join("filter add %s %s" % (n, " ".join(a))
                                           for n, a in PKTMON_FILTERS
                                           if n in added) + "\n")
            # --pkt-size 0 = 不截断, 完整包
            r = self._run(["start", "--etw", "--pkt-size", "0"], timeout=40)
            if r.returncode != 0:
                self.sess.set_layer("packet", "FAILED(%s)" % (r.stderr or r.stdout).strip()[:120])
                return
            self.running = True
            self.sess.set_layer("packet", "RUNNING(%d 条过滤器, 不截断)" % len(added))
            logger.info("pktmon 已启动, ETL: %s", self.etl)
        except Exception as e:
            self.sess.set_layer("packet", "FAILED(%s)" % e)
            return

        while not self.sess.should_stop():
            time.sleep(0.5)

    def finish(self) -> None:
        """停止 pktmon 并把 ETL 转成 pcap。"""
        if not self.running:
            return
        try:
            self._run(["stop"], timeout=40)
            self.running = False
        except Exception as e:
            logger.error("pktmon stop 失败: %s", e)
        pcap = self.sess.dir / "packets" / "capture.pcap"
        etl_copy = self.sess.dir / "packets" / "pktmon.etl"
        try:
            if self.etl.exists():
                shutil.copy2(self.etl, etl_copy)
                size = etl_copy.stat().st_size
                if size < 4096:
                    self.sess.set_layer("packet", "DONE(ETL 仅 %d 字节, 期间没抓到匹配流量)" % size)
                    return
                r = self._run(["etl2pcap", str(etl_copy), "-o", str(pcap)], timeout=180)
                if pcap.exists():
                    self.sess.set_layer("packet", "DONE(%s, %.1f KB)"
                                        % (pcap.name, pcap.stat().st_size / 1024))
                else:
                    self.sess.set_layer("packet", "DONE(ETL 已保留, 转 pcap 失败: %s)"
                                        % (r.stderr or r.stdout)[:100])
            else:
                self.sess.set_layer("packet", "DONE(未生成 ETL)")
        except Exception as e:
            self.sess.set_layer("packet", "DONE(收尾异常 %s, ETL 已保留)" % e)


# ------------------------------------------------------------------ L3 系统快照

SYSTEM_CMDS = {
    "ipconfig_all": ["ipconfig", "/all"],
    "wlan_iface": ["netsh", "wlan", "show", "interfaces"],
    "wlan_networks": ["netsh", "wlan", "show", "networks", "mode=bssid"],
    "arp": ["arp", "-a"],
    "route": ["route", "print", "-4"],
    "netstat": ["netstat", "-ano", "-p", "tcp"],
    "dns": ["ipconfig", "/displaydns"],
}

# 这些项天然高频变化(临时连接、DNS 缓存), 不参与"变化告警",
# 只在会话开始和每 SLOW_EVERY 秒抓一次, 避免把真正有用的变化淹掉
SYSTEM_SLOW = {"netstat", "dns"}
SLOW_EVERY = 30.0


def smart_decode(raw: bytes) -> str:
    """Windows 中文系统的命令输出是 GBK, 先试 UTF-8 再回退 GBK。"""
    if not raw:
        return ""
    for enc in ("utf-8", "gbk"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def run_cmd(cmd, timeout=12) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
        out = smart_decode(r.stdout or b"")
        if r.stderr:
            out += "\n[stderr] " + smart_decode(r.stderr)
        return out
    except Exception as e:
        return "[执行失败] %s: %s" % (" ".join(cmd), e)


# 各快照的"关键字段指纹": 只有这些变了才算网络状态真的变了。
# 租约过期时间、信号强度、临时端口这些高频抖动不参与判定。
def fingerprint(name: str, text: str) -> str:
    lines = [l.strip() for l in text.splitlines()]
    if name == "ipconfig_all":
        key = ("IPv4", "默认网关", "DHCP 服务器", "物理地址", "媒体状态",
               "适配器", "子网掩码", "自动配置")
        keep = [l for l in lines if any(k in l for k in key)]
        keep = [re.sub(r"\(首选\)|\(Prefer\)", "", l) for l in keep]
    elif name == "wlan_iface":
        key = ("SSID", "BSSID", "状态", "物理地址", "身份验证", "连接模式")
        keep = [l for l in lines if any(k in l for k in key)]
    elif name == "wlan_networks":
        keep = sorted(set(re.findall(r"SSID\s+\d+\s*:\s*(\S+)", text)))
    elif name == "arp":
        keep = sorted(set("%s|%s" % (m[0], m[1].lower())
                          for m in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})", text)))
    elif name == "route":
        keep = sorted(set(l for l in lines if re.match(r"\d+\.\d+\.\d+\.\d+", l)))
    else:
        keep = ["<%d lines>" % len(lines)]
    return "\n".join(keep)


class SystemLayer(threading.Thread):
    """L3: 网络配置快照, 变化才落新文件, 并写变更时间线。"""

    def __init__(self, sess: Session, interval: float = 5.0):
        super().__init__(daemon=True, name="system")
        self.sess = sess
        self.interval = interval
        self.last: dict[str, str] = {}
        self.fps: dict[str, str] = {}
        self.seq = 0

    def run(self) -> None:
        self.sess.set_layer("system", "RUNNING(每 %.0fs)" % self.interval)
        first = True
        last_slow = 0.0
        while not self.sess.should_stop():
            self.seq += 1
            stamp = datetime.now().strftime("%H%M%S")
            changed = []
            slow_due = first or (time.time() - last_slow >= SLOW_EVERY)
            if slow_due:
                last_slow = time.time()
            for name, cmd in SYSTEM_CMDS.items():
                if name in SYSTEM_SLOW and not slow_due:
                    continue
                text = run_cmd(cmd)
                fp = fingerprint(name, text)
                is_new = first or self.fps.get(name) != fp
                if is_new:
                    self.fps[name] = fp
                    self.last[name] = text
                    self.sess.write_text("system/%s_%s.txt" % (name, stamp), text)
                    if name not in SYSTEM_SLOW:
                        changed.append(name)
                    self.sess.bump("system_snapshot")
                elif slow_due and name in SYSTEM_SLOW:
                    self.last[name] = text
                    self.sess.write_text("system/%s_%s.txt" % (name, stamp), text)
            if first:
                self.sess.append_md("CHANGES.md",
                    "# 网络状态变化时间线\n\n## %s  会话开始\n\n初始快照: %s\n\n"
                    % (now_iso(), ", ".join(sorted(SYSTEM_CMDS))))
                self._extract_key_facts(stamp)
            elif changed:
                self.sess.append_md("CHANGES.md",
                    "## %s  变化: %s\n\n```\n%s\n```\n"
                    % (now_iso(), ", ".join(changed),
                       self._diff_summary(changed)))
                self.sess.bump("system_change")
                logger.warning("网络状态变化: %s", ", ".join(changed))
                self._extract_key_facts(stamp)
            first = False
            # 分段睡眠, 保证 stop 及时
            for _ in range(int(self.interval * 2)):
                if self.sess.should_stop():
                    break
                time.sleep(0.5)
        self.sess.set_layer("system", "STOPPED(%d 次快照, %d 次变化)"
                            % (self.sess.counters["system_snapshot"],
                               self.sess.counters["system_change"]))

    def _diff_summary(self, changed) -> str:
        parts = []
        for name in changed:
            text = self.last.get(name, "")
            if name == "wlan_iface":
                keep = [l.strip() for l in text.splitlines()
                        if any(k in l for k in ("SSID", "BSSID", "状态", "信号", "身份验证", "物理地址"))]
                parts.append("[wlan] " + " | ".join(keep[:8]))
            elif name == "ipconfig_all":
                keep = [l.strip() for l in text.splitlines()
                        if any(k in l for k in ("IPv4", "子网掩码", "默认网关", "DHCP 服务器", "物理地址"))]
                parts.append("[ip] " + " | ".join(keep[:10]))
            else:
                parts.append("[%s] 已存 system/%s_*.txt" % (name, name))
        return "\n".join(parts)

    def _extract_key_facts(self, stamp: str) -> None:
        """从快照里抽 SSID / 本机 IP / 网关 / MAC, 写一行到 facts.jsonl。"""
        facts = {"snapshot": stamp}
        wlan = self.last.get("wlan_iface", "")
        m = re.search(r"(?<!B)SSID\s*:\s*(.+)", wlan)
        if m:
            facts["ssid"] = m.group(1).strip()
        m = re.search(r"BSSID\s*:\s*([0-9a-fA-F:-]{11,})", wlan)
        if m:
            facts["bssid"] = m.group(1).strip()
        m = re.search(r"物理地址\s*:\s*([0-9a-fA-F:-]{11,})", wlan)
        if m:
            facts["wlan_mac"] = m.group(1).strip().lower().replace("-", ":")
        ip = self.last.get("ipconfig_all", "")
        # 按适配器分段: 一台机器上有一堆虚拟网卡(VirtualBox/VMware/WSL/Hyper-V),
        # 必须取"有默认网关"的那一段, 才是真正上网的网卡
        ipv4 = gateway = dhcp = None
        for seg in re.split(r"\r?\n\s*\r?\n", ip):
            if "网关" not in seg:
                continue
            g = re.search(r"默认网关[^:：\n]*[:：]\s*([0-9]+\.[0-9.]+)", seg)
            if not g:
                continue
            m = re.search(r"IPv4[^:：\n]*[:：]\s*([0-9]+\.[0-9.]+)", seg)
            if m:
                ipv4 = m.group(1)
                gateway = g.group(1)
                d = re.search(r"DHCP 服务器[^:：\n]*[:：]\s*([0-9]+\.[0-9.]+)", seg)
                dhcp = d.group(1) if d else None
                break
        if not ipv4:
            m = re.search(r"IPv4[^:：\n]*[:：]\s*([0-9]+\.[0-9.]+)", ip)
            ipv4 = m.group(1) if m else None
        if ipv4:
            facts["ipv4"] = ipv4
        if gateway:
            facts["gateway"] = gateway
        if dhcp:
            facts["dhcp"] = dhcp
        self.sess.jsonl("facts.jsonl", facts)


# ------------------------------------------------------------------ 导出/摘要

LOGIN_KEYS = ("user_account", "user_password", "userId", "password", "service",
              "queryString", "passwordEncrypt", "jsVersion", "wlan_user_ip",
              "wlan_user_mac", "wlan_ac_ip", "wlan_ac_name", "validcode",
              "login_method", "terminal_type")


def _clip(text: str, n: int) -> str:
    """摘要里只放前 n 个字符, 超出给出去哪看完整内容。"""
    if len(text) <= n:
        return text
    return text[:n] + "\n... [已截断, 共 %d 字符, 完整内容见同目录的 .txt / .bin 文件]" % len(text)


def load_jsonl(path: Path) -> list[dict]:
    out = []
    if not path.exists():
        return out
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def export_session(sess_dir: Path) -> Path:
    """扫描会话目录, 生成 SUMMARY.md + 可直接回放的 curl 夹具。"""
    probes = load_jsonl(sess_dir / "portal_probes.jsonl")
    http_tx = load_jsonl(sess_dir / "http" / "index.jsonl")
    facts = load_jsonl(sess_dir / "facts.jsonl")

    lines = []
    add = lines.append
    add("# AXHU 抓包会话汇总\n")
    add("会话目录: `%s`  " % sess_dir)
    add("导出时间: %s\n" % now_iso())

    try:
        st = json.loads((sess_dir / "status.json").read_text(encoding="utf-8"))
        add("## 采集统计\n")
        add("| 项 | 值 |")
        add("|---|---|")
        add("| 起止 | %s / 运行 %.1fs |" % (st.get("started"), st.get("uptime_s", 0)))
        for k, v in (st.get("counters") or {}).items():
            add("| %s | %s |" % (k, v))
        add("")
        add("### 各层状态\n")
        for k, v in (st.get("layers") or {}).items():
            add("- **%s**: %s" % (k, v))
        add("")
    except Exception:
        pass

    # ---- 接入参数 ----
    add("## 一、AC 下发的接入参数 (L0 捕获)\n")
    locs = []
    for p in probes:
        loc = p.get("location") or ""
        if loc and loc not in [x[0] for x in locs]:
            locs.append((loc, p.get("ts"), p.get("location_params") or {}))
    if locs:
        for i, (loc, ts, params) in enumerate(locs, 1):
            add("### Location #%d  (%s)\n" % (i, ts))
            add("```\n%s\n```\n" % loc)
            if params:
                add("| 参数 | 值 |")
                add("|---|---|")
                for k, v in params.items():
                    add("| `%s` | `%s` |" % (k, v))
                add("")
    else:
        add("未捕获到 AC 劫持重定向。可能原因: 抓包期间网络已认证(直接 204), "
            "或探测地址在当前网络不被劫持。\n")
        add("> 判定依据: L0 记录 %d 条探测, 其中 %d 条直通(204), %d 条报错。\n"
            % (len(probes),
               sum(1 for p in probes if p.get("status") == 204),
               sum(1 for p in probes if p.get("error"))))

    # ---- 认证请求 ----
    add("## 二、认证请求原文 (L1 捕获)\n")
    auth = []
    for t in http_tx:
        path = (t.get("path") or "").lower()
        if any(k in path for k in ("login", "interface.do", "portal", "eportal")):
            auth.append(t)

    # 把"最像真正登录请求"的排前面: AXHU 实际用的是 /portal/login, 优先它
    def _auth_rank(t):
        p = (t.get("path") or "").lower()
        s = 0
        if "/portal/login" in p:
            s += 12
        elif "interface.do" in p:
            s += 6
        elif "login" in p:
            s += 4
        if t.get("req_body"):
            s += 4
        if (t.get("method") or "").upper() == "POST":
            s += 2
        return -s

    auth.sort(key=_auth_rank)
    if auth:
        for t in auth[:20]:
            add("### %s %s\n" % (t.get("method"), t.get("url")))
            add("状态: `%s`  时间: %s\n" % (t.get("status"), t.get("ts")))
            hd = t.get("req_headers") or {}
            add("**请求头**\n```\n" + "\n".join("%s: %s" % (k, v) for k, v in hd.items()) + "\n```\n")
            rb = t.get("req_body") or ""
            if rb:
                add("**请求体**\n```\n%s\n```\n" % _clip(rb, 4000))
            sb = t.get("resp_body") or ""
            if sb:
                add("**响应体**\n```\n%s\n```\n" % _clip(sb, 3000))
            add("完整原始字节: `%s/` (request/response 各有 .bin 原始 + .txt 解码 + .hexdump 十六进制)\n"
                % t.get("dir"))
    else:
        add("未捕获到认证请求。\n")
        add("> 需要把浏览器代理设置为 `127.0.0.1:8899`, 然后在未认证状态下"
            "打开 `http://10.2.255.26:801/eportal/` 手动完成一次登录。\n")

    # ---- 提取的可用参数 ----
    add("## 三、提取出的可用认证参数\n")
    merged = {}
    for loc, _ts, params in locs:
        merged.update(params)
    for t in auth:
        q = urllib.parse.urlsplit(t.get("url") or "").query
        merged.update(parse_querystring(q))
        body = t.get("req_body") or ""
        for k, v in urllib.parse.parse_qsl(body, keep_blank_values=True):
            if k in LOGIN_KEYS:
                merged[k] = v
        for k in LOGIN_KEYS:
            if k in (t.get("req_headers") or {}):
                merged.setdefault(k, t["req_headers"][k])
    if merged:
        add("| 参数 | 值 |")
        add("|---|---|")
        for k, v in merged.items():
            add("| `%s` | `%s` |" % (k, v))
        add("")
    else:
        add("(空)\n")

    # ---- 网络环境 ----
    add("## 四、抓包期间网络环境变化\n")
    if facts:
        add("| 时间 | SSID | 本机IP | 网关 | DHCP | MAC |")
        add("|---|---|---|---|---|---|")
        for f in facts:
            add("| %s | %s | %s | %s | %s | %s |" % (
                f.get("snapshot", ""), f.get("ssid", ""), f.get("ipv4", ""),
                f.get("gateway", ""), f.get("dhcp", ""), f.get("wlan_mac", "")))
        add("")
    else:
        add("(无快照)\n")

    # ---- 文件清单 ----
    add("## 五、原始文件\n")
    try:
        pcap = sess_dir / "packets" / "capture.pcap"
        etl = sess_dir / "packets" / "pktmon.etl"
        if pcap.exists():
            add("- 全量包: `packets/capture.pcap` (%.1f KB) — Wireshark 可直接打开"
                % (pcap.stat().st_size / 1024))
        elif etl.exists():
            add("- 全量包 ETL: `packets/pktmon.etl` — 用 `pktmon etl2pcap` 转换")
        else:
            add("- 全量包: 未采集(需管理员权限运行)")
    except Exception:
        pass
    n_tx = len(list((sess_dir / "http").glob("tx*")))
    add("- HTTP 事务原始记录: `http/` 下 %d 个事务目录 (每个含 request/response 的 head/body/hexdump)" % n_tx)
    add("- 逐条 JSON: `http/index.jsonl`")
    add("- 探测记录: `portal_probes.jsonl`")
    n_sys = len(list((sess_dir / "system").glob("*.txt")))
    add("- 系统快照: `system/` 下 %d 个文件" % n_sys)
    add("")

    # ---- curl 夹具 ----
    add("## 六、直接回放\n")
    if auth:
        t = auth[0]
        add("把下面这条回放给 `axhu_login.py` 即可验证参数:\n")
        add("```bash")
        add("cd E:\\codex-ctf\\axhu-campusnet")
        add("python axhu_login.py --from-curl <会话目录>/login_curl.txt --debug")
        add("```\n")

    out = sess_dir / "SUMMARY.md"
    out.write_text("\n".join(lines), encoding="utf-8")

    # 生成 curl 夹具
    curl_files = []
    for i, t in enumerate(auth[:3], 1):
        url = t.get("url") or ""
        method = (t.get("method") or "GET").upper()
        hd = t.get("req_headers") or {}
        body = t.get("req_body") or ""
        parts = ["curl -s -X %s '%s'" % (method, url)]
        for k, v in hd.items():
            if k.lower() in ("host", "content-length", "connection", "proxy-connection"):
                continue
            parts.append("  -H '%s: %s'" % (k, v.replace("'", "'\\''")))
        if body and "application/x-www-form-urlencoded" in (hd.get("Content-Type") or ""):
            parts.append("  --data '%s'" % body.replace("'", "'\\''"))
        elif body:
            parts.append("  --data-binary @body.bin")
        text = " \\\n".join(parts)
        p = sess_dir / ("login_curl_%d.txt" % i)
        p.write_text(text + "\n", encoding="utf-8")
        curl_files.append(p)

    return out


# ------------------------------------------------------------------ 主流程

def new_session_dir() -> Path:
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    d = OUT_ROOT / ("session_" + stamp)
    n = 1
    while d.exists():
        d = OUT_ROOT / ("session_%s_%d" % (stamp, n))
        n += 1
    return d


def cmd_start(args) -> int:
    sess_dir = Path(args.out) if args.out else new_session_dir()
    sess = Session(sess_dir, echo=not args.quiet)
    logger.info("=" * 62)
    logger.info("AXHU 抓包会话开始: %s", sess.dir)
    logger.info("=" * 62)

    layers = set(x.strip() for x in args.layers.split(",") if x.strip())
    threads = []

    # L3 先起, 拿到初始网络状态
    sys_layer = None
    if "3" in layers:
        sys_layer = SystemLayer(sess, interval=args.snap_interval)
        sys_layer.start()
        threads.append(sys_layer)

    # L2
    pkt_layer = None
    if "2" in layers:
        pkt_layer = PktMonLayer(sess, enabled=not args.no_packet)
        pkt_layer.start()
        threads.append(pkt_layer)

    # L0
    probe_layer = None
    if "0" in layers:
        try:
            import requests  # noqa: F401
            probe_layer = PortalProbe(sess, interval=args.probe_interval,
                                      targets=args.probe_target)
            probe_layer.start()
            threads.append(probe_layer)
        except ImportError:
            sess.set_layer("portal_probe", "SKIPPED(缺 requests: pip install requests)")
            sess.note("L0 探测层缺少 requests 依赖, 请 pip install requests")

    # L1
    proxy_layer = None
    sysproxy = SystemProxy()
    # 进程被异常终止时也要把系统代理还原回去, 否则整台机器没网
    import atexit
    atexit.register(lambda: sysproxy.restore() if sysproxy.active else None)
    try:
        import signal
        signal.signal(signal.SIGTERM, lambda *a: (_ for _ in ()).throw(KeyboardInterrupt()))
    except Exception:
        pass
    if "1" in layers:
        proxy_layer = HttpProxyLayer(sess, args.proxy_host, args.proxy_port,
                                     args.keep_encoding, args.portal)
        proxy_layer.start()
        threads.append(proxy_layer)
        # 等代理真正监听后再挂系统代理, 避免出现"代理还没起来就把网切了"
        if args.set_system_proxy:
            ready = False
            for _ in range(30):
                try:
                    socket.create_connection((args.proxy_host, args.proxy_port),
                                             timeout=0.3).close()
                    ready = True
                    break
                except OSError:
                    time.sleep(0.1)
            if ready and sysproxy.enable("%s:%d" % (args.proxy_host, args.proxy_port)):
                logger.warning("已挂载系统代理 %s:%d (会拖慢一点, 但所有网页流量都被记录)",
                               args.proxy_host, args.proxy_port)
                sess.append_md("CHANGES.md",
                    "\n## %s  已挂载系统代理 `%s:%d`\n\n停止时会自动还原。\n"
                    % (now_iso(), args.proxy_host, args.proxy_port))
            elif not ready:
                sess.note("代理未在 3 秒内就绪, 系统代理未挂载")
                logger.error("代理未就绪, 未挂载系统代理")
        if not args.quiet:
            logger.info("-" * 62)
            logger.info("把浏览器/系统代理指向 http://%s:%d", args.proxy_host, args.proxy_port)
            logger.info("然后在未认证状态下打开 %s 登录", args.portal)
            logger.info("现在可以去切换/连接校园网了, 抓完按 Ctrl+C 或运行 stop 命令")
            logger.info("-" * 62)

    manifest = {
        "version": VERSION,
        "session": str(sess.dir),
        "started": sess.started.isoformat(timespec="seconds"),
        "pid": os.getpid(),
        "is_admin": is_admin(),
        "args": {k: v for k, v in vars(args).items() if k != "func"},
        "layers_requested": sorted(layers),
    }
    sess.write_text("manifest.json", json.dumps(manifest, ensure_ascii=False,
                                                indent=2, default=str))

    last_status = 0.0
    try:
        while True:
            if sess.should_stop():
                logger.info("收到停止信号")
                break
            now = time.time()
            if now - last_status > 1.0:
                sess.flush_status()
                last_status = now
            time.sleep(0.3)
    except KeyboardInterrupt:
        logger.info("Ctrl+C, 开始收尾")

    # ---- 收尾 ----
    logger.info("正在停止各采集层...")
    sess.stop_event.set()
    if sysproxy.active:
        logger.info("还原系统代理...")
        sysproxy.restore()
    if proxy_layer:
        proxy_layer.shutdown()
    if pkt_layer:
        pkt_layer.finish()
    for t in threads:
        t.join(timeout=3)

    sess.flush_status()
    logger.info("生成汇总报告...")
    try:
        summary = export_session(sess.dir)
        logger.info("汇总已生成: %s", summary)
    except Exception as e:
        logger.exception("生成汇总失败: %s", e)

    try:
        ACTIVE_FILE.unlink(missing_ok=True)
    except Exception:
        pass

    c = sess.counters
    logger.info("=" * 62)
    logger.info("会话结束: 探测 %d 次 / 劫持 %d 次 / HTTP 事务 %d 条 / 系统快照 %d 次",
                c["probe_total"], c["probe_hijack_new"], c["http_tx"], c["system_snapshot"])
    logger.info("目录: %s", sess.dir)
    logger.info("=" * 62)
    if not args.quiet:
        print("\n抓包完成, 打开这份看全部内容:")
        print("  %s" % (sess.dir / "SUMMARY.md"))
        print("原始记录:")
        print("  %s" % (sess.dir / "http"))
        print("  %s" % (sess.dir / "portal_probes.jsonl"))
    return 0


def pid_alive(pid: int) -> bool:
    """跨平台判断进程是否存活(Windows 用 OpenProcess)。"""
    if not pid or pid <= 0:
        return False
    try:
        if os.name == "nt":
            PROCESS_QUERY_LIMITED = 0x1000
            h = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED, False, pid)
            if not h:
                return False
            try:
                code = ctypes.c_ulong()
                ok = ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
                return bool(ok) and code.value == 259  # STILL_ACTIVE
            finally:
                ctypes.windll.kernel32.CloseHandle(h)
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def cmd_stop(args) -> int:
    if not ACTIVE_FILE.exists():
        print("没有正在运行的抓包会话")
        return 1
    d = Path(ACTIVE_FILE.read_text(encoding="utf-8").strip())
    if not d.exists():
        print("会话目录不存在: %s" % d)
        ACTIVE_FILE.unlink(missing_ok=True)
        return 1

    # 会话进程已经死了: 直接收尾, 不要空等
    pid = 0
    try:
        st = json.loads((d / "status.json").read_text(encoding="utf-8"))
        pid = int(st.get("pid") or 0)
    except Exception:
        pass
    if pid and not pid_alive(pid):
        print("发现残留会话(进程 %d 已退出), 直接收尾..." % pid)
        try:
            out = export_session(d)
            print("汇总已重新生成: %s" % out)
        except Exception as e:
            print("生成汇总失败: %s" % e)
        ACTIVE_FILE.unlink(missing_ok=True)
        return 0

    (d / "STOP").write_text("1", encoding="utf-8")
    print("已发送停止信号: %s" % d)
    print("等待收尾(转 pcap / 生成摘要)...")
    for _ in range(120):
        if not ACTIVE_FILE.exists():
            print("收尾完成, 报告: %s" % (d / "SUMMARY.md"))
            return 0
        if pid and not pid_alive(pid):
            ACTIVE_FILE.unlink(missing_ok=True)
            print("收尾完成, 报告: %s" % (d / "SUMMARY.md"))
            return 0
        time.sleep(0.5)
    print("已发信号, 但进程仍在收尾, 请稍后查看 %s" % (d / "SUMMARY.md"))
    return 0


def cmd_status(args) -> int:
    if not ACTIVE_FILE.exists():
        print("当前没有运行中的抓包会话")
        return 1
    d = Path(ACTIVE_FILE.read_text(encoding="utf-8").strip())
    st = d / "status.json"
    if not st.exists():
        print("会话: %s (还没有 status.json)" % d)
        return 1
    data = json.loads(st.read_text(encoding="utf-8"))
    print("=" * 58)
    print("会话: %s" % data.get("session"))
    print("PID : %s   已运行: %.0fs   版本 %s"
          % (data.get("pid"), data.get("uptime_s", 0), data.get("version")))
    print("-" * 58)
    print("采集层:")
    for k, v in (data.get("layers") or {}).items():
        print("  %-14s %s" % (k, v))
    print("-" * 58)
    print("计数:")
    for k, v in (data.get("counters") or {}).items():
        print("  %-22s %s" % (k, v))
    notes = data.get("notes") or []
    if notes:
        print("-" * 58)
        print("提示:")
        for n in notes:
            print("  ! %s" % n)
    print("=" * 58)
    return 0


def cmd_export(args) -> int:
    if args.dir:
        d = Path(args.dir)
    elif ACTIVE_FILE.exists():
        d = Path(ACTIVE_FILE.read_text(encoding="utf-8").strip())
    else:
        sessions = sorted(OUT_ROOT.glob("session_*"))
        if not sessions:
            print("out/ 下没有会话目录")
            return 1
        d = sessions[-1]
    if not d.exists():
        print("目录不存在: %s" % d)
        return 1
    out = export_session(d)
    print("已生成: %s" % out)
    return 0


def cmd_proxy_off(args) -> int:
    sp = SystemProxy()
    if sp.restore():
        print("系统代理已还原(注册表 ProxyEnable/ProxyServer 回到原值)")
        return 0
    print("还原失败, 请手动到 设置 > 网络和 Internet > 代理 里关闭")
    return 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="axhu_capture",
        description="AXHU 校园网认证抓包器: 后台常驻, 完整落盘认证全过程",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("start", help="开始抓包")
    p.add_argument("--out", default=None, help="指定输出目录(默认 out/session_时间戳)")
    p.add_argument("--layers", default="0,1,2,3",
                   help="启用哪些采集层, 逗号分隔: 0=劫持探测 1=HTTP代理 2=pktmon 3=系统快照")
    p.add_argument("--proxy-host", default="127.0.0.1")
    p.add_argument("--proxy-port", type=int, default=8899)
    p.add_argument("--probe-interval", type=float, default=2.0,
                   help="204 探测间隔秒(默认 2)")
    p.add_argument("--probe-target", action="append", default=None,
                   help="覆盖默认 204 探测地址, 可重复指定(自测用)")
    p.add_argument("--snap-interval", type=float, default=5.0,
                   help="系统快照间隔秒(默认 5)")
    p.add_argument("--keep-encoding", action="store_true",
                   help="不改写 Accept-Encoding(保留原始压缩, 但响应体不便阅读)")
    p.add_argument("--portal", default="http://10.2.255.26:801/eportal/",
                   help="未认证时自动跳转的门户地址(默认 AXHU ePortal)")
    p.add_argument("--set-system-proxy", action="store_true",
                   help="自动挂载系统 HTTP 代理, 停止时自动还原(免手动设置)")
    p.add_argument("--no-packet", action="store_true", help="禁用 pktmon 全量抓包")
    p.add_argument("--background", action="store_true", help="后台运行(自己脱离)")
    p.add_argument("--quiet", action="store_true", help="不向控制台输出")
    p.set_defaults(func=cmd_start)

    p2 = sub.add_parser("stop", help="停止当前会话并收尾")
    p2.set_defaults(func=cmd_stop)

    p3 = sub.add_parser("status", help="查看当前会话状态")
    p3.set_defaults(func=cmd_status)

    p4 = sub.add_parser("export", help="对某个会话生成汇总报告")
    p4.add_argument("--dir", default=None)
    p4.set_defaults(func=cmd_export)

    p5 = sub.add_parser("proxy-off", help="强制还原系统代理(进程异常退出后救急)")
    p5.set_defaults(func=cmd_proxy_off)

    args = ap.parse_args(argv)
    if not getattr(args, "cmd", None):
        ap.print_help()
        return 0

    # 后台模式: 用 pythonw 重新拉起自己
    if args.cmd == "start" and args.background:
        exe = sys.executable
        pyw = Path(exe).with_name("pythonw.exe")
        if pyw.exists():
            exe = str(pyw)
        argv2 = [exe, str(Path(__file__).resolve()), "start",
                 "--layers", args.layers,
                 "--proxy-host", args.proxy_host,
                 "--proxy-port", str(args.proxy_port),
                 "--probe-interval", str(args.probe_interval),
                 "--snap-interval", str(args.snap_interval),
                 "--quiet"]
        if args.out:
            argv2 += ["--out", args.out]
        if args.keep_encoding:
            argv2.append("--keep-encoding")
        if args.no_packet:
            argv2.append("--no-packet")
        if getattr(args, "set_system_proxy", False):
            argv2.append("--set-system-proxy")
        if getattr(args, "portal", None):
            argv2 += ["--portal", args.portal]
        for t in (args.probe_target or []):
            argv2 += ["--probe-target", t]
        DETACHED = 0x00000008
        CREATE_NEW_GROUP = 0x00000200
        try:
            proc = subprocess.Popen(argv2, creationflags=DETACHED | CREATE_NEW_GROUP,
                                    close_fds=True, cwd=str(ROOT))
        except OSError as e:
            print("后台启动失败: %s" % e)
            return 1
        # 等会话目录出现
        for _ in range(40):
            if ACTIVE_FILE.exists():
                break
            time.sleep(0.25)
        print("已在后台启动, PID %d" % proc.pid)
        if ACTIVE_FILE.exists():
            print("会话目录: %s" % ACTIVE_FILE.read_text(encoding="utf-8").strip())
        print("查看状态: python axhu_capture.py status")
        print("停止    : python axhu_capture.py stop")
        return 0

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
