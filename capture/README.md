# AXHU 抓包器 — 就按这三步走

目标：把「切 WiFi → 打开认证页 → 输账号密码 → 登录成功」这整个过程，
一个字节不丢地录下来，事后我照真实参数改脚本。

---

## 第 1 步：启动（现在已经在跑了，这步可跳过）

双击 `start_capture.bat`，或者在 cmd 里：

```bat
cd /d E:\codex-ctf\axhu-campusnet\capture
python axhu_capture.py start --background --layers 0,1,2,3 --set-system-proxy
```

`--set-system-proxy` 会自动把系统代理挂到 `127.0.0.1:8899`，
**停止时会自动还原**，不用你手动去设置里点。

---

## 第 2 步：你去操作（这才是重点）

1. **切换 WiFi 到 `AXHU-Student`**（或插宿舍网线），等它连上但还没认证的状态
2. **打开浏览器，访问任意一个 http 网站**，比如 `http://connect.rom.miui.com/generate_204`
   - 外网不通时，抓包代理会自动把你送到认证页 `http://10.2.255.26:801/eportal/`
   - 如果没有自动跳，直接在地址栏输 `http://10.2.255.26:801/eportal/`
3. **正常输账号密码，选运营商（移动/电信/联通），点登录**
4. 等它显示"认证成功"，再随便刷两个网页确认真的能上网

整个过程**别关抓包窗口**，也别停脚本。

---

## 第 3 步：收尾（登录成功后做）

双击 `stop_capture.bat`，或者：

```bat
python axhu_capture.py stop
```

它会：
- 还原系统代理（**这步很关键，不还原你会没网**）
- 把 pktmon 的 ETL 转成 `capture.pcap`
- 生成 `SUMMARY.md`（里面直接列出抓到的全部认证参数）

---

## 抓完之后我拿什么改

在 `out\session_<时间戳>\` 下面：

| 文件 | 里面是什么 |
|---|---|
| `SUMMARY.md` | **先看这个**，自动整理出的认证参数表 + 请求原文 |
| `portal_probes.jsonl` | AC 每次下发劫持的完整 Location（含 `wlanacip` / `wlanacname` / `wlanuserip` / `wlanusermac` / `vlan`） |
| `http/index.jsonl` | 每条 HTTP 事务一行 JSON，含**完整请求头、请求体、响应体** |
| `http/tx0001_xxx/` | 每个请求一个目录：`request.head.txt` `request.body.bin`（原始字节）`request.body.txt`（可读）`request.hexdump.txt`（十六进制）以及对应的 response 三件套 |
| `facts.jsonl` | 每次网络变化时的 SSID / BSSID / 本机 IP / 网关 / DHCP / MAC |
| `CHANGES.md` | 时间线：什么时候切了网、什么时候被劫持、什么时候登录 |
| `packets/capture.pcap` | 全量包（仅管理员模式，Wireshark 可直接开） |
| `system/` | ipconfig / netsh wlan / arp / route 原始快照 |

**你只要把 `SUMMARY.md` 发我，或者告诉我"抓完了"**，我就照里面的真实参数把
`axhu_login.py` 的接口、`wlan_ac_name`、运营商后缀全部对齐，变成双击就上线。

---

## 出问题怎么办

**网断了 / 代理还挂着**（脚本被强杀的情况）：

```bat
python axhu_capture.py proxy-off
```

这条只做一件事：把系统代理还原回去。

**看它现在在抓什么**：

```bat
python axhu_capture.py status
```

**想额外抓全量包**（`.pcap`）：右键 `start_capture_admin.ps1` → 用 PowerShell 运行，
会自提权。非管理员时 L0/L1 两层照样能拿到全部明文认证内容，不影响分析。

**端口 8899 被占用**：加 `--proxy-port 8900` 换一个。

---

## 采集层说明

| 层 | 名字 | 拿到什么 | 要不要权限 |
|---|---|---|---|
| L0 | portal_probe | AC 劫持下发的完整接入参数（最关键） | 不要 |
| L1 | http_proxy | 认证请求/响应全部明文，含账号密码 | 不要 |
| L2 | packet | 全量 pcap，能做时序/重传分析 | **要管理员** |
| L3 | system | 切网过程中的 SSID/IP/网关/DHCP 变化 | 不要 |

L0 每 2 秒打一次 204 探测。你一断网/一换网，它下一次探测立刻就能抓到新的劫持 URL。
