## AXHU 校园网自动认证 v1.0.0

双击即用，不用装 Python。填一次账号密码，以后每次双击点 `1` 就连上。

### 下载

| 文件 | 体积 | 说明 |
|---|---|---|
| `AXHU-CampusNet-v1.0.0-win64.zip` | 14.4 MB | **主包，只需要这个**。解压得到 `AXHU-CampusNet\` |
| `AXHU-CampusNet-v1.0.0-capture.zip` | 13.0 MB | 可选，抓包工具，排查认证参数时才用 |

两个包解压到同一个 `AXHU-CampusNet\` 目录即可合并。

### 使用

1. 连上 `AXHU-Student` WiFi（或宿舍网线）
2. 解压，双击 `axhu_login.exe`
3. 首次运行填 **账号 / 密码 / 运营商**，其余全部自动识别
4. 以后双击进菜单：`1` 立即连接，`6` 设开机自启

本机 IP、网卡 MAC、认证门户、AC 地址与名称都不用填，程序自己探测。

### 用之前注意这几点

- **开代理（Clash / OpenVPN 等）会连不上**：认证门户 `10.2.255.x` 被代理接管后不可达。
  把 `10.2.255.0/24` 和 `10.17.0.0/16` 加进代理的直连规则，或临时关掉代理。
- **关掉"随机硬件地址"**：Windows 的随机 MAC 和 iPhone 的私有无线局域网地址开着，
  每次都被当成新设备，会出现"昨天能登今天不行"。
- **一个账号同时只能一台设备在线**，后登录会踢掉前一个。
- `axhu_daemon.exe` 双击没反应是正常的，它只给开机自启用。

失败时程序会直接说是哪一环错了（账号 / 密码 / 运营商 / 不在校园网）。

**代理规则、随机 MAC、多设备踢号、换网重探测、失败排查、彻底卸载 → [docs/注意事项.md](https://github.com/0r4n9ler/axhu-campusnet/blob/main/docs/%E6%B3%A8%E6%84%8F%E4%BA%8B%E9%A1%B9.md)**

<details>
<summary>核对 SHA256（可选）</summary>

```bat
certutil -hashfile AXHU-CampusNet-v1.0.0-win64.zip SHA256
:: 87267d730acada07cdbc4336562dbda0d77c1a471c1593d579bfaa3d9d356cf1

certutil -hashfile AXHU-CampusNet-v1.0.0-capture.zip SHA256
:: b911b67d8fed108e4ce09cdff6c03f35e6c855abd1739bfc40a11905af693df4
```

</details>
