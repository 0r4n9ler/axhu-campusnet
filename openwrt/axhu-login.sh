#!/bin/sh
# AXHU 校园网自动认证 — OpenWrt / 路由器版 (锐捷 ePortal)
# 依赖: curl, jsonfilter(可选), 建议配合 crontab 每分钟执行
# 安装:
#   scp axhu-login.sh root@192.168.1.1:/usr/bin/axhu-login.sh
#   ssh root@192.168.1.1 'chmod +x /usr/bin/axhu-login.sh'
#   编辑 /etc/axhu-net.conf 填账号密码
#   crontab -e  ->  * * * * * /usr/bin/axhu-login.sh >/dev/null 2>&1

CONF=${CONF:-/etc/axhu-net.conf}
LOG=${LOG:-/tmp/axhu-login.log}

[ -f "$CONF" ] || {
  cat > "$CONF" <<'EOF'
# AXHU 校园网认证配置
PORTAL="10.2.255.26:801"
USERNAME="你的账号"
PASSWORD="你的密码"
CARRIER="telecom"      # telecom 电信 / mobile 移动 / unicom 联通 / none
EOF
  echo "已生成配置模板 $CONF, 请填写后重跑" >&2
  exit 1
}

. "$CONF"

log() { echo "$(date '+%F %T') $*" | tee -a "$LOG"; }

# ---------- 1. 是否已在线 ----------
online() {
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 4 http://connect.rom.miui.com/generate_204)
  [ "$code" = "204" ] && return 0
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 https://www.baidu.com/)
  [ "$code" = "200" ]
}

# ---------- 2. 门户可达性 ----------
portal_up() {
  curl -s -o /dev/null -m 3 "http://$PORTAL/eportal/" && return 0
  return 1
}

# ---------- 3. 拿 queryString / wlan 参数 ----------
LOC=$(curl -s -o /dev/null -w '%{redirect_url}' -m 4 http://connect.rom.miui.com/generate_204)
[ -z "$LOC" ] && LOC=$(curl -s -o /dev/null -w '%{redirect_url}' -m 4 http://www.baidu.com/)
QS=$(printf '%s' "$LOC" | sed -n 's/.*?\(.*\)/\1/p' | tr -d ' ')

getp() { printf '%s' "$QS" | tr '&' '\n' | sed -n "s/^$1=//p" | head -n1; }
WLANIP=$(getp wlanuserip);   [ -z "$WLANIP" ] && WLANIP=$(ip -4 addr show br-lan 2>/dev/null | sed -n 's/.*inet \([0-9.]*\).*/\1/p' | head -n1)
WLANACIP=$(getp wlanacip)
WLANACNAME=$(getp wlanacname)
WLANMAC=$(getp mac); [ -z "$WLANMAC" ] && WLANMAC=000000000000

# ---------- 4. 认证 ----------
do_login() {
  case "$CARRIER" in
    telecom|mobile|unicom) ACC="${USERNAME}@${CARRIER}" ;;
    *) ACC="$USERNAME" ;;
  esac
  URL="http://$PORTAL/eportal/portal/login?callback=dr1003&login_method=1&user_account=%2C0%2C${ACC}&user_password=${PASSWORD}&wlan_user_ip=${WLANIP}&wlan_user_ipv6=&wlan_user_mac=${WLANMAC}&wlan_ac_ip=${WLANACIP}&wlan_ac_name=${WLANACNAME}&jsVersion=4.1.3&terminal_type=2&lang=zh-cn&v=$((RANDOM))"
  RESP=$(curl -s -m 6 -A "Mozilla/5.0" "$URL")
  log "resp: $RESP"
  printf '%s' "$RESP" | grep -q '"result":"1"'
}

if online; then
  exit 0
fi

if ! portal_up; then
  log "门户 $PORTAL 不可达, 不在校园网内, 跳过"
  exit 0
fi

log "未认证, 尝试登录 (qstring: ${QS:-none})"
if do_login; then
  sleep 3
  if online; then
    log "认证成功, 外网已通"
    exit 0
  fi
  log "返回成功但外网未通, 可能被同账号其它设备顶下线"
  exit 1
fi

log "认证失败: 检查账号/密码/运营商后缀或接口变更"
exit 1
