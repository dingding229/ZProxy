#!/usr/bin/env bash
# OWRT1 OpenWrt (procd) 原生一键安装与全链路端到端验证脚本。
# 在测试服务器的官方 openwrt/rootfs:x86-64-23.05.5 容器内以 /sbin/init 启动真实 procd，
# 覆盖：一键安装 -> procd 托管与开机自启 -> 连主控下发配置（含 snell.v1 能力）->
# SOCKS5 + Snell v5 + Snell v6 代理连通 -> kill -9 后 procd 崩溃拉起与 Snell 恢复 -> 重启服务 -> uninstall --purge 彻底卸载。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
OWRT_IMAGE="${OWRT_IMAGE:-openwrt/rootfs:x86-64-23.05.5}"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
SOCKS_PORT=18601

C_OWRT="zproxy-owrt1-agent${SLOT_SUFFIX}"
C_TESTER="zproxy-owrt1-tester${SLOT_SUFFIX}"
C_MIHOMO="zproxy-owrt1-mihomo${SLOT_SUFFIX}"

cleanup_owrt1() {
  remote "docker rm -f $C_OWRT $C_TESTER $C_MIHOMO >/dev/null 2>&1 || true"
}
trap cleanup_owrt1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 60 $DEV_MASTER 2>&1 || true" >&2
  echo "--- openwrt agent logs ---" >&2
  remote "docker exec $C_OWRT sh -c 'tail -n 60 /var/log/zproxy-agent/agent.log 2>/dev/null; ps w' 2>&1 || true" >&2
  exit 1
}

wait_node_online_applied() {
  local node_id="$1"
  local want_applied="${2:-0}"
  for i in $(seq 1 40); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id" 2>/dev/null || true)"
    if [ -n "$nj" ] && printf '%s' "$nj" | python3 -c "
import json, sys
d = json.load(sys.stdin)
if not d.get('online'):
    sys.exit(1)
if $want_applied and not (d.get('revision', 0) > 0 and d.get('applied_rev') == d.get('revision')):
    sys.exit(1)
sys.exit(0)
"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

get_owrt_agent_pid() {
  remote "docker exec $C_OWRT sh -c 'pidof zproxy-agent 2>/dev/null || ps w | awk \"/\\/usr\\/local\\/bin\\/zproxy-agent/ && !/awk/ {print \\\$1; exit}\"'" 2>/dev/null | awk '{print $1}'
}

echo "[1/8] Building binaries and starting master..."
cleanup_owrt1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/cookies.txt $DEVDATA/owrt1 && mkdir -p $DEVDATA/master $DEVDATA/owrt1"
"$(dirname "$0")/build.sh" dev >/dev/null

# 将本次构建的 zproxy-agent 发布到主控数据目录 /var/lib/zproxy/dl/agent/v1.0.0/
remote "python3 - <<'PY'
import hashlib, json, os, shutil, time
arch = 'amd64'
src = '$ZPROXY_BIN_DIR/zproxy-agent-linux-amd64'
dst_dir = '$DEVDATA/master/dl/agent/v1.0.0'
os.makedirs(dst_dir, exist_ok=True)
dst_bin = os.path.join(dst_dir, f'zproxy-agent-linux-{arch}')
shutil.copy2(src, dst_bin)
os.chmod(dst_bin, 0o755)
with open(dst_bin, 'rb') as f:
    data = f.read()
manifest = {
    'version': 'v1.0.0',
    'created_at': int(time.time()),
    'files': {
        f'linux-{arch}': {
            'url': f'/dl/agent/v1.0.0/zproxy-agent-linux-{arch}',
            'sha256': hashlib.sha256(data).hexdigest(),
            'size': len(data),
        }
    }
}
with open(os.path.join(dst_dir, 'manifest.json'), 'w') as f:
    json.dump(manifest, f, indent=2)
PY"

"$(dirname "$0")/up.sh" "$DEV_MASTER"
for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"panel_url\":\"http://$DEV_MASTER:8080\"}' $BASE_URL/api/settings >/dev/null"

echo "[2/8] Creating node, user, and SOCKS5 + Snell v5/v6 inbounds..."
CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"e2e-owrt1-node\",\"address\":\"$C_OWRT\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"owrt1-user\"}' $BASE_URL/api/users")"
U_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
SOCKS_USER="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
SOCKS_PASS="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"
USER_PSK="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"owrt-socks5\",\"protocol\":\"socks5\",\"port\":$SOCKS_PORT,\"settings\":{\"udp\":false}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"
V5_INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"owrt-snell-v5\",\"protocol\":\"snell\",\"port\":0,\"settings\":{\"version\":5,\"obfs\":\"off\",\"port_range_start\":33200,\"port_range_end\":33205}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
V5_INB_ID="$(printf '%s' "$V5_INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
V6_INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"owrt-snell-v6\",\"protocol\":\"snell\",\"port\":0,\"settings\":{\"version\":6,\"mode\":\"default\",\"port_range_start\":33300,\"port_range_end\":33305}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
V6_INB_ID="$(printf '%s' "$V6_INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-owrt1-plan" "$U_ID" >/dev/null

get_snell_port() {
  local inb_id="$1"
  remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$inb_id" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for up in d.get('user_ports') or []:
    if up.get('user_id') == $U_ID:
        print(up['port'])
        sys.exit(0)
sys.exit(1)
"
}
V5_PORT="$(get_snell_port "$V5_INB_ID")" || fail "failed to get assigned Snell v5 port"
V6_PORT="$(get_snell_port "$V6_INB_ID")" || fail "failed to get assigned Snell v6 port"
echo "  assigned OpenWrt Snell ports: v5=$V5_PORT v6=$V6_PORT"

echo "[3/8] Starting OpenWrt container ($OWRT_IMAGE) with /sbin/init (procd)..."
remote "docker run -d --name $C_OWRT --network $DEV_NET $OWRT_IMAGE /sbin/init >/dev/null"
for i in $(seq 1 30); do
  if remote "docker exec $C_OWRT sh -c 'ubus list 2>/dev/null | grep -qx service'" >/dev/null 2>&1; then
    break
  fi
  [ "$i" -eq 30 ] && fail "procd/ubusd service interface did not become ready in OpenWrt container"
  sleep 1
done

echo "[4/8] Installing Agent inside OpenWrt via real one-click install-agent.sh..."
remote "docker exec $C_OWRT sh -c 'wget -q -O - http://$DEV_MASTER:8080/dl/install-agent.sh | sh -s -- --token $NODE_TOKEN'" \
  || fail "install-agent.sh failed on OpenWrt"

# 验证 procd init 脚本、开机自启链接与 ubus service 状态
remote "docker exec $C_OWRT sh -c 'test -x /etc/init.d/zproxy-agent && test -L /etc/rc.d/S95zproxy-agent'" \
  || fail "procd init script or S95zproxy-agent autostart symlink missing"
remote "docker exec $C_OWRT sh -c 'ubus call service list \"{\\\"name\\\":\\\"zproxy-agent\\\"}\" | grep -q \"\\\"running\\\": true\"'" \
  || fail "procd service zproxy-agent is not running in ubus"

echo "[5/8] Verifying node online, config applied, and snell.v1 capability enabled on OpenWrt..."
wait_node_online_applied "$NODE_ID" 1 || fail "OpenWrt node did not come online / apply config"
NODE_DETAIL="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
printf '%s' "$NODE_DETAIL" | python3 -c '
import json, sys
d = json.load(sys.stdin)
caps = d.get("capabilities") or []
assert "snell.v1" in caps, f"expected snell.v1 advertised on OpenWrt with bundled glibc, got caps={caps}"
print("  OpenWrt node online, applied_rev=", d.get("applied_rev"), "caps=", caps)
' || fail "OpenWrt node capability assertion failed: $NODE_DETAIL"

echo "[6/8] Verifying SOCKS5 + Snell v5 + Snell v6 connectivity through OpenWrt Agent..."
BODY="$(remote "docker run --rm --name $C_TESTER --network $DEV_NET curlimages/curl:8.11.1 \
  -fsS --max-time 15 --socks5-hostname '$SOCKS_USER:$SOCKS_PASS@$C_OWRT:$SOCKS_PORT' https://example.com")" \
  || fail "SOCKS5 request through OpenWrt Agent failed"
printf '%s' "$BODY" | grep -qi 'Example Domain' || fail "unexpected SOCKS5 response body"
echo "  SOCKS5 connectivity verified (example.com 200 OK)"

remote "cat > $DEVDATA/owrt1/mihomo.yaml <<EOF
log-level: warning
allow-lan: true
listeners:
  - name: in-v5
    type: socks
    port: 10805
    listen: 0.0.0.0
    proxy: out-v5
  - name: in-v6
    type: socks
    port: 10806
    listen: 0.0.0.0
    proxy: out-v6
proxies:
  - name: out-v5
    type: snell
    server: $C_OWRT
    port: ${V5_PORT}
    psk: \"${USER_PSK}\"
    version: 5
  - name: out-v6
    type: snell
    server: $C_OWRT
    port: ${V6_PORT}
    psk: \"${USER_PSK}\"
    version: 6
EOF
docker run -d --name $C_MIHOMO --network $DEV_NET \
  -v \"\$(pwd)/$DEVDATA/owrt1/mihomo.yaml:/root/.config/mihomo/config.yaml:ro\" \
  $MIHOMO_IMAGE -d /root/.config/mihomo >/dev/null"
sleep 2

verify_snell_via_mihomo() {
  local label="$1"
  local port="$2"
  local ok=0
  for i in $(seq 1 10); do
    local out
    out="$(remote "docker run --rm --name $C_TESTER --network $DEV_NET curlimages/curl:8.11.1 \
      -fsS --max-time 15 --socks5-hostname '$C_MIHOMO:$port' https://example.com" 2>/dev/null || true)"
    if printf '%s' "$out" | grep -qi 'Example Domain'; then
      ok=1
      break
    fi
    sleep 1
  done
  [ "$ok" -eq 1 ] || fail "Snell $label request through OpenWrt Agent failed"
  echo "  Snell $label connectivity verified (example.com 200 OK)"
}
verify_snell_via_mihomo "v5" 10805
verify_snell_via_mihomo "v6" 10806

echo "[7/8] Testing procd crash respawn (kill -9) and service restart..."
PID1="$(get_owrt_agent_pid)"
[ -n "$PID1" ] || fail "could not determine initial zproxy-agent PID"
remote "docker exec $C_OWRT kill -9 $PID1"

PID2=""
for i in $(seq 1 25); do
  cand="$(get_owrt_agent_pid)"
  if [ -n "$cand" ] && [ "$cand" != "$PID1" ]; then
    PID2="$cand"
    break
  fi
  sleep 1
done
[ -n "$PID2" ] || fail "procd did not respawn zproxy-agent after kill -9 (old pid=$PID1)"
wait_node_online_applied "$NODE_ID" 1 || fail "node did not reconnect online after procd crash respawn"
echo "  procd crash respawn verified: pid $PID1 -> $PID2"
verify_snell_via_mihomo "v5 (post-respawn)" 10805
verify_snell_via_mihomo "v6 (post-respawn)" 10806

remote "docker exec $C_OWRT /etc/init.d/zproxy-agent restart" || fail "/etc/init.d/zproxy-agent restart failed"
PID3=""
for i in $(seq 1 20); do
  cand="$(get_owrt_agent_pid)"
  if [ -n "$cand" ] && [ "$cand" != "$PID2" ]; then
    PID3="$cand"
    break
  fi
  sleep 1
done
[ -n "$PID3" ] || fail "service restart did not launch new zproxy-agent process (old pid=$PID2)"
wait_node_online_applied "$NODE_ID" 1 || fail "node did not reconnect online after service restart"
echo "  procd service restart verified: pid $PID2 -> $PID3"

echo "[8/8] Testing uninstall --purge cleanliness..."
remote "docker exec $C_OWRT sh -c 'wget -q -O - http://$DEV_MASTER:8080/dl/install-agent.sh | sh -s -- uninstall --purge'" \
  || fail "uninstall --purge failed on OpenWrt"
sleep 1
remote "docker exec $C_OWRT sh -c '
  ! test -e /etc/init.d/zproxy-agent &&
  ! test -e /etc/rc.d/S95zproxy-agent &&
  ! test -e /usr/local/bin/zproxy-agent &&
  ! test -e /usr/local/lib/zproxy-agent &&
  ! test -e /etc/zproxy-agent &&
  ! test -e /var/lib/zproxy-agent &&
  ! test -e /var/log/zproxy-agent
'" || fail "leftover files remained after uninstall --purge"
PID_AFTER="$(get_owrt_agent_pid)"
[ -z "$PID_AFTER" ] || fail "zproxy-agent process still running after uninstall (pid=$PID_AFTER)"

echo "PASS: e2e-owrt1 OpenWrt procd native install, SOCKS5 proxy, crash respawn, restart, and purge uninstall all verified!"
