#!/usr/bin/env bash
# SNC1 Snell 实时连接枚举与断开端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 客户端镜像（版本写死）：
#   - metacubex/mihomo:v1.19.34（支持 Snell v5 / v6）
#   - curlimages/curl:8.11.1
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
CURL_IMAGE="curlimages/curl:8.11.1"

SNC1_DIR="$DEVDATA/snc1"
MH_CONT="zproxy-snc1-mihomo${SLOT_SUFFIX}"
MH2_CONT="zproxy-snc1-mihomo2${SLOT_SUFFIX}"
DL5_CONT="zproxy-snc1-dl5${SLOT_SUFFIX}"
DL6_CONT="zproxy-snc1-dl6${SLOT_SUFFIX}"
TEST_CONT="zproxy-snc1-test${SLOT_SUFFIX}"

cleanup_snc1() {
  remote "docker rm -f $DL5_CONT $DL6_CONT $TEST_CONT $MH_CONT $MH2_CONT >/dev/null 2>&1 || true"
}
trap cleanup_snc1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 50 $DEV_AGENT 2>&1 || true" >&2
  echo "--- mihomo logs ---" >&2
  remote "docker logs --tail 30 $MH_CONT 2>&1 || true" >&2
  exit 1
}

wait_applied() {
  local node_id="$1" min_rev="${2:-1}"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c "
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get('revision', 0) >= $min_rev and d.get('applied_rev') == d.get('revision') else 1)
"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

wait_online() {
  local node_id="$1"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
      return 0
    fi
    sleep 1
  done
  return 1
}

get_user_port() {
  local inb_id="$1" user_id="$2"
  remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$inb_id" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for up in d.get('user_ports', []):
    if up['user_id'] == $user_id:
        print(up['port'])
        sys.exit(0)
sys.exit(1)
"
}

check_http_via_socks() {
  local proxy_port="$1" host="${2:-$MH_CONT}"
  remote "docker run --rm --name $TEST_CONT --network $DEV_NET $CURL_IMAGE \
    -fsS --max-time 15 --socks5-hostname ${host}:${proxy_port} https://1.1.1.1/cdn-cgi/trace | grep -q '^ip='"
}

start_slow_download() {
  local cont="$1" proxy_port="$2"
  remote "docker rm -f $cont >/dev/null 2>&1 || true
docker run -d --name $cont --network $DEV_NET $CURL_IMAGE \
  -fsS --max-time 180 --limit-rate 200k --socks5-hostname ${MH_CONT}:${proxy_port} \
  -o /dev/null 'https://speed.cloudflare.com/__down?bytes=50000000' >/dev/null"
}

wait_container_exited() {
  local cont="$1"
  for i in $(seq 1 40); do
    local st
    st="$(remote "docker inspect -f '{{.State.Running}}' $cont 2>/dev/null || echo false")"
    if [ "$st" = "false" ]; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

echo "[1/6] Cleaning slot $ZPROXY_SLOT, building snell-bundled binaries, starting master & agent..."
cleanup_snc1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $SNC1_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $SNC1_DIR"
"$(dirname "$0")/build.sh" e2e-snc1 >/dev/null
ZPROXY_TRAFFIC_INTERVAL_SEC=5 ZPROXY_ONLINE_USER_TIMEOUT_SEC=15 "$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"snc1-node\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

ZPROXY_TRAFFIC_INTERVAL_SEC=5 ZPROXY_ONLINE_USER_TIMEOUT_SEC=15 ZPROXY_ONLINE_IP_REPORT_SEC=2 "$(dirname "$0")/up.sh" "$DEV_AGENT"
wait_online "$NODE_ID" || fail "agent did not come online"

echo "[2/6] Creating user + Snell v5 (33000-33005) & Snell v6 (33100-33105) inbounds..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"snc1-user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_PSK="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"

V5_INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"snell-v5\",\"protocol\":\"snell\",\"port\":0,\"settings\":{\"version\":5,\"obfs\":\"off\",\"port_range_start\":33000,\"port_range_end\":33005}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
V5_INB_ID="$(printf '%s' "$V5_INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

V6_INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"snell-v6\",\"protocol\":\"snell\",\"port\":0,\"settings\":{\"version\":6,\"mode\":\"default\",\"port_range_start\":33100,\"port_range_end\":33105}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
V6_INB_ID="$(printf '%s' "$V6_INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-snc1-plan" "$USER_ID" >/dev/null

wait_applied "$NODE_ID" 2 || fail "agent did not apply snell v5/v6 inbounds"
V5_PORT="$(get_user_port "$V5_INB_ID" "$USER_ID")"
V6_PORT="$(get_user_port "$V6_INB_ID" "$USER_ID")"
echo "  assigned snell ports: v5=$V5_PORT v6=$V6_PORT"

echo "[3/6] Starting mihomo client and establishing long-lived downloads on Snell v5 & v6..."
remote "cat > $SNC1_DIR/mihomo.yaml <<EOF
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
    server: $DEV_AGENT
    port: ${V5_PORT}
    psk: \"${USER_PSK}\"
    version: 5
  - name: out-v6
    type: snell
    server: $DEV_AGENT
    port: ${V6_PORT}
    psk: \"${USER_PSK}\"
    version: 6
EOF
docker run -d --name $MH_CONT --network $DEV_NET \
  -v \"\$(pwd)/$SNC1_DIR/mihomo.yaml:/root/.config/mihomo/config.yaml:ro\" \
  $MIHOMO_IMAGE -d /root/.config/mihomo >/dev/null"
sleep 2

MH_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $MH_CONT")"
[ -n "$MH_IP" ] || fail "failed to get mihomo IP"

start_slow_download "$DL5_CONT" 10805
start_slow_download "$DL6_CONT" 10806
sleep 3

echo "[4/9] Verifying Snell connections appear in /api/users, /api/nodes, and /api/stats/overview BEFORE querying /conns..."
ONLINE_OK=0
USERS_JSON=""
NODE_NOW_JSON=""
for _i in $(seq 1 25); do
  USERS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users'")"
  NODE_NOW_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NODE_ID'")"
  if printf '%s\n%s' "$USERS_JSON" "$NODE_NOW_JSON" | python3 -c "
import json, sys
lines = sys.stdin.read().splitlines()
users = json.loads(lines[0]).get('users', [])
node = json.loads(lines[1])
u = next((x for x in users if x['id'] == $USER_ID), None)
assert u is not None, 'user missing'
assert u.get('online') is True, f'user not online: {u}'
assert u.get('online_conns', 0) >= 2, f'online_conns < 2: {u}'
assert (node.get('status') or {}).get('proxy_conns', 0) >= 2, f'node proxy_conns < 2: {node}'
" 2>/dev/null; then
    ONLINE_OK=1
    break
  fi
  sleep 1
done
[ "$ONLINE_OK" = "1" ] || fail "Snell user/node online status not reflected: users=$USERS_JSON node=$NODE_NOW_JSON"

OVERVIEW_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/stats/overview'")"
printf '%s' "$OVERVIEW_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("online_users", 0) >= 1, f"expected online_users >= 1, got {d}"
' || fail "overview online_users check failed: $OVERVIEW_JSON"
echo "  online_users>=1, user online=true (online_conns>=2, ip=$MH_IP), node proxy_conns>=2 verified OK"

# Wait 2s before the first /conns query so we can assert firstSeen was populated earlier by periodic sampling
sleep 2
T_BEFORE_CONNS_LIST="$(remote "date +%s")"

echo "[5/9] Querying GET /api/nodes/$NODE_ID/conns and verifying Snell v5 & v6 live connections + early firstSeen..."
CONNS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NODE_ID/conns?user_id=$USER_ID'")"
V6_CONN_ID="$(printf '%s' "$CONNS_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
conns = d.get('conns', [])
v5 = [c for c in conns if c.get('inbound_tag') == 'snell-v5' and c.get('user_id') == $USER_ID and c.get('network') == 'tcp']
v6 = [c for c in conns if c.get('inbound_tag') == 'snell-v6' and c.get('user_id') == $USER_ID and c.get('network') == 'tcp']
assert len(v5) >= 1, f'missing snell-v5 conn: {conns}'
assert len(v6) >= 1, f'missing snell-v6 conn: {conns}'
for c in v5 + v6:
    assert c['id'].startswith('snell-tcp-'), c
    assert c['source'].startswith('$MH_IP:'), f'unexpected source {c[\"source\"]} (want $MH_IP:*)'
    assert c.get('destination', '') == '', c
    assert c.get('start', 0) > 0, c
    assert c['start'] <= $T_BEFORE_CONNS_LIST - 2, f'firstSeen not populated by periodic sampling: start={c[\"start\"]} before_list=$T_BEFORE_CONNS_LIST'
    assert c.get('down', 0) > 0, f'expected non-zero tcp_info down bytes: {c}'
# Verify actual outbound TCP sockets under both managed PIDs, with logging off.
for visitors in (v5, v6):
    tag = visitors[0]['inbound_tag']
    if len(visitors) == 1:
        assert visitors[0].get('target_scope') == 'conn', tag
        targets = visitors[0].get('targets', [])
    else:
        assert all(c.get('target_scope') == 'user' and not c.get('targets') for c in visitors), tag
        groups = [g for g in d.get('target_groups', []) if g['node_id'] == $NODE_ID and g['inbound_tag'] == tag and g['user_id'] == $USER_ID]
        assert len(groups) == 1, tag
        targets = groups[0]['targets']
    assert targets and all(t['inbound_tag'] == tag and t['user_id'] == $USER_ID for t in targets), tag
    assert any(t['network'] == 'tcp' and t['destination'].endswith(':443') and t['start'] > 0 and t.get('down',0) > 0 for t in targets), tag
print(v6[0]['id'])
")" || fail "snell live connections assertion failed: $CONNS_JSON"
echo "  [OK] SNELLTGT: v5 and v6 outbound TCP targets and received bytes verified"
echo "  found live Snell v5 & v6 connections (v6 id=$V6_CONN_ID, source=$MH_IP:*, early firstSeen & tcp_info bytes verified)"

echo "[5/6] Killing single Snell v6 connection ($V6_CONN_ID) and verifying disconnect + recovery..."
remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"ids\":[\"$V6_CONN_ID\"]}' $BASE_URL/api/nodes/$NODE_ID/conns/kill >/dev/null"

wait_container_exited "$DL6_CONT" || fail "Snell v6 download container did not terminate after single conn kill"
sleep 1

CONNS_AFTER_SINGLE="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NODE_ID/conns?user_id=$USER_ID'")"
printf '%s' "$CONNS_AFTER_SINGLE" | python3 -c "
import json, sys
conns = json.load(sys.stdin).get('conns', [])
assert all(c['id'] != '$V6_CONN_ID' for c in conns), f'killed conn still present: {conns}'
" || fail "killed v6 conn still present: $CONNS_AFTER_SINGLE"

# 新连接仍可立即建立
check_http_via_socks 10806 || fail "Snell v6 new connection failed after single conn kill"
echo "  single conn kill disconnected v6 stream and allowed new connection OK"

echo "[6/6] Re-opening Snell v6 stream, killing all connections by user_id=$USER_ID, verifying disconnect + recovery..."
start_slow_download "$DL6_CONT" 10806
sleep 3

remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"user_id\":$USER_ID}' $BASE_URL/api/nodes/$NODE_ID/conns/kill >/dev/null"

wait_container_exited "$DL5_CONT" || fail "Snell v5 download container did not terminate after user kill"
wait_container_exited "$DL6_CONT" || fail "Snell v6 download container did not terminate after user kill"
sleep 1

CONNS_AFTER_USER="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NODE_ID/conns?user_id=$USER_ID'")"
printf '%s' "$CONNS_AFTER_USER" | python3 -c '
import json, sys
conns = json.load(sys.stdin).get("conns", [])
assert len(conns) == 0, f"expected 0 conns after user kill, got: {conns}"
' || fail "user conns still present after user kill: $CONNS_AFTER_USER"

echo "[7/9] Waiting for user online=false and node proxy_conns=0 after Snell disconnect..."
OFFLINE_OK=0
for _i in $(seq 1 35); do
  USERS_OFF="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users'")"
  NODE_OFF="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NODE_ID'")"
  if printf '%s\n%s' "$USERS_OFF" "$NODE_OFF" | python3 -c "
import json, sys
lines = sys.stdin.read().splitlines()
users = json.loads(lines[0]).get('users', [])
node = json.loads(lines[1])
u = next((x for x in users if x['id'] == $USER_ID), None)
assert u is not None and u.get('online') is False and u.get('online_conns', 0) == 0
assert (node.get('status') or {}).get('proxy_conns', 0) == 0
" 2>/dev/null; then
    OFFLINE_OK=1
    break
  fi
  sleep 1
done
[ "$OFFLINE_OK" = "1" ] || fail "user/node did not return offline after disconnect: users=$USERS_OFF node=$NODE_OFF"
echo "  user returned offline=true->false and node proxy_conns=0 OK"

# 重启后 snell-server 立即恢复监听
check_http_via_socks 10805 || fail "Snell v5 new connection failed after user kill"
check_http_via_socks 10806 || fail "Snell v6 new connection failed after user kill"
echo "  user kill disconnected all Snell streams and restarted listeners cleanly OK!"

echo "[8/9] Verifying Snell online IP limit (max_online_ips=0 unlimited vs max_online_ips=1 reject)..."
remote "docker run -d --name $MH2_CONT --network $DEV_NET \
  -v \"\$(pwd)/$SNC1_DIR/mihomo.yaml:/root/.config/mihomo/config.yaml:ro\" \
  $MIHOMO_IMAGE -d /root/.config/mihomo >/dev/null"
sleep 2
MH2_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $MH2_CONT")"
[ -n "$MH2_IP" ] || fail "failed to get second mihomo IP"

# max_online_ips=0 (default unlimited): both distinct client IPs succeed
check_http_via_socks 10806 "$MH_CONT" || fail "Snell v6 client1 failed with max_online_ips=0"
check_http_via_socks 10806 "$MH2_CONT" || fail "Snell v6 client2 failed with max_online_ips=0"

# Set max_online_ips=1, action=reject; hold an active stream from MH_CONT so MH_IP occupies the 1 slot
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"max_online_ips\":1,\"online_ip_action\":\"reject\"}' $BASE_URL/api/users/$USER_ID >/dev/null"
start_slow_download "$DL6_CONT" 10806
LIMIT_OK=0
IP_LIST=""
for _i in $(seq 1 20); do
  IP_LIST="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER_ID/online-ips'" || true)"
  if printf '%s' "$IP_LIST" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d.get('effective_max_online_ips') == 1
assert d.get('effective_online_ip_action') == 'reject'
ips = [x['ip'] for x in d.get('ips', [])]
assert '$MH_IP' in ips
" 2>/dev/null; then
    LIMIT_OK=1
    break
  fi
  sleep 1
done
[ "$LIMIT_OK" = "1" ] || fail "Snell online-ips did not report client1: $IP_LIST"
sleep 2

# Second distinct IP (MH2_CONT) must be rejected; first IP (MH_CONT) still allowed
if remote "docker run --rm --name $TEST_CONT --network $DEV_NET $CURL_IMAGE \
  -fsS --max-time 6 --socks5-hostname ${MH2_CONT}:10806 https://1.1.1.1/cdn-cgi/trace >/dev/null 2>&1"; then
  fail "expected Snell client2 ($MH2_IP) to be rejected when max_online_ips=1 and action=reject"
fi
check_http_via_socks 10806 "$MH_CONT" || fail "expected Snell client1 ($MH_IP) to remain allowed"

# Restore max_online_ips=0 and stop extra containers
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"max_online_ips\":0,\"online_ip_action\":\"alert\"}' $BASE_URL/api/users/$USER_ID >/dev/null"
remote "docker rm -f $DL6_CONT $MH2_CONT >/dev/null 2>&1 || true"
echo "  Snell online IP limit (unlimited + reject second IP) verified OK!"

echo "[9/9] Unbinding user plan: verifying user_ports reclaimed and Snell v5/v6 ports reject connections..."
UP_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER_ID/plans'" | python3 -c 'import json,sys; ups=json.load(sys.stdin).get("user_plans",[]); print(ups[0]["id"] if ups else 0)')"
[ "$UP_ID" -gt 0 ] || fail "failed to locate user_plan id for user $USER_ID"
REV_BEFORE_UNBIND="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NODE_ID'" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("revision",0))')"
remote "curl -fsS -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' '$BASE_URL/api/user-plans/$UP_ID' >/dev/null"
wait_applied "$NODE_ID" "$((REV_BEFORE_UNBIND + 1))" || fail "agent did not apply config after unbinding plan"

for INB_CHECK_ID in "$V5_INB_ID" "$V6_INB_ID"; do
  UP_CNT="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/inbounds/$INB_CHECK_ID'" | python3 -c 'import json,sys; print(len(json.load(sys.stdin).get("user_ports") or []))')"
  [ "$UP_CNT" = "0" ] || fail "expected 0 user_ports on inbound $INB_CHECK_ID after unbind, got $UP_CNT"
done

if check_http_via_socks 10805 >/dev/null 2>&1; then
  fail "Snell v5 port should NOT accept connection after plan unbind"
fi
if check_http_via_socks 10806 >/dev/null 2>&1; then
  fail "Snell v6 port should NOT accept connection after plan unbind"
fi
echo "  plan unbind reclaimed user_ports and closed Snell v5/v6 user ports OK!"

echo "PASS"
