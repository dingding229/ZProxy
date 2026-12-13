#!/usr/bin/env bash
# NF3 按用户访问审计（含 Snell meta skuid + 每用户 DNS + conntrack NEW/UPDATE/DESTROY，以及其他协议）端到端联调脚本。
# 所有容器以 zproxy-nf3- 开头；仅在 zproxy- 容器网络命名空间内设置 --sysctl，不改宿主机。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
NF3_DIR="$DEVDATA/nf3"
AGENT_CTR="zproxy-nf3-agent${SLOT_SUFFIX}"
ECHO_CTR="zproxy-nf3-echo${SLOT_SUFFIX}"
MH_CTR="zproxy-nf3-mihomo${SLOT_SUFFIX}"
SB_CTR="zproxy-nf3-singbox${SLOT_SUFFIX}"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.12.12"
ZPROXY_ARCH="${ZPROXY_ARCH:-amd64}"

cleanup_nf3() {
  remote "docker rm -f $MH_CTR $SB_CTR $ECHO_CTR $AGENT_CTR >/dev/null 2>&1 || true"
}
trap cleanup_nf3 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- nf3 agent logs ---" >&2
  remote "docker logs --tail 50 $AGENT_CTR 2>&1 || true" >&2
  echo "--- mihomo logs ---" >&2
  remote "docker logs --tail 25 $MH_CTR 2>&1 || true" >&2
  echo "--- sing-box logs ---" >&2
  remote "docker logs --tail 25 $SB_CTR 2>&1 || true" >&2
  exit 1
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

echo "[1/6] Cleaning slot $ZPROXY_SLOT, building snell-bundled binaries, starting master + nf3 agent + echo target..."
cleanup_nf3
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $NF3_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $NF3_DIR"
ZPROXY_BUILD_TAGS="snell_bundled" "$(dirname "$0")/build.sh" e2e-nf3 >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"
"$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

# Allow landing direct outbound to reach Docker-network echo container (172.x.x.x)
remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"NF3-Node\",\"address\":\"$AGENT_CTR\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

# Start Agent container with per-netns conntrack acct/timestamp & short TIME_WAIT (2s) so DESTROY flushes quickly
remote "docker run -d --name $AGENT_CTR --network $DEV_NET --cap-add NET_ADMIN \
  --sysctl net.netfilter.nf_conntrack_acct=1 \
  --sysctl net.netfilter.nf_conntrack_timestamp=1 \
  --sysctl net.netfilter.nf_conntrack_tcp_timeout_time_wait=2 \
  --sysctl net.netfilter.nf_conntrack_tcp_timeout_close=2 \
  -v \"\$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-$ZPROXY_ARCH:/usr/local/bin/zproxy-agent:ro\" \
  -v \"\$(pwd)/$DEVDATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro\" \
  -v \"\$(pwd)/$DEVDATA/agent-data:/var/lib/zproxy-agent\" \
  zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

# Start HTTP echo server reachable by two domain aliases on $DEV_NET (resolved via Docker embedded DNS 127.0.0.11)
remote "docker run -d --name $ECHO_CTR --network $DEV_NET \
  --network-alias web.nf3.example --network-alias api.nf3.example \
  node:22-bookworm node -e 'require(\"http\").createServer((req,res)=>{res.end(\"NF3_AUDIT_OK_\"+\"A\".repeat(4096))}).listen(18080,\"0.0.0.0\")' >/dev/null"
ECHO_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $ECHO_CTR")"
echo "Echo target IP: $ECHO_IP (web.nf3.example / api.nf3.example)"

wait_online "$NODE_ID" || fail "nf3 agent did not come online"

echo "[2/6] Creating user + Snell v6 (access_log=true) + Shadowsocks (access_log=true) inbounds..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"nf3-user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_PSK="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"
USER_SS_KEY="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"

SNELL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"snell-audit\",\"name\":\"NF3 | Snell\",\"protocol\":\"snell\",\"port\":0,\"access_log\":true,\"settings\":{\"version\":6,\"mode\":\"default\",\"port_range_start\":35000,\"port_range_end\":35005}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
SNELL_ID="$(printf '%s' "$SNELL_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"ss-audit\",\"name\":\"NF3 | SS\",\"protocol\":\"shadowsocks\",\"port\":20001,\"access_log\":true,\"settings\":{\"method\":\"aes-128-gcm\"}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"

bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-nf3-plan" "$USER_ID" >/dev/null
SNELL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$SNELL_ID")"
SNELL_PORT="$(printf '%s' "$SNELL_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for up in d.get('user_ports') or []:
    if up.get('user_id') == $USER_ID:
        print(up['port'])
        sys.exit(0)
sys.exit(1)
")" || fail "failed to get snell user port: $SNELL_JSON"

wait_applied "$NODE_ID" 2 || fail "nf3 agent did not apply inbounds"
sleep 1

echo "[3/6] Sending real traffic via Snell v6 (:$SNELL_PORT -> web.nf3.example) and Shadowsocks (:20001 -> api.nf3.example)..."
remote "cat > $NF3_DIR/mihomo.yaml <<EOF
mixed-port: 17890
allow-lan: true
bind-address: 0.0.0.0
log-level: info
proxies:
  - name: snell-out
    type: snell
    server: $AGENT_CTR
    port: $SNELL_PORT
    psk: \"$USER_PSK\"
    version: 6
listeners:
  - name: socks-snell
    type: socks
    port: 10806
    listen: 0.0.0.0
    proxy: snell-out
EOF
docker run -d --name $MH_CTR --network $DEV_NET \
  -v \"\$(pwd)/$NF3_DIR/mihomo.yaml:/root/.config/mihomo/config.yaml:ro\" \
  $MIHOMO_IMAGE -d /root/.config/mihomo >/dev/null"

remote "cat > $NF3_DIR/singbox.json <<EOF
{
  \"log\": {\"level\": \"warn\"},
  \"inbounds\": [
    {\"type\": \"socks\", \"tag\": \"socks-in\", \"listen\": \"0.0.0.0\", \"listen_port\": 10808}
  ],
  \"outbounds\": [
    {
      \"type\": \"shadowsocks\",
      \"tag\": \"ss-out\",
      \"server\": \"$AGENT_CTR\",
      \"server_port\": 20001,
      \"method\": \"aes-128-gcm\",
      \"password\": \"$USER_SS_KEY\"
    }
  ]
}
EOF
docker run -d --name $SB_CTR --network $DEV_NET \
  -v \"\$(pwd)/$NF3_DIR/singbox.json:/etc/sing-box/config.json:ro\" \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"

sleep 2

SNELL_OK=0
for i in $(seq 1 10); do
  OUT="$(remote "docker run --rm --network $DEV_NET node:22-bookworm curl -fsS --max-time 8 --proxy socks5h://$MH_CTR:10806 http://web.nf3.example:18080/snell 2>/dev/null" || true)"
  if printf '%s' "$OUT" | grep -q "NF3_AUDIT_OK_"; then SNELL_OK=1; break; fi
  sleep 1
done
[ "$SNELL_OK" = "1" ] || fail "Snell traffic to web.nf3.example failed"

SS_OK=0
for i in $(seq 1 10); do
  OUT="$(remote "docker run --rm --network $DEV_NET node:22-bookworm curl -fsS --max-time 8 --proxy socks5h://$SB_CTR:10808 http://api.nf3.example:18080/ss 2>/dev/null" || true)"
  if printf '%s' "$OUT" | grep -q "NF3_AUDIT_OK_"; then SS_OK=1; break; fi
  sleep 1
done
[ "$SS_OK" = "1" ] || fail "Shadowsocks traffic to api.nf3.example failed"

echo "[4/6] Waiting for Snell conntrack DESTROY flush and querying /api/users/$USER_ID/access?group_by=domain..."
# Poll up to 15s for both Snell (after 2s TIME_WAIT + conntrack GC) and SS entries to appear
DOMAIN_OK=0
DOMAIN_JSON=""
for i in $(seq 1 15); do
  DOMAIN_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER_ID/access?group_by=domain'")"
  if printf '%s' "$DOMAIN_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for item in d.get('domains') or []:
    if item.get('domain') == 'nf3.example' and item.get('count', 0) >= 2 and item.get('down', 0) >= 8000:
        sys.exit(0)
sys.exit(1)
"; then
    DOMAIN_OK=1
    break
  fi
  sleep 1
done
[ "$DOMAIN_OK" = "1" ] || fail "domain aggregation missing nf3.example with count>=2 & down>=8000: $DOMAIN_JSON"

echo "[5/6] Verifying /api/users/$USER_ID/access?group_by=none (both Snell & SS entries with dest_ip) and CSV export..."
ENTRIES_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER_ID/access?group_by=none'")"
printf '%s' "$ENTRIES_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
entries = d.get('entries') or []
snell_hit = any(
    e.get('inbound') == 'snell-audit'
    and e.get('destination') == 'web.nf3.example:18080'
    and e.get('dest_ip') == '$ECHO_IP'
    and e.get('down', 0) >= 4000
    for e in entries
)
ss_hit = any(
    e.get('inbound') == 'ss-audit'
    and e.get('destination') == 'api.nf3.example:18080'
    and e.get('dest_ip') == '$ECHO_IP'
    and e.get('down', 0) >= 4000
    for e in entries
)
assert snell_hit, f'missing snell-audit entry: {entries}'
assert ss_hit, f'missing ss-audit entry: {entries}'
" || fail "entries check failed: $ENTRIES_JSON"

CSV_OUT="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER_ID/access/export.csv'")"
printf '%s' "$CSV_OUT" | grep -q "web.nf3.example:18080" || fail "CSV export missing Snell domain"
printf '%s' "$CSV_OUT" | grep -q "api.nf3.example:18080" || fail "CSV export missing SS domain"

echo "[6/6] Verifying access_log_keep_days setting..."
SET_JSON="$(remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"access_log_keep_days\":14}' $BASE_URL/api/settings")"
printf '%s' "$SET_JSON" | python3 -c 'import json,sys; assert json.load(sys.stdin).get("access_log_keep_days") == 14' \
  || fail "access_log_keep_days update failed: $SET_JSON"

echo "PASS: e2e-nf3 Snell + Shadowsocks per-user access audit, domain aggregation, CSV export, and keep_days setting all verified!"
