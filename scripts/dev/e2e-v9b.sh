#!/usr/bin/env bash
# V9B 在线 IP / 设备数限制端到端联调脚本。
# 验证：每用户 max_online_ips=1 + reject 拒绝第二来源 IP；alert 模式允许并统计两个 IP；手动 kick 10 分钟封禁。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
V9B_DIR="$DEVDATA/v9b"
AGENT_CTR="zproxy-v9b-agent${SLOT_SUFFIX}"
ECHO_CTR="zproxy-v9b-echo${SLOT_SUFFIX}"
CLI1_CTR="zproxy-v9b-cli1${SLOT_SUFFIX}"
CLI2_CTR="zproxy-v9b-cli2${SLOT_SUFFIX}"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.12.12"
ZPROXY_ARCH="${ZPROXY_ARCH:-amd64}"

cleanup_v9b() {
  remote "docker rm -f $CLI1_CTR $CLI2_CTR $ECHO_CTR $AGENT_CTR >/dev/null 2>&1 || true"
}
trap cleanup_v9b EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- v9b agent logs ---" >&2
  remote "docker logs --tail 50 $AGENT_CTR 2>&1 || true" >&2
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

echo "[1/5] Cleaning slot $ZPROXY_SLOT, building binaries, starting master + agent + echo..."
cleanup_v9b
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $V9B_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $V9B_DIR"
"$(dirname "$0")/build.sh" e2e-v9b >/dev/null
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

remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"V9B-Node\",\"address\":\"$AGENT_CTR\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

# ZPROXY_ONLINE_IP_REPORT_SEC=2 so online_ip.report / online_ip.policy converge within 2-3s
remote "docker run -d --name $AGENT_CTR --network $DEV_NET \
  -e ZPROXY_ONLINE_IP_REPORT_SEC=2 \
  -v \"\$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-$ZPROXY_ARCH:/usr/local/bin/zproxy-agent:ro\" \
  -v \"\$(pwd)/$DEVDATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro\" \
  -v \"\$(pwd)/$DEVDATA/agent-data:/var/lib/zproxy-agent\" \
  zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

remote "docker run -d --name $ECHO_CTR --network $DEV_NET --network-alias echo.v9b.example \
  node:22-bookworm node -e 'require(\"http\").createServer((req,res)=>{res.end(\"V9B_OK\")}).listen(18080,\"0.0.0.0\")' >/dev/null"

wait_online "$NODE_ID" || fail "v9b agent did not come online"

echo "[2/5] Creating user (max_online_ips=1, action=reject) and Shadowsocks inbound..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"v9b-user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_SS_KEY="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"max_online_ips\":1,\"online_ip_action\":\"reject\"}' $BASE_URL/api/users/$USER_ID >/dev/null"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"ss-v9b\",\"name\":\"V9B | SS\",\"protocol\":\"shadowsocks\",\"port\":20001,\"settings\":{\"method\":\"aes-128-gcm\"}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"

bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-v9b-plan" "$USER_ID" >/dev/null
wait_applied "$NODE_ID" 1 || fail "inbound config did not apply"

echo "[3/5] Starting two sing-box clients with distinct source IPs..."
remote "cat > $V9B_DIR/singbox.json <<EOF
{
  \"log\": { \"level\": \"warn\" },
  \"inbounds\": [{ \"type\": \"mixed\", \"listen\": \"0.0.0.0\", \"listen_port\": 1080 }],
  \"outbounds\": [{
    \"type\": \"shadowsocks\",
    \"tag\": \"proxy\",
    \"server\": \"$AGENT_CTR\",
    \"server_port\": 20001,
    \"method\": \"aes-128-gcm\",
    \"password\": \"$USER_SS_KEY\"
  }]
}
EOF"

remote "docker run -d --name $CLI1_CTR --network $DEV_NET -v \"\$(pwd)/$V9B_DIR/singbox.json:/etc/sing-box/config.json:ro\" $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
remote "docker run -d --name $CLI2_CTR --network $DEV_NET -v \"\$(pwd)/$V9B_DIR/singbox.json:/etc/sing-box/config.json:ro\" $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2

CLI1_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $CLI1_CTR")"
CLI2_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $CLI2_CTR")"
echo "Client 1 IP: $CLI1_IP, Client 2 IP: $CLI2_IP"

# Client 1 connects -> succeeds
OUT1="$(remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 8 -x socks5h://$CLI1_CTR:1080 http://echo.v9b.example:18080/")"
[ "$OUT1" = "V9B_OK" ] || fail "client 1 initial request failed: $OUT1"

# Poll for online_ip.report -> online_ip.policy push (up to 20s)
IP_LIST=""
ONLINE_OK=0
for _i in $(seq 1 20); do
  IP_LIST="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users/$USER_ID/online-ips" || true)"
  if printf '%s' "$IP_LIST" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d.get('effective_max_online_ips') == 1
assert d.get('effective_online_ip_action') == 'reject'
ips = [x['ip'] for x in d.get('ips', [])]
assert '$CLI1_IP' in ips
print('Verified online-ips:', ips)
" 2>/dev/null; then
    ONLINE_OK=1
    break
  fi
  sleep 1
done
[ "$ONLINE_OK" = "1" ] || fail "online-ips check failed: $IP_LIST"

echo "[4/5] Verifying Client 2 is rejected in reject mode..."
if remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 5 -x socks5h://$CLI2_CTR:1080 http://echo.v9b.example:18080/ >/dev/null 2>&1"; then
  fail "expected Client 2 to be rejected when max_online_ips=1 and action=reject"
fi
echo "Client 2 rejected as expected."

echo "[5/5] Switching to alert mode -> Client 2 allowed -> manual kick blocks Client 2..."
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"max_online_ips\":1,\"online_ip_action\":\"alert\"}' $BASE_URL/api/users/$USER_ID >/dev/null"
sleep 3

OUT2="$(remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 8 -x socks5h://$CLI2_CTR:1080 http://echo.v9b.example:18080/")"
[ "$OUT2" = "V9B_OK" ] || fail "client 2 should succeed in alert mode, got: $OUT2"

IP_LIST2=""
ONLINE2_OK=0
for _i in $(seq 1 20); do
  IP_LIST2="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users/$USER_ID/online-ips" || true)"
  if printf '%s' "$IP_LIST2" | python3 -c "
import json, sys
d = json.load(sys.stdin)
ips = [x['ip'] for x in d.get('ips', [])]
assert '$CLI1_IP' in ips and '$CLI2_IP' in ips
print('Verified both IPs tracked in alert mode:', ips)
" 2>/dev/null; then
    ONLINE2_OK=1
    break
  fi
  sleep 1
done
[ "$ONLINE2_OK" = "1" ] || fail "expected both IPs in online-ips: $IP_LIST2"

# Manual kick Client 2 IP
remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"ip\":\"$CLI2_IP\",\"duration_sec\":600}' $BASE_URL/api/users/$USER_ID/online-ips/kick >/dev/null"
sleep 1

if remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 5 -x socks5h://$CLI2_CTR:1080 http://echo.v9b.example:18080/ >/dev/null 2>&1"; then
  fail "expected Client 2 to be blocked after manual kick"
fi

echo "PASS: V9B e2e passed (reject mode, alert mode, online-ips list, manual kick)"
