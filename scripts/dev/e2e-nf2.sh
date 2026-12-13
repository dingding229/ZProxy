#!/usr/bin/env bash
# NF2 多层转发（A → B → 落地入站）端到端联调脚本：
#   - 3 个 Agent 容器：$DEV_AGENT（落地）、$DEV_AGENT2（B 跳）、zproxy-nf2-agent3（A 跳）
#   - 客户端经 sing-box 走 A → B → 落地 代理访问内网 HTTP echo 服务
#   - 修改 B 监听端口后，验证 A 自动级联更新且客户端经 A 仍可正常通信
#   - 删除 B 返回 409 forward_in_use 且附带下游列表
#   - 订阅输出 3 条入口（直连 / B → 落地 / A → B → 落地）
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
NF2_DIR="$DEVDATA/nf2"
AGENT3="zproxy-nf2-agent3${SLOT_SUFFIX}"
ECHO_CTR="zproxy-nf2-echo${SLOT_SUFFIX}"
CLIENT_CTR="zproxy-nf2-singbox${SLOT_SUFFIX}"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.12.12"
ZPROXY_ARCH="${ZPROXY_ARCH:-amd64}"

cleanup_nf2() {
  remote "docker rm -f $CLIENT_CTR $ECHO_CTR $AGENT3 $DEV_AGENT2 >/dev/null 2>&1 || true"
}
trap cleanup_nf2 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- landing agent logs ---" >&2
  remote "docker logs --tail 25 $DEV_AGENT 2>&1 || true" >&2
  echo "--- hop B agent2 logs ---" >&2
  remote "docker logs --tail 25 $DEV_AGENT2 2>&1 || true" >&2
  echo "--- hop A agent3 logs ---" >&2
  remote "docker logs --tail 25 $AGENT3 2>&1 || true" >&2
  echo "--- sing-box logs ---" >&2
  remote "docker logs --tail 25 $CLIENT_CTR 2>&1 || true" >&2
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

get_node_rev() {
  local node_id="$1"
  remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("revision", 0))'
}

proxy_curl_check() {
  local expect="$1"
  local last_out=""
  for i in $(seq 1 10); do
    last_out="$(remote "docker run --rm --network $DEV_NET node:22-bookworm curl -sS --max-time 5 --proxy socks5h://$CLIENT_CTR:10808 http://$ECHO_CTR:18088 2>&1" || true)"
    if [ "$last_out" = "$expect" ]; then
      return 0
    fi
    sleep 1
  done
  echo "last proxy curl output: $last_out" >&2
  return 1
}

echo "[1/6] Cleaning slot $ZPROXY_SLOT, building binaries, starting master + 3 agents (Landing, B, A)..."
cleanup_nf2
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $DEVDATA/agent3 $DEVDATA/agent3-data $DEVDATA/cookies.txt $NF2_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $DEVDATA/agent3 $DEVDATA/agent3-data $NF2_DIR"
"$(dirname "$0")/build.sh" e2e-nf2 >/dev/null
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

LAND_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"JP-Landing\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
LAND_ID="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
LAND_TOKEN="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

NODEB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"JP-Relay\",\"address\":\"$DEV_AGENT2\"}' $BASE_URL/api/nodes")"
NODEB_ID="$(printf '%s' "$NODEB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODEB_TOKEN="$(printf '%s' "$NODEB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

NODEA_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"HK\",\"address\":\"$AGENT3\"}' $BASE_URL/api/nodes")"
NODEA_ID="$(printf '%s' "$NODEA_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODEA_TOKEN="$(printf '%s' "$NODEA_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $LAND_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF
cat > $DEVDATA/agent2/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODEB_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF
cat > $DEVDATA/agent3/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODEA_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

"$(dirname "$0")/up.sh" "$DEV_AGENT" "$DEV_AGENT2"
remote "docker run -d --name $AGENT3 --network $DEV_NET --cap-add NET_ADMIN \
  -v \"\$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-$ZPROXY_ARCH:/usr/local/bin/zproxy-agent:ro\" \
  -v \"\$(pwd)/$DEVDATA/agent3/config.yaml:/etc/zproxy-agent/config.yaml:ro\" \
  -v \"\$(pwd)/$DEVDATA/agent3-data:/var/lib/zproxy-agent\" \
  zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

remote "docker run -d --name $ECHO_CTR --network $DEV_NET node:22-bookworm \
  node -e 'require(\"http\").createServer((req,res)=>{res.end(\"NF2_CHAIN_OK\")}).listen(18088,\"0.0.0.0\")' >/dev/null"

wait_online "$LAND_ID" || fail "landing agent did not come online"
wait_online "$NODEB_ID" || fail "hop B agent2 did not come online"
wait_online "$NODEA_ID" || fail "hop A agent3 did not come online"

echo "[2/6] Creating user, landing Shadowsocks inbound (:20001), hop B (:31001), hop A (:32001)..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"nf2-user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_TOKEN="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"
USER_SS_KEY="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"

INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"JP-Landing | SS\",\"protocol\":\"shadowsocks\",\"port\":20001,\"settings\":{\"method\":\"aes-128-gcm\"}}' \
  $BASE_URL/api/nodes/$LAND_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

HOPB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"items\":[{\"node_id\":$NODEB_ID,\"port\":31001,\"network\":\"tcp_udp\"}]}' \
  $BASE_URL/api/inbounds/$INB_ID/relays")"
HOPB_ID="$(printf '%s' "$HOPB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["relays"][0]["id"])')"

HOPA_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"items\":[{\"node_id\":$NODEA_ID,\"port\":32001,\"network\":\"tcp\"}]}' \
  $BASE_URL/api/forwards/$HOPB_ID/relays")"
HOPA_ID="$(printf '%s' "$HOPA_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)['relays'][0]
assert d.get('relay_forward_id') == $HOPB_ID, f'wrong relay_forward_id: {d}'
ch = d.get('chain') or {}
assert len(ch.get('hops') or []) == 2, f'expected 2 hops in chain: {ch}'
assert ch['hops'][0]['node_name'] == 'HK' and ch['hops'][1]['node_name'] == 'JP-Relay', f'wrong hop order: {ch}'
print(d['id'])
")" || fail "hop A creation / chain assertion failed: $HOPA_JSON"

bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-nf2-plan" "$USER_ID" >/dev/null
wait_applied "$LAND_ID" 1 || fail "landing agent did not apply config"
wait_applied "$NODEB_ID" 1 || fail "hop B agent2 did not apply config"
wait_applied "$NODEA_ID" 1 || fail "hop A agent3 did not apply config"

echo "[3/6] Verifying real client traffic through A(:32001) -> B(:31001) -> Landing(:20001) -> echo..."
remote "cat > $NF2_DIR/singbox.json <<EOF
{
  \"log\": {\"level\": \"info\"},
  \"inbounds\": [
    {\"type\": \"socks\", \"tag\": \"socks-in\", \"listen\": \"0.0.0.0\", \"listen_port\": 10808}
  ],
  \"outbounds\": [
    {
      \"type\": \"shadowsocks\",
      \"tag\": \"ss-out\",
      \"server\": \"$AGENT3\",
      \"server_port\": 32001,
      \"method\": \"aes-128-gcm\",
      \"password\": \"$USER_SS_KEY\"
    }
  ]
}
EOF
docker run -d --name $CLIENT_CTR --network $DEV_NET \
  -v \"\$(pwd)/$NF2_DIR/singbox.json:/etc/sing-box/config.json:ro\" \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"

proxy_curl_check "NF2_CHAIN_OK" || fail "client traffic via A -> B -> Landing failed before port change"

echo "[4/6] Changing hop B listen port 31001 -> 31555 and verifying cascade rebuild + traffic..."
REV_B_BEFORE="$(get_node_rev "$NODEB_ID")"
REV_A_BEFORE="$(get_node_rev "$NODEA_ID")"

remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"port\":31555}' $BASE_URL/api/forwards/$HOPB_ID >/dev/null"

wait_applied "$NODEB_ID" "$((REV_B_BEFORE + 1))" || fail "hop B did not apply updated port 31555"
wait_applied "$NODEA_ID" "$((REV_A_BEFORE + 1))" || fail "hop A did not cascade-apply updated target 31555"

HOPA_AFTER="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/forwards/$HOPA_ID")"
printf '%s' "$HOPA_AFTER" | python3 -c "
import json, sys
d = json.load(sys.stdin)
t = d.get('targets') or []
assert len(t) == 1 and t[0].get('addr') == '$DEV_AGENT2:31555', f'hop A target not cascaded: {t}'
" || fail "hop A target check failed: $HOPA_AFTER"

proxy_curl_check "NF2_CHAIN_OK" || fail "client traffic via A -> B(31555) -> Landing failed after cascade"

echo "[5/6] Verifying DELETE hop B returns 409 forward_in_use with downstream A..."
DEL_RESP="$(remote "curl -sS -w '\n%{http_code}' -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' $BASE_URL/api/forwards/$HOPB_ID")"
DEL_CODE="$(printf '%s' "$DEL_RESP" | tail -n1)"
DEL_BODY="$(printf '%s' "$DEL_RESP" | sed '$d')"
[ "$DEL_CODE" = "409" ] || fail "expected 409 deleting hop B, got $DEL_CODE: $DEL_BODY"
printf '%s' "$DEL_BODY" | python3 -c "
import json, sys
e = json.load(sys.stdin).get('error') or {}
assert e.get('code') == 'forward_in_use', f'wrong error code: {e}'
ds = (e.get('details') or {}).get('downstreams') or []
assert any(item.get('id') == $HOPA_ID for item in ds), f'downstream hop A missing: {ds}'
" || fail "409 forward_in_use payload check failed: $DEL_BODY"

echo "[6/6] Verifying Clash subscription contains 3 entries (direct, JP-Relay -> Landing, HK -> Landing)..."
CLASH_SUB="$(remote "curl -fsS '$BASE_URL/sub/$USER_TOKEN?target=clash'")"
printf '%s' "$CLASH_SUB" | python3 -c "
import re, sys
text = sys.stdin.read()
for expected in [
    'name: JP-Landing | Shadowsocks',
    'name: JP-Relay -> JP-Landing | Shadowsocks',
    'name: HK -> JP-Landing | Shadowsocks',
    'server: $DEV_AGENT',
    'port: 20001',
    'server: $DEV_AGENT2',
    'port: 31555',
    'server: $AGENT3',
    'port: 32001',
]:
    assert expected in text, f'missing {expected!r} in clash sub:\n{text}'
" || fail "clash subscription check failed"

echo "PASS: e2e-nf2 multi-hop forwarding, cascade rebuild, 409 forward_in_use, and subscriptions all verified!"
