#!/usr/bin/env bash
# SQ1 服务器流量额度端到端联调脚本（支持 D1 多槽位并行，使用全新数据库）。
# 验证：网卡累计差值入库 → 超额触发 disable_inbounds 暂停节点全部入站 → 清用量后自动恢复入站。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-sq1-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
SOCKS_PORT="${AGENT_PORT_BASE}"

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 60 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 60 $DEV_AGENT 2>&1 || true" >&2
  exit 1
}

wait_applied() {
  local node_id="$1"
  local min_rev="${2:-1}"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id" 2>/dev/null || true)"
    if [ -n "$nj" ] && printf '%s' "$nj" | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get('revision',0)>=$min_rev and d.get('applied_rev')==d.get('revision') else 1)"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "[1/7] Cleaning slot $ZPROXY_SLOT and starting fresh $DEV_MASTER..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data"
"$(dirname "$0")/build.sh" e2e-sq1 >/dev/null
"$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then
    break
  fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

echo "[2/7] Logging in, creating node & starting $DEV_AGENT..."
setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed with HTTP $LOGIN_CODE"

CREATE_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"sq1-node\",\"address\":\"127.0.0.1\",\"quota_reset_day\":1,\"quota_mode\":\"both\",\"quota_action\":\"disable_inbounds\",\"renew_price\":\"\$5/mo\"}' \
  $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
"$(dirname "$0")/up.sh" "$DEV_AGENT"

# 等待节点上线且收到首次心跳（建立网卡基线）
for i in $(seq 1 30); do
  ST="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID/status" 2>/dev/null || true)"
  if [ -n "$ST" ] && printf '%s' "$ST" | python3 -c 'import json,sys; d=json.load(sys.stdin); hb=d.get("heartbeat") or {}; sys.exit(0 if d.get("online") and (hb.get("net_rx_total",0)>0 or hb.get("net_tx_total",0)>0) else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not report initial NIC heartbeat: $ST"
  sleep 1
done
echo "  node $NODE_ID online with NIC baseline"

echo "[3/7] Creating user and Socks5 inbound (port $SOCKS_PORT in container -> host $SOCKS_PORT)..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"sq1-user\"}' $BASE_URL/api/users")"
U_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
U_USER="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
U_PASS="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"sq1-socks\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":$SOCKS_PORT,\"settings\":{\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-sq1-plan" "$U_ID" >/dev/null
wait_applied "$NODE_ID" 1 || fail "sq1-socks inbound not applied"

CODE="$(remote "curl -sS --max-time 15 --socks5-hostname '${U_USER}:${U_PASS}@127.0.0.1:${SOCKS_PORT}' -o /dev/null -w '%{http_code}' https://example.com")"
[ "$CODE" = "200" ] || fail "initial socks5 request expected HTTP 200, got $CODE"
echo "  initial socks5 proxy working (HTTP 200)"

echo "[4/7] Setting small quota (8192 bytes) + disable_inbounds and generating traffic..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"quota_bytes\":8192,\"quota_action\":\"disable_inbounds\"}' \
  $BASE_URL/api/nodes/$NODE_ID >/dev/null"

# 通过代理多拉几次网页产生 >8KB 网卡流量，等待心跳差值入库触发超额
for round in 1 2 3; do
  remote "curl -sS --max-time 10 --socks5-hostname '${U_USER}:${U_PASS}@127.0.0.1:${SOCKS_PORT}' -o /dev/null https://example.com || true"
done

echo "[5/7] Waiting for quota_exceeded=true and inbounds disabled..."
EXCEEDED_REV=0
for i in $(seq 1 35); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("quota_exceeded") is True and d.get("applied_rev")==d.get("revision") and bool(d.get("quota_exceeded_reason")) else 1)'; then
    EXCEEDED_REV="$(printf '%s' "$NJ" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
    break
  fi
  [ "$i" -eq 35 ] && fail "node did not enter quota_exceeded state: $NJ"
  sleep 1
done
echo "  node exceeded quota (rev=$EXCEEDED_REV), verifying socks5 inbound is paused..."

# 入站已暂停：Socks5 连接必须失败
if remote "curl -fsS --max-time 5 --socks5-hostname '${U_USER}:${U_PASS}@127.0.0.1:${SOCKS_PORT}' -o /dev/null https://example.com 2>/dev/null"; then
  fail "socks5 inbound still reachable after quota_exceeded + disable_inbounds!"
fi
echo "  socks5 inbound confirmed disabled"

echo "[6/7] Checking GET /api/nodes (summary) and GET /api/nodes/$NODE_ID/quota (current + forecast)..."
Q_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID/quota")"
printf '%s' "$Q_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["current"]["exceeded"] is True, d
assert d["current"]["used_bytes"] >= 8192, d
assert d["forecast"]["will_exceed_before_reset"] is True, d
assert d["forecast"]["window_days"] >= 1, d
' || fail "unexpected GET /api/nodes/$NODE_ID/quota payload: $Q_JSON"

LIST_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes")"
printf '%s' "$LIST_JSON" | python3 -c '
import json, sys
nodes = json.load(sys.stdin)["nodes"]
assert len(nodes) == 1 and nodes[0]["quota"]["exceeded"] is True, nodes
' || fail "GET /api/nodes missing quota summary: $LIST_JSON"

echo "[7/7] Resetting quota usage (and raising quota) and verifying inbound auto-recovery..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"quota_bytes\":1073741824}' \
  $BASE_URL/api/nodes/$NODE_ID >/dev/null"
remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{}' \
  $BASE_URL/api/nodes/$NODE_ID/quota/reset >/dev/null"

wait_applied "$NODE_ID" "$((EXCEEDED_REV + 1))" || fail "node did not apply recovery config"

NJ_AFTER="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
printf '%s' "$NJ_AFTER" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("quota_exceeded") is False and d.get("quota_exceeded_reason","") == "", d' \
  || fail "node still marked quota_exceeded after reset: $NJ_AFTER"

CODE_AFTER="$(remote "curl -sS --max-time 15 --socks5-hostname '${U_USER}:${U_PASS}@127.0.0.1:${SOCKS_PORT}' -o /dev/null -w '%{http_code}' https://example.com")"
[ "$CODE_AFTER" = "200" ] || fail "socks5 inbound did not recover after quota reset (HTTP $CODE_AFTER)"
echo "  socks5 inbound automatically recovered (HTTP 200)"

echo "PASS"
