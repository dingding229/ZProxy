#!/usr/bin/env bash
# V9A 告警通知端到端联调脚本：
#   - 启动 zproxy- 前缀的本地 HTTP 接收器（同时提供 Webhook 接收与 Telegram mock API）
#   - 验证渠道加密存储与 API 脱敏、Webhook HMAC-SHA256 签名（X-ZProxy-Signature）
#   - 验证 Telegram mock API base URL 发送测试消息
#   - 验证真实 Agent 离线触发 node_offline 与重新上线触发 node_recovered（恢复类不受冷却抑制）
#   - 验证发送历史接口 /api/alerts/deliveries
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
RECEIVER_NAME="zproxy-v9a-receiver-${ZPROXY_SLOT:-0}"
V9A_DIR="$DEVDATA/v9a"
WEBHOOK_SECRET="v9a-e2e-hmac-secret-2026"
TG_TOKEN="123456:V9A-E2E-TG-TOKEN"

cleanup_v9a() {
  remote "docker rm -f $RECEIVER_NAME >/dev/null 2>&1 || true"
}
trap cleanup_v9a EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 30 $DEV_AGENT 2>&1 || true" >&2
  echo "--- receiver logs ---" >&2
  remote "docker logs --tail 30 $RECEIVER_NAME 2>&1 || true" >&2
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

echo "[1/6] Cleaning slot $ZPROXY_SLOT, building binaries, starting master + mock receiver..."
cleanup_v9a
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $V9A_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $V9A_DIR"
"$(dirname "$0")/build.sh" e2e-v9a >/dev/null

ZPROXY_ALERT_CHECK_INTERVAL_SEC=1 \
ZPROXY_ALERT_NODE_OFFLINE_SEC=3 \
  "$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

# 写入接收器脚本并启动 zproxy- 前缀容器，接入同一测试网络 $DEV_NET
remote "cat > $V9A_DIR/receiver.mjs <<'EOF'
import http from 'node:http'

const records = { webhook: [], telegram: [] }

const srv = http.createServer((req, res) => {
  const chunks = []
  req.on('data', (c) => chunks.push(c))
  req.on('end', () => {
    const raw = Buffer.concat(chunks).toString('utf8')
    if (req.method === 'GET' && req.url === '/records') {
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(records))
      return
    }
    if (req.method === 'POST' && req.url === '/webhook') {
      records.webhook.push({
        signature: req.headers['x-zproxy-signature'] || '',
        raw,
      })
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ ok: true }))
      return
    }
    if (req.method === 'POST' && req.url.endsWith('/sendMessage')) {
      let body = {}
      try { body = JSON.parse(raw) } catch {}
      records.telegram.push({ path: req.url, body })
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ ok: true, result: { message_id: records.telegram.length } }))
      return
    }
    res.writeHead(404)
    res.end('not found')
  })
})

srv.listen(9090, '0.0.0.0', () => {
  console.log('v9a receiver listening on :9090')
})
EOF
docker run -d --name $RECEIVER_NAME --network $DEV_NET \
  -v $V9A_DIR/receiver.mjs:/srv/receiver.mjs:ro \
  $NODE_IMAGE node /srv/receiver.mjs >/dev/null"

for i in $(seq 1 15); do
  if remote "docker exec $RECEIVER_NAME node -e \"fetch('http://127.0.0.1:9090/records').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))\""; then
    break
  fi
  [ "$i" -eq 15 ] && fail "mock receiver did not become ready"
  sleep 1
done

echo "[2/6] Logging in, creating node and starting agent..."
setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"v9a-node\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

ZPROXY_ALERT_CHECK_INTERVAL_SEC=1 \
ZPROXY_ALERT_NODE_OFFLINE_SEC=3 \
  "$(dirname "$0")/up.sh" "$DEV_AGENT"
wait_online "$NODE_ID" || fail "agent did not come online"

echo "[3/6] Creating Webhook and Telegram channels (checking secret masking)..."
WH_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"e2e-webhook\",\"type\":\"webhook\",\"enabled\":true,\"config\":{\"url\":\"http://$RECEIVER_NAME:9090/webhook\"},\"secret\":\"$WEBHOOK_SECRET\"}' \
  $BASE_URL/api/alerts/channels")"
WH_ID="$(printf '%s' "$WH_JSON" | python3 -c "
import json, sys
raw = sys.stdin.read()
assert '$WEBHOOK_SECRET' not in raw, 'webhook secret leaked in API response'
d = json.loads(raw)
assert d['has_secret'] is True and d['secret_masked'] == '***', f'unexpected mask: {d}'
print(d['id'])
")" || fail "webhook channel create/mask check failed: $WH_JSON"

TG_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"e2e-telegram\",\"type\":\"telegram\",\"enabled\":true,\"config\":{\"chat_id\":\"-10012345\",\"api_base_url\":\"http://$RECEIVER_NAME:9090\"},\"secret\":\"$TG_TOKEN\"}' \
  $BASE_URL/api/alerts/channels")"
TG_ID="$(printf '%s' "$TG_JSON" | python3 -c "
import json, sys
raw = sys.stdin.read()
assert '$TG_TOKEN' not in raw, 'telegram token leaked in API response'
d = json.loads(raw)
assert d['has_secret'] is True and d['secret_masked'] == '***', f'unexpected mask: {d}'
print(d['id'])
")" || fail "telegram channel create/mask check failed: $TG_JSON"

echo "[4/6] Sending test messages and verifying Webhook HMAC-SHA256 + Telegram mock..."
WH_TEST="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{}' $BASE_URL/api/alerts/channels/$WH_ID/test")"
printf '%s' "$WH_TEST" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"] is True, d' || fail "webhook test failed: $WH_TEST"

TG_TEST="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{}' $BASE_URL/api/alerts/channels/$TG_ID/test")"
printf '%s' "$TG_TEST" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["ok"] is True, d' || fail "telegram test failed: $TG_TEST"

echo "[5/6] Stopping agent -> verifying node_offline; restarting agent -> verifying node_recovered..."
remote "docker stop $DEV_AGENT >/dev/null"

for i in $(seq 1 20); do
  RECS="$(remote "docker exec $RECEIVER_NAME node -e \"fetch('http://127.0.0.1:9090/records').then(r=>r.text()).then(t=>console.log(t))\"")"
  if printf '%s' "$RECS" | python3 -c "
import json, sys
d = json.loads(sys.stdin.read())
wh_events = [json.loads(x['raw']).get('event') for x in d['webhook']]
tg_texts = [x['body'].get('text', '') for x in d['telegram']]
ok_wh = 'node_offline' in wh_events
ok_tg = any('离线' in t for t in tg_texts)
sys.exit(0 if ok_wh and ok_tg else 1)
"; then
    break
  fi
  [ "$i" -eq 20 ] && fail "node_offline event not received in time; records=$RECS"
  sleep 1
done

remote "docker start $DEV_AGENT >/dev/null"
wait_online "$NODE_ID" || fail "agent did not reconnect"

for i in $(seq 1 20); do
  RECS="$(remote "docker exec $RECEIVER_NAME node -e \"fetch('http://127.0.0.1:9090/records').then(r=>r.text()).then(t=>console.log(t))\"")"
  if printf '%s' "$RECS" | python3 -c "
import json, sys
d = json.loads(sys.stdin.read())
wh_events = [json.loads(x['raw']).get('event') for x in d['webhook']]
tg_texts = [x['body'].get('text', '') for x in d['telegram']]
ok_wh = 'node_recovered' in wh_events
ok_tg = any('恢复' in t for t in tg_texts)
sys.exit(0 if ok_wh and ok_tg else 1)
"; then
    break
  fi
  [ "$i" -eq 20 ] && fail "node_recovered event not received in time; records=$RECS"
  sleep 1
done

echo "[6/6] Verifying HMAC signatures on all webhook payloads and delivery history..."
RECS="$(remote "docker exec $RECEIVER_NAME node -e \"fetch('http://127.0.0.1:9090/records').then(r=>r.text()).then(t=>console.log(t))\"")"
printf '%s' "$RECS" | python3 -c "
import hashlib, hmac, json, sys
d = json.loads(sys.stdin.read())
secret = b'$WEBHOOK_SECRET'
assert len(d['webhook']) >= 3, f'expected >=3 webhook deliveries, got {len(d[\"webhook\"])}'
events = []
for item in d['webhook']:
    raw = item['raw'].encode('utf-8')
    expected = 'sha256=' + hmac.new(secret, raw, hashlib.sha256).hexdigest()
    assert item['signature'] == expected, f'HMAC mismatch: got {item[\"signature\"]} want {expected}'
    payload = json.loads(item['raw'])
    events.append(payload['event'])
assert 'test' in events and 'node_offline' in events and 'node_recovered' in events, f'missing events: {events}'
assert len(d['telegram']) >= 3, f'expected >=3 telegram deliveries, got {len(d[\"telegram\"])}'
print('Verified webhook HMAC signatures & telegram deliveries:', events)
" || fail "signature or payload assertion failed"

DELIV="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/alerts/deliveries?limit=20'")"
printf '%s' "$DELIV" | python3 -c '
import json, sys
d = json.load(sys.stdin)
total = d["total"]
deliveries = d["deliveries"]
assert total >= 6, f"expected >=6 deliveries in history, got {total}"
ev_types = {x["event_type"] for x in deliveries}
assert {"test", "node_offline", "node_recovered"}.issubset(ev_types), f"unexpected delivery events: {ev_types}"
assert all(x["status"] == "sent" for x in deliveries), f"unexpected failed deliveries: {deliveries}"
print("Verified delivery history total:", total, "events:", sorted(ev_types))
' || fail "delivery history assertion failed: $DELIV"

echo "PASS: V9A e2e completed successfully!"
