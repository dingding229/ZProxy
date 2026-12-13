#!/usr/bin/env bash
# PK1 套餐与用户套餐端到端联调脚本（支持多槽位，全新数据库，内部目标无外网大流量）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
C_TARGET="zproxy-pk1-target${SLOT_SUFFIX}"
C_TESTER="zproxy-pk1-tester${SLOT_SUFFIX}"

cleanup_pk1() {
  remote "docker rm -f $C_TARGET $C_TESTER >/dev/null 2>&1 || true"
}
trap cleanup_pk1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 50 $DEV_AGENT 2>&1 || true" >&2
  exit 1
}

wait_applied() {
  local nid="$1" min_rev="${2:-1}"
  for _ in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$nid")"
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

socks_get() {
  local port="$1" path="$2"
  remote "docker run --rm --name $C_TESTER --network $DEV_NET curlimages/curl:8.12.1 \
    -fsS --max-time 10 --socks5-hostname '$U_SOCKS_USER:$U_SOCKS_PASS@$DEV_AGENT:$port' -o /dev/null 'http://$TARGET_IP:8080$path'"
}

echo "[1/8] Cleaning slot $ZPROXY_SLOT, building binaries, starting master (traffic_interval=3s) & agent..."
cleanup_pk1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/pk1 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/pk1"

"$(dirname "$0")/build.sh" e2e-pk1 >/dev/null
ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"
remote "python3 -c \"import sqlite3; c=sqlite3.connect('$DEVDATA/master/zproxy.db'); c.execute(\\\"INSERT OR REPLACE INTO settings(key,value) VALUES('block_private_ip','false')\\\"); c.commit(); c.close()\""

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"pk1-node\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" $DEV_AGENT

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then break; fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/8] Starting internal HTTP payload server (1.5 MiB + 1 KiB)..."
remote "docker run -d --name $C_TARGET --network $DEV_NET $NODE_IMAGE node -e '
const http = require(\"node:http\");
const big = Buffer.alloc(1572864, 0x41); // 1.5 MiB
const small = Buffer.alloc(1024, 0x42);
http.createServer((req, res) => {
  const body = req.url === \"/big\" ? big : small;
  res.writeHead(200, {\"Content-Length\": String(body.length)});
  res.end(body);
}).listen(8080, \"0.0.0.0\", () => console.log(\"pk1-target ready\"));
' >/dev/null"
for _ in $(seq 1 20); do
  if remote "docker logs $C_TARGET 2>&1 | grep -q 'pk1-target ready'"; then break; fi
  sleep 1
done
TARGET_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $C_TARGET")"
[ -n "$TARGET_IP" ] || fail "failed to get $C_TARGET IP"

echo "[3/8] Creating 2 inbounds (inb-a :18100, inb-b :18101), 2 plans (1 MiB limited + unlimited backup), and 1 user holding both..."
INB_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"inb-a\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18100,\"settings\":{\"udp\":false},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
INB_A_ID="$(printf '%s' "$INB_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

INB_B="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"inb-b\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18101,\"settings\":{\"udp\":false},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
INB_B_ID="$(printf '%s' "$INB_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

SN_A_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/sub-nodes?inbound_id=$INB_A_ID'" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_nodes"][0]["id"])')"
SN_B_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/sub-nodes?inbound_id=$INB_B_ID'" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_nodes"][0]["id"])')"

P_LIM="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"pk1-1mb\",\"quota_bytes\":1048576,\"period_kind\":\"monthly\",\"reset_day\":0,\"count_mode\":\"both\",\"multiplier\":1.0,\"duration_days\":30,\"sub_node_ids\":[$SN_A_ID]}' \
  $BASE_URL/api/plans")"
P_LIM_ID="$(printf '%s' "$P_LIM" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

P_BAK="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"pk1-backup\",\"quota_bytes\":0,\"period_kind\":\"none\",\"count_mode\":\"both\",\"multiplier\":1.0,\"duration_days\":30,\"sub_node_ids\":[$SN_B_ID]}' \
  $BASE_URL/api/plans")"
P_BAK_ID="$(printf '%s' "$P_BAK" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

U_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"pk1-user\"}' $BASE_URL/api/users")"
U_ID="$(printf '%s' "$U_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
U_SOCKS_USER="$(printf '%s' "$U_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
U_SOCKS_PASS="$(printf '%s' "$U_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

UP_LIM="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"plan_id\":$P_LIM_ID,\"priority\":1}' $BASE_URL/api/users/$U_ID/plans")"
UP_LIM_ID="$(printf '%s' "$UP_LIM" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"plan_id\":$P_BAK_ID,\"priority\":2}' $BASE_URL/api/users/$U_ID/plans >/dev/null"
wait_applied "$NODE_ID" 1 || fail "initial config not applied"

echo "[4/8] Downloading 1.5 MiB via inb-a to exceed 1 MiB quota -> wait for exhausted..."
socks_get 18100 "/big" || fail "initial download via inb-a failed"
socks_get 18101 "/small" || fail "initial request via inb-b failed"

EXHAUSTED=0
for _ in $(seq 1 25); do
  UPJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/user-plans/$UP_LIM_ID")"
  ST="$(printf '%s' "$UPJ" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')"
  if [ "$ST" = "exhausted" ]; then
    EXHAUSTED=1
    break
  fi
  sleep 1
done
[ "$EXHAUSTED" = "1" ] || fail "up-limited did not transition to exhausted"
wait_applied "$NODE_ID" 1 || fail "exhausted config not applied"
sleep 1

echo "[5/8] Verifying inb-a is blocked while inb-b (backup plan) still works..."
if socks_get 18100 "/small" 2>/dev/null; then
  fail "inb-a should be rejected after plan exhausted"
fi
socks_get 18101 "/small" || fail "inb-b (backup plan) should still work when limited plan is exhausted"
echo "  confirmed: inb-a rejected, inb-b still reachable"

echo "[6/8] Adding +2 MiB traffic to up-limited -> verifying recovery to active and inb-a works..."
REV_NOW="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
ADD_RESP="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"bytes\":2097152}' $BASE_URL/api/user-plans/$UP_LIM_ID/add-traffic")"
ADD_ST="$(printf '%s' "$ADD_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')"
[ "$ADD_ST" = "active" ] || fail "expected active after add-traffic, got $ADD_ST"
wait_applied "$NODE_ID" "$((REV_NOW + 1))" || fail "add-traffic config not applied"
socks_get 18100 "/small" || fail "inb-a should work again after add-traffic"
echo "  confirmed: add-traffic restored inb-a"

echo "[7/8] Expiring up-limited -> verifying inb-a blocked, then renewing -> verifying inb-a restored..."
PAST_TS=$(( $(date +%s) - 60 ))
REV_NOW="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
EXP_RESP="$(remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"expires_at\":$PAST_TS}' $BASE_URL/api/user-plans/$UP_LIM_ID")"
EXP_ST="$(printf '%s' "$EXP_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')"
[ "$EXP_ST" = "expired" ] || fail "expected expired after setting past expires_at, got $EXP_ST"
wait_applied "$NODE_ID" "$((REV_NOW + 1))" || fail "expired config not applied"

if socks_get 18100 "/small" 2>/dev/null; then
  fail "inb-a should be rejected after plan expired"
fi
socks_get 18101 "/small" || fail "inb-b should still work after limited plan expired"

REV_NOW="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
REN_RESP="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"days\":30}' $BASE_URL/api/user-plans/$UP_LIM_ID/renew")"
REN_ST="$(printf '%s' "$REN_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')"
[ "$REN_ST" = "active" ] || fail "expected active after renew, got $REN_ST"
wait_applied "$NODE_ID" "$((REV_NOW + 1))" || fail "renew config not applied"
socks_get 18100 "/small" || fail "inb-a should work again after renew"
echo "  confirmed: expired blocked inb-a, renew restored inb-a"

echo "[8/8] Verifying events, periods, and user detail plans summaries..."
EV_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/events?user_id=$U_ID&limit=50'")"
printf '%s' "$EV_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
types = {e["type"] for e in d.get("events", [])}
for req in ("plan.quota_80", "plan.quota_100", "plan.expired", "plan.status_changed"):
    assert req in types, f"missing event {req}, got {types}"
print("  events ok:", sorted(types))
' || fail "events verification failed: $EV_JSON"

PER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/user-plans/$UP_LIM_ID/periods")"
printf '%s' "$PER_JSON" | python3 -c '
import json, sys
ps = json.load(sys.stdin).get("periods", [])
assert len(ps) >= 1 and ps[0]["used_bytes"] >= 1048576 and ps[0]["extra_bytes"] == 2097152, ps
print("  periods ok:", ps[0])
' || fail "periods verification failed: $PER_JSON"

UD_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users/$U_ID")"
printf '%s' "$UD_JSON" | python3 -c '
import json, sys
ps = json.load(sys.stdin).get("plans", [])
assert len(ps) == 2, ps
print("  user detail plans ok:", len(ps))
' || fail "user detail plans verification failed"

echo "PASS"
