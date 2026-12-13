#!/usr/bin/env bash
# UB1 用户批量操作端到端联调脚本（支持多槽位，全新数据库，真实 Master + Agent 代理链路）。
set -euo pipefail
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
C_TARGET="zproxy-ub1-target${SLOT_SUFFIX}"
C_TESTER="zproxy-ub1-tester${SLOT_SUFFIX}"
C_SLOW="zproxy-ub1-slow${SLOT_SUFFIX}"

cleanup_ub1() {
  remote "docker rm -f $C_TARGET $C_TESTER $C_SLOW >/dev/null 2>&1 || true"
}
trap cleanup_ub1 EXIT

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

get_node_rev() {
  local nid="$1"
  remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$nid" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])'
}

socks_get() {
  local suser="$1" spass="$2" path="${3:-/ok}"
  remote "docker run --rm --name $C_TESTER --network $DEV_NET curlimages/curl:8.12.1 \
    -fsS --max-time 8 --socks5-hostname '$suser:$spass@$DEV_AGENT:18200' -o /dev/null 'http://$TARGET_IP:8080$path'"
}

echo "[1/8] Cleaning slot $ZPROXY_SLOT, building binaries, starting master & agent..."
cleanup_ub1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/ub1 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/ub1"

"$(dirname "$0")/build.sh" e2e-ub1 >/dev/null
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
  -d '{\"name\":\"ub1-node\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
"$(dirname "$0")/up.sh" $DEV_AGENT

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then break; fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/8] Starting internal HTTP target (fast /ok + streaming /stream)..."
remote "docker run -d --name $C_TARGET --network $DEV_NET $NODE_IMAGE node -e '
const http = require(\"node:http\");
http.createServer((req, res) => {
  if (req.url === \"/stream\") {
    res.writeHead(200, {\"Content-Type\": \"text/plain\"});
    res.write(\"start\\n\");
    const iv = setInterval(() => {
      if (!res.writableEnded) res.write(\"tick\\n\");
    }, 500);
    req.on(\"close\", () => clearInterval(iv));
    return;
  }
  res.writeHead(200, {\"Content-Length\": \"2\"});
  res.end(\"ok\");
}).listen(8080, \"0.0.0.0\", () => console.log(\"ub1-target ready\"));
' >/dev/null"
for _ in $(seq 1 20); do
  if remote "docker logs $C_TARGET 2>&1 | grep -q 'ub1-target ready'"; then break; fi
  sleep 1
done
TARGET_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $C_TARGET")"
[ -n "$TARGET_IP" ] || fail "failed to get $C_TARGET IP"

echo "[3/8] Creating 1 SOCKS5 inbound (:18200) and 3 users (ub-u1, ub-u2, ub-u3)..."
INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"ub1-socks\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18200,\"settings\":{\"udp\":false},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
SN_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/sub-nodes?inbound_id=$INB_ID'" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_nodes"][0]["id"])')"

U1_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"ub-u1\"}' $BASE_URL/api/users")"
U2_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"ub-u2\"}' $BASE_URL/api/users")"
U3_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"ub-u3\"}' $BASE_URL/api/users")"

U1_ID="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
U1_SU="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
U1_SP="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

U2_ID="$(printf '%s' "$U2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
U2_SU="$(printf '%s' "$U2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
U2_SP="$(printf '%s' "$U2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

U3_ID="$(printf '%s' "$U3_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
U3_SU="$(printf '%s' "$U3_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
U3_SP="$(printf '%s' "$U3_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "ub1-base-plan" "$U1_ID" "$U2_ID" "$U3_ID" >/dev/null
wait_applied "$NODE_ID" 1 || fail "initial config not applied"

socks_get "$U1_SU" "$U1_SP" || fail "initial ub-u1 socks failed"
socks_get "$U2_SU" "$U2_SP" || fail "initial ub-u2 socks failed"
socks_get "$U3_SU" "$U3_SP" || fail "initial ub-u3 socks failed"
echo "  all 3 users connected via SOCKS5"

echo "[4/8] Batch disable all 3 users -> verifying active stream killed & new connections fail..."
remote "docker run -d --name $C_SLOW --network $DEV_NET curlimages/curl:8.12.1 \
  -fsS --max-time 30 --socks5-hostname '$U1_SU:$U1_SP@$DEV_AGENT:18200' 'http://$TARGET_IP:8080/stream' >/dev/null"
sleep 1
# 确认长连接已建立（容器正在运行）
SLOW_STATE="$(remote "docker inspect -f '{{.State.Running}}' $C_SLOW")"
[ "$SLOW_STATE" = "true" ] || fail "expected slow stream container running before batch disable"

REV_NOW="$(get_node_rev "$NODE_ID")"
DIS_RESP="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"request_id\":\"e2e-ub1-disable-1\",\"user_ids\":[$U1_ID,$U2_ID,$U3_ID],\"action\":\"disable\"}' \
  $BASE_URL/api/users/batch")"
printf '%s' "$DIS_RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["summary"] == {"ok": 3, "skipped": 0, "failed": 0}, f"unexpected summary: {d}"
' || fail "batch disable summary mismatch: $DIS_RESP"

wait_applied "$NODE_ID" "$((REV_NOW + 1))" || fail "batch disable config not applied"

# 确认在途长连接已被断开（容器应在几秒内退出）
KILLED=0
for _ in $(seq 1 10); do
  ST="$(remote "docker inspect -f '{{.State.Running}}' $C_SLOW 2>/dev/null || echo false")"
  if [ "$ST" = "false" ]; then
    KILLED=1
    break
  fi
  sleep 1
done
remote "docker rm -f $C_SLOW >/dev/null 2>&1 || true"
[ "$KILLED" = "1" ] || fail "active stream for ub-u1 was not killed by batch disable"

if socks_get "$U1_SU" "$U1_SP" 2>/dev/null; then fail "ub-u1 should fail after batch disable"; fi
if socks_get "$U2_SU" "$U2_SP" 2>/dev/null; then fail "ub-u2 should fail after batch disable"; fi
if socks_get "$U3_SU" "$U3_SP" 2>/dev/null; then fail "ub-u3 should fail after batch disable"; fi
echo "  confirmed: active stream killed and all 3 users rejected"

echo "[5/8] Batch enable all 3 users -> verifying all 3 can connect again..."
REV_NOW="$(get_node_rev "$NODE_ID")"
EN_RESP="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"request_id\":\"e2e-ub1-enable-1\",\"user_ids\":[$U1_ID,$U2_ID,$U3_ID],\"action\":\"enable\"}' \
  $BASE_URL/api/users/batch")"
printf '%s' "$EN_RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["summary"] == {"ok": 3, "skipped": 0, "failed": 0}, f"unexpected summary: {d}"
' || fail "batch enable summary mismatch: $EN_RESP"

wait_applied "$NODE_ID" "$((REV_NOW + 1))" || fail "batch enable config not applied"
socks_get "$U1_SU" "$U1_SP" || fail "ub-u1 should connect after batch enable"
socks_get "$U2_SU" "$U2_SP" || fail "ub-u2 should connect after batch enable"
socks_get "$U3_SU" "$U3_SP" || fail "ub-u3 should connect after batch enable"
echo "  confirmed: all 3 users re-enabled and connected"

echo "[6/8] Creating plan, batch assign_plan (dry_run + exec), expiring ub-u1..."
# 解绑前期仅用于连通性的临时套餐，使后续批量分配/过期/续期仅针对 ub1-plan
for uid in $U1_ID $U2_ID $U3_ID; do
  UP_IDS="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users/$uid/plans" | python3 -c 'import json,sys; print(" ".join(str(p["id"]) for p in json.load(sys.stdin).get("user_plans", [])))')"
  for upid in $UP_IDS; do
    remote "curl -fsS -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' $BASE_URL/api/user-plans/$upid >/dev/null"
  done
done
PLAN_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"ub1-plan\",\"quota_bytes\":10485760,\"period_kind\":\"monthly\",\"reset_day\":0,\"count_mode\":\"both\",\"multiplier\":1.0,\"duration_days\":30,\"sub_node_ids\":[$SN_ID]}' \
  $BASE_URL/api/plans")"
PLAN_ID="$(printf '%s' "$PLAN_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

DRY_RESP="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"request_id\":\"e2e-ub1-assign-1\",\"dry_run\":true,\"user_ids\":[$U1_ID,$U2_ID],\"action\":\"assign_plan\",\"params\":{\"plan_id\":$PLAN_ID,\"expires\":\"template\"}}' \
  $BASE_URL/api/users/batch")"
printf '%s' "$DRY_RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("batch_id") == "dry-run" and d["summary"] == {"ok": 2, "skipped": 0, "failed": 0}, f"unexpected dry_run: {d}"
' || fail "assign_plan dry_run mismatch: $DRY_RESP"

REV_NOW="$(get_node_rev "$NODE_ID")"
ASN_RESP="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"request_id\":\"e2e-ub1-assign-1\",\"user_ids\":[$U1_ID,$U2_ID],\"action\":\"assign_plan\",\"params\":{\"plan_id\":$PLAN_ID,\"expires\":\"template\"}}' \
  $BASE_URL/api/users/batch")"
printf '%s' "$ASN_RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["summary"] == {"ok": 2, "skipped": 0, "failed": 0}, f"unexpected assign: {d}"
' || fail "assign_plan mismatch: $ASN_RESP"
wait_applied "$NODE_ID" "$((REV_NOW + 1))" || fail "assign_plan config not applied"

U1_UP_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users/$U1_ID/plans" | python3 -c 'import json,sys; print(json.load(sys.stdin)["user_plans"][0]["id"])')"
PAST_TS=$(( $(date +%s) - 120 ))
REV_NOW="$(get_node_rev "$NODE_ID")"
EXP_RESP="$(remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"expires_at\":$PAST_TS}' $BASE_URL/api/user-plans/$U1_UP_ID")"
EXP_ST="$(printf '%s' "$EXP_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')"
[ "$EXP_ST" = "expired" ] || fail "expected ub-u1 plan expired, got $EXP_ST"
wait_applied "$NODE_ID" "$((REV_NOW + 1))" || fail "expired config not applied"

if socks_get "$U1_SU" "$U1_SP" 2>/dev/null; then fail "expired ub-u1 should be blocked"; fi
socks_get "$U2_SU" "$U2_SP" || fail "active ub-u2 should still connect"
echo "  confirmed: expired ub-u1 blocked, ub-u2 connected"

echo "[7/8] Batch renew (+30d) with fixed request_id -> verifying recovery & idempotent replay..."
REV_NOW="$(get_node_rev "$NODE_ID")"
REN_BODY="{\"request_id\":\"e2e-ub1-renew-fixed\",\"user_ids\":[$U1_ID,$U2_ID,$U3_ID],\"action\":\"renew\",\"params\":{\"plan_id\":$PLAN_ID,\"days\":30}}"
REN_RESP1="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '$REN_BODY' $BASE_URL/api/users/batch")"
BATCH_ID_1="$(printf '%s' "$REN_RESP1" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["summary"] == {"ok": 2, "skipped": 1, "failed": 0}, f"unexpected renew summary: {d}"
print(d["batch_id"])
')" || fail "batch renew failed: $REN_RESP1"

wait_applied "$NODE_ID" "$((REV_NOW + 1))" || fail "batch renew config not applied"
socks_get "$U1_SU" "$U1_SP" || fail "ub-u1 should connect again after batch renew"

U1_EXP_1="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users/$U1_ID/plans" | python3 -c 'import json,sys; d=json.load(sys.stdin)["user_plans"][0]; assert d["status"]=="active"; print(d["expires_at"])')"
U2_EXP_1="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users/$U2_ID/plans" | python3 -c 'import json,sys; print(json.load(sys.stdin)["user_plans"][0]["expires_at"])')"

# 重发完全相同的 request_id + 请求体 -> 必须返回缓存结果且到期时间不再累加
REN_RESP2="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '$REN_BODY' $BASE_URL/api/users/batch")"
printf '%s' "$REN_RESP2" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['batch_id'] == '$BATCH_ID_1', f'expected cached batch_id $BATCH_ID_1, got {d}'
" || fail "idempotent replay returned different batch_id: $REN_RESP2"

U1_EXP_2="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users/$U1_ID/plans" | python3 -c 'import json,sys; print(json.load(sys.stdin)["user_plans"][0]["expires_at"])')"
U2_EXP_2="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users/$U2_ID/plans" | python3 -c 'import json,sys; print(json.load(sys.stdin)["user_plans"][0]["expires_at"])')"
[ "$U1_EXP_1" = "$U1_EXP_2" ] || fail "idempotent replay doubled ub-u1 expires_at: $U1_EXP_1 -> $U1_EXP_2"
[ "$U2_EXP_1" = "$U2_EXP_2" ] || fail "idempotent replay doubled ub-u2 expires_at: $U2_EXP_1 -> $U2_EXP_2"

# 同 request_id 不同参数 -> 409
CONFLICT_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"request_id\":\"e2e-ub1-renew-fixed\",\"user_ids\":[$U1_ID,$U2_ID],\"action\":\"renew\",\"params\":{\"plan_id\":$PLAN_ID,\"days\":60}}' \
  $BASE_URL/api/users/batch")"
[ "$CONFLICT_CODE" = "409" ] || fail "expected 409 for idempotency conflict, got $CONFLICT_CODE"
echo "  confirmed: batch renew restored ub-u1, idempotent replay did not double-renew, conflict returned 409"

echo "[8/8] Batch delete all 3 users -> verifying removal and proxy rejection..."
REV_NOW="$(get_node_rev "$NODE_ID")"
DEL_RESP="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"request_id\":\"e2e-ub1-delete-1\",\"user_ids\":[$U1_ID,$U2_ID,$U3_ID],\"action\":\"delete\",\"params\":{\"confirm_count\":3}}' \
  $BASE_URL/api/users/batch")"
printf '%s' "$DEL_RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["summary"] == {"ok": 3, "skipped": 0, "failed": 0}, f"unexpected delete summary: {d}"
' || fail "batch delete failed: $DEL_RESP"

wait_applied "$NODE_ID" "$((REV_NOW + 1))" || fail "batch delete config not applied"

REMAINING="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["users"]))')"
[ "$REMAINING" = "0" ] || fail "expected 0 users remaining, got $REMAINING"

if socks_get "$U1_SU" "$U1_SP" 2>/dev/null; then fail "deleted ub-u1 should be rejected"; fi
if socks_get "$U2_SU" "$U2_SP" 2>/dev/null; then fail "deleted ub-u2 should be rejected"; fi
if socks_get "$U3_SU" "$U3_SP" 2>/dev/null; then fail "deleted ub-u3 should be rejected"; fi

echo "PASS: e2e-ub1 all 8 steps succeeded!"
