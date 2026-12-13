#!/usr/bin/env bash
# V9D 配置变更历史与回滚端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"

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
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c "
import json, sys
d = json.load(sys.stdin)
rev = d.get('revision', 0)
app = d.get('applied_rev', 0)
sys.exit(0 if rev >= $min_rev and app == rev else 1)
"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "[1/6] Cleaning previous env, building, starting master & agent..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data"
"$(dirname "$0")/build.sh" e2e-v9d >/dev/null
"$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed: HTTP $LOGIN_CODE"

CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-v9d-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: debug
EOF"
"$(dirname "$0")/up.sh" $DEV_AGENT

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/6] Verifying GET /api/config-history/types..."
TYPES_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/config-history/types")"
printf '%s' "$TYPES_JSON" | python3 -c '
import json, sys
types = {t["type"] for t in json.load(sys.stdin).get("types", [])}
for expected in ("inbound", "forward", "outbound", "route_set", "plan", "node", "setting"):
    assert expected in types, f"missing type {expected}: {types}"
' || fail "history types check failed: $TYPES_JSON"

echo "[3/6] Creating inbound on port 15101 -> updating to 15102 -> checking diff..."
INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"v9d-socks\",\"name\":\"V9D Socks\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":15101,\"settings\":{}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
wait_applied "$NODE_ID" 1 || fail "agent did not apply initial inbound config"

remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"port\":15102}' $BASE_URL/api/inbounds/$INB_ID >/dev/null"
wait_applied "$NODE_ID" 2 || fail "agent did not apply updated inbound port 15102"

REV_BEFORE_RB="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"

HIST_LIST="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/config-history?object_type=inbound&object_id=$INB_ID\"")"
UPD_HIST_ID="$(printf '%s' "$HIST_LIST" | python3 -c '
import json, sys
items = json.load(sys.stdin)["items"]
assert len(items) == 2, f"expected 2 history items, got {len(items)}"
assert items[0]["action"] == "update", f"expected update, got {items[0]}"
print(items[0]["id"])
')" || fail "inbound history list check failed: $HIST_LIST"

DIFF_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/config-history/$UPD_HIST_ID")"
printf '%s' "$DIFF_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
port_diffs = [x for x in d.get("diff", []) if x["path"] == "port"]
assert len(port_diffs) == 1 and port_diffs[0]["before"] == 15101 and port_diffs[0]["after"] == 15102, f"bad diff: {d}"
' || fail "inbound diff check failed: $DIFF_JSON"

echo "[4/6] Rolling back inbound port to 15101 & verifying Agent config push..."
RB_INB="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  -d '{\"target\":\"before\"}' $BASE_URL/api/config-history/$UPD_HIST_ID/rollback")"
printf '%s' "$RB_INB" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("ok") is True and d.get("recreated") is False, f"bad rollback resp: {d}"
' || fail "inbound rollback failed: $RB_INB"

GOT_INB="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$INB_ID")"
printf '%s' "$GOT_INB" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["port"] == 15101, f"expected port 15101 after rollback, got {d}"
' || fail "inbound port not restored: $GOT_INB"

EXPECTED_REV=$((REV_BEFORE_RB + 1))
wait_applied "$NODE_ID" "$EXPECTED_REV" || fail "agent did not receive/apply rollback config (expected rev >= $EXPECTED_REV)"

echo "[5/6] Creating forward -> deleting -> rolling back to recreate..."
LANDING_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"v9d-landing\",\"address\":\"1.1.1.1\"}' $BASE_URL/api/nodes")"
LANDING_NODE_ID="$(printf '%s' "$LANDING_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
LANDING_INB="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"v9d-landing-up\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":443,\"settings\":{\"udp\":false},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$LANDING_NODE_ID/inbounds")"
LANDING_INB_ID="$(printf '%s' "$LANDING_INB" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
FWD_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"node_id\":$NODE_ID,\"relay_inbound_id\":$LANDING_INB_ID,\"name\":\"v9d-fwd\",\"listen\":\"::\",\"port\":15201,\"network\":\"tcp\"}' \
  $BASE_URL/api/forwards")"
FWD_ID="$(printf '%s' "$FWD_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -X DELETE -H 'Content-Type: application/json' $BASE_URL/api/forwards/$FWD_ID >/dev/null"
FWD_HIST="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/config-history?object_type=forward&object_id=$FWD_ID\"")"
DEL_HIST_ID="$(printf '%s' "$FWD_HIST" | python3 -c '
import json, sys
items = json.load(sys.stdin)["items"]
assert items[0]["action"] == "delete", f"expected delete, got {items}"
print(items[0]["id"])
')" || fail "forward delete history missing: $FWD_HIST"

RB_FWD="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  -d '{\"target\":\"before\"}' $BASE_URL/api/config-history/$DEL_HIST_ID/rollback")"
NEW_FWD_ID="$(printf '%s' "$RB_FWD" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("ok") is True and d.get("recreated") is True, f"expected recreated forward, got {d}"
print(d["object_id"])
')" || fail "forward rollback recreate failed: $RB_FWD"

GOT_FWD="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/forwards/$NEW_FWD_ID")"
printf '%s' "$GOT_FWD" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["name"] == "v9d-fwd" and d["port"] == 15201, f"bad recreated forward: {d}"
' || fail "recreated forward mismatch: $GOT_FWD"

echo "[6/6] Updating system settings & rolling back..."
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"timezone\":\"UTC\"}' $BASE_URL/api/settings >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"timezone\":\"Asia/Tokyo\"}' $BASE_URL/api/settings >/dev/null"
SET_HIST_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/config-history?object_type=setting&object_id=global\"" | python3 -c 'import json,sys; print(json.load(sys.stdin)["items"][0]["id"])')"
remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  -d '{\"target\":\"before\"}' $BASE_URL/api/config-history/$SET_HIST_ID/rollback >/dev/null"
GOT_TZ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/settings" | python3 -c 'import json,sys; print(json.load(sys.stdin)["timezone"])')"
[ "$GOT_TZ" = "UTC" ] || fail "expected timezone restored to UTC, got $GOT_TZ"

echo "PASS"
