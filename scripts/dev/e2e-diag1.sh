#!/usr/bin/env bash
# DIAG1 节点一键自检端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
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

echo "[1/5] Cleaning previous env, building, starting master & agent..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data"
"$(dirname "$0")/build.sh" e2e-diag1 >/dev/null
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
  -d '{\"name\":\"e2e-diag1-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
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
  if printf '%s' "$NJ" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("online") and "diag.v1" in (d.get("capabilities") or []) else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online with diag.v1 capability: $NJ"
  sleep 1
done

echo "[2/5] Creating Socks5 inbound & waiting for Agent to listen..."
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"diag-socks\",\"name\":\"Diag Socks\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":15201,\"settings\":{}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"
wait_applied "$NODE_ID" 1 || fail "agent did not apply socks5 inbound"

echo "[3/5] Checking GET /api/nodes/$NODE_ID/diag before first run (cached=false)..."
PRE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID/diag")"
printf '%s' "$PRE_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("cached") is False and d.get("result") is None, f"unexpected pre-diag: {d}"
' || fail "pre-diag cache check failed: $PRE_JSON"

echo "[4/5] Running POST /api/nodes/$NODE_ID/diag & validating real Agent checks..."
DIAG_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  -d '{}' $BASE_URL/api/nodes/$NODE_ID/diag")"
printf '%s' "$DIAG_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("node_id") > 0 and d.get("checked_at") > 0, f"missing metadata: {d}"
items = {it["id"]: it for it in d.get("items", [])}
for key in ("env.agent_version", "env.uid", "env.os_kernel", "env.clock_skew", "resource.disk", "resource.memory", "inbound.ports", "inbound.processes"):
    assert key in items, f"missing diag item {key}: {list(items.keys())}"
assert items["inbound.ports"]["status"] == "ok", "expected inbound.ports ok: " + str(items.get("inbound.ports"))
assert items["inbound.processes"]["status"] == "ok", "expected inbound.processes ok: " + str(items.get("inbound.processes"))
assert items["env.agent_version"]["status"] == "ok", "expected env.agent_version ok: " + str(items.get("env.agent_version"))
assert d["summary"]["fail"] == 0, f"unexpected failures in healthy container: {d}"
' || fail "POST diag check failed: $DIAG_JSON"

echo "[5/5] Verifying GET cache, audit log, and unsupported-agent error..."
POST_CACHE="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID/diag")"
printf '%s' "$POST_CACHE" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("cached") is True and d.get("result", {}).get("checked_at", 0) > 0, f"expected cached=true: {d}"
' || fail "post-diag cache check failed: $POST_CACHE"

AUDIT_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/audit-logs?limit=20\"")"
printf '%s' "$AUDIT_JSON" | python3 -c '
import json, sys
logs = json.load(sys.stdin).get("logs", [])
assert any(l.get("action") == "node.diag" for l in logs), f"missing node.diag audit log: {logs}"
' || fail "audit log check failed: $AUDIT_JSON"

# Second node without diag.v1 -> 409 agent_upgrade_required
NODE2_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-diag1-old\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE2_ID="$(printf '%s' "$NODE2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
OLD_RESP="$(remote "curl -sS -w '\n%{http_code}' -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/nodes/$NODE2_ID/diag")"
OLD_CODE="$(printf '%s' "$OLD_RESP" | tail -n 1)"
OLD_BODY="$(printf '%s' "$OLD_RESP" | sed '$d')"
[ "$OLD_CODE" = "409" ] && printf '%s' "$OLD_BODY" | grep -q "agent_upgrade_required" || fail "expected 409 agent_upgrade_required for old node, got $OLD_CODE $OLD_BODY"

"$(dirname "$0")/down.sh"
echo "PASS: e2e-diag1"
