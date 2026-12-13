#!/usr/bin/env bash
# M1 端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 可重复运行，开始前自动清理上一次的环境。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 50 $DEV_AGENT 2>&1 || true" >&2
  exit 1
}

echo "[1/8] Cleaning previous dev environment..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data"

echo "[2/8] Building linux binaries and starting $DEV_MASTER..."
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e >/dev/null
"$(dirname "$0")/up.sh" $DEV_MASTER

# 等待 master 健康检查就绪
for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then
    break
  fi
  if [ "$i" -eq 30 ]; then
    fail "master did not become healthy"
  fi
  sleep 1
done

echo "[3/8] Logging in and creating node..."
setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed with HTTP $LOGIN_CODE"

CREATE_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-node-1\",\"address\":\"127.0.0.1\"}' \
  $BASE_URL/api/nodes")"

NODE_ID="$(printf '%s' "$CREATE_RESP" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_RESP" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["token"])')"
[ -n "$NODE_ID" ] && [ -n "$NODE_TOKEN" ] || fail "failed to parse node id/token"

echo "[4/8] Writing agent config and starting $DEV_AGENT..."
remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: debug
EOF"
"$(dirname "$0")/up.sh" $DEV_AGENT

echo "[5/8] Waiting for node online=true with valid heartbeat & sysinfo..."
ONLINE_OK=0
for i in $(seq 1 30); do
  NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NODE_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
ok = (
    d.get("online") is True
    and isinstance(d.get("status"), dict)
    and d["status"].get("mem_total", 0) > 0
    and isinstance(d.get("sysinfo"), dict)
    and d["sysinfo"].get("cpu_cores", 0) > 0
)
sys.exit(0 if ok else 1)
'; then
    ONLINE_OK=1
    break
  fi
  sleep 1
done
[ "$ONLINE_OK" = "1" ] || fail "node did not report online=true with mem_total>0 and cpu_cores>0"

echo "[6/8] Resetting node token and verifying old agent gets kicked (401 retry)..."
RESET_RESP="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{}' \
  $BASE_URL/api/nodes/$NODE_ID/token")"
NEW_TOKEN="$(printf '%s' "$RESET_RESP" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["token"])')"
[ -n "$NEW_TOKEN" ] && [ "$NEW_TOKEN" != "$NODE_TOKEN" ] || fail "token reset did not return a new token"

GOT_401=0
for i in $(seq 1 20); do
  if remote "docker logs $DEV_AGENT 2>&1 | grep -q 'HTTP 401'"; then
    GOT_401=1
    break
  fi
  sleep 1
done
[ "$GOT_401" = "1" ] || fail "agent logs did not show HTTP 401 retry after token reset"

NODE_AFTER="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
printf '%s' "$NODE_AFTER" | python3 -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get("online") is False and d.get("status") is None else 1)
' || fail "node should be offline with status=null after token reset"

echo "[7/8] Verifying audit logs and secret hygiene..."
AUDIT_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/audit-logs?limit=50'")"
printf '%s' "$AUDIT_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
actions = {item["action"] for item in d.get("logs", [])}
required = {"auth.login", "node.create", "agent.connect", "node.reset_token", "agent.disconnect"}
missing = required - actions
if missing:
    print("missing audit actions:", sorted(missing), file=sys.stderr)
    sys.exit(1)
' || fail "audit logs missing expected events"

# 确认主控和 Agent 日志中不泄露密码或节点令牌明文
if remote "docker logs $DEV_MASTER 2>&1 | grep -Fq '$ADMIN_PASS'"; then
  fail "master logs leaked admin password"
fi
if remote "docker logs $DEV_MASTER 2>&1 | grep -Fq '$NODE_TOKEN'"; then
  fail "master logs leaked node token"
fi
if remote "docker logs $DEV_AGENT 2>&1 | grep -Fq '$NODE_TOKEN'"; then
  fail "agent logs leaked node token"
fi

echo "[8/8] Verifying master HTTP fallback (/healthz, HTML homepage on /, SPA fallback, and 404 JSON on unknown API/asset paths)..."
HEALTH_JSON="$(remote "curl -fsS $BASE_URL/healthz")"
printf '%s' "$HEALTH_JSON" | python3 -c 'import json,sys; assert json.load(sys.stdin).get("ok") is True' \
  || fail "GET /healthz did not return {\"ok\":true}: $HEALTH_JSON"

if remote "test -f web/dist/index.html"; then
  ROOT_RESP="$(remote "curl -sS -D $DEVDATA/root.hdr -o $DEVDATA/root.body -w '%{http_code}' $BASE_URL/")"
  [ "$ROOT_RESP" = "200" ] || fail "GET / expected 200 HTML homepage when web_dir exists, got HTTP $ROOT_RESP"
  remote "grep -iq '^content-type:.*text/html' $DEVDATA/root.hdr" || fail "GET / expected text/html Content-Type"
  remote "grep -iq '<html' $DEVDATA/root.body" || fail "GET / body does not look like HTML"

  SPA_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' $BASE_URL/nodes")"
  [ "$SPA_CODE" = "200" ] || fail "GET /nodes expected 200 SPA fallback, got HTTP $SPA_CODE"
else
  ROOT_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' $BASE_URL/")"
  [ "$ROOT_CODE" = "404" ] || fail "GET / expected 404 when web_dir absent, got HTTP $ROOT_CODE"
fi

MISS_ASSET="$(remote "curl -sS -o $DEVDATA/asset404.body -w '%{http_code}' $BASE_URL/assets/nonexistent-m1.js")"
[ "$MISS_ASSET" = "404" ] || fail "GET /assets/nonexistent-m1.js expected 404, got HTTP $MISS_ASSET"
remote "python3 -c 'import json; d=json.load(open(\"$DEVDATA/asset404.body\")); assert d[\"error\"][\"code\"]==\"not_found\"'" \
  || fail "GET /assets/nonexistent-m1.js expected JSON not_found error"

MISS_API="$(remote "curl -sS -b $DEVDATA/cookies.txt -o $DEVDATA/api404.body -w '%{http_code}' $BASE_URL/api/nonexistent-m1")"
[ "$MISS_API" = "404" ] || fail "GET /api/nonexistent-m1 expected 404, got HTTP $MISS_API"
remote "python3 -c 'import json; d=json.load(open(\"$DEVDATA/api404.body\")); assert d[\"error\"][\"code\"]==\"not_found\"'" \
  || fail "GET /api/nonexistent-m1 expected JSON not_found error"

echo "PASS"
