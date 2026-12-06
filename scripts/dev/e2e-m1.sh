#!/usr/bin/env bash
# M1 端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 可重复运行，开始前自动清理上一次的环境。
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:18080"

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 zproxy-dev-master 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 50 zproxy-dev-agent 2>&1 || true" >&2
  exit 1
}

echo "[1/8] Cleaning previous dev environment..."
"$(dirname "$0")/down.sh"
remote "rm -rf .devdata/master .devdata/agent .devdata/agent-data .devdata/cookies.txt && mkdir -p .devdata/master .devdata/agent .devdata/agent-data"

echo "[2/8] Building linux binaries and starting zproxy-dev-master..."
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e >/dev/null
ZPROXY_INIT_ADMIN_PASSWORD="$ADMIN_PASS" "$(dirname "$0")/up.sh" zproxy-dev-master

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
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c .devdata/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed with HTTP $LOGIN_CODE"

CREATE_RESP="$(remote "curl -fsS -b .devdata/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-node-1\",\"address\":\"127.0.0.1\"}' \
  $BASE_URL/api/nodes")"

NODE_ID="$(printf '%s' "$CREATE_RESP" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_RESP" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["token"])')"
[ -n "$NODE_ID" ] && [ -n "$NODE_TOKEN" ] || fail "failed to parse node id/token"

echo "[4/8] Writing agent config and starting zproxy-dev-agent..."
remote "cat > .devdata/agent/config.yaml <<EOF
master_url: http://zproxy-dev-master:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: debug
EOF"
ZPROXY_INIT_ADMIN_PASSWORD="$ADMIN_PASS" "$(dirname "$0")/up.sh" zproxy-dev-agent

echo "[5/8] Waiting for node online=true with valid heartbeat & sysinfo..."
ONLINE_OK=0
for i in $(seq 1 30); do
  NODE_JSON="$(remote "curl -fsS -b .devdata/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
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
RESET_RESP="$(remote "curl -fsS -X POST -b .devdata/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{}' \
  $BASE_URL/api/nodes/$NODE_ID/token")"
NEW_TOKEN="$(printf '%s' "$RESET_RESP" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["token"])')"
[ -n "$NEW_TOKEN" ] && [ "$NEW_TOKEN" != "$NODE_TOKEN" ] || fail "token reset did not return a new token"

GOT_401=0
for i in $(seq 1 20); do
  if remote "docker logs zproxy-dev-agent 2>&1 | grep -q 'HTTP 401'"; then
    GOT_401=1
    break
  fi
  sleep 1
done
[ "$GOT_401" = "1" ] || fail "agent logs did not show HTTP 401 retry after token reset"

NODE_AFTER="$(remote "curl -fsS -b .devdata/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
printf '%s' "$NODE_AFTER" | python3 -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get("online") is False and d.get("status") is None else 1)
' || fail "node should be offline with status=null after token reset"

echo "[7/8] Verifying audit logs and secret hygiene..."
AUDIT_JSON="$(remote "curl -fsS -b .devdata/cookies.txt '$BASE_URL/api/audit-logs?limit=50'")"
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
if remote "docker logs zproxy-dev-master 2>&1 | grep -Fq '$ADMIN_PASS'"; then
  fail "master logs leaked admin password"
fi
if remote "docker logs zproxy-dev-master 2>&1 | grep -Fq '$NODE_TOKEN'"; then
  fail "master logs leaked node token"
fi
if remote "docker logs zproxy-dev-agent 2>&1 | grep -Fq '$NODE_TOKEN'"; then
  fail "agent logs leaked node token"
fi

echo "[8/8] Verifying embedded frontend (base href, SPA fallback, JS asset)..."
INDEX_HTML="$(remote "curl -fsS $BASE_URL/")"
printf '%s' "$INDEX_HTML" | grep -Fq '<base href="/">' || fail "GET / missing <base href=\"/\">"

SPA_HTML="$(remote "curl -fsS $BASE_URL/nodes/1")"
printf '%s' "$SPA_HTML" | grep -Fq '<base href="/">' || fail "GET /nodes/1 did not return index.html with <base href=\"/\">"

JS_ASSET="$(printf '%s' "$INDEX_HTML" | python3 -c '
import re, sys
m = re.search(r"assets/[^\"'\''> ]+\.js", sys.stdin.read())
print(m.group(0) if m else "")
')"
[ -n "$JS_ASSET" ] || fail "could not find assets/*.js in index.html"
ASSET_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' $BASE_URL/$JS_ASSET")"
[ "$ASSET_CODE" = "200" ] || fail "GET /$JS_ASSET returned HTTP $ASSET_CODE"

echo "PASS"
