#!/usr/bin/env bash
# UPD1 新版本提示与批量升级端到端联调脚本（多槽位 ZPROXY_SLOT_AWARE=1，全新数据库）。
# 验证：
#   1. 本地假 GitHub Releases API 返回 master-v9.9.9 与 agent-v99.0.0（过滤 agent-v*）；
#   2. POST /api/system/update/check 发现 master-v9.9.9 并限流（429）；
#   3. PUT /api/system/update/ignore 忽略指定版本；
#   4. PUT /api/settings 开关 master_update_check_enabled；
#   5. POST /api/nodes/upgrade-batch 自动跳过离线节点并说明原因。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-upd1-pass-2026"
FAKE_GH="zproxy-upd1-gh${SLOT_SUFFIX}"

cleanup() {
  remote "docker rm -f $FAKE_GH >/dev/null 2>&1 || true"
  "$(dirname "$0")/down.sh" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ($DEV_MASTER) ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  exit 1
}

wait_master() {
  for i in $(seq 1 30); do
    if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "[1/6] Preparing slot=${ZPROXY_SLOT}, building master binary, starting fake GitHub Releases API..."
"$(dirname "$0")/down.sh"
remote "docker rm -f $FAKE_GH >/dev/null 2>&1 || true"
remote "rm -rf $DEVDATA/master $DEVDATA/cookies.txt $DEVDATA/upd1-gh && mkdir -p $DEVDATA/master/dl/agent/0.0.15 $DEVDATA/upd1-gh"
"$(dirname "$0")/build.sh" dev >/dev/null

# 写入假兼容 Agent manifest 以便测试 POST /api/nodes/upgrade-batch
remote "cat > $DEVDATA/master/dl/agent/0.0.15/manifest.json <<'EOF'
{\"version\":\"0.0.15\",\"created_at\":1700000000,\"protocol_version\":1,\"files\":{\"linux-amd64\":{\"url\":\"/dl/agent/0.0.15/zproxy-agent-linux-amd64\",\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"size\":10}}}
EOF"

# 写入假 GitHub Releases JSON
remote "cat > $DEVDATA/upd1-gh/releases.json <<'EOF'
[
  {\"tag_name\":\"agent-v99.0.0\",\"body\":\"agent\",\"html_url\":\"https://example.com/a\",\"draft\":false,\"prerelease\":false,\"published_at\":\"2026-12-10T10:00:00Z\"},
  {\"tag_name\":\"master-v9.9.9\",\"body\":\"### 主控\\\\n- E2E 新版本测试\",\"html_url\":\"https://github.com/dingding229/ZProxy/releases/tag/master-v9.9.9\",\"draft\":false,\"prerelease\":false,\"published_at\":\"2026-12-10T12:00:00Z\"}
]
EOF"

# 确保网络存在，启动轻量 python http 服务作为假 GitHub API
remote "docker network inspect $DEV_NET >/dev/null 2>&1 || docker network create $DEV_NET >/dev/null"
remote "docker run -d --name $FAKE_GH --network $DEV_NET -v $DEVDATA/upd1-gh:/srv:ro python:3.12-alpine python3 -m http.server 8000 --directory /srv >/dev/null"

ZPROXY_MASTER_UPDATE_API="http://${FAKE_GH}:8000/releases.json" \
"$(dirname "$0")/up.sh" zproxy-dev-master
wait_master || fail "master did not become healthy"

echo "[2/6] Logging in as admin..."
setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed: HTTP $LOGIN_CODE"

echo "[3/6] Triggering POST /api/system/update/check & verifying 429 rate limit..."
CHK1="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/system/update/check")"
printf '%s' "$CHK1" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["has_update"] is True, d
assert d["latest_version"] == "9.9.9", d
assert d["ignored"] is False, d
assert "E2E 新版本测试" in d["summary"], d
assert d["last_checked_at"] > 0, d
' || fail "unexpected update check response: $CHK1"

CHK2_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/system/update/check")"
[ "$CHK2_CODE" = "429" ] || fail "expected second immediate check to return 429, got $CHK2_CODE"

echo "[4/6] Verifying PUT /api/system/update/ignore..."
IGN="$(remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"version\":\"9.9.9\"}' $BASE_URL/api/system/update/ignore")"
printf '%s' "$IGN" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ignored"] is True and d["ignored_version"] == "9.9.9", d
' || fail "ignore version failed: $IGN"

echo "[5/6] Verifying master_update_check_enabled setting toggle..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"master_update_check_enabled\":false}' $BASE_URL/api/settings >/dev/null"
UPD_ST="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/system/update")"
printf '%s' "$UPD_ST" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["enabled"] is False, d
' || fail "expected enabled=false: $UPD_ST"

echo "[6/6] Verifying POST /api/nodes/upgrade-batch skips offline node with clear reason..."
N_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"upd1-offline\",\"address\":\"198.51.100.10\"}' $BASE_URL/api/nodes")"
NID="$(printf '%s' "$N_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["node"]["id"] if "node" in d else d["id"])')"
# 模拟该节点曾上报旧版本 0.0.10 但当前离线
remote "python3 -c \"import sqlite3; c=sqlite3.connect('$DEVDATA/master/zproxy.db'); c.execute('UPDATE nodes SET agent_version=? WHERE id=?',('0.0.10',$NID)); c.commit(); c.close()\""

BATCH="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"node_ids\":[$NID]}' $BASE_URL/api/nodes/upgrade-batch")"
printf '%s' "$BATCH" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["target_version"] == "0.0.15", d
assert len(d["node_ids"]) == 0, d
assert len(d["skipped"]) == 1 and d["skipped"][0]["reason"] == "node is offline", d
' || fail "unexpected upgrade-batch response: $BATCH"

echo "PASS: e2e-upd1 all checks succeeded!"
