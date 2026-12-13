#!/usr/bin/env bash
# STATUSPAGE1 首页伪装（服务器状态页）全镜像端到端联调脚本（多槽位 ZPROXY_SLOT_AWARE=1）。
# 使用 scripts/dev/image.sh 构建完整单镜像（nginx + 前端 + zproxy-master），与生产一致：
# 验证：启用前正常、启用后 / 返回状态页、/status.json 字段脱敏过滤、隐藏路径统一伪装 404 HTML、
#       后台与门户在各自路径下可登录、Agent 正常连接上报、关闭后恢复原样。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-sp1-pass-2026"
ADMIN_PATH="/adm-sp1-secret"
PORTAL_PATH="/usr-sp1-secret"
IMAGE_TAG="dev-sp1-s${ZPROXY_SLOT}"
IMAGE_NAME="zproxy:${IMAGE_TAG}"
SP1_NET="zproxy-sp1-net-s${ZPROXY_SLOT}"
SP1_APP="zproxy-sp1-app-s${ZPROXY_SLOT}"
SP1_AGENT="zproxy-sp1-agent-s${ZPROXY_SLOT}"
SP1_URL="http://127.0.0.1:${WEB_PORT}"
SP1_DATA="$DEVDATA/sp1"

cleanup() {
  remote "docker rm -f $SP1_AGENT $SP1_APP >/dev/null 2>&1 || true"
  remote "docker network rm $SP1_NET >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- app logs ($SP1_APP) ---" >&2
  remote "docker logs --tail 60 $SP1_APP 2>&1 || true" >&2
  echo "--- agent logs ($SP1_AGENT) ---" >&2
  remote "docker logs --tail 40 $SP1_AGENT 2>&1 || true" >&2
  exit 1
}

wait_app_healthz() {
  for i in $(seq 1 40); do
    if remote "curl -fsS $SP1_URL/healthz >/dev/null 2>&1"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

assert_fake_404() {
  local path="$1"
  local hdr_file="$SP1_DATA/hdr.txt"
  local body_file="$SP1_DATA/body.txt"
  local code
  code="$(remote "curl -sS -D $hdr_file -o $body_file -w '%{http_code}' '$SP1_URL$path'")"
  [ "$code" = "404" ] || fail "expected 404 for $path, got $code (body=$(remote "head -c 200 $body_file"))"
  remote "grep -iq '^content-type:.*text/html' $hdr_file" || fail "expected text/html for $path, headers=$(remote "cat $hdr_file")"
  if remote "grep -iq '^x-zproxy-' $hdr_file"; then
    fail "leaked X-ZProxy-* header for $path"
  fi
  if remote "grep -iq 'zproxy' $body_file"; then
    fail "leaked zproxy keyword in fake 404 body for $path"
  fi
  remote "grep -q '页面不存在' $body_file" || fail "missing Chinese 404 content for $path"
  if remote "python3 -c 'import sys; s=open(sys.argv[1]).read().lstrip(); sys.exit(0 if s.startswith(\"{\") else 1)' $body_file"; then
    fail "fake 404 for $path must not return JSON"
  fi
}

echo "[1/7] Building full production image ($IMAGE_NAME) and agent binary (slot=${ZPROXY_SLOT}, port=${WEB_PORT})..."
cleanup
"$(dirname "$0")/down.sh" >/dev/null 2>&1 || true
remote "rm -rf $SP1_DATA && mkdir -p $SP1_DATA/master $SP1_DATA/agent $SP1_DATA/agent-data"
"$(dirname "$0")/image.sh" "$IMAGE_TAG" "e2e-sp1" >/dev/null
"$(dirname "$0")/build.sh" "e2e-sp1" >/dev/null

echo "[2/7] Starting full-image container $SP1_APP (nginx + master) on 127.0.0.1:${WEB_PORT}..."
remote "docker network create $SP1_NET >/dev/null"
remote "docker run -d --name $SP1_APP --network $SP1_NET \
  -p 127.0.0.1:${WEB_PORT}:8080 \
  -v \$(pwd)/$SP1_DATA/master:/var/lib/zproxy \
  $IMAGE_NAME >/dev/null"
wait_app_healthz || fail "full-image container did not become healthy"
setup_admin_from_logs "$SP1_APP" "$SP1_URL" "$ADMIN_PASS" || fail "setup admin failed"

echo "[3/7] Verifying default (disabled) behavior, creating node + agent + portal user..."
BEFORE_H="$(remote "curl -fsS $SP1_URL/healthz")"
printf '%s' "$BEFORE_H" | grep -q '"ok":true' || fail "unexpected default /healthz: $BEFORE_H"
BEFORE_SJ="$(remote "curl -sS -o /dev/null -w '%{http_code}' $SP1_URL/status.json")"
[ "$BEFORE_SJ" = "404" ] || fail "expected 404 for /status.json before enable, got $BEFORE_SJ"

LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $SP1_DATA/admin1.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $SP1_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "initial admin login failed: HTTP $LOGIN_CODE"

NODE_JSON="$(remote "curl -fsS -b $SP1_DATA/admin1.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"RealSecretNode-SP1\",\"address\":\"198.51.100.77\",\"country_code\":\"JP\"}' \
  $SP1_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

USER_JSON="$(remote "curl -fsS -b $SP1_DATA/admin1.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"sp1user\"}' \
  $SP1_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
SUB_TOKEN="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"

PORTAL_SET_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X PUT -b $SP1_DATA/admin1.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"login_enabled\":true,\"password\":\"sp1userpass123\"}' \
  $SP1_URL/api/users/$USER_ID/portal")"
[ "$PORTAL_SET_CODE" = "200" ] || fail "enable portal user failed: HTTP $PORTAL_SET_CODE"

remote "cat > $SP1_DATA/agent/config.yaml <<EOF
master_url: http://$SP1_APP:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
remote "docker run -d --name $SP1_AGENT --network $SP1_NET \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-\${ZPROXY_ARCH:-amd64}:/usr/local/bin/zproxy-agent:ro \
  -v \$(pwd)/$SP1_DATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v \$(pwd)/$SP1_DATA/agent-data:/var/lib/zproxy-agent \
  debian:bookworm-slim /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

AGENT_ONLINE=0
for i in $(seq 1 30); do
  NODES_NOW="$(remote "curl -fsS -b $SP1_DATA/admin1.cookie $SP1_URL/api/nodes")"
  if printf '%s' "$NODES_NOW" | python3 -c 'import json,sys; arr=json.load(sys.stdin).get("nodes",[]); sys.exit(0 if any(n.get("online") for n in arr) else 1)'; then
    AGENT_ONLINE=1
    break
  fi
  sleep 1
done
[ "$AGENT_ONLINE" = "1" ] || fail "agent did not come online"

echo "[4/7] Enabling status page with admin_path=$ADMIN_PATH, portal_path=$PORTAL_PATH..."
ENABLE_CODE="$(remote "curl -sS -o $SP1_DATA/enable.out -w '%{http_code}' -X PUT -b $SP1_DATA/admin1.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"admin_path\":\"$ADMIN_PATH\",\"portal_path\":\"$PORTAL_PATH\",\"status_page_enabled\":true,\"status_page_title\":\"生产状态监控\",\"status_page_subtitle\":\"全球节点\",\"status_page_nodes\":[{\"node_id\":$NODE_ID,\"alias\":\"东京 · 01\"}],\"status_page_fields\":{\"online\":true,\"cpu\":true,\"mem\":true,\"disk\":true,\"uptime\":true,\"load\":true,\"net_speed\":false,\"traffic\":false,\"region\":true}}' \
  $SP1_URL/api/settings")"
[ "$ENABLE_CODE" = "200" ] || fail "enable status page failed: HTTP $ENABLE_CODE ($(remote "cat $SP1_DATA/enable.out"))"

echo "[5/7] Verifying /, /status.json, fake 404 on hidden paths, and loopback /healthz..."
HOME_CODE="$(remote "curl -sS -o $SP1_DATA/home.html -w '%{http_code}' $SP1_URL/")"
[ "$HOME_CODE" = "200" ] || fail "GET / after enable: expected 200, got $HOME_CODE"
remote "grep -q 'status.json' $SP1_DATA/home.html || grep -q '服务器状态' $SP1_DATA/home.html" || fail "GET / does not look like status page HTML"

SJ_CODE="$(remote "curl -sS -o $SP1_DATA/status.json -w '%{http_code}' $SP1_URL/status.json")"
[ "$SJ_CODE" = "200" ] || fail "GET /status.json: expected 200, got $SJ_CODE"
SJ_BODY="$(remote "cat $SP1_DATA/status.json")"
printf '%s' "$SJ_BODY" | python3 -c '
import json, sys
raw = sys.stdin.read()
low = raw.lower()
for bad in ("realsecretnode-sp1", "198.51.100.77", "node_id", "agent_version", "zproxy"):
    assert bad not in low, f"leaked {bad}: {raw}"
d = json.loads(raw)
assert d["title"] == "生产状态监控", d
assert len(d["servers"]) == 1, d
s = d["servers"][0]
assert s["alias"] == "东京 · 01", s
assert s.get("online") is True, s
assert "net_in" not in s and "traffic_in" not in s, s
' || fail "/status.json validation failed: $SJ_BODY"

for hidden in /api/nodes /api/auth/me /sub/wrong-token-xyz /ws /api/agent/ws /healthz /random-not-found /assets/missing-sp1.js; do
  assert_fake_404 "$hidden"
done

# 容器内本机回环 /healthz 仍可用于 Docker HEALTHCHECK
LOOP_H="$(remote "docker exec $SP1_APP wget -qO- http://127.0.0.1:8080/healthz")"
[ "$LOOP_H" = "ok" ] || fail "container loopback /healthz expected 'ok', got '$LOOP_H'"

# 有效订阅链接不受影响
SUB_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' '$SP1_URL/sub/$SUB_TOKEN?target=clash'")"
[ "$SUB_CODE" = "200" ] || fail "valid /sub/{token} failed: HTTP $SUB_CODE"

echo "[6/8] Verifying admin panel at $ADMIN_PATH, portal at $PORTAL_PATH, and Agent online..."
ADMIN_HTML_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' $SP1_URL$ADMIN_PATH")"
[ "$ADMIN_HTML_CODE" = "200" ] || fail "GET $ADMIN_PATH expected 200, got $ADMIN_HTML_CODE"
PORTAL_HTML_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' $SP1_URL$PORTAL_PATH")"
[ "$PORTAL_HTML_CODE" = "200" ] || fail "GET $PORTAL_PATH expected 200, got $PORTAL_HTML_CODE"

ADM_LOGIN="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $SP1_DATA/admin2.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $SP1_URL$ADMIN_PATH/api/auth/login")"
[ "$ADM_LOGIN" = "200" ] || fail "admin login at $ADMIN_PATH failed: HTTP $ADM_LOGIN"

ADM_NODES="$(remote "curl -fsS -b $SP1_DATA/admin2.cookie $SP1_URL$ADMIN_PATH/api/nodes")"
printf '%s' "$ADM_NODES" | python3 -c 'import json,sys; arr=json.load(sys.stdin).get("nodes",[]); assert any(n.get("online") for n in arr), arr' || fail "agent no longer online after enabling status page"

PORTAL_LOGIN="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $SP1_DATA/portal.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"sp1user\",\"password\":\"sp1userpass123\"}' \
  $SP1_URL$PORTAL_PATH/api/portal/auth/login")"
[ "$PORTAL_LOGIN" = "200" ] || fail "portal login at $PORTAL_PATH failed: HTTP $PORTAL_LOGIN"

PORTAL_ME="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $SP1_DATA/portal.cookie $SP1_URL$PORTAL_PATH/api/portal/me")"
[ "$PORTAL_ME" = "200" ] || fail "GET $PORTAL_PATH/api/portal/me failed: HTTP $PORTAL_ME"

echo "[7/8] Verifying IPLIST1 §1.1: portal_path=/users + admin_path=/my-admin1 and admin_path=/nodes..."
# 未认证访问 /api/agent/ip-lists/{sha} 在开启状态页时应返回伪装 404
assert_fake_404 "/api/agent/ip-lists/0000000000000000000000000000000000000000000000000000000000000000"

SET_S11="$(remote "curl -sS -o $SP1_DATA/s11.out -w '%{http_code}' -X PUT -b $SP1_DATA/admin2.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"admin_path\":\"/my-admin1\",\"portal_path\":\"/users\"}' \
  $SP1_URL$ADMIN_PATH/api/settings")"
[ "$SET_S11" = "200" ] || fail "set admin_path=/my-admin1 portal_path=/users failed: HTTP $SET_S11 ($(remote "cat $SP1_DATA/s11.out"))"

# 验证单镜像 nginx -> master 注入 <meta name="zproxy-app" ...> 与 Cache-Control: no-cache / ETag
U_HTML_CODE="$(remote "curl -sS -D $SP1_DATA/u.hdr -o $SP1_DATA/u.html -w '%{http_code}' $SP1_URL/users/login")"
[ "$U_HTML_CODE" = "200" ] || fail "GET /users/login failed: HTTP $U_HTML_CODE"
remote "grep -q '<meta name=\"zproxy-app\" content=\"portal\" data-prefix=\"/users\">' $SP1_DATA/u.html" || fail "missing portal meta tag on /users/login"
remote "grep -iq '^cache-control:.*no-cache' $SP1_DATA/u.hdr" || fail "missing Cache-Control: no-cache on /users/login"
U_ETAG="$(remote "grep -i '^etag:' $SP1_DATA/u.hdr | head -n1 | tr -d '\r'")"
[ -n "$U_ETAG" ] || fail "missing ETag on /users/login"

A_HTML_CODE="$(remote "curl -sS -D $SP1_DATA/a.hdr -o $SP1_DATA/a.html -w '%{http_code}' $SP1_URL/my-admin1")"
[ "$A_HTML_CODE" = "200" ] || fail "GET /my-admin1 failed: HTTP $A_HTML_CODE"
remote "grep -q '<meta name=\"zproxy-app\" content=\"admin\" data-prefix=\"/my-admin1\">' $SP1_DATA/a.html" || fail "missing admin meta tag on /my-admin1"
A_ETAG="$(remote "grep -i '^etag:' $SP1_DATA/a.hdr | head -n1 | tr -d '\r'")"
[ "$A_ETAG" != "$U_ETAG" ] || fail "admin and portal ETag must differ ($A_ETAG)"

# /users 下门户登录、查询、退出
U_LOGIN="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $SP1_DATA/u_portal.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"sp1user\",\"password\":\"sp1userpass123\"}' \
  $SP1_URL/users/api/portal/auth/login")"
[ "$U_LOGIN" = "200" ] || fail "portal login at /users failed: HTTP $U_LOGIN"
U_ME="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $SP1_DATA/u_portal.cookie $SP1_URL/users/api/portal/me")"
[ "$U_ME" = "200" ] || fail "GET /users/api/portal/me failed: HTTP $U_ME"
U_LOGOUT="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X POST -b $SP1_DATA/u_portal.cookie \
  -H 'Content-Type: application/json' $SP1_URL/users/api/portal/auth/logout")"
[ "$U_LOGOUT" = "200" ] || [ "$U_LOGOUT" = "204" ] || fail "portal logout at /users failed: HTTP $U_LOGOUT"

# /my-admin1 下登录，验证 admin_path 改回 / 因与 /users 重名被拒绝（400）
A1_LOGIN="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $SP1_DATA/a1.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $SP1_URL/my-admin1/api/auth/login")"
[ "$A1_LOGIN" = "200" ] || fail "admin login at /my-admin1 failed: HTTP $A1_LOGIN"
CONFLICT_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X PUT -b $SP1_DATA/a1.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"admin_path\":\"/\",\"status_page_enabled\":false}' \
  $SP1_URL/my-admin1/api/settings")"
[ "$CONFLICT_CODE" = "400" ] || fail "expected 400 when resetting admin_path=/ with portal_path=/users, got $CONFLICT_CODE"

# admin_path=/nodes 也可用（含登录、查询、退出）
SET_NODES="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X PUT -b $SP1_DATA/a1.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"admin_path\":\"/nodes\"}' \
  $SP1_URL/my-admin1/api/settings")"
[ "$SET_NODES" = "200" ] || fail "set admin_path=/nodes failed: HTTP $SET_NODES"
N_HTML_CODE="$(remote "curl -sS -o $SP1_DATA/n.html -w '%{http_code}' $SP1_URL/nodes")"
[ "$N_HTML_CODE" = "200" ] || fail "GET /nodes failed: HTTP $N_HTML_CODE"
remote "grep -q '<meta name=\"zproxy-app\" content=\"admin\" data-prefix=\"/nodes\">' $SP1_DATA/n.html" || fail "missing admin meta tag on /nodes"
N_LOGIN="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $SP1_DATA/n_admin.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $SP1_URL/nodes/api/auth/login")"
[ "$N_LOGIN" = "200" ] || fail "admin login at /nodes failed: HTTP $N_LOGIN"
N_ME="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $SP1_DATA/n_admin.cookie $SP1_URL/nodes/api/auth/me")"
[ "$N_ME" = "200" ] || fail "GET /nodes/api/auth/me failed: HTTP $N_ME"

# 还原 portal_path 以便下一步关闭状态页
ADMIN_PATH="/nodes"
remote "cp $SP1_DATA/n_admin.cookie $SP1_DATA/admin2.cookie"

echo "[8/8] Disabling status page and verifying behavior reverts to normal..."
DIS_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X PUT -b $SP1_DATA/admin2.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"status_page_enabled\":false}' \
  $SP1_URL$ADMIN_PATH/api/settings")"
[ "$DIS_CODE" = "200" ] || fail "disable status page failed: HTTP $DIS_CODE"

AFTER_H="$(remote "curl -fsS $SP1_URL/healthz")"
printf '%s' "$AFTER_H" | grep -q '"ok":true' || fail "expected JSON /healthz after disable, got $AFTER_H"
AFTER_SJ="$(remote "curl -sS -o /dev/null -w '%{http_code}' $SP1_URL/status.json")"
[ "$AFTER_SJ" = "404" ] || fail "expected 404 for /status.json after disable, got $AFTER_SJ"
AFTER_HOME="$(remote "curl -sS -o /dev/null -w '%{http_code}' $SP1_URL/")"
[ "$AFTER_HOME" = "200" ] || fail "expected 200 for / after disable, got $AFTER_HOME"

echo "PASS: e2e-sp1 all checks succeeded!"
