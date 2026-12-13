#!/usr/bin/env bash
# SETUP-KEY 端到端回归测试：
# 启动全新主控 -> 从 docker logs 提取一次性注册 KEY（且 master.log 不含 KEY、无 initial-admin-password 文件）
# -> 错误 KEY 返回 401 -> 用 KEY 注册管理员并直接拿到有效会话 -> 再次访问 /api/auth/setup 返回 404
# -> 用新凭据重新登录 -> 重启主控后新日志不再输出 setup_key。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_USER="setupadmin"
ADMIN_PASS="zproxy-setup-e2e-2026"

cleanup() {
  "$(dirname "$0")/down.sh" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 60 $DEV_MASTER 2>&1 || true" >&2
  exit 1
}

echo "[1/7] Cleaning test environment..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/cookies-setup.txt $DEVDATA/cookies-login.txt && mkdir -p $DEVDATA/master"

echo "[2/7] Building linux master binary and starting fresh $DEV_MASTER..."
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e >/dev/null
"$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then
    break
  fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

echo "[3/7] Verifying setup state, extracting KEY from docker logs, and checking master.log redaction..."
SETUP_GET="$(remote "curl -fsS $BASE_URL/api/auth/setup")"
printf '%s' "$SETUP_GET" | grep -q '"needs_setup":true' || fail "GET /api/auth/setup unexpected: $SETUP_GET"

if remote "test -f $DEVDATA/master/initial-admin-password"; then
  fail "initial-admin-password file must not exist"
fi

SETUP_KEY="$(remote "docker logs $DEV_MASTER 2>&1 | sed -nE 's/.*\"setup_key\":\"([A-Z2-7-]+)\".*/\1/p; s/.*setup_key=([A-Z2-7-]+).*/\1/p' | tail -n 1")"
[ -n "$SETUP_KEY" ] || fail "failed to extract setup_key from docker logs"
echo "  extracted setup_key length=${#SETUP_KEY}"

if remote "grep -Fq $(printf %q "$SETUP_KEY") $DEVDATA/master/logs/master.log"; then
  fail "master.log must NOT contain plaintext setup_key"
fi

echo "[4/7] Testing wrong KEY rejection (401) and registering admin via POST /api/auth/setup..."
BAD_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{\"setup_key\":\"WRONGKEY-WRONGKEY-WRONGKEY-WRONGKEY\",\"username\":\"$ADMIN_USER\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/setup")"
[ "$BAD_CODE" = "401" ] || fail "wrong setup key expected 401, got $BAD_CODE"

SETUP_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies-setup.txt -H 'Content-Type: application/json' \
  -d '{\"setup_key\":\"$SETUP_KEY\",\"username\":\"$ADMIN_USER\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/setup")"
[ "$SETUP_CODE" = "200" ] || fail "POST /api/auth/setup failed with HTTP $SETUP_CODE"

ME_JSON="$(remote "curl -fsS -b $DEVDATA/cookies-setup.txt $BASE_URL/api/auth/me")"
printf '%s' "$ME_JSON" | grep -q "\"username\":\"$ADMIN_USER\"" || fail "/api/auth/me after setup unexpected: $ME_JSON"

echo "[5/7] Verifying GET /api/auth/setup returns needs_setup=false and POST returns 404 after registration..."
AFTER_GET="$(remote "curl -fsS $BASE_URL/api/auth/setup")"
printf '%s' "$AFTER_GET" | grep -q '"needs_setup":false' || fail "GET /api/auth/setup after registration unexpected: $AFTER_GET"

AFTER_POST="$(remote "curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{\"setup_key\":\"$SETUP_KEY\",\"username\":\"other\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/setup")"
[ "$AFTER_POST" = "404" ] || fail "POST /api/auth/setup after registration expected 404, got $AFTER_POST"

echo "[6/7] Verifying standard login with newly registered credentials..."
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies-login.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"$ADMIN_USER\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login after setup failed with HTTP $LOGIN_CODE"

echo "[7/7] Restarting $DEV_MASTER and verifying no setup_key is printed after restart..."
RESTART_SINCE="$(remote "date -u +%Y-%m-%dT%H:%M:%SZ")"
remote "docker restart $DEV_MASTER >/dev/null"
for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then
    break
  fi
  [ "$i" -eq 30 ] && fail "master did not become healthy after restart"
  sleep 1
done

RESTART_LOGS="$(remote "docker logs --since $RESTART_SINCE $DEV_MASTER 2>&1")"
if printf '%s' "$RESTART_LOGS" | grep -q 'setup_key'; then
  fail "setup_key must NOT be printed after restart when admin already exists"
fi

echo "PASS: e2e-setup1 (setup key -> register -> 404 -> login -> restart no key)"
