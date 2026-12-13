#!/usr/bin/env bash
# V9H 后台路径自定义端到端联调脚本（多槽位 ZPROXY_SLOT_AWARE=1，全新数据库）。
# 验证：设置 admin_path 后旧路径/根路径返回 404 不重定向，新路径可登录且 Cookie Path 正确，
#       /healthz 与 /sub/{token} 豁免不受影响，zproxy-master reset-admin-path 可恢复为 /。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-v9h-pass-2026"
CUSTOM_PATH="/panel-secret-99"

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

echo "[1/6] Cleaning slot=${ZPROXY_SLOT}, building master binary, starting fresh master..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/cookies.txt $DEVDATA/cookies2.txt && mkdir -p $DEVDATA/master"
"$(dirname "$0")/build.sh" e2e-v9h >/dev/null
"$(dirname "$0")/up.sh" zproxy-dev-master
wait_master || fail "master did not become healthy"

echo "[2/6] Logging in at default root / and creating test user..."
setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "default login failed: HTTP $LOGIN_CODE"

USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"v9huser\"}' $BASE_URL/api/users")"
SUB_TOKEN="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"

echo "[3/6] Setting admin_path=$CUSTOM_PATH (and verifying reserved path rejected)..."
BAD_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"admin_path\":\"/portal\"}' $BASE_URL/api/settings")"
[ "$BAD_CODE" = "400" ] || fail "expected reserved admin_path to return 400, got $BAD_CODE"

SET_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"admin_path\":\"$CUSTOM_PATH\"}' $BASE_URL/api/settings")"
[ "$SET_CODE" = "200" ] || fail "expected set admin_path to return 200, got $SET_CODE"

echo "[4/6] Verifying old root admin APIs return 404 (no redirect) while exempt routes stay 200..."
for p in /api/auth/me /api/settings /api/nodes; do
  C="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies.txt $BASE_URL$p")"
  [ "$C" = "404" ] || fail "expected $p to return 404 after setting admin_path, got $C"
done

H_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' $BASE_URL/healthz")"
[ "$H_CODE" = "200" ] || fail "expected /healthz to remain 200, got $H_CODE"

SUB_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/sub/$SUB_TOKEN?target=clash'")"
[ "$SUB_CODE" = "200" ] || fail "expected /sub/{token} to remain 200, got $SUB_CODE"

echo "[5/6] Verifying login and settings work at $CUSTOM_PATH/api/... with matching Cookie Path..."
HEADERS="$(remote "curl -sS -D - -o /dev/null -c $DEVDATA/cookies2.txt -H 'Content-Type: application/json' -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL$CUSTOM_PATH/api/auth/login")"
printf '%s' "$HEADERS" | grep -iq "Set-Cookie:.*zp_session=.*Path=$CUSTOM_PATH" || fail "cookie Path mismatch: $HEADERS"

GET_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies2.txt $BASE_URL$CUSTOM_PATH/api/settings")"
[ "$GET_CODE" = "200" ] || fail "expected GET $CUSTOM_PATH/api/settings to return 200, got $GET_CODE"

echo "[6/6] Verifying CLI recovery zproxy-master reset-admin-path..."
remote "docker exec $DEV_MASTER /usr/local/bin/zproxy-master reset-admin-path -c /etc/zproxy/config.yaml"
remote "docker restart $DEV_MASTER >/dev/null"
wait_master || fail "master did not become healthy after reset-admin-path restart"

RESET_LOGIN="$(remote "curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login")"
[ "$RESET_LOGIN" = "200" ] || fail "login at root / failed after reset-admin-path: HTTP $RESET_LOGIN"

"$(dirname "$0")/down.sh"
echo "PASS: e2e-v9h all checks succeeded!"
