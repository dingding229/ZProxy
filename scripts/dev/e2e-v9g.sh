#!/usr/bin/env bash
# V9G 用户登录门户端到端联调脚本（多槽位 ZPROXY_SLOT_AWARE=1，全新数据库）。
# 验证：管理员开启用户门户登录并设密码、用户登录拿到独立 Cookie、概览/订阅/密码确认重置令牌、
#       会话彻底隔离（用户会话访问任意管理 API 含 /api/users/{id}/access 返回 404）、密码修改、关闭登录立即失效。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-v9g-admin-2026"
USER_PASS="zproxy-v9g-user-2026"
USER_PASS2="zproxy-v9g-user-2027"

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

echo "[1/7] Cleaning slot=${ZPROXY_SLOT}, building master binary, starting fresh master..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/admin.jar $DEVDATA/portal.jar && mkdir -p $DEVDATA/master"
"$(dirname "$0")/build.sh" e2e-v9g >/dev/null
"$(dirname "$0")/up.sh" zproxy-dev-master
wait_master || fail "master did not become healthy"

echo "[2/7] Admin login, creating user alice, enabling portal login..."
setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
ACODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/admin.jar -H 'Content-Type: application/json' -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login")"
[ "$ACODE" = "200" ] || fail "admin login failed: HTTP $ACODE"

UJSON="$(remote "curl -fsS -b $DEVDATA/admin.jar -H 'Content-Type: application/json' -d '{\"name\":\"alice\"}' $BASE_URL/api/users")"
UID_VAL="$(printf '%s' "$UJSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
OLD_SUB="$(printf '%s' "$UJSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"

# 未开启登录前拒绝
PRE_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{\"username\":\"alice\",\"password\":\"$USER_PASS\"}' $BASE_URL/api/portal/auth/login")"
[ "$PRE_CODE" = "401" ] || fail "expected 401 before login_enabled, got $PRE_CODE"

EN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X PUT -b $DEVDATA/admin.jar -H 'Content-Type: application/json' -d '{\"login_enabled\":true,\"password\":\"$USER_PASS\"}' $BASE_URL/api/users/$UID_VAL/portal")"
[ "$EN_CODE" = "200" ] || fail "enable portal login failed: HTTP $EN_CODE"

echo "[3/7] User portal login & verifying independent cookie..."
PLOGIN="$(remote "curl -sS -D - -o /dev/null -c $DEVDATA/portal.jar -H 'Content-Type: application/json' -d '{\"username\":\"alice\",\"password\":\"$USER_PASS\"}' $BASE_URL/api/portal/auth/login")"
printf '%s' "$PLOGIN" | grep -iq "Set-Cookie:.*zproxy_portal_session=" || fail "missing zproxy_portal_session cookie: $PLOGIN"

echo "[4/7] Verifying strict session isolation (portal session hitting admin APIs & access logs -> 404)..."
for p in /api/nodes /api/users /api/settings "/api/users/$UID_VAL/access" "/api/users/$UID_VAL/access/export.csv" /api/portal/access; do
  C="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/portal.jar $BASE_URL$p")"
  [ "$C" = "404" ] || fail "expected portal session GET $p to return 404, got $C"
done

ADM_PORTAL="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/admin.jar $BASE_URL/api/portal/me")"
[ "$ADM_PORTAL" = "401" ] || fail "expected admin session GET /api/portal/me to return 401, got $ADM_PORTAL"

echo "[5/7] Verifying portal overview, subscription, online-devices, and password-confirmed sub reset..."
for p in /api/portal/config /api/portal/me /api/portal/overview /api/portal/subscription /api/portal/online-devices /api/portal/sessions; do
  C="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/portal.jar $BASE_URL$p")"
  [ "$C" = "200" ] || fail "expected portal GET $p to return 200, got $C"
done

BAD_RESET="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X POST -b $DEVDATA/portal.jar -H 'Content-Type: application/json' -d '{\"password\":\"wrong-pass\"}' $BASE_URL/api/portal/subscription/reset")"
[ "$BAD_RESET" = "401" ] || fail "expected wrong password reset to return 401, got $BAD_RESET"

RESET_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/portal.jar -H 'Content-Type: application/json' -d '{\"password\":\"$USER_PASS\"}' $BASE_URL/api/portal/subscription/reset")"
NEW_SUB="$(printf '%s' "$RESET_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"
[ -n "$NEW_SUB" ] && [ "$NEW_SUB" != "$OLD_SUB" ] || fail "portal reset did not rotate sub_token: $RESET_JSON"

echo "[6/7] Verifying password change..."
PWD_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X PUT -b $DEVDATA/portal.jar -H 'Content-Type: application/json' -d '{\"old_password\":\"$USER_PASS\",\"new_password\":\"$USER_PASS2\"}' $BASE_URL/api/portal/password")"
[ "$PWD_CODE" = "200" ] || fail "portal password change failed: HTTP $PWD_CODE"

echo "[7/7] Disabling login_enabled immediately invalidates active portal session..."
DIS_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X PUT -b $DEVDATA/admin.jar -H 'Content-Type: application/json' -d '{\"login_enabled\":false}' $BASE_URL/api/users/$UID_VAL/portal")"
[ "$DIS_CODE" = "200" ] || fail "disable portal login failed: HTTP $DIS_CODE"

AFTER_DIS="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/portal.jar $BASE_URL/api/portal/me")"
[ "$AFTER_DIS" = "401" ] || fail "expected 401 after login_enabled=false, got $AFTER_DIS"

"$(dirname "$0")/down.sh"
echo "PASS: e2e-v9g all checks succeeded!"
