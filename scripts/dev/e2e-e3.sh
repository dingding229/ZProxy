#!/usr/bin/env bash
# E3 管理员两步验证（TOTP）与登录记录端到端联调脚本（通过 env.sh 自动加锁排队）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-e3-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 60 $DEV_MASTER 2>&1 || true" >&2
  exit 1
}

totp_code() {
  local secret="$1"
  local offset="${2:-0}"
  remote "./$DEVDATA/totp-gen -secret $(printf %q "$secret") -offset $(printf %q "$offset")" | tr -d '\r\n'
}

wait_safe_totp_window() {
  # 避开 30 秒步长的最后 5 秒边界，确保 enable(offset=0) 与 disable(offset=+30) 稳定落在同一窗口内。
  remote 'python3 -c "import time; rem = int(time.time()) % 30; time.sleep(31 - rem) if rem >= 25 else None"'
}

echo "[1/8] Cleaning previous dev environment, building binaries & totp-gen, starting master..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/cookies.txt $DEVDATA/cookies2.txt $DEVDATA/cookies3.txt $DEVDATA/totp-gen && mkdir -p $DEVDATA/master"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-e3 >/dev/null
CGO_ENABLED=0 "$(dirname "$0")/go.sh" build -o $DEVDATA/totp-gen ./scripts/dev/totp-gen >/dev/null
"$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

echo "[2/8] Logging in, running TOTP setup & enable..."
setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' -A 'E3-Test-UA/1.0' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "initial login failed: HTTP $LOGIN_CODE"

ME_BEFORE="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/auth/me")"
printf '%s' "$ME_BEFORE" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("totp_enabled") is False and d.get("recovery_codes_left") == 0, d
' || fail "unexpected /api/auth/me before enable: $ME_BEFORE"

SETUP_RESP="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/totp/setup")"
TOTP_SECRET="$(printf '%s' "$SETUP_RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("secret") and d.get("otpauth_uri", "").startswith("otpauth://totp/"), d
print(d["secret"])
')" || fail "invalid setup response: $SETUP_RESP"

wait_safe_totp_window
CODE_ENABLE="$(totp_code "$TOTP_SECRET" 0)"
ENABLE_RESP="$(remote "curl -sS -w '\n%{http_code}' -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"code\":\"$CODE_ENABLE\"}' $BASE_URL/api/auth/totp/enable")"
ENABLE_HTTP="${ENABLE_RESP##*$'\n'}"
ENABLE_BODY="${ENABLE_RESP%$'\n'*}"
[ "$ENABLE_HTTP" = "200" ] || fail "enable TOTP failed: HTTP $ENABLE_HTTP body=$ENABLE_BODY"
RECOVERY_0="$(printf '%s' "$ENABLE_BODY" | python3 -c '
import json, re, sys
d = json.load(sys.stdin)
codes = d.get("recovery_codes", [])
assert len(codes) == 10, f"expected 10 codes, got {len(codes)}"
for c in codes:
    assert re.match(r"^[a-z0-9]{4}-[a-z0-9]{4}$", c), f"bad code format: {c}"
print(codes[0])
')" || fail "invalid enable response: $ENABLE_BODY"

ME_AFTER="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/auth/me")"
printf '%s' "$ME_AFTER" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("totp_enabled") is True and d.get("recovery_codes_left") == 10, d
' || fail "unexpected /api/auth/me after enable: $ME_AFTER"

echo "[3/8] Logging out and verifying step-1 login requires TOTP challenge..."
LOGOUT_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/auth/logout")"
[ "$LOGOUT_CODE" = "200" ] || fail "logout failed: HTTP $LOGOUT_CODE"

STEP1_RESP="$(remote "curl -fsS -D $DEVDATA/step1_headers.txt -H 'Content-Type: application/json' -A 'E3-Test-UA/2.0' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login")"
CHALLENGE="$(printf '%s' "$STEP1_RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("totp_required") is True and d.get("challenge"), d
print(d["challenge"])
')" || fail "expected totp_required challenge, got: $STEP1_RESP"

if remote "grep -qi 'Set-Cookie:.*zp_session' $DEVDATA/step1_headers.txt"; then
  fail "step-1 login must not issue zp_session cookie when TOTP is enabled"
fi

echo "[4/8] Verifying invalid TOTP code returns 401..."
BAD_TOTP_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' -A 'E3-Test-UA/2.0' \
  -d '{\"challenge\":\"$CHALLENGE\",\"code\":\"000000\"}' \
  $BASE_URL/api/auth/login/totp")"
[ "$BAD_TOTP_CODE" = "401" ] || fail "expected 401 for wrong TOTP code, got HTTP $BAD_TOTP_CODE"

echo "[5/8] Logging in with recovery code and verifying it cannot be reused..."
REC_LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies2.txt -X POST \
  -H 'Content-Type: application/json' -A 'E3-Test-UA/2.0' \
  -d '{\"challenge\":\"$CHALLENGE\",\"code\":\"$RECOVERY_0\"}' \
  $BASE_URL/api/auth/login/totp")"
[ "$REC_LOGIN_CODE" = "200" ] || fail "recovery code login failed: HTTP $REC_LOGIN_CODE"

ME_AFTER_REC="$(remote "curl -fsS -b $DEVDATA/cookies2.txt $BASE_URL/api/auth/me")"
printf '%s' "$ME_AFTER_REC" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("totp_enabled") is True and d.get("recovery_codes_left") == 9, d
' || fail "expected recovery_codes_left=9 after using one, got: $ME_AFTER_REC"

# 再拿一个新 challenge，尝试复用同一条恢复码，必须返回 401
STEP1_RESP2="$(remote "curl -fsS -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login")"
CHALLENGE2="$(printf '%s' "$STEP1_RESP2" | python3 -c 'import json,sys; print(json.load(sys.stdin)["challenge"])')"
REUSE_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  -d '{\"challenge\":\"$CHALLENGE2\",\"code\":\"$RECOVERY_0\"}' \
  $BASE_URL/api/auth/login/totp")"
[ "$REUSE_CODE" = "401" ] || fail "expected 401 when reusing recovery code, got HTTP $REUSE_CODE"

echo "[6/8] Disabling TOTP via API..."
CODE_DISABLE="$(totp_code "$TOTP_SECRET" 30)"
DISABLE_RESP="$(remote "curl -sS -w '\n%{http_code}' -X POST -b $DEVDATA/cookies2.txt \
  -H 'Content-Type: application/json' \
  -d '{\"password\":\"$ADMIN_PASS\",\"code\":\"$CODE_DISABLE\"}' \
  $BASE_URL/api/auth/totp/disable")"
DISABLE_CODE="${DISABLE_RESP##*$'\n'}"
[ "$DISABLE_CODE" = "200" ] || fail "disable TOTP failed: HTTP $DISABLE_CODE body=${DISABLE_RESP%$'\n'*}"

ME_DISABLED="$(remote "curl -fsS -b $DEVDATA/cookies2.txt $BASE_URL/api/auth/me")"
printf '%s' "$ME_DISABLED" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("totp_enabled") is False and d.get("recovery_codes_left") == 0, d
' || fail "expected totp_enabled=false after disable: $ME_DISABLED"

echo "[7/8] Re-enabling TOTP and testing emergency CLI 'admin reset-totp'..."
SETUP_RESP2="$(remote "curl -fsS -X POST -b $DEVDATA/cookies2.txt -H 'Content-Type: application/json' -d '{\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/totp/setup")"
TOTP_SECRET2="$(printf '%s' "$SETUP_RESP2" | python3 -c 'import json,sys; print(json.load(sys.stdin)["secret"])')"
CODE_ENABLE2="$(totp_code "$TOTP_SECRET2" 0)"
remote "curl -fsS -X POST -b $DEVDATA/cookies2.txt -H 'Content-Type: application/json' \
  -d '{\"code\":\"$CODE_ENABLE2\"}' $BASE_URL/api/auth/totp/enable >/dev/null"

remote "docker exec $DEV_MASTER /usr/local/bin/zproxy-master admin reset-totp -c /etc/zproxy/config.yaml --username admin"

# 紧急关闭后，无需 TOTP 即可直接登录并获取会话
DIRECT_RESP="$(remote "curl -fsS -c $DEVDATA/cookies3.txt -H 'Content-Type: application/json' -A 'E3-Test-UA/3.0' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login")"
printf '%s' "$DIRECT_RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("totp_required") is not True and d.get("user", {}).get("username") == "admin", d
' || fail "expected direct login after CLI reset-totp, got: $DIRECT_RESP"

echo "[8/8] Verifying login-history and secret hygiene..."
HIST_JSON="$(remote "curl -fsS -b $DEVDATA/cookies3.txt '$BASE_URL/api/auth/login-history?limit=50'")"
printf '%s' "$HIST_JSON" | python3 -c '
import json, sys
items = json.load(sys.stdin).get("history", [])
actions = {i["action"] for i in items}
required = {"auth.login", "auth.login_failed", "auth.totp_enable", "auth.totp_disable", "auth.totp_reset"}
missing = required - actions
assert not missing, f"missing actions: {missing}"
assert any(i["action"] == "auth.login_failed" and i["reason"] == "invalid_totp" for i in items), "missing invalid_totp failure"
assert any(i["action"] == "auth.login" and i["reason"] == "recovery_code" and i.get("recovery_codes_left") == 9 for i in items), "missing recovery_code login"
assert any(i["action"] == "auth.login" and i.get("user_agent") == "E3-Test-UA/3.0" for i in items), "missing user_agent on login"
' || fail "login-history check failed: $HIST_JSON"

if remote "docker logs $DEV_MASTER 2>&1 | grep -Fq '$ADMIN_PASS'"; then
  fail "master logs leaked admin password"
fi
if remote "docker logs $DEV_MASTER 2>&1 | grep -Fq '$TOTP_SECRET'"; then
  fail "master logs leaked TOTP secret"
fi
if remote "docker logs $DEV_MASTER 2>&1 | grep -Fq '$RECOVERY_0'"; then
  fail "master logs leaked recovery code"
fi

echo "PASS"
