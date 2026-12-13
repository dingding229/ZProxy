#!/usr/bin/env bash
# SUBL1 订阅泄露检测端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 60 $DEV_MASTER 2>&1 || true" >&2
  exit 1
}

echo "[1/6] Cleaning previous env, building & starting master..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master"
"$(dirname "$0")/build.sh" e2e-subl1 >/dev/null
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

# 配置 trusted_proxies 允许本机/Docker 网关透传 X-Forwarded-For 以模拟多来源 IP
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"trusted_proxies\":[\"127.0.0.1/32\",\"172.16.0.0/12\",\"10.0.0.0/8\"]}' \
  $BASE_URL/api/settings >/dev/null"

echo "[2/6] Creating node (egress IP 198.51.100.77) & test user..."
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"subl1-node\",\"address\":\"198.51.100.77\"}' $BASE_URL/api/nodes >/dev/null"

USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"subl1-user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
SUB_TOKEN="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"

echo "[3/6] Fetching subscription via node egress IP -> verifying via_node=true & risk=none..."
remote "curl -fsS -H 'X-Forwarded-For: 198.51.100.77' -A 'ClashMeta/1.18' \"$BASE_URL/sub/$SUB_TOKEN?target=uri\" >/dev/null"
SUB_IPS_1="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/users/$USER_ID/sub-ips?window=24h\"")"
printf '%s' "$SUB_IPS_1" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert len(d["items"]) == 1, f"expected 1 item: {d}"
assert d["items"][0]["via_node"] is True, f"expected via_node=True: {d}"
assert d["risk"]["risk"] == "none" and d["risk"]["distinct_ips"] == 0 and d["risk"]["via_node_count"] == 1, f"bad risk: {d}"
' || fail "via_node check failed: $SUB_IPS_1"

echo "[4/6] Fetching subscription from 5 distinct client IPs -> verifying sub_risk=warn & alert rule..."
for i in 1 2 3 4 5; do
  remote "curl -fsS -H \"X-Forwarded-For: 203.0.113.$i\" -A 'Shadowrocket/2.2' \"$BASE_URL/sub/$SUB_TOKEN?target=uri\" >/dev/null"
done

SUB_IPS_2="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/users/$USER_ID/sub-ips?window=24h\"")"
printf '%s' "$SUB_IPS_2" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert len(d["items"]) == 6, f"expected 6 items: {d}"
assert d["risk"]["risk"] == "warn" and d["risk"]["distinct_ips"] == 5 and d["risk"]["via_node_count"] == 1, f"expected warn: {d}"
' || fail "leak risk check failed: $SUB_IPS_2"

USERS_LIST="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users")"
printf '%s' "$USERS_LIST" | python3 -c "
import json, sys
users = json.load(sys.stdin)['users']
hit = [u for u in users if u['id'] == $USER_ID]
assert len(hit) == 1 and hit[0].get('sub_risk') == 'warn', f'expected sub_risk=warn: {hit}'
" || fail "GET /api/users sub_risk check failed: $USERS_LIST"

RULES_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/alerts/rules")"
printf '%s' "$RULES_JSON" | python3 -c '
import json, sys
rules = json.load(sys.stdin).get("rules", [])
assert any(r.get("event_type") == "subscription_leak" for r in rules), f"subscription_leak rule missing: {rules}"
' || fail "subscription_leak alert rule missing"

echo "[5/6] Adjusting sub_leak_ip_threshold to 10 -> verifying risk drops to none..."
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"sub_leak_window_hours\":24,\"sub_leak_ip_threshold\":10,\"sub_leak_country_threshold\":3}' \
  $BASE_URL/api/settings >/dev/null"

SUB_IPS_3="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/users/$USER_ID/sub-ips?window=7d\"")"
printf '%s' "$SUB_IPS_3" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["window"] == "7d" and d["risk"]["risk"] == "none" and d["risk"]["ip_threshold"] == 10, f"expected none after threshold raise: {d}"
' || fail "threshold update check failed: $SUB_IPS_3"

echo "[6/6] Resetting user subscription link via POST /api/users/{id}/subscription/reset..."
RESET_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  $BASE_URL/api/users/$USER_ID/subscription/reset")"
NEW_TOKEN="$(printf '%s' "$RESET_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"
[ -n "$NEW_TOKEN" ] && [ "$NEW_TOKEN" != "$SUB_TOKEN" ] || fail "subscription reset did not rotate token"

OLD_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' \"$BASE_URL/sub/$SUB_TOKEN?target=uri\"")"
[ "$OLD_CODE" = "404" ] || fail "expected old sub token to return 404, got $OLD_CODE"

SUB_IPS_AFTER_RESET="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/users/$USER_ID/sub-ips?window=24h\"")"
printf '%s' "$SUB_IPS_AFTER_RESET" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert len(d["items"]) == 0 and d["risk"]["risk"] == "none", f"expected cleared sub_fetch_ips after reset: {d}"
' || fail "sub_fetch_ips not cleared after reset: $SUB_IPS_AFTER_RESET"

echo "PASS"
