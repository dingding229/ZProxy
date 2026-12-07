#!/usr/bin/env bash
# SEC1 订阅安全端到端联调脚本（多槽位 ZPROXY_SLOT_AWARE=1，全新数据库）。
# 验证：短链接 /s/<code>、关闭长链、重置双换、暴力封禁（含重启持久化与 events）与解封、手动封禁、429 限频、仅限代理客户端 403、日志脱敏。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-sec1-pass-2026"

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

echo "[1/9] Cleaning slot=${ZPROXY_SLOT}, building master binary, starting fresh master..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master"
"$(dirname "$0")/build.sh" e2e-sec1 >/dev/null
ZPROXY_INIT_ADMIN_PASSWORD="$ADMIN_PASS" "$(dirname "$0")/up.sh" zproxy-dev-master
wait_master || fail "master did not become healthy"

LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed: HTTP $LOGIN_CODE"

USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"sec1user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
SUB_TOKEN="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"

echo "[2/9] Generating short code and verifying /s/<code> & /api/users/{id}/subscription..."
SC_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/users/$USER_ID/sub-short-code")"
SHORT_CODE="$(printf '%s' "$SC_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert 6 <= len(d["short_code"]) <= 10 and d["short_url"].endswith("/s/"+d["short_code"]), d; print(d["short_code"])')"

CODE_S="$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/s/$SHORT_CODE?target=clash'")"
[ "$CODE_S" = "200" ] || fail "short link expected 200, got $CODE_S"

SUB_INFO="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER_ID/subscription'")"
printf '%s' "$SUB_INFO" | SHORT_CODE="$SHORT_CODE" python3 -c '
import json, os, sys
d = json.load(sys.stdin)
sc = os.environ["SHORT_CODE"]
assert d.get("short_code") == sc and d.get("short_url", "").endswith("/s/" + sc), d
' || fail "user subscription DTO missing short_code/short_url: $SUB_INFO"

echo "[3/9] Verifying disable_long_link and reset-sub-token (rotates both long token & short code)..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"disable_long_link\":true}' $BASE_URL/api/settings/sub-security >/dev/null"
CODE_LONG_OFF="$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/sub/$SUB_TOKEN'")"
[ "$CODE_LONG_OFF" = "404" ] || fail "expected 404 when disable_long_link=true, got $CODE_LONG_OFF"
CODE_SHORT_ON="$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/s/$SHORT_CODE'")"
[ "$CODE_SHORT_ON" = "200" ] || fail "short link should still return 200 when disable_long_link=true, got $CODE_SHORT_ON"

remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"disable_long_link\":false}' $BASE_URL/api/settings/sub-security >/dev/null"
RESET_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/users/$USER_ID/reset-sub-token")"
NEW_TOKEN="$(printf '%s' "$RESET_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"
NEW_SHORT="$(printf '%s' "$RESET_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_short_code"])')"
[ "$NEW_TOKEN" != "$SUB_TOKEN" ] && [ -n "$NEW_SHORT" ] && [ "$NEW_SHORT" != "$SHORT_CODE" ] || fail "reset did not rotate both token and short code: $RESET_JSON"

[ "$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/sub/$SUB_TOKEN'")" = "404" ] || fail "old long token should be 404"
[ "$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/s/$SHORT_CODE'")" = "404" ] || fail "old short code should be 404"
[ "$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/sub/$NEW_TOKEN'")" = "200" ] || fail "new long token should be 200"
[ "$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/s/$NEW_SHORT'")" = "200" ] || fail "new short code should be 200"

echo "[4/9] Verifying skip_private_ip, brute-force auto-ban, indistinguishable 404, and events..."
# 默认 skip_private_ip=true：内网 IP 多次无效访问不触发封禁
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"brute_force_enabled\":true,\"brute_force_max_attempts\":3,\"brute_force_window_sec\":60,\"brute_force_ban_min\":30,\"rate_limit_max\":50,\"skip_private_ip\":true}' \
  $BASE_URL/api/settings/sub-security >/dev/null"
for i in 1 2 3 4; do
  [ "$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/s/badpriv$i'")" = "404" ] || fail "expected 404"
done
[ "$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/s/$NEW_SHORT'")" = "200" ] || fail "private IP should not be banned when skip_private_ip=true"

# 关闭 skip_private_ip：3 次无效短码触发封禁
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"skip_private_ip\":false}' $BASE_URL/api/settings/sub-security >/dev/null"
NORMAL_404="$(remote "curl -sS '$BASE_URL/s/badcode1'")"
remote "curl -sS -o /dev/null '$BASE_URL/s/badcode2'"
remote "curl -sS -o /dev/null '$BASE_URL/s/badcode3'"

BANNED_RESP="$(remote "curl -sS -w '\n%{http_code}' '$BASE_URL/s/$NEW_SHORT'")"
BANNED_CODE="$(printf '%s' "$BANNED_RESP" | tail -n 1)"
BANNED_BODY="$(printf '%s' "$BANNED_RESP" | sed '$d')"
[ "$BANNED_CODE" = "404" ] || fail "banned IP expected 404, got $BANNED_CODE"
[ "$BANNED_BODY" = "$NORMAL_404" ] || fail "banned 404 body differs from normal 404: $BANNED_BODY vs $NORMAL_404"

BANS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/sub-security/bans'")"
BAN_ID="$(printf '%s' "$BANS_JSON" | python3 -c 'import json,sys; items=json.load(sys.stdin)["items"]; assert len(items)>=1, items; print(items[0]["id"])')"

# 校验 events 表已写入 sub.ip_banned
EV_CNT="$(remote "python3 -c \"import sqlite3; c=sqlite3.connect('$DEVDATA/master/zproxy.db'); print(c.execute(\\\"SELECT COUNT(*) FROM events WHERE type='sub.ip_banned'\\\").fetchone()[0])\"" | tr -d '\r\n')"
[ "$EV_CNT" -ge 1 ] || fail "expected sub.ip_banned event in events table, got $EV_CNT"

echo "[5/9] Verifying ban persistence across master restart, unban, and manual ban..."
remote "docker restart $DEV_MASTER >/dev/null"
wait_master || fail "master failed to recover after restart"
[ "$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/s/$NEW_SHORT'")" = "404" ] || fail "ban did not persist across master restart"

remote "curl -fsS -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' '$BASE_URL/api/sub-security/bans/$BAN_ID' >/dev/null"
[ "$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/s/$NEW_SHORT'")" = "200" ] || fail "expected 200 after unban"

# 手动封禁 + 按 IP 解封
remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"ip\":\"203.0.113.99\",\"duration_min\":60,\"reason\":\"e2e-manual\"}' $BASE_URL/api/sub-security/bans >/dev/null"
remote "curl -fsS -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' '$BASE_URL/api/sub-security/bans?ip=203.0.113.99' >/dev/null"

echo "[6/9] Verifying IP rate limit (429)..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"rate_limit_enabled\":true,\"rate_limit_max\":3,\"rate_limit_window_sec\":60,\"skip_private_ip\":false}' \
  $BASE_URL/api/settings/sub-security >/dev/null"
GOT_429="$(remote "got=0; for i in 1 2 3 4 5; do c=\$(curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/s/$NEW_SHORT'); if [ \"\$c\" = \"429\" ]; then got=1; break; fi; done; echo \$got" | tr -d '\r\n')"
[ "$GOT_429" = "1" ] || fail "expected 429 after exceeding rate_limit_max=3"

echo "[7/9] Verifying only_proxy_clients (403 for browser/empty UA, 200 for Clash UA) & log redaction..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"rate_limit_max\":60,\"skip_private_ip\":true,\"only_proxy_clients\":true}' \
  $BASE_URL/api/settings/sub-security >/dev/null"

CODE_BROWSER="$(remote "curl -sS -o /dev/null -w '%{http_code}' -A 'Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/120.0' '$BASE_URL/s/$NEW_SHORT'")"
[ "$CODE_BROWSER" = "403" ] || fail "browser UA expected 403, got $CODE_BROWSER"
CODE_EMPTY="$(remote "curl -sS -o /dev/null -w '%{http_code}' -A '' '$BASE_URL/s/$NEW_SHORT'")"
[ "$CODE_EMPTY" = "403" ] || fail "empty UA expected 403, got $CODE_EMPTY"
CODE_CLASH="$(remote "curl -sS -o /dev/null -w '%{http_code}' -A 'clash-verge/v2.2.0' '$BASE_URL/s/$NEW_SHORT'")"
[ "$CODE_CLASH" = "200" ] || fail "clash UA expected 200, got $CODE_CLASH"

# 校验日志脱敏：包含 /s/*** 且不包含明文短码与长令牌
if remote "docker logs $DEV_MASTER 2>&1 | grep -Fq '$NEW_SHORT'"; then
  fail "master logs leaked short code"
fi
if remote "docker logs $DEV_MASTER 2>&1 | grep -Fq '$NEW_TOKEN'"; then
  fail "master logs leaked sub token"
fi
if ! remote "docker logs $DEV_MASTER 2>&1 | grep -Fq '/s/***'"; then
  fail "master logs missing redacted /s/***"
fi

echo "[8/9] Verifying SEC1 Part 2: subscription-userinfo, plan inbound filtering, and optional info nodes..."
# 关闭 only_proxy_clients 便于后续校验
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"only_proxy_clients\":false}' $BASE_URL/api/settings/sub-security >/dev/null"

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"sec1-node\",\"address\":\"198.51.100.10\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"

INB1_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"sec1-inb-1\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18201,\"settings\":{\"udp\":false},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

INB2_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"sec1-inb-2\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18202,\"settings\":{\"udp\":false},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

PLAN1_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"sec1-plan-1\",\"quota_bytes\":10485760,\"period_kind\":\"monthly\",\"reset_day\":0,\"count_mode\":\"both\",\"multiplier\":1.0,\"duration_days\":30,\"inbound_ids\":[$INB1_ID]}' \
  $BASE_URL/api/plans" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

PLAN2_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"sec1-plan-2-unlim\",\"quota_bytes\":0,\"period_kind\":\"none\",\"count_mode\":\"both\",\"multiplier\":1.0,\"duration_days\":0,\"inbound_ids\":[$INB2_ID]}' \
  $BASE_URL/api/plans" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

UP1_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"plan_id\":$PLAN1_ID,\"priority\":1}' $BASE_URL/api/users/$USER_ID/plans")"
UP1_ID="$(printf '%s' "$UP1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
UP1_PSTART="$(printf '%s' "$UP1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["period_start"])')"
UP1_PEND="$(printf '%s' "$UP1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["period_end"])')"
UP1_EXP="$(printf '%s' "$UP1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["expires_at"])')"

# 写入本周期已用 2 MiB（2097152 字节），校验 subscription-userinfo 与仅输出 inb-1
remote "python3 -c \"import sqlite3,time; c=sqlite3.connect('$DEVDATA/master/zproxy.db'); c.execute('INSERT OR REPLACE INTO user_plan_usage(user_plan_id,period_start,period_end,used_bytes,extra_bytes,updated_at) VALUES(?,?,?,?,0,?)',($UP1_ID,$UP1_PSTART,$UP1_PEND,2097152,int(time.time()))); c.commit(); c.close()\""

SUB1_DUMP="$(remote "curl -fsS -i '$BASE_URL/s/$NEW_SHORT?target=clash'")"
printf '%s' "$SUB1_DUMP" | UP1_EXP="$UP1_EXP" python3 -c '
import os, sys
raw = sys.stdin.read()
hdrs, body = raw.split("\r\n\r\n", 1)
ui = [l.split(":", 1)[1].strip() for l in hdrs.splitlines() if l.lower().startswith("subscription-userinfo:")]
assert len(ui) == 1, hdrs
exp = os.environ["UP1_EXP"]
want = f"upload=0; download=2097152; total=10485760; expire={exp}"
assert ui[0] == want, f"got {ui[0]!r}, want {want!r}"
assert "port: 18201" in body, body
assert "port: 18202" not in body, body
assert "剩余流量" not in body, body
' || fail "step 8a check failed: $SUB1_DUMP"

# 开启 sub_show_plan_info=true，校验出现剩余流量与到期时间信息节点
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"sub_show_plan_info\":true}' $BASE_URL/api/settings >/dev/null"
SUB1_INFO="$(remote "curl -fsS '$BASE_URL/s/$NEW_SHORT?target=clash'")"
printf '%s' "$SUB1_INFO" | python3 -c '
import sys
body = sys.stdin.read()
assert "剩余流量：8.00 MB" in body, body
assert "到期时间：" in body, body
' || fail "step 8b info node check failed: $SUB1_INFO"

echo "[9/9] Verifying plan exhausted removes inbound from subscription and updates userinfo..."
# 追加不限量+永久的 plan2，再让 plan1 额度降至低于已用量触发 exhausted
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"plan_id\":$PLAN2_ID,\"priority\":2}' $BASE_URL/api/users/$USER_ID/plans >/dev/null"

UP1_EXH="$(remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"quota_bytes\":1048576}' $BASE_URL/api/user-plans/$UP1_ID")"
UP1_ST="$(printf '%s' "$UP1_EXH" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')"
[ "$UP1_ST" = "exhausted" ] || fail "expected plan1 status=exhausted, got $UP1_ST"

SUB2_DUMP="$(remote "curl -fsS -i '$BASE_URL/s/$NEW_SHORT?target=clash'")"
printf '%s' "$SUB2_DUMP" | python3 -c '
import sys
raw = sys.stdin.read()
hdrs, body = raw.split("\r\n\r\n", 1)
ui = [l.split(":", 1)[1].strip() for l in hdrs.splitlines() if l.lower().startswith("subscription-userinfo:")]
assert len(ui) == 1, hdrs
assert ui[0] == "upload=0; download=0", f"expected unlimited+permanent userinfo without total/expire, got {ui[0]!r}"
assert "port: 18201" not in body, f"exhausted inbound 18201 should disappear:\n{body}"
assert "port: 18202" in body, f"active inbound 18202 should appear:\n{body}"
assert "剩余流量：不限量" in body and "到期时间：永久有效" in body, body
' || fail "step 9 exhausted subscription check failed: $SUB2_DUMP"

echo "PASS"
