#!/usr/bin/env bash
# NF1 入站名称（含国旗规则与订阅 {name}）+ 转发默认 TCP / 可选 tcp_udp / Hysteria2 强制 UDP 端到端联调脚本。
# 双 Agent：$DEV_AGENT（落地）+ $DEV_AGENT2（中转）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
NF1_DIR="$DEVDATA/nf1"

cleanup_nf1() {
  remote "docker rm -f $DEV_AGENT2 >/dev/null 2>&1 || true"
}
trap cleanup_nf1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- landing agent logs ---" >&2
  remote "docker logs --tail 30 $DEV_AGENT 2>&1 || true" >&2
  echo "--- relay agent2 logs ---" >&2
  remote "docker logs --tail 30 $DEV_AGENT2 2>&1 || true" >&2
  exit 1
}

wait_online() {
  local node_id="$1"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
      return 0
    fi
    sleep 1
  done
  return 1
}

wait_applied() {
  local node_id="$1" min_rev="${2:-1}"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c "
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get('revision', 0) >= $min_rev and d.get('applied_rev') == d.get('revision') else 1)
"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

get_node_rev() {
  local node_id="$1"
  remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("revision", 0))'
}

echo "[1/5] Cleaning slot $ZPROXY_SLOT, building binaries, starting master + landing + relay..."
cleanup_nf1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $DEVDATA/cookies.txt $NF1_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $NF1_DIR"
"$(dirname "$0")/build.sh" e2e-nf1 >/dev/null
"$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

LAND_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Demo JP\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
LAND_ID="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
LAND_TOKEN="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

RELAY_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"HK Relay\",\"address\":\"$DEV_AGENT2\"}' $BASE_URL/api/nodes")"
RELAY_ID="$(printf '%s' "$RELAY_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
RELAY_TOKEN="$(printf '%s' "$RELAY_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $LAND_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF
cat > $DEVDATA/agent2/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $RELAY_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

"$(dirname "$0")/up.sh" "$DEV_AGENT" "$DEV_AGENT2"
wait_online "$LAND_ID" || fail "landing agent did not come online"
wait_online "$RELAY_ID" || fail "relay agent2 did not come online"

echo "[2/5] Creating Snell inbound without name -> verifying auto name format & manual rename + subscriptions..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"nf1-user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_TOKEN="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"

SNELL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"protocol\":\"snell\",\"port\":0,\"settings\":{\"version\":6,\"mode\":\"default\",\"port_range_start\":35000,\"port_range_end\":35005}}' \
  $BASE_URL/api/nodes/$LAND_ID/inbounds")"
SNELL_ID="$(printf '%s' "$SNELL_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
name = d.get("name", "")
assert name.endswith("Demo JP | Snell"), f"unexpected auto name: {name!r}"
print(d["id"])
')" || fail "snell auto name check failed: $SNELL_JSON"
echo "  auto-generated Snell inbound name verified (id=$SNELL_ID)"

bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-nf1-plan" "$USER_ID" >/dev/null

# 验证默认订阅命名模板（{flag} {landing} | {protocol}）
CLASH_DEF="$(remote "curl -fsS '$BASE_URL/sub/$USER_TOKEN?target=clash'")"
printf '%s' "$CLASH_DEF" | grep -Fq "Demo JP | Snell" || fail "clash sub missing default direct node name: $CLASH_DEF"

# 手动改名并通过 {name} 模板检查 Clash + sing-box 订阅
CUSTOM_NAME="🇯🇵 东京高速 | Snell"
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"$CUSTOM_NAME\"}' $BASE_URL/api/inbounds/$SNELL_ID >/dev/null"
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"sub_name_template_direct\":\"{name}\"}' $BASE_URL/api/settings >/dev/null"

CLASH_SUB="$(remote "curl -fsS '$BASE_URL/sub/$USER_TOKEN?target=clash'")"
printf '%s' "$CLASH_SUB" | grep -Fq "东京高速 | Snell" || fail "clash sub missing renamed inbound '$CUSTOM_NAME': $CLASH_SUB"

SB_SUB="$(remote "curl -fsS '$BASE_URL/sub/$USER_TOKEN?target=singbox'")"
printf '%s' "$SB_SUB" | grep -Fq "$CUSTOM_NAME" || fail "sing-box sub missing renamed inbound '$CUSTOM_NAME': $SB_SUB"

remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"sub_name_template_direct\":\"\"}' $BASE_URL/api/settings >/dev/null"
echo "  default naming & manual rename reflected in Clash & sing-box subscriptions OK"

echo "[3/5] Creating Socks5 inbound & relay without network -> verifying default tcp (no UDP socket on relay agent)..."
SOCKS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"socks-nf1\",\"protocol\":\"socks5\",\"port\":19100,\"settings\":{\"udp\":true}}' \
  $BASE_URL/api/nodes/$LAND_ID/inbounds")"
SOCKS_ID="$(printf '%s' "$SOCKS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

RELAY_PORT=19200
RELAY_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"items\":[{\"node_id\":$RELAY_ID,\"port\":$RELAY_PORT}]}' $BASE_URL/api/inbounds/$SOCKS_ID/relays")"
RELAY_FWD_ID="$(printf '%s' "$RELAY_RESP" | python3 -c '
import json, sys
r = json.load(sys.stdin)["relays"][0]
assert r["network"] == "tcp", f"expected default network=tcp, got {r}"
print(r["id"])
')" || fail "default relay network check failed: $RELAY_RESP"

wait_applied "$RELAY_ID" 1 || fail "relay agent did not apply tcp relay"

# 验证 Agent 侧只监听 TCP（:19200 = 0x4B00），不监听 UDP
HEX_PORT="$(printf '%04X' "$RELAY_PORT")"
remote "docker exec $DEV_AGENT2 sh -c 'cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk \"{print \\\$2}\" | grep -qi \":${HEX_PORT}\$\"'" \
  || fail "expected TCP listener on :$RELAY_PORT on relay agent"
if remote "docker exec $DEV_AGENT2 sh -c 'cat /proc/net/udp /proc/net/udp6 2>/dev/null | awk \"{print \\\$2}\" | grep -qi \":${HEX_PORT}\$\"'"; then
  fail "unexpected UDP listener on :$RELAY_PORT when relay network=tcp"
fi
echo "  relay default network=tcp verified (TCP listening, UDP absent)"

echo "[4/5] Updating relay network to tcp_udp -> verifying UDP listener appears on relay agent..."
REV_BEFORE="$(get_node_rev "$RELAY_ID")"
UPD_RESP="$(remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"network\":\"tcp_udp\"}' $BASE_URL/api/forwards/$RELAY_FWD_ID")"
printf '%s' "$UPD_RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["network"] == "tcp+udp", f"expected network=tcp+udp after tcp_udp update, got {d}"
' || fail "update relay network failed: $UPD_RESP"

wait_applied "$RELAY_ID" $(( REV_BEFORE + 1 )) || fail "relay agent did not apply tcp_udp update"
remote "docker exec $DEV_AGENT2 sh -c 'cat /proc/net/udp /proc/net/udp6 2>/dev/null | awk \"{print \\\$2}\" | grep -qi \":${HEX_PORT}\$\"'" \
  || fail "expected UDP listener on :$RELAY_PORT after switching relay to tcp_udp"
echo "  relay network=tcp_udp verified (TCP+UDP both listening)"

echo "[5/5] Verifying Hysteria2 landing rejects network=tcp with 400 and defaults to udp..."
CERT_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"server_name\":\"hy2-nf1.local.test\"}' $BASE_URL/api/inbounds/anytls-selfsigned")"
HY2_PAYLOAD="$(printf '%s' "$CERT_JSON" | python3 -c '
import json, sys
c = json.load(sys.stdin)
print(json.dumps({
  "tag": "hy2-nf1",
  "protocol": "hysteria2",
  "port": 19300,
  "settings": {"cert_pem": c["cert_pem"], "key_pem": c["key_pem"]}
}))
')"
HY2_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d $(printf %q "$HY2_PAYLOAD") $BASE_URL/api/nodes/$LAND_ID/inbounds")"
HY2_ID="$(printf '%s' "$HY2_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

BAD_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"items\":[{\"node_id\":$RELAY_ID,\"port\":19301,\"network\":\"tcp\"}]}' $BASE_URL/api/inbounds/$HY2_ID/relays")"
[ "$BAD_CODE" = "400" ] || fail "expected 400 for Hysteria2 relay with network=tcp, got $BAD_CODE"

HY2_RELAY="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"items\":[{\"node_id\":$RELAY_ID,\"port\":19301}]}' $BASE_URL/api/inbounds/$HY2_ID/relays")"
printf '%s' "$HY2_RELAY" | python3 -c '
import json, sys
r = json.load(sys.stdin)["relays"][0]
assert r["network"] == "udp", f"expected hy2 relay network=udp, got {r}"
' || fail "unexpected hy2 relay response: $HY2_RELAY"
echo "  Hysteria2 relay tcp->400 & default udp verified OK!"

echo "PASS"
