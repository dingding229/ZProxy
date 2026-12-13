#!/usr/bin/env bash
# V9E ShadowTLS v3 端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 验证：
#   1. SS2022 + ShadowTLS v3 经 sing-box v1.14.8 实测连通 + 访问日志 + 流量统计
#   2. Snell v5 + ShadowTLS v3 经 mihomo v1.19.34 实测连通 + 流量统计
#   3. 错误密码 / 普通 HTTPS 探测透明转发到握手服务器（表现为正常 TLS 站点）
#   4. Surge / mihomo / sing-box 订阅输出与 URI 订阅诊断
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.14.8"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
CURL_IMAGE="curlimages/curl:8.12.1"
PY_IMAGE="python:3.12-slim"

ECHO_CTN="zproxy-v9e-echo${SLOT_SUFFIX}"
SB_CTN="zproxy-v9e-singbox${SLOT_SUFFIX}"
SB_BAD_CTN="zproxy-v9e-singbox-bad${SLOT_SUFFIX}"
MIHOMO_CTN="zproxy-v9e-mihomo${SLOT_SUFFIX}"

cleanup_clients() {
  remote "docker rm -f $ECHO_CTN $SB_CTN $SB_BAD_CTN $MIHOMO_CTN >/dev/null 2>&1 || true"
}
trap cleanup_clients EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 60 $DEV_AGENT 2>&1 || true" >&2
  echo "--- sing-box logs ---" >&2
  remote "docker logs --tail 30 $SB_CTN 2>&1 || true" >&2
  echo "--- mihomo logs ---" >&2
  remote "docker logs --tail 30 $MIHOMO_CTN 2>&1 || true" >&2
  exit 1
}

wait_applied() {
  local node_id="$1"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get("revision", 0) > 0 and d.get("applied_rev") == d.get("revision") else 1)
'; then
      return 0
    fi
    sleep 1
  done
  return 1
}

get_user_stats() {
  local uid="$1"
  local ov
  ov="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/stats/overview")"
  printf '%s' "$ov" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for u in d.get('users', []):
    if u['user_id'] == $uid:
        print(u['today_up'], u['today_down'])
        sys.exit(0)
print('0 0')
"
}

echo "[1/8] Cleaning previous env, building binaries & agent image, starting master & agent..."
cleanup_clients
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/v9e && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/v9e"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-v9e >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"
ZPROXY_TRAFFIC_INTERVAL_SEC=5 "$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

# 允许访问同 docker 网络的本地 HTTP echo 目标
remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"e2e-v9e-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
ZPROXY_TRAFFIC_INTERVAL_SEC=5 "$(dirname "$0")/up.sh" $DEV_AGENT

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; d=json.load(sys.stdin); caps=d.get("capabilities") or []; sys.exit(0 if d.get("online") and "snell.v1" in caps else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not report online with snell.v1: $NJ"
  sleep 1
done
echo "  agent online with snell.v1"

echo "[2/8] Starting local HTTP echo target on $DEV_NET..."
remote "docker run -d --name $ECHO_CTN --network $DEV_NET $PY_IMAGE python3 -c '
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b\"V9E-PROXY-OK:\" + self.path.encode()
        self.send_response(200)
        self.send_header(\"Content-Length\", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass
socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer((\"0.0.0.0\", 8080), H).serve_forever()
' >/dev/null"
sleep 1

echo "[3/8] Creating user and SS2022 + Snell ShadowTLS v3 inbounds..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"v9e-alice\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
SUB_TOKEN="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"
STLS_PASS="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["shadowtls_pass"])')"
SNELL_PSK="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"
[ -n "$STLS_PASS" ] || fail "user shadowtls_pass is empty"

SS_INB="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"v9e-ss2022\",\"name\":\"SS2022 STLS\",\"protocol\":\"ss2022\",\"port\":18443,\"access_log\":true,\"settings\":{\"method\":\"2022-blake3-aes-128-gcm\",\"udp\":true,\"shadowtls\":{\"enabled\":true,\"version\":3,\"handshake\":\"www.microsoft.com:443\",\"strict_mode\":false}}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
SS_INB_ID="$(printf '%s' "$SS_INB" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

SNELL_INB="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"v9e-snell\",\"name\":\"Snell STLS\",\"protocol\":\"snell\",\"settings\":{\"version\":5,\"obfs\":\"off\",\"ipv6\":false,\"port_range_start\":32000,\"port_range_end\":32010,\"shadowtls\":{\"enabled\":true,\"version\":3,\"handshake\":\"www.microsoft.com:443\",\"strict_mode\":false}}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
SNELL_INB_ID="$(printf '%s' "$SNELL_INB" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-v9e-plan" "$USER_ID" >/dev/null
SNELL_INB="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$SNELL_INB_ID")"
SNELL_PORT="$(printf '%s' "$SNELL_INB" | python3 -c "import json,sys
d=json.load(sys.stdin)
for up in d.get('user_ports') or []:
    if up['user_id']==$USER_ID:
        print(up['port']); sys.exit(0)
print(0)")"
[ "$SNELL_PORT" -gt 0 ] || fail "snell user port not assigned: $SNELL_INB"

wait_applied "$NODE_ID" || fail "agent did not apply v9e config"
sleep 2

echo "[4/8] Verifying Surge / mihomo / sing-box subscriptions & URI diagnostics..."
SURGE_SUB="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=surge'")"
printf '%s' "$SURGE_SUB" | grep -q "shadow-tls-password=$STLS_PASS" || fail "surge sub missing shadow-tls-password"
printf '%s' "$SURGE_SUB" | grep -q "shadow-tls-sni=www.microsoft.com" || fail "surge sub missing shadow-tls-sni"
printf '%s' "$SURGE_SUB" | grep -q "shadow-tls-version=3" || fail "surge sub missing shadow-tls-version=3"

MIHOMO_SUB="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=mihomo'")"
printf '%s' "$MIHOMO_SUB" | grep -q "plugin: shadow-tls" || fail "mihomo sub missing plugin: shadow-tls"
printf '%s' "$MIHOMO_SUB" | grep -q "mode: shadow-tls" || fail "mihomo sub missing snell obfs-opts mode: shadow-tls"

SINGBOX_SUB="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=singbox'")"
printf '%s' "$SINGBOX_SUB" | python3 -c '
import json, sys
d = json.load(sys.stdin)
obs = d.get("outbounds") or []
stls = [o for o in obs if o.get("type") == "shadowtls"]
detours = [o for o in obs if str(o.get("detour", "")).endswith("-shadowtls")]
assert len(stls) == 2 and len(detours) == 2, f"unexpected singbox outbounds: {obs}"
' || fail "singbox sub validation failed"

URI_PREVIEW="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER_ID/subscription?target=uri&preview=1'")"
printf '%s' "$URI_PREVIEW" | python3 -c '
import json, sys
d = json.load(sys.stdin)
nodes = d.get("nodes") or []
assert len(nodes) == 2, f"expected 2 preview nodes, got {nodes}"
for n in nodes:
    assert not n["included"] and n.get("reason"), f"expected excluded with reason: {n}"
' || fail "uri preview diagnostics failed"
echo "  subscriptions & diagnostics OK"

echo "[5/8] Testing SS2022 + ShadowTLS v3 via sing-box v1.14.8..."
SS_PASS="$(printf '%s' "$SINGBOX_SUB" | python3 -c '
import json, sys
for o in json.load(sys.stdin)["outbounds"]:
    if o.get("type") == "shadowsocks":
        print(o["password"]); sys.exit(0)
')"
remote "cat > $DEVDATA/v9e/singbox.json <<EOF
{
  \"log\": {\"level\": \"warn\"},
  \"inbounds\": [{\"type\": \"socks\", \"tag\": \"socks-in\", \"listen\": \"0.0.0.0\", \"listen_port\": 10801}],
  \"outbounds\": [
    {
      \"type\": \"shadowtls\",
      \"tag\": \"stls-out\",
      \"server\": \"$DEV_AGENT\",
      \"server_port\": 18443,
      \"version\": 3,
      \"password\": \"$STLS_PASS\",
      \"tls\": {\"enabled\": true, \"server_name\": \"www.microsoft.com\"}
    },
    {
      \"type\": \"shadowsocks\",
      \"tag\": \"ss-out\",
      \"method\": \"2022-blake3-aes-128-gcm\",
      \"password\": \"$SS_PASS\",
      \"detour\": \"stls-out\"
    }
  ],
  \"route\": {\"final\": \"ss-out\"}
}
EOF"
remote "docker run -d --name $SB_CTN --network $DEV_NET -v $DEVDATA/v9e/singbox.json:/etc/sing-box/config.json:ro $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2

SS_RESP="$(remote "docker run --rm --network $DEV_NET $CURL_IMAGE -fsS --max-time 15 --socks5-hostname $SB_CTN:10801 http://$ECHO_CTN:8080/ss2022-stls")"
[ "$SS_RESP" = "V9E-PROXY-OK:/ss2022-stls" ] || fail "SS2022 + ShadowTLS proxy failed: got '$SS_RESP'"
echo "  SS2022 + ShadowTLS v3 (sing-box) OK: $SS_RESP"

echo "[6/8] Testing Snell v5 + ShadowTLS v3 via mihomo v1.19.34..."
remote "cat > $DEVDATA/v9e/mihomo.yaml <<EOF
log-level: warning
allow-lan: true
listeners:
  - name: in-snell
    type: socks
    port: 10802
    listen: 0.0.0.0
    proxy: snell-stls
proxies:
  - name: snell-stls
    type: snell
    server: $DEV_AGENT
    port: $SNELL_PORT
    psk: \"$SNELL_PSK\"
    version: 5
    reuse: true
    obfs-opts:
      mode: shadow-tls
      host: www.microsoft.com
      password: \"$STLS_PASS\"
      version: 3
EOF"
remote "docker run -d --name $MIHOMO_CTN --network $DEV_NET -v $DEVDATA/v9e/mihomo.yaml:/root/.config/mihomo/config.yaml:ro $MIHOMO_IMAGE >/dev/null"
sleep 2

SNELL_RESP="$(remote "docker run --rm --network $DEV_NET $CURL_IMAGE -fsS --max-time 15 --socks5-hostname $MIHOMO_CTN:10802 http://$ECHO_CTN:8080/snell-stls")"
[ "$SNELL_RESP" = "V9E-PROXY-OK:/snell-stls" ] || fail "Snell + ShadowTLS proxy failed: got '$SNELL_RESP'"
echo "  Snell v5 + ShadowTLS v3 (mihomo) OK: $SNELL_RESP"

echo "[7/8] Testing wrong password / plain TLS fallback to handshake server..."
AGENT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $DEV_AGENT")"
FALLBACK_HDR="$(remote "docker run --rm --network $DEV_NET $CURL_IMAGE -sI --max-time 10 --resolve www.microsoft.com:18443:$AGENT_IP https://www.microsoft.com:18443 | head -n 5")"
printf '%s' "$FALLBACK_HDR" | grep -qiE "HTTP/(1\.1|2) (200|301|302)" || fail "plain TLS fallback did not behave as handshake server: $FALLBACK_HDR"

remote "sed 's/\"$STLS_PASS\"/\"wrong-shadowtls-password-999\"/' $DEVDATA/v9e/singbox.json > $DEVDATA/v9e/singbox-bad.json"
remote "docker run -d --name $SB_BAD_CTN --network $DEV_NET -v $DEVDATA/v9e/singbox-bad.json:/etc/sing-box/config.json:ro $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2
if remote "docker run --rm --network $DEV_NET $CURL_IMAGE -fsS --max-time 8 --socks5-hostname $SB_BAD_CTN:10801 http://$ECHO_CTN:8080/should-fail >/dev/null 2>&1"; then
  fail "wrong ShadowTLS password unexpectedly succeeded!"
fi
echo "  wrong password rejected & plain TLS transparently forwarded to www.microsoft.com:443"

echo "[8/8] Verifying traffic stats and access log for ShadowTLS inbounds..."
UP=0
DOWN=0
ACCESS_JSON=""
STATS_OK=0
for _i in $(seq 1 20); do
  read -r UP DOWN <<< "$(get_user_stats "$USER_ID")"
  ACCESS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER_ID/access?group_by=none&limit=50'" || true)"
  if [ "${UP:-0}" -gt 0 ] && [ "${DOWN:-0}" -gt 0 ] && printf '%s' "$ACCESS_JSON" | grep -q "$ECHO_CTN"; then
    STATS_OK=1
    break
  fi
  sleep 1
done
if [ "$STATS_OK" != "1" ]; then
  fail "expected traffic stats > 0 (up=$UP down=$DOWN) and access log containing $ECHO_CTN: $ACCESS_JSON"
fi
echo "  traffic stats (up=$UP, down=$DOWN) & access log OK"

echo "PASS: V9E ShadowTLS v3 e2e all checks passed!"
