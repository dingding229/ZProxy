#!/usr/bin/env bash
# V9C 访问控制规则端到端联调脚本（覆盖普通协议 Shadowsocks 与 Snell 审计模式）。
# 验证：全局 block 规则拦截目标域名并记入访问记录（action=block）；log 规则放行并记入（action=log）；测试匹配接口。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
V9C_DIR="$DEVDATA/v9c"
AGENT_CTR="zproxy-v9c-agent${SLOT_SUFFIX}"
ECHO_CTR="zproxy-v9c-echo${SLOT_SUFFIX}"
MH_CTR="zproxy-v9c-mihomo${SLOT_SUFFIX}"
SB_CTR="zproxy-v9c-singbox${SLOT_SUFFIX}"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.12.12"
ZPROXY_ARCH="${ZPROXY_ARCH:-amd64}"

cleanup_v9c() {
  remote "docker rm -f $MH_CTR $SB_CTR $ECHO_CTR $AGENT_CTR >/dev/null 2>&1 || true"
}
trap cleanup_v9c EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- v9c agent logs ---" >&2
  remote "docker logs --tail 50 $AGENT_CTR 2>&1 || true" >&2
  echo "--- v9c mihomo logs ---" >&2
  remote "docker logs --tail 25 $MH_CTR 2>&1 || true" >&2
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

echo "[1/6] Cleaning slot $ZPROXY_SLOT, building snell-bundled binaries, starting master + agent + echo..."
cleanup_v9c
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $V9C_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $V9C_DIR"
ZPROXY_BUILD_TAGS="snell_bundled" "$(dirname "$0")/build.sh" e2e-v9c >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"
"$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"V9C-Node\",\"address\":\"$AGENT_CTR\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

remote "docker run -d --name $AGENT_CTR --network $DEV_NET --cap-add NET_ADMIN \
  --sysctl net.netfilter.nf_conntrack_acct=1 \
  --sysctl net.netfilter.nf_conntrack_timestamp=1 \
  --sysctl net.netfilter.nf_conntrack_tcp_timeout_time_wait=2 \
  --sysctl net.netfilter.nf_conntrack_tcp_timeout_close=2 \
  -v \"\$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-$ZPROXY_ARCH:/usr/local/bin/zproxy-agent:ro\" \
  -v \"\$(pwd)/$DEVDATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro\" \
  -v \"\$(pwd)/$DEVDATA/agent-data:/var/lib/zproxy-agent\" \
  zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

remote "docker run -d --name $ECHO_CTR --network $DEV_NET \
  --network-alias blocked.v9c.example \
  --network-alias regex-hit.v9c.example \
  --network-alias logged.v9c.example \
  --network-alias allowed.v9c.example \
  node:22-bookworm node -e 'require(\"http\").createServer((req,res)=>{res.end(\"V9C_OK\")}).listen(18080,\"0.0.0.0\")' >/dev/null"

wait_online "$NODE_ID" || fail "v9c agent did not come online"

echo "[2/6] Creating user + Snell v6 (audit) + Shadowsocks inbounds..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"v9c-user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_PSK="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"
USER_SS_KEY="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"

SNELL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"snell-v9c\",\"name\":\"V9C | Snell\",\"protocol\":\"snell\",\"port\":0,\"access_log\":true,\"settings\":{\"version\":6,\"mode\":\"default\",\"port_range_start\":35100,\"port_range_end\":35105}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
SNELL_ID="$(printf '%s' "$SNELL_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"ss-v9c\",\"name\":\"V9C | SS\",\"protocol\":\"shadowsocks\",\"port\":20001,\"access_log\":true,\"settings\":{\"method\":\"aes-128-gcm\"}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"

bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-v9c-plan" "$USER_ID" >/dev/null
SNELL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$SNELL_ID")"
SNELL_PORT="$(printf '%s' "$SNELL_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for up in d.get('user_ports') or []:
    if up.get('user_id') == $USER_ID:
        print(up['port'])
        sys.exit(0)
sys.exit(1)
")" || fail "failed to get snell user port: $SNELL_JSON"

wait_applied "$NODE_ID" 2 || fail "inbounds did not apply"

echo "[3/6] Creating global block rule (blocked.v9c.example), domain_regex block rule (regex-hit.v9c.example), and log rule (logged.v9c.example)..."
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Block test domain\",\"match_type\":\"domain_suffix\",\"pattern\":\"blocked.v9c.example\",\"action\":\"block\",\"scope_type\":\"global\",\"priority\":10,\"enabled\":true}' \
  $BASE_URL/api/access-rules >/dev/null"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Regex block test\",\"match_type\":\"domain_regex\",\"pattern\":\"(^|\\\\.)regex-hit\\\\.v9c\\\\.example$\",\"action\":\"block\",\"scope_type\":\"global\",\"priority\":15,\"enabled\":true}' \
  $BASE_URL/api/access-rules >/dev/null"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Log test domain\",\"match_type\":\"domain_suffix\",\"pattern\":\"logged.v9c.example\",\"action\":\"log\",\"scope_type\":\"global\",\"priority\":20,\"enabled\":true}' \
  $BASE_URL/api/access-rules >/dev/null"

TEST_RES="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"user_id\":$USER_ID,\"host\":\"blocked.v9c.example\",\"port\":18080}' $BASE_URL/api/access-rules/test")"
printf '%s' "$TEST_RES" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("matched") is True and d["rule"]["action"] == "block", d
' || fail "access-rules test endpoint failed: $TEST_RES"

TEST_REGEX_RES="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"user_id\":$USER_ID,\"host\":\"www.xunlei.com\",\"port\":443}' $BASE_URL/api/access-rules/test")"
printf '%s' "$TEST_REGEX_RES" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("matched") is True and d["rule"]["match_type"] == "domain_regex" and d["rule"]["action"] == "block", d
' || fail "built-in default domain_regex test failed: $TEST_REGEX_RES"

sleep 2

echo "[4/6] Starting Shadowsocks (sing-box) and Snell v6 (mihomo) clients..."
remote "cat > $V9C_DIR/singbox.json <<EOF
{
  \"log\": { \"level\": \"warn\" },
  \"inbounds\": [{ \"type\": \"mixed\", \"listen\": \"0.0.0.0\", \"listen_port\": 1080 }],
  \"outbounds\": [{
    \"type\": \"shadowsocks\",
    \"tag\": \"proxy\",
    \"server\": \"$AGENT_CTR\",
    \"server_port\": 20001,
    \"method\": \"aes-128-gcm\",
    \"password\": \"$USER_SS_KEY\"
  }]
}
EOF"

remote "cat > $V9C_DIR/mihomo.yaml <<EOF
mixed-port: 17890
allow-lan: true
bind-address: 0.0.0.0
log-level: warning
proxies:
  - name: snell-v9c
    type: snell
    server: $AGENT_CTR
    port: $SNELL_PORT
    psk: \"$USER_PSK\"
    version: 6
listeners:
  - name: socks-snell
    type: socks
    port: 10806
    listen: 0.0.0.0
    proxy: snell-v9c
EOF"

remote "docker run -d --name $SB_CTR --network $DEV_NET -v \"\$(pwd)/$V9C_DIR/singbox.json:/etc/sing-box/config.json:ro\" $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
remote "docker run -d --name $MH_CTR --network $DEV_NET -v \"\$(pwd)/$V9C_DIR/mihomo.yaml:/root/.config/mihomo/config.yaml:ro\" $MIHOMO_IMAGE -d /root/.config/mihomo >/dev/null"
sleep 3

echo "[5/6] Testing Shadowsocks and Snell v6 against allowed / logged / blocked domains..."
# Shadowsocks: allowed & logged pass, blocked fails
SS_ALLOW=""
for i in $(seq 1 10); do
  SS_ALLOW="$(remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 8 -x socks5h://$SB_CTR:1080 http://allowed.v9c.example:18080/ 2>/dev/null" || true)"
  [ "$SS_ALLOW" = "V9C_OK" ] && break
  sleep 1
done
[ "$SS_ALLOW" = "V9C_OK" ] || fail "SS allowed domain failed: $SS_ALLOW"

SS_LOG="$(remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 8 -x socks5h://$SB_CTR:1080 http://logged.v9c.example:18080/ 2>/dev/null" || true)"
[ "$SS_LOG" = "V9C_OK" ] || fail "SS logged domain failed: $SS_LOG"

if remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 5 -x socks5h://$SB_CTR:1080 http://blocked.v9c.example:18080/ >/dev/null 2>&1"; then
  fail "expected SS blocked.v9c.example to be blocked"
fi

if remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 5 -x socks5h://$SB_CTR:1080 http://regex-hit.v9c.example:18080/ >/dev/null 2>&1"; then
  fail "expected SS regex-hit.v9c.example to be blocked by domain_regex"
fi

# Snell v6 (audited): allowed & logged pass, blocked fails via NXDOMAIN
SN_ALLOW=""
for i in $(seq 1 10); do
  SN_ALLOW="$(remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 8 -x socks5h://$MH_CTR:10806 http://allowed.v9c.example:18080/ 2>/dev/null" || true)"
  [ "$SN_ALLOW" = "V9C_OK" ] && break
  sleep 1
done
[ "$SN_ALLOW" = "V9C_OK" ] || fail "Snell allowed domain failed: $SN_ALLOW"

SN_LOG="$(remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 8 -x socks5h://$MH_CTR:10806 http://logged.v9c.example:18080/ 2>/dev/null" || true)"
[ "$SN_LOG" = "V9C_OK" ] || fail "Snell logged domain failed: $SN_LOG"

if remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 5 -x socks5h://$MH_CTR:10806 http://blocked.v9c.example:18080/ >/dev/null 2>&1"; then
  fail "expected Snell blocked.v9c.example to be blocked"
fi

if remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 5 -x socks5h://$MH_CTR:10806 http://regex-hit.v9c.example:18080/ >/dev/null 2>&1"; then
  fail "expected Snell regex-hit.v9c.example to be blocked by domain_regex"
fi

echo "[6/6] Verifying access log entries contain action=block and action=log..."
ACCESS_JSON=""
ACCESS_OK=0
for _i in $(seq 1 20); do
  ACCESS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER_ID/access?group_by=none&limit=100'" || true)"
  if printf '%s' "$ACCESS_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
entries = d.get("entries") or []
has_ss_block = any(e.get("action") == "block" and "blocked.v9c.example" in (e.get("destination") or "") and e.get("inbound") == "ss-v9c" for e in entries)
has_ss_regex_block = any(e.get("action") == "block" and "regex-hit.v9c.example" in (e.get("destination") or "") and e.get("inbound") == "ss-v9c" for e in entries)
has_snell_block = any(e.get("action") == "block" and "blocked.v9c.example" in (e.get("destination") or "") and e.get("inbound") == "snell-v9c" for e in entries)
has_snell_regex_block = any(e.get("action") == "block" and "regex-hit.v9c.example" in (e.get("destination") or "") and e.get("inbound") == "snell-v9c" for e in entries)
has_log = any(e.get("action") == "log" and "logged.v9c.example" in (e.get("destination") or "") for e in entries)
assert has_ss_block and has_ss_regex_block and has_snell_block and has_snell_regex_block and has_log
print(f"Verified access log actions (total={len(entries)}, ss_block={has_ss_block}, ss_regex={has_ss_regex_block}, snell_block={has_snell_block}, snell_regex={has_snell_regex_block}, log={has_log})")
' 2>/dev/null; then
    ACCESS_OK=1
    break
  fi
  sleep 1
done
[ "$ACCESS_OK" = "1" ] || fail "access log verification failed: $ACCESS_JSON"

echo "PASS: V9C e2e passed (Shadowsocks + Snell audit block/log enforcement & access log entries)"
