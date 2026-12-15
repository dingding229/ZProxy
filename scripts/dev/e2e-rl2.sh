#!/usr/bin/env bash
# RL2 端口范围类入站（SS2022 chacha20 + Snell）中转入口端到端联调脚本。
# 双 Agent：$DEV_AGENT（落地）+ $DEV_AGENT2（中转）。
# 客户端镜像（版本写死）：
#   - ghcr.io/sagernet/sing-box:v1.12.12（SS2022 chacha20 TCP + UDP DNS）
#   - metacubex/mihomo:v1.19.34（Snell v6 TCP）
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.12.12"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"

SS_LAND_START=31000
SS_LAND_END=31009
SS_RELAY_START=41000

SNELL_LAND_START=32000
SNELL_LAND_END=32009
SNELL_RELAY_START=42000

RL2_DIR="$DEVDATA/rl2"
SB_CONT="zproxy-rl2-singbox${SLOT_SUFFIX}"
MH_CONT="zproxy-rl2-mihomo${SLOT_SUFFIX}"
MH_DIR_CONT="zproxy-rl2-mihomo-dir${SLOT_SUFFIX}"
DL_DIR_CONT="zproxy-rl2-dl-dir${SLOT_SUFFIX}"
TESTER_CONT="zproxy-rl2-tester${SLOT_SUFFIX}"

cleanup_rl2() {
  remote "docker rm -f $SB_CONT $MH_CONT $MH_DIR_CONT $DL_DIR_CONT $TESTER_CONT $DEV_AGENT2 >/dev/null 2>&1 || true"
}
trap cleanup_rl2 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- landing agent logs ---" >&2
  remote "docker logs --tail 40 $DEV_AGENT 2>&1 || true" >&2
  echo "--- relay agent2 logs ---" >&2
  remote "docker logs --tail 40 $DEV_AGENT2 2>&1 || true" >&2
  exit 1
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

get_node_rev() {
  local node_id="$1"
  remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("revision", 0))'
}

get_user_port() {
  local inb_id="$1" user_id="$2"
  remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$inb_id" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for up in d.get('user_ports', []):
    if up['user_id'] == $user_id:
        print(up['port'])
        sys.exit(0)
sys.exit(1)
"
}

check_http_via_socks() {
  local proxy_host="$1" proxy_port="$2"
  remote "docker run --rm --name $TESTER_CONT --network $DEV_NET curlimages/curl:8.11.1 \
    -fsS --max-time 15 --socks5-hostname ${proxy_host}:${proxy_port} https://1.1.1.1/cdn-cgi/trace | grep -q '^ip='"
}

udp_dns_via_socks() {
  local proxy_host="$1" proxy_port="$2"
  remote "docker run --rm --name $TESTER_CONT --network $DEV_NET node:22-bookworm node -e '
const net = require(\"node:net\");
const dgram = require(\"node:dgram\");
const tcp = net.connect($proxy_port, \"$proxy_host\");
const timer = setTimeout(() => { console.error(\"udp dns timeout\"); process.exit(1); }, 10000);
let step = 0;
tcp.on(\"connect\", () => tcp.write(Buffer.from([0x05, 0x01, 0x00])));
tcp.on(\"data\", (buf) => {
  if (step === 0) {
    if (buf[0] !== 5 || buf[1] !== 0) process.exit(2);
    step = 1;
    tcp.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
    return;
  }
  if (step === 1) {
    if (buf[1] !== 0) process.exit(3);
    step = 2;
    const atyp = buf[3];
    let relayPort = atyp === 1 ? buf.readUInt16BE(8) : buf.readUInt16BE(20);
    const udp = dgram.createSocket(\"udp4\");
    const dnsQ = Buffer.from([
      0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
      7,101,120,97,109,112,108,101, 3,99,111,109, 0,
      0x00,0x01, 0x00,0x01
    ]);
    const hdr = Buffer.from([0,0,0, 1, 1,1,1,1, 0,53]);
    udp.on(\"message\", (msg) => {
      const a = msg[3];
      const off = a === 1 ? 10 : (a === 4 ? 22 : 7 + msg[4]);
      const dnsResp = msg.subarray(off);
      if (dnsResp.readUInt16BE(0) === 0x1234 && (dnsResp.readUInt16BE(2) & 0x8000) !== 0 && dnsResp.readUInt16BE(6) >= 1) {
        clearTimeout(timer); udp.close(); tcp.destroy(); process.exit(0);
      }
      process.exit(5);
    });
    udp.send(Buffer.concat([hdr, dnsQ]), relayPort, \"$proxy_host\");
  }
});
tcp.on(\"error\", (e) => { console.error(e.message); process.exit(6); });
'"
}

start_singbox_ss2022() {
  local port_a="$1" key_a="$2" port_b="$3" key_b="$4"
  remote "docker rm -f $SB_CONT >/dev/null 2>&1 || true
cat > $RL2_DIR/singbox.json <<EOF
{
  \"log\": { \"level\": \"warn\" },
  \"inbounds\": [
    { \"type\": \"socks\", \"tag\": \"in-a\", \"listen\": \"0.0.0.0\", \"listen_port\": 10801 },
    { \"type\": \"socks\", \"tag\": \"in-b\", \"listen\": \"0.0.0.0\", \"listen_port\": 10802 }
  ],
  \"outbounds\": [
    {
      \"type\": \"shadowsocks\",
      \"tag\": \"out-a\",
      \"server\": \"$DEV_AGENT2\",
      \"server_port\": ${port_a},
      \"method\": \"2022-blake3-chacha20-poly1305\",
      \"password\": \"${key_a}\"
    },
    {
      \"type\": \"shadowsocks\",
      \"tag\": \"out-b\",
      \"server\": \"$DEV_AGENT2\",
      \"server_port\": ${port_b},
      \"method\": \"2022-blake3-chacha20-poly1305\",
      \"password\": \"${key_b}\"
    }
  ],
  \"route\": {
    \"rules\": [
      { \"inbound\": [\"in-a\"], \"outbound\": \"out-a\" },
      { \"inbound\": [\"in-b\"], \"outbound\": \"out-b\" }
    ]
  }
}
EOF
docker run -d --name $SB_CONT --network $DEV_NET \
  -v \"\$(pwd)/$RL2_DIR/singbox.json:/etc/sing-box/config.json:ro\" \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
  sleep 2
}

start_mihomo_snell() {
  local port_a="$1" psk_a="$2" port_b="$3" psk_b="$4"
  remote "docker rm -f $MH_CONT >/dev/null 2>&1 || true
cat > $RL2_DIR/mihomo.yaml <<EOF
log-level: warning
allow-lan: true
listeners:
  - name: in-a
    type: socks
    port: 10801
    listen: 0.0.0.0
    udp: true
    proxy: out-a
  - name: in-b
    type: socks
    port: 10802
    listen: 0.0.0.0
    udp: true
    proxy: out-b
proxies:
  - name: out-a
    type: snell
    server: $DEV_AGENT2
    port: ${port_a}
    psk: \"${psk_a}\"
    version: 6
    udp: true
  - name: out-b
    type: snell
    server: $DEV_AGENT2
    port: ${port_b}
    psk: \"${psk_b}\"
    version: 6
    udp: true
EOF
docker run -d --name $MH_CONT --network $DEV_NET \
  -v \"\$(pwd)/$RL2_DIR/mihomo.yaml:/root/.config/mihomo/config.yaml:ro\" \
  $MIHOMO_IMAGE -d /root/.config/mihomo >/dev/null"
  sleep 2
}

echo "[1/6] Cleaning slot $ZPROXY_SLOT, building snell-bundled binaries, starting master + landing + relay..."
cleanup_rl2
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $DEVDATA/cookies.txt $RL2_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $RL2_DIR"
"$(dirname "$0")/build.sh" e2e-rl2 >/dev/null
ZPROXY_TRAFFIC_INTERVAL_SEC=5 ZPROXY_ONLINE_USER_TIMEOUT_SEC=15 "$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

LAND_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"rl2-landing\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
LAND_ID="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
LAND_TOKEN="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

RELAY_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"rl2-relay\",\"address\":\"$DEV_AGENT2\"}' $BASE_URL/api/nodes")"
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

ZPROXY_TRAFFIC_INTERVAL_SEC=5 ZPROXY_ONLINE_USER_TIMEOUT_SEC=15 ZPROXY_ONLINE_IP_REPORT_SEC=2 "$(dirname "$0")/up.sh" "$DEV_AGENT" "$DEV_AGENT2"
wait_online "$LAND_ID" || fail "landing agent did not come online"
wait_online "$RELAY_ID" || fail "relay agent2 did not come online"

echo "[2/6] Creating 2 users + SS2022 chacha20 ($SS_LAND_START-$SS_LAND_END) & Snell v6 ($SNELL_LAND_START-$SNELL_LAND_END) inbounds..."
UA_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"rl2-userA\"}' $BASE_URL/api/users")"
UB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"rl2-userB\"}' $BASE_URL/api/users")"

UA_ID="$(printf '%s' "$UA_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
UA_SSKEY="$(printf '%s' "$UA_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"
UA_PSK="$(printf '%s' "$UA_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"
UA_TOKEN="$(printf '%s' "$UA_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"

UB_ID="$(printf '%s' "$UB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
UB_SSKEY="$(printf '%s' "$UB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"
UB_PSK="$(printf '%s' "$UB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"

SS_INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"ss2022-chacha\",\"protocol\":\"ss2022\",\"port\":0,\"settings\":{\"method\":\"2022-blake3-chacha20-poly1305\",\"udp\":true,\"port_range_start\":$SS_LAND_START,\"port_range_end\":$SS_LAND_END}}' \
  $BASE_URL/api/nodes/$LAND_ID/inbounds")"
SS_INB_ID="$(printf '%s' "$SS_INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

SNELL_INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"snell-v6\",\"protocol\":\"snell\",\"port\":0,\"settings\":{\"version\":6,\"mode\":\"default\",\"port_range_start\":$SNELL_LAND_START,\"port_range_end\":$SNELL_LAND_END}}' \
  $BASE_URL/api/nodes/$LAND_ID/inbounds")"
SNELL_INB_ID="$(printf '%s' "$SNELL_INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

echo "[3/6] Creating port-range relay entries on relay node ($SS_RELAY_START.. and $SNELL_RELAY_START..)..."
SS_RELAY_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"items\":[{\"node_id\":$RELAY_ID,\"port\":$SS_RELAY_START,\"network\":\"tcp_udp\"}]}' $BASE_URL/api/inbounds/$SS_INB_ID/relays")"
printf '%s' "$SS_RELAY_JSON" | python3 -c '
import json, sys
r = json.load(sys.stdin)["relays"][0]
assert r["port"] == 41000 and r["port_end"] == 41009 and r["network"] == "tcp+udp", r
' || fail "unexpected SS2022 relay response: $SS_RELAY_JSON"

SNELL_RELAY_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"items\":[{\"node_id\":$RELAY_ID,\"port\":$SNELL_RELAY_START}]}' $BASE_URL/api/inbounds/$SNELL_INB_ID/relays")"
printf '%s' "$SNELL_RELAY_JSON" | python3 -c '
import json, sys
r = json.load(sys.stdin)["relays"][0]
assert r["port"] == 42000 and r["port_end"] == 42009 and r["network"] == "tcp", r
' || fail "unexpected Snell relay response: $SNELL_RELAY_JSON"

RL2_PLAN_ID="$(bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-rl2-plan" "$UA_ID" "$UB_ID")"
wait_applied "$LAND_ID" 1 || fail "landing agent did not apply config"
wait_applied "$RELAY_ID" 1 || fail "relay agent2 did not apply config"

UA_SS_LAND="$(get_user_port "$SS_INB_ID" "$UA_ID")"
UB_SS_LAND="$(get_user_port "$SS_INB_ID" "$UB_ID")"
UA_SS_RELAY=$(( SS_RELAY_START + UA_SS_LAND - SS_LAND_START ))
UB_SS_RELAY=$(( SS_RELAY_START + UB_SS_LAND - SS_LAND_START ))

UA_SN_LAND="$(get_user_port "$SNELL_INB_ID" "$UA_ID")"
UB_SN_LAND="$(get_user_port "$SNELL_INB_ID" "$UB_ID")"
UA_SN_RELAY=$(( SNELL_RELAY_START + UA_SN_LAND - SNELL_LAND_START ))
UB_SN_RELAY=$(( SNELL_RELAY_START + UB_SN_LAND - SNELL_LAND_START ))
echo "  mapped ports: SS2022 A=$UA_SS_RELAY B=$UB_SS_RELAY | Snell A=$UA_SN_RELAY B=$UB_SN_RELAY"

echo "[4/6] Testing userA & userB connectivity through relay ports (SS2022 TCP+UDP, Snell TCP)..."
start_singbox_ss2022 "$UA_SS_RELAY" "$UA_SSKEY" "$UB_SS_RELAY" "$UB_SSKEY"
check_http_via_socks "$SB_CONT" 10801 || fail "SS2022 userA TCP via relay failed"
udp_dns_via_socks "$SB_CONT" 10801 || fail "SS2022 userA UDP DNS via relay failed"
check_http_via_socks "$SB_CONT" 10802 || fail "SS2022 userB TCP via relay failed"
udp_dns_via_socks "$SB_CONT" 10802 || fail "SS2022 userB UDP DNS via relay failed"
echo "  SS2022 chacha20 userA & userB TCP + UDP DNS via relay OK"

start_mihomo_snell "$UA_SN_RELAY" "$UA_PSK" "$UB_SN_RELAY" "$UB_PSK"
check_http_via_socks "$MH_CONT" 10801 || fail "Snell userA TCP via relay failed"
check_http_via_socks "$MH_CONT" 10802 || fail "Snell userB TCP via relay failed"
echo "  Snell v6 userA & userB TCP via relay OK"

echo "[4b/6] Verifying Snell via ZProxy relay does not count or block relay node IP under max_online_ips=1 reject..."
RELAY_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $DEV_AGENT2")"
[ -n "$RELAY_IP" ] || fail "failed to get relay agent2 IP"
remote "cat > $RL2_DIR/mihomo-direct.yaml <<EOF
log-level: warning
allow-lan: true
listeners:
  - name: in-dir
    type: socks
    port: 10803
    listen: 0.0.0.0
    proxy: out-dir
proxies:
  - name: out-dir
    type: snell
    server: $DEV_AGENT
    port: ${UA_SN_LAND}
    psk: \"${UA_PSK}\"
    version: 6
EOF
docker run -d --name $MH_DIR_CONT --network $DEV_NET \
  -v \"\$(pwd)/$RL2_DIR/mihomo-direct.yaml:/root/.config/mihomo/config.yaml:ro\" \
  $MIHOMO_IMAGE -d /root/.config/mihomo >/dev/null"
sleep 2
MH_DIR_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $MH_DIR_CONT")"
[ -n "$MH_DIR_IP" ] || fail "failed to get direct mihomo IP"

# Set userA max_online_ips=1 + reject
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"max_online_ips\":1,\"online_ip_action\":\"reject\"}' $BASE_URL/api/users/$UA_ID >/dev/null"

# Hold a direct Snell connection from MH_DIR_CONT so MH_DIR_IP occupies userA's 1-IP quota and triggers reject mode
remote "docker run -d --name $DL_DIR_CONT --network $DEV_NET curlimages/curl:8.11.1 \
  -fsS --max-time 120 --limit-rate 100k --socks5-hostname ${MH_DIR_CONT}:10803 \
  -o /dev/null 'https://speed.cloudflare.com/__down?bytes=20000000' >/dev/null"

# Also send traffic through the relay path so the landing node sees RELAY_IP
check_http_via_socks "$MH_CONT" 10801 || fail "Snell userA via relay failed before policy push"

RL_IP_OK=0
RL_IP_LIST=""
for _i in $(seq 1 20); do
  RL_IP_LIST="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$UA_ID/online-ips'" || true)"
  if printf '%s' "$RL_IP_LIST" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d.get('effective_max_online_ips') == 1
assert d.get('effective_online_ip_action') == 'reject'
ips = [x['ip'] for x in d.get('ips', [])]
assert '$MH_DIR_IP' in ips, f'direct ip missing: {ips}'
assert '$RELAY_IP' not in ips, f'relay node IP $RELAY_IP must NOT be counted as user device: {ips}'
" 2>/dev/null; then
    RL_IP_OK=1
    break
  fi
  sleep 1
done
[ "$RL_IP_OK" = "1" ] || fail "relay online-ip exclusion check failed: $RL_IP_LIST"
sleep 2

# Under reject mode with quota already full (MH_DIR_IP), relay path via $DEV_AGENT2 MUST NOT be blocked
check_http_via_socks "$MH_CONT" 10801 || fail "Snell userA via ZProxy relay ($RELAY_IP) was blocked under max_online_ips=1 reject!"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"max_online_ips\":0,\"online_ip_action\":\"alert\"}' $BASE_URL/api/users/$UA_ID >/dev/null"
remote "docker rm -f $DL_DIR_CONT $MH_DIR_CONT >/dev/null 2>&1 || true"
echo "  Snell via relay node ($RELAY_IP) excluded from device count and allowed under reject mode OK"

echo "[5/6] Adding userC (verifying auto relay port appears & works), then deleting userC (verifying port disappears)..."
REV_BEFORE="$(get_node_rev "$RELAY_ID")"
UC_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"rl2-userC\"}' $BASE_URL/api/users")"
UC_ID="$(printf '%s' "$UC_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
UC_SSKEY="$(printf '%s' "$UC_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"
UC_PSK="$(printf '%s' "$UC_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"plan_id\":$RL2_PLAN_ID}' $BASE_URL/api/users/$UC_ID/plans >/dev/null"
wait_applied "$LAND_ID" 1 || fail "landing agent did not apply after adding userC"
wait_applied "$RELAY_ID" $(( REV_BEFORE + 1 )) || fail "relay agent2 did not auto-bump/apply after adding userC"

UC_SS_LAND="$(get_user_port "$SS_INB_ID" "$UC_ID")"
UC_SS_RELAY=$(( SS_RELAY_START + UC_SS_LAND - SS_LAND_START ))
UC_SN_LAND="$(get_user_port "$SNELL_INB_ID" "$UC_ID")"
UC_SN_RELAY=$(( SNELL_RELAY_START + UC_SN_LAND - SNELL_LAND_START ))

start_singbox_ss2022 "$UC_SS_RELAY" "$UC_SSKEY" "$UA_SS_RELAY" "$UA_SSKEY"
check_http_via_socks "$SB_CONT" 10801 || fail "SS2022 userC TCP via relay failed"
udp_dns_via_socks "$SB_CONT" 10801 || fail "SS2022 userC UDP DNS via relay failed"
start_mihomo_snell "$UC_SN_RELAY" "$UC_PSK" "$UA_SN_RELAY" "$UA_PSK"
check_http_via_socks "$MH_CONT" 10801 || fail "Snell userC TCP via relay failed"
echo "  userC auto-expanded relay ports (SS=$UC_SS_RELAY, Snell=$UC_SN_RELAY) connected OK"

REV_BEFORE_DEL="$(get_node_rev "$RELAY_ID")"
remote "curl -fsS -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' $BASE_URL/api/users/$UC_ID >/dev/null"
wait_applied "$RELAY_ID" $(( REV_BEFORE_DEL + 1 )) || fail "relay agent2 did not auto-bump/apply after deleting userC"

# Verify userC's relay port is no longer listening on $DEV_AGENT2
if remote "docker run --rm --name $TESTER_CONT --network $DEV_NET node:22-bookworm node -e '
const net = require(\"node:net\");
const s = net.connect($UC_SS_RELAY, \"$DEV_AGENT2\");
s.setTimeout(3000);
s.on(\"connect\", () => { s.destroy(); process.exit(0); });
s.on(\"error\", () => process.exit(1));
s.on(\"timeout\", () => { s.destroy(); process.exit(1); });
'"; then
  fail "expected userC relay port $UC_SS_RELAY to stop listening after deletion"
fi
echo "  userC relay port $UC_SS_RELAY closed cleanly after deletion"

echo "[6/6] Verifying subscription output contains mapped relay ports ($UA_SS_RELAY, $UA_SN_RELAY)..."
CLASH_SUB="$(remote "curl -fsS '$BASE_URL/sub/$UA_TOKEN?target=clash'")"
printf '%s' "$CLASH_SUB" | grep -q "port: $UA_SS_RELAY" || fail "clash sub missing SS2022 relay port $UA_SS_RELAY"
printf '%s' "$CLASH_SUB" | grep -q "port: $UA_SN_RELAY" || fail "clash sub missing Snell relay port $UA_SN_RELAY"

SB_SUB="$(remote "curl -fsS '$BASE_URL/sub/$UA_TOKEN?target=singbox'")"
printf '%s' "$SB_SUB" | grep -q "\"server_port\": $UA_SS_RELAY" || fail "sing-box sub missing SS2022 relay port $UA_SS_RELAY"
printf '%s' "$SB_SUB" | grep -q "\"server_port\": $UA_SN_RELAY" || fail "sing-box sub missing Snell relay port $UA_SN_RELAY"

SURGE_SUB="$(remote "curl -fsS '$BASE_URL/sub/$UA_TOKEN?target=surge'")"
printf '%s' "$SURGE_SUB" | grep -q "$DEV_AGENT2, $UA_SN_RELAY" || fail "surge sub missing Snell relay port $UA_SN_RELAY"

URI_SUB="$(remote "curl -fsS '$BASE_URL/sub/$UA_TOKEN?target=uri'" | python3 -c 'import base64,sys; print(base64.b64decode(sys.stdin.read().strip()).decode())')"
printf '%s' "$URI_SUB" | grep -q "@$DEV_AGENT2:$UA_SS_RELAY" || fail "uri sub missing SS2022 relay port $UA_SS_RELAY"
echo "  subscriptions (clash, sing-box, surge, uri) verified OK!"

echo "PASS"
