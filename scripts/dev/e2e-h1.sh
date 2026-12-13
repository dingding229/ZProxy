#!/usr/bin/env bash
# H1 Hysteria2 端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 客户端镜像（版本写死）：
#   - tobyxdd/hysteria:v2.14.0
#   - ghcr.io/sagernet/sing-box:v1.12.12
#   - metacubex/mihomo:v1.19.10
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
HYSTERIA_IMAGE="tobyxdd/hysteria:v2.14.0"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.12.12"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.10"
SNI_HOST="hy2.local.test"
HY2_PORT=18106
HOP_START=28100
HOP_END=28109
OBFS_PASS="h1-salamander-psk-2026"

cleanup_clients() {
  remote "docker rm -f zproxy-h1-hy2-a${SLOT_SUFFIX} zproxy-h1-hy2-b${SLOT_SUFFIX} zproxy-h1-singbox${SLOT_SUFFIX} zproxy-h1-mihomo${SLOT_SUFFIX} zproxy-h1-tester${SLOT_SUFFIX} >/dev/null 2>&1 || true"
}
trap cleanup_clients EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 50 $DEV_AGENT 2>&1 || true" >&2
  echo "--- hy2-a logs ---" >&2
  remote "docker logs --tail 30 zproxy-h1-hy2-a${SLOT_SUFFIX} 2>&1 || true" >&2
  echo "--- sing-box logs ---" >&2
  remote "docker logs --tail 30 zproxy-h1-singbox${SLOT_SUFFIX} 2>&1 || true" >&2
  echo "--- mihomo logs ---" >&2
  remote "docker logs --tail 30 zproxy-h1-mihomo${SLOT_SUFFIX} 2>&1 || true" >&2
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

udp_dns_via_socks() {
  local proxy_host="$1"
  local proxy_port="$2"
  remote "docker run --rm --name zproxy-h1-tester${SLOT_SUFFIX} --network $DEV_NET node:22-bookworm node -e '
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
    let relayPort;
    if (atyp === 1) relayPort = buf.readUInt16BE(8);
    else if (atyp === 4) relayPort = buf.readUInt16BE(20);
    else process.exit(4);
    const udp = dgram.createSocket(\"udp4\");
    const dnsQ = Buffer.from([
      0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
      7,101,120,97,109,112,108,101, 3,99,111,109, 0,
      0x00,0x01, 0x00,0x01
    ]);
    const hdr = Buffer.from([0,0,0, 1, 1,1,1,1, 0,53]);
    const pkt = Buffer.concat([hdr, dnsQ]);
    udp.on(\"message\", (msg) => {
      const a = msg[3];
      const off = a === 1 ? 10 : (a === 4 ? 22 : 7 + msg[4]);
      const dnsResp = msg.subarray(off);
      const id = dnsResp.readUInt16BE(0);
      const flags = dnsResp.readUInt16BE(2);
      const ancount = dnsResp.readUInt16BE(6);
      if (id === 0x1234 && (flags & 0x8000) !== 0 && ancount >= 1) {
        clearTimeout(timer);
        udp.close();
        tcp.destroy();
        process.exit(0);
      }
      process.exit(5);
    });
    udp.send(pkt, relayPort, \"$proxy_host\");
  }
});
tcp.on(\"error\", (e) => { console.error(e.message); process.exit(6); });
'"
}

write_hy2_client_cfg() {
  local fname="$1" server_spec="$2" auth="$3" obfs_pw="$4"
  local obfs_block=""
  if [ -n "$obfs_pw" ]; then
    obfs_block="obfs:
  type: salamander
  salamander:
    password: \"${obfs_pw}\""
  fi
  remote "mkdir -p $DEVDATA/h1 && cat > $DEVDATA/h1/${fname} <<EOF
server: ${server_spec}
auth: \"${auth}\"
${obfs_block}
tls:
  sni: ${SNI_HOST}
  insecure: true
socks5:
  listen: 0.0.0.0:10801
EOF"
}

write_singbox_cfg() {
  local pa="$1" pb="$2" obfs_pw="$3" hop_spec="$4"
  local obfs_json=""
  if [ -n "$obfs_pw" ]; then
    obfs_json="\"obfs\": { \"type\": \"salamander\", \"password\": \"${obfs_pw}\" },"
  fi
  local port_json="\"server_port\": ${HY2_PORT},"
  if [ -n "$hop_spec" ]; then
    port_json="\"server_ports\": [\"${hop_spec}\"], \"hop_interval\": \"10s\","
  fi
  remote "mkdir -p $DEVDATA/h1 && cat > $DEVDATA/h1/singbox.json <<EOF
{
  \"log\": { \"level\": \"warn\" },
  \"inbounds\": [
    { \"type\": \"socks\", \"tag\": \"in-a\", \"listen\": \"0.0.0.0\", \"listen_port\": 10801 },
    { \"type\": \"socks\", \"tag\": \"in-b\", \"listen\": \"0.0.0.0\", \"listen_port\": 10802 }
  ],
  \"outbounds\": [
    {
      \"type\": \"hysteria2\",
      \"tag\": \"out-a\",
      \"server\": \"$DEV_AGENT\",
      ${port_json}
      \"password\": \"${pa}\",
      ${obfs_json}
      \"tls\": {
        \"enabled\": true,
        \"server_name\": \"${SNI_HOST}\",
        \"insecure\": true
      }
    },
    {
      \"type\": \"hysteria2\",
      \"tag\": \"out-b\",
      \"server\": \"$DEV_AGENT\",
      ${port_json}
      \"password\": \"${pb}\",
      ${obfs_json}
      \"tls\": {
        \"enabled\": true,
        \"server_name\": \"${SNI_HOST}\",
        \"insecure\": true
      }
    }
  ],
  \"route\": {
    \"rules\": [
      { \"inbound\": \"in-a\", \"outbound\": \"out-a\" },
      { \"inbound\": \"in-b\", \"outbound\": \"out-b\" }
    ]
  }
}
EOF"
}

write_mihomo_cfg() {
  local pa="$1" pb="$2" obfs_pw="$3" hop_spec="$4"
  local obfs_yaml=""
  if [ -n "$obfs_pw" ]; then
    obfs_yaml="    obfs: salamander
    obfs-password: \"${obfs_pw}\""
  fi
  local ports_yaml=""
  if [ -n "$hop_spec" ]; then
    ports_yaml="    ports: ${hop_spec}
    hop-interval: 10"
  fi
  remote "mkdir -p $DEVDATA/h1 && cat > $DEVDATA/h1/mihomo.yaml <<EOF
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
    type: hysteria2
    server: $DEV_AGENT
    port: ${HY2_PORT}
${ports_yaml}
    password: \"${pa}\"
${obfs_yaml}
    sni: ${SNI_HOST}
    skip-cert-verify: true
    udp: true
  - name: out-b
    type: hysteria2
    server: $DEV_AGENT
    port: ${HY2_PORT}
${ports_yaml}
    password: \"${pb}\"
${obfs_yaml}
    sni: ${SNI_HOST}
    skip-cert-verify: true
    udp: true
EOF"
}

run_two_user_suite() {
  local cname="$1"
  local host_a="$2" port_a="$3"
  local host_b="$4" port_b="$5"
  echo "  [$cname] verifying TCP 5MB (2 users) + traffic ratio 1.0-1.05..."

  read -r _ A_DOWN0 <<<"$(get_user_stats "$A_ID")"
  read -r _ B_DOWN0 <<<"$(get_user_stats "$B_ID")"

  remote "docker run --rm --name zproxy-h1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 60 --socks5-hostname ${host_a}:${port_a} -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
    || fail "$cname: user A 5MB TCP download failed"
  remote "docker run --rm --name zproxy-h1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 60 --socks5-hostname ${host_b}:${port_b} -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
    || fail "$cname: user B 5MB TCP download failed"

  local a_delta=0 b_delta=0
  for i in $(seq 1 45); do
    read -r _ A_DOWN1 <<<"$(get_user_stats "$A_ID")"
    read -r _ B_DOWN1 <<<"$(get_user_stats "$B_ID")"
    a_delta=$((A_DOWN1 - A_DOWN0))
    b_delta=$((B_DOWN1 - B_DOWN0))
    if [ "$a_delta" -ge 5000000 ] && [ "$b_delta" -ge 5000000 ]; then
      break
    fi
    sleep 1
  done
  echo "  [$cname] TCP 5MB deltas: userA=$a_delta userB=$b_delta"
  [ "$a_delta" -ge 5000000 ] && [ "$a_delta" -le 5250000 ] || fail "$cname: userA delta $a_delta out of [5000000, 5250000]"
  [ "$b_delta" -ge 5000000 ] && [ "$b_delta" -le 5250000 ] || fail "$cname: userB delta $b_delta out of [5000000, 5250000]"

  echo "  [$cname] verifying UDP DNS query + UDP stats..."
  read -r A_UP_U0 A_DOWN_U0 <<<"$(get_user_stats "$A_ID")"
  udp_dns_via_socks "$host_a" "$port_a" || fail "$cname: user A UDP DNS failed"
  udp_dns_via_socks "$host_b" "$port_b" || fail "$cname: user B UDP DNS failed"

  local udp_ok=0
  for i in $(seq 1 45); do
    read -r A_UP_U1 A_DOWN_U1 <<<"$(get_user_stats "$A_ID")"
    if [ "$A_UP_U1" -gt "$A_UP_U0" ] && [ "$A_DOWN_U1" -gt "$A_DOWN_U0" ]; then
      udp_ok=1
      break
    fi
    sleep 1
  done
  [ "$udp_ok" = "1" ] || fail "$cname: UDP DNS traffic did not appear in user A stats"
  echo "  [$cname] UDP DNS ok (userA up+$((A_UP_U1 - A_UP_U0))B down+$((A_DOWN_U1 - A_DOWN_U0))B)"
}

echo "[1/8] Cleaning previous env, building agent image + binaries, starting master & agent..."
cleanup_clients
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/h1 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/h1"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-h1 >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"
"$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-h1-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
"$(dirname "$0")/up.sh" $DEV_AGENT

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/8] Creating users A & B, self-signed cert, and hysteria2 inbound :${HY2_PORT} (Salamander OFF)..."
USER_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"hy2-user-a\"}' $BASE_URL/api/users")"
USER_B="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"hy2-user-b\"}' $BASE_URL/api/users")"

A_ID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
A_PASS="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"
B_ID="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
B_PASS="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"

SS_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"server_name\":\"$SNI_HOST\"}' $BASE_URL/api/inbounds/anytls-selfsigned")"
CREATE_PAYLOAD="$(printf '%s' "$SS_JSON" | python3 -c "
import json, sys
ss = json.load(sys.stdin)
print(json.dumps({
  'tag': 'hy2-main',
  'protocol': 'hysteria2',
  'listen': '::',
  'port': $HY2_PORT,
  'settings': {
    'cert_pem': ss['cert_pem'],
    'key_pem': ss['key_pem'],
    'up_mbps': 200,
    'down_mbps': 200,
    'ignore_client_bandwidth': True,
    'udp': True
  },
  'enabled': True
}))
")"

INB_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d $(printf %q "$CREATE_PAYLOAD") $BASE_URL/api/nodes/$NODE_ID/inbounds")"
printf '%s' "$INB_RESP" | grep -q "PRIVATE KEY" && fail "create hysteria2 response leaked private key"
INB_ID="$(printf '%s' "$INB_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-h1-plan" "$A_ID" "$B_ID" >/dev/null
wait_applied "$NODE_ID" || fail "hysteria2 inbound not applied"

echo "[3/8] Running official hysteria client ($HYSTERIA_IMAGE, Salamander OFF)..."
write_hy2_client_cfg "hy2-a.yaml" "$DEV_AGENT:${HY2_PORT}" "$A_PASS" ""
write_hy2_client_cfg "hy2-b.yaml" "$DEV_AGENT:${HY2_PORT}" "$B_PASS" ""
remote "docker run -d --name zproxy-h1-hy2-a${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/h1/hy2-a.yaml:/etc/hysteria/config.yaml:ro \
  $HYSTERIA_IMAGE client -c /etc/hysteria/config.yaml >/dev/null"
remote "docker run -d --name zproxy-h1-hy2-b${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/h1/hy2-b.yaml:/etc/hysteria/config.yaml:ro \
  $HYSTERIA_IMAGE client -c /etc/hysteria/config.yaml >/dev/null"
sleep 2
run_two_user_suite "hysteria-v2.14.0 (no-obfs)" "zproxy-h1-hy2-a${SLOT_SUFFIX}" 10801 "zproxy-h1-hy2-b${SLOT_SUFFIX}" 10801
remote "docker rm -f zproxy-h1-hy2-a${SLOT_SUFFIX} zproxy-h1-hy2-b${SLOT_SUFFIX} >/dev/null 2>&1 || true"

echo "[4/8] Running sing-box ($SINGBOX_IMAGE, Salamander OFF)..."
write_singbox_cfg "$A_PASS" "$B_PASS" "" ""
remote "docker run -d --name zproxy-h1-singbox${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/h1/singbox.json:/etc/sing-box/config.json:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2
run_two_user_suite "sing-box-v1.12.12 (no-obfs)" "zproxy-h1-singbox${SLOT_SUFFIX}" 10801 "zproxy-h1-singbox${SLOT_SUFFIX}" 10802
remote "docker rm -f zproxy-h1-singbox${SLOT_SUFFIX} >/dev/null 2>&1 || true"

echo "[5/8] Running mihomo ($MIHOMO_IMAGE, Salamander OFF)..."
write_mihomo_cfg "$A_PASS" "$B_PASS" "" ""
remote "docker run -d --name zproxy-h1-mihomo${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/h1/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
sleep 2
run_two_user_suite "mihomo-v1.19.10 (no-obfs)" "zproxy-h1-mihomo${SLOT_SUFFIX}" 10801 "zproxy-h1-mihomo${SLOT_SUFFIX}" 10802
remote "docker rm -f zproxy-h1-mihomo${SLOT_SUFFIX} >/dev/null 2>&1 || true"

echo "[6/8] Enabling Salamander obfs + Port Hopping (${HOP_START}-${HOP_END} -> :${HY2_PORT}) & verifying nft rules..."
UPD_PAYLOAD="$(printf '%s' "$SS_JSON" | python3 -c "
import json, sys
ss = json.load(sys.stdin)
print(json.dumps({
  'settings': {
    'cert_pem': ss['cert_pem'],
    'obfs_password': '$OBFS_PASS',
    'up_mbps': 200,
    'down_mbps': 200,
    'ignore_client_bandwidth': True,
    'udp': True,
    'port_hop_start': $HOP_START,
    'port_hop_end': $HOP_END
  }
}))
")"
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d $(printf %q "$UPD_PAYLOAD") $BASE_URL/api/inbounds/$INB_ID >/dev/null"
wait_applied "$NODE_ID" || fail "hysteria2 obfs+hop update not applied"

NFT_OUT="$(remote "docker exec $DEV_AGENT nft list table inet zproxy")"
echo "--- nft list table inet zproxy ---"
echo "$NFT_OUT"
printf '%s' "$NFT_OUT" | grep -q "udp dport ${HOP_START}-${HOP_END} redirect to :${HY2_PORT}" \
  || fail "expected nft port-hopping redirect rule not found"

# 6a. 官方 hysteria 客户端：仅配置跳跃端口范围（不含 18106），验证端口跳跃 + Salamander
write_hy2_client_cfg "hy2-a-hop.yaml" "$DEV_AGENT:${HOP_START}-${HOP_END}" "$A_PASS" "$OBFS_PASS"
remote "docker run -d --name zproxy-h1-hy2-a${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/h1/hy2-a-hop.yaml:/etc/hysteria/config.yaml:ro \
  $HYSTERIA_IMAGE client -c /etc/hysteria/config.yaml >/dev/null"
sleep 2
remote "docker run --rm --name zproxy-h1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 30 --socks5-hostname zproxy-h1-hy2-a${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100000'" \
  || fail "hysteria official client (Salamander + port hopping ${HOP_START}-${HOP_END}) failed"
udp_dns_via_socks "zproxy-h1-hy2-a${SLOT_SUFFIX}" 10801 || fail "hysteria official client (Salamander + hop) UDP DNS failed"
echo "  [hysteria-v2.14.0] Salamander + port hopping (${HOP_START}-${HOP_END}) OK"
remote "docker rm -f zproxy-h1-hy2-a${SLOT_SUFFIX} >/dev/null 2>&1 || true"

# 6b. sing-box：Salamander + 端口跳跃（sing-box 用 start:end 语法）
write_singbox_cfg "$A_PASS" "$B_PASS" "$OBFS_PASS" "${HOP_START}:${HOP_END}"
remote "docker run -d --name zproxy-h1-singbox${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/h1/singbox.json:/etc/sing-box/config.json:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2
remote "docker run --rm --name zproxy-h1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 30 --socks5-hostname zproxy-h1-singbox${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100000'" \
  || fail "sing-box (Salamander + port hopping) failed"
echo "  [sing-box-v1.12.12] Salamander + port hopping OK"
remote "docker rm -f zproxy-h1-singbox${SLOT_SUFFIX} >/dev/null 2>&1 || true"

# 6c. mihomo：Salamander + 端口跳跃（保留供步骤 7 重置凭据/停用用户测试）
write_mihomo_cfg "$A_PASS" "$B_PASS" "$OBFS_PASS" "${HOP_START}-${HOP_END}"
remote "docker run -d --name zproxy-h1-mihomo${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/h1/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
sleep 2
remote "docker run --rm --name zproxy-h1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 30 --socks5-hostname zproxy-h1-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100000'" \
  || fail "mihomo (Salamander + port hopping) failed"
echo "  [mihomo-v1.19.10] Salamander + port hopping OK"

echo "[7/8] Resetting user A credentials (old fails, B ok, new ok) & disabling user A..."
RESET_A="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{}' $BASE_URL/api/users/$A_ID/reset-credentials")"
NEW_A_PASS="$(printf '%s' "$RESET_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"
[ "$NEW_A_PASS" != "$A_PASS" ] || fail "reset-credentials did not change uuid"
wait_applied "$NODE_ID" || fail "reset-credentials config not applied"

if remote "docker run --rm --name zproxy-h1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 10 --socks5-hostname zproxy-h1-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "old user A password should fail after reset-credentials"
fi
remote "docker run --rm --name zproxy-h1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-h1-mihomo${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user B should remain unaffected after user A reset-credentials"

remote "docker rm -f zproxy-h1-mihomo${SLOT_SUFFIX} >/dev/null 2>&1 || true"
write_mihomo_cfg "$NEW_A_PASS" "$B_PASS" "$OBFS_PASS" "${HOP_START}-${HOP_END}"
remote "docker run -d --name zproxy-h1-mihomo${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/h1/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
sleep 2
remote "docker run --rm --name zproxy-h1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-h1-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user A with new password failed"

remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"enabled\":false}' $BASE_URL/api/users/$A_ID >/dev/null"
wait_applied "$NODE_ID" || fail "disable user A config not applied"

if remote "docker run --rm --name zproxy-h1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 10 --socks5-hostname zproxy-h1-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "disabled user A should fail"
fi
remote "docker run --rm --name zproxy-h1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-h1-mihomo${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user B should still succeed after user A disabled"

echo "[8/8] Deleting hysteria2 inbound & verifying nft port-hopping rule is cleaned..."
remote "curl -fsS -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' $BASE_URL/api/inbounds/$INB_ID >/dev/null"
wait_applied "$NODE_ID" || fail "delete inbound not applied"

NFT_AFTER="$(remote "docker exec $DEV_AGENT nft list table inet zproxy")"
echo "--- nft list table inet zproxy (after delete) ---"
echo "$NFT_AFTER"
if printf '%s' "$NFT_AFTER" | grep -q "redirect to :${HY2_PORT}"; then
  fail "nft redirect rule was not cleaned after deleting inbound"
fi

cleanup_clients
echo "PASS"
