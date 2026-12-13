#!/usr/bin/env bash
# A1 端到端联调脚本：AnyTLS + REALITY 与 SS2022 chacha20-poly1305 每用户独占端口。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.12.12"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.10"
DEST_HOST="www.microsoft.com"
DEST_ADDR="www.microsoft.com:443"
SHORT_ID="a1b2c3d4"

cleanup_clients() {
  remote "docker rm -f zproxy-a1-singbox${SLOT_SUFFIX} zproxy-a1-mihomo${SLOT_SUFFIX} zproxy-a1-tester${SLOT_SUFFIX} >/dev/null 2>&1 || true"
}
trap cleanup_clients EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 50 $DEV_AGENT 2>&1 || true" >&2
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

get_total_down() {
  local ov
  ov="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/stats/overview")"
  printf '%s' "$ov" | python3 -c 'import json,sys; print(json.load(sys.stdin)["today"]["down"])'
}

udp_dns_via_socks() {
  local proxy_host="$1"
  local proxy_port="$2"
  remote "docker run --rm --name zproxy-a1-tester${SLOT_SUFFIX} --network $DEV_NET node:22-bookworm node -e '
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

run_go_anytls_reality() {
  local mode="$1" pass="$2" sid="$3"
  remote "docker run --rm --name zproxy-a1-tester${SLOT_SUFFIX} --network $DEV_NET \
    -v $REMOTE_DIR:/src -v zproxy-gomod:/go/pkg/mod -v zproxy-gobuild:/root/.cache/go-build \
    -w /src $GO_IMAGE \
    go run ./scripts/dev/a1-anytls-reality-client \
      -server $DEV_AGENT:18106 -sni $DEST_HOST -pbk $PUB_KEY -sid $sid -password $pass -mode $mode"
}

write_singbox_chacha() {
  local pa="$1" ka="$2" pb="$3" kb="$4"
  remote "mkdir -p $DEVDATA/a1 && cat > $DEVDATA/a1/singbox.json <<EOF
{
  \"log\": { \"level\": \"warn\" },
  \"inbounds\": [
    { \"type\": \"socks\", \"tag\": \"in-a\", \"listen\": \"0.0.0.0\", \"listen_port\": 10801 },
    { \"type\": \"socks\", \"tag\": \"in-b\", \"listen\": \"0.0.0.0\", \"listen_port\": 10802 }
  ],
  \"outbounds\": [
    { \"type\": \"shadowsocks\", \"tag\": \"out-a\", \"server\": \"$DEV_AGENT\", \"server_port\": ${pa}, \"method\": \"2022-blake3-chacha20-poly1305\", \"password\": \"${ka}\" },
    { \"type\": \"shadowsocks\", \"tag\": \"out-b\", \"server\": \"$DEV_AGENT\", \"server_port\": ${pb}, \"method\": \"2022-blake3-chacha20-poly1305\", \"password\": \"${kb}\" }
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

write_mihomo_chacha() {
  local pa="$1" ka="$2" pb="$3" kb="$4"
  remote "mkdir -p $DEVDATA/a1 && cat > $DEVDATA/a1/mihomo.yaml <<EOF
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
    type: ss
    server: $DEV_AGENT
    port: ${pa}
    cipher: 2022-blake3-chacha20-poly1305
    password: \"${ka}\"
    udp: true
  - name: out-b
    type: ss
    server: $DEV_AGENT
    port: ${pb}
    cipher: 2022-blake3-chacha20-poly1305
    password: \"${kb}\"
    udp: true
EOF"
}

run_chacha_client_suite() {
  local cname="$1" host="$2"
  echo "  [$cname] verifying SS2022 chacha20 TCP 5MB (2 users) + traffic ratio 1.0-1.05..."
  read -r _ A_DOWN0 <<<"$(get_user_stats "$A_ID")"
  read -r _ B_DOWN0 <<<"$(get_user_stats "$B_ID")"

  remote "docker run --rm --name zproxy-a1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 60 --socks5-hostname $host:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
    || fail "$cname: user A 5MB TCP download failed"
  remote "docker run --rm --name zproxy-a1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 60 --socks5-hostname $host:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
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

  echo "  [$cname] verifying SS2022 chacha20 UDP DNS + stats..."
  read -r A_UP_U0 A_DOWN_U0 <<<"$(get_user_stats "$A_ID")"
  udp_dns_via_socks "$host" 10801 || fail "$cname: user A UDP DNS failed"
  udp_dns_via_socks "$host" 10802 || fail "$cname: user B UDP DNS failed"

  local udp_ok=0
  for i in $(seq 1 45); do
    read -r A_UP_U1 A_DOWN_U1 <<<"$(get_user_stats "$A_ID")"
    if [ "$A_UP_U1" -gt "$A_UP_U0" ] && [ "$A_DOWN_U1" -gt "$A_DOWN_U0" ]; then
      udp_ok=1
      break
    fi
    sleep 1
  done
  [ "$udp_ok" = "1" ] || fail "$cname: UDP DNS traffic did not appear in stats"
  echo "  [$cname] UDP DNS ok (userA up+$((A_UP_U1 - A_UP_U0))B down+$((A_DOWN_U1 - A_DOWN_U0))B)"
}

echo "[1/7] Cleaning previous env, building, starting master & agent..."
cleanup_clients
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/a1 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/a1"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-a1 >/dev/null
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
  -d '{\"name\":\"e2e-a1-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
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

echo "[2/7] Creating users A & B, AnyTLS+REALITY inbound :18106..."
USER_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"a1-user-a\"}' $BASE_URL/api/users")"
USER_B="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"a1-user-b\"}' $BASE_URL/api/users")"

A_ID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
A_ANYPASS="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["anytls_pass"])')"
A_SSKEY="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"
B_ID="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
B_ANYPASS="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["anytls_pass"])')"
B_SSKEY="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"

KP_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/inbounds/reality-keypair")"
PRIV_KEY="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["private_key"])')"
PUB_KEY="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"anytls-real\",\"protocol\":\"anytls\",\"listen\":\"::\",\"port\":18106,\"settings\":{\"security\":\"reality\",\"reality\":{\"dest\":\"$DEST_ADDR\",\"server_names\":[\"$DEST_HOST\"],\"private_key\":\"$PRIV_KEY\",\"short_ids\":[\"$SHORT_ID\"]}},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"
A1_PLAN_ID="$(bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-a1-plan" "$A_ID" "$B_ID")"
wait_applied "$NODE_ID" || fail "anytls+reality inbound not applied"

echo "[3/7] Verifying AnyTLS+REALITY fallback cert, wrong short_id rejection, TCP 5MB & UoT UDP DNS..."
AGENT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $DEV_AGENT")"
TOTAL_BEFORE_FB="$(get_total_down)"

verify_reality_fallback_cert "zproxy-a1-tester${SLOT_SUFFIX}" "$DEST_HOST" 18106 "$AGENT_IP" "subject:.*microsoft" \
  || fail "fallback cert check to $DEST_HOST failed"
echo "  AnyTLS+REALITY fallback cert matched $DEST_HOST"

if run_go_anytls_reality "udp" "$A_ANYPASS" "deadbeef" 2>/dev/null; then
  fail "wrong short_id should have been rejected"
fi
TOTAL_AFTER_FB="$(get_total_down)"
[ "$TOTAL_AFTER_FB" = "$TOTAL_BEFORE_FB" ] || fail "fallback generated traffic: before=$TOTAL_BEFORE_FB after=$TOTAL_AFTER_FB"
echo "  wrong short_id rejected and zero fallback traffic recorded"

read -r _ A_D0 <<<"$(get_user_stats "$A_ID")"
read -r _ B_D0 <<<"$(get_user_stats "$B_ID")"
run_go_anytls_reality "tcp" "$A_ANYPASS" "$SHORT_ID" || fail "AnyTLS+REALITY user A TCP 5MB failed"
run_go_anytls_reality "tcp" "$B_ANYPASS" "$SHORT_ID" || fail "AnyTLS+REALITY user B TCP 5MB failed"
a_delta=0; b_delta=0
for i in $(seq 1 45); do
  read -r _ A_D1 <<<"$(get_user_stats "$A_ID")"
  read -r _ B_D1 <<<"$(get_user_stats "$B_ID")"
  a_delta=$((A_D1 - A_D0))
  b_delta=$((B_D1 - B_D0))
  if [ "$a_delta" -ge 5000000 ] && [ "$b_delta" -ge 5000000 ]; then break; fi
  sleep 1
done
echo "  [anytls+reality] TCP 5MB deltas: userA=$a_delta userB=$b_delta"
[ "$a_delta" -ge 5000000 ] && [ "$a_delta" -le 5250000 ] || fail "anytls+reality userA delta $a_delta out of range"
[ "$b_delta" -ge 5000000 ] && [ "$b_delta" -le 5250000 ] || fail "anytls+reality userB delta $b_delta out of range"

read -r A_U0 A_UD0 <<<"$(get_user_stats "$A_ID")"
run_go_anytls_reality "udp" "$A_ANYPASS" "$SHORT_ID" || fail "AnyTLS+REALITY user A UoT UDP DNS failed"
udp_ok=0
for i in $(seq 1 45); do
  read -r A_U1 A_UD1 <<<"$(get_user_stats "$A_ID")"
  if [ "$A_U1" -gt "$A_U0" ] && [ "$A_UD1" -gt "$A_UD0" ]; then udp_ok=1; break; fi
  sleep 1
done
[ "$udp_ok" = "1" ] || fail "AnyTLS+REALITY UoT UDP traffic did not appear in stats"
echo "  [anytls+reality] UoT UDP DNS ok (userA up+$((A_U1 - A_U0))B down+$((A_UD1 - A_UD0))B)"

echo "[4/7] Creating SS2022 chacha20-poly1305 inbound (port=0, range 18107-18108) & verifying 409 port_range_exhausted..."
CHACHA_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"ss-chacha\",\"protocol\":\"ss2022\",\"listen\":\"::\",\"port\":0,\"settings\":{\"method\":\"2022-blake3-chacha20-poly1305\",\"udp\":true,\"port_range_start\":18107,\"port_range_end\":18108},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
CHACHA_ID="$(printf '%s' "$CHACHA_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
ALL_SN_IDS="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/sub-nodes" | python3 -c 'import json,sys; print(json.dumps([x["id"] for x in json.load(sys.stdin).get("sub_nodes", [])]))')"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"sub_node_ids\":$ALL_SN_IDS}' $BASE_URL/api/plans/$A1_PLAN_ID >/dev/null"
CHACHA_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$CHACHA_ID")"
A_PORT="$(printf '%s' "$CHACHA_RESP" | python3 -c "import json,sys; print([x['port'] for x in json.load(sys.stdin)['user_ports'] if x['user_id']==$A_ID][0])")"
B_PORT="$(printf '%s' "$CHACHA_RESP" | python3 -c "import json,sys; print([x['port'] for x in json.load(sys.stdin)['user_ports'] if x['user_id']==$B_ID][0])")"
echo "  allocated user_ports: userA=$A_PORT userB=$B_PORT"
wait_applied "$NODE_ID" || fail "ss2022 chacha20 inbound not applied"

# 范围已满（2/2），新建第 3 个用户并绑定套餐必须返回 409 port_range_exhausted
USER_C_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"a1-user-c\"}' $BASE_URL/api/users" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
EXH_CODE="$(remote "curl -s -o $DEVDATA/a1/exh.json -w '%{http_code}' -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"plan_id\":$A1_PLAN_ID}' $BASE_URL/api/users/$USER_C_ID/plans")"
[ "$EXH_CODE" = "409" ] || fail "expected 409 port_range_exhausted, got $EXH_CODE"
remote "grep -q port_range_exhausted $DEVDATA/a1/exh.json" || fail "expected port_range_exhausted code"
echo "  range exhaustion returned 409 port_range_exhausted"

echo "[5/7] Running sing-box ($SINGBOX_IMAGE) & mihomo ($MIHOMO_IMAGE) suites against SS2022 chacha20..."
write_singbox_chacha "$A_PORT" "$A_SSKEY" "$B_PORT" "$B_SSKEY"
remote "docker run -d --name zproxy-a1-singbox${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/a1/singbox.json:/etc/sing-box/config.json:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2
run_chacha_client_suite "sing-box" "zproxy-a1-singbox${SLOT_SUFFIX}"
remote "docker rm -f zproxy-a1-singbox${SLOT_SUFFIX} >/dev/null 2>&1 || true"

write_mihomo_chacha "$A_PORT" "$A_SSKEY" "$B_PORT" "$B_SSKEY"
remote "docker run -d --name zproxy-a1-mihomo${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/a1/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
sleep 2
run_chacha_client_suite "mihomo" "zproxy-a1-mihomo${SLOT_SUFFIX}"

echo "[6/7] Verifying reset-credentials (port stable, new key works) & disable user A (port stops listening)..."
RESET_A="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/users/$A_ID/reset-credentials")"
NEW_A_SSKEY="$(printf '%s' "$RESET_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"
[ "$NEW_A_SSKEY" != "$A_SSKEY" ] || fail "reset-credentials did not change ss_key"
wait_applied "$NODE_ID" || fail "reset-credentials not applied"

INB_AFTER_RESET="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$CHACHA_ID")"
A_PORT_AFTER="$(printf '%s' "$INB_AFTER_RESET" | python3 -c "import json,sys; print([x['port'] for x in json.load(sys.stdin)['user_ports'] if x['user_id']==$A_ID][0])")"
[ "$A_PORT_AFTER" = "$A_PORT" ] || fail "user A port changed after reset-credentials: $A_PORT -> $A_PORT_AFTER"

if remote "docker run --rm --name zproxy-a1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 10 --socks5-hostname zproxy-a1-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "old user A key should fail after reset-credentials"
fi
remote "docker run --rm --name zproxy-a1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-a1-mihomo${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user B should remain unaffected"

remote "docker rm -f zproxy-a1-mihomo${SLOT_SUFFIX} >/dev/null 2>&1 || true"
write_mihomo_chacha "$A_PORT" "$NEW_A_SSKEY" "$B_PORT" "$B_SSKEY"
remote "docker run -d --name zproxy-a1-mihomo${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/a1/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
sleep 2
remote "docker run --rm --name zproxy-a1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-a1-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user A with new key failed"

# 停用用户 A：端口停止监听（TCP 直连被拒），用户 B 仍可用
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"enabled\":false}' $BASE_URL/api/users/$A_ID >/dev/null"
wait_applied "$NODE_ID" || fail "disable user A not applied"

if remote "docker run --rm --name zproxy-a1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  bash -c 'exec 3<>/dev/tcp/$DEV_AGENT/$A_PORT' 2>/dev/null"; then
  fail "disabled user A port $A_PORT is still listening"
fi
echo "  verified disabled user A port $A_PORT stopped listening"

remote "docker run --rm --name zproxy-a1-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-a1-mihomo${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user B should still work after disabling user A"

echo "[7/7] Cleaning up client containers..."
cleanup_clients
echo "PASS"
