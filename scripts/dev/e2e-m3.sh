#!/usr/bin/env bash
# M3 SS2022 端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 使用官方 sing-box 与 mihomo Docker 镜像在 zproxy-dev 网络内直连 $DEV_AGENT。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.11.4"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.2"

cleanup_clients() {
  remote "docker rm -f zproxy-m3-singbox${SLOT_SUFFIX} zproxy-m3-mihomo${SLOT_SUFFIX} zproxy-m3-tester${SLOT_SUFFIX} >/dev/null 2>&1 || true"
}
trap cleanup_clients EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 50 $DEV_AGENT 2>&1 || true" >&2
  echo "--- sing-box logs ---" >&2
  remote "docker logs --tail 30 zproxy-m3-singbox${SLOT_SUFFIX} 2>&1 || true" >&2
  echo "--- mihomo logs ---" >&2
  remote "docker logs --tail 30 zproxy-m3-mihomo${SLOT_SUFFIX} 2>&1 || true" >&2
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

derive_key_16() {
  python3 -c "import base64,sys; print(base64.b64encode(base64.b64decode(sys.argv[1])[:16]).decode())" "$1"
}

# 经指定 SOCKS5 代理（在 zproxy-dev 网络内）做一次 UDP ASSOCIATE DNS 查询 (1.1.1.1:53 A example.com)
udp_dns_via_socks() {
  local proxy_host="$1"
  local proxy_port="$2"
  remote "docker run --rm --name zproxy-m3-tester${SLOT_SUFFIX} --network $DEV_NET node:22-bookworm node -e '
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
    // DNS query: ID=0x1234, RD=1, Q=example.com A IN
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

write_singbox_cfg() {
  local ka128="$1" kb128="$2" ka256="$3" kb256="$4"
  remote "mkdir -p $DEVDATA/m3 && cat > $DEVDATA/m3/singbox.json <<EOF
{
  \"log\": { \"level\": \"warn\" },
  \"inbounds\": [
    { \"type\": \"socks\", \"tag\": \"in-128-a\", \"listen\": \"0.0.0.0\", \"listen_port\": 10801 },
    { \"type\": \"socks\", \"tag\": \"in-128-b\", \"listen\": \"0.0.0.0\", \"listen_port\": 10802 },
    { \"type\": \"socks\", \"tag\": \"in-256-a\", \"listen\": \"0.0.0.0\", \"listen_port\": 10803 },
    { \"type\": \"socks\", \"tag\": \"in-256-b\", \"listen\": \"0.0.0.0\", \"listen_port\": 10804 }
  ],
  \"outbounds\": [
    { \"type\": \"shadowsocks\", \"tag\": \"ss-128-a\", \"server\": \"$DEV_AGENT\", \"server_port\": 18101, \"method\": \"2022-blake3-aes-128-gcm\", \"password\": \"${SRV_KEY_128}:${ka128}\" },
    { \"type\": \"shadowsocks\", \"tag\": \"ss-128-b\", \"server\": \"$DEV_AGENT\", \"server_port\": 18101, \"method\": \"2022-blake3-aes-128-gcm\", \"password\": \"${SRV_KEY_128}:${kb128}\" },
    { \"type\": \"shadowsocks\", \"tag\": \"ss-256-a\", \"server\": \"$DEV_AGENT\", \"server_port\": 18102, \"method\": \"2022-blake3-aes-256-gcm\", \"password\": \"${SRV_KEY_256}:${ka256}\" },
    { \"type\": \"shadowsocks\", \"tag\": \"ss-256-b\", \"server\": \"$DEV_AGENT\", \"server_port\": 18102, \"method\": \"2022-blake3-aes-256-gcm\", \"password\": \"${SRV_KEY_256}:${kb256}\" }
  ],
  \"route\": {
    \"rules\": [
      { \"inbound\": \"in-128-a\", \"outbound\": \"ss-128-a\" },
      { \"inbound\": \"in-128-b\", \"outbound\": \"ss-128-b\" },
      { \"inbound\": \"in-256-a\", \"outbound\": \"ss-256-a\" },
      { \"inbound\": \"in-256-b\", \"outbound\": \"ss-256-b\" }
    ]
  }
}
EOF"
}

write_mihomo_cfg() {
  local ka128="$1" kb128="$2" ka256="$3" kb256="$4"
  remote "mkdir -p $DEVDATA/m3 && cat > $DEVDATA/m3/mihomo.yaml <<EOF
log-level: warning
allow-lan: true
listeners:
  - name: in-128-a
    type: socks
    port: 10801
    listen: 0.0.0.0
    udp: true
    proxy: ss-128-a
  - name: in-128-b
    type: socks
    port: 10802
    listen: 0.0.0.0
    udp: true
    proxy: ss-128-b
  - name: in-256-a
    type: socks
    port: 10803
    listen: 0.0.0.0
    udp: true
    proxy: ss-256-a
  - name: in-256-b
    type: socks
    port: 10804
    listen: 0.0.0.0
    udp: true
    proxy: ss-256-b
proxies:
  - name: ss-128-a
    type: ss
    server: $DEV_AGENT
    port: 18101
    cipher: 2022-blake3-aes-128-gcm
    password: \"${SRV_KEY_128}:${ka128}\"
    udp: true
  - name: ss-128-b
    type: ss
    server: $DEV_AGENT
    port: 18101
    cipher: 2022-blake3-aes-128-gcm
    password: \"${SRV_KEY_128}:${kb128}\"
    udp: true
  - name: ss-256-a
    type: ss
    server: $DEV_AGENT
    port: 18102
    cipher: 2022-blake3-aes-256-gcm
    password: \"${SRV_KEY_256}:${ka256}\"
    udp: true
  - name: ss-256-b
    type: ss
    server: $DEV_AGENT
    port: 18102
    cipher: 2022-blake3-aes-256-gcm
    password: \"${SRV_KEY_256}:${kb256}\"
    udp: true
EOF"
}

run_client_suite() {
  local cname="$1"
  local host="$2"
  echo "  [$cname] verifying TCP (aes-128 & aes-256, 2 users) + 5MB traffic ratio..."

  read -r A_UP0 A_DOWN0 <<<"$(get_user_stats "$A_ID")"
  read -r B_UP0 B_DOWN0 <<<"$(get_user_stats "$B_ID")"

  # User A via aes-128 (5,000,000 bytes) + small check via aes-256
  remote "docker run --rm --name zproxy-m3-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 60 --socks5-hostname $host:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
    || fail "$cname: user A aes-128 5MB download failed"
  remote "docker run --rm --name zproxy-m3-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 30 --socks5-hostname $host:10803 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=1000'" \
    || fail "$cname: user A aes-256 check failed"

  # User B via aes-256 (5,000,000 bytes) + small check via aes-128
  remote "docker run --rm --name zproxy-m3-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 60 --socks5-hostname $host:10804 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
    || fail "$cname: user B aes-256 5MB download failed"
  remote "docker run --rm --name zproxy-m3-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 30 --socks5-hostname $host:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=1000'" \
    || fail "$cname: user B aes-128 check failed"

  # 等待一个流量周期并检查比值 1.0 - 1.05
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

  echo "  [$cname] verifying UDP DNS query (aes-128 & aes-256) + UDP traffic stats..."
  read -r A_UP_U0 A_DOWN_U0 <<<"$(get_user_stats "$A_ID")"
  udp_dns_via_socks "$host" 10801 || fail "$cname: user A aes-128 UDP DNS failed"
  udp_dns_via_socks "$host" 10803 || fail "$cname: user A aes-256 UDP DNS failed"
  udp_dns_via_socks "$host" 10802 || fail "$cname: user B aes-128 UDP DNS failed"
  udp_dns_via_socks "$host" 10804 || fail "$cname: user B aes-256 UDP DNS failed"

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

echo "[1/7] Cleaning previous env, building, starting master & agent..."
cleanup_clients
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/m3 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/m3"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-m3 >/dev/null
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
  -d '{\"name\":\"e2e-m3-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: debug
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

echo "[2/7] Creating users A & B and SS2022 inbounds (aes-128 :18101, aes-256 :18102)..."
USER_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"ss-user-a\"}' $BASE_URL/api/users")"
USER_B="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"ss-user-b\"}' $BASE_URL/api/users")"

A_ID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
A_KEY_256="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"
A_KEY_128="$(derive_key_16 "$A_KEY_256")"

B_ID="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
B_KEY_256="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"
B_KEY_128="$(derive_key_16 "$B_KEY_256")"

INB_128="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"ss-128\",\"protocol\":\"ss2022\",\"listen\":\"::\",\"port\":18101,\"settings\":{\"method\":\"2022-blake3-aes-128-gcm\",\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
SRV_KEY_128="$(printf '%s' "$INB_128" | python3 -c 'import json,sys; print(json.load(sys.stdin)["settings"]["server_key"])')"

INB_256="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"ss-256\",\"protocol\":\"ss2022\",\"listen\":\"::\",\"port\":18102,\"settings\":{\"method\":\"2022-blake3-aes-256-gcm\",\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
SRV_KEY_256="$(printf '%s' "$INB_256" | python3 -c 'import json,sys; print(json.load(sys.stdin)["settings"]["server_key"])')"

bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-m3-plan" "$A_ID" "$B_ID" >/dev/null
wait_applied "$NODE_ID" || fail "SS2022 inbounds not applied"

echo "[3/7] Running sing-box ($SINGBOX_IMAGE) suite..."
write_singbox_cfg "$A_KEY_128" "$B_KEY_128" "$A_KEY_256" "$B_KEY_256"
remote "docker run -d --name zproxy-m3-singbox${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m3/singbox.json:/etc/sing-box/config.json:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2
run_client_suite "sing-box" "zproxy-m3-singbox${SLOT_SUFFIX}"

echo "[4/7] Running mihomo ($MIHOMO_IMAGE) suite..."
remote "docker rm -f zproxy-m3-singbox${SLOT_SUFFIX} >/dev/null 2>&1 || true"
write_mihomo_cfg "$A_KEY_128" "$B_KEY_128" "$A_KEY_256" "$B_KEY_256"
remote "docker run -d --name zproxy-m3-mihomo${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m3/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
sleep 2
run_client_suite "mihomo" "zproxy-m3-mihomo${SLOT_SUFFIX}"

echo "[5/7] Resetting user A credentials: old key must fail, B unaffected, new key must succeed..."
RESET_A="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{}' $BASE_URL/api/users/$A_ID/reset-credentials")"
NEW_A_256="$(printf '%s' "$RESET_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"
NEW_A_128="$(derive_key_16 "$NEW_A_256")"
[ "$NEW_A_256" != "$A_KEY_256" ] || fail "reset-credentials did not change ss_key"
wait_applied "$NODE_ID" || fail "reset-credentials config not applied"

if remote "docker run --rm --name zproxy-m3-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 10 --socks5-hostname zproxy-m3-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "old user A key should fail after reset-credentials"
fi
remote "docker run --rm --name zproxy-m3-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m3-mihomo${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user B should remain unaffected after user A reset-credentials"

# 用新密钥重启 mihomo，验证 user A 可用
remote "docker rm -f zproxy-m3-mihomo${SLOT_SUFFIX} >/dev/null 2>&1 || true"
write_mihomo_cfg "$NEW_A_128" "$B_KEY_128" "$NEW_A_256" "$B_KEY_256"
remote "docker run -d --name zproxy-m3-mihomo${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m3/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
sleep 2
remote "docker run --rm --name zproxy-m3-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m3-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user A with new key failed on aes-128"
remote "docker run --rm --name zproxy-m3-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m3-mihomo${SLOT_SUFFIX}:10803 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user A with new key failed on aes-256"

echo "[6/7] Disabling user A: A must fail while B continues to work..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"enabled\":false}' $BASE_URL/api/users/$A_ID >/dev/null"
wait_applied "$NODE_ID" || fail "disable user A config not applied"

if remote "docker run --rm --name zproxy-m3-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 10 --socks5-hostname zproxy-m3-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "disabled user A should fail"
fi
remote "docker run --rm --name zproxy-m3-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m3-mihomo${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user B should still succeed after user A disabled"

echo "[7/7] Cleaning up client containers..."
cleanup_clients
echo "PASS"
