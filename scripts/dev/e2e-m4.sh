#!/usr/bin/env bash
# M4 VLESS + Reality 端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 使用官方 sing-box、mihomo、Xray Docker 镜像在 zproxy-dev 网络内直连 $DEV_AGENT。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.11.4"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.2"
XRAY_IMAGE="ghcr.io/xtls/xray-core:25.1.30"
DEST_HOST="www.microsoft.com"
DEST_ADDR="www.microsoft.com:443"
SHORT_ID="a1b2c3d4"

cleanup_clients() {
  remote "docker rm -f zproxy-m4-singbox${SLOT_SUFFIX} zproxy-m4-mihomo${SLOT_SUFFIX} zproxy-m4-xray${SLOT_SUFFIX} zproxy-m4-bad-sid${SLOT_SUFFIX} zproxy-m4-tester${SLOT_SUFFIX} >/dev/null 2>&1 || true"
}
trap cleanup_clients EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 50 $DEV_AGENT 2>&1 || true" >&2
  echo "--- sing-box logs ---" >&2
  remote "docker logs --tail 30 zproxy-m4-singbox${SLOT_SUFFIX} 2>&1 || true" >&2
  echo "--- mihomo logs ---" >&2
  remote "docker logs --tail 30 zproxy-m4-mihomo${SLOT_SUFFIX} 2>&1 || true" >&2
  echo "--- xray logs ---" >&2
  remote "docker logs --tail 30 zproxy-m4-xray${SLOT_SUFFIX} 2>&1 || true" >&2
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
  remote "docker run --rm --name zproxy-m4-tester${SLOT_SUFFIX} --network $DEV_NET node:22-bookworm node -e '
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

write_singbox_cfg() {
  local ua="$1" ub="$2" sid="$3" file="$4" pkt_enc="${5:-}"
  remote "mkdir -p $DEVDATA/m4 && cat > $DEVDATA/m4/$file <<EOF
{
  \"log\": { \"level\": \"warn\" },
  \"inbounds\": [
    { \"type\": \"socks\", \"tag\": \"in-a\", \"listen\": \"0.0.0.0\", \"listen_port\": 10801 },
    { \"type\": \"socks\", \"tag\": \"in-b\", \"listen\": \"0.0.0.0\", \"listen_port\": 10802 }
  ],
  \"outbounds\": [
    {
      \"type\": \"vless\",
      \"tag\": \"out-a\",
      \"server\": \"$DEV_AGENT\",
      \"server_port\": 18103,
      \"uuid\": \"${ua}\",
      \"packet_encoding\": \"${pkt_enc}\",
      \"tls\": {
        \"enabled\": true,
        \"server_name\": \"${DEST_HOST}\",
        \"utls\": { \"enabled\": true, \"fingerprint\": \"chrome\" },
        \"reality\": { \"enabled\": true, \"public_key\": \"${PUB_KEY}\", \"short_id\": \"${sid}\" }
      }
    },
    {
      \"type\": \"vless\",
      \"tag\": \"out-b\",
      \"server\": \"$DEV_AGENT\",
      \"server_port\": 18103,
      \"uuid\": \"${ub}\",
      \"packet_encoding\": \"${pkt_enc}\",
      \"tls\": {
        \"enabled\": true,
        \"server_name\": \"${DEST_HOST}\",
        \"utls\": { \"enabled\": true, \"fingerprint\": \"chrome\" },
        \"reality\": { \"enabled\": true, \"public_key\": \"${PUB_KEY}\", \"short_id\": \"${sid}\" }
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
  local ua="$1" ub="$2"
  remote "mkdir -p $DEVDATA/m4 && cat > $DEVDATA/m4/mihomo.yaml <<EOF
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
    type: vless
    server: $DEV_AGENT
    port: 18103
    uuid: \"${ua}\"
    network: tcp
    tls: true
    udp: true
    servername: ${DEST_HOST}
    client-fingerprint: chrome
    reality-opts:
      public-key: \"${PUB_KEY}\"
      short-id: \"${SHORT_ID}\"
  - name: out-b
    type: vless
    server: $DEV_AGENT
    port: 18103
    uuid: \"${ub}\"
    network: tcp
    tls: true
    udp: true
    servername: ${DEST_HOST}
    client-fingerprint: chrome
    reality-opts:
      public-key: \"${PUB_KEY}\"
      short-id: \"${SHORT_ID}\"
EOF"
}

write_xray_cfg() {
  local ua="$1" ub="$2" xudp_mux="${3:-0}" file="${4:-xray.json}"
  local mux_json='{"enabled": false}'
  if [ "$xudp_mux" = "1" ]; then
    mux_json='{"enabled": true, "concurrency": -1, "xudpConcurrency": 8, "xudpProxyUDP443": "allow"}'
  fi
  remote "mkdir -p $DEVDATA/m4 && cat > $DEVDATA/m4/$file <<EOF
{
  \"log\": { \"loglevel\": \"warning\" },
  \"inbounds\": [
    { \"tag\": \"in-a\", \"listen\": \"0.0.0.0\", \"port\": 10801, \"protocol\": \"socks\", \"settings\": { \"udp\": true } },
    { \"tag\": \"in-b\", \"listen\": \"0.0.0.0\", \"port\": 10802, \"protocol\": \"socks\", \"settings\": { \"udp\": true } }
  ],
  \"outbounds\": [
    {
      \"tag\": \"out-a\",
      \"protocol\": \"vless\",
      \"settings\": {
        \"vnext\": [{ \"address\": \"$DEV_AGENT\", \"port\": 18103, \"users\": [{ \"id\": \"${ua}\", \"encryption\": \"none\" }] }]
      },
      \"mux\": ${mux_json},
      \"streamSettings\": {
        \"network\": \"raw\",
        \"security\": \"reality\",
        \"realitySettings\": { \"fingerprint\": \"chrome\", \"serverName\": \"${DEST_HOST}\", \"publicKey\": \"${PUB_KEY}\", \"shortId\": \"${SHORT_ID}\" }
      }
    },
    {
      \"tag\": \"out-b\",
      \"protocol\": \"vless\",
      \"settings\": {
        \"vnext\": [{ \"address\": \"$DEV_AGENT\", \"port\": 18103, \"users\": [{ \"id\": \"${ub}\", \"encryption\": \"none\" }] }]
      },
      \"mux\": ${mux_json},
      \"streamSettings\": {
        \"network\": \"raw\",
        \"security\": \"reality\",
        \"realitySettings\": { \"fingerprint\": \"chrome\", \"serverName\": \"${DEST_HOST}\", \"publicKey\": \"${PUB_KEY}\", \"shortId\": \"${SHORT_ID}\" }
      }
    }
  ],
  \"routing\": {
    \"rules\": [
      { \"type\": \"field\", \"inboundTag\": [\"in-a\"], \"outboundTag\": \"out-a\" },
      { \"type\": \"field\", \"inboundTag\": [\"in-b\"], \"outboundTag\": \"out-b\" }
    ]
  }
}
EOF"
}

run_client_suite() {
  local cname="$1"
  local host="$2"
  local check_udp="${3:-1}"
  echo "  [$cname] verifying TCP 5MB (2 users) + traffic ratio 1.0-1.05..."

  read -r _ A_DOWN0 <<<"$(get_user_stats "$A_ID")"
  read -r _ B_DOWN0 <<<"$(get_user_stats "$B_ID")"

  remote "docker run --rm --name zproxy-m4-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 60 --socks5-hostname $host:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
    || fail "$cname: user A 5MB TCP download failed"
  remote "docker run --rm --name zproxy-m4-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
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

  if [ "$check_udp" = "1" ]; then
    echo "  [$cname] verifying UDP DNS query + UDP stats..."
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
    [ "$udp_ok" = "1" ] || fail "$cname: UDP DNS traffic did not appear in user A stats"
    echo "  [$cname] UDP DNS ok (userA up+$((A_UP_U1 - A_UP_U0))B down+$((A_DOWN_U1 - A_DOWN_U0))B)"
  else
    echo "  [$cname] skipping plain UDP cmd=2 (mihomo v1.19.2 forces XUDP cmd=3 or packetaddr for VLESS UDP)"
  fi
}

echo "[1/8] Cleaning previous env, building, starting master & agent..."
cleanup_clients
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/m4 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/m4"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-m4 >/dev/null
ZPROXY_INIT_ADMIN_PASSWORD="$ADMIN_PASS" "$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-m4-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: debug
EOF"
ZPROXY_INIT_ADMIN_PASSWORD="$ADMIN_PASS" "$(dirname "$0")/up.sh" $DEV_AGENT

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/8] Creating users A & B, generating Reality keypair, creating vless_reality inbound :18103..."
USER_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"vr-user-a\"}' $BASE_URL/api/users")"
USER_B="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"vr-user-b\"}' $BASE_URL/api/users")"

A_ID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
A_UUID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"
B_ID="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
B_UUID="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"

KP_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/inbounds/reality-keypair")"
PRIV_KEY="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["private_key"])')"
PUB_KEY="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"vr-main\",\"protocol\":\"vless\",\"listen\":\"::\",\"port\":18103,\"settings\":{\"flow\":\"\",\"decryption\":\"none\",\"udp\":true,\"transport\":{\"type\":\"tcp\"},\"security\":{\"type\":\"reality\",\"reality\":{\"dest\":\"$DEST_ADDR\",\"server_names\":[\"$DEST_HOST\"],\"private_key\":\"$PRIV_KEY\",\"short_ids\":[\"$SHORT_ID\"]}}},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"

wait_applied "$NODE_ID" || fail "vless_reality inbound not applied"

echo "[3/8] Verifying Reality fallback cert ($DEST_HOST), wrong short_id rejection, and zero fallback traffic..."
AGENT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $DEV_AGENT")"
TOTAL_BEFORE_FB="$(get_total_down)"

FB_OUT="$(remote "docker run --rm --name zproxy-m4-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -v -sS --max-time 15 --resolve $DEST_HOST:18103:$AGENT_IP -o /dev/null https://$DEST_HOST:18103/ 2>&1")" \
  || fail "fallback curl to $DEST_HOST failed"
printf '%s' "$FB_OUT" | grep -qi "subject:.*microsoft" || fail "fallback certificate subject did not match $DEST_HOST: $FB_OUT"
echo "  fallback cert matched $DEST_HOST"

# 错误 short_id 客户端必须连接失败
write_singbox_cfg "$A_UUID" "$B_UUID" "deadbeef" "singbox-bad-sid.json"
remote "docker run -d --name zproxy-m4-bad-sid${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m4/singbox-bad-sid.json:/etc/sing-box/config.json:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2
if remote "docker run --rm --name zproxy-m4-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 10 --socks5-hostname zproxy-m4-bad-sid${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "wrong short_id should have failed"
fi
remote "docker rm -f zproxy-m4-bad-sid${SLOT_SUFFIX} >/dev/null 2>&1 || true"
TOTAL_AFTER_FB="$(get_total_down)"
[ "$TOTAL_AFTER_FB" = "$TOTAL_BEFORE_FB" ] || fail "fallback generated traffic: before=$TOTAL_BEFORE_FB after=$TOTAL_AFTER_FB"
echo "  wrong short_id rejected and zero fallback traffic recorded"

echo "[4/8] Running sing-box ($SINGBOX_IMAGE) suite (plain + XUDP)..."
write_singbox_cfg "$A_UUID" "$B_UUID" "$SHORT_ID" "singbox.json" ""
remote "docker run -d --name zproxy-m4-singbox${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m4/singbox.json:/etc/sing-box/config.json:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2
run_client_suite "sing-box" "zproxy-m4-singbox${SLOT_SUFFIX}" 1
remote "docker rm -f zproxy-m4-singbox${SLOT_SUFFIX} >/dev/null 2>&1 || true"

echo "  [sing-box-xudp] verifying packet_encoding=xudp UDP DNS + stats..."
write_singbox_cfg "$A_UUID" "$B_UUID" "$SHORT_ID" "singbox-xudp.json" "xudp"
remote "docker run -d --name zproxy-m4-singbox${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m4/singbox-xudp.json:/etc/sing-box/config.json:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2
read -r SB_X_UP0 SB_X_DOWN0 <<<"$(get_user_stats "$A_ID")"
udp_dns_via_socks "zproxy-m4-singbox${SLOT_SUFFIX}" 10801 || fail "sing-box-xudp: user A UDP DNS failed"
udp_dns_via_socks "zproxy-m4-singbox${SLOT_SUFFIX}" 10802 || fail "sing-box-xudp: user B UDP DNS failed"
sb_xudp_ok=0
for i in $(seq 1 45); do
  read -r SB_X_UP1 SB_X_DOWN1 <<<"$(get_user_stats "$A_ID")"
  if [ "$SB_X_UP1" -gt "$SB_X_UP0" ] && [ "$SB_X_DOWN1" -gt "$SB_X_DOWN0" ]; then
    sb_xudp_ok=1
    break
  fi
  sleep 1
done
[ "$sb_xudp_ok" = "1" ] || fail "sing-box-xudp: UDP DNS traffic did not appear in stats"
echo "  [sing-box-xudp] UDP DNS ok (userA up+$((SB_X_UP1 - SB_X_UP0))B down+$((SB_X_DOWN1 - SB_X_DOWN0))B)"
remote "docker rm -f zproxy-m4-singbox${SLOT_SUFFIX} >/dev/null 2>&1 || true"

echo "[5/8] Running mihomo ($MIHOMO_IMAGE) suite (default config with XUDP)..."
write_mihomo_cfg "$A_UUID" "$B_UUID"
remote "docker run -d --name zproxy-m4-mihomo${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m4/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
sleep 2
run_client_suite "mihomo" "zproxy-m4-mihomo${SLOT_SUFFIX}" 1
remote "docker rm -f zproxy-m4-mihomo${SLOT_SUFFIX} >/dev/null 2>&1 || true"

echo "[6/8] Running Xray ($XRAY_IMAGE) suite (plain + XUDP)..."
write_xray_cfg "$A_UUID" "$B_UUID" 0 "xray.json"
remote "docker run -d --name zproxy-m4-xray${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m4/xray.json:/etc/xray/config.json:ro \
  $XRAY_IMAGE run -c /etc/xray/config.json >/dev/null"
sleep 2
run_client_suite "xray" "zproxy-m4-xray${SLOT_SUFFIX}" 1
remote "docker rm -f zproxy-m4-xray${SLOT_SUFFIX} >/dev/null 2>&1 || true"

echo "  [xray-xudp] verifying xudpConcurrency=8 UDP DNS + stats..."
write_xray_cfg "$A_UUID" "$B_UUID" 1 "xray-xudp.json"
remote "docker run -d --name zproxy-m4-xray${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m4/xray-xudp.json:/etc/xray/config.json:ro \
  $XRAY_IMAGE run -c /etc/xray/config.json >/dev/null"
sleep 2
read -r XR_X_UP0 XR_X_DOWN0 <<<"$(get_user_stats "$A_ID")"
udp_dns_via_socks "zproxy-m4-xray${SLOT_SUFFIX}" 10801 || fail "xray-xudp: user A UDP DNS failed"
udp_dns_via_socks "zproxy-m4-xray${SLOT_SUFFIX}" 10802 || fail "xray-xudp: user B UDP DNS failed"
xr_xudp_ok=0
for i in $(seq 1 45); do
  read -r XR_X_UP1 XR_X_DOWN1 <<<"$(get_user_stats "$A_ID")"
  if [ "$XR_X_UP1" -gt "$XR_X_UP0" ] && [ "$XR_X_DOWN1" -gt "$XR_X_DOWN0" ]; then
    xr_xudp_ok=1
    break
  fi
  sleep 1
done
[ "$xr_xudp_ok" = "1" ] || fail "xray-xudp: UDP DNS traffic did not appear in stats"
echo "  [xray-xudp] UDP DNS ok (userA up+$((XR_X_UP1 - XR_X_UP0))B down+$((XR_X_DOWN1 - XR_X_DOWN0))B)"
remote "docker rm -f zproxy-m4-xray${SLOT_SUFFIX} >/dev/null 2>&1 || true"

# 重新启动普通 xray 供第 7 步测试 reset-credentials / disable
remote "docker run -d --name zproxy-m4-xray${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m4/xray.json:/etc/xray/config.json:ro \
  $XRAY_IMAGE run -c /etc/xray/config.json >/dev/null"
sleep 2

echo "[7/8] Resetting user A credentials (old UUID fails, B unaffected, new UUID succeeds) & disabling user A..."
RESET_A="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{}' $BASE_URL/api/users/$A_ID/reset-credentials")"
NEW_A_UUID="$(printf '%s' "$RESET_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"
[ "$NEW_A_UUID" != "$A_UUID" ] || fail "reset-credentials did not change uuid"
wait_applied "$NODE_ID" || fail "reset-credentials config not applied"

if remote "docker run --rm --name zproxy-m4-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 10 --socks5-hostname zproxy-m4-xray${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "old user A UUID should fail after reset-credentials"
fi
remote "docker run --rm --name zproxy-m4-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m4-xray${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user B should remain unaffected after user A reset-credentials"

remote "docker rm -f zproxy-m4-xray${SLOT_SUFFIX} >/dev/null 2>&1 || true"
write_xray_cfg "$NEW_A_UUID" "$B_UUID"
remote "docker run -d --name zproxy-m4-xray${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m4/xray.json:/etc/xray/config.json:ro \
  $XRAY_IMAGE run -c /etc/xray/config.json >/dev/null"
sleep 2
remote "docker run --rm --name zproxy-m4-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m4-xray${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user A with new UUID failed"

remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"enabled\":false}' $BASE_URL/api/users/$A_ID >/dev/null"
wait_applied "$NODE_ID" || fail "disable user A config not applied"

if remote "docker run --rm --name zproxy-m4-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 10 --socks5-hostname zproxy-m4-xray${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "disabled user A should fail"
fi
remote "docker run --rm --name zproxy-m4-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m4-xray${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user B should still succeed after user A disabled"

echo "[8/8] Cleaning up client containers..."
cleanup_clients
echo "PASS"
