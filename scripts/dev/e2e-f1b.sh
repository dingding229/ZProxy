#!/usr/bin/env bash
# F1b 中转入口端到端联调脚本（双 Agent：$DEV_AGENT 落地 + $DEV_AGENT2 中转）。
# 客户端镜像（版本写死）：
#   - ghcr.io/sagernet/sing-box:v1.12.12
#   - tobyxdd/hysteria:v2.14.0
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.12.12"
HYSTERIA_IMAGE="tobyxdd/hysteria:v2.14.0"

VLESS_PORT=18101
VLESS_NEW_PORT=18103
HY2_PORT=18102
SNI_HY2="hy2-relay.local.test"
REALITY_SNI="www.microsoft.com"

cleanup_f1b() {
  remote "docker rm -f zproxy-f1b-singbox${SLOT_SUFFIX} zproxy-f1b-hy2${SLOT_SUFFIX} zproxy-f1b-tester${SLOT_SUFFIX} $DEV_AGENT2 >/dev/null 2>&1 || true"
}
trap cleanup_f1b EXIT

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

write_singbox_vless_cfg() {
  local server="$1" port="$2" uuid="$3" pubkey="$4" sid="$5"
  remote "mkdir -p $DEVDATA/f1b && cat > $DEVDATA/f1b/singbox.json <<EOF
{
  \"log\": { \"level\": \"warn\" },
  \"inbounds\": [
    { \"type\": \"socks\", \"tag\": \"in\", \"listen\": \"0.0.0.0\", \"listen_port\": 10801 }
  ],
  \"outbounds\": [
    {
      \"type\": \"vless\",
      \"tag\": \"out\",
      \"server\": \"${server}\",
      \"server_port\": ${port},
      \"uuid\": \"${uuid}\",
      \"tls\": {
        \"enabled\": true,
        \"server_name\": \"${REALITY_SNI}\",
        \"utls\": { \"enabled\": true, \"fingerprint\": \"chrome\" },
        \"reality\": { \"enabled\": true, \"public_key\": \"${pubkey}\", \"short_id\": \"${sid}\" }
      }
    }
  ]
}
EOF"
}

write_hy2_client_cfg() {
  local server="$1" port="$2" auth="$3"
  remote "mkdir -p $DEVDATA/f1b && cat > $DEVDATA/f1b/hy2.yaml <<EOF
server: ${server}:${port}
auth: \"${auth}\"
tls:
  sni: ${SNI_HY2}
  insecure: true
socks5:
  listen: 0.0.0.0:10801
EOF"
}

udp_dns_via_socks() {
  local proxy_host="$1" proxy_port="$2"
  remote "docker run --rm --name zproxy-f1b-tester${SLOT_SUFFIX} --network $DEV_NET node:22-bookworm node -e '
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

echo "[1/7] Building binaries and starting master + landing agent + relay agent2..."
cleanup_f1b
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $DEVDATA/cookies.txt $DEVDATA/f1b && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $DEVDATA/f1b"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-f1b >/dev/null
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

# Create landing node (address=$DEV_AGENT) and relay node (address=$DEV_AGENT2)
LAND_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"f1b-landing\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
LAND_ID="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
LAND_TOKEN="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

RELAY_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"f1b-relay\",\"address\":\"$DEV_AGENT2\"}' $BASE_URL/api/nodes")"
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

"$(dirname "$0")/up.sh" $DEV_AGENT $DEV_AGENT2
wait_online "$LAND_ID" || fail "landing agent did not come online"
wait_online "$RELAY_ID" || fail "relay agent2 did not come online"

echo "[2/7] Creating user, VLESS+REALITY (:$VLESS_PORT) and Hysteria2 (:$HY2_PORT) on landing node..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"f1b-user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_UUID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"

KP_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/inbounds/reality-keypair")"
REALITY_PRIV="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["private_key"])')"
REALITY_PUB="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')"
REALITY_SID="a1b2c3d4"

VLESS_PAYLOAD="$(python3 -c "
import json
print(json.dumps({
  'tag': 'vless-land',
  'protocol': 'vless',
  'listen': '::',
  'port': $VLESS_PORT,
  'settings': {
    'flow': '',
    'decryption': 'none',
    'udp': True,
    'transport': {'type': 'tcp'},
    'security': {
      'type': 'reality',
      'reality': {
        'dest': '${REALITY_SNI}:443',
        'server_names': ['${REALITY_SNI}'],
        'private_key': '${REALITY_PRIV}',
        'short_ids': ['${REALITY_SID}']
      }
    }
  },
  'enabled': True
}))
")"
VLESS_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d $(printf %q "$VLESS_PAYLOAD") $BASE_URL/api/nodes/$LAND_ID/inbounds")"
VLESS_INB_ID="$(printf '%s' "$VLESS_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

SS_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"server_name\":\"$SNI_HY2\"}' $BASE_URL/api/inbounds/anytls-selfsigned")"
HY2_PAYLOAD="$(printf '%s' "$SS_JSON" | python3 -c "
import json, sys
ss = json.load(sys.stdin)
print(json.dumps({
  'tag': 'hy2-land',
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
HY2_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d $(printf %q "$HY2_PAYLOAD") $BASE_URL/api/nodes/$LAND_ID/inbounds")"
HY2_INB_ID="$(printf '%s' "$HY2_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-f1b-plan" "$USER_ID" >/dev/null
wait_applied "$LAND_ID" || fail "landing inbounds not applied"

echo "[3/7] Creating relay entries on relay node and testing VLESS 5MB TCP + Hysteria2 UDP DNS via relay..."
VLESS_RELAY="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"items\":[{\"node_id\":$RELAY_ID}]}' $BASE_URL/api/inbounds/$VLESS_INB_ID/relays")"
VLESS_RELAY_PORT="$(printf '%s' "$VLESS_RELAY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["relays"][0]["port"])')"
VLESS_RELAY_ID="$(printf '%s' "$VLESS_RELAY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["relays"][0]["id"])')"

HY2_RELAY="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"items\":[{\"node_id\":$RELAY_ID}]}' $BASE_URL/api/inbounds/$HY2_INB_ID/relays")"
HY2_RELAY_PORT="$(printf '%s' "$HY2_RELAY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["relays"][0]["port"])')"
wait_applied "$RELAY_ID" || fail "relay entries not applied"

# 3a. VLESS + REALITY 5MB TCP through relay node
write_singbox_vless_cfg "$DEV_AGENT2" "$VLESS_RELAY_PORT" "$USER_UUID" "$REALITY_PUB" "$REALITY_SID"
remote "docker run -d --name zproxy-f1b-singbox${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/f1b/singbox.json:/etc/sing-box/config.json:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2
remote "docker run --rm --name zproxy-f1b-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 60 --socks5-hostname zproxy-f1b-singbox${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
  || fail "VLESS+REALITY 5MB TCP via relay failed"
echo "  VLESS+REALITY 5MB TCP via relay OK (relay port=$VLESS_RELAY_PORT)"

# 3b. Hysteria2 UDP DNS through relay node
write_hy2_client_cfg "$DEV_AGENT2" "$HY2_RELAY_PORT" "$USER_UUID"
remote "docker run -d --name zproxy-f1b-hy2${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/f1b/hy2.yaml:/etc/hysteria/config.yaml:ro \
  $HYSTERIA_IMAGE client -c /etc/hysteria/config.yaml >/dev/null"
sleep 2
udp_dns_via_socks "zproxy-f1b-hy2${SLOT_SUFFIX}" 10801 || fail "Hysteria2 UDP DNS via relay failed"
remote "docker rm -f zproxy-f1b-hy2${SLOT_SUFFIX} >/dev/null 2>&1 || true"
echo "  Hysteria2 UDP DNS via relay OK (relay port=$HY2_RELAY_PORT)"

echo "[4/7] Changing landing VLESS inbound port ($VLESS_PORT -> $VLESS_NEW_PORT) and verifying relay auto-follow..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"port\":$VLESS_NEW_PORT}' $BASE_URL/api/inbounds/$VLESS_INB_ID >/dev/null"
wait_applied "$LAND_ID" || fail "landing port update not applied"
wait_applied "$RELAY_ID" || fail "relay auto-follow not applied"

FWD_CHECK="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/forwards/$VLESS_RELAY_ID")"
printf '%s' "$FWD_CHECK" | grep -q "$DEV_AGENT:${VLESS_NEW_PORT}" || fail "relay target did not auto-update to :$VLESS_NEW_PORT: $FWD_CHECK"

remote "docker run --rm --name zproxy-f1b-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 30 --socks5-hostname zproxy-f1b-singbox${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100000'" \
  || fail "VLESS via relay failed after landing port auto-follow"
echo "  relay target auto-followed to :$VLESS_NEW_PORT and traffic OK"

echo "[5/7] Disabling landing inbound (relay stops listening) & re-enabling (relay recovers)..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"enabled\":false}' $BASE_URL/api/inbounds/$VLESS_INB_ID >/dev/null"
wait_applied "$LAND_ID" || fail "landing disable not applied"
wait_applied "$RELAY_ID" || fail "relay disable follow not applied"

FWD_DIS="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/forwards/$VLESS_RELAY_ID")"
printf '%s' "$FWD_DIS" | grep -q '"landing_disabled"' || fail "expected landing_disabled status: $FWD_DIS"

if remote "docker run --rm --name zproxy-f1b-tester${SLOT_SUFFIX} --network $DEV_NET node:22-bookworm node -e '
const net = require(\"node:net\");
const s = net.connect($VLESS_RELAY_PORT, \"$DEV_AGENT2\");
s.on(\"connect\", () => { s.end(); process.exit(0); });
s.on(\"error\", () => process.exit(1));
' 2>/dev/null"; then
  fail "relay port $VLESS_RELAY_PORT still listening after landing inbound disabled"
fi

remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"enabled\":true}' $BASE_URL/api/inbounds/$VLESS_INB_ID >/dev/null"
wait_applied "$LAND_ID" || fail "landing re-enable not applied"
wait_applied "$RELAY_ID" || fail "relay re-enable follow not applied"

remote "docker run --rm --name zproxy-f1b-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 30 --socks5-hostname zproxy-f1b-singbox${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100000'" \
  || fail "VLESS via relay failed after landing re-enable"
remote "docker rm -f zproxy-f1b-singbox${SLOT_SUFFIX} >/dev/null 2>&1 || true"
echo "  disable -> closed & re-enable -> recovered OK"

echo "[6/7] Deleting landing inbound & verifying relay entry cascade-deleted..."
DEL_RESP="$(remote "curl -fsS -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' $BASE_URL/api/inbounds/$VLESS_INB_ID")"
printf '%s' "$DEL_RESP" | grep -q "\"forward_id\":${VLESS_RELAY_ID}" || fail "delete response missing deleted_relays: $DEL_RESP"
wait_applied "$RELAY_ID" || fail "relay cascade delete not applied"

FWD_404="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies.txt $BASE_URL/api/forwards/$VLESS_RELAY_ID")"
[ "$FWD_404" = "404" ] || fail "expected 404 for cascade-deleted relay, got $FWD_404"
echo "  cascade delete OK"

echo "[7/7] Verifying SS2022 chacha20 inbound creates port-range relay with 201 and port_end (RL2)..."
CHACHA_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"ss-chacha-land\",\"protocol\":\"ss2022\",\"port\":0,\"settings\":{\"method\":\"2022-blake3-chacha20-poly1305\",\"udp\":true,\"port_range_start\":21100,\"port_range_end\":21110}}' \
  $BASE_URL/api/nodes/$LAND_ID/inbounds")"
CHACHA_ID="$(printf '%s' "$CHACHA_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

CHACHA_CODE="$(remote "curl -sS -o $DEVDATA/f1b/chacha_relay.json -w '%{http_code}' -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"items\":[{\"node_id\":$RELAY_ID}]}' $BASE_URL/api/inbounds/$CHACHA_ID/relays")"
CHACHA_BODY="$(remote "cat $DEVDATA/f1b/chacha_relay.json")"
echo "  chacha20 relay response: HTTP $CHACHA_CODE $CHACHA_BODY"
[ "$CHACHA_CODE" = "201" ] || fail "expected 201 for chacha20 range relay, got $CHACHA_CODE"
printf '%s' "$CHACHA_BODY" | python3 -c '
import json, sys
r = json.load(sys.stdin)["relays"][0]
assert r["port"] == 21100 and r["port_end"] == 21110 and r["network"] == "tcp", r
' || fail "unexpected chacha20 range relay payload: $CHACHA_BODY"

cleanup_f1b
echo "PASS"
