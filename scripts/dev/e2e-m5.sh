#!/usr/bin/env bash
# M5 AnyTLS 端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 使用官方 sing-box (v1.12.12) 和 mihomo (v1.19.10) Docker 镜像在 zproxy-dev 网络内直连 $DEV_AGENT。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.12.12"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.10"
SNI_HOST="anytls.local.test"

cleanup_clients() {
  remote "docker rm -f zproxy-m5-singbox${SLOT_SUFFIX} zproxy-m5-mihomo${SLOT_SUFFIX} zproxy-m5-tester${SLOT_SUFFIX} zproxy-m5-uploader${SLOT_SUFFIX} >/dev/null 2>&1 || true"
  remote "docker rm -f $DEV_SLOW_UPSTREAM >/dev/null 2>&1 || true"
}
trap cleanup_clients EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 50 $DEV_AGENT 2>&1 || true" >&2
  echo "--- sing-box logs ---" >&2
  remote "docker logs --tail 30 zproxy-m5-singbox${SLOT_SUFFIX} 2>&1 || true" >&2
  echo "--- mihomo logs ---" >&2
  remote "docker logs --tail 30 zproxy-m5-mihomo${SLOT_SUFFIX} 2>&1 || true" >&2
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
  remote "docker run --rm --name zproxy-m5-tester${SLOT_SUFFIX} --network $DEV_NET node:22-bookworm node -e '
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
  local pa="$1" pb="$2"
  remote "mkdir -p $DEVDATA/m5 && cat > $DEVDATA/m5/singbox.json <<EOF
{
  \"log\": { \"level\": \"warn\" },
  \"inbounds\": [
    { \"type\": \"socks\", \"tag\": \"in-a\", \"listen\": \"0.0.0.0\", \"listen_port\": 10801 },
    { \"type\": \"socks\", \"tag\": \"in-b\", \"listen\": \"0.0.0.0\", \"listen_port\": 10802 }
  ],
  \"outbounds\": [
    {
      \"type\": \"anytls\",
      \"tag\": \"out-a\",
      \"server\": \"$DEV_AGENT\",
      \"server_port\": 18105,
      \"password\": \"${pa}\",
      \"tls\": {
        \"enabled\": true,
        \"server_name\": \"${SNI_HOST}\",
        \"insecure\": true
      }
    },
    {
      \"type\": \"anytls\",
      \"tag\": \"out-b\",
      \"server\": \"$DEV_AGENT\",
      \"server_port\": 18105,
      \"password\": \"${pb}\",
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
  local pa="$1" pb="$2"
  remote "mkdir -p $DEVDATA/m5 && cat > $DEVDATA/m5/mihomo.yaml <<EOF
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
    type: anytls
    server: $DEV_AGENT
    port: 18105
    password: \"${pa}\"
    sni: ${SNI_HOST}
    skip-cert-verify: true
    udp: true
  - name: out-b
    type: anytls
    server: $DEV_AGENT
    port: 18105
    password: \"${pb}\"
    sni: ${SNI_HOST}
    skip-cert-verify: true
    udp: true
EOF"
}

run_client_suite() {
  local cname="$1"
  local host="$2"
  echo "  [$cname] verifying TCP 5MB (2 users) + traffic ratio 1.0-1.05..."

  read -r _ A_DOWN0 <<<"$(get_user_stats "$A_ID")"
  read -r _ B_DOWN0 <<<"$(get_user_stats "$B_ID")"

  remote "docker run --rm --name zproxy-m5-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 60 --socks5-hostname $host:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
    || fail "$cname: user A 5MB TCP download failed"
  remote "docker run --rm --name zproxy-m5-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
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

  echo "  [$cname] verifying UoT v2 UDP DNS query + UDP stats..."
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
}

echo "[1/7] Cleaning previous env, building, starting master & agent..."
cleanup_clients
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/m5 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/m5"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-m5 >/dev/null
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
  -d '{\"name\":\"e2e-m5-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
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

echo "[2/7] Creating users A & B, generating self-signed cert, creating anytls inbound :18105..."
USER_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"at-user-a\"}' $BASE_URL/api/users")"
USER_B="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"at-user-b\"}' $BASE_URL/api/users")"

A_ID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
A_PASS="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["anytls_pass"])')"
B_ID="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
B_PASS="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["anytls_pass"])')"

SS_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"server_name\":\"$SNI_HOST\"}' $BASE_URL/api/inbounds/anytls-selfsigned")"
CREATE_PAYLOAD="$(printf '%s' "$SS_JSON" | python3 -c '
import json, sys
ss = json.load(sys.stdin)
print(json.dumps({
  "tag": "anytls-main",
  "protocol": "anytls",
  "listen": "::",
  "port": 18105,
  "settings": {
    "cert_pem": ss["cert_pem"],
    "key_pem": ss["key_pem"]
  },
  "enabled": True
}))
')"

INB_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d $(printf %q "$CREATE_PAYLOAD") $BASE_URL/api/nodes/$NODE_ID/inbounds")"
printf '%s' "$INB_RESP" | grep -q "PRIVATE KEY" && fail "create anytls response leaked private key"
INB_ID="$(printf '%s' "$INB_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-m5-plan" "$A_ID" "$B_ID" >/dev/null

# 验证编辑时不提交 key_pem 仍保留原私钥
UPD_PAYLOAD="$(printf '%s' "$SS_JSON" | python3 -c '
import json, sys
ss = json.load(sys.stdin)
print(json.dumps({"settings": {"cert_pem": ss["cert_pem"], "padding_scheme": ["stop=8","0=30-30","1=100-400","2=400-500,c,500-1000"]}}))
')"
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d $(printf %q "$UPD_PAYLOAD") $BASE_URL/api/inbounds/$INB_ID >/dev/null"
wait_applied "$NODE_ID" || fail "anytls inbound not applied"

wait_socks_ready() {
  local host="$1" port="${2:-10801}"
  remote "docker run --rm --network $DEV_NET golang:1.26-bookworm bash -c '
    for i in \$(seq 1 30); do
      (exec 3<>/dev/tcp/$host/$port) 2>/dev/null && exec 3>&- && exit 0
      sleep 0.5
    done
    exit 1
  '" || fail "$host:$port did not become ready"
}

echo "[3/7] Running sing-box ($SINGBOX_IMAGE) suite..."
write_singbox_cfg "$A_PASS" "$B_PASS"
remote "docker run -d --name zproxy-m5-singbox${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m5/singbox.json:/etc/sing-box/config.json:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
wait_socks_ready "zproxy-m5-singbox${SLOT_SUFFIX}" 10801
run_client_suite "sing-box" "zproxy-m5-singbox${SLOT_SUFFIX}"
remote "docker rm -f zproxy-m5-singbox${SLOT_SUFFIX} >/dev/null 2>&1 || true"

echo "[4/7] Running mihomo ($MIHOMO_IMAGE) suite..."
write_mihomo_cfg "$A_PASS" "$B_PASS"
remote "docker run -d --name zproxy-m5-mihomo${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m5/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
wait_socks_ready "zproxy-m5-mihomo${SLOT_SUFFIX}" 10801
run_client_suite "mihomo" "zproxy-m5-mihomo${SLOT_SUFFIX}"

echo "[5/7] Verifying backpressure: uploading 50MB to slow receiver (~5 MiB/s) and sampling Agent memory..."
"$(dirname "$0")/up.sh" $DEV_SLOW_UPSTREAM >/dev/null
remote "python3 -c \"import sqlite3; c=sqlite3.connect('$DEVDATA/master/zproxy.db'); c.execute(\\\"INSERT OR REPLACE INTO settings(key,value) VALUES('block_private_ip','false')\\\"); c.commit(); c.close()\""
remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/nodes/$NODE_ID/resync >/dev/null"
wait_applied "$NODE_ID" || fail "block_private_ip=false resync not applied"

"${SSH[@]}" "cd $(printf %q "$REMOTE_DIR") && DEVDATA="$DEVDATA" DEV_NET="$DEV_NET" DEV_AGENT="$DEV_AGENT" DEV_SLOW_UPSTREAM="$DEV_SLOW_UPSTREAM" SLOT_SUFFIX="$SLOT_SUFFIX" bash -s" <<'REMOTE_EOF' || fail "50MB slow upload backpressure / memory check failed"
set -euo pipefail
parse_mib() {
  python3 -c "
import re, sys
s = sys.argv[1].split('/')[0].strip()
m = re.match(r'^([0-9.]+)\s*([a-zA-Z]+)$', s)
if not m:
    print(0.0); sys.exit(0)
val, unit = float(m.group(1)), m.group(2).lower()
mul = {'b': 1/(1024*1024), 'kib': 1/1024, 'kb': 1/1024, 'mib': 1.0, 'mb': 1.0, 'gib': 1024.0, 'gb': 1024.0}.get(unit, 1.0)
print(f'{val * mul:.2f}')
" "$1"
}

BASE_RAW="$(docker stats --no-stream --format '{{.MemUsage}}' $DEV_AGENT)"
BASE_MIB="$(parse_mib "$BASE_RAW")"
echo "  agent baseline mem: $BASE_RAW (${BASE_MIB} MiB)"

UPLOAD_OUT_FILE="$DEVDATA/m5/upload-out.txt"
rm -f "$UPLOAD_OUT_FILE"
docker run --rm --name zproxy-m5-uploader${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  bash -c "dd if=/dev/zero bs=1M count=50 status=none | curl -fsS --max-time 60 --socks5-hostname zproxy-m5-mihomo${SLOT_SUFFIX}:10801 -X POST -H 'Content-Type: application/octet-stream' --data-binary @- http://$DEV_SLOW_UPSTREAM:18999/slow-upload" \
  >"$UPLOAD_OUT_FILE" 2>&1 &
UP_PID=$!

PEAK_MIB="$BASE_MIB"
SAMPLES=()
while kill -0 "$UP_PID" 2>/dev/null; do
  CUR_RAW="$(docker stats --no-stream --format '{{.MemUsage}}' $DEV_AGENT)"
  CUR_MIB="$(parse_mib "$CUR_RAW")"
  SAMPLES+=("${CUR_MIB}MiB")
  PEAK_MIB="$(python3 -c "print(f'{max(float($PEAK_MIB), float($CUR_MIB)):.2f}')")"
  sleep 0.5
done

wait "$UP_PID"
UP_RES="$(cat "$UPLOAD_OUT_FILE")"
echo "  slow-upload response: $UP_RES"
echo "  agent mem samples: ${SAMPLES[*]}"
DELTA_MIB="$(python3 -c "print(f'{float($PEAK_MIB) - float($BASE_MIB):.2f}')")"
echo "  agent peak mem: ${PEAK_MIB} MiB (baseline=${BASE_MIB} MiB, delta=+${DELTA_MIB} MiB, limit=+64.00 MiB)"
echo "NOTE: rss=peak:${PEAK_MIB}MiB base:${BASE_MIB}MiB delta:+${DELTA_MIB}MiB"

echo "$UP_RES" | grep -q "received=52428800" || { echo "unexpected upload byte count: $UP_RES" >&2; exit 1; }
python3 -c "import sys; sys.exit(0 if float('$DELTA_MIB') <= 64.0 else 1)" || {
  echo "agent memory delta +${DELTA_MIB} MiB exceeded 64 MiB limit" >&2
  exit 1
}
REMOTE_EOF

echo "[6/7] Resetting user A credentials (old pass fails, B unaffected, new pass succeeds) & disabling user A..."
RESET_A="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{}' $BASE_URL/api/users/$A_ID/reset-credentials")"
NEW_A_PASS="$(printf '%s' "$RESET_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["anytls_pass"])')"
[ "$NEW_A_PASS" != "$A_PASS" ] || fail "reset-credentials did not change anytls_pass"
wait_applied "$NODE_ID" || fail "reset-credentials config not applied"

if remote "docker run --rm --name zproxy-m5-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 10 --socks5-hostname zproxy-m5-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "old user A password should fail after reset-credentials"
fi
remote "docker run --rm --name zproxy-m5-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m5-mihomo${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user B should remain unaffected after user A reset-credentials"

remote "docker rm -f zproxy-m5-mihomo${SLOT_SUFFIX} >/dev/null 2>&1 || true"
write_mihomo_cfg "$NEW_A_PASS" "$B_PASS"
remote "docker run -d --name zproxy-m5-mihomo${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m5/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
wait_socks_ready "zproxy-m5-mihomo${SLOT_SUFFIX}" 10801
remote "docker run --rm --name zproxy-m5-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m5-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user A with new password failed"

remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"enabled\":false}' $BASE_URL/api/users/$A_ID >/dev/null"
wait_applied "$NODE_ID" || fail "disable user A config not applied"

if remote "docker run --rm --name zproxy-m5-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 10 --socks5-hostname zproxy-m5-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "disabled user A should fail"
fi
remote "docker run --rm --name zproxy-m5-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m5-mihomo${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user B should still succeed after user A disabled"

echo "[7/7] Cleaning up client containers..."
cleanup_clients
echo "PASS"
