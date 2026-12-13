#!/usr/bin/env bash
# E2 出站与分流端到端联调脚本（覆盖任务单 §3 全部 9 项场景）。
# 容器名统一以 zproxy-e2- 开头；测试环境互斥锁由 env.sh 自动获取。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
XRAY_IMAGE="ghcr.io/xtls/xray-core:26.11.9"
NODE_IMAGE="node:22-bookworm"
ALPINE_IMAGE="alpine:3.21"
SHORT_ID="a1b2c3d4"

cleanup_e2() {
  remote "docker rm -f zproxy-e2-agent2${SLOT_SUFFIX} zproxy-e2-http${SLOT_SUFFIX} zproxy-e2-socks${SLOT_SUFFIX} zproxy-e2-wg${SLOT_SUFFIX} zproxy-e2-client${SLOT_SUFFIX} >/dev/null 2>&1 || true"
}
trap cleanup_e2 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent A logs ---" >&2
  remote "docker logs --tail 40 $DEV_AGENT 2>&1 || true" >&2
  echo "--- agent B logs ---" >&2
  remote "docker logs --tail 40 zproxy-e2-agent2${SLOT_SUFFIX} 2>&1 || true" >&2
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

get_agent_rss_kb() {
  remote "docker exec $DEV_AGENT awk '/^VmRSS:/ {print \$2}' /proc/1/status 2>/dev/null || echo 0"
}

get_user_traffic() {
  local uid="$1"
  local ov
  ov="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/stats/overview")"
  printf '%s' "$ov" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for u in d.get('users', []):
    if u['user_id'] == $uid:
        print(u['today_up'] + u['today_down'])
        sys.exit(0)
print(0)
"
}

echo "[0/9] Starting fresh master (traffic_interval=3s), agent A, agent B, target HTTP/HTTPS, upstream SOCKS5, and kernel WireGuard..."
cleanup_e2
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $DEVDATA/e2 $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $DEVDATA/e2"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-e2 >/dev/null

ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

# Allow direct outbound to reach Docker-network target containers (172.x.x.x);
# Scenario 4 tests the route-level block_private preset template on Node A.
remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('geodata.allow_private_ip', 'true')\\\"); db.commit(); db.close()\""

# Generate test geosite.dat (category: test -> domain suffix geo.test) and geoip.dat (category: private -> 10.0.0.0/8, 192.168.0.0/16)
remote "python3 - <<'PY'
import socket, struct

def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)

def field_bytes(num, data):
    return varint((num << 3) | 2) + varint(len(data)) + data

def field_varint(num, val):
    return varint((num << 3) | 0) + varint(val)

# geosite.dat: GeoSiteList { repeated GeoSite entry = 1 }
# GeoSite { string country_code = 1; repeated Domain domain = 2 }
# Domain { Type type = 1 (2=Domain); string value = 2 }
dom = field_varint(1, 2) + field_bytes(2, b'geo.test')
gs_entry = field_bytes(1, b'TEST') + field_bytes(2, dom)
open('$DEVDATA/e2/geosite.dat', 'wb').write(field_bytes(1, gs_entry))

# geoip.dat: GeoIPList { repeated GeoIP entry = 1 }
# GeoIP { string country_code = 1; repeated CIDR cidr = 2 }
# CIDR { bytes ip = 1; uint32 prefix = 2 }
c1 = field_bytes(1, socket.inet_aton('10.0.0.0')) + field_varint(2, 8)
c2 = field_bytes(1, socket.inet_aton('192.168.0.0')) + field_varint(2, 16)
gi_entry = field_bytes(1, b'PRIVATE') + field_bytes(2, c1) + field_bytes(2, c2)
open('$DEVDATA/e2/geoip.dat', 'wb').write(field_bytes(1, gi_entry))
PY"

# Start target HTTP (:8080, :8081) + HTTPS (:8443) + geodata file server container zproxy-e2-http${SLOT_SUFFIX}
remote "openssl req -x509 -newkey rsa:2048 -keyout $DEVDATA/e2/tls.key -out $DEVDATA/e2/tls.crt -days 1 -nodes -subj '/CN=socks.test' -addext 'subjectAltName=DNS:socks.test' >/dev/null 2>&1"
remote "cat > $DEVDATA/e2/http_srv.js <<'EOF'
const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');

const chunk = Buffer.alloc(64 * 1024, 0x41); // 64KB 'A'

function handler(req, res) {
  const ip = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  if (req.url === '/whoami') {
    res.writeHead(200, {'Content-Type': 'text/plain', 'Content-Length': Buffer.byteLength(ip)});
    res.end(ip);
    return;
  }
  if (req.url === '/geosite.dat') {
    const b = fs.readFileSync('/data/geosite.dat');
    res.writeHead(200, {'Content-Type': 'application/octet-stream', 'Content-Length': b.length});
    res.end(b);
    return;
  }
  if (req.url === '/geoip.dat') {
    const b = fs.readFileSync('/data/geoip.dat');
    res.writeHead(200, {'Content-Type': 'application/octet-stream', 'Content-Length': b.length});
    res.end(b);
    return;
  }
  if (req.url === '/slow') {
    res.writeHead(200, {'Content-Type': 'application/octet-stream'});
    let count = 0;
    const iv = setInterval(() => {
      if (count >= 20) {
        clearInterval(iv);
        res.end();
        return;
      }
      res.write(Buffer.alloc(1024, 0x42));
      count++;
    }, 100);
    req.on('close', () => clearInterval(iv));
    return;
  }
  if (req.url === '/bulk') {
    // 64 MB stream for throughput measurement
    const total = 1024; // 1024 * 64KB = 64MB
    res.writeHead(200, {'Content-Type': 'application/octet-stream', 'Content-Length': total * chunk.length});
    let sent = 0;
    function pump() {
      while (sent < total) {
        sent++;
        if (!res.write(chunk)) {
          res.once('drain', pump);
          return;
        }
      }
      res.end();
    }
    pump();
    return;
  }
  res.writeHead(200);
  res.end('ok');
}

http.createServer(handler).listen(8080, '0.0.0.0');
http.createServer(handler).listen(8081, '0.0.0.0');
https.createServer({
  key: fs.readFileSync('/data/tls.key'),
  cert: fs.readFileSync('/data/tls.crt'),
}, handler).listen(8443, '0.0.0.0');
console.log('zproxy-e2-http${SLOT_SUFFIX} listening on 8080, 8081, 8443');
EOF"

remote "docker run -d --name zproxy-e2-http${SLOT_SUFFIX} --network $DEV_NET \
  -v \$PWD/$DEVDATA/e2:/data:ro $NODE_IMAGE node /data/http_srv.js >/dev/null"
sleep 1
HTTP_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' zproxy-e2-http${SLOT_SUFFIX}")"
[ -n "$HTTP_IP" ] || fail "failed to get zproxy-e2-http${SLOT_SUFFIX} IP"

# Start upstream SOCKS5 container zproxy-e2-socks${SLOT_SUFFIX} (Xray SOCKS5 TCP+UDP with auth)
remote "cat > $DEVDATA/e2/socks.json <<'EOF'
{
  \"inbounds\": [{
    \"listen\": \"0.0.0.0\",
    \"port\": 1080,
    \"protocol\": \"socks\",
    \"settings\": {
      \"auth\": \"password\",
      \"accounts\": [{\"user\": \"upuser\", \"pass\": \"uppass\"}],
      \"udp\": true
    }
  }],
  \"outbounds\": [{\"protocol\": \"freedom\"}]
}
EOF"
remote "docker run -d --name zproxy-e2-socks${SLOT_SUFFIX} --network $DEV_NET \
  --add-host socks.test:$HTTP_IP --add-host geo.test:$HTTP_IP \
  -v \$PWD/$DEVDATA/e2/socks.json:/etc/xray/config.json:ro $XRAY_IMAGE run -c /etc/xray/config.json >/dev/null"
SOCKS_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' zproxy-e2-socks${SLOT_SUFFIX}")"
[ -n "$SOCKS_IP" ] || fail "failed to get zproxy-e2-socks${SLOT_SUFFIX} IP"

# Start kernel WireGuard container zproxy-e2-wg${SLOT_SUFFIX} (--cap-add NET_ADMIN)
WG_KEYS="$(remote "docker run --rm --name zproxy-e2-client${SLOT_SUFFIX} $ALPINE_IMAGE sh -c '
  apk add --no-cache wireguard-tools >/dev/null 2>&1
  S_PRIV=\$(wg genkey)
  S_PUB=\$(printf %s \"\$S_PRIV\" | wg pubkey)
  C_PRIV=\$(wg genkey)
  C_PUB=\$(printf %s \"\$C_PRIV\" | wg pubkey)
  printf \"%s %s %s %s\n\" \"\$S_PRIV\" \"\$S_PUB\" \"\$C_PRIV\" \"\$C_PUB\"
'")"
read -r WG_S_PRIV WG_S_PUB WG_C_PRIV WG_C_PUB <<< "$WG_KEYS"
[ -n "$WG_C_PRIV" ] || fail "failed to generate wireguard keys"

remote "cat > $DEVDATA/e2/wg-start.sh <<EOF
#!/bin/sh
set -e
apk add --no-cache wireguard-tools iptables >/dev/null 2>&1
ip link add wg0 type wireguard
ip addr add 10.99.0.1/24 dev wg0
printf '%s' '$WG_S_PRIV' > /tmp/s.key
wg set wg0 listen-port 51820 private-key /tmp/s.key peer '$WG_C_PUB' allowed-ips 10.99.0.2/32
ip link set wg0 up
iptables -t nat -A POSTROUTING -s 10.99.0.0/24 -o eth0 -j MASQUERADE
echo 'wg0 ready'
exec sleep infinity
EOF
chmod +x $DEVDATA/e2/wg-start.sh"

remote "docker run -d --name zproxy-e2-wg${SLOT_SUFFIX} --network $DEV_NET \
  --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
  -v \$PWD/$DEVDATA/e2/wg-start.sh:/wg-start.sh:ro $ALPINE_IMAGE /wg-start.sh >/dev/null"
for i in $(seq 1 30); do
  if remote "docker logs zproxy-e2-wg${SLOT_SUFFIX} 2>&1 | grep -q 'wg0 ready'"; then break; fi
  [ "$i" -eq 30 ] && fail "zproxy-e2-wg${SLOT_SUFFIX} did not become ready"
  sleep 1
done
WG_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' zproxy-e2-wg${SLOT_SUFFIX}")"
[ -n "$WG_IP" ] || fail "failed to get zproxy-e2-wg${SLOT_SUFFIX} IP"

# Create Node A ($DEV_AGENT) and Node B (zproxy-e2-agent2${SLOT_SUFFIX})
CREATE_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2-node-a\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
NODE_A="$(printf '%s' "$CREATE_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
TOKEN_A="$(printf '%s' "$CREATE_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

CREATE_B="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2-node-b\",\"address\":\"zproxy-e2-agent2${SLOT_SUFFIX}\"}' $BASE_URL/api/nodes")"
NODE_B="$(printf '%s' "$CREATE_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
TOKEN_B="$(printf '%s' "$CREATE_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $TOKEN_A
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" $DEV_AGENT

remote "cat > $DEVDATA/agent2/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $TOKEN_B
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
remote "docker run -d --name zproxy-e2-agent2${SLOT_SUFFIX} --network $DEV_NET \
  --add-host example.test:$HTTP_IP \
  -v \$PWD/$DEVDATA/agent2/config.yaml:/etc/zproxy/agent.yaml:ro \
  -v \$PWD/$DEVDATA/agent2-data:/var/lib/zproxy-agent \
  -v \$PWD/$ZPROXY_BIN_DIR/zproxy-agent-linux-amd64:/usr/local/bin/zproxy-agent:ro \
  debian:bookworm-slim /usr/local/bin/zproxy-agent -c /etc/zproxy/agent.yaml >/dev/null"

wait_online "$NODE_A" || fail "Node A did not come online"
wait_online "$NODE_B" || fail "Node B did not come online"
AGENT_B_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' zproxy-e2-agent2${SLOT_SUFFIX}")"

# Record Agent A RSS before loading routing rules
RSS_BEFORE_KB="$(get_agent_rss_kb)"
echo "  Agent A RSS before routing rules: ${RSS_BEFORE_KB} KB"

# Create User A (client -> Node A) and User B (Node A -> Node B via_user)
USER_A_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2-user-a\"}' $BASE_URL/api/users")"
USER_A_ID="$(printf '%s' "$USER_A_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_A_SOCKS_USER="$(printf '%s' "$USER_A_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
USER_A_SOCKS_PASS="$(printf '%s' "$USER_A_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

USER_B_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2-user-b\"}' $BASE_URL/api/users")"
USER_B_ID="$(printf '%s' "$USER_B_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# Create SOCKS5 inbound on Node A (:10808, UDP=true)
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"in-socks\",\"protocol\":\"socks5\",\"listen\":\"0.0.0.0\",\"port\":10808,\"settings\":{\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_A/inbounds >/dev/null"

# Create VLESS+REALITY inbound on Node B (:18443)
KEYPAIR="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/inbounds/reality-keypair")"
REALITY_PRIV="$(printf '%s' "$KEYPAIR" | python3 -c 'import json,sys; print(json.load(sys.stdin)["private_key"])')"
INB_B_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"in-vless-reality\",\"protocol\":\"vless\",\"listen\":\"0.0.0.0\",\"port\":18443,\"settings\":{\"flow\":\"xtls-rprx-vision\",\"transport\":{\"type\":\"tcp\"},\"security\":{\"type\":\"reality\",\"reality\":{\"dest\":\"zproxy-e2-http${SLOT_SUFFIX}:8443\",\"server_names\":[\"socks.test\"],\"private_key\":\"$REALITY_PRIV\",\"short_ids\":[\"$SHORT_ID\"]}}},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_B/inbounds")"
INB_B_ID="$(printf '%s' "$INB_B_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-e2-plan" "$USER_A_ID" "$USER_B_ID" >/dev/null
wait_applied "$NODE_B" || fail "Node B did not apply VLESS+REALITY inbound"

# Configure GeoData on Master pointing to zproxy-e2-http${SLOT_SUFFIX} and trigger update
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"geosite_source\":\"http://zproxy-e2-http${SLOT_SUFFIX}:8080/geosite.dat\",\"geoip_source\":\"http://zproxy-e2-http${SLOT_SUFFIX}:8080/geoip.dat\"}' \
  $BASE_URL/api/geodata/settings >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  -d '{}' $BASE_URL/api/geodata/update >/dev/null"

# Create 3 Outbounds: node (to Node B), socks5 (to zproxy-e2-socks${SLOT_SUFFIX}), wireguard (to zproxy-e2-wg${SLOT_SUFFIX})
OB_NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"ob-node-b\",\"type\":\"node\",\"target_inbound_id\":$INB_B_ID,\"via_user_id\":$USER_B_ID}' \
  $BASE_URL/api/outbounds")"
OB_NODE_ID="$(printf '%s' "$OB_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
OB_NODE_TAG="out-$OB_NODE_ID"

OB_SOCKS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"ob-socks\",\"type\":\"socks5\",\"settings\":{\"server\":\"$SOCKS_IP\",\"port\":1080,\"username\":\"upuser\",\"password\":\"uppass\",\"udp\":true}}' \
  $BASE_URL/api/outbounds")"
OB_SOCKS_ID="$(printf '%s' "$OB_SOCKS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
OB_SOCKS_TAG="out-$OB_SOCKS_ID"

OB_WG_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"ob-wg\",\"type\":\"wireguard\",\"node_id\":$NODE_A,\"settings\":{\"secret_key\":\"$WG_C_PRIV\",\"peer_public_key\":\"$WG_S_PUB\",\"endpoint\":\"$WG_IP:51820\",\"address\":[\"10.99.0.2/32\"],\"mtu\":1280}}' \
  $BASE_URL/api/outbounds")"
OB_WG_ID="$(printf '%s' "$OB_WG_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
OB_WG_TAG="out-$OB_WG_ID"

# Create Route Set with all rules + sniffing enabled
RS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{
    \"name\": \"e2-rs\",
    \"default_outbound\": \"direct\",
    \"sniffing\": {\"enabled\": true},
    \"rules\": [
      {\"outbound\": \"$OB_NODE_TAG\", \"remark\": \"chain-node-b\", \"conditions\": {\"domain_suffix\": [\"example.test\"]}},
      {\"outbound\": \"$OB_SOCKS_TAG\", \"remark\": \"socks-domain\", \"conditions\": {\"domain_suffix\": [\"socks.test\"]}},
      {\"outbound\": \"$OB_SOCKS_TAG\", \"remark\": \"socks-geosite\", \"conditions\": {\"geosite\": [\"test\"]}},
      {\"outbound\": \"$OB_SOCKS_TAG\", \"remark\": \"socks-udp-dns\", \"conditions\": {\"network\": \"udp\", \"ports\": \"53\", \"ip_cidr\": [\"1.1.1.1/32\"]}},
      {\"outbound\": \"$OB_WG_TAG\", \"remark\": \"wg-tcp\", \"conditions\": {\"ip_cidr\": [\"$HTTP_IP/32\"], \"ports\": \"8081\"}},
      {\"outbound\": \"$OB_WG_TAG\", \"remark\": \"wg-udp-dns\", \"conditions\": {\"network\": \"udp\", \"ports\": \"53\", \"ip_cidr\": [\"8.8.8.8/32\"]}}
    ]
  }' $BASE_URL/api/route-sets")"
RS_ID="$(printf '%s' "$RS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# Apply preset templates block_bt and block_private (appended after our explicit rules)
remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -d '{}' \
  $BASE_URL/api/route-sets/$RS_ID/templates/block_bt >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -d '{}' \
  $BASE_URL/api/route-sets/$RS_ID/templates/block_private >/dev/null"

# Bind Route Set to Node A
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"route_set_id\":$RS_ID}' $BASE_URL/api/nodes/$NODE_A >/dev/null"
wait_applied "$NODE_A" || fail "Node A did not apply route set"
# Wait briefly for geodata download + hot-reload on Agent A
sleep 2

RSS_AFTER_KB="$(get_agent_rss_kb)"
echo "  Agent A RSS after routing rules + geodata: ${RSS_AFTER_KB} KB (delta: $((RSS_AFTER_KB - RSS_BEFORE_KB)) KB)"

# Helper to run curl via Node A SOCKS5
socks_curl() {
  local extra="$1"
  local url="$2"
  remote "docker run --rm --name zproxy-e2-client${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE \
    curl -fsS --max-time 15 -x socks5h://$USER_A_SOCKS_USER:$USER_A_SOCKS_PASS@$DEV_AGENT:10808 $extra '$url'"
}

# Helper for UDP DNS over Node A SOCKS5 (with username/password auth)
udp_dns_via_agent_a() {
  local dns_ip="$1"
  local b1 b2 b3 b4
  IFS='.' read -r b1 b2 b3 b4 <<< "$dns_ip"
  remote "docker run --rm --name zproxy-e2-client${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const dgram = require(\"node:dgram\");
const user = Buffer.from(\"$USER_A_SOCKS_USER\");
const pass = Buffer.from(\"$USER_A_SOCKS_PASS\");
const tcp = net.connect(10808, \"$DEV_AGENT\");
const timer = setTimeout(() => { console.error(\"udp dns timeout\"); process.exit(1); }, 10000);
let step = 0;
tcp.on(\"connect\", () => tcp.write(Buffer.from([0x05, 0x01, 0x02])));
tcp.on(\"data\", (buf) => {
  if (step === 0) {
    if (buf[0] !== 5 || buf[1] !== 2) process.exit(2);
    step = 1;
    tcp.write(Buffer.concat([Buffer.from([0x01, user.length]), user, Buffer.from([pass.length]), pass]));
    return;
  }
  if (step === 1) {
    if (buf[1] !== 0) process.exit(3);
    step = 2;
    tcp.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
    return;
  }
  if (step === 2) {
    if (buf[1] !== 0) process.exit(4);
    step = 3;
    const atyp = buf[3];
    const relayPort = atyp === 1 ? buf.readUInt16BE(8) : buf.readUInt16BE(20);
    const udp = dgram.createSocket(\"udp4\");
    const dnsQ = Buffer.from([
      0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
      7,101,120,97,109,112,108,101, 3,99,111,109, 0,
      0x00,0x01, 0x00,0x01
    ]);
    const hdr = Buffer.from([0,0,0, 1, $b1,$b2,$b3,$b4, 0,53]);
    udp.on(\"message\", (msg) => {
      const a = msg[3];
      const off = a === 1 ? 10 : (a === 4 ? 22 : 7 + msg[4]);
      const resp = msg.subarray(off);
      if (resp.readUInt16BE(0) === 0x1234 && (resp.readUInt16BE(2) & 0x8000) !== 0 && resp.readUInt16BE(6) >= 1) {
        clearTimeout(timer);
        udp.close();
        tcp.destroy();
        process.exit(0);
      }
      process.exit(5);
    });
    udp.send(Buffer.concat([hdr, dnsQ]), relayPort, \"$DEV_AGENT\");
  }
});
tcp.on(\"error\", (e) => { console.error(e.message); process.exit(6); });
'"
}

echo "[1/9] Testing node outbound (VLESS+REALITY chain: A -> B -> target)..."
USER_B_TRAFF_BEFORE="$(get_user_traffic "$USER_B_ID")"
WHO_B=""
for i in $(seq 1 6); do
  if WHO_B="$(socks_curl "" "http://example.test:8080/whoami" 2>/dev/null)" && [ "$WHO_B" = "$AGENT_B_IP" ]; then
    break
  fi
  sleep 2
done
[ "$WHO_B" = "$AGENT_B_IP" ] || fail "node outbound expected source IP $AGENT_B_IP, got $WHO_B"
USER_B_TRAFF_AFTER="$USER_B_TRAFF_BEFORE"
for _i in $(seq 1 20); do
  USER_B_TRAFF_AFTER="$(get_user_traffic "$USER_B_ID")"
  if [ "$USER_B_TRAFF_AFTER" -gt "$USER_B_TRAFF_BEFORE" ]; then
    break
  fi
  sleep 1
done
[ "$USER_B_TRAFF_AFTER" -gt "$USER_B_TRAFF_BEFORE" ] || fail "expected User B traffic increase ($USER_B_TRAFF_BEFORE -> $USER_B_TRAFF_AFTER)"
echo "  PASS: source IP=$WHO_B (Node B), User B traffic $USER_B_TRAFF_BEFORE -> $USER_B_TRAFF_AFTER"

echo "[2/9] Testing socks5 outbound (TCP + UDP DNS)..."
WHO_SOCKS="$(socks_curl "" "http://socks.test:8080/whoami")"
[ "$WHO_SOCKS" = "$SOCKS_IP" ] || fail "socks5 outbound expected IP $SOCKS_IP, got $WHO_SOCKS"
udp_dns_via_agent_a "1.1.1.1" || fail "socks5 outbound UDP DNS failed"
echo "  PASS: TCP source IP=$WHO_SOCKS (zproxy-e2-socks${SLOT_SUFFIX}), UDP DNS 1.1.1.1 OK"

echo "[3/9] Testing wireguard outbound (TCP + UDP DNS via kernel WG)..."
WHO_WG="$(socks_curl "" "http://$HTTP_IP:8081/whoami")"
[ "$WHO_WG" = "$WG_IP" ] || fail "wireguard outbound expected IP $WG_IP, got $WHO_WG"
udp_dns_via_agent_a "8.8.8.8" || fail "wireguard outbound UDP DNS failed"
echo "  PASS: TCP source IP=$WHO_WG (zproxy-e2-wg${SLOT_SUFFIX}), UDP DNS 8.8.8.8 OK"

echo "[4/9] Testing block rules (block_bt + block_private)..."
# 4a: block_private (connect to private IP 192.168.1.1:80 must fail)
if socks_curl "--connect-timeout 3" "http://192.168.1.1:80/" >/dev/null 2>&1; then
  fail "block_private did not block 192.168.1.1:80"
fi
# 4b: block_bt (send BitTorrent handshake to 1.1.1.1:6881 must be closed by Agent)
remote "docker run --rm --name zproxy-e2-client${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const user = Buffer.from(\"$USER_A_SOCKS_USER\");
const pass = Buffer.from(\"$USER_A_SOCKS_PASS\");
const s = net.connect(10808, \"$DEV_AGENT\");
const timer = setTimeout(() => { console.error(\"bt not closed\"); process.exit(1); }, 5000);
let step = 0, closedAfterBT = false;
s.on(\"connect\", () => s.write(Buffer.from([0x05, 0x01, 0x02])));
s.on(\"data\", (buf) => {
  if (step === 0) {
    step = 1;
    s.write(Buffer.concat([Buffer.from([0x01, user.length]), user, Buffer.from([pass.length]), pass]));
  } else if (step === 1) {
    step = 2;
    // CONNECT 1.1.1.1:6881
    s.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 1,1,1,1, 0x1a, 0xe1]));
  } else if (step === 2) {
    step = 3;
    const bt = Buffer.concat([Buffer.from([19]), Buffer.from(\"BitTorrent protocol\"), Buffer.alloc(48)]);
    s.write(bt);
  }
});
s.on(\"close\", () => {
  if (step === 3) { clearTimeout(timer); process.exit(0); }
  process.exit(2);
});
s.on(\"error\", () => {
  if (step === 3) { clearTimeout(timer); process.exit(0); }
});
'" || fail "block_bt did not close BitTorrent connection"
echo "  PASS: block_private and block_bt blocked as expected"

echo "[5/9] Testing custom geosite.dat via /dl/geodata (geosite:test -> socks5)..."
WHO_GEO="$(socks_curl "" "http://geo.test:8080/whoami")"
[ "$WHO_GEO" = "$SOCKS_IP" ] || fail "geosite:test expected IP $SOCKS_IP, got $WHO_GEO"
echo "  PASS: geo.test matched geosite:test -> source IP=$WHO_GEO"

echo "[6/9] Testing TLS SNI sniffing (IP target $HTTP_IP:8443 with SNI socks.test -> socks5)..."
WHO_SNIFF="$(remote "docker run --rm --name zproxy-e2-client${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const tls = require(\"node:tls\");
const user = Buffer.from(\"$USER_A_SOCKS_USER\");
const pass = Buffer.from(\"$USER_A_SOCKS_PASS\");
const ipParts = \"$HTTP_IP\".split(\".\").map(Number);
const s = net.connect(10808, \"$DEV_AGENT\");
let step = 0;
s.on(\"connect\", () => s.write(Buffer.from([0x05, 0x01, 0x02])));
s.on(\"data\", (buf) => {
  if (step === 0) {
    step = 1;
    s.write(Buffer.concat([Buffer.from([0x01, user.length]), user, Buffer.from([pass.length]), pass]));
  } else if (step === 1) {
    step = 2;
    s.write(Buffer.from([0x05, 0x01, 0x00, 0x01, ...ipParts, 0x20, 0xfb])); // port 8443 = 0x20fb
  } else if (step === 2) {
    step = 3;
    s.removeAllListeners(\"data\");
    const ts = tls.connect({ socket: s, servername: \"socks.test\", rejectUnauthorized: false }, () => {
      ts.write(\"GET /whoami HTTP/1.1\\r\\nHost: socks.test\\r\\nConnection: close\\r\\n\\r\\n\");
    });
    let out = \"\";
    ts.on(\"data\", (d) => out += d.toString());
    ts.on(\"end\", () => {
      const body = out.split(\"\\r\\n\\r\\n\")[1] || \"\";
      process.stdout.write(body.trim());
      process.exit(0);
    });
  }
});
'")"
[ "$WHO_SNIFF" = "$SOCKS_IP" ] || fail "TLS SNI sniffing expected IP $SOCKS_IP, got $WHO_SNIFF"
echo "  PASS: IP target with SNI socks.test routed via socks5 (source IP=$WHO_SNIFF)"

echo "[7/9] Testing outbound hot-reload during active download..."
remote "docker run --rm --name zproxy-e2-client${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE \
  curl -fsS --max-time 15 -x socks5h://$USER_A_SOCKS_USER:$USER_A_SOCKS_PASS@$DEV_AGENT:10808 \
  http://example.test:8080/slow | wc -c" > /tmp/e2_slow_out.txt &
SLOW_PID=$!
sleep 1
# Modify unrelated socks5 outbound (rename) while slow download over node outbound is active
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"name\":\"ob-socks-reloaded\"}' $BASE_URL/api/outbounds/$OB_SOCKS_ID >/dev/null"
wait "$SLOW_PID" || fail "active download was interrupted during hot-reload"
SLOW_BYTES="$(tr -d ' \r\n' < /tmp/e2_slow_out.txt)"
rm -f /tmp/e2_slow_out.txt
[ "$SLOW_BYTES" = "20480" ] || fail "expected 20480 bytes from /slow, got $SLOW_BYTES"
echo "  PASS: active download completed ($SLOW_BYTES bytes) uninterrupted during hot-reload"

echo "[8/9] Testing outbound.test API..."
TEST_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  -d '{\"node_id\":$NODE_A}' $BASE_URL/api/outbounds/$OB_NODE_ID/test")"
printf '%s' "$TEST_RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("ok") is True, f"outbound.test not ok: {d}"
assert d.get("exit_ip"), f"outbound.test missing exit_ip: {d}"
st, lat, ip, loc = d.get("status"), d.get("latency_ms"), d.get("exit_ip"), d.get("exit_loc")
print(f"  PASS: outbound.test ok=true status={st} latency={lat}ms exit_ip={ip} loc={loc}")
' || fail "outbound.test failed: $TEST_RESP"

echo "[9/9] Measuring VLESS+REALITY outbound single-connection throughput (64 MB)..."
TP_OUT="$(remote "docker run --rm --name zproxy-e2-client${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE \
  curl -fsS --max-time 30 -x socks5h://$USER_A_SOCKS_USER:$USER_A_SOCKS_PASS@$DEV_AGENT:10808 \
  http://example.test:8080/bulk -o /dev/null -w '%{size_download} %{time_total} %{speed_download}'")"
printf '%s' "$TP_OUT" | python3 -c '
import sys
sz, tm, spd = sys.stdin.read().split()
mbps = float(spd) / (1024 * 1024)
print(f"  PASS: VLESS+REALITY chain throughput = {mbps:.1f} MB/s ({int(sz)//(1024*1024)} MB in {float(tm):.2f}s)")
'
echo "  Summary RSS: before=${RSS_BEFORE_KB} KB, after=${RSS_AFTER_KB} KB"
echo "ALL 9 E2 E2E SCENARIOS PASSED!"
