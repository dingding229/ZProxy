#!/usr/bin/env bash
# X1 Xray 承载协议端到端联调脚本（VLESS / Trojan / VMess / 旧版 Shadowsocks × Xray / sing-box / mihomo）。
# 容器名统一以 zproxy-x1- 开头；测试环境互斥锁由 env.sh 自动获取。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
XRAY_IMAGE="ghcr.io/xtls/xray-core:26.11.9"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.14.8"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
DEST_HOST="www.microsoft.com"
DEST_ADDR="www.microsoft.com:443"
TLS_SNI="x1.zproxy.local"
SHORT_ID="a1b2c3d4"
DL_CONT="zproxy-x1-dl${SLOT_SUFFIX}"
XRAY_CONT="zproxy-x1-xray${SLOT_SUFFIX}"
SINGBOX_CONT="zproxy-x1-singbox${SLOT_SUFFIX}"
MIHOMO_CONT="zproxy-x1-mihomo${SLOT_SUFFIX}"
BAD_SID_CONT="zproxy-x1-bad-sid${SLOT_SUFFIX}"
MIG_XRAY_CONT="zproxy-x1-mig-xray${SLOT_SUFFIX}"
TESTER_CONT="zproxy-x1-tester${SLOT_SUFFIX}"
DOWN_URL="http://${DL_CONT}:8080/__down"

cleanup_clients() {
  remote "docker rm -f $DL_CONT $XRAY_CONT $SINGBOX_CONT $MIHOMO_CONT $BAD_SID_CONT $MIG_XRAY_CONT $TESTER_CONT >/dev/null 2>&1 || true"
}
trap cleanup_clients EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 40 $DEV_AGENT 2>&1 || true" >&2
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

echo "[1/7] Starting fresh master (traffic_interval=3s) & agent..."
cleanup_clients
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/x1 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/x1"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-x1 >/dev/null

ZPROXY_INIT_ADMIN_PASSWORD="$ADMIN_PASS" ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" zproxy-dev-master

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

# Allow direct outbound to reach internal download container $DL_CONT (172.x.x.x)
remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""
remote "docker run -d --name $DL_CONT --network $DEV_NET node:22-bookworm node -e '
const http = require(\"node:http\");
const chunk = Buffer.alloc(65536, 0x61);
http.createServer((req, res) => {
  const u = new URL(req.url, \"http://localhost\");
  let rem = Math.max(0, Math.min(100 * 1024 * 1024, parseInt(u.searchParams.get(\"bytes\") || \"0\", 10) || 0));
  res.writeHead(200, {\"Content-Type\": \"application/octet-stream\", \"Content-Length\": String(rem)});
  (function pump() {
    while (rem > 0) {
      const n = Math.min(rem, chunk.length);
      rem -= n;
      if (!res.write(n === chunk.length ? chunk : chunk.subarray(0, n))) {
        res.once(\"drain\", pump);
        return;
      }
    }
    res.end();
  })();
}).listen(8080, \"0.0.0.0\");
' >/dev/null"

CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-x1-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
ZPROXY_INIT_ADMIN_PASSWORD="$ADMIN_PASS" ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" zproxy-dev-agent

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/7] Creating users A & B, generating REALITY keypair & TLS self-signed cert, creating all 15 X1 inbounds..."
USER_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"x1-user-a\"}' $BASE_URL/api/users")"
USER_B="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"x1-user-b\"}' $BASE_URL/api/users")"

A_ID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
A_UUID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"
A_SSKEY="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"
B_ID="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
B_UUID="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"
B_SSKEY="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"

KP_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/inbounds/reality-keypair")"
PRIV_KEY="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["private_key"])')"
PUB_KEY="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')"

CERT_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"server_name\":\"$TLS_SNI\"}' $BASE_URL/api/inbounds/anytls-selfsigned")"
remote "cat > $DEVDATA/x1/cert.json <<'EOF'
$CERT_JSON
EOF"

# Create all 15 inbounds via Python on remote (clean JSON escaping for PEM certs).
remote "python3 - <<PYEOF
import json, urllib.request, http.cookiejar

with open('$DEVDATA/x1/cert.json') as f:
    cert = json.load(f)
cert_pem = cert['cert_pem']
key_pem = cert['key_pem']

tls_sec = {'type': 'tls', 'cert_pem': cert_pem, 'key_pem': key_pem}
reality_sec = {
    'type': 'reality',
    'reality': {
        'dest': '$DEST_ADDR',
        'server_names': ['$DEST_HOST'],
        'private_key': '$PRIV_KEY',
        'short_ids': ['$SHORT_ID'],
    }
}
none_sec = {'type': 'none'}

inbounds = [
    ('x1-vl-tcp-r',    'vless',       18201, {'flow':'', 'decryption':'none', 'udp':True,  'transport':{'type':'tcp'}, 'security':reality_sec}),
    ('x1-vl-tcp-rv',   'vless',       18202, {'flow':'xtls-rprx-vision', 'decryption':'none', 'udp':True, 'transport':{'type':'tcp'}, 'security':reality_sec}),
    ('x1-vl-tcp-t',    'vless',       18203, {'flow':'', 'decryption':'none', 'udp':False, 'transport':{'type':'tcp'}, 'security':tls_sec}),
    ('x1-vl-tcp-tv',   'vless',       18204, {'flow':'xtls-rprx-vision', 'decryption':'none', 'udp':True, 'transport':{'type':'tcp'}, 'security':tls_sec}),
    ('x1-vl-ws-t',     'vless',       18205, {'flow':'', 'decryption':'none', 'udp':False, 'transport':{'type':'ws','path':'/vless-ws','host':'$TLS_SNI'}, 'security':tls_sec}),
    ('x1-vl-grpc-r',   'vless',       18206, {'flow':'', 'decryption':'none', 'udp':False, 'transport':{'type':'grpc','service_name':'vlessGrpc'}, 'security':reality_sec}),
    ('x1-tr-tcp-t',    'trojan',      18207, {'udp':True,  'transport':{'type':'tcp'}, 'security':tls_sec}),
    ('x1-tr-tcp-r',    'trojan',      18208, {'udp':False, 'transport':{'type':'tcp'}, 'security':reality_sec}),
    ('x1-tr-grpc-r',   'trojan',      18209, {'udp':False, 'transport':{'type':'grpc','service_name':'trojanGrpc'}, 'security':reality_sec}),
    ('x1-vm-tcp',      'vmess',       18210, {'udp':True,  'transport':{'type':'tcp'}, 'security':none_sec}),
    ('x1-vm-tcp-t',    'vmess',       18211, {'udp':False, 'transport':{'type':'tcp'}, 'security':tls_sec}),
    ('x1-vm-ws',       'vmess',       18212, {'udp':False, 'transport':{'type':'ws','path':'/vmess-ws'}, 'security':none_sec}),
    ('x1-vm-ws-t',     'vmess',       18213, {'udp':False, 'transport':{'type':'ws','path':'/vmess-ws-tls','host':'$TLS_SNI'}, 'security':tls_sec}),
    ('x1-ss-aes256',   'shadowsocks', 18214, {'method':'aes-256-gcm', 'udp':True}),
    ('x1-ss-chacha20', 'shadowsocks', 18215, {'method':'chacha20-ietf-poly1305', 'udp':True}),
]

cj = http.cookiejar.MozillaCookieJar('$DEVDATA/cookies.txt')
cj.load(ignore_discard=True, ignore_expires=True)
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

for tag, proto, port, settings in inbounds:
    body = json.dumps({
        'tag': tag, 'protocol': proto, 'listen': '::', 'port': port,
        'settings': settings, 'all_users': True, 'enabled': True,
    }).encode()
    req = urllib.request.Request('$BASE_URL/api/nodes/$NODE_ID/inbounds', data=body, headers={'Content-Type':'application/json'}, method='POST')
    with opener.open(req) as resp:
        assert resp.status == 201, f'failed {tag}: {resp.status}'
print(f'Created {len(inbounds)} inbounds successfully')
PYEOF" || fail "creating 15 inbounds failed"

wait_applied "$NODE_ID" || fail "15 inbounds not applied by agent"

echo "[3/7] Verifying REALITY fallback cert, wrong shortId rejection, and zero fallback traffic..."
AGENT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $DEV_AGENT")"
TOTAL_BEFORE_FB="$(get_total_down)"

FB_OUT="$(remote "docker run --rm --name $TESTER_CONT --network $DEV_NET golang:1.26-bookworm \
  curl -v -sS --max-time 15 --resolve $DEST_HOST:18201:$AGENT_IP -o /dev/null https://$DEST_HOST:18201/ 2>&1 || true")"
printf '%s' "$FB_OUT" | grep -qi "SSL certificate verify ok" || fail "fallback TLS verify to $DEST_HOST failed"
printf '%s' "$FB_OUT" | grep -qi "subject:.*microsoft" || fail "fallback certificate did not match $DEST_HOST"

remote "cat > $DEVDATA/x1/bad-sid.json <<EOF
{
  \"log\": {\"level\": \"warn\"},
  \"inbounds\": [{\"type\":\"socks\",\"tag\":\"in\",\"listen\":\"0.0.0.0\",\"listen_port\":10801}],
  \"outbounds\": [{
    \"type\":\"vless\",\"tag\":\"out\",\"server\":\"$DEV_AGENT\",\"server_port\":18201,\"uuid\":\"$A_UUID\",
    \"tls\":{\"enabled\":true,\"server_name\":\"$DEST_HOST\",\"utls\":{\"enabled\":true,\"fingerprint\":\"chrome\"},\"reality\":{\"enabled\":true,\"public_key\":\"$PUB_KEY\",\"short_id\":\"deadbeef\"}}
  }]
}
EOF"
remote "docker run -d --name $BAD_SID_CONT --network $DEV_NET -v $REMOTE_DIR/$DEVDATA/x1/bad-sid.json:/etc/sing-box/config.json:ro $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2
if remote "docker run --rm --name $TESTER_CONT --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 10 --socks5-hostname $BAD_SID_CONT:10801 -o /dev/null '$DOWN_URL?bytes=100' 2>/dev/null"; then
  fail "wrong shortId should have been rejected"
fi
remote "docker rm -f $BAD_SID_CONT >/dev/null 2>&1 || true"
TOTAL_AFTER_FB="$(get_total_down)"
[ "$TOTAL_AFTER_FB" = "$TOTAL_BEFORE_FB" ] || fail "fallback recorded traffic: $TOTAL_BEFORE_FB -> $TOTAL_AFTER_FB"
echo "  REALITY fallback cert ok, wrong shortId rejected, fallback traffic = 0"

echo "[4/7] Generating multi-combo client configs for Xray ($XRAY_IMAGE), sing-box ($SINGBOX_IMAGE), mihomo ($MIHOMO_IMAGE)..."
remote "python3 - <<PYEOF
import base64, hashlib, json, re

with open('$DEVDATA/x1/cert.json') as f:
    pem = json.load(f)['cert_pem']
b64 = ''.join(re.findall(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', pem, re.S)[0].split())
cert_sha256 = hashlib.sha256(base64.b64decode(b64)).hexdigest()

ua, ub = '$A_UUID', '$B_UUID'
sa, sb = '$A_SSKEY', '$B_SSKEY'
pub, sid = '$PUB_KEY', '$SHORT_ID'
dest_host, tls_sni = '$DEST_HOST', '$TLS_SNI'

# (idx 1..15, name, proto, port, flow, tr, path_or_svc, sec, udp, ss_method)
combos = [
    (1,  'vl-tcp-r',    'vless',  18201, '',                 'tcp',  '',              'reality', True,  ''),
    (2,  'vl-tcp-rv',   'vless',  18202, 'xtls-rprx-vision', 'tcp',  '',              'reality', True,  ''),
    (3,  'vl-tcp-t',    'vless',  18203, '',                 'tcp',  '',              'tls',     False, ''),
    (4,  'vl-tcp-tv',   'vless',  18204, 'xtls-rprx-vision', 'tcp',  '',              'tls',     True,  ''),
    (5,  'vl-ws-t',     'vless',  18205, '',                 'ws',   '/vless-ws',     'tls',     False, ''),
    (6,  'vl-grpc-r',   'vless',  18206, '',                 'grpc', 'vlessGrpc',     'reality', False, ''),
    (7,  'tr-tcp-t',    'trojan', 18207, '',                 'tcp',  '',              'tls',     True,  ''),
    (8,  'tr-tcp-r',    'trojan', 18208, '',                 'tcp',  '',              'reality', False, ''),
    (9,  'tr-grpc-r',   'trojan', 18209, '',                 'grpc', 'trojanGrpc',    'reality', False, ''),
    (10, 'vm-tcp',      'vmess',  18210, '',                 'tcp',  '',              'none',    True,  ''),
    (11, 'vm-tcp-t',    'vmess',  18211, '',                 'tcp',  '',              'tls',     False, ''),
    (12, 'vm-ws',       'vmess',  18212, '',                 'ws',   '/vmess-ws',     'none',    False, ''),
    (13, 'vm-ws-t',     'vmess',  18213, '',                 'ws',   '/vmess-ws-tls', 'tls',     False, ''),
    (14, 'ss-aes256',   'ss',     18214, '',                 'tcp',  '',              'none',    True,  'aes-256-gcm'),
    (15, 'ss-chacha20', 'ss',     18215, '',                 'tcp',  '',              'none',    True,  'chacha20-ietf-poly1305'),
]

# --- 1. Xray config ---
x_in, x_out, x_rules = [], [], []
for idx, name, proto, port, flow, tr, arg, sec, udp, method in combos:
    for ulabel, base_p, uuid_v, ss_v in [('a', 20000, ua, sa), ('b', 21000, ub, sb)]:
        itag = f'in-{ulabel}-{idx}'
        otag = f'out-{ulabel}-{idx}'
        x_in.append({'tag': itag, 'listen': '0.0.0.0', 'port': base_p + idx, 'protocol': 'socks', 'settings': {'udp': True}})
        x_rules.append({'type': 'field', 'inboundTag': [itag], 'outboundTag': otag})
        ss = {}
        if tr == 'tcp':
            ss['network'] = 'raw'
        elif tr == 'ws':
            ss['network'] = 'ws'
            ss['wsSettings'] = {'path': arg, 'host': tls_sni if sec == 'tls' else ''}
        elif tr == 'grpc':
            ss['network'] = 'grpc'
            ss['grpcSettings'] = {'serviceName': arg}
        if sec == 'tls':
            ss['security'] = 'tls'
            ss['tlsSettings'] = {'serverName': tls_sni, 'pinnedPeerCertSha256': cert_sha256}
        elif sec == 'reality':
            ss['security'] = 'reality'
            ss['realitySettings'] = {'fingerprint': 'chrome', 'serverName': dest_host, 'publicKey': pub, 'shortId': sid}
        else:
            ss['security'] = 'none'

        if proto == 'vless':
            uobj = {'id': uuid_v, 'encryption': 'none'}
            if flow: uobj['flow'] = flow
            ob = {'tag': otag, 'protocol': 'vless', 'settings': {'vnext': [{'address': '$DEV_AGENT', 'port': port, 'users': [uobj]}]}, 'streamSettings': ss}
        elif proto == 'trojan':
            ob = {'tag': otag, 'protocol': 'trojan', 'settings': {'servers': [{'address': '$DEV_AGENT', 'port': port, 'password': uuid_v}]}, 'streamSettings': ss}
        elif proto == 'vmess':
            ob = {'tag': otag, 'protocol': 'vmess', 'settings': {'vnext': [{'address': '$DEV_AGENT', 'port': port, 'users': [{'id': uuid_v, 'security': 'auto'}]}]}, 'streamSettings': ss}
        else:
            ob = {'tag': otag, 'protocol': 'shadowsocks', 'settings': {'servers': [{'address': '$DEV_AGENT', 'port': port, 'method': method, 'password': ss_v}]}}
        x_out.append(ob)

with open('$DEVDATA/x1/xray.json', 'w') as f:
    json.dump({'log': {'loglevel': 'warning'}, 'inbounds': x_in, 'outbounds': x_out, 'routing': {'rules': x_rules}}, f)

# --- 2. sing-box config ---
sb_in, sb_out, sb_rules = [], [], []
for idx, name, proto, port, flow, tr, arg, sec, udp, method in combos:
    for ulabel, base_p, uuid_v, ss_v in [('a', 20000, ua, sa), ('b', 21000, ub, sb)]:
        itag = f'in-{ulabel}-{idx}'
        otag = f'out-{ulabel}-{idx}'
        sb_in.append({'type': 'socks', 'tag': itag, 'listen': '0.0.0.0', 'listen_port': base_p + idx})
        sb_rules.append({'inbound': itag, 'outbound': otag})
        ob = {'tag': otag, 'server': '$DEV_AGENT', 'server_port': port}
        if proto == 'vless':
            ob['type'] = 'vless'; ob['uuid'] = uuid_v
            if flow: ob['flow'] = flow
            if udp: ob['packet_encoding'] = 'xudp'
        elif proto == 'trojan':
            ob['type'] = 'trojan'; ob['password'] = uuid_v
        elif proto == 'vmess':
            # Xray-core v26.7.28+ 已移除 VMess NONE/ZERO 加密，而 sing-box 的 auto 在 TLS 下会选用它们；与订阅输出一致改为 aes-128-gcm
            ob['type'] = 'vmess'; ob['uuid'] = uuid_v; ob['security'] = 'aes-128-gcm'; ob['alter_id'] = 0
        else:
            ob['type'] = 'shadowsocks'; ob['method'] = method; ob['password'] = ss_v

        if tr == 'ws':
            ob['transport'] = {'type': 'ws', 'path': arg}
            if sec == 'tls': ob['transport']['headers'] = {'Host': tls_sni}
        elif tr == 'grpc':
            ob['transport'] = {'type': 'grpc', 'service_name': arg}
        if sec == 'tls':
            ob['tls'] = {'enabled': True, 'server_name': tls_sni, 'insecure': True}
        elif sec == 'reality':
            ob['tls'] = {'enabled': True, 'server_name': dest_host, 'utls': {'enabled': True, 'fingerprint': 'chrome'}, 'reality': {'enabled': True, 'public_key': pub, 'short_id': sid}}
        sb_out.append(ob)

with open('$DEVDATA/x1/singbox.json', 'w') as f:
    json.dump({'log': {'level': 'warn'}, 'inbounds': sb_in, 'outbounds': sb_out, 'route': {'rules': sb_rules}}, f)

# --- 3. mihomo config (YAML is a superset of JSON!) ---
mh_in, mh_out = [], []
for idx, name, proto, port, flow, tr, arg, sec, udp, method in combos:
    for ulabel, base_p, uuid_v, ss_v in [('a', 20000, ua, sa), ('b', 21000, ub, sb)]:
        otag = f'out-{ulabel}-{idx}'
        mh_in.append({'name': f'in-{ulabel}-{idx}', 'type': 'socks', 'listen': '0.0.0.0', 'port': base_p + idx, 'udp': True, 'proxy': otag})
        ob = {'name': otag, 'server': '$DEV_AGENT', 'port': port, 'udp': True}
        if proto == 'vless':
            ob['type'] = 'vless'; ob['uuid'] = uuid_v; ob['network'] = tr
            if flow: ob['flow'] = flow
        elif proto == 'trojan':
            ob['type'] = 'trojan'; ob['password'] = uuid_v; ob['network'] = tr
        elif proto == 'vmess':
            ob['type'] = 'vmess'; ob['uuid'] = uuid_v; ob['alterId'] = 0; ob['cipher'] = 'auto'; ob['network'] = tr
        else:
            ob['type'] = 'ss'; ob['cipher'] = method; ob['password'] = ss_v

        if tr == 'ws':
            opts = {'path': arg}
            if sec == 'tls': opts['headers'] = {'Host': tls_sni}
            ob['ws-opts'] = opts
        elif tr == 'grpc':
            ob['grpc-opts'] = {'grpc-service-name': arg}

        if sec == 'tls':
            if proto != 'trojan': ob['tls'] = True
            if proto == 'trojan': ob['sni'] = tls_sni
            else: ob['servername'] = tls_sni
            ob['skip-cert-verify'] = True
        elif sec == 'reality':
            if proto != 'trojan': ob['tls'] = True
            if proto == 'trojan': ob['sni'] = dest_host
            else: ob['servername'] = dest_host
            ob['client-fingerprint'] = 'chrome'
            ob['reality-opts'] = {'public-key': pub, 'short-id': sid}
        mh_out.append(ob)

with open('$DEVDATA/x1/mihomo.yaml', 'w') as f:
    json.dump({'log-level': 'warning', 'allow-lan': True, 'listeners': mh_in, 'proxies': mh_out}, f)

print('Generated configs for xray, sing-box, mihomo')
PYEOF"

remote "docker run -d --name $XRAY_CONT --network $DEV_NET -v $REMOTE_DIR/$DEVDATA/x1/xray.json:/etc/xray/config.json:ro $XRAY_IMAGE run -c /etc/xray/config.json >/dev/null"
remote "docker run -d --name $SINGBOX_CONT --network $DEV_NET -v $REMOTE_DIR/$DEVDATA/x1/singbox.json:/etc/sing-box/config.json:ro $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
remote "docker run -d --name $MIHOMO_CONT --network $DEV_NET -v $REMOTE_DIR/$DEVDATA/x1/mihomo.yaml:/root/.config/mihomo/config.yaml:ro $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
sleep 3

echo "[5/7] Running 15 combinations × 3 clients (TCP 5MB × 2 users + ratio 1.0-1.05 + UDP DNS)..."
COMBO_LIST=(
  "1:vless-tcp-reality:1"
  "2:vless-tcp-reality-vision:1"
  "3:vless-tcp-tls:0"
  "4:vless-tcp-tls-vision:1"
  "5:vless-ws-tls:0"
  "6:vless-grpc-reality:0"
  "7:trojan-tcp-tls:1"
  "8:trojan-tcp-reality:0"
  "9:trojan-grpc-reality:0"
  "10:vmess-tcp:1"
  "11:vmess-tcp-tls:0"
  "12:vmess-ws:0"
  "13:vmess-ws-tls:0"
  "14:ss-aes-256-gcm:1"
  "15:ss-chacha20-ietf-poly1305:1"
)

for client_pair in "xray:$XRAY_CONT" "sing-box:$SINGBOX_CONT" "mihomo:$MIHOMO_CONT"; do
  CNAME="${client_pair%%:*}"
  CHOST="${client_pair##*:}"
  echo "=== Client: $CNAME ==="
  for entry in "${COMBO_LIST[@]}"; do
    IFS=: read -r IDX LABEL HAS_UDP <<<"$entry"
    PORT_A=$((20000 + IDX))
    PORT_B=$((21000 + IDX))

    read -r _ A_DOWN0 <<<"$(get_user_stats "$A_ID")"
    read -r _ B_DOWN0 <<<"$(get_user_stats "$B_ID")"

    remote "docker run --rm --name $TESTER_CONT --network $DEV_NET golang:1.26-bookworm \
      curl -fsS --max-time 60 --socks5-hostname $CHOST:$PORT_A -o /dev/null '$DOWN_URL?bytes=5000000'" \
      || fail "$CNAME/$LABEL: user A 5MB TCP failed"
    remote "docker run --rm --name $TESTER_CONT --network $DEV_NET golang:1.26-bookworm \
      curl -fsS --max-time 60 --socks5-hostname $CHOST:$PORT_B -o /dev/null '$DOWN_URL?bytes=5000000'" \
      || fail "$CNAME/$LABEL: user B 5MB TCP failed"

    a_delta=0; b_delta=0
    for i in $(seq 1 30); do
      read -r _ A_DOWN1 <<<"$(get_user_stats "$A_ID")"
      read -r _ B_DOWN1 <<<"$(get_user_stats "$B_ID")"
      a_delta=$((A_DOWN1 - A_DOWN0))
      b_delta=$((B_DOWN1 - B_DOWN0))
      if [ "$a_delta" -ge 5000000 ] && [ "$b_delta" -ge 5000000 ]; then break; fi
      sleep 1
    done
    [ "$a_delta" -ge 5000000 ] && [ "$a_delta" -le 5250000 ] || fail "$CNAME/$LABEL: userA delta $a_delta out of [5000000,5250000]"
    [ "$b_delta" -ge 5000000 ] && [ "$b_delta" -le 5250000 ] || fail "$CNAME/$LABEL: userB delta $b_delta out of [5000000,5250000]"

    udp_note="-"
    if [ "$HAS_UDP" = "1" ]; then
      read -r AU0 AD0 <<<"$(get_user_stats "$A_ID")"
      udp_dns_via_socks "$CHOST" "$PORT_A" || fail "$CNAME/$LABEL: user A UDP DNS failed"
      udp_dns_via_socks "$CHOST" "$PORT_B" || fail "$CNAME/$LABEL: user B UDP DNS failed"
      uok=0
      for i in $(seq 1 20); do
        read -r AU1 AD1 <<<"$(get_user_stats "$A_ID")"
        if [ "$AU1" -gt "$AU0" ] && [ "$AD1" -gt "$AD0" ]; then uok=1; break; fi
        sleep 1
      done
      [ "$uok" = "1" ] || fail "$CNAME/$LABEL: UDP stats did not increase"
      udp_note="UDP OK (+$((AU1-AU0))B/+$((AD1-AD0))B)"
    fi
    echo "  PASS [$CNAME] $LABEL | A=$a_delta B=$b_delta | $udp_note"
  done
done

echo "[6/7] Verifying reset-credentials & disable user across VLESS(1), Trojan(7), VMess(10), SS(14)..."
remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/users/$A_ID/reset-credentials >/dev/null"
wait_applied "$NODE_ID" || fail "reset-credentials not applied"
for IDX in 1 7 10 14; do
  PORT_A=$((20000 + IDX))
  PORT_B=$((21000 + IDX))
  if remote "docker run --rm --name $TESTER_CONT --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 8 --socks5-hostname $XRAY_CONT:$PORT_A -o /dev/null '$DOWN_URL?bytes=100' 2>/dev/null"; then
    fail "old user A cred on combo $IDX should fail after reset-credentials"
  fi
  remote "docker run --rm --name $TESTER_CONT --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 20 --socks5-hostname $XRAY_CONT:$PORT_B -o /dev/null '$DOWN_URL?bytes=100'" \
    || fail "user B on combo $IDX should still succeed after user A reset"
done
echo "  reset-credentials verified on VLESS/Trojan/VMess/SS"

remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"enabled\":false}' $BASE_URL/api/users/$B_ID >/dev/null"
wait_applied "$NODE_ID" || fail "disable user B not applied"
for IDX in 1 7 10 14; do
  PORT_B=$((21000 + IDX))
  if remote "docker run --rm --name $TESTER_CONT --network $DEV_NET golang:1.26-bookworm \
    curl -fsS --max-time 8 --socks5-hostname $XRAY_CONT:$PORT_B -o /dev/null '$DOWN_URL?bytes=100' 2>/dev/null"; then
    fail "disabled user B on combo $IDX should fail"
  fi
done
echo "  disable user verified on VLESS/Trojan/VMess/SS"

echo "[7/7] Verifying 00003_vless_unify migration (legacy vless_reality -> vless, client stays connected)..."
# Re-enable user B so we have an active UUID to test the migrated inbound
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"enabled\":true}' $BASE_URL/api/users/$B_ID >/dev/null"
wait_applied "$NODE_ID" || fail "re-enable user B not applied"

# Stop master, rebuild a clean schema-v2 DB (00001+00002) preserving admins/sessions/nodes/users + legacy vless_reality row,
# so master startup executes 00003_vless_unify.sql (and any later migrations) cleanly without out-of-order conflicts.
remote "docker stop $DEV_MASTER >/dev/null"
remote "python3 - <<PYEOF
import json, os, sqlite3

def extract_up_sql(path):
    lines = []
    in_up = False
    with open(path) as f:
        for line in f:
            s = line.strip()
            if s.startswith('-- +goose Up'):
                in_up = True
                continue
            if s.startswith('-- +goose Down'):
                break
            if in_up:
                lines.append(line)
    return ''.join(lines)

old_db = '$DEVDATA/master/zproxy.db'
new_db = '$DEVDATA/master/zproxy_v2.db'
if os.path.exists(new_db):
    os.remove(new_db)

src = sqlite3.connect(old_db)
dst = sqlite3.connect(new_db)
dst.executescript(extract_up_sql('migrations/sqlite/00001_init.sql'))
dst.executescript(extract_up_sql('migrations/sqlite/00002_m4b.sql'))
dst.executescript('''
CREATE TABLE goose_db_version (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version_id INTEGER NOT NULL,
    is_applied INTEGER NOT NULL,
    tstamp TIMESTAMP DEFAULT (datetime('now'))
);
INSERT INTO goose_db_version(version_id, is_applied) VALUES (0, 1), (1, 1), (2, 1);
''')

for tbl in ('admins', 'sessions', 'nodes', 'users', 'settings'):
    cols_dst = [r[1] for r in dst.execute(f'PRAGMA table_info({tbl})')]
    cols_src = [r[1] for r in src.execute(f'PRAGMA table_info({tbl})')]
    common = [c for c in cols_dst if c in cols_src]
    col_list = ','.join(common)
    placeholders = ','.join(['?'] * len(common))
    rows = src.execute(f'SELECT {col_list} FROM {tbl}').fetchall()
    if rows:
        dst.executemany(f'INSERT INTO {tbl}({col_list}) VALUES({placeholders})', rows)

legacy = json.dumps({
    'flow': '',
    'dest': '$DEST_ADDR',
    'server_names': ['$DEST_HOST'],
    'private_key': '$PRIV_KEY',
    'short_ids': ['$SHORT_ID'],
    'udp': True,
})
dst.execute('''INSERT INTO inbounds(node_id, tag, protocol, listen, port, settings_json, all_users, enabled, sort, created_at, updated_at)
               VALUES(?, 'legacy-vr', 'vless_reality', '::', 18299, ?, 1, 1, 99, 1, 1)''', ($NODE_ID, legacy))
dst.execute('UPDATE nodes SET revision = revision + 1 WHERE id = ?', ($NODE_ID,))
dst.commit()
src.close()
dst.close()

for suffix in ('', '-wal', '-shm'):
    p = old_db + suffix
    if os.path.exists(p):
        os.remove(p)
os.rename(new_db, old_db)
PYEOF"

ZPROXY_INIT_ADMIN_PASSWORD="$ADMIN_PASS" ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" zproxy-dev-master

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not recover after migration test"
  sleep 1
done

# Verify migrated row via API
MIG_INBS="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NODE_ID/inbounds'")"
printf '%s' "$MIG_INBS" | python3 -c "
import json, sys
inbs = json.load(sys.stdin)['inbounds']
m = [i for i in inbs if i['tag'] == 'legacy-vr'][0]
assert m['protocol'] == 'vless', m
assert m['settings']['transport']['type'] == 'tcp', m
assert m['settings']['security']['type'] == 'reality', m
assert m['public_key'] == '$PUB_KEY', m
" || fail "legacy-vr was not migrated to vless cleanly: $MIG_INBS"

wait_applied "$NODE_ID" || fail "migrated inbound not applied by agent"

# Verify original client config connects through migrated port 18299
remote "cat > $DEVDATA/x1/mig-xray.json <<EOF
{
  \"log\": {\"loglevel\": \"warning\"},
  \"inbounds\": [{\"tag\":\"in\",\"listen\":\"0.0.0.0\",\"port\":10801,\"protocol\":\"socks\",\"settings\":{\"udp\":true}}],
  \"outbounds\": [{
    \"tag\":\"out\",\"protocol\":\"vless\",
    \"settings\":{\"vnext\":[{\"address\":\"$DEV_AGENT\",\"port\":18299,\"users\":[{\"id\":\"$B_UUID\",\"encryption\":\"none\"}]}]},
    \"streamSettings\":{\"network\":\"raw\",\"security\":\"reality\",\"realitySettings\":{\"fingerprint\":\"chrome\",\"serverName\":\"$DEST_HOST\",\"publicKey\":\"$PUB_KEY\",\"shortId\":\"$SHORT_ID\"}}
  }]
}
EOF"
remote "docker run -d --name $MIG_XRAY_CONT --network $DEV_NET -v $REMOTE_DIR/$DEVDATA/x1/mig-xray.json:/etc/xray/config.json:ro $XRAY_IMAGE run -c /etc/xray/config.json >/dev/null"
sleep 2
remote "docker run --rm --name $TESTER_CONT --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname $MIG_XRAY_CONT:10801 -o /dev/null '$DOWN_URL?bytes=10000'" \
  || fail "migrated legacy-vr inbound failed client connectivity"
echo "  migration 00003 verified end-to-end"

cleanup_clients
echo "PASS"
