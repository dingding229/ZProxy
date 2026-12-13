#!/usr/bin/env bash
# X2 端到端联调脚本：
#   - XHTTP 四模式 × (none via nginx h2c | tls | reality)
#   - VLESS Encryption (tcp | xhttp)
#   - #12 上下行分离（经 nginx 上行、经同节点 REALITY 回落至 XHTTP 下行，验证流量仅记入 XHTTP 入站、REALITY 不重复计数）
# 客户端：Xray 26.11.9、mihomo v1.19.34（sing-box 不支持 XHTTP/ENC）。
# 支持 D1 多槽位并发（ZPROXY_SLOT_AWARE=1）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
XRAY_IMAGE="ghcr.io/xtls/xray-core:26.11.9"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
NGINX_IMAGE="nginx:1.27-alpine"
DEST_HOST="www.microsoft.com"
DEST_ADDR="www.microsoft.com:443"
TLS_SNI="x2.zproxy.local"
SHORT_ID="a1b2c3d4"

NGINX_CTR="zproxy-x2-nginx${SLOT_SUFFIX}"
XRAY_CTR="zproxy-x2-xray${SLOT_SUFFIX}"
MIHOMO_CTR="zproxy-x2-mihomo${SLOT_SUFFIX}"
TESTER_CTR="zproxy-x2-tester${SLOT_SUFFIX}"

cleanup_clients() {
  remote "docker rm -f $NGINX_CTR $XRAY_CTR $MIHOMO_CTR $TESTER_CTR >/dev/null 2>&1 || true"
}
trap cleanup_clients EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ($DEV_MASTER) ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ($DEV_AGENT) ---" >&2
  remote "docker logs --tail 40 $DEV_AGENT 2>&1 || true" >&2
  echo "--- nginx logs ($NGINX_CTR) ---" >&2
  remote "docker logs --tail 30 $NGINX_CTR 2>&1 || true" >&2
  echo "--- xray logs ($XRAY_CTR) ---" >&2
  remote "docker logs --tail 30 $XRAY_CTR 2>&1 || true" >&2
  echo "--- mihomo logs ($MIHOMO_CTR) ---" >&2
  remote "docker logs --tail 30 $MIHOMO_CTR 2>&1 || true" >&2
  exit 1
}

wait_applied() {
  local node_id="$1"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS --max-time 15 -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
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
  ov="$(remote "curl -fsS --max-time 15 -b $DEVDATA/cookies.txt $BASE_URL/api/stats/overview")"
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

get_inbound_traffic() {
  local inb_id="$1"
  local tr
  tr="$(remote "curl -fsS --max-time 15 -b $DEVDATA/cookies.txt '$BASE_URL/api/stats/traffic?inbound_id=$inb_id&granularity=hour'")"
  printf '%s' "$tr" | python3 -c '
import json, sys
d = json.load(sys.stdin)
pts = d.get("points") or []
print(sum(p.get("up", 0) for p in pts), sum(p.get("down", 0) for p in pts))
'
}

echo "[1/7] Starting fresh master (slot=$ZPROXY_SLOT, traffic_interval=3s) & agent..."
cleanup_clients
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/x2 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/x2"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-x2 >/dev/null

ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" zproxy-dev-master

for i in $(seq 1 30); do
  if remote "curl -fsS --max-time 10 $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS --max-time 15 -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

CREATE_NODE="$(remote "curl -fsS --max-time 15 -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-x2-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" zproxy-dev-agent

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS --max-time 15 -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/7] Creating user, generating REALITY / TLS / VLESS-ENC keypairs, creating 16 X2 inbounds (incl. #12 split)..."
USER_A="$(remote "curl -fsS --max-time 15 -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"x2-user-a\"}' $BASE_URL/api/users")"
A_ID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
A_UUID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"

KP_JSON="$(remote "curl -fsS --max-time 15 -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/inbounds/reality-keypair")"
PRIV_KEY="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["private_key"])')"
PUB_KEY="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')"

ENC_JSON="$(remote "curl -fsS --max-time 15 -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"mode\":\"x25519\"}' $BASE_URL/api/inbounds/vless-enc-keypair")"
ENC_DEC="$(printf '%s' "$ENC_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["decryption"])')"
ENC_CLI="$(printf '%s' "$ENC_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["encryption"])')"

CERT_JSON="$(remote "curl -fsS --max-time 15 -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"server_name\":\"$TLS_SNI\"}' $BASE_URL/api/inbounds/anytls-selfsigned")"
remote "cat > $DEVDATA/x2/cert.json <<'EOF'
$CERT_JSON
EOF"

SPLIT_IDS="$(remote "python3 - <<PYEOF
import json, urllib.request, urllib.error, http.cookiejar

with open('$DEVDATA/x2/cert.json') as f:
    cert = json.load(f)
cert_pem = cert['cert_pem']
key_pem = cert['key_pem']

with open('$DEVDATA/x2/tls.crt', 'w') as f:
    f.write(cert_pem)
with open('$DEVDATA/x2/tls.key', 'w') as f:
    f.write(key_pem)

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

# 12 XHTTP combos (4 modes x none/tls/reality) + 2 ENC combos (tcp & xhttp)
inbounds = [
    # Plaintext XHTTP (fronted by nginx h2c)
    ('x2-xh-none-auto',      18301, {'decryption':'none', 'udp':True, 'transport':{'type':'xhttp','mode':'auto','path':'/xh-auto'},      'security':none_sec}),
    ('x2-xh-none-packet',    18302, {'decryption':'none', 'udp':True, 'transport':{'type':'xhttp','mode':'packet-up','path':'/xh-pkt'},  'security':none_sec}),
    ('x2-xh-none-stream-up', 18303, {'decryption':'none', 'udp':True, 'transport':{'type':'xhttp','mode':'stream-up','path':'/xh-sup'},  'security':none_sec}),
    ('x2-xh-none-stream-one',18304, {'decryption':'none', 'udp':True, 'transport':{'type':'xhttp','mode':'stream-one','path':'/xh-sone'},'security':none_sec}),
    # TLS XHTTP
    ('x2-xh-tls-auto',       18305, {'decryption':'none', 'udp':True, 'transport':{'type':'xhttp','mode':'auto','path':'/xh-auto','host':'$TLS_SNI'},      'security':tls_sec}),
    ('x2-xh-tls-packet',     18306, {'decryption':'none', 'udp':True, 'transport':{'type':'xhttp','mode':'packet-up','path':'/xh-pkt','host':'$TLS_SNI'},  'security':tls_sec}),
    ('x2-xh-tls-stream-up',  18307, {'decryption':'none', 'udp':True, 'transport':{'type':'xhttp','mode':'stream-up','path':'/xh-sup','host':'$TLS_SNI'},  'security':tls_sec}),
    ('x2-xh-tls-stream-one', 18308, {'decryption':'none', 'udp':True, 'transport':{'type':'xhttp','mode':'stream-one','path':'/xh-sone','host':'$TLS_SNI'},'security':tls_sec}),
    # REALITY XHTTP
    ('x2-xh-r-auto',         18309, {'decryption':'none', 'udp':True, 'transport':{'type':'xhttp','mode':'auto','path':'/xh-auto','host':'$DEST_HOST'},      'security':reality_sec}),
    ('x2-xh-r-packet',       18310, {'decryption':'none', 'udp':True, 'transport':{'type':'xhttp','mode':'packet-up','path':'/xh-pkt','host':'$DEST_HOST'},  'security':reality_sec}),
    ('x2-xh-r-stream-up',    18311, {'decryption':'none', 'udp':True, 'transport':{'type':'xhttp','mode':'stream-up','path':'/xh-sup','host':'$DEST_HOST'},  'security':reality_sec}),
    ('x2-xh-r-stream-one',   18312, {'decryption':'none', 'udp':True, 'transport':{'type':'xhttp','mode':'stream-one','path':'/xh-sone','host':'$DEST_HOST'},'security':reality_sec}),
    # VLESS Encryption (TCP + XHTTP)
    ('x2-enc-tcp',           18313, {'decryption':'$ENC_DEC', 'udp':True, 'transport':{'type':'tcp'}, 'security':none_sec}),
    ('x2-enc-xhttp',         18314, {'decryption':'$ENC_DEC', 'udp':True, 'transport':{'type':'xhttp','mode':'auto','path':'/xh-enc'}, 'security':none_sec}),
]

cj = http.cookiejar.MozillaCookieJar('$DEVDATA/cookies.txt')
cj.load(ignore_discard=True, ignore_expires=True)
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

for tag, port, settings in inbounds:
    body = json.dumps({
        'tag': tag, 'protocol': 'vless', 'listen': '::', 'port': port,
        'settings': settings, 'enabled': True,
    }).encode()
    req = urllib.request.Request('$BASE_URL/api/nodes/$NODE_ID/inbounds', data=body, headers={'Content-Type':'application/json'}, method='POST')
    with opener.open(req) as resp:
        assert resp.status == 201, f'failed {tag}: {resp.status}'
        d = json.loads(resp.read().decode())
        if tag == 'x2-xh-none-auto':
            assert len(d.get('warnings', [])) >= 1, f'expected loopback warning on {tag}: {d}'
        if tag == 'x2-enc-tcp':
            assert d.get('vless_encryption') == '$ENC_CLI', f'expected vless_encryption on detail: {d}'

# #12 Split: Create REALITY download inbound (18320) without fallbacks, then XHTTP inbound (18321) bound to it.
body = json.dumps({
    'tag': 'x2-split-reality', 'protocol': 'vless', 'listen': '::', 'port': 18320,
    'settings': {'decryption': 'none', 'udp': True, 'transport': {'type': 'tcp'}, 'security': reality_sec}, 'enabled': True,
}).encode()
req = urllib.request.Request('$BASE_URL/api/nodes/$NODE_ID/inbounds', data=body, headers={'Content-Type':'application/json'}, method='POST')
with opener.open(req) as resp:
    assert resp.status == 201
    split_reality_id = json.loads(resp.read().decode())['id']

body = json.dumps({
    'tag': 'x2-split-xhttp', 'protocol': 'vless', 'listen': '::', 'port': 18321,
    'settings': {'decryption': 'none', 'udp': True, 'transport': {'type': 'xhttp', 'mode': 'packet-up', 'path': '/xh-split'}, 'security': none_sec},
    'xhttp_split': {'download_inbound_id': split_reality_id, 'cdn_host': '$TLS_SNI', 'cdn_port': 18443},
    'access_log': True, 'enabled': True,
}).encode()
req = urllib.request.Request('$BASE_URL/api/nodes/$NODE_ID/inbounds', data=body, headers={'Content-Type':'application/json'}, method='POST')
with opener.open(req) as resp:
    assert resp.status == 201
    split_xhttp_id = json.loads(resp.read().decode())['id']

# Verify master auto-added fallback rule to x2-split-reality
req = urllib.request.Request(f'$BASE_URL/api/inbounds/{split_reality_id}')
with opener.open(req) as resp:
    rd = json.loads(resp.read().decode())
    fbs = rd.get('settings', {}).get('fallbacks') or []
    assert len(fbs) == 1 and fbs[0].get('alpn', '') == '' and fbs[0].get('dest') == '127.0.0.1:18321' and fbs[0].get('xver') == 2, f'unexpected auto fallbacks: {fbs}'

# Verify deleting referenced REALITY returns 409 inbound_in_use
try:
    req = urllib.request.Request(f'$BASE_URL/api/inbounds/{split_reality_id}', headers={'Content-Type':'application/json'}, method='DELETE')
    opener.open(req)
    assert False, 'expected 409 inbound_in_use'
except urllib.error.HTTPError as e:
    assert e.code == 409, f'expected 409, got {e.code}'
    err_body = json.loads(e.read().decode())
    assert err_body.get('error', {}).get('code') == 'inbound_in_use', f'unexpected 409 body: {err_body}'

# Verify list endpoint redacts both decryption and vless_encryption
req = urllib.request.Request('$BASE_URL/api/nodes/$NODE_ID/inbounds')
with opener.open(req) as resp:
    raw_list = resp.read().decode()
    assert '$ENC_DEC' not in raw_list, 'list leaked decryption!'
    assert '$ENC_CLI' not in raw_list, 'list leaked vless_encryption!'
print(f'{split_xhttp_id} {split_reality_id}')
PYEOF")" || fail "creating X2 inbounds failed"

read -r SPLIT_XHTTP_ID SPLIT_REALITY_ID <<<"$SPLIT_IDS"
echo "Created 16 X2 inbounds (split_xhttp=$SPLIT_XHTTP_ID, split_reality=$SPLIT_REALITY_ID) & verified auto-fallback + 409 + redaction"

bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-x2-plan" "$A_ID" "$B_ID" >/dev/null
wait_applied "$NODE_ID" || fail "X2 inbounds not applied"

echo "[3/7] Starting $NGINX_CTR ($NGINX_IMAGE) with h2c grpc_pass for plaintext XHTTP & #12 uplink..."
remote "cat > $DEVDATA/x2/nginx.conf <<EOF
events {}
http {
  server {
    listen 18443 ssl;
    http2 on;
    server_name $TLS_SNI;
    ssl_certificate /etc/nginx/tls.crt;
    ssl_certificate_key /etc/nginx/tls.key;
    client_max_body_size 0;
    grpc_read_timeout 315s;
    grpc_send_timeout 5m;

    location /xh-auto {
      grpc_pass grpc://$DEV_AGENT:18301;
    }
    location /xh-pkt {
      grpc_pass grpc://$DEV_AGENT:18302;
    }
    location /xh-sup {
      grpc_pass grpc://$DEV_AGENT:18303;
    }
    location /xh-sone {
      grpc_pass grpc://$DEV_AGENT:18304;
    }
    location /xh-split {
      grpc_pass grpc://$DEV_AGENT:18321;
    }
  }
}
EOF"
remote "docker run -d --name $NGINX_CTR --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/x2/nginx.conf:/etc/nginx/nginx.conf:ro \
  -v $REMOTE_DIR/$DEVDATA/x2/tls.crt:/etc/nginx/tls.crt:ro \
  -v $REMOTE_DIR/$DEVDATA/x2/tls.key:/etc/nginx/tls.key:ro \
  $NGINX_IMAGE >/dev/null"
sleep 2

echo "[4/7] Starting Xray ($XRAY_IMAGE) & mihomo ($MIHOMO_IMAGE) clients..."
remote "python3 - <<PYEOF
import base64, hashlib, json, re

with open('$DEVDATA/x2/tls.crt') as f:
    pem = f.read()
b64 = ''.join(re.findall(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', pem, re.S)[0].split())
cert_sha256 = hashlib.sha256(base64.b64decode(b64)).hexdigest()

ua = '$A_UUID'
pub, sid = '$PUB_KEY', '$SHORT_ID'
dest_host, tls_sni = '$DEST_HOST', '$TLS_SNI'
enc_cli = '$ENC_CLI'
agent_host = '$DEV_AGENT'
nginx_host = '$NGINX_CTR'

# (idx, name, host_addr, port, transport, mode, path, sec, enc)
combos = [
    (1,  'xhttp-none-auto-via-nginx',       nginx_host, 18443, 'xhttp', 'auto',       '/xh-auto', 'tls',     'none'),
    (2,  'xhttp-none-packet-up-via-nginx',  nginx_host, 18443, 'xhttp', 'packet-up',  '/xh-pkt',  'tls',     'none'),
    (3,  'xhttp-none-stream-up-via-nginx',  nginx_host, 18443, 'xhttp', 'stream-up',  '/xh-sup',  'tls',     'none'),
    (4,  'xhttp-none-stream-one-via-nginx', nginx_host, 18443, 'xhttp', 'stream-one', '/xh-sone', 'tls',     'none'),
    (5,  'xhttp-tls-auto',                  agent_host, 18305, 'xhttp', 'auto',       '/xh-auto', 'tls',     'none'),
    (6,  'xhttp-tls-packet-up',             agent_host, 18306, 'xhttp', 'packet-up',  '/xh-pkt',  'tls',     'none'),
    (7,  'xhttp-tls-stream-up',             agent_host, 18307, 'xhttp', 'stream-up',  '/xh-sup',  'tls',     'none'),
    (8,  'xhttp-tls-stream-one',            agent_host, 18308, 'xhttp', 'stream-one', '/xh-sone', 'tls',     'none'),
    (9,  'xhttp-reality-auto',              agent_host, 18309, 'xhttp', 'auto',       '/xh-auto', 'reality', 'none'),
    (10, 'xhttp-reality-packet-up',         agent_host, 18310, 'xhttp', 'packet-up',  '/xh-pkt',  'reality', 'none'),
    (11, 'xhttp-reality-stream-up',         agent_host, 18311, 'xhttp', 'stream-up',  '/xh-sup',  'reality', 'none'),
    (12, 'xhttp-reality-stream-one',        agent_host, 18312, 'xhttp', 'stream-one', '/xh-sone', 'reality', 'none'),
    (13, 'vless-enc-tcp',                   agent_host, 18313, 'tcp',   '',           '',         'none',    enc_cli),
    (14, 'vless-enc-xhttp',                 agent_host, 18314, 'xhttp', 'auto',       '/xh-enc',  'none',    enc_cli),
]

# Xray client config
x_in, x_out, x_rules = [], [], []
for idx, name, addr, port, tr, mode, path, sec, enc in combos:
    itag, otag = f'in-{idx}', f'out-{idx}'
    x_in.append({'tag': itag, 'listen': '0.0.0.0', 'port': 20000 + idx, 'protocol': 'socks', 'settings': {'udp': True}})
    x_rules.append({'type': 'field', 'inboundTag': [itag], 'outboundTag': otag})
    ss = {}
    if tr == 'tcp':
        ss['network'] = 'raw'
    else:
        ss['network'] = 'xhttp'
        xhs = {'path': path, 'mode': mode}
        if sec == 'tls': xhs['host'] = tls_sni
        elif sec == 'reality': xhs['host'] = dest_host
        ss['xhttpSettings'] = xhs
    if sec == 'tls':
        ss['security'] = 'tls'
        ss['tlsSettings'] = {'serverName': tls_sni, 'pinnedPeerCertSha256': cert_sha256}
    elif sec == 'reality':
        ss['security'] = 'reality'
        ss['realitySettings'] = {'fingerprint': 'chrome', 'serverName': dest_host, 'publicKey': pub, 'shortId': sid}
    else:
        ss['security'] = 'none'
    x_out.append({
        'tag': otag, 'protocol': 'vless',
        'settings': {'vnext': [{'address': addr, 'port': port, 'users': [{'id': ua, 'encryption': enc}]}]},
        'streamSettings': ss,
    })

# Combo #15 (#12 Split): uplink -> nginx:18443 (TLS), downloadSettings -> agent:18320 (REALITY -> fallback -> 127.0.0.1:18321)
x_in.append({'tag': 'in-15', 'listen': '0.0.0.0', 'port': 20015, 'protocol': 'socks', 'settings': {'udp': True}})
x_rules.append({'type': 'field', 'inboundTag': ['in-15'], 'outboundTag': 'out-15'})
x_out.append({
    'tag': 'out-15', 'protocol': 'vless',
    'settings': {'vnext': [{'address': nginx_host, 'port': 18443, 'users': [{'id': ua, 'encryption': 'none'}]}]},
    'streamSettings': {
        'network': 'xhttp',
        'security': 'tls',
        'tlsSettings': {'serverName': tls_sni, 'pinnedPeerCertSha256': cert_sha256},
        'xhttpSettings': {
            'host': tls_sni,
            'path': '/xh-split',
            'mode': 'packet-up',
            'extra': {
                'downloadSettings': {
                    'address': agent_host,
                    'port': 18320,
                    'network': 'xhttp',
                    'security': 'reality',
                    'realitySettings': {'fingerprint': 'chrome', 'serverName': dest_host, 'publicKey': pub, 'shortId': sid},
                    'xhttpSettings': {'host': dest_host, 'path': '/xh-split', 'mode': 'packet-up'},
                }
            },
        },
    },
})

with open('$DEVDATA/x2/xray.json', 'w') as f:
    json.dump({'log': {'loglevel': 'warning'}, 'inbounds': x_in, 'outbounds': x_out, 'routing': {'rules': x_rules}}, f)

# mihomo client config
mh_in, mh_out = [], []
for idx, name, addr, port, tr, mode, path, sec, enc in combos:
    otag = f'out-{idx}'
    mh_in.append({'name': f'in-{idx}', 'type': 'socks', 'listen': '0.0.0.0', 'port': 20000 + idx, 'udp': True, 'proxy': otag})
    ob = {'name': otag, 'type': 'vless', 'server': addr, 'port': port, 'uuid': ua, 'network': tr, 'udp': True}
    if enc != 'none':
        ob['encryption'] = enc
    if tr == 'xhttp':
        xopts = {'path': path, 'mode': mode}
        if sec == 'tls': xopts['host'] = tls_sni
        elif sec == 'reality': xopts['host'] = dest_host
        ob['xhttp-opts'] = xopts
    if sec == 'tls':
        ob['tls'] = True
        ob['servername'] = tls_sni
        ob['skip-cert-verify'] = True
    elif sec == 'reality':
        ob['tls'] = True
        ob['servername'] = dest_host
        ob['client-fingerprint'] = 'chrome'
        ob['reality-opts'] = {'public-key': pub, 'short-id': sid}
    mh_out.append(ob)

with open('$DEVDATA/x2/mihomo.yaml', 'w') as f:
    json.dump({'log-level': 'warning', 'allow-lan': True, 'listeners': mh_in, 'proxies': mh_out}, f)
print('Generated X2 configs for xray (15 combos incl. #12 split) & mihomo (14 combos)')
PYEOF"

remote "docker run -d --name $XRAY_CTR --network $DEV_NET -v $REMOTE_DIR/$DEVDATA/x2/xray.json:/etc/xray/config.json:ro $XRAY_IMAGE run -c /etc/xray/config.json >/dev/null"
remote "docker run -d --name $MIHOMO_CTR --network $DEV_NET -v $REMOTE_DIR/$DEVDATA/x2/mihomo.yaml:/root/.config/mihomo/config.yaml:ro $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
sleep 3

echo "[5/7] Running 14 combinations × 2 clients (Xray & mihomo, 5MB TCP + ratio 1.0-1.05)..."
COMBO_LIST=(
  "1:xhttp-none-auto-via-nginx"
  "2:xhttp-none-packet-up-via-nginx"
  "3:xhttp-none-stream-up-via-nginx"
  "4:xhttp-none-stream-one-via-nginx"
  "5:xhttp-tls-auto"
  "6:xhttp-tls-packet-up"
  "7:xhttp-tls-stream-up"
  "8:xhttp-tls-stream-one"
  "9:xhttp-reality-auto"
  "10:xhttp-reality-packet-up"
  "11:xhttp-reality-stream-up"
  "12:xhttp-reality-stream-one"
  "13:vless-enc-tcp"
  "14:vless-enc-xhttp"
)

for client_pair in "xray:$XRAY_CTR" "mihomo:$MIHOMO_CTR"; do
  CNAME="${client_pair%%:*}"
  CHOST="${client_pair##*:}"
  echo "=== Client: $CNAME ==="
  for entry in "${COMBO_LIST[@]}"; do
    IDX="${entry%%:*}"
    LABEL="${entry##*:}"
    PORT_A=$((20000 + IDX))

    read -r _ A_DOWN0 <<<"$(get_user_stats "$A_ID")"
    remote "docker run --rm --name $TESTER_CTR --network $DEV_NET golang:1.26-bookworm \
      curl -fsS --max-time 60 --socks5-hostname $CHOST:$PORT_A -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
      || fail "$CNAME/$LABEL: 5MB TCP failed"

    a_delta=0
    for i in $(seq 1 30); do
      read -r _ A_DOWN1 <<<"$(get_user_stats "$A_ID")"
      a_delta=$((A_DOWN1 - A_DOWN0))
      if [ "$a_delta" -ge 5000000 ]; then break; fi
      sleep 1
    done
    [ "$a_delta" -ge 5000000 ] && [ "$a_delta" -le 5250000 ] || fail "$CNAME/$LABEL: delta $a_delta out of [5000000,5250000]"
    echo "  PASS [$CNAME] $LABEL | A=$a_delta"
  done
done

echo "[6/7] Running #12 XHTTP Split (uplink via nginx h2c, downlink via REALITY fallback, 5MB TCP + no double counting)..."
read -r _ XH_DOWN0 <<<"$(get_inbound_traffic "$SPLIT_XHTTP_ID")"
read -r RL_UP0 RL_DOWN0 <<<"$(get_inbound_traffic "$SPLIT_REALITY_ID")"

remote "docker run --rm --name $TESTER_CTR --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 60 --socks5-hostname $XRAY_CTR:20015 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
  || fail "xray/#12-xhttp-split: 5MB TCP failed"

xh_delta=0
for i in $(seq 1 30); do
  read -r _ XH_DOWN1 <<<"$(get_inbound_traffic "$SPLIT_XHTTP_ID")"
  xh_delta=$((XH_DOWN1 - XH_DOWN0))
  if [ "$xh_delta" -ge 5000000 ]; then break; fi
  sleep 1
done
read -r RL_UP1 RL_DOWN1 <<<"$(get_inbound_traffic "$SPLIT_REALITY_ID")"
rl_up_delta=$((RL_UP1 - RL_UP0))
rl_down_delta=$((RL_DOWN1 - RL_DOWN0))

[ "$xh_delta" -ge 5000000 ] && [ "$xh_delta" -le 5250000 ] || fail "#12 split xhttp inbound delta $xh_delta out of [5000000,5250000]"
[ "$rl_up_delta" -eq 0 ] && [ "$rl_down_delta" -eq 0 ] || fail "#12 split reality inbound double-counted: up=$rl_up_delta down=$rl_down_delta"

XRAY_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $XRAY_CTR")"
[ -n "$XRAY_IP" ] || fail "could not determine $XRAY_CTR IP"
SSE_ACCESS="$(remote "curl -sS -N --max-time 8 -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NODE_ID/logs?source=access&lines=50' || true")"
SRC_CHECK="$(printf '%s' "$SSE_ACCESS" | python3 -c "
import json, sys
want_prefix = '$XRAY_IP:'
sources = []
total_lines = 0
for raw_sse in sys.stdin:
    line = raw_sse.strip()
    if not line.startswith('data:'):
        continue
    try:
        chunk = json.loads(line[5:].strip())
    except Exception:
        continue
    for raw in (chunk.get('lines') or []):
        total_lines += 1
        try:
            rec = json.loads(raw)
        except Exception:
            continue
        if rec.get('inbound') == 'x2-split-xhttp' or rec.get('inbound_tag') == 'x2-split-xhttp':
            src = rec.get('source', '')
            sources.append(src)
            if src.startswith(want_prefix):
                print(src)
                sys.exit(0)
print('MISMATCH:' + ','.join(sources) + '|ALL=' + str(total_lines))
sys.exit(1)
")" || fail "#12 split source IP check failed (expected $XRAY_IP:*, got $SRC_CHECK)"
echo "  PASS [xray] #12-xhttp-split (nginx up + reality fallback xver=2 down) | xhttp_down=$xh_delta reality_up=$rl_up_delta reality_down=$rl_down_delta source=$SRC_CHECK"

echo "[7/7] Cleaning up X2 containers..."
cleanup_clients
echo "PASS"
