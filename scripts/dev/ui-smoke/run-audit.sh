#!/usr/bin/env bash
# UIPOLISH1 全站截图执行脚本（before / after 复用），仅占用 1 个测试槽位。
# 用法：scripts/dev/ui-smoke/run-audit.sh [before|after]
set -euo pipefail
PHASE="${1:-before}"
ZPROXY_SLOT_AWARE=1
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/../env.sh"

ADMIN_PASS="zproxy-ui-smoke-2026"
SFX="${SLOT_SUFFIX:-}"
NET_NAME="zproxy-uiaudit-net${SFX}"
C_WEB="zproxy-uiaudit-web${SFX}"
C_AGENT="zproxy-uiaudit-agent${SFX}"
C_PW="zproxy-uiaudit-pw${SFX}"
C_SEED="zproxy-uiaudit-seed${SFX}"
PW_IMAGE="mcr.microsoft.com/playwright:v1.52.0-noble"
PY_IMAGE="python:3.12-slim-bookworm"
OUT_REL=".devdata/ui-audit/${PHASE}"

cleanup() {
  remote "docker rm -f $C_WEB $C_AGENT $C_PW $C_SEED >/dev/null 2>&1 || true
    docker network rm $NET_NAME >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  remote "docker logs --tail 40 $C_WEB 2>&1 || true" >&2
  exit 1
}

echo "[1/5] Preparing image & workspace (phase=$PHASE, slot=${ZPROXY_SLOT:-0})..."
cleanup
remote "rm -rf $DEVDATA/uiaudit $OUT_REL && mkdir -p $DEVDATA/uiaudit/master $DEVDATA/uiaudit/agent $DEVDATA/uiaudit/agent-data $OUT_REL"
if [[ -n "${UI_SMOKE_IMAGE:-}" ]]; then
  D2_IMAGE="$UI_SMOKE_IMAGE"
  "$SCRIPT_DIR/../sync.sh" >/dev/null
  echo "  Using prebuilt image: $D2_IMAGE"
else
  D2_IMAGE="zproxy:dev-uipolish-${PHASE}"
  "$SCRIPT_DIR/../image.sh" "dev-uipolish-${PHASE}" e2e-ui >/dev/null
fi
"$SCRIPT_DIR/../build.sh" e2e-ui >/dev/null

echo "[2/5] Starting master+web ($C_WEB)..."
remote "docker network create $NET_NAME >/dev/null"
remote "docker run -d --name $C_WEB --network $NET_NAME --network-alias zproxy-ui-web \
  --read-only --tmpfs /run/zproxy:size=32m \
  -v \"\$(pwd)/$DEVDATA/uiaudit/master:/var/lib/zproxy\" \
  -e ZPROXY_BASE_PATH=/ \
  $D2_IMAGE >/dev/null"

remote "docker run -d --name $C_SEED --network $NET_NAME $PY_IMAGE sleep 300 >/dev/null"
remote "docker exec $C_SEED python3 -c '
import time, urllib.request
for _ in range(40):
    try:
        if urllib.request.urlopen(\"http://zproxy-ui-web:8080/healthz\", timeout=2).status == 200:
            raise SystemExit(0)
    except Exception:
        time.sleep(0.5)
raise SystemExit(1)
'" || fail "$C_WEB did not become healthy"
setup_admin_from_logs_via_exec "$C_WEB" "$C_SEED" "http://zproxy-ui-web:8080" "$ADMIN_PASS" || fail "setup admin failed"

echo "[3/5] Seeding data..."
SEED_JSON="$(remote "docker exec -i $C_SEED python3 - <<'PYEOF'
import base64, http.cookiejar, json, os, urllib.error, urllib.request

BASE = 'http://zproxy-ui-web:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

def api(method, path, data=None):
    b = json.dumps(data).encode() if data is not None else None
    r = urllib.request.Request(BASE + path, data=b, method=method, headers={
        'Content-Type': 'application/json',
        'X-ZProxy-Request': '1',
    })
    with op.open(r, timeout=15) as resp:
        raw = resp.read().decode()
        return json.loads(raw) if raw else {}

api('POST', '/api/auth/login', {'username': 'admin', 'password': '$ADMIN_PASS'})

n1 = api('POST', '/api/nodes', {'name': 'ui-node-1', 'address': '10.99.0.1'})
nid1, tok1 = n1['node']['id'], n1['token']
n2 = api('POST', '/api/nodes', {'name': 'ui-relay-node', 'address': '10.99.0.2'})
nid2 = n2['node']['id']

u1 = api('POST', '/api/users', {'name': 'ui-user-1', 'note': 'initial-note'})
u2 = api('POST', '/api/users', {'name': 'ui-user-2', 'note': 'second-user'})
uid1, uid2 = u1['id'], u2['id']
api('PUT', f'/api/users/{uid1}/portal', {'login_enabled': True, 'password': 'uiuserpass123'})
api('POST', '/api/sub-security/bans', {'ip': '1.1.1.42', 'reason': 'ui-audit-sub-ban', 'duration_min': 120})
api('POST', '/api/probe-targets', {'name': 'Cloudflare', 'kind': 'custom', 'addr': '1.1.1.1:443', 'enabled': True})

cert = api('POST', '/api/certificates/selfsigned', {'name': 'ui-self-cert', 'domains': ['ui.local.test'], 'days': 365})
cert_id = cert['certificate']['id'] if 'certificate' in cert else cert['id']
self_pem = api('POST', '/api/inbounds/anytls-selfsigned', {'server_name': 'ui.local.test'})
cert_pem, key_pem = self_pem['cert_pem'], self_pem['key_pem']

inb_vless = api('POST', f'/api/nodes/{nid1}/inbounds', {
    'tag': 'ui-vless', 'protocol': 'vless', 'listen': '::', 'port': 18101,
    'settings': {'transport': {'type': 'tcp'}, 'security': {'type': 'none'}},
    'user_ids': [uid1, uid2],
})
inb_vless_id = inb_vless['inbound']['id'] if 'inbound' in inb_vless else inb_vless['id']

api('POST', f'/api/nodes/{nid1}/inbounds', {
    'tag': 'ui-anytls', 'protocol': 'anytls', 'listen': '::', 'port': 18107,
    'settings': {'security': 'tls', 'cert_pem': cert_pem, 'key_pem': key_pem},
    'user_ids': [uid1],
})

fwd1 = api('POST', '/api/forwards', {
    'node_id': nid1, 'name': 'ui-fwd-keep', 'listen': '::', 'port': 18120,
    'network': 'tcp', 'targets': [{'addr': '1.1.1.1:80', 'weight': 1}], 'balance': 'roundrobin',
})
fwd1_id = fwd1['id']

outb = api('POST', '/api/outbounds', {
    'name': 'ui-out-socks',
    'type': 'socks5',
    'settings': {'server': '127.0.0.1', 'port': 1080},
})
outb_id = outb['outbound']['id'] if 'outbound' in outb else outb['id']

rset = api('POST', '/api/route-sets', {
    'name': 'ui-route-set',
    'default_outbound': 'direct',
    'domain_strategy': 'as_is',
    'rules': [{
        'enabled': True,
        'outbound': f'out-{outb_id}',
        'conditions': {'domain_suffix': ['example.com']},
        'remark': 'ui-audit-rule',
    }],
})
rset_id = rset['route_set']['id'] if 'route_set' in rset else rset['id']

try:
    sn_ids = [s['id'] for s in (api('GET', '/api/sub-nodes').get('sub_nodes') or [])]
    p = api('POST', '/api/plans', {'name': '标准套餐', 'quota_bytes': 100 * 1024**3, 'default_duration_days': 30, 'sub_node_ids': sn_ids})
    api('POST', f'/api/users/{uid1}/plans', {'plan_id': p['id']})
except Exception:
    pass
try:
    api('POST', '/api/access-rules', {'name': '屏蔽广告域名', 'match_type': 'domain_suffix', 'pattern': 'ads.example.com', 'action': 'block', 'scope_type': 'global', 'priority': 10})
except Exception:
    pass

print(json.dumps({
    'node_id': nid1,
    'token': tok1,
    'user_id': uid1,
    'inbound_id': inb_vless_id,
    'forward_id': fwd1_id,
    'certificate_id': cert_id,
    'outbound_id': outb_id,
    'route_set_id': rset_id,
}))
PYEOF")"

NODE_ID="$(printf '%s' "$SEED_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node_id"])')"
NODE_TOKEN="$(printf '%s' "$SEED_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
SEED_IDS_CLEAN="$(printf '%s' "$SEED_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); d.pop("token", None); print(json.dumps(d))')"

echo "[4/5] Starting online Agent ($C_AGENT)..."
remote "cat > $DEVDATA/uiaudit/agent/config.yaml <<EOF
master_url: http://zproxy-ui-web:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

remote "docker run -d --name $C_AGENT --network $NET_NAME \
  -v \"\$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-amd64:/usr/local/bin/zproxy-agent:ro\" \
  -v \"\$(pwd)/$DEVDATA/uiaudit/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro\" \
  -v \"\$(pwd)/$DEVDATA/uiaudit/agent-data:/var/lib/zproxy-agent\" \
  debian:bookworm-slim /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

remote "docker exec -i $C_SEED python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-ui-web:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(30):
    d = json.loads(op.open(BASE+'/api/nodes/$NODE_ID').read().decode())
    if d.get('online'):
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(1)
PYEOF" || fail "agent did not come online"

echo "[5/5] Capturing full-site audit screenshots ($PHASE)..."
remote "docker run --rm --name $C_PW --network $NET_NAME \
  -v \"\$(pwd):/src:ro\" \
  -v \"\$(pwd)/$OUT_REL:/shots\" \
  -e UI_SMOKE_BASE_URL=http://zproxy-ui-web:8080 \
  -e UI_SMOKE_ADMIN_USER=admin \
  -e UI_SMOKE_ADMIN_PASS='$ADMIN_PASS' \
  -e UI_SMOKE_SCREENSHOT_DIR=/shots \
  -e UI_SMOKE_SEED_IDS='$SEED_IDS_CLEAN' \
  -e UI_AUDIT_PHASE='$PHASE' \
  $PW_IMAGE bash -lc '
    npm --prefix /tmp/pw install --no-save playwright-core@1.52.0 >/dev/null 2>&1
    NODE_PATH=/tmp/pw/node_modules node /src/scripts/dev/ui-smoke/audit-shots.mjs
  '"

echo "Pulling screenshots to local $ROOT/$OUT_REL ..."
mkdir -p "$ROOT/$OUT_REL"
rsync -az --delete -e "ssh -F $SSH_CONFIG" "$REMOTE:$REMOTE_DIR/$OUT_REL/" "$ROOT/$OUT_REL/"
echo "DONE: $ROOT/$OUT_REL/index.md"
