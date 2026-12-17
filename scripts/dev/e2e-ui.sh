#!/usr/bin/env bash
# U1 前端冒烟回归脚本（支持多槽位 ZPROXY_SLOT_AWARE=1，在测试服务器容器内运行）。
# 启动本槽位的 D2 单镜像（master + nginx 前端）+ 1 个在线 Agent，通过 API 写入全量种子数据，
# 再运行 Playwright 容器遍历 web/src/router.tsx 中的所有路由（桌面 1440x900 + 移动 390x844）及 3 条关键交互。
set -euo pipefail
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-ui-smoke-2026"
SFX="${SLOT_SUFFIX:-}"
NET_NAME="zproxy-ui-net${SFX}"
C_WEB="zproxy-ui-web${SFX}"
C_AGENT="zproxy-ui-agent${SFX}"
C_PW="zproxy-ui-pw${SFX}"
C_SEED="zproxy-ui-seed${SFX}"
PW_IMAGE="mcr.microsoft.com/playwright:v1.52.0-noble"
PY_IMAGE="python:3.12-slim-bookworm"
TS="$(date +%Y%m%d-%H%M%S)"
SHOT_DIR_REL=".devdata/ui-smoke/${TS}"

cleanup() {
  remote "docker rm -f $C_WEB $C_AGENT $C_PW $C_SEED >/dev/null 2>&1 || true
    docker network rm $NET_NAME >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- $C_WEB logs ---" >&2
  remote "docker logs --tail 60 $C_WEB 2>&1 || true" >&2
  echo "--- $C_AGENT logs ---" >&2
  remote "docker logs --tail 60 $C_AGENT 2>&1 || true" >&2
  exit 1
}

echo "[1/5] Syncing source, preparing D2 image & agent binary..."
cleanup
remote "rm -rf $DEVDATA/ui && mkdir -p $DEVDATA/ui/master $DEVDATA/ui/agent $DEVDATA/ui/agent-data $SHOT_DIR_REL"
if [[ -n "${UI_SMOKE_IMAGE:-}" ]]; then
  D2_IMAGE="$UI_SMOKE_IMAGE"
  "$(dirname "$0")/sync.sh" >/dev/null
  echo "  Using prebuilt D2 image: $D2_IMAGE"
else
  D2_IMAGE="zproxy:dev"
  "$(dirname "$0")/image.sh" dev e2e-ui >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-ui >/dev/null

echo "[2/5] Starting slot-isolated master+web ($C_WEB) on $NET_NAME..."
remote "docker network create $NET_NAME >/dev/null"

remote "docker run -d --name $C_WEB --network $NET_NAME --network-alias zproxy-ui-web \
  --read-only --tmpfs /run/zproxy:size=32m \
  -v \"\$(pwd)/$DEVDATA/ui/master:/var/lib/zproxy\" \
  -e ZPROXY_BASE_PATH=/ \
  $D2_IMAGE >/dev/null"

remote "docker run -d --name $C_SEED --network $NET_NAME $PY_IMAGE sleep 300 >/dev/null"

remote "docker exec $C_SEED python3 -c '
import time, urllib.request
for _ in range(40):
    try:
        if urllib.request.urlopen(\"http://zproxy-ui-web:8080/healthz\", timeout=2).status == 200:
            print(\"master+web healthy\")
            raise SystemExit(0)
    except Exception:
        time.sleep(0.5)
raise SystemExit(1)
'" || fail "$C_WEB did not become healthy"
setup_admin_from_logs_via_exec "$C_WEB" "$C_SEED" "http://zproxy-ui-web:8080" "$ADMIN_PASS" || fail "setup admin failed"

echo "[3/5] Seeding data via real APIs (nodes, users, cert, all protocols, forwards, relay, outbound, route-set)..."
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
    try:
        with op.open(r, timeout=15) as resp:
            raw = resp.read().decode()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raise RuntimeError(f'{method} {path} -> HTTP {e.code}: {e.read().decode()}')

api('POST', '/api/auth/login', {'username': 'admin', 'password': '$ADMIN_PASS'})

# 1. 节点：主节点（稍后连上 Agent）+ 中转节点 + 长名称 IPv6 节点（验证无横向滚动）
n1 = api('POST', '/api/nodes', {'name': 'ui-node-1', 'address': '10.99.0.1'})
nid1, tok1 = n1['node']['id'], n1['token']
n2 = api('POST', '/api/nodes', {'name': 'ui-relay-node', 'address': '10.99.0.2'})
nid2 = n2['node']['id']
api('POST', '/api/nodes', {'name': 'ui-node-long-hostname-tokyo-edge-01', 'address': '2400:cb00:2048:1::c629:d7a2'})

# 2. 2 个用户（附带长备注更新，产生长详情审计记录）
u1 = api('POST', '/api/users', {'name': 'ui-user-1', 'note': 'initial-note'})
u2 = api('POST', '/api/users', {'name': 'ui-user-2', 'note': 'second-user'})
uid1, uid2 = u1['id'], u2['id']
api('PUT', f'/api/users/{uid2}', {'note': 'very-long-audit-note-for-ux4-no-horizontal-scroll-verification-across-1280-1440-390-viewports'})
api('PUT', f'/api/users/{uid1}/portal', {'login_enabled': True, 'password': 'uiuserpass123'})
api('POST', '/api/sub-security/bans', {'ip': '1.1.1.42', 'reason': 'ui-smoke-sub-ban', 'duration_min': 120})

# 2b. 1 个探测目标（验证线路质量矩阵与节点延迟图）
api('POST', '/api/probe-targets', {'name': 'Cloudflare', 'kind': 'custom', 'addr': '1.1.1.1:443', 'enabled': True})

# 3. 1 张自签证书
cert = api('POST', '/api/certificates/selfsigned', {'name': 'ui-self-cert', 'domains': ['ui.local.test'], 'days': 365})
cert_id = cert['certificate']['id'] if 'certificate' in cert else cert['id']
self_pem = api('POST', '/api/inbounds/anytls-selfsigned', {'server_name': 'ui.local.test'})
cert_pem, key_pem = self_pem['cert_pem'], self_pem['key_pem']

# 4. 每种已落地协议各建 1 个入站
inb_vless = api('POST', f'/api/nodes/{nid1}/inbounds', {
    'tag': 'ui-vless', 'protocol': 'vless', 'listen': '::', 'port': 18101,
    'settings': {'transport': {'type': 'tcp'}, 'security': {'type': 'none'}},
})
inb_vless_id = inb_vless['inbound']['id'] if 'inbound' in inb_vless else inb_vless['id']

api('POST', f'/api/nodes/{nid1}/inbounds', {
    'tag': 'ui-trojan', 'protocol': 'trojan', 'listen': '::', 'port': 18102,
    'settings': {'transport': {'type': 'tcp'}, 'security': {'type': 'tls', 'cert_pem': cert_pem, 'key_pem': key_pem}},
})
api('POST', f'/api/nodes/{nid1}/inbounds', {
    'tag': 'ui-vmess', 'protocol': 'vmess', 'listen': '::', 'port': 18103,
    'settings': {'transport': {'type': 'tcp'}, 'security': {'type': 'none'}},
})
api('POST', f'/api/nodes/{nid1}/inbounds', {
    'tag': 'ui-ss', 'protocol': 'shadowsocks', 'listen': '::', 'port': 18104,
    'settings': {'method': 'aes-256-gcm', 'udp': True},
})
api('POST', f'/api/nodes/{nid1}/inbounds', {
    'tag': 'ui-socks5', 'protocol': 'socks5', 'listen': '::', 'port': 18105,
    'settings': {'udp': True},
})
api('POST', f'/api/nodes/{nid1}/inbounds', {
    'tag': 'ui-ss2022', 'protocol': 'ss2022', 'listen': '::', 'port': 18106,
    'settings': {'method': '2022-blake3-aes-256-gcm', 'server_key': base64.b64encode(os.urandom(32)).decode(), 'udp': True},
})
api('POST', f'/api/nodes/{nid1}/inbounds', {
    'tag': 'ui-anytls', 'protocol': 'anytls', 'listen': '::', 'port': 18107,
    'settings': {'security': 'tls', 'cert_pem': cert_pem, 'key_pem': key_pem},
})
api('POST', f'/api/nodes/{nid1}/inbounds', {
    'tag': 'ui-hy2', 'protocol': 'hysteria2', 'listen': '::', 'port': 18108,
    'settings': {'cert_pem': cert_pem, 'key_pem': key_pem},
})
api('POST', f'/api/nodes/{nid1}/inbounds', {
    'tag': 'ui-snell', 'protocol': 'snell', 'access_log': True, 'listen': '::', 'port': 30700,
    'settings': {'version': 6, 'mode': 'default', 'port_range_start': 30700, 'port_range_end': 30705},
})

# 5. 2 条中转转发（1 条用于详情页与保留，1 条用于交互测试删除）
inb_landing2 = api('POST', f'/api/nodes/{nid2}/inbounds', {
    'tag': 'ui-landing-socks', 'protocol': 'socks5', 'listen': '::', 'port': 18299,
    'settings': {'udp': False},
})
fwd1 = api('POST', '/api/forwards', {
    'node_id': nid1, 'relay_inbound_id': inb_landing2['id'], 'name': 'ui-fwd-keep', 'listen': '::', 'port': 18120,
    'network': 'tcp',
})
fwd1_id = fwd1['id']
api('POST', '/api/forwards', {
    'node_id': nid1, 'relay_inbound_id': inb_landing2['id'], 'name': 'ui-fwd-del', 'listen': '::', 'port': 18121,
    'network': 'tcp',
})

# 6. 1 个中转入口（ui-relay-node -> ui-vless）
api('POST', f'/api/inbounds/{inb_vless_id}/relays', {
    'items': [{'node_id': nid2, 'port': 18200, 'name': 'ui-smoke-relay'}],
})

# 6b. 1 个种子套餐并绑定给 uid1（包含全部订阅节点，便于套餐页与用户详情页展示）
all_sns = api('GET', '/api/sub-nodes').get('sub_nodes', [])
seed_plan = api('POST', '/api/plans', {
    'name': 'ui-seed-plan',
    'quota_bytes': 107374182400,
    'period_kind': 'monthly',
    'reset_day': 1,
    'count_mode': 'both',
    'multiplier': 1.0,
    'duration_days': 30,
    'sub_node_ids': [x['id'] for x in all_sns],
})
api('POST', f'/api/users/{uid1}/plans', {'plan_id': seed_plan['id']})

# 7. 1 个出站 + 1 个路由方案（E2）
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
        'remark': 'ui-smoke-rule',
    }],
})
rset_id = rset['route_set']['id'] if 'route_set' in rset else rset['id']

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

echo "[4/5] Starting online Agent ($C_AGENT) with NET_ADMIN + dropbear + listeners..."
PG_UI_IMG="zproxy-dev-pg-ui:local"
remote "mkdir -p $DEVDATA/ui/pg-img \$(dirname '$LOCK_ROOT/build.lock') && \
  flock -w 600 '$LOCK_ROOT/build.lock' docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null && \
  cat > $DEVDATA/ui/pg-img/Dockerfile <<'EOF'
FROM zproxy-dev-agent:local
RUN set -eux; \
  apt-get update; \
  apt-get install -y --no-install-recommends dropbear-bin python3; \
  rm -rf /var/lib/apt/lists/*
EOF
  flock -w 600 '$LOCK_ROOT/build.lock' docker build -q -t $PG_UI_IMG $DEVDATA/ui/pg-img >/dev/null"

remote "cat > $DEVDATA/ui/agent/config.yaml <<EOF
master_url: http://zproxy-ui-web:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF
cat > $DEVDATA/ui/agent/start.sh <<'SHEOF'
#!/bin/sh
set -eu
mkdir -p /etc/dropbear
dropbear -R -p 22
python3 - <<'PY' &
import socket, threading
def srv(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(('::', port))
    s.listen(32)
    while True:
        c, _ = s.accept()
        c.close()
for p in (8080, 9090):
    threading.Thread(target=srv, args=(p,), daemon=True).start()
threading.Event().wait()
PY
exec /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml
SHEOF
chmod 755 $DEVDATA/ui/agent/start.sh"

remote "docker run -d --name $C_AGENT --network $NET_NAME --cap-add NET_ADMIN \
  -v \"\$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-amd64:/usr/local/bin/zproxy-agent:ro\" \
  -v \"\$(pwd)/$DEVDATA/ui/agent:/etc/zproxy-agent:ro\" \
  -v \"\$(pwd)/$DEVDATA/ui/agent-data:/var/lib/zproxy-agent\" \
  $PG_UI_IMG /etc/zproxy-agent/start.sh >/dev/null"

remote "docker exec -i $C_SEED python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-ui-web:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(30):
    d = json.loads(op.open(BASE+'/api/nodes/$NODE_ID').read().decode())
    if d.get('online'):
        print('agent online on node_id=$NODE_ID')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(1)
PYEOF" || fail "agent did not come online"

# 7b. 为 IPBLOCK2 真实后端 UI 冒烟写入 2 条带统计的屏蔽条目与 2 条候选（would_block + known_user）
remote "python3 - <<'PYEOF'
import json, sqlite3, time
db = sqlite3.connect('$DEVDATA/ui/master/zproxy.db')
now = int(time.time())
db.execute(
    'INSERT OR REPLACE INTO ip_blocks (prefix, remark, source, reason, all_nodes, enabled, expires_at, hit_count, hit_packets, last_hit_at, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, 1, 1, ?, 14, 128, ?, ?, ?, ?)',
    ('203.0.113.42/32', 'IPBLOCK2 校验', 'manual', '', now + 86400, now - 60, 'admin', now - 3600, now - 60),
)
db.execute(
    'INSERT OR REPLACE INTO ip_blocks (prefix, remark, source, reason, all_nodes, enabled, expires_at, hit_count, hit_packets, last_hit_at, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, 1, 1, 0, 5, 40, ?, ?, ?, ?)',
    ('2001:db8::1/128', 'IPv6 单地址', 'auto', '窗口内累计认证失败 25 次', now - 20, 'auto', now - 1800, now - 20),
)
db.execute(
    'INSERT OR REPLACE INTO ip_block_candidates (prefix, node_id, node_name, verdict, fail_count, port_count, trigger_count, users_json, reason, first_seen, last_seen) VALUES (?, ?, ?, ?, 28, 9, 2, ?, ?, ?, ?)',
    ('203.0.113.88/32', $NODE_ID, 'ui-node-1', 'would_block', '[]', '窗口内累计认证失败 28 次', now - 600, now - 30),
)
users_json = json.dumps([{'id': 1, 'name': 'ui-user-1'}, {'id': 2, 'name': 'ui-user-2'}], ensure_ascii=False)
db.execute(
    'INSERT OR REPLACE INTO ip_block_candidates (prefix, node_id, node_name, verdict, fail_count, port_count, trigger_count, users_json, reason, first_seen, last_seen) VALUES (?, ?, ?, ?, 22, 1, 1, ?, ?, ?, ?)',
    ('2001:db8:abcd::/64', $NODE_ID, 'ui-node-1', 'known_user', users_json, '已知老用户 IP 保护', now - 300, now - 15),
)
# 为 IPLIST1 真实后端预览与查 IP 写入已知用户来源 IP（1.1.1.42/43 属 AS13335 Cloudflare）
db.execute(
    'INSERT OR REPLACE INTO known_client_ips (ip, user_id, ip_prefix64, last_seen) VALUES (?, 1, ?, ?)',
    ('1.1.1.42', '', now - 60),
)
db.execute(
    'INSERT OR REPLACE INTO known_client_ips (ip, user_id, ip_prefix64, last_seen) VALUES (?, 2, ?, ?)',
    ('1.1.1.43', '', now - 120),
)
# 为 PORTGUARD1 真实后端卡片展示写入 1 条拦截记录
db.execute(
    'INSERT OR REPLACE INTO node_port_guard_drops (node_id, proto, port, ip, count, last_at) VALUES (?, ?, ?, ?, ?, ?)',
    ($NODE_ID, 'tcp', 9090, '203.0.113.88', 15, now - 20),
)
db.commit()
db.close()
PYEOF"

echo "[5/5] Running Playwright UI smoke suite ($PW_IMAGE)..."
remote "docker run --rm --name $C_PW --network $NET_NAME \
  -v \"\$(pwd):/src:ro\" \
  -v \"\$(pwd)/$SHOT_DIR_REL:/shots\" \
  -e UI_SMOKE_BASE_URL=http://zproxy-ui-web:8080 \
  -e UI_SMOKE_ADMIN_USER=admin \
  -e UI_SMOKE_ADMIN_PASS='$ADMIN_PASS' \
  -e UI_SMOKE_ROUTER_FILE=/src/web/src/router.tsx \
  -e UI_SMOKE_SCREENSHOT_DIR=/shots \
  -e UI_SMOKE_SEED_IDS='$SEED_IDS_CLEAN' \
  -e UI_SMOKE_DISABLE_WHITELIST='${UI_SMOKE_DISABLE_WHITELIST:-0}' \
  -e UI_SMOKE_EXTRA_ROUTES='${UI_SMOKE_EXTRA_ROUTES:-}' \
  $PW_IMAGE bash -lc '
    npm --prefix /tmp/pw install --no-save playwright-core@1.52.0 >/dev/null 2>&1
    NODE_PATH=/tmp/pw/node_modules node /src/scripts/dev/ui-smoke/smoke.mjs
  '"
