#!/usr/bin/env bash
# TOPOUI1 真实流量拓扑 UI 联调脚本（支持多槽位 ZPROXY_SLOT_AWARE=1）：
#   - 仅使用 zproxy- 前缀容器与网络，不使用 --network host
#   - 拓扑：单镜像 Master+Web + 2 台真实 Agent（Demo Entry -> Demo Landing）+ 1 个无 Agent 外部转发容器（nftables DNAT+MASQUERADE）
#     + Echo 目标 + 3 个真实客户端（直连 / 经中转 / 经外部入口）持续产生流量
#   - 浏览器登录后台（不 mock 任何接口）校验并截图：
#     a) 拓扑图：两台服务器卡片（IPv4 完整显示）、中转连线正常与真实延迟、外部入口条
#     b) 显示访客来源：直连用户真实客户端 IP、外部入口用户「未知（经外部入口）」、外部服务器 IP 不泄露为访客 IP、合计一致
#     c) 选中外部入口用户：高亮对应外部入口条
#     d) 链路详情点「立即检测」成功并更新状态/延迟/检测时间
#     e) 停掉落地 Agent 后，链路变为故障且服务器显示离线与故障原因
#     f) 订阅节点路径追踪（外部入口 → 中转 → 落地）逐跳正确
#     g) 1440 浅色、1440 深色、390 全图截图
set -euo pipefail
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-topoui-pass-2026"
SFX="${SLOT_SUFFIX:-}"
NET_NAME="zproxy-topoui1-net${SFX}"
C_WEB="zproxy-topoui1-web${SFX}"
C_SEED="zproxy-topoui1-seed${SFX}"
C_ENTRY="zproxy-topoui1-entry${SFX}"
C_LAND="zproxy-topoui1-land${SFX}"
C_EXT="zproxy-topoui1-ext${SFX}"
C_ECHO="zproxy-topoui1-echo${SFX}"
C_DIRECT="zproxy-topoui1-cdirect${SFX}"
C_RELAY="zproxy-topoui1-crelay${SFX}"
C_CEXT="zproxy-topoui1-cext${SFX}"
C_PW="zproxy-topoui1-pw${SFX}"

PW_IMAGE="mcr.microsoft.com/playwright:v1.52.0-noble"
PY_IMAGE="python:3.12-slim-bookworm"
DATA_DIR="$DEVDATA/topoui1"
SHOT_DIR_REL=".devdata/topoui1"

ECHO_PORT=19301
LAND_SOCKS_PORT=19308
ENTRY_FWD_PORT=19310
EXT_LAND_PORT=19320
EXT_ENTRY_PORT=19321

cleanup() {
  remote "docker rm -f $C_PW $C_DIRECT $C_RELAY $C_CEXT $C_EXT $C_ECHO $C_ENTRY $C_LAND $C_SEED $C_WEB >/dev/null 2>&1 || true
    docker network rm $NET_NAME >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- $C_WEB logs ---" >&2
  remote "docker logs --tail 40 $C_WEB 2>&1 || true" >&2
  echo "--- $C_ENTRY logs ---" >&2
  remote "docker logs --tail 25 $C_ENTRY 2>&1 || true" >&2
  echo "--- $C_LAND logs ---" >&2
  remote "docker logs --tail 25 $C_LAND 2>&1 || true" >&2
  exit 1
}

start_agent() {
  local ctr="$1" cfg_dir="$2" data_dir="$3" token="$4"
  remote "mkdir -p $cfg_dir $data_dir && cat > $cfg_dir/config.yaml <<EOF
master_url: http://zproxy-topoui1-web:8080
token: $token
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
  remote "docker run -d --name $ctr --network $NET_NAME \
    -v \"\$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-amd64:/usr/local/bin/zproxy-agent:ro\" \
    -v \"\$(pwd)/$cfg_dir:/etc/zproxy-agent:ro\" \
    -v \"\$(pwd)/$data_dir:/var/lib/zproxy-agent\" \
    zproxy-dev-agent:local /usr/local/bin/zproxy-agent -config /etc/zproxy-agent/config.yaml >/dev/null"
}

start_socks_client() {
  local ctr="$1" host="$2" port="$3" suser="$4" spass="$5" tag="$6"
  remote "docker run -d --name $ctr --network $NET_NAME $NODE_IMAGE node -e '
const net = require(\"node:net\");
const sock = net.connect($port, \"$host\", () => {
  sock.write(Buffer.from([0x05, 0x01, 0x02]));
});
let step = 0;
const payload = Buffer.alloc(2048, \"A\");
sock.on(\"data\", () => {
  if (step === 0) {
    step = 1;
    const u = Buffer.from(\"$suser\");
    const p = Buffer.from(\"$spass\");
    sock.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
  } else if (step === 1) {
    step = 2;
    const ipParts = \"$ECHO_IP\".split(\".\").map(Number);
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE($ECHO_PORT, 0);
    sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x01]), Buffer.from(ipParts), portBuf]));
  } else if (step === 2) {
    step = 3;
    sock.write(\"HELLO_${tag}\\n\");
    setInterval(() => { try { sock.write(payload); } catch {} }, 400);
  }
});
sock.on(\"error\", () => {});
setInterval(() => {}, 60000);
'" >/dev/null
}

echo "[1/7] 准备单镜像与 Agent 二进制（槽位 ${ZPROXY_SLOT}）…"
cleanup
remote "rm -rf $DATA_DIR $SHOT_DIR_REL && mkdir -p $DATA_DIR/master $SHOT_DIR_REL"
if [[ -n "${UI_SMOKE_IMAGE:-}" ]]; then
  D2_IMAGE="$UI_SMOKE_IMAGE"
  "$(dirname "$0")/sync.sh" >/dev/null
  echo "  Using prebuilt D2 image: $D2_IMAGE"
else
  D2_IMAGE="zproxy:dev"
  "$(dirname "$0")/image.sh" dev e2e-topoui1 >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-topoui1 >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"

echo "[2/7] 启动隔离网络、单镜像 Master+Web 与 Echo 目标…"
remote "docker network create $NET_NAME >/dev/null"
remote "docker run -d --name $C_WEB --network $NET_NAME --network-alias zproxy-topoui1-web \
  --read-only --tmpfs /run/zproxy:size=32m \
  -v \"\$(pwd)/$DATA_DIR/master:/var/lib/zproxy\" \
  -e ZPROXY_BASE_PATH=/ \
  $D2_IMAGE >/dev/null"

remote "docker run -d --name $C_SEED --network $NET_NAME $PY_IMAGE sleep 600 >/dev/null"

remote "docker exec $C_SEED python3 -c '
import time, urllib.request
for _ in range(40):
    try:
        if urllib.request.urlopen(\"http://zproxy-topoui1-web:8080/healthz\", timeout=2).status == 200:
            raise SystemExit(0)
    except Exception:
        time.sleep(0.5)
raise SystemExit(1)
'" || fail "$C_WEB did not become healthy"
setup_admin_from_logs_via_exec "$C_WEB" "$C_SEED" "http://zproxy-topoui1-web:8080" "$ADMIN_PASS" || fail "setup admin failed"

remote "docker run -d --name $C_ECHO --network $NET_NAME $NODE_IMAGE node -e '
const net = require(\"node:net\");
const srv = net.createServer(sock => {
  sock.on(\"error\", () => {});
  sock.on(\"data\", d => sock.write(d));
});
srv.listen($ECHO_PORT, \"0.0.0.0\");
setInterval(() => {}, 60000);
'" >/dev/null
ECHO_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $C_ECHO")"
[ -n "$ECHO_IP" ] || fail "failed to get ECHO_IP"

echo "[3/7] 注册并启动 Entry / Landing 两台真实 Agent…"
NODES_JSON="$(remote "docker exec -i $C_SEED python3 - <<'PYEOF'
import http.cookiejar, json, urllib.request
BASE = 'http://zproxy-topoui1-web:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def api(method, path, data=None):
    b = json.dumps(data).encode() if data is not None else None
    r = urllib.request.Request(BASE + path, data=b, method=method, headers={'Content-Type': 'application/json', 'X-ZProxy-Request': '1'})
    with op.open(r, timeout=15) as resp:
        raw = resp.read().decode()
        return json.loads(raw) if raw else {}
api('POST', '/api/auth/login', {'username': 'admin', 'password': '$ADMIN_PASS'})
n_entry = api('POST', '/api/nodes', {'name': 'Demo Entry', 'address': '$C_ENTRY'})
n_land = api('POST', '/api/nodes', {'name': 'Demo Landing', 'address': '$C_LAND'})
print(json.dumps({
    'entry_id': n_entry['node']['id'], 'entry_tok': n_entry['token'],
    'land_id': n_land['node']['id'], 'land_tok': n_land['token'],
}))
PYEOF")"
read -r ENTRY_ID ENTRY_TOK LAND_ID LAND_TOK < <(printf '%s' "$NODES_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["entry_id"], d["entry_tok"], d["land_id"], d["land_tok"])')

start_agent "$C_ENTRY" "$DATA_DIR/entry-cfg" "$DATA_DIR/entry-data" "$ENTRY_TOK"
start_agent "$C_LAND" "$DATA_DIR/land-cfg" "$DATA_DIR/land-data" "$LAND_TOK"

remote "docker exec -i $C_SEED python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-topoui1-web:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for nid in ($ENTRY_ID, $LAND_ID):
    ok = False
    for _ in range(40):
        d = json.loads(op.open(f'{BASE}/api/nodes/{nid}').read().decode())
        if d.get('online'):
            ok = True
            break
        time.sleep(0.5)
    if not ok:
        raise SystemExit(f'node {nid} offline')
PYEOF" || fail "agents did not come online"

ENTRY_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $C_ENTRY")"
LAND_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $C_LAND")"

echo "[4/7] 启动无 Agent 外部转发容器（nftables DNAT+MASQUERADE）并配置转发、外部入口与用户…"
remote "docker run -d --name $C_EXT --network $NET_NAME --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 alpine:3.20 sh -c 'apk add --no-cache nftables >/dev/null 2>&1 && sleep 3600'" >/dev/null
EXT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $C_EXT")"
for _ in $(seq 1 30); do
  if remote "docker exec $C_EXT which nft >/dev/null 2>&1"; then break; fi
  sleep 1
done
remote "docker exec -i $C_EXT nft -f - <<EOF
table ip zproxy_topoui_ext {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    tcp dport ${EXT_LAND_PORT} dnat to ${LAND_IP}:${LAND_SOCKS_PORT}
    tcp dport ${EXT_ENTRY_PORT} dnat to ${ENTRY_IP}:${ENTRY_FWD_PORT}
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip daddr ${LAND_IP} masquerade
    ip daddr ${ENTRY_IP} masquerade
  }
}
EOF" || fail "apply nftables rules on $C_EXT"

# 允许落地机访问内网 echo 容器（仅本测试容器网络）
remote "python3 -c \"import sqlite3; db=sqlite3.connect('$REMOTE_DIR/$DATA_DIR/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

SETUP_JSON="$(remote "docker exec -i $C_SEED python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-topoui1-web:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def api(method, path, data=None):
    b = json.dumps(data).encode() if data is not None else None
    r = urllib.request.Request(BASE + path, data=b, method=method, headers={'Content-Type': 'application/json', 'X-ZProxy-Request': '1'})
    with op.open(r, timeout=15) as resp:
        raw = resp.read().decode()
        return json.loads(raw) if raw else {}

api('POST', '/api/auth/login', {'username': 'admin', 'password': '$ADMIN_PASS'})
api('PUT', '/api/nodes/$ENTRY_ID', {'name': 'Demo Entry', 'address': '$ENTRY_IP', 'egress_ips': '$ENTRY_IP', 'enabled': True})
api('PUT', '/api/nodes/$LAND_ID', {'name': 'Demo Landing', 'address': '$LAND_IP', 'egress_ips': '$LAND_IP', 'enabled': True})

u_direct = api('POST', '/api/users', {'name': 'demo-direct'})
u_relay = api('POST', '/api/users', {'name': 'demo-relay'})
u_ext = api('POST', '/api/users', {'name': 'demo-ext'})

inb = api('POST', '/api/nodes/$LAND_ID/inbounds', {
    'tag': 'topoui-socks', 'name': 'Demo Landing Socks5', 'protocol': 'socks5',
    'port': $LAND_SOCKS_PORT, 'settings': {'udp': False}, 'enabled': True,
})
inb_id = inb['id']

fwd = api('POST', '/api/forwards', {
    'node_id': $ENTRY_ID, 'name': 'Demo Entry->Landing', 'port': $ENTRY_FWD_PORT,
    'network': 'tcp', 'relay_inbound_id': inb_id, 'health_check': True, 'enabled': True,
})
fwd_id = fwd['id']

ext_land = api('POST', f'/api/inbounds/{inb_id}/ext-entries', {
    'name': 'Ext->Landing', 'host': '$EXT_IP', 'port': $EXT_LAND_PORT, 'enabled': True,
})
ext_entry = api('POST', f'/api/forwards/{fwd_id}/ext-entries', {
    'name': 'Ext->Entry', 'host': '$EXT_IP', 'port': $EXT_ENTRY_PORT, 'enabled': True,
})

sns = api('GET', '/api/sub-nodes').get('sub_nodes', [])
plan = api('POST', '/api/plans', {
    'name': 'Demo TopoUI Plan', 'quota_bytes': 0, 'period_kind': 'none',
    'count_mode': 'both', 'multiplier': 1.0, 'duration_days': 0,
    'sub_node_ids': [x['id'] for x in sns],
})
for uid in (u_direct['id'], u_relay['id'], u_ext['id']):
    api('POST', f'/api/users/{uid}/plans', {'plan_id': plan['id']})

# 等待两台 Agent 应用配置且健康检查收敛为 ok
for nid in ($LAND_ID, $ENTRY_ID):
    for _ in range(40):
        d = api('GET', f'/api/nodes/{nid}')
        if d.get('revision', 0) >= 1 and d.get('applied_rev') == d.get('revision'):
            break
        time.sleep(0.5)

ok = False
for _ in range(30):
    t = api('GET', '/api/topology')
    lk = next((x for x in t.get('links', []) if x['id'] == f'fwd:{fwd_id}'), None)
    if lk and lk.get('status') == 'ok' and lk.get('latency_ms') is not None:
        ok = True
        break
    time.sleep(1.5)
if not ok:
    raise SystemExit('relay link did not reach status=ok')

print(json.dumps({
    'entry_id': $ENTRY_ID,
    'land_id': $LAND_ID,
    'entry_fwd_id': fwd_id,
    'ext_land_id': ext_land['ext_entry']['id'],
    'ext_entry_id': ext_entry['ext_entry']['id'],
    'ext_ip': '$EXT_IP',
    'user_direct_id': u_direct['id'], 's_direct_u': u_direct['socks_user'], 's_direct_p': u_direct['socks_pass'],
    'user_relay_id': u_relay['id'], 's_relay_u': u_relay['socks_user'], 's_relay_p': u_relay['socks_pass'],
    'user_ext_id': u_ext['id'], 's_ext_u': u_ext['socks_user'], 's_ext_p': u_ext['socks_pass'],
}))
PYEOF")" || fail "setup failed"

read -r S_DIRECT_U S_DIRECT_P S_RELAY_U S_RELAY_P S_EXT_U S_EXT_P ENTRY_FWD_ID < <(printf '%s' "$SETUP_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(d["s_direct_u"], d["s_direct_p"], d["s_relay_u"], d["s_relay_p"], d["s_ext_u"], d["s_ext_p"], d["entry_fwd_id"])
')

echo "[5/7] 启动 3 个真实长连接客户端（直连 / 经中转 / 经外部入口）并持续产生流量…"
start_socks_client "$C_DIRECT" "$LAND_IP" "$LAND_SOCKS_PORT" "$S_DIRECT_U" "$S_DIRECT_P" "DIRECT"
start_socks_client "$C_RELAY" "$ENTRY_IP" "$ENTRY_FWD_PORT" "$S_RELAY_U" "$S_RELAY_P" "RELAY"
start_socks_client "$C_CEXT" "$EXT_IP" "$EXT_LAND_PORT" "$S_EXT_U" "$S_EXT_P" "EXT"

CLIENT_DIRECT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $C_DIRECT")"

# 等待至少两轮采集，使 3 条连接与实时速率均稳定出现
sleep 6
remote "docker exec -i $C_SEED python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-topoui1-web:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(15):
    d = json.loads(op.open(BASE+'/api/topology/sources').read().decode())
    if d.get('total_connections', 0) >= 3 and len(d.get('users', [])) >= 3:
        print('  [OK] 3 real clients active, total_connections=', d['total_connections'])
        raise SystemExit(0)
    time.sleep(2)
raise SystemExit('3 real clients did not appear in /api/topology/sources')
PYEOF" || fail "3 real clients did not become active"

META_CLEAN="$(printf '%s' "$SETUP_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for k in ('s_direct_u', 's_direct_p', 's_relay_u', 's_relay_p', 's_ext_u', 's_ext_p'):
    d.pop(k, None)
d['client_direct_ip'] = '$CLIENT_DIRECT_IP'
print(json.dumps(d))
")"

echo "[6/7] 运行 Playwright 真实接口 UI 联调（正常态：a/b/c/d/f/g）…"
remote "docker run --rm --name $C_PW --network $NET_NAME \
  -v \"\$(pwd):/src:ro\" \
  -v \"\$(pwd)/$SHOT_DIR_REL:/shots\" \
  -e TOPOUI_BASE_URL=http://zproxy-topoui1-web:8080 \
  -e TOPOUI_ADMIN_USER=admin \
  -e TOPOUI_ADMIN_PASS='$ADMIN_PASS' \
  -e TOPOUI_SHOT_DIR=/shots \
  -e TOPOUI_PHASE=normal \
  -e TOPOUI_META='$META_CLEAN' \
  $PW_IMAGE bash -lc '
    npm --prefix /tmp/pw install --no-save playwright-core@1.52.0 >/dev/null 2>&1
    NODE_PATH=/tmp/pw/node_modules node /src/scripts/dev/ui-smoke/topoui1.mjs
  '" || fail "Playwright normal phase failed"

echo "[7/7] 停掉落地 Agent，触发故障态并运行 Playwright 故障态联调（e）…"
remote "docker stop $C_LAND >/dev/null"
# 等待 6 秒越过 5 秒立即检测冷却与 4 秒快照缓存，并做一次立即检测加速故障反映
sleep 6
remote "docker exec -i $C_SEED python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-topoui1-web:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
# 触发一次立即检测确保 fwd 立即转为 down
req = urllib.request.Request(BASE+'/api/topology/links/fwd:$ENTRY_FWD_ID/probe', data=b'{}', method='POST', headers={'Content-Type':'application/json', 'X-ZProxy-Request':'1'})
with op.open(req, timeout=20) as resp:
    p = json.loads(resp.read().decode())
    assert p.get('status') == 'down', p
for _ in range(20):
    t = json.loads(op.open(BASE+'/api/topology').read().decode())
    land = next((s for s in t['servers'] if s['id'] == $LAND_ID), None)
    lk = next((l for l in t['links'] if l['id'] == 'fwd:$ENTRY_FWD_ID'), None)
    if land and not land['online'] and lk and lk['status'] == 'down':
        print('  [OK] fault state ready: landing offline & relay link down')
        raise SystemExit(0)
    time.sleep(1.5)
raise SystemExit('fault state did not converge')
PYEOF" || fail "fault state did not converge"

remote "docker run --rm --name $C_PW --network $NET_NAME \
  -v \"\$(pwd):/src:ro\" \
  -v \"\$(pwd)/$SHOT_DIR_REL:/shots\" \
  -e TOPOUI_BASE_URL=http://zproxy-topoui1-web:8080 \
  -e TOPOUI_ADMIN_USER=admin \
  -e TOPOUI_ADMIN_PASS='$ADMIN_PASS' \
  -e TOPOUI_SHOT_DIR=/shots \
  -e TOPOUI_PHASE=fault \
  -e TOPOUI_META='$META_CLEAN' \
  $PW_IMAGE bash -lc '
    npm --prefix /tmp/pw install --no-save playwright-core@1.52.0 >/dev/null 2>&1
    NODE_PATH=/tmp/pw/node_modules node /src/scripts/dev/ui-smoke/topoui1.mjs
  '" || fail "Playwright fault phase failed"

echo "PASS: e2e-topoui1"
