#!/usr/bin/env bash
# PORTGUARD1 全链路联调脚本（真实主控 + 真实 Agent，NET_ADMIN 隔离容器，多槽位 ZPROXY_SLOT_AWARE=1）。
# 严禁使用 --network host，绝不在宿主机启用端口防护。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

PG_NET="zproxy-pg3-net-s${ZPROXY_SLOT}"
PG_MASTER="zproxy-pg3-master-s${ZPROXY_SLOT}"
PG_AGENT="zproxy-pg3-agent-s${ZPROXY_SLOT}"
PG_UPSTREAM="zproxy-pg3-upstream-s${ZPROXY_SLOT}"
PG_CLI1="zproxy-pg3-cli1-s${ZPROXY_SLOT}"
PG_CLI2="zproxy-pg3-cli2-s${ZPROXY_SLOT}"
PG_DATA="$DEVDATA/pg3-s${ZPROXY_SLOT}"

SUBNET_V4="203.0.114.$((ZPROXY_SLOT * 64))/26"
SUBNET_V6="fd00:7a73:${ZPROXY_SLOT}::/64"
MASTER_V4="203.0.114.$((ZPROXY_SLOT * 64 + 10))"
AGENT_V4="203.0.114.$((ZPROXY_SLOT * 64 + 11))"
AGENT_V6="fd00:7a73:${ZPROXY_SLOT}::11"
UPSTREAM_V4="203.0.114.$((ZPROXY_SLOT * 64 + 12))"
CLI1_V4="203.0.114.$((ZPROXY_SLOT * 64 + 20))"
CLI1_V6="fd00:7a73:${ZPROXY_SLOT}::20"
CLI2_V4="203.0.114.$((ZPROXY_SLOT * 64 + 21))"

PORT_SSH=2222
PORT_FWD=19301
PORT_INB=19302
PORT_INB_DYN=19305
PORT_CUSTOM=18888
PORT_CUSTOM2=18889
PORT_UNAUTH_TCP=19999
PORT_UNAUTH_UDP=19998

PG_IMAGE="zproxy-dev-pg3:local"
ADMIN_PASS="pg3-e2e-pass-2026"
CONFIRM_SEC=16

cleanup() {
  remote "docker rm -f $PG_CLI2 $PG_CLI1 $PG_UPSTREAM $PG_AGENT $PG_MASTER >/dev/null 2>&1 || true"
  remote "docker network rm $PG_NET >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ($PG_MASTER) ---" >&2
  remote "docker logs --tail 60 $PG_MASTER 2>&1 || true" >&2
  echo "--- agent logs ($PG_AGENT) ---" >&2
  remote "docker logs --tail 60 $PG_AGENT 2>&1 || true" >&2
  exit 1
}

echo "[1/12] Building signed master/agent releases & isolated dropbear test image (slot=${ZPROXY_SLOT})..."
cleanup
"$(dirname "$0")/sync.sh" >/dev/null
remote "rm -rf $PG_DATA && mkdir -p $PG_DATA/bin $PG_DATA/dl $PG_DATA/master-data $PG_DATA/agent-cfg $PG_DATA/agent-data $PG_DATA/img $PG_DATA/ipgeo"
remote "cat > $PG_DATA/ipgeo/dbip-asn-lite.csv <<'EOF'
1.1.1.0,1.1.1.255,13335,Cloudflare
EOF"

remote "docker run --rm -v $REMOTE_DIR:/src -w /src \
  -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
  -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 $GO_IMAGE sh -ec '
  ARCH=\$(go env GOARCH)
  OUT=/src/$PG_DATA
  go build -trimpath -o \$OUT/bin/zproxy-release ./cmd/zproxy-release
  \$OUT/bin/zproxy-release keygen > \$OUT/keys.txt
  PUB=\$(grep \"^PUBLIC_KEY=\" \$OUT/keys.txt | cut -d= -f2-)
  PRIV=\$(grep \"^PRIVATE_KEY=\" \$OUT/keys.txt | cut -d= -f2-)
  export ZPROXY_RELEASE_KEY=\"\$PRIV\"

  go build -trimpath \
    -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=v1.0.0 -X zproxy/internal/release.PublicKeys=\$PUB\" \
    -o \$OUT/bin/zproxy-master ./cmd/master

  for ver in v1.0.0 v1.1.0; do
    mkdir -p \$OUT/dl/\$ver
    go build -trimpath \
      -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=\$ver -X zproxy/internal/release.PublicKeys=\$PUB\" \
      -o \$OUT/dl/\$ver/zproxy-agent-linux-\$ARCH ./cmd/agent
    \$OUT/bin/zproxy-release manifest -version \$ver -dir \$OUT/dl/\$ver -out \$OUT/dl/\$ver/manifest.json
    \$OUT/bin/zproxy-release sign -manifest \$OUT/dl/\$ver/manifest.json
  done
  cp \$OUT/dl/v1.0.0/zproxy-agent-linux-\$ARCH \$OUT/bin/zproxy-agent
  chmod 0755 \$OUT/bin/zproxy-agent \$OUT/bin/zproxy-master
'" || fail "build signed binaries failed"

remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"
remote "cat > $PG_DATA/img/Dockerfile <<'EOF'
FROM zproxy-dev-agent:local
RUN set -eux; \
  apt-get update; \
  apt-get install -y --no-install-recommends dropbear-bin python3 curl; \
  rm -rf /var/lib/apt/lists/*
EOF
flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker build -q -t $PG_IMAGE $PG_DATA/img >/dev/null"

echo "[2/12] Starting isolated IPv4+IPv6 network, master, upstream, agent, and clients..."
remote "docker network create --ipv6 --subnet=$SUBNET_V4 --subnet=$SUBNET_V6 $PG_NET >/dev/null"

# 启动真实主控（配置 ZPROXY_PORTGUARD_CONFIRM_SEC=10 与 releases 目录）
remote "cat > $PG_DATA/master-data/master.yaml <<EOF
listen: 0.0.0.0:8080
data_dir: /data
ipgeo_dir: /usr/share/zproxy/ipgeo
public_url: http://$MASTER_V4:8080
log:
  level: info
EOF"

remote "docker run -d --name $PG_MASTER --network $PG_NET --ip $MASTER_V4 \
  -e ZPROXY_PORTGUARD_CONFIRM_SEC=$CONFIRM_SEC \
  -e ZPROXY_AGENT_DL_DIR=/dl \
  -v \$(pwd)/$PG_DATA/bin/zproxy-master:/usr/local/bin/zproxy-master:ro \
  -v \$(pwd)/$PG_DATA/master-data:/data \
  -v \$(pwd)/$PG_DATA/dl:/dl:ro \
  -v \$(pwd)/$PG_DATA/ipgeo:/usr/share/zproxy/ipgeo:ro \
  debian:bookworm-slim /usr/local/bin/zproxy-master -c /data/master.yaml >/dev/null"

# 启动客户端 CLI1（v4+v6）与 CLI2（v4）
remote "docker run -d --name $PG_CLI1 --network $PG_NET --ip $CLI1_V4 --ip6 $CLI1_V6 python:3.12-slim sleep 900 >/dev/null"
remote "docker run -d --name $PG_CLI2 --network $PG_NET --ip $CLI2_V4 python:3.12-slim sleep 900 >/dev/null"

# 启动上游 TCP echo 服务
remote "docker run -d --name $PG_UPSTREAM --network $PG_NET --ip $UPSTREAM_V4 \
  python:3.12-slim python3 -c '
import socket, threading
def h(c):
    try:
        while True:
            d = c.recv(4096)
            if not d: break
            c.sendall(d)
    except Exception: pass
    finally: c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"0.0.0.0\", 9000))
s.listen(64)
while True:
    c, _ = s.accept()
    threading.Thread(target=h, args=(c,), daemon=True).start()
' >/dev/null"

# 等待主控健康
remote "docker exec $PG_CLI1 python3 -c '
import time, urllib.request
for _ in range(40):
    try:
        if urllib.request.urlopen(\"http://$MASTER_V4:8080/healthz\", timeout=2).status == 200:
            raise SystemExit(0)
    except Exception:
        time.sleep(0.5)
raise SystemExit(1)
'" || fail "master did not become healthy"
setup_admin_from_logs_via_exec "$PG_MASTER" "$PG_CLI1" "http://$MASTER_V4:8080" "$ADMIN_PASS" || fail "setup admin failed"

# 通过 REST 登录、创建节点、用户、TCP 转发（19301 -> UPSTREAM:9000）与 SOCKS5 入站（19302）
SEED="$(remote "docker exec -i $PG_CLI1 python3 - <<'PYEOF'
import http.cookiejar, json, urllib.request
BASE = 'http://$MASTER_V4:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def api(method, path, data=None):
    b = json.dumps(data).encode() if data is not None else None
    r = urllib.request.Request(BASE+path, data=b, method=method, headers={'Content-Type':'application/json','X-ZProxy-Request':'1'})
    with op.open(r, timeout=10) as resp:
        raw = resp.read().decode()
        return json.loads(raw) if raw else {}
api('POST', '/api/auth/login', {'username':'admin','password':'$ADMIN_PASS'})
n = api('POST', '/api/nodes', {'name':'pg3-node','address':'$AGENT_V4'})
nid, tok = n['node']['id'], n['token']
ln = api('POST', '/api/nodes', {'name':'pg3-landing','address':'$UPSTREAM_V4'})
lnid = ln['node']['id']
u = api('POST', '/api/users', {'name':'pg3-user'})
uid = u['id']
linb = api('POST', f'/api/nodes/{lnid}/inbounds', {
    'tag': 'pg3-landing-up', 'protocol': 'socks5', 'listen': '::', 'port': 9000,
    'settings': {'udp': False},
})
api('POST', '/api/forwards', {
    'node_id': nid, 'relay_inbound_id': linb['id'], 'name': 'pg3-fwd', 'listen': '::', 'port': $PORT_FWD,
    'network': 'tcp',
})
api('POST', f'/api/nodes/{nid}/inbounds', {
    'tag': 'pg3-socks5', 'protocol': 'socks5', 'listen': '::', 'port': $PORT_INB,
    'settings': {'udp': True},
})
sn_ids = [s['id'] for s in (api('GET', '/api/sub-nodes').get('sub_nodes') or [])]
plan = api('POST', '/api/plans', {'name': 'e2e-pg3-plan', 'sub_node_ids': sn_ids})
api('POST', f'/api/users/{uid}/plans', {'plan_id': plan['id']})
print(json.dumps({'node_id': nid, 'token': tok, 'user_id': uid}))
PYEOF")"
N_ID="$(printf '%s' "$SEED" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node_id"])')"
N_TOK="$(printf '%s' "$SEED" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
U_ID="$(printf '%s' "$SEED" | python3 -c 'import json,sys; print(json.load(sys.stdin)["user_id"])')"

# 写 Agent 配置与启动脚本（包含真实 dropbear SSH + 其他 TCP/UDP 服务 + 可在线升级的 zproxy-agent）
remote "cat > $PG_DATA/agent-cfg/config.yaml <<EOF
master_url: http://$MASTER_V4:8080
token: $N_TOK
data_dir: /data
log:
  level: info
  output: stderr
EOF"

remote "cat > $PG_DATA/agent-cfg/start.sh <<'SHEOF'
#!/bin/sh
set -eu
mkdir -p /etc/dropbear /usr/local/bin
cp /opt/bin/zproxy-agent /usr/local/bin/zproxy-agent
chmod 755 /usr/local/bin/zproxy-agent
# 启动真实 dropbear SSH（IPv4 + IPv6）
dropbear -R -p ${PORT_SSH}
# 启动其他服务：TCP 18888/18889/19999（双栈）与 UDP 19998（双栈）
python3 - <<'PY' &
import socket, threading
def tcp_srv(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(('::', port))
    s.listen(64)
    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d: break
                c.sendall(d)
        except Exception: pass
        finally: c.close()
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
def udp_srv(port):
    u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    u.bind(('::', port))
    while True:
        d, a = u.recvfrom(4096)
        u.sendto(d, a)
for p in (${PORT_CUSTOM}, ${PORT_CUSTOM2}, ${PORT_UNAUTH_TCP}):
    threading.Thread(target=tcp_srv, args=(p,), daemon=True).start()
threading.Thread(target=udp_srv, args=(${PORT_UNAUTH_UDP},), daemon=True).start()
threading.Event().wait()
PY
# 启动单个 zproxy-agent 进程，容器主进程保持存活（避免与在线升级 switchover 子进程冲突）
/usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml &
wait || true
exec sleep infinity
SHEOF
chmod 755 $PG_DATA/agent-cfg/start.sh"

remote "docker run -d --name $PG_AGENT --network $PG_NET --ip $AGENT_V4 --ip6 $AGENT_V6 \
  --cap-add NET_ADMIN \
  -e ZPROXY_PORTGUARD_DROP_SEC=2 \
  -e PORT_SSH=$PORT_SSH -e PORT_CUSTOM=$PORT_CUSTOM -e PORT_CUSTOM2=$PORT_CUSTOM2 \
  -e PORT_UNAUTH_TCP=$PORT_UNAUTH_TCP -e PORT_UNAUTH_UDP=$PORT_UNAUTH_UDP \
  -v \$(pwd)/$PG_DATA/bin:/opt/bin:ro \
  -v \$(pwd)/$PG_DATA/agent-cfg:/etc/zproxy-agent:ro \
  -v \$(pwd)/$PG_DATA/agent-data:/data \
  $PG_IMAGE /etc/zproxy-agent/start.sh >/dev/null"

# 安全断言：严禁 --network host
NET_MODE="$(remote "docker inspect -f '{{.HostConfig.NetworkMode}}' $PG_AGENT")"
[ "$NET_MODE" != "host" ] || fail "SAFETY VIOLATION: agent container must NEVER use host network!"

# 公共 REST 辅助函数（在 CLI1 内运行 Python 调用真实主控 API）
api_py() {
  remote "docker exec -i $PG_CLI1 python3 - <<PYEOF
import http.cookiejar, json, sys, urllib.error, urllib.request
BASE = 'http://$MASTER_V4:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def api(method, path, data=None, expect=(200, 201, 202, 204)):
    b = json.dumps(data).encode() if data is not None else None
    r = urllib.request.Request(BASE+path, data=b, method=method, headers={'Content-Type':'application/json','X-ZProxy-Request':'1'})
    try:
        with op.open(r, timeout=20) as resp:
            raw = resp.read().decode()
            code = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        code = e.code
    if expect is not None:
        allowed = (expect,) if isinstance(expect, int) else tuple(expect)
        if code not in allowed:
            raise AssertionError(f'{method} {path}: expected HTTP {expect}, got {code}: {raw}')
    return code, (json.loads(raw) if raw else {})
api('POST', '/api/auth/login', {'username':'admin','password':'$ADMIN_PASS'})
$1
PYEOF"
}

# 等待 Agent 在线
api_py "
import time
for _ in range(40):
    _, n = api('GET', '/api/nodes/$N_ID')
    if n.get('online'):
        print('agent online')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit('agent did not come online')
" || fail "agent did not come online"
sleep 1

echo "[3/12] Verifying POST /port-guard/scan detects SSH ($PORT_SSH), ZProxy ($PORT_FWD/$PORT_INB), and other services..."
api_py "
_, sc = api('POST', '/api/nodes/$N_ID/port-guard/scan', {})
assert sc['available'] is True, sc
assert $PORT_SSH in sc['ssh_ports'], sc
kinds = {(l['proto'], l['port']): l['kind'] for l in sc['listeners']}
assert kinds.get(('tcp', $PORT_SSH)) == 'ssh', kinds
assert kinds.get(('tcp', $PORT_FWD)) == 'zproxy', kinds
assert kinds.get(('tcp', $PORT_INB)) == 'zproxy', kinds
assert kinds.get(('tcp', $PORT_CUSTOM)) == 'other', kinds
assert kinds.get(('tcp', $PORT_UNAUTH_TCP)) == 'other', kinds
print('scan ok:', len(sc['listeners']), 'listeners')
" || fail "scan failed"

echo "[4/12] Enabling port-guard (pending), verifying v4/v6 allow/block, existing long conn, and auto-revert on timeout..."
# 先建立未放行端口 19999 的长连接
remote "docker exec -d $PG_CLI1 sh -c 'python3 -c \"
import socket, time
s = socket.create_connection((\\\"$AGENT_V4\\\", $PORT_UNAUTH_TCP), timeout=3)
s.settimeout(5)
s.sendall(b\\\"hi\\\"); assert s.recv(2) == b\\\"hi\\\"
open(\\\"/tmp/long_ready\\\", \\\"w\\\").write(\\\"1\\\")
ok = True
for _ in range(8):
    time.sleep(0.4)
    try:
        s.sendall(b\\\"x\\\")
        if s.recv(1) != b\\\"x\\\": ok = False; break
    except Exception:
        ok = False; break
open(\\\"/tmp/long_result\\\", \\\"w\\\").write(\\\"ok\\\" if ok else \\\"broken\\\")
\"'"
for _ in $(seq 1 15); do
  if remote "docker exec $PG_CLI1 test -f /tmp/long_ready"; then break; fi
  sleep 0.3
done

# 开启（PUT -> pending），只放行自定义 18888 限 CLI1_V4/32
api_py "
_, d = api('PUT', '/api/nodes/$N_ID/port-guard', {
    'enabled': True,
    'ports': [{'proto': 'tcp', 'port': $PORT_CUSTOM, 'cidrs': ['$CLI1_V4/32']}],
    'ssh_ports': [],
})
assert d['status']['state'] == 'pending' and d['status']['deadline_in'] > 0 and d['status']['effective'] is True, d
# pending 期间重复 PUT 应返回 409
code, err = api('PUT', '/api/nodes/$N_ID/port-guard', {'enabled': True, 'ports': []}, expect=409)
assert err.get('error', {}).get('code') == 'pending' or 'pending' in str(err), err
" || fail "PUT pending failed"

# 验证：SSH(v4/v6) 通、ZProxy(19301) 通、自定义 18888 CLI1 通 CLI2 不通、未放行 19999(v4/v6)/19998(v4/v6) 不通
remote "docker exec $PG_CLI1 python3 -c '
import socket
for host in (\"$AGENT_V4\", \"$AGENT_V6\"):
    s = socket.create_connection((host, $PORT_SSH), timeout=2)
    assert b\"SSH-2.0-\" in s.recv(64), host
    s.close()
s = socket.create_connection((\"$AGENT_V4\", $PORT_FWD), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
s = socket.create_connection((\"$AGENT_V4\", $PORT_CUSTOM), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
for host in (\"$AGENT_V4\", \"$AGENT_V6\"):
    try:
        s = socket.create_connection((host, $PORT_UNAUTH_TCP), timeout=1.2)
        s.close(); raise SystemExit(f\"tcp {host} bypassed\")
    except OSError: pass
for fam, host in ((socket.AF_INET, \"$AGENT_V4\"), (socket.AF_INET6, \"$AGENT_V6\")):
    u = socket.socket(fam, socket.SOCK_DGRAM); u.settimeout(1.0)
    u.sendto(b\"x\", (host, $PORT_UNAUTH_UDP))
    try:
        u.recvfrom(64); raise SystemExit(f\"udp {host} bypassed\")
    except socket.timeout: pass
    u.close()
'" || fail "v4/v6 allow/block verification failed during pending"

remote "docker exec $PG_CLI2 python3 -c '
import socket
try:
    s = socket.create_connection((\"$AGENT_V4\", $PORT_CUSTOM), timeout=1.2)
    s.close(); raise SystemExit(\"CLI2 bypassed CIDR restriction\")
except OSError: pass
'" || fail "CLI2 bypassed CIDR restriction"

for _ in $(seq 1 20); do
  if remote "docker exec $PG_CLI1 test -f /tmp/long_result"; then break; fi
  sleep 0.3
done
[ "$(remote "docker exec $PG_CLI1 cat /tmp/long_result")" = "ok" ] || fail "existing long connection was broken!"

# 等待 10s 确认超时 -> 自动恢复 reverted，19999 重新连通
sleep $((CONFIRM_SEC + 2))
api_py "
_, d = api('GET', '/api/nodes/$N_ID/port-guard')
assert d['status']['state'] == 'reverted' and d['status']['effective'] is False, d
" || fail "did not auto-revert after timeout"
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_UNAUTH_TCP), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
'" || fail "port 19999 did not reopen after auto-revert"

echo "[5/12] Re-enabling, confirming -> active, verifying drops and dynamic inbound add/remove..."
api_py "
_, d = api('PUT', '/api/nodes/$N_ID/port-guard', {
    'enabled': True,
    'ports': [{'proto': 'tcp', 'port': $PORT_CUSTOM, 'cidrs': ['$CLI1_V4/32']}],
    'ssh_ports': [],
})
rev = d['revision']
_, c = api('POST', '/api/nodes/$N_ID/port-guard/confirm', {'revision': rev})
assert c['status']['state'] == 'active' and c['status']['effective'] is True and c['status']['deadline_in'] == 0, c
" || fail "confirm -> active failed"

# 触发丢弃并验证 drops 上报
remote "docker exec $PG_CLI1 python3 -c '
import socket
for _ in range(3):
    try: socket.create_connection((\"$AGENT_V4\", $PORT_UNAUTH_TCP), timeout=0.6).close()
    except OSError: pass
'"
api_py "
import time
for _ in range(20):
    _, d = api('GET', '/api/nodes/$N_ID/port-guard')
    if any(dr['port'] == $PORT_UNAUTH_TCP for dr in d.get('drops') or []):
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit('drops did not report unauthorized port')
" || fail "drops not reported"

# 动态新增入站 19305 -> 自动放行；删除后 -> 自动拦截
DYN_INB_ID="$(api_py "
_, r = api('POST', '/api/nodes/$N_ID/inbounds', {
    'tag': 'pg3-dyn-socks5', 'protocol': 'socks5', 'listen': '::', 'port': $PORT_INB_DYN,
    'settings': {'udp': True},
})
print(r['inbound']['id'] if 'inbound' in r else r['id'])
")"
sleep 2
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_INB_DYN), timeout=2)
s.close()
'" || fail "newly added inbound $PORT_INB_DYN not allowed by portguard"
api_py "api('DELETE', '/api/inbounds/$DYN_INB_ID')" || fail "delete dynamic inbound failed"
sleep 2
remote "docker exec $PG_CLI1 python3 -c '
import socket
try:
    s = socket.create_connection((\"$AGENT_V4\", $PORT_INB_DYN), timeout=1.2)
    s.close(); raise SystemExit(\"deleted inbound still open\")
except OSError: pass
'" || fail "deleted inbound still reachable"

echo "[6/12] Verifying pure relaxation (direct active), tightening (pending), and immediate rollback..."
# 纯放宽：新增 18889 放行 -> 直接 active（不进 pending）
api_py "
_, d = api('PUT', '/api/nodes/$N_ID/port-guard', {
    'enabled': True,
    'ports': [
        {'proto': 'tcp', 'port': $PORT_CUSTOM, 'cidrs': ['$CLI1_V4/32']},
        {'proto': 'tcp', 'port': $PORT_CUSTOM2},
    ],
    'ssh_ports': [],
})
assert d['status']['state'] == 'active' and d['status']['effective'] is True, f'expected direct active on relax, got {d}'
" || fail "pure relaxation did not take effect directly"
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_CUSTOM2), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
'" || fail "widened port $PORT_CUSTOM2 not reachable"

# 收紧：移除 18889 -> 进 pending，随后立即恢复 rollback -> 回到 active 且 18889 重新可连
api_py "
_, d = api('PUT', '/api/nodes/$N_ID/port-guard', {
    'enabled': True,
    'ports': [{'proto': 'tcp', 'port': $PORT_CUSTOM, 'cidrs': ['$CLI1_V4/32']}],
    'ssh_ports': [],
})
assert d['status']['state'] == 'pending', d
_, rb = api('POST', '/api/nodes/$N_ID/port-guard/rollback', {'revision': d['revision']})
assert rb['status']['state'] == 'active' and rb['status']['effective'] is True, rb
" || fail "tightening + rollback failed"
sleep 1
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_CUSTOM2), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
'" || fail "port $PORT_CUSTOM2 not restored after rollback"

echo "[7/12] Verifying pending auto-revert while master stopped, and pending confirm after master restart..."
# 7a: 收紧进 pending -> 停掉主控 -> 到期自动恢复 -> 启动主控显示 reverted(effective=true)
api_py "
_, d = api('PUT', '/api/nodes/$N_ID/port-guard', {
    'enabled': True,
    'ports': [{'proto': 'tcp', 'port': $PORT_CUSTOM, 'cidrs': ['$CLI1_V4/32']}],
    'ssh_ports': [],
})
assert d['status']['state'] == 'pending', d
" || fail "tighten before master stop failed"
remote "docker stop $PG_MASTER >/dev/null"
sleep $((CONFIRM_SEC + 2))
# 断主控到期后 18889 必须已自动恢复可连
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_CUSTOM2), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
'" || fail "pending did not auto-revert while master was stopped"

remote "docker start $PG_MASTER >/dev/null"
api_py "
import time
for _ in range(40):
    try:
        _, d = api('GET', '/api/nodes/$N_ID/port-guard')
        if d.get('online') and d['status']['state'] == 'reverted' and d['status']['effective'] is True:
            raise SystemExit(0)
    except Exception:
        pass
    time.sleep(0.5)
raise SystemExit('master did not sync reverted(effective=true) after restart')
" || fail "master did not reflect reverted(effective=true) after restart"

# 7b: 收紧进 pending -> 主控快速重启 -> 重连后仍能成功确认 active
PENDING_REV="$(api_py "
_, d = api('PUT', '/api/nodes/$N_ID/port-guard', {
    'enabled': True,
    'ports': [{'proto': 'tcp', 'port': $PORT_CUSTOM, 'cidrs': ['$CLI1_V4/32']}],
    'ssh_ports': [],
})
assert d['status']['state'] == 'pending', d
print(d['revision'])
")"
remote "docker restart $PG_MASTER >/dev/null"
api_py "
import time
for _ in range(30):
    try:
        _, d = api('GET', '/api/nodes/$N_ID/port-guard')
        if d.get('online') and d['status']['state'] == 'pending':
            _, c = api('POST', '/api/nodes/$N_ID/port-guard/confirm', {'revision': $PENDING_REV})
            assert c['status']['state'] == 'active', c
            raise SystemExit(0)
    except Exception:
        pass
    time.sleep(0.3)
raise SystemExit('failed to confirm pending after master restart')
" || fail "confirm after master restart failed"

echo "[8/12] Verifying coexistence with IP Block and IP List..."
BLOCK_ID="$(api_py "
_, r = api('POST', '/api/ip-blocks', {
    'prefixes': ['$CLI2_V4/32'], 'remark': 'pg3-coexist', 'node_ids': [$N_ID],
})
print(r['items'][0]['id'])
")"
LIST_ID="$(api_py "
_, r = api('POST', '/api/ip-lists', {
    'name': 'pg3-coexist-list', 'kind': 'asn', 'asns': [13335],
    'action': 'observe', 'enabled': True, 'node_ids': [$N_ID],
})
print(r['list']['id'] if 'list' in r else r['id'])
")"
sleep 3
# CLI2 被 IPBLOCK 拦，CLI1 正常通 ZProxy & SSH，19999 仍被 PORTGUARD 拦
remote "docker exec $PG_CLI2 python3 -c '
import socket
try:
    s = socket.create_connection((\"$AGENT_V4\", $PORT_FWD), timeout=1.2)
    s.close(); raise SystemExit(\"CLI2 bypassed ipblock\")
except OSError: pass
'" || fail "ipblock did not block CLI2 while portguard active"
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_FWD), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
s = socket.create_connection((\"$AGENT_V4\", $PORT_SSH), timeout=2)
assert b\"SSH-2.0-\" in s.recv(64); s.close()
'" || fail "CLI1 affected by ipblock/iplist coexistence"
NFT_TABLES="$(remote "docker exec $PG_AGENT nft list tables")"
printf '%s' "$NFT_TABLES" | grep -q 'zproxy_portguard' || fail "missing zproxy_portguard table"
printf '%s' "$NFT_TABLES" | grep -q 'zproxy_ipblock' || fail "missing zproxy_ipblock table"
printf '%s' "$NFT_TABLES" | grep -q 'zproxy_iplist' || fail "missing zproxy_iplist table"
api_py "
api('DELETE', '/api/ip-blocks/$BLOCK_ID')
api('DELETE', '/api/ip-lists/$LIST_ID')
" || fail "cleanup ipblock/iplist failed"
sleep 1

echo "[9/12] Verifying Agent restart & zero-downtime online upgrade under active port-guard (0 probe failures)..."
# 9a: Agent 容器重启：SSH 持续探测 0 失败，重启后 portguard 仍 active（19999 仍被拦）
remote "docker exec -d $PG_CLI1 sh -c 'python3 -c \"
import socket, time
end = time.time() + 6
ok_s = fail_s = 0
while time.time() < end:
    try:
        s = socket.create_connection((\\\"$AGENT_V4\\\", $PORT_SSH), timeout=1.5)
        if b\\\"SSH-2.0-\\\" in s.recv(64): ok_s += 1
        else: fail_s += 1
        s.close()
    except Exception: fail_s += 1
    time.sleep(0.15)
open(\\\"/tmp/restart_probe\\\", \\\"w\\\").write(f\\\"{ok_s},{fail_s}\\\")
\"'"
sleep 0.5
remote "docker exec -d $PG_AGENT sh -c 'kill \$(pidof zproxy-agent) 2>/dev/null || true; sleep 0.3; exec /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/proc/1/fd/1 2>&1'"
for _ in $(seq 1 30); do
  if remote "docker exec $PG_CLI1 test -f /tmp/restart_probe"; then break; fi
  sleep 0.3
done
RST_PROBE="$(remote "docker exec $PG_CLI1 cat /tmp/restart_probe")"
echo "  agent restart SSH probe(ok,fail)=$RST_PROBE"
printf '%s' "$RST_PROBE" | python3 -c 'import sys; ok,fl=map(int,sys.stdin.read().strip().split(",")); assert ok>=10 and fl==0' || fail "SSH probe failed during agent restart: $RST_PROBE"

# 等待 Agent 重新连上并恢复 active
api_py "
import time
for _ in range(30):
    _, d = api('GET', '/api/nodes/$N_ID/port-guard')
    if d.get('online') and d['status']['state'] == 'active':
        raise SystemExit(0)
    time.sleep(0.3)
raise SystemExit('agent did not return active after restart')
" || fail "agent did not stay active after restart"

# 9b: 在线升级（v1.0.0 -> v1.1.0）：持续探测 ZProxy(19301) 与 SSH(2222) 均 0 失败
remote "docker exec -d $PG_CLI1 sh -c 'python3 -c \"
import socket, time
end = time.time() + 10
ok_f = fail_f = ok_s = fail_s = 0
while time.time() < end:
    try:
        s = socket.create_connection((\\\"$AGENT_V4\\\", $PORT_FWD), timeout=1.5)
        s.settimeout(1.5); s.sendall(b\\\"u\\\")
        if s.recv(1) == b\\\"u\\\": ok_f += 1
        else: fail_f += 1
        s.close()
    except Exception: fail_f += 1
    try:
        s = socket.create_connection((\\\"$AGENT_V4\\\", $PORT_SSH), timeout=1.5)
        if b\\\"SSH-2.0-\\\" in s.recv(64): ok_s += 1
        else: fail_s += 1
        s.close()
    except Exception: fail_s += 1
    time.sleep(0.1)
open(\\\"/tmp/upg_probe\\\", \\\"w\\\").write(f\\\"{ok_f},{fail_f},{ok_s},{fail_s}\\\")
\"'"
sleep 0.5
api_py "api('POST', '/api/nodes/$N_ID/upgrade', {'version': 'v1.1.0'})" || fail "trigger upgrade v1.1.0 failed"
for _ in $(seq 1 40); do
  if remote "docker exec $PG_CLI1 test -f /tmp/upg_probe"; then break; fi
  sleep 0.3
done
UPG_PROBE="$(remote "docker exec $PG_CLI1 cat /tmp/upg_probe")"
echo "  online upgrade under portguard: probe(ok_f,fail_f,ok_s,fail_s)=$UPG_PROBE"
printf '%s' "$UPG_PROBE" | python3 -c 'import sys; a,b,c,d=map(int,sys.stdin.read().strip().split(",")); assert a>=10 and b==0 and c>=10 and d==0' || fail "online upgrade probe had failures: $UPG_PROBE"
api_py "
_, n = api('GET', '/api/nodes/$N_ID')
assert n.get('agent_version') == 'v1.1.0', f'expected upgraded agent_version v1.1.0, got {n.get(\"agent_version\")}'
" || fail "agent version did not upgrade to v1.1.0"

echo "[10/12] Verifying offline disable -> agent reconnects and actually disables port-guard..."
remote "docker stop $PG_AGENT >/dev/null"
api_py "
import time
for _ in range(30):
    _, n = api('GET', '/api/nodes/$N_ID')
    if not n.get('online'): break
    time.sleep(0.3)
_, d = api('PUT', '/api/nodes/$N_ID/port-guard', {'enabled': False, 'ports': [], 'ssh_ports': []})
assert d['status']['state'] == 'off', d
" || fail "offline disable PUT failed"
remote "docker start $PG_AGENT >/dev/null"
api_py "
import time
for _ in range(40):
    _, d = api('GET', '/api/nodes/$N_ID/port-guard')
    if d.get('online') and d['status']['state'] == 'off' and d['status']['effective'] is False:
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit('agent did not disable after reconnect')
" || fail "agent did not turn off after reconnect"
sleep 1
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_UNAUTH_TCP), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
'" || fail "port 19999 still blocked after offline disable + reconnect"

echo "[11/12] Verifying -portguard-off (off_local) and old backup restore safety..."
# 11a: 重新开启 -> 确认 active -> 执行 -portguard-off -> off_local -> 重连不自动开启 -> 面板可重新开启
api_py "
_, d = api('PUT', '/api/nodes/$N_ID/port-guard', {'enabled': True, 'ports': [{'proto': 'tcp', 'port': $PORT_CUSTOM}], 'ssh_ports': []})
_, c = api('POST', '/api/nodes/$N_ID/port-guard/confirm', {'revision': d['revision']})
assert c['status']['state'] == 'active', c
" || fail "re-enable before -portguard-off failed"

remote "docker exec $PG_AGENT /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml -portguard-off" || fail "-portguard-off failed"
api_py "
import time
for _ in range(30):
    _, d = api('GET', '/api/nodes/$N_ID/port-guard')
    if d['status']['state'] == 'off_local' and d['status']['effective'] is False:
        raise SystemExit(0)
    time.sleep(0.3)
raise SystemExit('master did not observe off_local')
" || fail "master did not observe off_local"

# 重启 Agent 重连 -> 仍保持 off_local，不自动开启
remote "docker restart $PG_AGENT >/dev/null"
sleep 3
api_py "
_, d = api('GET', '/api/nodes/$N_ID/port-guard')
assert d.get('online') and d['status']['state'] == 'off_local', d
# 面板重新开启 -> 恢复 active
_, p = api('PUT', '/api/nodes/$N_ID/port-guard', {'enabled': True, 'ports': [{'proto': 'tcp', 'port': $PORT_CUSTOM}], 'ssh_ports': []})
_, c = api('POST', '/api/nodes/$N_ID/port-guard/confirm', {'revision': p['revision']})
assert c['status']['state'] == 'active', c
" || fail "re-enable after off_local failed"

# 11b: 主控恢复旧备份（DB revision 回退为 1）-> 不自动收紧并给出明确提示
remote "docker stop $PG_MASTER >/dev/null"
remote "python3 - <<'PYEOF'
import sqlite3
db = sqlite3.connect('$PG_DATA/master-data/zproxy.db')
db.execute('UPDATE node_port_guard SET revision = 1, confirmed_revision = 1, enabled = 1, last_state = \"active\", last_reason = \"\" WHERE node_id = $N_ID')
db.commit()
db.close()
PYEOF"
remote "docker start $PG_MASTER >/dev/null"
api_py "
import time
for _ in range(40):
    try:
        _, d = api('GET', '/api/nodes/$N_ID/port-guard')
        if d.get('online') and d['revision'] > 1 and '请重新编辑保存' in (d['status'].get('reason') or ''):
            print('backup restore warning ok:', d['status']['reason'])
            raise SystemExit(0)
    except Exception:
        pass
    time.sleep(0.5)
raise SystemExit('master did not show mismatch warning after old backup restore')
" || fail "old backup restore warning missing"

echo "[12/12] Verifying install-agent.sh uninstall cleans inet zproxy_portguard/ipblock/iplist tables..."
# 先确保三张表都存在，再运行真实 install-agent.sh uninstall（在隔离容器内用轻量 stub 模拟 OpenRC）
remote "docker exec $PG_AGENT sh -ec '
  nft add table inet zproxy_portguard
  nft add table inet zproxy_ipblock
  nft add table inet zproxy_iplist
  printf \"#!/bin/sh\nexit 0\n\" > /usr/local/bin/rc-service
  printf \"#!/bin/sh\nexit 0\n\" > /usr/local/bin/rc-update
  chmod +x /usr/local/bin/rc-service /usr/local/bin/rc-update
  curl -fsSL http://$MASTER_V4:8080/dl/install-agent.sh | sh -s -- uninstall
  TABLES=\$(nft list tables)
  echo \"tables after uninstall: \$TABLES\"
  echo \"\$TABLES\" | grep -q zproxy_portguard && exit 1 || true
  echo \"\$TABLES\" | grep -q zproxy_ipblock && exit 1 || true
  echo \"\$TABLES\" | grep -q zproxy_iplist && exit 1 || true
'" || fail "install-agent.sh uninstall did not clean nft tables"

echo "PASS: e2e-pg3 (Real Master + Real Agent full-stack PORTGUARD1) all 12 checks succeeded!"
