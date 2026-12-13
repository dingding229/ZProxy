#!/usr/bin/env bash
# PORTGUARD1 主控侧端到端验证脚本（B 线：真实主控 + 容器内 Mock Agent，多槽位 ZPROXY_SLOT_AWARE=1）。
# 安全约束：仅在隔离的 zproxy-pg2-net-* 容器网络中运行，绝不使用 --network host，绝不在宿主机启用任何防护规则。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-pg2-pass-2026"
PG_NET="zproxy-pg2-net-s${ZPROXY_SLOT}"
PG_MASTER="zproxy-pg2-master-s${ZPROXY_SLOT}"
PG_AGENT="zproxy-pg2-mockagent-s${ZPROXY_SLOT}"
PG_URL="http://127.0.0.1:${MASTER_PORT}"
PG_DATA="$DEVDATA/pg2"

cleanup() {
  remote "docker rm -f $PG_AGENT $PG_MASTER >/dev/null 2>&1 || true"
  remote "docker network rm $PG_NET >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ($PG_MASTER) ---" >&2
  remote "docker logs --tail 60 $PG_MASTER 2>&1 || true" >&2
  echo "--- mock agent logs ($PG_AGENT) ---" >&2
  remote "docker logs --tail 60 $PG_AGENT 2>&1 || true" >&2
  exit 1
}

wait_master() {
  for _ in $(seq 1 30); do
    if remote "curl -fsS $PG_URL/healthz >/dev/null 2>&1"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "[1/7] Building master binary & preparing isolated network (slot=${ZPROXY_SLOT}, port=${MASTER_PORT})..."
cleanup
"$(dirname "$0")/down.sh" >/dev/null 2>&1 || true
remote "rm -rf $PG_DATA && mkdir -p $PG_DATA/master $PG_DATA/ipgeo $PG_DATA/mock"
"$(dirname "$0")/build.sh" "e2e-pg2" >/dev/null

remote "cat > $PG_DATA/ipgeo/dbip-asn-lite.csv <<'EOF'
1.1.1.0,1.1.1.255,13335,Cloudflare Inc
EOF"

remote "cat > $PG_DATA/master/config.yaml <<'EOF'
listen: 0.0.0.0:8080
data_dir: /var/lib/zproxy
ipgeo_dir: /usr/share/zproxy/ipgeo
log:
  level: info
EOF"

remote "docker network create $PG_NET >/dev/null"
remote "docker run -d --name $PG_MASTER --network $PG_NET \
  -p 127.0.0.1:${MASTER_PORT}:8080 \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-master-linux-\${ZPROXY_ARCH:-amd64}:/usr/local/bin/zproxy-master:ro \
  -v \$(pwd)/$PG_DATA/master:/var/lib/zproxy \
  -v \$(pwd)/$PG_DATA/ipgeo:/usr/share/zproxy/ipgeo:ro \
  debian:bookworm-slim /usr/local/bin/zproxy-master -c /var/lib/zproxy/config.yaml >/dev/null"

# 安全断言：容器绝不能处于 host 网络模式
NET_MODE="$(remote "docker inspect -f '{{.HostConfig.NetworkMode}}' $PG_MASTER")"
[ "$NET_MODE" != "host" ] || fail "security assertion failed: master container must not use host network"

wait_master || fail "master did not become healthy"
setup_admin_from_logs "$PG_MASTER" "$PG_URL" "$ADMIN_PASS" || fail "setup admin failed"

echo "[2/7] Logging in and creating node..."
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $PG_DATA/admin.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $PG_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "admin login failed: HTTP $LOGIN_CODE"

N1_JSON="$(remote "curl -fsS -b $PG_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"pg2-node-1\",\"address\":\"45.33.80.10\"}' $PG_URL/api/nodes")"
N1_ID="$(printf '%s' "$N1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
N1_TOK="$(printf '%s' "$N1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

# 离线时 scan / PUT 均返回 409
OFF_SCAN="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X POST -b $PG_DATA/admin.cookie -H 'Content-Type: application/json' -d '{}' $PG_URL/api/nodes/$N1_ID/port-guard/scan")"
[ "$OFF_SCAN" = "409" ] || fail "expected 409 for offline scan, got $OFF_SCAN"

# 写入纯 Python 标准库 WebSocket Mock Agent（仅内存态模拟，不触碰任何防火墙）
remote "cat > $PG_DATA/mock/agent.py <<'PYEOF'
import base64, hashlib, json, os, socket, struct, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MASTER_HOST = os.environ['MASTER_HOST']
MASTER_PORT = int(os.environ['MASTER_PORT'])
TOKEN = os.environ['NODE_TOKEN']
INIT_REV = int(os.environ.get('INIT_REV', '0'))
INIT_STATE = os.environ.get('INIT_STATE', 'off')

applies = []
lock = threading.Lock()
ws_sock = None
stop_evt = threading.Event()

def ws_send(sock, obj):
    raw = json.dumps(obj).encode('utf-8')
    mask = os.urandom(4)
    hdr = bytearray([0x81])
    n = len(raw)
    if n < 126:
        hdr.append(0x80 | n)
    elif n < 65536:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack('!H', n))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack('!Q', n))
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(raw))
    sock.sendall(bytes(hdr) + mask + masked)

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c:
            return None
        buf.extend(c)
    return bytes(buf)

def ws_recv(sock):
    h = recv_exact(sock, 2)
    if not h:
        return None, None
    op = h[0] & 0x0f
    ln = h[1] & 0x7f
    if ln == 126:
        ln = struct.unpack('!H', recv_exact(sock, 2))[0]
    elif ln == 127:
        ln = struct.unpack('!Q', recv_exact(sock, 8))[0]
    payload = recv_exact(sock, ln)
    return op, payload

def run_ws():
    global ws_sock
    s = socket.create_connection((MASTER_HOST, MASTER_PORT), timeout=10)
    s.settimeout(None)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f'GET /api/agent/ws HTTP/1.1\r\n'
        f'Host: {MASTER_HOST}:{MASTER_PORT}\r\n'
        f'Upgrade: websocket\r\n'
        f'Connection: Upgrade\r\n'
        f'Sec-WebSocket-Key: {key}\r\n'
        f'Sec-WebSocket-Version: 13\r\n'
        f'Authorization: Bearer {TOKEN}\r\n\r\n'
    )
    s.sendall(req.encode())
    resp = b''
    while b'\r\n\r\n' not in resp:
        c = s.recv(1024)
        if not c:
            raise RuntimeError('handshake closed')
        resp += c
    assert b'101' in resp.split(b'\r\n', 1)[0], resp
    ws_sock = s

    ws_send(s, {
        'type': 'hello',
        'data': {
            'agent_version': '0.0.15',
            'protocol_version': 1,
            'capabilities': ['port.guard.v1'],
        },
    })
    op, raw = ws_recv(s)
    env = json.loads(raw.decode())
    assert env['type'] == 'welcome', env

    # 连接建立后立即上报心跳与初始状态（与真实 Agent 一致）
    ws_send(s, {
        'type': 'heartbeat',
        'data': {'uptime_sec': 1},
    })
    ws_send(s, {
        'type': 'port_guard.report',
        'data': {
            'time': int(time.time()),
            'revision': INIT_REV,
            'state': INIT_STATE,
            'active_revision': 0,
            'ssh_ports': [22],
        },
    })

    while not stop_evt.is_set():
        op, raw = ws_recv(s)
        if op is None:
            break
        if op == 9:  # ping -> pong
            continue
        if op != 1:
            continue
        env = json.loads(raw.decode())
        t = env.get('type')
        if t == 'port_guard.scan':
            ws_send(s, {
                'type': 'port_guard.scan.resp',
                'id': env.get('id', ''),
                'data': {
                    'available': True,
                    'ssh_ports': [22],
                    'listeners': [
                        {'proto': 'tcp', 'port': 22, 'process': 'sshd', 'kind': 'ssh'},
                        {'proto': 'tcp', 'port': 443, 'process': 'nginx', 'kind': 'other'},
                    ],
                },
            })
        elif t == 'port_guard.apply':
            d = env.get('data') or {}
            with lock:
                applies.append(d)
            if d.get('confirmed') and d.get('enabled'):
                ws_send(s, {
                    'type': 'port_guard.report',
                    'data': {
                        'time': int(time.time()),
                        'revision': d['revision'],
                        'state': 'active',
                        'active_revision': d['revision'],
                        'ssh_ports': [22],
                        'allowed': [{'proto': 'tcp', 'port': 22, 'source': 'ssh', 'label': 'sshd'}],
                        'drops': [{'proto': 'tcp', 'port': 3306, 'ip': '1.1.1.42', 'count': 7, 'time': int(time.time())}],
                    },
                })
            elif not d.get('confirmed') and d.get('enabled'):
                ws_send(s, {
                    'type': 'port_guard.report',
                    'data': {
                        'time': int(time.time()),
                        'revision': d['revision'],
                        'state': 'pending',
                        'deadline_in': d.get('confirm_sec', 120),
                        'active_revision': 0,
                        'ssh_ports': [22],
                    },
                })

class Ctrl(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if self.path == '/applies':
            with lock:
                body = json.dumps(applies).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

threading.Thread(target=run_ws, daemon=True).start()
ThreadingHTTPServer(('0.0.0.0', 9900), Ctrl).serve_forever()
PYEOF"

start_mock_agent() {
  local init_rev="${1:-0}" init_state="${2:-off}"
  remote "docker rm -f $PG_AGENT >/dev/null 2>&1 || true"
  remote "docker run -d --name $PG_AGENT --network $PG_NET \
    -e MASTER_HOST=$PG_MASTER -e MASTER_PORT=8080 -e NODE_TOKEN=$N1_TOK \
    -e INIT_REV=$init_rev -e INIT_STATE=$init_state \
    -v \$(pwd)/$PG_DATA/mock/agent.py:/agent.py:ro \
    python:3.12-slim python3 /agent.py >/dev/null"
  for _ in $(seq 1 20); do
    if remote "curl -fsS -b $PG_DATA/admin.cookie $PG_URL/api/nodes/$N1_ID" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
      sleep 0.5
      return 0
    fi
    sleep 0.5
  done
  fail "mock agent did not come online"
}

echo "[3/7] Starting mock agent (off) and verifying scan, PUT pending, and 409 on second PUT..."
start_mock_agent 0 off

APPLIES_INIT="$(remote "docker exec $PG_AGENT python3 -c 'import urllib.request; print(urllib.request.urlopen(\"http://127.0.0.1:9900/applies\").read().decode())'")"
[ "$APPLIES_INIT" = "[]" ] || fail "master must not send apply when off & agent reports off, got $APPLIES_INIT"

SCAN_JSON="$(remote "curl -fsS -X POST -b $PG_DATA/admin.cookie -H 'Content-Type: application/json' -d '{}' $PG_URL/api/nodes/$N1_ID/port-guard/scan")"
printf '%s' "$SCAN_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["available"] and 22 in d["ssh_ports"] and len(d["listeners"])==2, d' || fail "unexpected scan: $SCAN_JSON"

PUT_JSON="$(remote "curl -fsS -X PUT -b $PG_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"enabled\":true,\"ports\":[{\"proto\":\"tcp\",\"port\":443}],\"ssh_ports\":[22]}' \
  $PG_URL/api/nodes/$N1_ID/port-guard")"
printf '%s' "$PUT_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["revision"]==1 and d["status"]["state"]=="pending" and d["status"]["deadline_at"]>0 and d["status"]["deadline_in"]>0 and d["status"]["effective"] is True, d' || fail "unexpected PUT: $PUT_JSON"

PUT2_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X PUT -b $PG_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"enabled\":true,\"ports\":[{\"proto\":\"tcp\",\"port\":80}]}' \
  $PG_URL/api/nodes/$N1_ID/port-guard")"
[ "$PUT2_CODE" = "409" ] || fail "expected 409 pending on second PUT, got $PUT2_CODE"

echo "[4/7] Confirming rev=1, verifying active state, node badge, and geo-enriched drops..."
CONF_JSON="$(remote "curl -fsS -X POST -b $PG_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"revision\":1}' $PG_URL/api/nodes/$N1_ID/port-guard/confirm")"
printf '%s' "$CONF_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["status"]["state"] == "active" and d["status"]["active_revision"] == 1 and d["status"]["effective"] is True and d["status"]["deadline_in"] == 0, d
assert len(d["drops"]) == 1 and d["drops"][0]["port"] == 3306 and d["drops"][0]["asn"] == 13335, d
' || fail "unexpected confirm response: $CONF_JSON"

NODE_DETAIL="$(remote "curl -fsS -b $PG_DATA/admin.cookie $PG_URL/api/nodes/$N1_ID")"
printf '%s' "$NODE_DETAIL" | grep -q '"port_guard_state":"active"' || fail "node detail missing port_guard_state=active"

echo "[5/7] Verifying rollback restores previous confirmed config with larger revision..."
remote "curl -fsS -X PUT -b $PG_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"enabled\":true,\"ports\":[{\"proto\":\"tcp\",\"port\":8443}],\"ssh_ports\":[22]}' \
  $PG_URL/api/nodes/$N1_ID/port-guard >/dev/null"
RB_JSON="$(remote "curl -fsS -X POST -b $PG_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"revision\":2}' $PG_URL/api/nodes/$N1_ID/port-guard/rollback")"
printf '%s' "$RB_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["revision"]==3 and d["config"]["ports"][0]["port"]==443, d' || fail "unexpected rollback: $RB_JSON"

echo "[6/7] Verifying reconnect resends confirmed config..."
start_mock_agent 0 off
sleep 1
APPLIES_RECONN="$(remote "docker exec $PG_AGENT python3 -c 'import urllib.request; print(urllib.request.urlopen(\"http://127.0.0.1:9900/applies\").read().decode())'")"
printf '%s' "$APPLIES_RECONN" | python3 -c 'import json,sys; arr=json.load(sys.stdin); assert len(arr)>=1 and arr[-1]["revision"]==3 and arr[-1]["confirmed"] is True, arr' || fail "expected confirmed resend on reconnect: $APPLIES_RECONN"

echo "[7/7] Verifying old backup restore (agent revision=50 > master revision) does NOT auto re-tighten..."
start_mock_agent 50 off
sleep 1
APPLIES_BK="$(remote "docker exec $PG_AGENT python3 -c 'import urllib.request; print(urllib.request.urlopen(\"http://127.0.0.1:9900/applies\").read().decode())'")"
[ "$APPLIES_BK" = "[]" ] || fail "master must NOT auto re-tighten when agent reports higher revision=50, got $APPLIES_BK"

AFTER_BK="$(remote "curl -fsS -b $PG_DATA/admin.cookie $PG_URL/api/nodes/$N1_ID/port-guard")"
printf '%s' "$AFTER_BK" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["revision"]==50 and d["config"]["enabled"] is False, d' || fail "expected revision=50 & enabled=false after backup restore: $AFTER_BK"

echo "PASS: e2e-pg2 (Master + Mock Agent) all checks succeeded!"
