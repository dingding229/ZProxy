#!/usr/bin/env bash
# PORTGUARD1 Agent 侧端到端验证脚本（内置 mock 主控，多槽位 ZPROXY_SLOT_AWARE=1）。
# 严禁使用 --network host，仅在隔离 zproxy- 容器网络中测试。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

PG_NET="zproxy-pg1-net-s${ZPROXY_SLOT}"
PG_MOCK="zproxy-pg1-mock-s${ZPROXY_SLOT}"
PG_AGENT="zproxy-pg1-agent-s${ZPROXY_SLOT}"
PG_UPSTREAM="zproxy-pg1-upstream-s${ZPROXY_SLOT}"
PG_CLI1="zproxy-pg1-cli1-s${ZPROXY_SLOT}"
PG_CLI2="zproxy-pg1-cli2-s${ZPROXY_SLOT}"
PG_LEASE="zproxy-pg1-lease-s${ZPROXY_SLOT}"
PG_DATA="$DEVDATA/pg1"

SUBNET_V4="203.0.113.$((ZPROXY_SLOT * 64))/26"
SUBNET_V6="fd00:7a70:${ZPROXY_SLOT}::/64"
MOCK_V4="203.0.113.$((ZPROXY_SLOT * 64 + 10))"
AGENT_V4="203.0.113.$((ZPROXY_SLOT * 64 + 11))"
AGENT_V6="fd00:7a70:${ZPROXY_SLOT}::11"
UPSTREAM_V4="203.0.113.$((ZPROXY_SLOT * 64 + 12))"
CLI1_V4="203.0.113.$((ZPROXY_SLOT * 64 + 20))"
CLI1_V6="fd00:7a70:${ZPROXY_SLOT}::20"
CLI2_V4="203.0.113.$((ZPROXY_SLOT * 64 + 21))"

PORT_SSH=2222
PORT_FWD=19301
PORT_FWD2=19302
PORT_UDP_FWD=19303
PORT_HOP=19310
PORT_CUSTOM=18888
PORT_UNAUTH_TCP=19999
PORT_UNAUTH_UDP=19998
AGENT_TOKEN="pg1-e2e-token-secret"
PG_IMAGE="zproxy-dev-pg1:local"

cleanup() {
  remote "docker rm -f $PG_LEASE $PG_CLI2 $PG_CLI1 $PG_UPSTREAM $PG_AGENT $PG_MOCK >/dev/null 2>&1 || true"
  remote "docker network rm $PG_NET >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- mock master logs ($PG_MOCK) ---" >&2
  remote "docker logs --tail 60 $PG_MOCK 2>&1 || true" >&2
  echo "--- agent logs ($PG_AGENT) ---" >&2
  remote "docker logs --tail 60 $PG_AGENT 2>&1 || true" >&2
  exit 1
}

echo "[1/9] Building zproxy-agent & test image with real dropbear SSH server (slot=${ZPROXY_SLOT})..."
cleanup
remote "rm -rf $PG_DATA && mkdir -p $PG_DATA/mock $PG_DATA/agent $PG_DATA/agent-data $PG_DATA/img"
"$(dirname "$0")/build.sh" dev >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"

# 构建含真实 dropbear + python3 的测试镜像（仅用于隔离容器，绝不触碰宿主机）
remote "cat > $PG_DATA/img/Dockerfile <<'EOF'
FROM zproxy-dev-agent:local
RUN set -eux; \
  apt-get update; \
  apt-get install -y --no-install-recommends dropbear-bin python3; \
  rm -rf /var/lib/apt/lists/*
EOF
flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker build -q -t $PG_IMAGE $PG_DATA/img >/dev/null"

echo "[2/9] Starting isolated IPv4+IPv6 network ($SUBNET_V4, $SUBNET_V6), upstream, mock master, and agent..."
remote "docker network create --ipv6 --subnet=$SUBNET_V4 --subnet=$SUBNET_V6 $PG_NET >/dev/null"

# 上游 TCP + UDP echo 服务
remote "docker run -d --name $PG_UPSTREAM --network $PG_NET --ip $UPSTREAM_V4 \
  python:3.12-slim python3 -c '
import socket, threading
def tcp_h(c):
    try:
        while True:
            d = c.recv(4096)
            if not d: break
            c.sendall(d)
    except Exception:
        pass
    finally:
        c.close()
def udp_loop():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((\"0.0.0.0\", 9001))
    while True:
        d, a = u.recvfrom(4096)
        u.sendto(d, a)
threading.Thread(target=udp_loop, daemon=True).start()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"0.0.0.0\", 9000))
s.listen(64)
while True:
    c, _ = s.accept()
    threading.Thread(target=tcp_h, args=(c,), daemon=True).start()
' >/dev/null"

# Mock 主控（支持 /api/agent/ws、/ctrl/state、/ctrl/scan、/ctrl/apply_pg、/ctrl/apply_cfg）
remote "cat > $PG_DATA/mock/server.py <<'PYEOF'
import base64, hashlib, json, os, socket, struct, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ['AGENT_TOKEN']
UPSTREAM = os.environ['UPSTREAM_V4']
PORT_FWD = int(os.environ['PORT_FWD'])
PORT_UDP_FWD = int(os.environ['PORT_UDP_FWD'])

lock = threading.Lock()
ws_sock = None
hello_caps = []
reports = []
scan_waiters = {}
scan_results = {}

def ws_send(sock, obj):
    raw = json.dumps(obj).encode('utf-8')
    hdr = bytearray([0x81])
    n = len(raw)
    if n < 126:
        hdr.append(n)
    elif n < 65536:
        hdr.append(126)
        hdr.extend(struct.pack('!H', n))
    else:
        hdr.append(127)
        hdr.extend(struct.pack('!Q', n))
    sock.sendall(bytes(hdr) + raw)

def ws_recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c: return None
        buf.extend(c)
    return bytes(buf)

def ws_read_frame(sock):
    h = ws_recv_exact(sock, 2)
    if not h: return None, None
    op = h[0] & 0x0f
    masked = (h[1] & 0x80) != 0
    length = h[1] & 0x7f
    if length == 126:
        length = struct.unpack('!H', ws_recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack('!Q', ws_recv_exact(sock, 8))[0]
    mask = ws_recv_exact(sock, 4) if masked else b''
    payload = ws_recv_exact(sock, length)
    if payload is None: return None, None
    if masked:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return op, payload

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, fmt, *args): pass

    def reply(self, code, data, ctype='application/json'):
        if isinstance(data, str): data = data.encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == '/api/agent/ws':
            if self.headers.get('Authorization') != f'Bearer {TOKEN}':
                self.reply(401, b'')
                return
            key = self.headers.get('Sec-WebSocket-Key', '')
            acc = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
            self.wfile.write((
                'HTTP/1.1 101 Switching Protocols\r\n'
                'Upgrade: websocket\r\n'
                'Connection: Upgrade\r\n'
                f'Sec-WebSocket-Accept: {acc}\r\n\r\n'
            ).encode())
            self.wfile.flush()
            self.handle_ws(self.connection)
            return
        if self.path == '/ctrl/state':
            with lock:
                out = json.dumps({'connected': ws_sock is not None, 'caps': hello_caps, 'reports': reports})
            self.reply(200, out)
            return
        if self.path == '/dl/agent/dev/manifest.json':
            raw_bin = open('/agent.bin', 'rb').read()
            arch = os.environ.get('ZPROXY_ARCH', 'amd64')
            manifest = {
                'version': 'dev',
                'created_at': int(time.time()),
                'files': {
                    f'linux-{arch}': {
                        'url': f'/dl/agent/dev/zproxy-agent-linux-{arch}',
                        'sha256': hashlib.sha256(raw_bin).hexdigest(),
                        'size': len(raw_bin),
                    }
                }
            }
            self.reply(200, json.dumps(manifest))
            return
        if self.path.startswith('/dl/agent/dev/zproxy-agent-linux-'):
            raw_bin = open('/agent.bin', 'rb').read()
            self.reply(200, raw_bin, 'application/octet-stream')
            return
        self.reply(404, b'')

    def do_POST(self):
        n = int(self.headers.get('Content-Length', '0'))
        raw = self.rfile.read(n) if n > 0 else b'{}'
        if self.path == '/ctrl/scan':
            req_id = f'scan-{int(time.time()*1000)}'
            ev = threading.Event()
            with lock:
                s = ws_sock
                scan_waiters[req_id] = ev
            if s is None:
                self.reply(503, b'offline')
                return
            ws_send(s, {'type': 'port_guard.scan', 'id': req_id, 'data': {}})
            if not ev.wait(5):
                self.reply(504, b'timeout')
                return
            with lock:
                res = scan_results.pop(req_id, {})
            self.reply(200, json.dumps(res))
            return
        if self.path == '/ctrl/apply_pg':
            with lock:
                s = ws_sock
            if s is None:
                self.reply(503, b'offline')
                return
            ws_send(s, {'type': 'port_guard.apply', 'data': json.loads(raw.decode())})
            self.reply(200, b'OK', 'text/plain')
            return
        if self.path == '/ctrl/apply_cfg':
            with lock:
                s = ws_sock
            if s is None:
                self.reply(503, b'offline')
                return
            ws_send(s, {'type': 'config.apply', 'data': json.loads(raw.decode())})
            self.reply(200, b'OK', 'text/plain')
            return
        if self.path == '/ctrl/upgrade':
            with lock:
                s = ws_sock
            if s is None:
                self.reply(503, b'offline')
                return
            ws_send(s, {'type': 'upgrade', 'id': 'upg-pg1', 'data': {'version': 'dev', 'url': '/dl/agent/dev/manifest.json'}})
            self.reply(200, b'OK', 'text/plain')
            return
        self.reply(404, b'')

    def handle_ws(self, sock):
        global ws_sock
        op, payload = ws_read_frame(sock)
        if op != 1 or not payload: return
        msg = json.loads(payload.decode())
        with lock:
            hello_caps[:] = msg.get('data', {}).get('capabilities', [])
            ws_sock = sock
        ws_send(sock, {'type': 'welcome', 'data': {'node_id': 1, 'node_name': 'pg1-node', 'heartbeat_interval_sec': 10, 'traffic_interval_sec': 30, 'server_time': int(time.time())}})
        ws_send(sock, {'type': 'config.apply', 'data': {
            'revision': 1,
            'outbound': {'block_private_ip': False},
            'forwards': [
                {'tag': 'fwd-tcp', 'listen': '0.0.0.0', 'port': PORT_FWD, 'network': 'tcp', 'targets': [{'addr': f'{UPSTREAM}:9000', 'weight': 1}], 'balance': 'roundrobin', 'udp_idle_sec': 60},
                {'tag': 'fwd-udp', 'listen': '0.0.0.0', 'port': PORT_UDP_FWD, 'network': 'udp', 'targets': [{'addr': f'{UPSTREAM}:9001', 'weight': 1}], 'balance': 'roundrobin', 'udp_idle_sec': 60}
            ]
        }})
        try:
            while True:
                op, payload = ws_read_frame(sock)
                if op is None or op == 8: break
                if op == 9:
                    p = payload or b''
                    sock.sendall(bytes([0x8a, len(p)]) + p)
                    continue
                if op != 1: continue
                m = json.loads(payload.decode())
                t = m.get('type')
                if t == 'port_guard.report':
                    with lock:
                        reports.append(m.get('data', {}))
                elif t == 'port_guard.scan.resp':
                    rid = m.get('id', '')
                    with lock:
                        scan_results[rid] = m.get('data', {})
                        ev = scan_waiters.pop(rid, None)
                    if ev: ev.set()
        except Exception:
            pass
        finally:
            with lock:
                if ws_sock is sock: ws_sock = None

srv = ThreadingHTTPServer(('0.0.0.0', 8080), Handler)
print('mock master ready', flush=True)
srv.serve_forever()
PYEOF"

remote "docker run -d --name $PG_MOCK --network $PG_NET --ip $MOCK_V4 \
  -e AGENT_TOKEN=$AGENT_TOKEN \
  -e UPSTREAM_V4=$UPSTREAM_V4 \
  -e PORT_FWD=$PORT_FWD \
  -e PORT_UDP_FWD=$PORT_UDP_FWD \
  -e ZPROXY_ARCH=\${ZPROXY_ARCH:-amd64} \
  -v \$(pwd)/$PG_DATA/mock/server.py:/server.py:ro \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-\${ZPROXY_ARCH:-amd64}:/agent.bin:ro \
  python:3.12-slim python3 /server.py >/dev/null"
sleep 1

remote "cat > $PG_DATA/agent/config.yaml <<EOF
master_url: http://$MOCK_V4:8080
token: $AGENT_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

# 在隔离容器内启动：真实 dropbear SSH(2222) + 未放行测试服务(TCP 19999 / UDP 19998 / 自定义 TCP 18888) + 跳跃端口重定向(19310->19303) + zproxy-agent
remote "cat > $PG_DATA/agent/entrypoint.sh <<'EOF'
#!/bin/sh
set -eu
mkdir -p /etc/dropbear
dropbear -R -p $PORT_SSH
# 模拟 Hysteria2 端口跳跃 prerouting redirect（UDP ${PORT_HOP} -> ${PORT_UDP_FWD}）
nft -f - <<NFT
add table inet zproxy_hop_test
add chain inet zproxy_hop_test prerouting { type nat hook prerouting priority dstnat; policy accept; }
add rule inet zproxy_hop_test prerouting udp dport ${PORT_HOP} redirect to :${PORT_UDP_FWD}
NFT
# 辅助测试服务（双栈 TCP 19999、TCP 18888、UDP 19998）
python3 -c '
import socket, threading
def tcp_srv(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind((\"::\", port))
    s.listen(32)
    def h(c):
        try:
            while True:
                d = c.recv(1024)
                if not d: break
                c.sendall(d)
        except Exception:
            pass
        finally:
            c.close()
    while True:
        c, _ = s.accept()
        threading.Thread(target=h, args=(c,), daemon=True).start()
def udp_srv(port):
    u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    u.bind((\"::\", port))
    while True:
        d, a = u.recvfrom(4096)
        u.sendto(d, a)
threading.Thread(target=tcp_srv, args=($PORT_UNAUTH_TCP,), daemon=True).start()
threading.Thread(target=tcp_srv, args=($PORT_CUSTOM,), daemon=True).start()
threading.Thread(target=udp_srv, args=($PORT_UNAUTH_UDP,), daemon=True).start()
import time
while True: time.sleep(60)
' &
# 复制一份可写的二进制到容器内 /usr/local/bin/zproxy-agent，支持零停机升级替换自身
cp /agent.bin /usr/local/bin/zproxy-agent
chmod 0755 /usr/local/bin/zproxy-agent
# 循环拉起 zproxy-agent（仅当不存在活跃 zproxy-agent 时拉起，支持零停机升级接管与 kill -9 重启）
/usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml &
while true; do
  sleep 1
  if ! pidof zproxy-agent zproxy-agent.new >/dev/null 2>&1; then
    /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml &
  fi
done
EOF
chmod +x $PG_DATA/agent/entrypoint.sh"

remote "docker run -d --name $PG_AGENT --network $PG_NET --ip $AGENT_V4 --ip6 $AGENT_V6 --cap-add NET_ADMIN \
  -e ZPROXY_PORTGUARD_LEASE_SEC=9 \
  -e ZPROXY_PORTGUARD_DROP_SEC=2 \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-\${ZPROXY_ARCH:-amd64}:/agent.bin:ro \
  -v \$(pwd)/$PG_DATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v \$(pwd)/$PG_DATA/agent/entrypoint.sh:/entrypoint.sh:ro \
  -v \$(pwd)/$PG_DATA/agent-data:/var/lib/zproxy-agent \
  $PG_IMAGE /entrypoint.sh >/dev/null"

# 硬性安全断言：绝不在宿主机网络命名空间（--network host）启用端口防护
NET_MODE="$(remote "docker inspect -f '{{.HostConfig.NetworkMode}}' $PG_AGENT")"
[ "$NET_MODE" = "$PG_NET" ] || fail "SAFETY ABORT: $PG_AGENT NetworkMode=$NET_MODE != $PG_NET (must NEVER run on host network)"

remote "docker run -d --name $PG_CLI1 --network $PG_NET --ip $CLI1_V4 --ip6 $CLI1_V6 python:3.12-slim sleep 600 >/dev/null"
remote "docker run -d --name $PG_CLI2 --network $PG_NET --ip $CLI2_V4 python:3.12-slim sleep 600 >/dev/null"

# 等待 Agent 连上并声明 port.guard.v1
READY=0
for i in $(seq 1 25); do
  if remote "docker exec $PG_CLI1 python3 -c '
import json, urllib.request, sys
d = json.loads(urllib.request.urlopen(\"http://$MOCK_V4:8080/ctrl/state\", timeout=2).read())
sys.exit(0 if d.get(\"connected\") and \"port.guard.v1\" in d.get(\"caps\", []) else 1)
'"; then
    READY=1
    break
  fi
  sleep 1
done
[ "$READY" = "1" ] || fail "agent did not connect with port.guard.v1 capability"
sleep 1

echo "[3/9] Verifying port_guard.scan detects real dropbear SSH ($PORT_SSH) and ZProxy ports..."
remote "docker exec $PG_CLI1 python3 -c '
import json, urllib.request, sys
req = urllib.request.Request(\"http://$MOCK_V4:8080/ctrl/scan\", data=b\"{}\", method=\"POST\")
res = json.loads(urllib.request.urlopen(req, timeout=6).read())
print(\"SCAN:\", res)
if not res.get(\"available\") or $PORT_SSH not in (res.get(\"ssh_ports\") or []):
    sys.exit(1)
kinds = {(l[\"proto\"], l[\"port\"]): l[\"kind\"] for l in (res.get(\"listeners\") or [])}
if kinds.get((\"tcp\", $PORT_SSH)) != \"ssh\" or kinds.get((\"tcp\", $PORT_FWD)) != \"zproxy\":
    sys.exit(1)
'" || fail "port_guard.scan did not detect dropbear SSH or ZProxy forward"

echo "[4/9] Establishing long TCP conn on unauthorized port $PORT_UNAUTH_TCP, enabling & confirming portguard..."
remote "docker exec -d $PG_CLI1 sh -c 'python3 -c \"
import socket, time
s = socket.create_connection((\\\"$AGENT_V4\\\", $PORT_UNAUTH_TCP), timeout=3)
s.settimeout(10)
s.sendall(b\\\"hi\\\")
assert s.recv(2) == b\\\"hi\\\"
open(\\\"/tmp/long_ready\\\", \\\"w\\\").write(\\\"1\\\")
ok = True
for _ in range(10):
    time.sleep(0.5)
    try:
        s.sendall(b\\\"x\\\")
        if s.recv(1) != b\\\"x\\\":
            ok = False; break
    except Exception:
        ok = False; break
open(\\\"/tmp/long_result\\\", \\\"w\\\").write(\\\"ok\\\" if ok else \\\"broken\\\")
\"'"
for i in $(seq 1 15); do
  if remote "docker exec $PG_CLI1 test -f /tmp/long_ready"; then break; fi
  sleep 0.5
done

# 下发 rev=1（confirmed=false）进入 pending；刻意先停掉 dropbear 模拟确认瞬间 sshd 正在重启，验证确认后 SSH 端口仍被保留放行！
remote "docker exec $PG_CLI1 python3 -c '
import json, urllib.request
cfg = {\"revision\": 1, \"enabled\": True, \"confirmed\": False, \"confirm_sec\": 15,
       \"ports\": [{\"proto\": \"tcp\", \"port\": $PORT_CUSTOM, \"cidrs\": [\"$CLI1_V4/32\"]}]}
req = urllib.request.Request(\"http://$MOCK_V4:8080/ctrl/apply_pg\", data=json.dumps(cfg).encode(), method=\"POST\")
assert urllib.request.urlopen(req, timeout=5).status == 200
'" || fail "apply rev 1 pending failed"
sleep 1
remote "docker exec $PG_AGENT sh -c 'kill \$(pidof dropbear) 2>/dev/null || true'"
sleep 0.5
remote "docker exec $PG_CLI1 python3 -c '
import json, urllib.request
cfg = {\"revision\": 1, \"enabled\": True, \"confirmed\": True, \"confirm_sec\": 15,
       \"ports\": [{\"proto\": \"tcp\", \"port\": $PORT_CUSTOM, \"cidrs\": [\"$CLI1_V4/32\"]}]}
req = urllib.request.Request(\"http://$MOCK_V4:8080/ctrl/apply_pg\", data=json.dumps(cfg).encode(), method=\"POST\")
assert urllib.request.urlopen(req, timeout=5).status == 200
'" || fail "confirm rev 1 failed"
sleep 1
# 重新拉起 dropbear，确认 SSH 2222 仍在 allow_tcp 中未被锁死
remote "docker exec $PG_AGENT dropbear -R -p $PORT_SSH"
sleep 0.5

echo "[5/9] Verifying v4/v6 allow & drop, real SSH banner, port hopping, CIDR restriction, and drop stats..."
# 1) 真实 dropbear SSH（IPv4 & IPv6）必须可连且返回 SSH-2.0 banner
remote "docker exec $PG_CLI1 python3 -c '
import socket
for host in (\"$AGENT_V4\", \"$AGENT_V6\"):
    s = socket.create_connection((host, $PORT_SSH), timeout=3)
    banner = s.recv(64)
    assert b\"SSH-2.0-\" in banner, f\"bad ssh banner on {host}: {banner}\"
    s.close()
'" || fail "SSH locked out on v4 or v6!"

# 2) ZProxy TCP / UDP / 跳跃端口（prerouting redirect $PORT_HOP -> $PORT_UDP_FWD）必须可用
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_FWD), timeout=3)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
for port in ($PORT_UDP_FWD, $PORT_HOP):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2)
    u.sendto(b\"hop\", (\"$AGENT_V4\", port))
    d, _ = u.recvfrom(64)
    assert d == b\"hop\", f\"udp port {port} failed\"
    u.close()
'" || fail "ZProxy TCP/UDP or port-hopping failed under portguard"

# 3) 自定义端口 CIDR 限制：CLI1 放行，CLI2 拦截
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_CUSTOM), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
'" || fail "custom CIDR-allowed client was blocked"
remote "docker exec $PG_CLI2 python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_V4\", $PORT_CUSTOM), timeout=1.5)
    s.close(); sys.exit(1)
except Exception:
    pass
'" || fail "non-CIDR client bypassed custom port restriction"

# 4) 未放行端口 TCP 19999 与 UDP 19998 在 IPv4 与 IPv6 下均被丢弃
remote "docker exec $PG_CLI1 python3 -c '
import socket, sys
for host in (\"$AGENT_V4\", \"$AGENT_V6\"):
    try:
        s = socket.create_connection((host, $PORT_UNAUTH_TCP), timeout=1.5)
        s.close(); print(f\"tcp {host} bypassed\", file=sys.stderr); sys.exit(1)
    except Exception:
        pass
for fam, host in ((socket.AF_INET, \"$AGENT_V4\"), (socket.AF_INET6, \"$AGENT_V6\")):
    u = socket.socket(fam, socket.SOCK_DGRAM)
    u.settimeout(1.2)
    u.sendto(b\"x\", (host, $PORT_UNAUTH_UDP))
    try:
        d, _ = u.recvfrom(64)
        print(f\"udp {host} bypassed: {d}\", file=sys.stderr); sys.exit(1)
    except socket.timeout:
        pass
    u.close()
'" || fail "unauthorized TCP/UDP port was not dropped on v4/v6"

# 5) 开启瞬间已建立的长连接必须保持不断
for i in $(seq 1 15); do
  if remote "docker exec $PG_CLI1 test -f /tmp/long_result"; then break; fi
  sleep 0.5
done
LONG_RES="$(remote "docker exec $PG_CLI1 cat /tmp/long_result")"
[ "$LONG_RES" = "ok" ] || fail "existing long connection was broken when enabling portguard: $LONG_RES"

# 6) 丢弃统计上报包含 19999
sleep 3
remote "docker exec $PG_CLI1 python3 -c '
import json, urllib.request, sys
d = json.loads(urllib.request.urlopen(\"http://$MOCK_V4:8080/ctrl/state\", timeout=2).read())
drops = [dr for r in d.get(\"reports\", []) for dr in (r.get(\"drops\") or [])]
if not any(dr.get(\"port\") == $PORT_UNAUTH_TCP and dr.get(\"count\", 0) >= 1 for dr in drops):
    print(\"DROPS:\", drops, file=sys.stderr); sys.exit(1)
'" || fail "port_guard.report missing drop stats for port $PORT_UNAUTH_TCP"

echo "[6/9] Verifying dynamic add/remove forward, external nft flush ruleset recovery, and zero-downtime upgrade with 0 probe failures..."
remote "docker exec $PG_CLI1 python3 -c '
import json, urllib.request
cfg = {
  \"revision\": 2, \"outbound\": {\"block_private_ip\": False},
  \"forwards\": [
    {\"tag\": \"fwd-tcp\", \"listen\": \"0.0.0.0\", \"port\": $PORT_FWD, \"network\": \"tcp\", \"targets\": [{\"addr\": \"$UPSTREAM_V4:9000\", \"weight\": 1}], \"balance\": \"roundrobin\", \"udp_idle_sec\": 60},
    {\"tag\": \"fwd-tcp2\", \"listen\": \"0.0.0.0\", \"port\": $PORT_FWD2, \"network\": \"tcp\", \"targets\": [{\"addr\": \"$UPSTREAM_V4:9000\", \"weight\": 1}], \"balance\": \"roundrobin\", \"udp_idle_sec\": 60},
    {\"tag\": \"fwd-udp\", \"listen\": \"0.0.0.0\", \"port\": $PORT_UDP_FWD, \"network\": \"udp\", \"targets\": [{\"addr\": \"$UPSTREAM_V4:9001\", \"weight\": 1}], \"balance\": \"roundrobin\", \"udp_idle_sec\": 60}
  ]
}
req = urllib.request.Request(\"http://$MOCK_V4:8080/ctrl/apply_cfg\", data=json.dumps(cfg).encode(), method=\"POST\")
assert urllib.request.urlopen(req, timeout=5).status == 200
'" || fail "apply cfg add fwd2 failed"
remote "docker exec $PG_CLI1 python3 -c '
import socket, time
deadline = time.time() + 5.0
last_err = None
while time.time() < deadline:
    try:
        s = socket.create_connection((\"$AGENT_V4\", $PORT_FWD2), timeout=2)
        s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
        raise SystemExit(0)
    except Exception as e:
        last_err = e
        time.sleep(0.2)
raise SystemExit(f\"connect failed: {last_err}\")
'" || fail "newly added forward port $PORT_FWD2 was not allowed by portguard"

# 外部 nft flush ruleset（模拟 firewalld 重载）→ 下一次续租周期（≤4s）自动全量重建 inet zproxy_portguard
remote "docker exec $PG_AGENT nft flush ruleset"
sleep 5
remote "docker exec $PG_AGENT nft list table inet zproxy_portguard >/dev/null 2>&1" \
  || fail "portguard did not auto-rebuild table after external nft flush ruleset"
remote "docker exec $PG_CLI1 python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_V4\", $PORT_UNAUTH_TCP), timeout=1)
    s.close(); sys.exit(1)
except Exception:
    pass
'" || fail "unauthorized port not blocked after external flush ruleset recovery"

# 开启端口防护下执行真实零停机升级切换，期间持续探测 ZProxy 转发与真实 SSH 必须 0 失败
OLD_PID="$(remote "docker exec $PG_AGENT pidof zproxy-agent")"
remote "docker exec -d $PG_CLI1 sh -c 'python3 -c \"
import socket, time
ok_fwd, fail_fwd, ok_ssh, fail_ssh = 0, 0, 0, 0
end = time.time() + 5.0
while time.time() < end:
    try:
        s = socket.create_connection((\\\"$AGENT_V4\\\", $PORT_FWD), timeout=1.5)
        s.settimeout(1.5)
        s.sendall(b\\\"u\\\")
        if s.recv(1) == b\\\"u\\\": ok_fwd += 1
        else: fail_fwd += 1
        s.close()
    except Exception:
        fail_fwd += 1
    try:
        s = socket.create_connection((\\\"$AGENT_V4\\\", $PORT_SSH), timeout=1.5)
        s.settimeout(1.5)
        if b\\\"SSH-2.0-\\\" in s.recv(64): ok_ssh += 1
        else: fail_ssh += 1
        s.close()
    except Exception:
        fail_ssh += 1
    time.sleep(0.08)
open(\\\"/tmp/upg_probe\\\", \\\"w\\\").write(f\\\"{ok_fwd},{fail_fwd},{ok_ssh},{fail_ssh}\\\")
\"'"
sleep 0.5
remote "docker exec $PG_CLI1 python3 -c '
import urllib.request
req = urllib.request.Request(\"http://$MOCK_V4:8080/ctrl/upgrade\", data=b\"{}\", method=\"POST\")
assert urllib.request.urlopen(req, timeout=5).status == 200
'" || fail "trigger zero-downtime upgrade failed"

for i in $(seq 1 25); do
  if remote "docker exec $PG_CLI1 test -f /tmp/upg_probe"; then break; fi
  sleep 0.5
done
UPG_PROBE="$(remote "docker exec $PG_CLI1 cat /tmp/upg_probe")"
NEW_PID="$(remote "docker exec $PG_AGENT pidof zproxy-agent zproxy-agent.new")"
echo "  zero-downtime upgrade under portguard: old_pid=$OLD_PID new_pid=$NEW_PID probe(ok_fwd,fail_fwd,ok_ssh,fail_ssh)=$UPG_PROBE"
[ "$OLD_PID" != "$NEW_PID" ] || fail "agent PID did not change during zero-downtime upgrade ($OLD_PID == $NEW_PID)"
printf '%s' "$UPG_PROBE" | python3 -c '
import sys
ok_f, fail_f, ok_s, fail_s = map(int, sys.stdin.read().strip().split(","))
assert ok_f >= 10 and fail_f == 0 and ok_s >= 10 and fail_s == 0, f"upgrade probe failures: {ok_f},{fail_f},{ok_s},{fail_s}"
' || fail "zero-downtime upgrade continuous probe had failures: $UPG_PROBE"
# 升级后未放行端口仍保持丢弃
remote "docker exec $PG_CLI1 python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_V4\", $PORT_UNAUTH_TCP), timeout=1)
    s.close(); sys.exit(1)
except Exception:
    pass
'" || fail "portguard did not remain active after zero-downtime upgrade"

echo "[7/9] Verifying unconfirmed auto-revert (master disconnected) and kill -9 restart during pending..."
# 下发 rev=2 收紧（移除自定义端口 $PORT_CUSTOM，confirm_sec=5），随后停掉 mock 主控，验证断主控也会按时自动恢复
remote "docker exec $PG_CLI1 python3 -c '
import json, urllib.request
cfg = {\"revision\": 2, \"enabled\": True, \"confirmed\": False, \"confirm_sec\": 5, \"ports\": []}
req = urllib.request.Request(\"http://$MOCK_V4:8080/ctrl/apply_pg\", data=json.dumps(cfg).encode(), method=\"POST\")
assert urllib.request.urlopen(req, timeout=5).status == 200
'" || fail "apply rev 2 tightening failed"
sleep 1
# 此时 $PORT_CUSTOM 应被拦
remote "docker exec $PG_CLI1 python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_V4\", $PORT_CUSTOM), timeout=1)
    s.close(); sys.exit(1)
except Exception:
    pass
'" || fail "rev 2 pending did not block removed custom port"

remote "docker stop $PG_MOCK >/dev/null"
sleep 6
# 断主控到期后应已自动回滚到 rev 1，$PORT_CUSTOM 恢复连通
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_CUSTOM), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
'" || fail "pending did not auto-revert while master was stopped"

remote "docker start $PG_MOCK >/dev/null"
sleep 3
# pending 中 kill -9 重启后按时恢复
remote "docker exec $PG_CLI1 python3 -c '
import json, urllib.request
cfg = {\"revision\": 3, \"enabled\": True, \"confirmed\": False, \"confirm_sec\": 6, \"ports\": []}
req = urllib.request.Request(\"http://$MOCK_V4:8080/ctrl/apply_pg\", data=json.dumps(cfg).encode(), method=\"POST\")
assert urllib.request.urlopen(req, timeout=5).status == 200
'" || fail "apply rev 3 pending failed"
sleep 1
remote "docker exec $PG_AGENT sh -c 'kill -9 \$(pidof zproxy-agent zproxy-agent.new) 2>/dev/null || pkill -9 -f zproxy-agent'" || true
sleep 7
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_CUSTOM), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
'" || fail "pending did not auto-revert after kill -9 and restart"

echo "[8/9] Verifying -portguard-off emergency CLI and corrupt state file fail-open..."
remote "docker exec $PG_AGENT /usr/local/bin/zproxy-agent -portguard-off -config /etc/zproxy-agent/config.yaml"
sleep 2
# 表已删、未放行端口 $PORT_UNAUTH_TCP 立即恢复连通
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_UNAUTH_TCP), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
'" || fail "-portguard-off did not restore connectivity"

# 写入损坏的 portguard.json 并重启 Agent → 必须 fail-open（不拦截）
remote "sh -c 'echo \"{corrupt\" > $PG_DATA/agent-data/portguard.json && chmod 600 $PG_DATA/agent-data/portguard.json'"
remote "docker exec $PG_AGENT sh -c 'kill -9 \$(pidof zproxy-agent zproxy-agent.new) 2>/dev/null || pkill -9 -f zproxy-agent'" || true
sleep 3
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_UNAUTH_TCP), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
'" || fail "corrupt portguard.json did not fail-open"

echo "[9/9] Verifying crash lease auto-expiry without Agent renewal..."
remote "docker rm -f $PG_AGENT $PG_LEASE >/dev/null 2>&1 || true"
remote "docker run -d --name $PG_LEASE --network $PG_NET --ip $AGENT_V4 --cap-add NET_ADMIN \
  $PG_IMAGE python3 -c '
import socket, threading
def h(c):
    try:
        d = c.recv(16)
        if d: c.sendall(d)
    finally:
        c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"0.0.0.0\", $PORT_UNAUTH_TCP))
s.listen(16)
while True:
    c, _ = s.accept()
    threading.Thread(target=h, args=(c,), daemon=True).start()
' >/dev/null"
sleep 1
remote "docker exec -i $PG_LEASE nft -f - <<NFT
add table inet zproxy_portguard
add set inet zproxy_portguard lease { type inet_proto; flags timeout; }
add element inet zproxy_portguard lease { tcp timeout 5s, udp timeout 5s }
add chain inet zproxy_portguard input { type filter hook input priority filter - 5; policy accept; }
add rule inet zproxy_portguard input meta l4proto != @lease accept
add rule inet zproxy_portguard input tcp flags & (fin|syn|rst|ack) == syn drop
NFT"

remote "docker exec $PG_CLI1 python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_V4\", $PORT_UNAUTH_TCP), timeout=1)
    s.close(); sys.exit(1)
except Exception:
    pass
'" || fail "short-lease zproxy_portguard did not block initially"

sleep 6
remote "docker exec $PG_CLI1 python3 -c '
import socket
s = socket.create_connection((\"$AGENT_V4\", $PORT_UNAUTH_TCP), timeout=2)
s.sendall(b\"ok\"); assert s.recv(2) == b\"ok\"; s.close()
'" || fail "short-lease zproxy_portguard did not auto-expire after agent crash"

echo "PASS: e2e-pg1 all checks succeeded!"
