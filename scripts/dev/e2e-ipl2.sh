#!/usr/bin/env bash
# IPLIST1 Agent 侧端到端验证脚本（使用内置 mock 主控，多槽位 ZPROXY_SLOT_AWARE=1）。
# 覆盖场景：
#   1. Agent 声明 ip.list.v1 能力，收到 ip_list.apply 后带 Bearer 令牌下载正文并校验 SHA256/条数，上报 state=ok
#   2. block 名单拦截新连接并立即断开已有长连接；Allow（白名单）优先于 block 名单放行
#   3. observe 名单放行连接并准确统计 Count/Packets（不与用户态重复计数）
#   4. 大名单更新（>2000 条差异，预装新集合+单事务切换规则）期间持续探测零空窗
#   5. 主控断开与 Agent 重启后从落盘清单/正文恢复继续拦截（fail-closed）
#   6. 租约续租期间持续探测无空窗；停掉 Agent 后短租约 lease 集合到期自动失效恢复连通
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

IPL_NET="zproxy-ipl1-net-s${ZPROXY_SLOT}"
IPL_MOCK="zproxy-ipl1-mock-s${ZPROXY_SLOT}"
IPL_AGENT="zproxy-ipl1-agent-s${ZPROXY_SLOT}"
IPL_UPSTREAM="zproxy-ipl1-upstream-s${ZPROXY_SLOT}"
IPL_CLI_BLK="zproxy-ipl1-clibl-s${ZPROXY_SLOT}"
IPL_CLI_ALLOW="zproxy-ipl1-clial-s${ZPROXY_SLOT}"
IPL_CLI_OBS="zproxy-ipl1-cliob-s${ZPROXY_SLOT}"
IPL_LEASE="zproxy-ipl1-lease-s${ZPROXY_SLOT}"
IPL_LEASE_SRV="zproxy-ipl1-leasesrv-s${ZPROXY_SLOT}"
IPL_DATA="$DEVDATA/ipl1"

SUBNET_CIDR="203.0.113.$((ZPROXY_SLOT * 64))/26"
MOCK_IP="203.0.113.$((ZPROXY_SLOT * 64 + 10))"
AGENT_IP="203.0.113.$((ZPROXY_SLOT * 64 + 11))"
UPSTREAM_IP="203.0.113.$((ZPROXY_SLOT * 64 + 12))"
CLI_BLK_IP="203.0.113.$((ZPROXY_SLOT * 64 + 20))"
CLI_ALLOW_IP="203.0.113.$((ZPROXY_SLOT * 64 + 21))"
CLI_OBS_IP="203.0.113.$((ZPROXY_SLOT * 64 + 22))"
PORT_FWD=19201
AGENT_TOKEN="ipl1-e2e-token-secret"

cleanup() {
  remote "docker rm -f $IPL_LEASE_SRV $IPL_LEASE $IPL_CLI_OBS $IPL_CLI_ALLOW $IPL_CLI_BLK $IPL_UPSTREAM $IPL_AGENT $IPL_MOCK >/dev/null 2>&1 || true"
  remote "docker network rm $IPL_NET >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- mock master logs ($IPL_MOCK) ---" >&2
  remote "docker logs --tail 60 $IPL_MOCK 2>&1 || true" >&2
  echo "--- agent logs ($IPL_AGENT) ---" >&2
  remote "docker logs --tail 60 $IPL_AGENT 2>&1 || true" >&2
  exit 1
}

echo "[1/7] Building zproxy-agent binary & dev agent image (slot=${ZPROXY_SLOT})..."
cleanup
remote "rm -rf $IPL_DATA && mkdir -p $IPL_DATA/mock $IPL_DATA/agent $IPL_DATA/agent-data"
"$(dirname "$0")/build.sh" e2e-ipl1 >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"

echo "[2/7] Starting isolated network ($SUBNET_CIDR), upstream, mock master, and agent..."
remote "docker network create --subnet=$SUBNET_CIDR $IPL_NET >/dev/null"

# 上游 TCP echo 服务
remote "docker run -d --name $IPL_UPSTREAM --network $IPL_NET --ip $UPSTREAM_IP \
  python:3.12-slim python3 -c '
import socket, threading
def h(c):
    try:
        while True:
            d = c.recv(4096)
            if not d: break
            c.sendall(d)
    except Exception:
        pass
    finally:
        c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"0.0.0.0\", 9000))
s.listen(64)
while True:
    c, _ = s.accept()
    threading.Thread(target=h, args=(c,), daemon=True).start()
' >/dev/null"

# 写入轻量级 Python 标准库 HTTP+WS Mock 主控脚本（支持 /api/agent/ws、/api/agent/ip-lists/{sha}、控制接口 /ctrl/*）
remote "cat > $IPL_DATA/mock/server.py <<'PYEOF'
import base64, hashlib, json, os, socket, struct, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ['AGENT_TOKEN']
UPSTREAM = os.environ['UPSTREAM_ADDR']
PORT_FWD = int(os.environ['PORT_FWD'])
ALLOW_IP = os.environ['ALLOW_IP']

state_lock = threading.Lock()
bodies = {}       # sha -> bytes
ws_sock = None
hello_caps = []
reports = []      # list of IPListReport dicts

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
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def ws_read_frame(sock):
    h = ws_recv_exact(sock, 2)
    if not h:
        return None, None
    opcode = h[0] & 0x0f
    masked = (h[1] & 0x80) != 0
    length = h[1] & 0x7f
    if length == 126:
        length = struct.unpack('!H', ws_recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack('!Q', ws_recv_exact(sock, 8))[0]
    mask = ws_recv_exact(sock, 4) if masked else b''
    payload = ws_recv_exact(sock, length)
    if payload is None:
        return None, None
    if masked:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, payload

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path == '/api/agent/ws':
            if self.headers.get('Authorization') != f'Bearer {TOKEN}':
                self.send_response(401)
                self.send_header('Content-Length', '0')
                self.end_headers()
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

        if self.path.startswith('/api/agent/ip-lists/'):
            if self.headers.get('Authorization') != f'Bearer {TOKEN}':
                self.send_response(401)
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            sha = self.path.split('/')[-1]
            with state_lock:
                data = bodies.get(sha)
            if data is None:
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if self.path == '/ctrl/state':
            with state_lock:
                out = json.dumps({'caps': hello_caps, 'connected': ws_sock is not None, 'reports': reports}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return

        self.send_response(404)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get('Content-Length', '0'))
        raw = self.rfile.read(n) if n > 0 else b'{}'
        if self.path == '/ctrl/push_lists':
            req = json.loads(raw.decode())
            with state_lock:
                for item in req.get('bodies', []):
                    b = item['text'].encode('utf-8')
                    bodies[hashlib.sha256(b).hexdigest()] = b
                s = ws_sock
            if s is None:
                self.send_response(503)
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            ws_send(s, {'type': 'ip_list.apply', 'data': req['apply']})
            self.send_response(200)
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'OK')
            return
        self.send_response(404)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def handle_ws(self, sock):
        global ws_sock
        op, payload = ws_read_frame(sock)
        if op != 1 or not payload:
            return
        msg = json.loads(payload.decode())
        with state_lock:
            hello_caps[:] = msg.get('data', {}).get('capabilities', [])
            ws_sock = sock
        ws_send(sock, {'type': 'welcome', 'data': {'node_id': 1, 'node_name': 'ipl1-node', 'heartbeat_interval_sec': 10, 'traffic_interval_sec': 30, 'server_time': int(time.time())}})
        # 下发 TCP 转发配置与 Allow 白名单
        ws_send(sock, {'type': 'config.apply', 'data': {
            'revision': 1,
            'outbound': {'block_private_ip': False},
            'forwards': [{
                'tag': 'fwd-ipl1', 'listen': '0.0.0.0', 'port': PORT_FWD, 'network': 'tcp',
                'targets': [{'addr': UPSTREAM, 'weight': 1}], 'balance': 'roundrobin', 'udp_idle_sec': 60
            }]
        }})
        ws_send(sock, {'type': 'ip_block.apply', 'data': {
            'revision': 1, 'entries': [], 'allow': [f'{ALLOW_IP}/32'], 'auto_watch': False
        }})
        try:
            while True:
                op, payload = ws_read_frame(sock)
                if op is None or op == 8:
                    break
                if op == 9: # ping -> pong
                    sock.sendall(b'\x8a\x00')
                    continue
                if op != 1:
                    continue
                m = json.loads(payload.decode())
                if m.get('type') == 'ip_list.report':
                    with state_lock:
                        reports.append(m.get('data', {}))
        except Exception:
            pass
        finally:
            with state_lock:
                if ws_sock is sock:
                    ws_sock = None

srv = ThreadingHTTPServer(('0.0.0.0', 8080), Handler)
print('mock master ready', flush=True)
srv.serve_forever()
PYEOF"

remote "docker run -d --name $IPL_MOCK --network $IPL_NET --ip $MOCK_IP \
  -e AGENT_TOKEN=$AGENT_TOKEN \
  -e UPSTREAM_ADDR=$UPSTREAM_IP:9000 \
  -e PORT_FWD=$PORT_FWD \
  -e ALLOW_IP=$CLI_ALLOW_IP \
  -v \$(pwd)/$IPL_DATA/mock/server.py:/server.py:ro \
  python:3.12-slim python3 /server.py >/dev/null"
sleep 1

remote "cat > $IPL_DATA/agent/config.yaml <<EOF
master_url: http://$MOCK_IP:8080
token: $AGENT_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

remote "docker run -d --name $IPL_AGENT --network $IPL_NET --ip $AGENT_IP --cap-add NET_ADMIN \
  -e ZPROXY_IPBLOCK_LEASE_SEC=9 \
  -e ZPROXY_IPLIST_REPORT_SEC=2 \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-\${ZPROXY_ARCH:-amd64}:/usr/local/bin/zproxy-agent:ro \
  -v \$(pwd)/$IPL_DATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v \$(pwd)/$IPL_DATA/agent-data:/var/lib/zproxy-agent \
  zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

# 启动 3 个测试客户端容器（block / allow / observe）
remote "docker run -d --name $IPL_CLI_BLK --network $IPL_NET --ip $CLI_BLK_IP python:3.12-slim sleep 600 >/dev/null"
remote "docker run -d --name $IPL_CLI_ALLOW --network $IPL_NET --ip $CLI_ALLOW_IP python:3.12-slim sleep 600 >/dev/null"
remote "docker run -d --name $IPL_CLI_OBS --network $IPL_NET --ip $CLI_OBS_IP python:3.12-slim sleep 600 >/dev/null"

# 等待 Agent 连上并声明 ip.list.v1
READY=0
for i in $(seq 1 20); do
  if remote "docker exec $IPL_CLI_ALLOW python3 -c '
import json, urllib.request, sys
d = json.loads(urllib.request.urlopen(\"http://$MOCK_IP:8080/ctrl/state\", timeout=2).read())
sys.exit(0 if d.get(\"connected\") and \"ip.list.v1\" in d.get(\"caps\", []) else 1)
'"; then
    READY=1
    break
  fi
  sleep 1
done
[ "$READY" = "1" ] || fail "agent did not connect with ip.list.v1 capability"
sleep 1

echo "[3/7] Establishing long connection from block-target IP, then pushing block + observe lists..."
remote "docker exec -d $IPL_CLI_BLK sh -c 'python3 -c \"
import socket, time
s = socket.create_connection((\\\"$AGENT_IP\\\", $PORT_FWD), timeout=5)
s.settimeout(12)
s.sendall(b\\\"hi\\\")
assert s.recv(2) == b\\\"hi\\\"
open(\\\"/tmp/conn_ready\\\", \\\"w\\\").write(\\\"1\\\")
try:
    while True:
        time.sleep(0.5)
        s.sendall(b\\\"x\\\")
        if not s.recv(1):
            break
except Exception:
    pass
open(\\\"/tmp/conn_dropped\\\", \\\"w\\\").write(\\\"1\\\")
\"'"
for i in $(seq 1 15); do
  if remote "docker exec $IPL_CLI_BLK test -f /tmp/conn_ready"; then break; fi
  sleep 0.5
done

# 下发 rev=1：名单 1（block: CLI_BLK_IP + CLI_ALLOW_IP），名单 2（observe: CLI_OBS_IP）
remote "docker exec $IPL_CLI_ALLOW python3 -c '
import hashlib, json, urllib.request
b1 = \"$CLI_BLK_IP/32\n$CLI_ALLOW_IP/32\n\"
b2 = \"$CLI_OBS_IP/32\n\"
payload = {
  \"bodies\": [{\"text\": b1}, {\"text\": b2}],
  \"apply\": {
    \"revision\": 1,
    \"lists\": [
      {\"id\": 1, \"sha256\": hashlib.sha256(b1.encode()).hexdigest(), \"count\": 2, \"observe\": False},
      {\"id\": 2, \"sha256\": hashlib.sha256(b2.encode()).hexdigest(), \"count\": 1, \"observe\": True}
    ]
  }
}
req = urllib.request.Request(\"http://$MOCK_IP:8080/ctrl/push_lists\", data=json.dumps(payload).encode(), method=\"POST\")
assert urllib.request.urlopen(req, timeout=5).status == 200
'" || fail "push rev 1 lists failed"
sleep 2

# 1) 已有长连接必须被断开
remote "docker exec $IPL_CLI_BLK test -f /tmp/conn_dropped" || fail "existing long connection not dropped on block list apply"

# 2) block IP 新连接被拒绝
remote "docker exec $IPL_CLI_BLK python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=2)
    s.settimeout(2)
    s.sendall(b\"ping\")
    if s.recv(4): sys.exit(1)
except Exception:
    pass
'" || fail "blocked IP was able to connect"

# 3) Allow 白名单 IP 虽在 block 名单中仍放行
remote "docker exec $IPL_CLI_ALLOW python3 -c '
import socket
s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=3)
s.sendall(b\"ok\")
assert s.recv(2) == b\"ok\"
s.close()
'" || fail "Allow-listed IP was blocked by ip list"

# 4) observe IP 放行且上报命中计数（无重复计数）
remote "docker exec $IPL_CLI_OBS python3 -c '
import socket
for _ in range(2):
    s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=3)
    s.sendall(b\"obs\")
    assert s.recv(3) == b\"obs\"
    s.close()
'" || fail "observe-listed IP was blocked"

sleep 3
remote "docker exec $IPL_CLI_ALLOW python3 -c '
import json, urllib.request, sys
d = json.loads(urllib.request.urlopen(\"http://$MOCK_IP:8080/ctrl/state\", timeout=2).read())
reps = d.get(\"reports\", [])
ok_rev1 = any(r.get(\"revision\") == 1 and r.get(\"state\") == \"ok\" for r in reps)
hit1 = sum(h.get(\"count\", 0) for r in reps for h in (r.get(\"hits\") or []) if h.get(\"list_id\") == 1)
hit2 = sum(h.get(\"count\", 0) for r in reps for h in (r.get(\"hits\") or []) if h.get(\"list_id\") == 2)
pkt2 = sum(h.get(\"packets\", 0) for r in reps for h in (r.get(\"hits\") or []) if h.get(\"list_id\") == 2)
print(f\"reports={len(reps)} ok_rev1={ok_rev1} hit1={hit1} hit2={hit2} pkt2={pkt2}\")
if not ok_rev1 or hit1 < 1 or hit2 != 2 or pkt2 < 2:
    sys.exit(1)
'" || fail "ip_list.report state or hit counts invalid (expected ok_rev1, hit1>=1, hit2==2, pkt2>=2)"

echo "[4/7] Verifying large-diff list update (>2000 CIDRs preload+atomic swap) has zero gap..."
# 后台持续探测 block IP，同时下发 rev=2（2100+ 条，触发预装新集合+单事务切换规则）
remote "docker exec -d $IPL_CLI_BLK sh -c 'python3 -c \"
import socket, time
bypassed = 0
for _ in range(12):
    try:
        s = socket.create_connection((\\\"$AGENT_IP\\\", $PORT_FWD), timeout=0.5)
        s.settimeout(0.5)
        s.sendall(b\\\"ok\\\")
        if s.recv(2) == b\\\"ok\\\":
            bypassed += 1
        s.close()
    except Exception:
        pass
    time.sleep(0.25)
open(\\\"/tmp/swap_result\\\", \\\"w\\\").write(str(bypassed))
\"'"

remote "docker exec $IPL_CLI_ALLOW python3 -c '
import hashlib, json, urllib.request
lines = [\"$CLI_BLK_IP/32\"]
for b in range(10):
    for c in range(256):
        if len(lines) >= 2105: break
        lines.append(f\"198.19.{b}.{c}/32\")
    if len(lines) >= 2105: break
b1 = \"\n\".join(lines) + \"\n\"
payload = {
  \"bodies\": [{\"text\": b1}],
  \"apply\": {
    \"revision\": 2,
    \"lists\": [{\"id\": 1, \"sha256\": hashlib.sha256(b1.encode()).hexdigest(), \"count\": len(lines), \"observe\": False}]
  }
}
req = urllib.request.Request(\"http://$MOCK_IP:8080/ctrl/push_lists\", data=json.dumps(payload).encode(), method=\"POST\")
assert urllib.request.urlopen(req, timeout=10).status == 200
'" || fail "push rev 2 large list failed"

for i in $(seq 1 20); do
  if remote "docker exec $IPL_CLI_BLK test -f /tmp/swap_result"; then break; fi
  sleep 0.5
done
BYPASSED="$(remote "docker exec $IPL_CLI_BLK cat /tmp/swap_result")"
[ "$BYPASSED" = "0" ] || fail "block IP bypassed $BYPASSED times during large list swap"

echo "[5/7] Verifying fail-closed persistence across mock master stop & Agent restart..."
remote "docker stop $IPL_MOCK >/dev/null"
remote "docker restart $IPL_AGENT >/dev/null"
sleep 3
remote "docker exec $IPL_CLI_BLK python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=2)
    s.settimeout(2)
    s.sendall(b\"ok\")
    if s.recv(2): sys.exit(1)
except Exception:
    pass
'" || fail "persisted ip list did not remain active after master stop and agent restart"

echo "[6/7] Verifying lease renewal keeps blocking across 12s (>9s lease) with zero gap..."
remote "docker exec $IPL_CLI_BLK python3 -c '
import socket, sys, time
for i in range(12):
    try:
        s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=1)
        s.settimeout(1)
        s.sendall(b\"ok\")
        if s.recv(2):
            print(f\"bypassed at probe {i}\", file=sys.stderr)
            sys.exit(1)
        s.close()
    except Exception:
        pass
    time.sleep(1)
'" || fail "ip list lease renewal had gap or expired while agent alive"

echo "[7/7] Verifying short-lease inet zproxy_iplist auto-expires after Agent stops..."
remote "docker rm -f $IPL_AGENT $IPL_LEASE_SRV $IPL_LEASE >/dev/null 2>&1 || true"
remote "docker run -d --name $IPL_LEASE --network $IPL_NET --ip $AGENT_IP --cap-add NET_ADMIN \
  zproxy-dev-agent:local sleep 60 >/dev/null"
remote "docker run -d --name $IPL_LEASE_SRV --network container:$IPL_LEASE \
  python:3.12-slim python3 -c '
import socket, threading
def h(c):
    try:
        d = c.recv(16)
        if d: c.sendall(d)
    finally:
        c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"0.0.0.0\", $PORT_FWD))
s.listen(16)
while True:
    c, _ = s.accept()
    threading.Thread(target=h, args=(c,), daemon=True).start()
' >/dev/null"
sleep 1

remote "docker exec -i $IPL_LEASE nft -f - <<NFT
add table inet zproxy_iplist
add set inet zproxy_iplist lease { type inet_proto; flags timeout; }
add element inet zproxy_iplist lease { tcp timeout 6s, udp timeout 6s }
add set inet zproxy_iplist ports_tcp { type inet_service; flags interval; auto-merge; }
add element inet zproxy_iplist ports_tcp { $PORT_FWD }
add set inet zproxy_iplist l_1_deadbeef_v4 { type ipv4_addr; flags interval; }
add element inet zproxy_iplist l_1_deadbeef_v4 { $CLI_BLK_IP/32 }
add chain inet zproxy_iplist input { type filter hook input priority filter; policy accept; }
add rule inet zproxy_iplist input meta l4proto != @lease return
add rule inet zproxy_iplist input tcp dport @ports_tcp ip saddr @l_1_deadbeef_v4 drop
NFT"

remote "docker exec $IPL_CLI_BLK python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=1)
    s.settimeout(1)
    s.sendall(b\"ok\")
    if s.recv(2): sys.exit(1)
except Exception:
    pass
'" || fail "short-lease zproxy_iplist did not block initially"

sleep 7
remote "docker exec $IPL_CLI_BLK python3 -c '
import socket
s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=2)
s.sendall(b\"ok\")
assert s.recv(2) == b\"ok\"
s.close()
'" || fail "short-lease zproxy_iplist did not auto-expire after lease timeout"

echo "PASS: e2e-ipl1 all checks succeeded!"
