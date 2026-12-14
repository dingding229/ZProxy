#!/usr/bin/env bash
# SNELLSNIFF 回归：Snell v6 入站透明协议识别（TCP REDIRECT + splice & UDP TPROXY）。
# 1) 验证 Agent 上报 snell.sniff.v1（以及内核支持时的 snell.sniff_udp.v1）；
# 2) 发送 BitTorrent TCP 握手（\x13BitTorrent protocol）验证被拦截，且访问日志记录为 bittorrent；
# 3) 发送 UDP DHT 报文（d1:ad2:id20:...）验证被拦截（UDP TPROXY 可用时），且访问日志记录为 bittorrent；
# 4) 验证普通 HTTP 下载、SSH server-first 连接（22 与 2222 端口）及普通 UDP echo 正常往返；
# 5) 对比开启/关闭全局开关 snell_sniff_enabled 的单连接吞吐与 Agent CPU，并验证关闭开关后 BT 不再拦截、流量正常。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
WORK_DIR="$DEVDATA/snsniff1"
AGENT_CTR="zproxy-snsniff1-agent${SLOT_SUFFIX}"
SRV_CTR="zproxy-snsniff1-srv${SLOT_SUFFIX}"
MH_CTR="zproxy-snsniff1-mihomo${SLOT_SUFFIX}"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
PY_IMAGE="python:3.12-slim-bookworm"
ZPROXY_ARCH="${ZPROXY_ARCH:-amd64}"

cleanup_snsniff1() {
  remote "docker rm -f $MH_CTR $SRV_CTR $AGENT_CTR >/dev/null 2>&1 || true"
}
trap cleanup_snsniff1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 30 $DEV_MASTER 2>&1 || true" >&2
  echo "--- snsniff1 agent logs ---" >&2
  remote "docker logs --tail 80 $AGENT_CTR 2>&1 || true" >&2
  echo "--- mihomo logs ---" >&2
  remote "docker logs --tail 25 $MH_CTR 2>&1 || true" >&2
  exit 1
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

wait_applied() {
  local node_id="$1" min_rev="${2:-1}"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c "
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get('revision', 0) >= $min_rev and d.get('applied_rev') == d.get('revision') else 1)
"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "[1/7] Cleaning slot $ZPROXY_SLOT, building snell_bundled binaries, starting master + agent + test servers..."
cleanup_snsniff1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $WORK_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $WORK_DIR"
ZPROXY_BUILD_TAGS="snell_bundled" "$(dirname "$0")/build.sh" e2e-snsniff1 >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"
"$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

# 允许访问测试内网容器 IP
remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"SNSNIFF1-Node\",\"address\":\"$AGENT_CTR\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

remote "docker run -d --name $AGENT_CTR --network $DEV_NET --cap-add NET_ADMIN \
  --sysctl net.netfilter.nf_conntrack_acct=1 \
  --sysctl net.netfilter.nf_conntrack_timestamp=1 \
  --sysctl net.netfilter.nf_conntrack_tcp_timeout_time_wait=2 \
  --sysctl net.netfilter.nf_conntrack_tcp_timeout_close=2 \
  -v \"\$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-$ZPROXY_ARCH:/usr/local/bin/zproxy-agent:ro\" \
  -v \"\$(pwd)/$DEVDATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro\" \
  zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

# 启动多协议测试服务端容器：
# - TCP 18080: HTTP（/ok 短响应、/blob 32MiB 下载流、/stats 统计接收字节）
# - TCP 16881: BitTorrent TCP 握手接收端（回发 BT_SINK_OK）
# - TCP 22 & 2222: server-first SSH banner 服务（连接建立即先发 SSH-2.0-ZProxy-Test\r\n）
# - UDP 19000: 普通 UDP echo（回发 ECHO:<payload>）
# - UDP 16882: BitTorrent DHT UDP 接收端（回发 DHT_SINK_OK）
remote "cat > $WORK_DIR/test_server.py <<'PY'
import http.server, socket, socketserver, threading, json

stats = {'bt_tcp_hits': 0, 'bt_udp_hits': 0, 'udp_echo_hits': 0}
lock = threading.Lock()
CHUNK = b'Z' * 65536

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if self.path == '/stats':
            with lock:
                body = json.dumps(stats).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/blob':
            total = 32 * 1024 * 1024
            self.send_response(200)
            self.send_header('Content-Length', str(total))
            self.end_headers()
            rem = total
            while rem > 0:
                n = min(rem, len(CHUNK))
                self.wfile.write(CHUNK[:n])
                rem -= n
        else:
            body = b'SNSNIFF1_HTTP_OK'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

def run_bt_tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', 16881))
    s.listen(32)
    while True:
        c, _ = s.accept()
        try:
            c.settimeout(3)
            data = c.recv(256)
            if data and b'BitTorrent protocol' in data:
                with lock: stats['bt_tcp_hits'] += 1
                c.sendall(b'BT_SINK_OK')
        except Exception:
            pass
        finally:
            c.close()

def run_ssh_banner(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', port))
    s.listen(32)
    while True:
        c, _ = s.accept()
        try:
            c.sendall(b'SSH-2.0-ZProxy-Test\r\n')
            c.settimeout(2)
            try: c.recv(64)
            except Exception: pass
        except Exception:
            pass
        finally:
            c.close()

def run_udp_echo():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('0.0.0.0', 19000))
    while True:
        data, addr = s.recvfrom(65535)
        with lock: stats['udp_echo_hits'] += 1
        s.sendto(b'ECHO:' + data, addr)

def run_bt_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('0.0.0.0', 16882))
    while True:
        data, addr = s.recvfrom(65535)
        with lock: stats['bt_udp_hits'] += 1
        s.sendto(b'DHT_SINK_OK', addr)

threading.Thread(target=run_bt_tcp, daemon=True).start()
threading.Thread(target=run_ssh_banner, args=(22,), daemon=True).start()
threading.Thread(target=run_ssh_banner, args=(2222,), daemon=True).start()
threading.Thread(target=run_udp_echo, daemon=True).start()
threading.Thread(target=run_bt_udp, daemon=True).start()

class ThreadingHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

ThreadingHTTP(('0.0.0.0', 18080), Handler).serve_forever()
PY
docker run -d --name $SRV_CTR --network $DEV_NET --network-alias srv.snsniff1.example \
  -v \"\$(pwd)/$WORK_DIR/test_server.py:/srv.py:ro\" \
  $PY_IMAGE python3 /srv.py >/dev/null"

wait_online "$NODE_ID" || fail "snsniff1 agent did not come online"

# 校验 Agent 能力声明
NODE_INFO="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
CAPS_CHECK="$(printf '%s' "$NODE_INFO" | python3 -c '
import json, sys
d = json.load(sys.stdin)
caps = d.get("capabilities") or []
has_tcp = "snell.sniff.v1" in caps
has_udp = "snell.sniff_udp.v1" in caps
print(f"tcp={int(has_tcp)} udp={int(has_udp)} caps={caps}")
sys.exit(0 if has_tcp else 1)
')" || fail "Agent missing snell.sniff.v1 capability: $NODE_INFO"
echo "  Agent capabilities: $CAPS_CHECK"
HAS_UDP_SNIFF="$(printf '%s' "$CAPS_CHECK" | sed -n 's/.*udp=\([01]\).*/\1/p')"

SRV_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $SRV_CTR")"
[ -n "$SRV_IP" ] || fail "failed to resolve $SRV_CTR IP"

echo "[2/7] Creating user + Snell v6 inbound (access_log=true)..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"snsniff1-user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_PSK="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"

SNELL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"snell-sniff1\",\"name\":\"SNSNIFF1 | Snell\",\"protocol\":\"snell\",\"port\":0,\"access_log\":true,\"settings\":{\"version\":6,\"mode\":\"default\",\"port_range_start\":35300,\"port_range_end\":35305}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
SNELL_ID="$(printf '%s' "$SNELL_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-snsniff1-plan" "$USER_ID" >/dev/null
SNELL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$SNELL_ID")"
SNELL_PORT="$(printf '%s' "$SNELL_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for up in d.get('user_ports') or []:
    if up.get('user_id') == $USER_ID:
        print(up['port'])
        sys.exit(0)
sys.exit(1)
")" || fail "failed to get snell user port: $SNELL_JSON"

wait_applied "$NODE_ID" 1 || fail "snsniff1 inbound did not apply"

# 启动 mihomo Snell v6 客户端（支持 TCP + UDP）
remote "cat > $WORK_DIR/mihomo.yaml <<EOF
mixed-port: 17890
allow-lan: true
bind-address: 0.0.0.0
log-level: warning
proxies:
  - name: snell-out
    type: snell
    server: $AGENT_CTR
    port: $SNELL_PORT
    psk: \"$USER_PSK\"
    version: 6
    udp: true
listeners:
  - name: socks-snell
    type: socks
    port: 10806
    listen: 0.0.0.0
    udp: true
    proxy: snell-out
EOF
docker run -d --name $MH_CTR --network $DEV_NET \
  -v \"\$(pwd)/$WORK_DIR/mihomo.yaml:/root/.config/mihomo/config.yaml:ro\" \
  $MIHOMO_IMAGE -d /root/.config/mihomo >/dev/null"

# 通用 Python SOCKS5 客户端（支持 TCP 任意字节、SSH server-first、UDP ASSOCIATE）
remote "cat > $WORK_DIR/client.py <<'PY'
import socket, struct, sys, time

def socks5_tcp(proxy_host, proxy_port, dst_ip, dst_port):
    s = socket.create_connection((proxy_host, proxy_port), timeout=5)
    s.settimeout(5)
    s.sendall(b'\x05\x01\x00')
    assert s.recv(2) == b'\x05\x00'
    req = b'\x05\x01\x00\x01' + socket.inet_aton(dst_ip) + struct.pack('!H', dst_port)
    s.sendall(req)
    hdr = s.recv(4)
    assert len(hdr) == 4 and hdr[1] == 0, f'socks5 connect failed: {hdr!r}'
    atyp = hdr[3]
    if atyp == 1: s.recv(6)
    elif atyp == 3:
        ln = s.recv(1)[0]
        s.recv(ln + 2)
    elif atyp == 4: s.recv(18)
    return s

def socks5_udp_sendrecv(proxy_host, proxy_port, dst_ip, dst_port, payload, timeout=2.5):
    ctrl = socket.create_connection((proxy_host, proxy_port), timeout=5)
    ctrl.settimeout(5)
    ctrl.sendall(b'\x05\x01\x00')
    assert ctrl.recv(2) == b'\x05\x00'
    ctrl.sendall(b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00')
    hdr = ctrl.recv(4)
    assert len(hdr) == 4 and hdr[1] == 0, f'udp associate failed: {hdr!r}'
    atyp = hdr[3]
    if atyp == 1:
        b_ip = socket.inet_ntoa(ctrl.recv(4))
        b_port = struct.unpack('!H', ctrl.recv(2))[0]
    else:
        raise RuntimeError(f'unsupported atyp {atyp}')
    if b_ip == '0.0.0.0':
        b_ip = socket.gethostbyname(proxy_host)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    pkt = b'\x00\x00\x00\x01' + socket.inet_aton(dst_ip) + struct.pack('!H', dst_port) + payload
    u.sendto(pkt, (b_ip, b_port))
    try:
        resp, _ = u.recvfrom(65535)
        # strip socks5 udp header (4 + 4 + 2 = 10 for IPv4)
        return resp[10:]
    except socket.timeout:
        return None
    finally:
        u.close()
        ctrl.close()

cmd = sys.argv[1]
mh, dst_ip = sys.argv[2], sys.argv[3]
if cmd == 'http_ok':
    s = socks5_tcp(mh, 10806, dst_ip, 18080)
    s.sendall(b'GET /ok HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n')
    out = b''
    while True:
        c = s.recv(4096)
        if not c: break
        out += c
    s.close()
    assert b'SNSNIFF1_HTTP_OK' in out, f'unexpected http: {out!r}'
    print('HTTP_OK')
elif cmd == 'bt_tcp':
    s = socks5_tcp(mh, 10806, dst_ip, 16881)
    handshake = b'\x13BitTorrent protocol' + b'\x00'*8 + b'A'*20 + b'B'*20
    s.sendall(handshake)
    try:
        resp = s.recv(64)
    except Exception:
        resp = b''
    s.close()
    print('BT_TCP_RESP=' + resp.decode('latin1'))
elif cmd == 'ssh':
    port = int(sys.argv[4])
    t0 = time.monotonic()
    s = socks5_tcp(mh, 10806, dst_ip, port)
    banner = s.recv(64)
    dt = (time.monotonic() - t0) * 1000
    s.close()
    assert b'SSH-2.0-ZProxy-Test' in banner, f'missing ssh banner on {port}: {banner!r}'
    print(f'SSH_{port}_OK ({dt:.1f}ms)')
elif cmd == 'udp_echo':
    resp = socks5_udp_sendrecv(mh, 10806, dst_ip, 19000, b'hello-snell-udp', timeout=3.0)
    assert resp == b'ECHO:hello-snell-udp', f'unexpected udp echo: {resp!r}'
    print('UDP_ECHO_OK')
elif cmd == 'bt_udp':
    dht = b'd1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe'
    resp = socks5_udp_sendrecv(mh, 10806, dst_ip, 16882, dht, timeout=2.0)
    print('BT_UDP_RESP=' + (resp.decode('latin1') if resp else 'DROPPED'))
elif cmd == 'bench':
    t0 = time.monotonic()
    s = socks5_tcp(mh, 10806, dst_ip, 18080)
    s.sendall(b'GET /blob HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n')
    total = 0
    while True:
        c = s.recv(65536)
        if not c: break
        total += len(c)
    s.close()
    dt = max(time.monotonic() - t0, 0.001)
    mbps = (total / (1024*1024)) / dt
    print(f'BENCH bytes={total} sec={dt:.3f} MBps={mbps:.2f}')
PY"

# 等待 mihomo 就绪
READY=0
for i in $(seq 1 15); do
  if remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py http_ok $MH_CTR $SRV_IP" 2>/dev/null | grep -q "HTTP_OK"; then
    READY=1
    break
  fi
  sleep 1
done
[ "$READY" = "1" ] || fail "Snell v6 HTTP baseline failed"

echo "[3/7] Testing BitTorrent TCP handshake blocking + access log..."
BT_TCP_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_tcp $MH_CTR $SRV_IP")"
echo "  $BT_TCP_OUT"
printf '%s' "$BT_TCP_OUT" | grep -q "BT_SINK_OK" && fail "BitTorrent TCP handshake was NOT blocked: $BT_TCP_OUT"

echo "[4/7] Testing server-first SSH (22 & 2222) and normal UDP echo..."
SSH22_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py ssh $MH_CTR $SRV_IP 22")" || fail "SSH port 22 failed"
SSH2222_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py ssh $MH_CTR $SRV_IP 2222")" || fail "SSH port 2222 failed"
UDP_ECHO_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py udp_echo $MH_CTR $SRV_IP")" || fail "UDP echo failed"
echo "  $SSH22_OUT | $SSH2222_OUT | $UDP_ECHO_OUT"

if [ "$HAS_UDP_SNIFF" = "1" ]; then
  echo "[5/7] Testing BitTorrent UDP DHT blocking (snell.sniff_udp.v1 active)..."
  BT_UDP_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_udp $MH_CTR $SRV_IP")"
  echo "  $BT_UDP_OUT"
  printf '%s' "$BT_UDP_OUT" | grep -q "DHT_SINK_OK" && fail "BitTorrent UDP DHT was NOT blocked: $BT_UDP_OUT"
else
  echo "[5/7] Skipping UDP DHT block assertion (snell.sniff_udp.v1 unavailable in this kernel; TCP-only fallback verified)"
fi

# 校验访问日志记录了 bittorrent 拦截
BT_LOG_OK=0
for i in $(seq 1 15); do
  ACCESS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER_ID/access?group_by=none&limit=50'")"
  if printf '%s' "$ACCESS_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
tcp_bt = any(e.get('inbound') == 'snell-sniff1' and e.get('network') == 'tcp' and e.get('action') == 'block' and e.get('protocol') == 'bittorrent' for e in (d.get('entries') or []))
udp_bt = any(e.get('inbound') == 'snell-sniff1' and e.get('network') == 'udp' and e.get('action') == 'block' and e.get('protocol') == 'bittorrent' for e in (d.get('entries') or []))
need_udp = ($HAS_UDP_SNIFF == 1)
sys.exit(0 if (tcp_bt and (udp_bt or not need_udp)) else 1)
"; then
    BT_LOG_OK=1
    break
  fi
  sleep 1
done
[ "$BT_LOG_OK" = "1" ] || fail "bittorrent block access log not found: $ACCESS_JSON"
echo "  Access log verified: bittorrent block recorded"

read_agent_cpu_usec() {
  remote "docker exec $AGENT_CTR sh -c 'awk \"/^usage_usec/{print \\\$2}\" /sys/fs/cgroup/cpu.stat 2>/dev/null || echo 0'" | tr -d '\r\n'
}

echo "[6/7] Benchmarking single-connection throughput with snell_sniff_enabled=true..."
CPU_ON_0="$(read_agent_cpu_usec)"
BENCH_ON="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bench $MH_CTR $SRV_IP")"
CPU_ON_1="$(read_agent_cpu_usec)"
CPU_ON_MS="$(( (CPU_ON_1 - CPU_ON_0) / 1000 ))"
echo "  Sniff ON:  $BENCH_ON cpu_ms=${CPU_ON_MS}"

echo "[7/7] Disabling global snell_sniff_enabled -> verifying BT allowed & benchmarking throughput..."
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"snell_sniff_enabled\":false}' $BASE_URL/api/settings >/dev/null"
sleep 2

BT_OFF_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_tcp $MH_CTR $SRV_IP")"
echo "  Sniff OFF BT TCP: $BT_OFF_OUT"
printf '%s' "$BT_OFF_OUT" | grep -q "BT_SINK_OK" || fail "expected BT TCP to pass when snell_sniff_enabled=false, got: $BT_OFF_OUT"

CPU_OFF_0="$(read_agent_cpu_usec)"
BENCH_OFF="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bench $MH_CTR $SRV_IP")"
CPU_OFF_1="$(read_agent_cpu_usec)"
CPU_OFF_MS="$(( (CPU_OFF_1 - CPU_OFF_0) / 1000 ))"
echo "  Sniff OFF: $BENCH_OFF cpu_ms=${CPU_OFF_MS}"

HTTP_OFF="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py http_ok $MH_CTR $SRV_IP")" || fail "HTTP after disable failed"
UDP_OFF="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py udp_echo $MH_CTR $SRV_IP")" || fail "UDP echo after disable failed"
echo "  Sniff OFF normal traffic: $HTTP_OFF | $UDP_OFF"

echo "PASS: SNSNIFF1 e2e passed ($CAPS_CHECK | ON: $BENCH_ON cpu_ms=${CPU_ON_MS} | OFF: $BENCH_OFF cpu_ms=${CPU_OFF_MS})"
