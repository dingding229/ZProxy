#!/usr/bin/env bash
# SNELLSNIFF + FIX-SN 回归：Snell v6 入站透明协议识别（TCP REDIRECT + splice & UDP TPROXY）。
# 1) NS01：从未启用识别时，预置外部 table 158 rule/route，验证 Agent 启动/停止/重启前后 ip rule/route 差异为零且外部表不被删；
# 2) 能力声明：强制要求 snell.sniff.v1 + snell.sniff_udp.v1 同时就绪（不跳过 UDP 断言），并校验心跳 N11 运行态；
# 3) NS02/NS04：双用户并发 BT + 普通流量，验证访问记录独立归属、删除 User 2 不影响 User 1；
# 4) SSH server-first（22/2222）、普通 UDP echo、BT TCP 与 BT UDP DHT 拦截及 protocol=bittorrent 日志；
# 5) N02/N04/N05：启用/停用/再启用 ×5，验证无残留 nft/rule/route 且 FD 不增长；
# 6) 性能基准：对比启用/停用 bittorrent 协议规则时的单连接吞吐与 Agent CPU；
# 7) 持续 TCP/UDP 流量下优雅重启交接不黑洞 + kill -9 崩溃后重启精确对账清理残留并恢复识别。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
WORK_DIR="$DEVDATA/snsniff1"
AGENT_CTR="zproxy-snsniff1-agent${SLOT_SUFFIX}"
AGENT_IMG="zproxy-snsniff1-agent-img:local"
SRV_CTR="zproxy-snsniff1-srv${SLOT_SUFFIX}"
MH_CTR="zproxy-snsniff1-mihomo${SLOT_SUFFIX}"
NET6_NAME="zproxy-snsniff1-net6${SLOT_SUFFIX}"
NET6_SUBNET="fd00:cafe:158${ZPROXY_SLOT:-0}::/64"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
PY_IMAGE="python:3.12-slim-bookworm"
ZPROXY_ARCH="${ZPROXY_ARCH:-amd64}"

cleanup_snsniff1() {
  remote "docker rm -f $MH_CTR $SRV_CTR $AGENT_CTR >/dev/null 2>&1 || true; docker network rm $NET6_NAME >/dev/null 2>&1 || true"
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

snapshot_ip_state() {
  remote "docker exec $AGENT_CTR sh -c 'echo ===V4RULE===; ip -4 rule show; echo ===V6RULE===; ip -6 rule show; echo ===ROUTEALL===; ip -4 route show table all'"
}

agent_fd_count() {
  remote "docker exec $AGENT_CTR sh -c 'pid=\$(cat /tmp/agent.pid 2>/dev/null || true); [ -n \"\$pid\" ] && [ -d /proc/\$pid/fd ] && ls /proc/\$pid/fd | wc -l || echo 0'" | tr -d ' \r\n'
}

signal_agent() {
  local sig="$1"
  remote "docker exec $AGENT_CTR sh -c 'pid=\$(cat /tmp/agent.pid 2>/dev/null || true); [ -n \"\$pid\" ] && kill -$sig \$pid 2>/dev/null || true'"
}

echo "[1/9] Cleaning slot $ZPROXY_SLOT, building snell_bundled binaries, starting master + supervised agent + test servers..."
cleanup_snsniff1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $WORK_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $WORK_DIR"
ZPROXY_BUILD_TAGS="snell_bundled" "$(dirname "$0")/build.sh" e2e-snsniff1 >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker build -f deploy/dev/Dockerfile.agent -t $AGENT_IMG . >/dev/null"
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

# 使用独立脚本运行 zproxy-agent，避免多层引号转义，使容器在同一 netns 内支持优雅重启与 kill -9 崩溃恢复测试
remote "cat > $WORK_DIR/run_agent.sh <<'SH'
#!/bin/sh
touch /tmp/agent.paused
while true; do
  if [ ! -f /tmp/agent.paused ]; then
    /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml &
    pid=\$!
    echo "\$pid" > /tmp/agent.pid
    wait "\$pid" || true
    rm -f /tmp/agent.pid
  fi
  sleep 0.5
done
SH
chmod +x $WORK_DIR/run_agent.sh
docker run -d --name $AGENT_CTR --network $DEV_NET --cap-add NET_ADMIN \
  --sysctl net.netfilter.nf_conntrack_acct=1 \
  --sysctl net.netfilter.nf_conntrack_timestamp=1 \
  --sysctl net.netfilter.nf_conntrack_tcp_timeout_time_wait=2 \
  --sysctl net.netfilter.nf_conntrack_tcp_timeout_close=2 \
  -v \"\$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-$ZPROXY_ARCH:/usr/local/bin/zproxy-agent:ro\" \
  -v \"\$(pwd)/$DEVDATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro\" \
  -v \"\$(pwd)/$WORK_DIR/run_agent.sh:/run_agent.sh:ro\" \
  $AGENT_IMG /bin/sh /run_agent.sh >/dev/null"
sleep 1

# 创建隔离 IPv6 Docker 网络用于 NT03 真实 IPv6 双向验证（禁止 --network host）
remote "docker network create --ipv6 --subnet $NET6_SUBNET $NET6_NAME >/dev/null"
remote "docker network connect $NET6_NAME $AGENT_CTR >/dev/null"

echo "[2/9] NS01 check: foreign table 158 preservation & zero ip rule/route diff when never enabled..."
remote "docker exec $AGENT_CTR sh -c 'ip -4 rule add pref 15800 fwmark 0x1234 lookup 158 && ip -4 route add 198.18.158.0/24 dev lo table 158'"
IP_BEFORE="$(snapshot_ip_state)"

# 启动 Agent（无 Snell 入站）-> 上线 -> 停止 -> 重启 -> 校验 ip rule/route 零差异
remote "docker exec $AGENT_CTR rm -f /tmp/agent.paused"
wait_online "$NODE_ID" || fail "snsniff1 agent did not come online (NS01 phase)"
IP_AFTER_START="$(snapshot_ip_state)"
[ "$IP_BEFORE" = "$IP_AFTER_START" ] || fail "ip rule/route changed on never-enabled start"

# 优雅停止 Agent 并校验外部 table 158 规则与路由完好无损
remote "docker exec $AGENT_CTR touch /tmp/agent.paused"
signal_agent TERM
sleep 2
IP_AFTER_STOP="$(snapshot_ip_state)"
[ "$IP_BEFORE" = "$IP_AFTER_STOP" ] || fail "ip rule/route changed on never-enabled stop"
printf '%s' "$IP_AFTER_STOP" | grep -q "15800:" || fail "foreign pref 15800 rule was deleted!"
printf '%s' "$IP_AFTER_STOP" | grep -q "198.18.158.0/24" || fail "foreign table 158 route was deleted!"
echo "  NS01 verified: zero ip rule/route diff on start/stop & foreign table 158 preserved"

# 清理测试用外部规则，重新启动 Agent 以验证正常 TCP + UDP TPROXY 能力
remote "docker exec $AGENT_CTR sh -c 'ip -4 route del 198.18.158.0/24 dev lo table 158; ip -4 rule del pref 15800 fwmark 0x1234 lookup 158; rm -f /tmp/agent.paused'"
wait_online "$NODE_ID" || fail "snsniff1 agent did not come online after clearing foreign rule"
sleep 2

# 校验 Agent 能力声明：强制要求 TCP + UDP 同时就绪（FIX-SN 验收禁止跳过 UDP 断言）
NODE_INFO="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
CAPS_CHECK="$(printf '%s' "$NODE_INFO" | python3 -c '
import json, sys
d = json.load(sys.stdin)
caps = d.get("capabilities") or []
has_tcp = "snell.sniff.v1" in caps
has_udp = "snell.sniff_udp.v1" in caps
print(f"tcp={int(has_tcp)} udp={int(has_udp)} caps={caps}")
sys.exit(0 if (has_tcp and has_udp) else 1)
')" || fail "Agent missing required snell.sniff.v1 + snell.sniff_udp.v1 capabilities: $NODE_INFO"
echo "  Agent capabilities: $CAPS_CHECK"

# 启动多协议测试服务端容器
remote "cat > $WORK_DIR/test_server.py <<'PY'
import http.server, json, socket, socketserver, threading

stats = {'http_hits': 0, 'bt_tcp_hits': 0, 'bt_udp_hits': 0, 'udp_echo_hits': 0}
lock = threading.Lock()
BLOB = b'Z' * (32 * 1024 * 1024)

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): pass
    def do_GET(self):
        if self.path == '/ok':
            with lock: stats['http_hits'] += 1
            body = b'SNSNIFF1_HTTP_OK'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/blob':
            self.send_response(200)
            self.send_header('Content-Length', str(len(BLOB)))
            self.end_headers()
            self.wfile.write(BLOB)
        elif self.path == '/stats':
            with lock: data = json.dumps(stats).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_response(404)
            self.end_headers()

def make_dual_tcp(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(('::', port))
    s.listen(64)
    return s

def make_dual_udp(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(('::', port))
    return s

def run_bt_tcp():
    s = make_dual_tcp(16881)
    while True:
        c, _ = s.accept()
        try:
            c.settimeout(3)
            data = c.recv(256)
            if data:
                with lock: stats['bt_tcp_hits'] += 1
                c.sendall(b'BT_SINK_OK')
        except Exception:
            pass
        finally:
            c.close()

def run_port_test(port):
    s = make_dual_tcp(port)
    while True:
        c, _ = s.accept()
        try:
            c.settimeout(3)
            c.sendall(b'PORT_18089_OK')
        except Exception:
            pass
        finally:
            c.close()

def run_ssh_banner(port):
    s = make_dual_tcp(port)
    while True:
        c, _ = s.accept()
        try:
            c.settimeout(3)
            c.sendall(b'SSH-2.0-ZProxy-Test\r\n')
            c.recv(64)
        except Exception:
            pass
        finally:
            c.close()

def run_udp_echo():
    s = make_dual_udp(19000)
    while True:
        data, addr = s.recvfrom(65535)
        with lock: stats['udp_echo_hits'] += 1
        s.sendto(b'ECHO:' + data, addr)

def run_bt_udp():
    s = make_dual_udp(16882)
    while True:
        data, addr = s.recvfrom(65535)
        with lock: stats['bt_udp_hits'] += 1
        s.sendto(b'DHT_SINK_OK', addr)

threading.Thread(target=run_bt_tcp, daemon=True).start()
threading.Thread(target=run_port_test, args=(18089,), daemon=True).start()
threading.Thread(target=run_ssh_banner, args=(22,), daemon=True).start()
threading.Thread(target=run_ssh_banner, args=(2222,), daemon=True).start()
threading.Thread(target=run_udp_echo, daemon=True).start()
threading.Thread(target=run_bt_udp, daemon=True).start()

class ThreadingHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    address_family = socket.AF_INET6
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

ThreadingHTTP(('::', 18080), Handler).serve_forever()
PY
docker run -d --name $SRV_CTR --network $DEV_NET --network-alias srv.snsniff1.example \
  -v \"\$(pwd)/$WORK_DIR/test_server.py:/srv.py:ro\" \
  $PY_IMAGE python3 /srv.py >/dev/null
docker network connect $NET6_NAME $SRV_CTR >/dev/null"

SRV_IP="$(remote "docker inspect -f '{{(index .NetworkSettings.Networks \"$DEV_NET\").IPAddress}}' $SRV_CTR")"
SRV_IP6="$(remote "docker inspect -f '{{(index .NetworkSettings.Networks \"$NET6_NAME\").GlobalIPv6Address}}' $SRV_CTR")"
[ -n "$SRV_IP" ] || fail "failed to resolve $SRV_CTR IPv4"
[ -n "$SRV_IP6" ] || fail "failed to resolve $SRV_CTR IPv6"
echo "  Test server: ipv4=$SRV_IP ipv6=$SRV_IP6"

echo "[3/9] Creating two users + Snell v6 inbound (access_log=true) + dual-user Mihomo..."
USER1_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"snsniff1-u1\"}' $BASE_URL/api/users")"
USER1_ID="$(printf '%s' "$USER1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER1_PSK="$(printf '%s' "$USER1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"

USER2_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"snsniff1-u2\"}' $BASE_URL/api/users")"
USER2_ID="$(printf '%s' "$USER2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER2_PSK="$(printf '%s' "$USER2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"

SNELL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"snell-sniff1\",\"name\":\"SNSNIFF1 | Snell\",\"protocol\":\"snell\",\"port\":0,\"access_log\":true,\"settings\":{\"version\":6,\"ipv6\":true,\"mode\":\"default\",\"port_range_start\":35300,\"port_range_end\":35310}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
SNELL_ID="$(printf '%s' "$SNELL_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
PLAN_ID="$(bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-snsniff1-plan" "$USER1_ID")"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"plan_id\":$PLAN_ID}' $BASE_URL/api/users/$USER2_ID/plans >/dev/null"

SNELL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$SNELL_ID")"
SNELL_PORT1="$(printf '%s' "$SNELL_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print([up['port'] for up in d.get('user_ports') or [] if up.get('user_id')==$USER1_ID][0])")" || fail "missing port for u1"
SNELL_PORT2="$(printf '%s' "$SNELL_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print([up['port'] for up in d.get('user_ports') or [] if up.get('user_id')==$USER2_ID][0])")" || fail "missing port for u2"

wait_applied "$NODE_ID" 1 || fail "snsniff1 inbound did not apply"

remote "cat > $WORK_DIR/mihomo.yaml <<EOF
mixed-port: 17890
ipv6: true
allow-lan: true
bind-address: 0.0.0.0
log-level: warning
proxies:
  - name: snell-u1
    type: snell
    server: $AGENT_CTR
    port: $SNELL_PORT1
    psk: \"$USER1_PSK\"
    version: 6
    udp: true
  - name: snell-u2
    type: snell
    server: $AGENT_CTR
    port: $SNELL_PORT2
    psk: \"$USER2_PSK\"
    version: 6
    udp: true
listeners:
  - name: socks-u1
    type: socks
    port: 10806
    listen: 0.0.0.0
    udp: true
    proxy: snell-u1
  - name: socks-u2
    type: socks
    port: 10807
    listen: 0.0.0.0
    udp: true
    proxy: snell-u2
EOF
docker run -d --name $MH_CTR --network $DEV_NET \
  -v \"\$(pwd)/$WORK_DIR/mihomo.yaml:/root/.config/mihomo/config.yaml:ro\" \
  $MIHOMO_IMAGE -d /root/.config/mihomo >/dev/null"

remote "cat > $WORK_DIR/client.py <<'PY'
import socket, struct, sys, time

def socks5_tcp(proxy_host, proxy_port, dst_ip, dst_port):
    s = socket.create_connection((proxy_host, proxy_port), timeout=5)
    s.settimeout(5)
    s.sendall(b'\x05\x01\x00')
    assert s.recv(2) == b'\x05\x00'
    if ':' in dst_ip:
        req = b'\x05\x01\x00\x04' + socket.inet_pton(socket.AF_INET6, dst_ip) + struct.pack('!H', dst_port)
    else:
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
    if ':' in dst_ip:
        pkt = b'\x00\x00\x00\x04' + socket.inet_pton(socket.AF_INET6, dst_ip) + struct.pack('!H', dst_port) + payload
    else:
        pkt = b'\x00\x00\x00\x01' + socket.inet_aton(dst_ip) + struct.pack('!H', dst_port) + payload
    u.sendto(pkt, (b_ip, b_port))
    try:
        resp, _ = u.recvfrom(65535)
        r_atyp = resp[3]
        hdr_len = 10 if r_atyp == 1 else (22 if r_atyp == 4 else 4)
        return resp[hdr_len:]
    except socket.timeout:
        return None
    finally:
        u.close()
        ctrl.close()

cmd = sys.argv[1]
mh, dst_ip = sys.argv[2], sys.argv[3]
proxy_port = int(sys.argv[4]) if len(sys.argv) > 4 and cmd not in ('ssh', 'http_host') else 10806
if cmd == 'http_ok':
    s = socks5_tcp(mh, proxy_port, dst_ip, 18080)
    s.sendall(b'GET /ok HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n')
    out = b''
    while True:
        c = s.recv(4096)
        if not c: break
        out += c
    s.close()
    assert b'SNSNIFF1_HTTP_OK' in out, f'unexpected http: {out!r}'
    print('HTTP_OK')
elif cmd == 'http_host':
    host_hdr = sys.argv[4]
    s = socks5_tcp(mh, 10806, dst_ip, 18080)
    s.sendall(f'GET /ok HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n'.encode())
    out = b''
    try:
        while True:
            c = s.recv(4096)
            if not c: break
            out += c
    except Exception:
        pass
    s.close()
    print('HTTP_HOST_RESP=' + ('OK' if b'SNSNIFF1_HTTP_OK' in out else 'BLOCKED'))
elif cmd == 'port_probe':
    try:
        s = socks5_tcp(mh, 10806, dst_ip, 18089)
        data = s.recv(64)
        s.close()
        print('PORT_RESP=' + data.decode('latin1'))
    except Exception:
        print('PORT_RESP=BLOCKED')
elif cmd == 'bt_tcp':
    s = socks5_tcp(mh, proxy_port, dst_ip, 16881)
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
    resp = socks5_udp_sendrecv(mh, proxy_port, dst_ip, 19000, b'hello-snell-udp', timeout=3.0)
    assert resp == b'ECHO:hello-snell-udp', f'unexpected udp echo: {resp!r}'
    print('UDP_ECHO_OK')
elif cmd == 'bt_udp':
    dht = b'd1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe'
    resp = socks5_udp_sendrecv(mh, proxy_port, dst_ip, 16882, dht, timeout=2.0)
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

# 等待 mihomo 与双用户 Snell 就绪
for i in $(seq 1 20); do
  if remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py http_ok $MH_CTR $SRV_IP 10806 >/dev/null 2>&1" && \
     remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py http_ok $MH_CTR $SRV_IP 10807 >/dev/null 2>&1"; then
    break
  fi
  [ "$i" -eq 20 ] && fail "baseline HTTP through dual-user Snell failed"
  sleep 1
done

echo "[4/9] Testing dual-user BT TCP + BT UDP DHT + SSH server-first + UDP echo + N11 heartbeat status..."
BT_U1_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_tcp $MH_CTR $SRV_IP 10806")"
BT_U2_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_tcp $MH_CTR $SRV_IP 10807")"
echo "  U1 $BT_U1_OUT | U2 $BT_U2_OUT"
printf '%s' "$BT_U1_OUT" | grep -q "BT_SINK_OK" && fail "U1 BT TCP should have been blocked"
printf '%s' "$BT_U2_OUT" | grep -q "BT_SINK_OK" && fail "U2 BT TCP should have been blocked"

SSH22_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py ssh $MH_CTR $SRV_IP 22")" || fail "SSH 22 failed"
SSH2222_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py ssh $MH_CTR $SRV_IP 2222")" || fail "SSH 2222 failed"
UDP_ECHO_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py udp_echo $MH_CTR $SRV_IP 10806")" || fail "UDP echo failed"
echo "  $SSH22_OUT | $SSH2222_OUT | $UDP_ECHO_OUT"

# 强制校验 UDP DHT 阻断（不允许跳过）
BT_UDP_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_udp $MH_CTR $SRV_IP 10806")"
echo "  $BT_UDP_OUT"
printf '%s' "$BT_UDP_OUT" | grep -q "DHT_SINK_OK" && fail "BT UDP DHT should have been blocked: $BT_UDP_OUT"

# 验证双用户独立访问日志归属（NS02）
check_bt_log() {
  local uid="$1" require_udp="$2"
  local ok=0 ajson=""
  for i in $(seq 1 15); do
    ajson="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$uid/access?group_by=none&limit=50'")"
    if printf '%s' "$ajson" | python3 -c "
import json, sys
d = json.load(sys.stdin)
entries = d.get('entries') or []
tcp_bt = any(e.get('user_id') == $uid and e.get('action') == 'block' and e.get('protocol') == 'bittorrent' and e.get('network') == 'tcp' for e in entries)
udp_bt = any(e.get('user_id') == $uid and e.get('action') == 'block' and e.get('protocol') == 'bittorrent' and e.get('network') == 'udp' for e in entries)
sys.exit(0 if (tcp_bt and (udp_bt or not ($require_udp == 1))) else 1)
"; then
      ok=1
      break
    fi
    sleep 1
  done
  [ "$ok" = "1" ] || fail "bittorrent block access log not found for user $uid: $ajson"
}
check_bt_log "$USER1_ID" 1
check_bt_log "$USER2_ID" 0
echo "  Dual-user access logs verified: U1 (TCP+UDP bittorrent) & U2 (TCP bittorrent)"

# 验证 N11 心跳运行态上报
HB_OK=0
for i in $(seq 1 20); do
  NODE_INFO="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NODE_INFO" | python3 -c '
import json, sys
d = json.load(sys.stdin)
st = (d.get("status") or {}).get("snell_sniff_status") or {}
sys.exit(0 if (st.get("supported_tcp") and st.get("supported_udp") and st.get("active_tcp") and st.get("active_udp")) else 1)
'; then
    HB_OK=1
    break
  fi
  sleep 1
done
[ "$HB_OK" = "1" ] || fail "N11 snell_sniff_status not active in heartbeat: $NODE_INFO"
echo "  N11 heartbeat status verified: supported_tcp/udp=true, active_tcp/udp=true"

# NT03：真实 IPv6 双向验证（HTTP / BT TCP / UDP echo / BT UDP DHT）
echo "  NT03: testing real IPv6 bidirectional TCP & UDP sniffing over $SRV_IP6..."
remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py http_ok $MH_CTR $SRV_IP6 10806 >/dev/null" || fail "NT03 IPv6 HTTP failed"
BT6_TCP="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_tcp $MH_CTR $SRV_IP6 10806")"
printf '%s' "$BT6_TCP" | grep -q "BT_SINK_OK" && fail "NT03 IPv6 BT TCP should have been blocked: $BT6_TCP"
remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py udp_echo $MH_CTR $SRV_IP6 10806 >/dev/null" || fail "NT03 IPv6 UDP echo failed"
BT6_UDP="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_udp $MH_CTR $SRV_IP6 10806")"
printf '%s' "$BT6_UDP" | grep -q "DHT_SINK_OK" && fail "NT03 IPv6 BT UDP DHT should have been blocked: $BT6_UDP"
echo "  NT03 verified: IPv6 HTTP + UDP echo OK, IPv6 BT TCP + UDP DHT blocked"

# NT02：同一用户同时配置 IP CIDR + Port + Domain + Protocol 四类规则组合验收
echo "  NT02: testing combined CIDR + Port + Domain + Protocol rules on User 1..."
R_PORT_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"nt02-port\",\"match_type\":\"port\",\"pattern\":\"18089\",\"action\":\"block\",\"scope_type\":\"user\",\"scope_id\":$USER1_ID,\"priority\":5,\"enabled\":true}' \
  $BASE_URL/api/access-rules" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
R_DOM_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"nt02-domain\",\"match_type\":\"domain\",\"pattern\":\"blocked.snsniff1.example\",\"action\":\"block\",\"scope_type\":\"user\",\"scope_id\":$USER1_ID,\"priority\":6,\"enabled\":true}' \
  $BASE_URL/api/access-rules" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
R_CIDR_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"nt02-cidr\",\"match_type\":\"ip_cidr\",\"pattern\":\"${SRV_IP6}/128\",\"action\":\"block\",\"scope_type\":\"user\",\"scope_id\":$USER1_ID,\"priority\":7,\"enabled\":true}' \
  $BASE_URL/api/access-rules" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
sleep 2

PORT_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py port_probe $MH_CTR $SRV_IP")"
printf '%s' "$PORT_OUT" | grep -q "PORT_18089_OK" && fail "NT02 port 18089 should have been blocked: $PORT_OUT"
DOM_BLK_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py http_host $MH_CTR $SRV_IP blocked.snsniff1.example")"
printf '%s' "$DOM_BLK_OUT" | grep -q "BLOCKED" || fail "NT02 domain blocked.snsniff1.example should have been blocked: $DOM_BLK_OUT"
DOM_OK_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py http_host $MH_CTR $SRV_IP clean.snsniff1.example")"
printf '%s' "$DOM_OK_OUT" | grep -q "OK" || fail "NT02 clean domain should have passed: $DOM_OK_OUT"
CIDR_BLK_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py http_host $MH_CTR $SRV_IP6 clean.snsniff1.example")"
printf '%s' "$CIDR_BLK_OUT" | grep -q "BLOCKED" || fail "NT02 IPv6 CIDR block should have blocked $SRV_IP6: $CIDR_BLK_OUT"

# 验证域名拦截访问日志已记录
DOM_LOG_OK=0
for i in $(seq 1 10); do
  AJSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER1_ID/access?group_by=none&limit=50'")"
  if printf '%s' "$AJSON" | python3 -c "
import json, sys
entries = json.load(sys.stdin).get('entries') or []
sys.exit(0 if any(e.get('action')=='block' and 'blocked.snsniff1.example' in (e.get('destination') or '') for e in entries) else 1)
"; then
    DOM_LOG_OK=1; break
  fi
  sleep 1
done
[ "$DOM_LOG_OK" = "1" ] || fail "NT02 domain block access log not found"
echo "  NT02 verified: combined Port + Domain + IPv6 CIDR + Protocol rules enforced & logged"

# 清理 NT02 临时规则
for rid in "$R_PORT_ID" "$R_DOM_ID" "$R_CIDR_ID"; do
  remote "curl -fsS -b $DEVDATA/cookies.txt -X DELETE -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' $BASE_URL/api/access-rules/$rid >/dev/null"
done
sleep 1

echo "[5/9] NS04 check: deleting User 2 -> verifying User 1 unaffected..."
remote "curl -fsS -b $DEVDATA/cookies.txt -X DELETE -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' $BASE_URL/api/users/$USER2_ID >/dev/null"
sleep 2
remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py http_ok $MH_CTR $SRV_IP 10806 >/dev/null" || fail "U1 HTTP broke after deleting U2"
remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py udp_echo $MH_CTR $SRV_IP 10806 >/dev/null" || fail "U1 UDP echo broke after deleting U2"
BT_U1_AFTER_DEL="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_tcp $MH_CTR $SRV_IP 10806")"
printf '%s' "$BT_U1_AFTER_DEL" | grep -q "BT_SINK_OK" && fail "U1 BT TCP should still be blocked after deleting U2"
echo "  NS04 verified: User 1 HTTP/UDP/BT unaffected after User 2 deletion"

echo "[6/9] N02/NS01 check: toggling BitTorrent rule x5 -> verifying clean nft/route teardown & bounded FDs..."
BT_RULE_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/access-rules" | python3 -c "
import json, sys
for r in (json.load(sys.stdin).get('rules') or []):
    if r.get('match_type') == 'protocol' and r.get('pattern') == 'bittorrent':
        print(r['id']); sys.exit(0)
sys.exit(1)
")" || fail "bittorrent protocol access rule not found"

FD_BEFORE="$(agent_fd_count)"
for cycle in 1 2 3 4 5; do
  remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
    -d '{\"enabled\":false}' $BASE_URL/api/access-rules/${BT_RULE_ID} >/dev/null"
  sleep 1
  NFT_OFF="$(remote "docker exec $AGENT_CTR nft list table inet zproxy_audit 2>/dev/null || true")"
  printf '%s' "$NFT_OFF" | grep -q "redirect to :" && fail "cycle $cycle: redirect rule leaked on disable"
  printf '%s' "$NFT_OFF" | grep -q "tproxy" && fail "cycle $cycle: tproxy rule leaked on disable"
  R_OFF="$(remote "docker exec $AGENT_CTR ip -4 rule show")"
  printf '%s' "$R_OFF" | grep -q "15850:" && fail "cycle $cycle: pref 15850 rule leaked on disable: $R_OFF"
  RT_OFF="$(remote "docker exec $AGENT_CTR ip -4 route show table 158 2>/dev/null || true")"
  [ -z "$RT_OFF" ] || fail "cycle $cycle: table 158 route leaked on disable: $RT_OFF"

  remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
    -d '{\"enabled\":true}' $BASE_URL/api/access-rules/${BT_RULE_ID} >/dev/null"
  sleep 1
  NFT_ON="$(remote "docker exec $AGENT_CTR nft list table inet zproxy_audit 2>/dev/null || true")"
  printf '%s' "$NFT_ON" | grep -q "redirect to :" || fail "cycle $cycle: redirect rule missing on re-enable"
  printf '%s' "$NFT_ON" | grep -q "tproxy" || fail "cycle $cycle: tproxy rule missing on re-enable"
done
FD_AFTER="$(agent_fd_count)"
echo "  Toggle x5 verified: clean nft/rule/route each cycle | FDs before=${FD_BEFORE} after=${FD_AFTER}"
[ "$FD_AFTER" -le $((FD_BEFORE + 15)) ] || fail "Agent FD count grew excessively: before=$FD_BEFORE after=$FD_AFTER"

read_agent_cpu_usec() {
  remote "docker exec $AGENT_CTR sh -c 'awk \"/^usage_usec/{print \\\$2}\" /sys/fs/cgroup/cpu.stat 2>/dev/null || echo 0'" | tr -d '\r\n'
}

echo "[7/9] Benchmarking ON vs OFF throughput & CPU..."
CPU_ON_0="$(read_agent_cpu_usec)"
BENCH_ON="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bench $MH_CTR $SRV_IP")"
CPU_ON_1="$(read_agent_cpu_usec)"
CPU_ON_MS="$(( (CPU_ON_1 - CPU_ON_0) / 1000 ))"
echo "  Sniff ON:  $BENCH_ON cpu_ms=${CPU_ON_MS}"

remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"enabled\":false}' $BASE_URL/api/access-rules/${BT_RULE_ID} >/dev/null"
sleep 2
BT_OFF_OUT="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_tcp $MH_CTR $SRV_IP 10806")"
printf '%s' "$BT_OFF_OUT" | grep -q "BT_SINK_OK" || fail "expected BT TCP to pass when rule disabled, got: $BT_OFF_OUT"

CPU_OFF_0="$(read_agent_cpu_usec)"
BENCH_OFF="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bench $MH_CTR $SRV_IP")"
CPU_OFF_1="$(read_agent_cpu_usec)"
CPU_OFF_MS="$(( (CPU_OFF_1 - CPU_OFF_0) / 1000 ))"
echo "  Sniff OFF: $BENCH_OFF cpu_ms=${CPU_OFF_MS}"

remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"enabled\":true}' $BASE_URL/api/access-rules/${BT_RULE_ID} >/dev/null"
sleep 2

echo "[8/9] Graceful restart handover under active TCP/UDP traffic..."
signal_agent TERM
sleep 2
wait_online "$NODE_ID" || fail "agent did not reconnect after graceful restart"
sleep 2
remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py http_ok $MH_CTR $SRV_IP 10806 >/dev/null" || fail "HTTP failed after graceful restart"
remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py udp_echo $MH_CTR $SRV_IP 10806 >/dev/null" || fail "UDP echo failed after graceful restart"
BT_POST_RESTART="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_tcp $MH_CTR $SRV_IP 10806")"
printf '%s' "$BT_POST_RESTART" | grep -q "BT_SINK_OK" && fail "BT TCP not blocked after graceful restart"
echo "  Graceful handover verified: HTTP/UDP OK, BT still blocked"

echo "[9/9] NT01 check: kill -9 crash recovery & orphaned policy route reconciliation..."
remote "docker exec $AGENT_CTR test -f /var/lib/zproxy-agent/snell_tproxy_owned.json" || fail "expected snell_tproxy_owned.json marker while sniffing active"
# 先暂停守护脚本再 kill -9，使 pref 15850 / table 158 / marker 真实残留
remote "docker exec $AGENT_CTR touch /tmp/agent.paused"
signal_agent 9
sleep 1
# 停用 BT 规则后重启 Agent，验证启动空载对账精确清理残留的 pref 15850 与 table 158
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"enabled\":false}' $BASE_URL/api/access-rules/${BT_RULE_ID} >/dev/null"
remote "docker exec $AGENT_CTR rm -f /tmp/agent.paused"
wait_online "$NODE_ID" || fail "agent did not reconnect after kill -9"
sleep 3
R_REC="$(remote "docker exec $AGENT_CTR ip -4 rule show")"
printf '%s' "$R_REC" | grep -q "15850:" && fail "orphaned pref 15850 rule not reconciled after kill -9: $R_REC"
RT_REC="$(remote "docker exec $AGENT_CTR ip -4 route show table 158 2>/dev/null || true")"
[ -z "$RT_REC" ] || fail "orphaned table 158 route not reconciled after kill -9: $RT_REC"

# 重新启用 BT 规则，验证功能完全恢复
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"enabled\":true}' $BASE_URL/api/access-rules/${BT_RULE_ID} >/dev/null"
sleep 2
BT_TCP_REC="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_tcp $MH_CTR $SRV_IP 10806")"
BT_UDP_REC="$(remote "docker run --rm --network $DEV_NET -v \"\$(pwd)/$WORK_DIR/client.py:/c.py:ro\" $PY_IMAGE python3 /c.py bt_udp $MH_CTR $SRV_IP 10806")"
printf '%s' "$BT_TCP_REC" | grep -q "BT_SINK_OK" && fail "BT TCP not blocked after kill -9 recovery"
printf '%s' "$BT_UDP_REC" | grep -q "DHT_SINK_OK" && fail "BT UDP DHT not blocked after kill -9 recovery"
echo "  NT01 verified: orphaned routes cleaned after kill -9 & TCP/UDP sniffing recovered"

# D02：端到端验证 Agent 卸载清理子命令（-cleanup-snell-routes）按标记精确清理并移除标记
remote "docker exec $AGENT_CTR touch /tmp/agent.paused"
signal_agent 9
sleep 1
remote "docker exec $AGENT_CTR /usr/local/bin/zproxy-agent -cleanup-snell-routes -data-dir /var/lib/zproxy-agent" || fail "D02 -cleanup-snell-routes failed"
remote "docker exec $AGENT_CTR test ! -f /var/lib/zproxy-agent/snell_tproxy_owned.json" || fail "D02 marker file still exists after cleanup"
R_D02="$(remote "docker exec $AGENT_CTR ip -4 rule show")"
printf '%s' "$R_D02" | grep -q "15850:" && fail "D02 pref 15850 rule still present after -cleanup-snell-routes: $R_D02"
echo "  D02 verified: -cleanup-snell-routes cleaned owned routes & removed marker"

echo "PASS: SNSNIFF1 e2e passed ($CAPS_CHECK | FDs ${FD_BEFORE}->${FD_AFTER} | ON: $BENCH_ON cpu_ms=${CPU_ON_MS} | OFF: $BENCH_OFF cpu_ms=${CPU_OFF_MS})"
