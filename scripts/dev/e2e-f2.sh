#!/usr/bin/env bash
# F2 / F2b Agent 一键升级端到端联调脚本（本地执行，所有构建与容器均在测试服务器上运行）。
# 容器与网络名一律以 zproxy-f2-* 开头，支持 ZPROXY_SLOT_AWARE=1 多槽位并行，不干扰服务器上其他服务。
set -euo pipefail
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-f2-e2e-2026"
SFX="${SLOT_SUFFIX:-}"
NET_NAME="zproxy-f2-net${SFX}"
C_MASTER="zproxy-f2-master${SFX}"
C_AGENT="zproxy-f2-agent${SFX}"
C_AGENT_LEGACY="zproxy-f2-agent-legacy${SFX}"
C_AGENT_RO="zproxy-f2-agent-ro${SFX}"
C_AGENT_CRASH="zproxy-f2-agent-crash${SFX}"
C_AGENT_POWEROFF="zproxy-f2-agent-poweroff${SFX}"
C_AGENT_RBCRASH="zproxy-f2-agent-rbcrash${SFX}"
C_INSTALLER="zproxy-f2-installer${SFX}"
C_TARGET="zproxy-f2-target${SFX}"
C_TESTER="zproxy-f2-tester${SFX}"
C_HY2="zproxy-f2-hy2${SFX}"
WORK_DIR="$REMOTE_DIR/.devdata/f2${SFX}"
PY_IMAGE="python:3.12-slim-bookworm"
HY2_IMAGE="tobyxdd/hysteria:v2.14.0"

cleanup_f2() {
  remote "docker rm -f $C_MASTER $C_AGENT $C_AGENT_LEGACY $C_AGENT_RO $C_AGENT_CRASH $C_AGENT_POWEROFF $C_AGENT_RBCRASH $C_INSTALLER $C_TARGET $C_TESTER $C_HY2 >/dev/null 2>&1 || true
    docker network rm $NET_NAME >/dev/null 2>&1 || true"
}
trap cleanup_f2 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 60 $C_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 80 $C_AGENT 2>&1 || true" >&2
  echo "--- legacy agent logs ---" >&2
  remote "docker logs --tail 80 $C_AGENT_LEGACY 2>&1 || true" >&2
  echo "--- hy2 logs ---" >&2
  remote "docker logs --tail 30 $C_HY2 2>&1 || true" >&2
  exit 1
}

echo "[1/8] Syncing source & building signed release artifacts + f2-probe..."
cleanup_f2
"$(dirname "$0")/sync.sh" >/dev/null

remote "rm -rf $WORK_DIR && mkdir -p $WORK_DIR/bin $WORK_DIR/dl $WORK_DIR/master-data $WORK_DIR/agent-cfg $WORK_DIR/agent-data $WORK_DIR/legacy-cfg $WORK_DIR/legacy-data $WORK_DIR/scripts $WORK_DIR/hy2 $WORK_DIR/src-old"
# 导出 main 上 0.0.15 旧版 agent 源码（c86c29c）到服务器临时目录用于 Case 4c，不触碰本地任何工作树
git -C "$ROOT" archive c86c29c | "${SSH[@]}" "tar -xf - -C $WORK_DIR/src-old"

remote "docker run --rm -v $REMOTE_DIR:/src -w /src \
  -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
  -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 $GO_IMAGE sh -ec '
  ARCH=\$(go env GOARCH)
  OUT=/src/.devdata/f2${SFX}
  go build -trimpath -o \$OUT/bin/zproxy-release ./cmd/zproxy-release
  go build -trimpath -o \$OUT/bin/f2-probe ./scripts/dev/e2e-f2-probe.go

  \$OUT/bin/zproxy-release keygen > \$OUT/keys.txt
  PUB=\$(grep \"^PUBLIC_KEY=\" \$OUT/keys.txt | cut -d= -f2-)
  PRIV=\$(grep \"^PRIVATE_KEY=\" \$OUT/keys.txt | cut -d= -f2-)
  export ZPROXY_RELEASE_KEY=\"\$PRIV\"

  go build -trimpath \
    -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=v1.0.0 -X zproxy/internal/release.PublicKeys=\$PUB\" \
    -o \$OUT/bin/zproxy-master ./cmd/master

  for ver in v1.0.0 v1.1.0 v1.2.0 v1.2.1; do
    mkdir -p \$OUT/dl/\$ver
    go build -trimpath \
      -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=\$ver -X zproxy/internal/release.PublicKeys=\$PUB\" \
      -o \$OUT/dl/\$ver/zproxy-agent-linux-\$ARCH ./cmd/agent
    \$OUT/bin/zproxy-release manifest -version \$ver -dir \$OUT/dl/\$ver -out \$OUT/dl/\$ver/manifest.json
    \$OUT/bin/zproxy-release sign -manifest \$OUT/dl/\$ver/manifest.json
  done

  mkdir -p \$OUT/dl/v1.3.0
  cat > \$OUT/dl/v1.3.0/zproxy-agent-linux-\$ARCH <<\"EOS\"
#!/bin/sh
if [ \"\$1\" = \"-version\" ]; then
  echo \"zproxy-agent v1.3.0\"
  exit 0
fi
echo \"simulated startup crash in v1.3.0\" >&2
exit 42
EOS
  chmod 0755 \$OUT/dl/v1.3.0/zproxy-agent-linux-\$ARCH
  \$OUT/bin/zproxy-release manifest -version v1.3.0 -dir \$OUT/dl/v1.3.0 -out \$OUT/dl/v1.3.0/manifest.json
  \$OUT/bin/zproxy-release sign -manifest \$OUT/dl/v1.3.0/manifest.json

  cp \$OUT/dl/v1.0.0/zproxy-agent-linux-\$ARCH \$OUT/bin/zproxy-agent
  chmod 0755 \$OUT/bin/zproxy-agent

  # 用旧版 c86c29c（0.0.15）源码在容器内构建 v0.15.0 与 v0.15.1，供 Case 4c 复现线上旧父进程升级并验证新版自愈
  (
    cd \$OUT/src-old
    for ver in v0.15.0 v0.15.1; do
      mkdir -p \$OUT/dl/\$ver
      go build -trimpath \
        -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=\$ver -X zproxy/internal/release.PublicKeys=\$PUB\" \
        -o \$OUT/dl/\$ver/zproxy-agent-linux-\$ARCH ./cmd/agent
      \$OUT/bin/zproxy-release manifest -version \$ver -dir \$OUT/dl/\$ver -out \$OUT/dl/\$ver/manifest.json
      \$OUT/bin/zproxy-release sign -manifest \$OUT/dl/\$ver/manifest.json
    done
    cp \$OUT/dl/v0.15.0/zproxy-agent-linux-\$ARCH \$OUT/bin/zproxy-agent-legacy
    chmod 0755 \$OUT/bin/zproxy-agent-legacy
  )
  echo \"Built and signed releases + legacy(c86c29c) + f2-probe for linux-\$ARCH\"
'"

echo "[2/8] Writing PID 1 systemd-notify supervisor, mock snell-server-v6 & target HTTP/UDP servers..."
remote "cat > $WORK_DIR/scripts/supervisor.py <<'PYEOF'
#!/usr/bin/env python3
import os, signal, socket, subprocess, sys, time

NOTIFY_SOCK = '/run/zproxy-notify.sock'
NO_RESTART_FLAG = '/run/zproxy-no-restart'
BIN = '/usr/local/bin/zproxy-agent'
CFG = '/etc/zproxy-agent/config.yaml'

if os.path.exists(NOTIFY_SOCK):
    os.unlink(NOTIFY_SOCK)

sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
sock.bind(NOTIFY_SOCK)
sock.settimeout(0.2)

env = os.environ.copy()
env['NOTIFY_SOCKET'] = NOTIFY_SOCK

def start_agent():
    print('[supervisor] ExecStartPre: -check-rollback', flush=True)
    subprocess.run([BIN, '-c', CFG, '-check-rollback'], env=env, check=False)
    print('[supervisor] ExecStart:', BIN, flush=True)
    p = subprocess.Popen([BIN, '-c', CFG], env=env)
    print(f'[supervisor] main_pid={p.pid}', flush=True)
    return p.pid

main_pid = start_agent()

def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True

while True:
    while True:
        try:
            wpid, status = os.waitpid(-1, os.WNOHANG)
            if wpid == 0:
                break
            print(f'[supervisor] reaped pid={wpid} status={status}', flush=True)
        except ChildProcessError:
            break

    try:
        data = sock.recv(4096).decode('utf-8', 'replace').strip()
        if data:
            print(f'[supervisor] sd_notify: {data!r}', flush=True)
            for line in data.splitlines():
                if line.startswith('MAINPID='):
                    new_pid = int(line.split('=', 1)[1].strip())
                    print(f'[supervisor] switched main_pid {main_pid} -> {new_pid}', flush=True)
                    main_pid = new_pid
    except socket.timeout:
        pass

    if not pid_alive(main_pid):
        if os.path.exists(NO_RESTART_FLAG):
            print(f'[supervisor] main_pid={main_pid} stopped cleanly (systemctl stop mode)', flush=True)
            time.sleep(600)
            break
        print(f'[supervisor] main_pid={main_pid} exited, restarting in 1s...', flush=True)
        time.sleep(1.0)
        main_pid = start_agent()
PYEOF
chmod 0755 $WORK_DIR/scripts/supervisor.py"

remote "cat > $WORK_DIR/scripts/mock-snell-v6 <<'SHEOF'
#!/bin/sh
trap 'exit 0' TERM INT
while true; do sleep 1; done
SHEOF
chmod 0755 $WORK_DIR/scripts/mock-snell-v6"

remote "cat > $WORK_DIR/scripts/target.py <<'PYEOF'
#!/usr/bin/env python3
import http.server, socket, socketserver, threading, time

CHUNK = b'Z' * 65536
CHUNKS = 32  # 2 MiB over ~4.8s

def udp_echo():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('0.0.0.0', 8081))
    while True:
        data, addr = s.recvfrom(65536)
        s.sendto(data, addr)

threading.Thread(target=udp_echo, daemon=True).start()

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        if self.path == '/ping':
            self.send_response(200)
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'OK')
            return
        if self.path == '/slow':
            total = len(CHUNK) * CHUNKS
            self.send_response(200)
            self.send_header('Content-Length', str(total))
            self.end_headers()
            for _ in range(CHUNKS):
                self.wfile.write(CHUNK)
                self.wfile.flush()
                time.sleep(0.15)
            return
        self.send_response(404)
        self.end_headers()

class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 512

with ThreadedTCPServer(('0.0.0.0', 8080), Handler) as srv:
    print('target listening on tcp:8080 udp:8081', flush=True)
    srv.serve_forever()
PYEOF
chmod 0755 $WORK_DIR/scripts/target.py"

echo "[3/8] Starting network, master, target, and agent (v1.0.0) with all protocols..."
remote "docker network create $NET_NAME >/dev/null"

remote "docker run -d --name $C_TARGET --network $NET_NAME --network-alias zproxy-f2-target \
  -v $WORK_DIR/scripts/target.py:/target.py:ro \
  $PY_IMAGE python3 /target.py >/dev/null"

remote "cat > $WORK_DIR/master-data/config.yaml <<EOF
listen: \":8080\"
data_dir: /var/lib/zproxy
log:
  level: info
EOF"

remote "docker run -d --name $C_MASTER --network $NET_NAME --network-alias zproxy-f2-master \
  -e ZPROXY_AGENT_DL_DIR=/var/lib/zproxy/dl/agent \
  -v $WORK_DIR/bin/zproxy-master:/usr/local/bin/zproxy-master:ro \
  -v $WORK_DIR/master-data:/var/lib/zproxy \
  -v $WORK_DIR/dl:/var/lib/zproxy/dl/agent \
  $PY_IMAGE /usr/local/bin/zproxy-master -c /var/lib/zproxy/config.yaml >/dev/null"

remote "docker run -d --name $C_TESTER --network $NET_NAME \
  -v $WORK_DIR/dl:/dl \
  -v $WORK_DIR/bin/f2-probe:/usr/local/bin/f2-probe:ro \
  $PY_IMAGE sleep 600 >/dev/null"

remote "docker exec $C_TESTER python3 -c '
import time, urllib.request
for _ in range(30):
    try:
        with urllib.request.urlopen(\"http://zproxy-f2-master:8080/healthz\", timeout=2) as r:
            if r.status == 200:
                print(\"master healthy\")
                raise SystemExit(0)
    except Exception:
        time.sleep(0.5)
raise SystemExit(1)
'" || fail "master did not become healthy"
setup_admin_from_logs_via_exec "$C_MASTER" "$C_TESTER" "http://zproxy-f2-master:8080" "$ADMIN_PASS" || fail "setup admin failed"

remote "docker exec $C_MASTER python3 -c '
import sqlite3
conn = sqlite3.connect(\"/var/lib/zproxy/zproxy.db\")
conn.execute(\"INSERT OR REPLACE INTO settings(key, value) VALUES (\\\"block_private_ip\\\", \\\"false\\\")\")
conn.commit()
conn.close()
'"

# 创建节点、用户与全部协议入站/转发（Forward TCP/UDP, VLESS, Socks5, SS2022, AnyTLS, Hysteria2, Snell v6）
SETUP_OUT="$(remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import base64, http.cookiejar, json, os, urllib.request

cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
BASE = 'http://zproxy-f2-master:8080'

def req(method, path, data=None):
    b = json.dumps(data).encode() if data is not None else None
    r = urllib.request.Request(BASE + path, data=b, method=method, headers={'Content-Type': 'application/json'})
    with op.open(r, timeout=10) as resp:
        return json.loads(resp.read().decode())

req('POST', '/api/auth/login', {'username': 'admin', 'password': '$ADMIN_PASS'})
n = req('POST', '/api/nodes', {'name': 'f2-node', 'address': 'zproxy-f2-agent'})
nid = n['node']['id']
tok = n['token']

u = req('POST', '/api/users', {'name': 'f2-user'})
uid = u['id']

# 生成自签证书供 AnyTLS 与 Hysteria2 共用
cert = req('POST', '/api/inbounds/anytls-selfsigned', {'server_name': 'f2.local.test'})
cert_pem = cert['cert_pem']
key_pem = cert['key_pem']

# 1. VLESS (Xray)
req('POST', f'/api/nodes/{nid}/inbounds', {
    'tag': 'vless-f2',
    'protocol': 'vless',
    'listen': '0.0.0.0',
    'port': 18443,
    'settings': {'transport': {'type': 'tcp'}, 'security': {'type': 'none'}},
    'user_ids': [uid]
})

# 2. Socks5 (TCP + UDP)
req('POST', f'/api/nodes/{nid}/inbounds', {
    'tag': 'socks5-f2',
    'protocol': 'socks5',
    'listen': '0.0.0.0',
    'port': 18108,
    'settings': {'udp': True},
    'user_ids': [uid]
})

# 3. SS2022 (TCP + UDP)
ss_skey = base64.b64encode(os.urandom(32)).decode()
req('POST', f'/api/nodes/{nid}/inbounds', {
    'tag': 'ss2022-f2',
    'protocol': 'ss2022',
    'listen': '0.0.0.0',
    'port': 18388,
    'settings': {'method': '2022-blake3-aes-256-gcm', 'server_key': ss_skey, 'udp': True},
    'user_ids': [uid]
})

# 4. AnyTLS (TLS)
req('POST', f'/api/nodes/{nid}/inbounds', {
    'tag': 'anytls-f2',
    'protocol': 'anytls',
    'listen': '0.0.0.0',
    'port': 18444,
    'settings': {'security': 'tls', 'cert_pem': cert_pem, 'key_pem': key_pem},
    'user_ids': [uid]
})

# 5. Hysteria2 (QUIC/UDP)
req('POST', f'/api/nodes/{nid}/inbounds', {
    'tag': 'hy2-f2',
    'protocol': 'hysteria2',
    'listen': '0.0.0.0',
    'port': 18445,
    'settings': {'cert_pem': cert_pem, 'key_pem': key_pem},
    'user_ids': [uid]
})

# 6. Snell v6 (mock subprocess for PID adoption + SIGTERM cleanup test)
req('POST', f'/api/nodes/{nid}/inbounds', {
    'tag': 'snell-f2',
    'protocol': 'snell',
    'listen': '0.0.0.0',
    'port': 30600,
    'settings': {'version': 6, 'mode': 'default', 'port_range_start': 30600, 'port_range_end': 30605},
    'user_ids': [uid]
})

# 7. Forward TCP + Forward UDP
req('POST', '/api/forwards', {
    'node_id': nid, 'name': 'fwd-tcp-f2', 'listen': '0.0.0.0', 'port': 18280,
    'network': 'tcp', 'targets': [{'addr': 'zproxy-f2-target:8080', 'weight': 1}], 'balance': 'roundrobin'
})
req('POST', '/api/forwards', {
    'node_id': nid, 'name': 'fwd-udp-f2', 'listen': '0.0.0.0', 'port': 18281,
    'network': 'udp', 'targets': [{'addr': 'zproxy-f2-target:8081', 'weight': 1}], 'balance': 'roundrobin'
})

print(json.dumps({
    'node_id': nid, 'token': tok,
    'uuid': u['uuid'],
    'socks_user': u['socks_user'], 'socks_pass': u['socks_pass'],
    'ss_skey': ss_skey, 'ss_ukey': u['ss_key'],
    'anytls_pass': u['anytls_pass'],
    'hy2_auth': u['uuid']
}))
PYEOF")"

NODE_ID="$(printf '%s' "$SETUP_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node_id"])')"
NODE_TOKEN="$(printf '%s' "$SETUP_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
USER_UUID="$(printf '%s' "$SETUP_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"
SOCKS_USER="$(printf '%s' "$SETUP_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
SOCKS_PASS="$(printf '%s' "$SETUP_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"
SS_SKEY="$(printf '%s' "$SETUP_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_skey"])')"
SS_UKEY="$(printf '%s' "$SETUP_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_ukey"])')"
ANYTLS_PASS="$(printf '%s' "$SETUP_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["anytls_pass"])')"
HY2_AUTH="$(printf '%s' "$SETUP_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["hy2_auth"])')"

remote "cat > $WORK_DIR/agent-cfg/config.yaml <<EOF
master_url: http://zproxy-f2-master:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
snell_server_v6_path: /usr/local/bin/snell-server-v6
drain_timeout_sec: 30
log:
  level: info
EOF"

remote "docker run -d --name $C_AGENT --network $NET_NAME --network-alias zproxy-f2-agent \
  -e ZPROXY_UPGRADE_CONFIRM_SEC=25 \
  -v $WORK_DIR/bin/zproxy-agent:/seed/zproxy-agent:ro \
  -v $WORK_DIR/scripts/mock-snell-v6:/usr/local/bin/snell-server-v6:ro \
  -v $WORK_DIR/agent-cfg/config.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v $WORK_DIR/agent-data:/var/lib/zproxy-agent \
  -v $WORK_DIR/scripts/supervisor.py:/supervisor.py:ro \
  $PY_IMAGE sh -ec 'cp /seed/zproxy-agent /usr/local/bin/zproxy-agent && chmod 0755 /usr/local/bin/zproxy-agent && exec python3 /supervisor.py' >/dev/null"

remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
BASE = 'http://zproxy-f2-master:8080'
op.open(urllib.request.Request(BASE + '/api/auth/login', data=json.dumps({'username': 'admin', 'password': '$ADMIN_PASS'}).encode(), headers={'Content-Type': 'application/json'}))
for _ in range(40):
    d = json.loads(op.open(BASE + '/api/nodes/$NODE_ID').read().decode())
    if d.get('online') and d.get('agent_version') == 'v1.0.0' and d.get('revision', 0) > 0 and d.get('applied_rev') == d.get('revision'):
        print('agent v1.0.0 online, applied_rev=', d.get('applied_rev'))
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(1)
PYEOF" || fail "agent v1.0.0 did not come online"

# 启动官方 Hysteria2 客户端容器（本地暴露 SOCKS5 :1080 供 f2-probe 测量断流重连耗时）
remote "cat > $WORK_DIR/hy2/client.yaml <<EOF
server: zproxy-f2-agent:18445
auth: \"$HY2_AUTH\"
tls:
  sni: f2.local.test
  insecure: true
socks5:
  listen: 0.0.0.0:1080
EOF"
remote "docker run -d --name $C_HY2 --network $NET_NAME --network-alias zproxy-f2-hy2 \
  -v $WORK_DIR/hy2/client.yaml:/etc/hysteria/client.yaml:ro \
  $HY2_IMAGE client -c /etc/hysteria/client.yaml >/dev/null"
sleep 1

# 记录升级前 Snell 子进程 PID
SNELL_PID_BEFORE="$(remote "docker exec $C_AGENT python3 -c '
import json, time
for _ in range(20):
    try:
        d = json.load(open(\"/var/lib/zproxy-agent/snell/snell-f2/user-1.pid\"))
        if d.get(\"pid\", 0) > 0:
            print(d[\"pid\"])
            raise SystemExit(0)
    except Exception:
        pass
    time.sleep(0.2)
raise SystemExit(1)
'")"
echo "  Snell subprocess PID before upgrade: $SNELL_PID_BEFORE"

echo "[4/8] Case 1: 50 req/s multi-protocol seamless upgrade v1.0.0 -> v1.1.0 + active 2 MiB downloads + Hy2 reconnect..."
remote "docker exec $C_TESTER rm -f /tmp/f2-probe-ready /tmp/f2-probe-stop /tmp/f2-probe.json"
remote "docker exec -d $C_TESTER sh -c '/usr/local/bin/f2-probe \
  -agent zproxy-f2-agent -target zproxy-f2-target \
  -fwd-tcp 18280 -fwd-udp 18281 \
  -vless 18443 -vless-uuid \"$USER_UUID\" \
  -socks5 18108 -socks5-user \"$SOCKS_USER\" -socks5-pass \"$SOCKS_PASS\" \
  -ss2022 18388 -ss2022-skey \"$SS_SKEY\" -ss2022-ukey \"$SS_UKEY\" \
  -anytls 18444 -anytls-pass \"$ANYTLS_PASS\" \
  -hy2-socks zproxy-f2-hy2:1080 \
  -rate 50 -ready-file /tmp/f2-probe-ready -stop-file /tmp/f2-probe-stop \
  > /tmp/f2-probe.json 2> /tmp/f2-probe.err'"

# 等待压测工具预热完成并进入稳态 50 req/s
remote "docker exec $C_TESTER sh -c 'for i in \$(seq 1 40); do [ -f /tmp/f2-probe-ready ] && exit 0; sleep 0.25; done; cat /tmp/f2-probe.err >&2; exit 1'" || fail "f2-probe warmup failed"

# 触发 v1.0.0 -> v1.1.0 升级并等待完成
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
BASE = 'http://zproxy-f2-master:8080'
op.open(urllib.request.Request(BASE + '/api/auth/login', data=json.dumps({'username': 'admin', 'password': '$ADMIN_PASS'}).encode(), headers={'Content-Type': 'application/json'}))
op.open(urllib.request.Request(BASE + '/api/nodes/$NODE_ID/upgrade', data=json.dumps({'version': 'v1.1.0'}).encode(), headers={'Content-Type': 'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE + '/api/nodes/$NODE_ID').read().decode())
    if nd.get('agent_version') == 'v1.1.0' and nd.get('upgrade_state') in ('installed', 'succeeded'):
        print('upgraded to v1.1.0, state=' + str(nd.get('upgrade_state')))
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(1)
PYEOF" || fail "node did not upgrade to v1.1.0"

# 等 5 秒让所有活跃 2 MiB 慢速下载完成，同时继续保持 50 req/s 新建压测，再通知停止
sleep 5
remote "docker exec $C_TESTER touch /tmp/f2-probe-stop"
remote "docker exec $C_TESTER sh -c 'for i in \$(seq 1 60); do [ -s /tmp/f2-probe.json ] && exit 0; sleep 0.5; done; cat /tmp/f2-probe.err >&2; exit 1'" || fail "f2-probe did not produce report"

PROBE_REPORT="$(remote "docker exec $C_TESTER cat /tmp/f2-probe.json")"
echo "CASE1_PROBE_REPORT:"
echo "$PROBE_REPORT"

printf '%s' "$PROBE_REPORT" | python3 -c '
import json, sys
r = json.load(sys.stdin)
EXPECTED = 65536 * 32
for k in ["fwd_tcp", "vless_tcp", "socks5_tcp", "ss2022_tcp", "anytls_tcp"]:
    s = r["slow"].get(k)
    assert s and s["ok"] and s["bytes"] == EXPECTED, f"slow download failed for {k}: {s}"
for k in ["fwd_tcp", "fwd_udp", "vless_tcp", "socks5_tcp", "socks5_udp", "ss2022_tcp", "ss2022_udp", "anytls_tcp"]:
    p = r["probes"].get(k)
    assert p and p["ok"] > 50 and p["fail"] == 0, f"50 req/s probe had failures for {k}: {p}"
print("CASE1 PASS: ALL 8 protocols ZERO failures at 50 req/s, ALL 5 active 2 MiB downloads completed!")
print("  Hysteria2 official client: saw_drop=", r["hy2_saw_drop"], "reconnect_ms=", r["hy2_reconnect_ms"], "slow=", r["slow"].get("hy2_tcp"))
' || { remote "docker exec $C_TESTER cat /tmp/f2-probe.err >&2 || true"; fail "Case 1 assertions failed"; }

# 验证 supervisor 收到 sd_notify MAINPID= 与 READY=1
remote "docker logs $C_AGENT 2>&1 | grep -q 'switched main_pid'" || fail "supervisor did not receive sd_notify MAINPID"
echo "  Verified: supervisor received sd_notify MAINPID + READY=1"

# 验证 Snell 子进程未被重启（PID 完全相同且存活）
SNELL_PID_AFTER="$(remote "docker exec $C_AGENT python3 -c '
import json, os
d = json.load(open(\"/var/lib/zproxy-agent/snell/snell-f2/user-1.pid\"))
pid = d[\"pid\"]
os.kill(pid, 0)
print(pid)
'")"
[ "$SNELL_PID_BEFORE" = "$SNELL_PID_AFTER" ] || fail "Snell PID changed across upgrade: $SNELL_PID_BEFORE -> $SNELL_PID_AFTER"
echo "  Verified: Snell subprocess adopted without restart (PID=$SNELL_PID_AFTER)"

echo "[5/8] Case 2: Tampered signature rejected & v1.1.0 continues running..."
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import base64, http.cookiejar, json, urllib.error, urllib.request
BASE = 'http://zproxy-f2-master:8080'
sig_path = '/dl/v1.2.0/manifest.json.sig'
orig_sig = open(sig_path, 'rb').read()
try:
    open(sig_path, 'wb').write(base64.b64encode(b'\x00' * 64))
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
    try:
        op.open(urllib.request.Request(BASE+'/api/nodes/$NODE_ID/upgrade', data=json.dumps({'version':'v1.2.0'}).encode(), headers={'Content-Type':'application/json'}))
        raise AssertionError('tampered signature should have been rejected')
    except urllib.error.HTTPError as e:
        assert e.code == 400, f'expected 400, got {e.code}'
    nd = json.loads(op.open(BASE+'/api/nodes/$NODE_ID').read().decode())
    assert nd['agent_version'] == 'v1.1.0' and nd['online'], f'unexpected node state: {nd}'
    print('CASE2 PASS: tampered signature rejected (HTTP 400), v1.1.0 still online')
finally:
    open(sig_path, 'wb').write(orig_sig)
PYEOF" || fail "Case 2 failed"

echo "[6/8] Case 3: Immediate-exit new version (v1.3.0) rejected before switchover, v1.1.0 stays alive..."
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
# R5-08：installed 属于节点活跃互斥槽，等待 Case 1（v1.1.0）在 25s 观察期满自动确认进入 succeeded 后再派发 Case 3。
confirmed = False
for _ in range(70):
    up0 = json.loads(op.open(BASE+'/api/nodes/$NODE_ID/upgrade').read().decode()).get('upgrade') or {}
    if up0.get('state') == 'succeeded':
        confirmed = True
        break
    time.sleep(0.5)
assert confirmed, f'expected Case 1 upgrade to confirm before Case 3, got: {up0}'
op.open(urllib.request.Request(BASE+'/api/nodes/$NODE_ID/upgrade', data=json.dumps({'version':'v1.3.0'}).encode(), headers={'Content-Type':'application/json'}))
failed = False
for _ in range(30):
    up = json.loads(op.open(BASE+'/api/nodes/$NODE_ID/upgrade').read().decode())['upgrade']
    if up['state'] == 'failed':
        failed = True
        break
    time.sleep(0.5)
assert failed, f'expected v1.3.0 upgrade to fail, got: {up}'
nd = json.loads(op.open(BASE+'/api/nodes/$NODE_ID').read().decode())
assert nd['agent_version'] == 'v1.1.0' and nd['online'], f'old v1.1.0 should remain online: {nd}'
print('CASE3 PASS: crashing-on-start v1.3.0 failed cleanly, v1.1.0 remained online')
PYEOF" || fail "Case 3 failed"

echo "[7/8] Case 4: Crash within 5-minute confirm window after upgrading to v1.2.0 triggers auto-rollback to v1.1.0..."
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
op.open(urllib.request.Request(BASE+'/api/nodes/$NODE_ID/upgrade', data=json.dumps({'version':'v1.2.0'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$NODE_ID').read().decode())
    if nd.get('agent_version') == 'v1.2.0' and nd.get('upgrade_state') == 'installed':
        print('v1.2.0 running (installed/unconfirmed), simulating crash...')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(1)
PYEOF" || fail "upgrade to v1.2.0 before rollback test failed"

# H01 断言：经过 v1.0.0 -> v1.1.0 -> v1.2.0 连续两次在线升级（未重启服务）后，
# 磁盘正式路径 /usr/local/bin/zproxy-agent 必须是 v1.2.0，.prev 必须是 v1.1.0，state.json 路径准确。
remote "docker exec $C_AGENT python3 -c '
import json, subprocess
v_bin = subprocess.check_output([\"/usr/local/bin/zproxy-agent\", \"-version\"], text=True).strip()
v_prev = subprocess.check_output([\"/usr/local/bin/zproxy-agent.prev\", \"-version\"], text=True).strip()
st = json.load(open(\"/var/lib/zproxy-agent/upgrade/state.json\"))
assert v_bin.startswith(\"v1.2.0\"), f\"disk binary not updated on 2nd consecutive upgrade: {v_bin}\"
assert v_prev.startswith(\"v1.1.0\"), f\"prev binary mismatch: {v_prev}\"
assert st.get(\"bin_path\") == \"/usr/local/bin/zproxy-agent\", f\"bad state bin_path: {st}\"
assert st.get(\"prev_bin_path\") == \"/usr/local/bin/zproxy-agent.prev\", f\"bad state prev_bin_path: {st}\"
print(\"H01 2nd-upgrade disk check PASS:\", v_bin, \"prev=\", v_prev)
'" || fail "H01 disk binary verification after 2nd consecutive upgrade failed"

remote "docker exec $C_AGENT python3 -c '
import os, signal
my_pid = os.getpid()
pids = []
for entry in os.listdir(\"/proc\"):
    if not entry.isdigit() or entry == \"1\" or int(entry) == my_pid:
        continue
    try:
        argv0 = open(f\"/proc/{entry}/cmdline\", \"rb\").read().split(b\"\x00\")[0]
        if argv0.endswith(b\"zproxy-agent\") or argv0.endswith(b\"zproxy-agent.new\"):
            pids.append(int(entry))
    except Exception:
        pass
assert pids, \"no zproxy-agent pid found\"
for p in pids:
    os.kill(p, signal.SIGKILL)
print(\"killed agent pids:\", pids)
'"

remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v1.1.0' and nd.get('upgrade_state') == 'rolled_back':
        print('CASE4 PASS: crashed v1.2.0 auto-rolled back to v1.1.0, upgrade_state=rolled_back!')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(1)
PYEOF" || fail "Case 4 failed"

echo "[7.5/8] Case 4b (H01): Two consecutive upgrades (v1.1.0 -> v1.2.0 -> v1.2.1) + confirm + service restart keeps v1.2.1 on disk and runtime..."
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for ver in ('v1.2.0', 'v1.2.1'):
    op.open(urllib.request.Request(BASE+'/api/nodes/$NODE_ID/upgrade', data=json.dumps({'version':ver}).encode(), headers={'Content-Type':'application/json'}))
    ok = False
    for _ in range(80):
        nd = json.loads(op.open(BASE+'/api/nodes/$NODE_ID').read().decode())
        if nd.get('online') and nd.get('agent_version') == ver and nd.get('upgrade_state') == 'succeeded':
            ok = True
            break
        time.sleep(0.5)
    assert ok, f'consecutive upgrade to {ver} failed: {nd}'
    print(f'  upgraded to {ver} ok (confirmed succeeded)')
PYEOF" || fail "Case 4b consecutive upgrades failed"

# 模拟观察期已过确认稳定后重启服务，验证磁盘与运行版本均为 v1.2.1
remote "docker exec $C_AGENT python3 -c '
import json, os, signal, subprocess
v_bin = subprocess.check_output([\"/usr/local/bin/zproxy-agent\", \"-version\"], text=True).strip()
assert v_bin.startswith(\"v1.2.1\"), f\"expected v1.2.1 on disk, got {v_bin}\"
st_path = \"/var/lib/zproxy-agent/upgrade/state.json\"
st = json.load(open(st_path))
assert st.get(\"bin_path\") == \"/usr/local/bin/zproxy-agent\", st
st[\"phase\"] = \"confirmed\"
json.dump(st, open(st_path, \"w\"))
my_pid = os.getpid()
for entry in os.listdir(\"/proc\"):
    if not entry.isdigit() or entry == \"1\" or int(entry) == my_pid:
        continue
    try:
        argv0 = open(f\"/proc/{entry}/cmdline\", \"rb\").read().split(b\"\x00\")[0]
        if argv0.endswith(b\"zproxy-agent\") or argv0.endswith(b\"zproxy-agent.new\"):
            os.kill(int(entry), signal.SIGTERM)
    except Exception:
        pass
'" || fail "Case 4b restart failed"

remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
time.sleep(2.5)
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v1.2.1':
        print('CASE4B PASS: after two consecutive upgrades + service restart, runtime & disk both v1.2.1!')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(f'expected v1.2.1 after restart, got {nd}')
PYEOF" || fail "Case 4b post-restart version check failed"

echo "[7.8/8] Case 4c (H01 legacy parent c86c29c): v0.15.0(old) -> v0.15.1(old) -> v1.2.0(new) + confirm self-heal + restart..."
LEGACY_SETUP="$(remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
n = json.loads(op.open(urllib.request.Request(BASE+'/api/nodes', data=json.dumps({'name':'f2-legacy-node','address':'zproxy-f2-agent-legacy'}).encode(), headers={'Content-Type':'application/json'})).read().decode())
print(json.dumps({'node_id': n['node']['id'], 'token': n['token']}))
PYEOF")"
LEGACY_NODE_ID="$(printf '%s' "$LEGACY_SETUP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node_id"])')"
LEGACY_TOKEN="$(printf '%s' "$LEGACY_SETUP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $WORK_DIR/legacy-cfg/config.yaml <<EOF
master_url: http://zproxy-f2-master:8080
token: $LEGACY_TOKEN
data_dir: /var/lib/zproxy-agent
drain_timeout_sec: 15
log:
  level: info
EOF"

remote "docker run -d --name $C_AGENT_LEGACY --network $NET_NAME --network-alias zproxy-f2-agent-legacy \
  -e ZPROXY_UPGRADE_CONFIRM_SEC=6 \
  -v $WORK_DIR/bin/zproxy-agent-legacy:/seed/zproxy-agent:ro \
  -v $WORK_DIR/legacy-cfg/config.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v $WORK_DIR/legacy-data:/var/lib/zproxy-agent \
  -v $WORK_DIR/scripts/supervisor.py:/supervisor.py:ro \
  $PY_IMAGE sh -ec 'cp /seed/zproxy-agent /usr/local/bin/zproxy-agent && chmod 0755 /usr/local/bin/zproxy-agent && exec python3 /supervisor.py' >/dev/null"

# 1. 等待旧版 v0.15.0 上线并在线升到旧版 v0.15.1（旧 -> 旧）
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$LEGACY_NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v0.15.0':
        break
    time.sleep(0.5)
else:
    raise SystemExit(f'legacy v0.15.0 did not come online: {nd}')
print('  legacy v0.15.0 online, upgrading to legacy v0.15.1...')
op.open(urllib.request.Request(BASE+'/api/nodes/$LEGACY_NODE_ID/upgrade', data=json.dumps({'version':'v0.15.1'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$LEGACY_NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v0.15.1' and nd.get('upgrade_state') == 'succeeded':
        print('  legacy v0.15.0 -> v0.15.1 succeeded')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(f'legacy upgrade v0.15.0 -> v0.15.1 failed: {nd}')
PYEOF" || fail "Case 4c old->old upgrade failed"

# 确认 v0.15.1 磁盘版本已是 v0.15.1，记录运行进程 exe 路径
remote "docker exec $C_AGENT_LEGACY python3 -c '
import os, subprocess
v_bin = subprocess.check_output([\"/usr/local/bin/zproxy-agent\", \"-version\"], text=True).strip()
assert v_bin.startswith(\"v0.15.1\"), f\"expected v0.15.1 on disk, got {v_bin}\"
for e in os.listdir(\"/proc\"):
    if e.isdigit() and e != \"1\":
        try:
            cmd = open(f\"/proc/{e}/cmdline\", \"rb\").read().split(b\"\x00\")[0]
            if b\"zproxy-agent\" in cmd:
                print(\"  v0.15.1 running pid=\", e, \"argv0=\", cmd.decode(), \"exe=\", os.readlink(f\"/proc/{e}/exe\"))
        except Exception:
            pass
'" || fail "Case 4c v0.15.1 disk check failed"

# 2. 由旧版父进程 v0.15.1 执行第二次在线升级 -> 新版 v1.2.0（同时验证写 upgrade/zproxy-agent.new 不会 ETXTBSY）
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
op.open(urllib.request.Request(BASE+'/api/nodes/$LEGACY_NODE_ID/upgrade', data=json.dumps({'version':'v1.2.0'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$LEGACY_NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v1.2.0' and nd.get('upgrade_state') in ('ready', 'installed', 'succeeded'):
        print('  legacy v0.15.1 -> new v1.2.0 switched (no ETXTBSY!), state=' + str(nd.get('upgrade_state')))
        raise SystemExit(0)
    if nd.get('upgrade_state') == 'failed':
        raise SystemExit(f'legacy v0.15.1 -> v1.2.0 failed: {nd}')
    time.sleep(0.25)
raise SystemExit(f'legacy v0.15.1 -> v1.2.0 timed out: {nd}')
PYEOF" || fail "Case 4c old->new upgrade failed"

# 3. 刚切换完（未确认窗口 6s 内）：磁盘正式路径应仍停在旧版 v0.15.1（复现线上旧父进程问题，且新版在未确认窗口内绝不提前自愈）
remote "docker exec $C_AGENT_LEGACY python3 -c '
import os, subprocess
v_bin = subprocess.check_output([\"/usr/local/bin/zproxy-agent\", \"-version\"], text=True).strip()
print(\"  immediately after old->new switchover (unconfirmed): disk=\", v_bin)
assert v_bin.startswith(\"v0.15.1\"), f\"expected stale v0.15.1 on disk before confirm window, got {v_bin}\"
'" || fail "Case 4c pre-confirm disk check failed"

# 4. 等待 6s 确认窗口到期并完成自愈，断言磁盘正式路径变为 v1.2.0、.prev 为 v0.15.1、state.json 路径正确
remote "docker exec $C_AGENT_LEGACY python3 -c '
import json, os, subprocess, time
healed = False
for _ in range(30):
    v_bin = subprocess.check_output([\"/usr/local/bin/zproxy-agent\", \"-version\"], text=True).strip()
    if v_bin.startswith(\"v1.2.0\"):
        healed = True
        break
    time.sleep(0.5)
assert healed, f\"self-heal did not replace canonical binary after confirm window; disk={v_bin}\"
v_prev = subprocess.check_output([\"/usr/local/bin/zproxy-agent.prev\", \"-version\"], text=True).strip()
assert v_prev.startswith(\"v0.15.1\"), f\"expected .prev to be v0.15.1, got {v_prev}\"
st = json.load(open(\"/var/lib/zproxy-agent/upgrade/state.json\"))
assert st.get(\"phase\") == \"confirmed\", f\"expected confirmed state, got {st}\"
assert st.get(\"bin_path\") == \"/usr/local/bin/zproxy-agent\", f\"bad bin_path: {st}\"
assert st.get(\"prev_bin_path\") == \"/usr/local/bin/zproxy-agent.prev\", f\"bad prev_bin_path: {st}\"
print(\"  self-heal verified: disk=\", v_bin, \"prev=\", v_prev, \"state=\", st[\"phase\"])
'" || fail "Case 4c self-heal verification failed"

remote "docker logs $C_AGENT_LEGACY 2>&1 | grep -q 'self-healed stale agent binary on disk after upgrade confirmation'" || fail "Case 4c missing self-heal warn log"

# 验证确认期满后升级状态已推进为 succeeded（M19）
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(20):
    nd = json.loads(op.open(BASE+'/api/nodes/$LEGACY_NODE_ID').read().decode())
    if nd.get('upgrade_state') == 'succeeded':
        print('  M19 confirmed state=succeeded verified!')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(f'expected upgrade_state=succeeded after confirm window, got {nd}')
PYEOF" || fail "Case 4c M19 confirmed state check failed"

# 5. 模拟 systemctl restart，断言重启后运行版本仍为 v1.2.0 且 exe 位于 /usr/local/bin/zproxy-agent
remote "docker exec $C_AGENT_LEGACY python3 -c '
import os, signal
my_pid = os.getpid()
for entry in os.listdir(\"/proc\"):
    if not entry.isdigit() or entry == \"1\" or int(entry) == my_pid:
        continue
    try:
        argv0 = open(f\"/proc/{entry}/cmdline\", \"rb\").read().split(b\"\x00\")[0]
        if argv0.endswith(b\"zproxy-agent\") or argv0.endswith(b\"zproxy-agent.new\"):
            os.kill(int(entry), signal.SIGTERM)
    except Exception:
        pass
'" || fail "Case 4c restart signal failed"

remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
time.sleep(2.5)
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$LEGACY_NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v1.2.0':
        print('CASE4C PASS: after legacy old->old->new + self-heal + service restart, runtime & disk both v1.2.0!')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(f'expected v1.2.0 after legacy self-heal restart, got {nd}')
PYEOF" || fail "Case 4c post-restart check failed"

remote "docker exec $C_AGENT_LEGACY python3 -c '
import os
found = False
for e in os.listdir(\"/proc\"):
    if e.isdigit() and e != \"1\":
        try:
            exe = os.readlink(f\"/proc/{e}/exe\")
            if exe == \"/usr/local/bin/zproxy-agent\":
                found = True
                print(\"  post-restart exe verified:\", exe, \"pid=\", e)
                break
        except Exception:
            pass
assert found, \"expected running agent exe == /usr/local/bin/zproxy-agent after restart\"
'" || fail "Case 4c post-restart exe check failed"

echo "[7.9/8] Case 4d (H10): Fault injections (.prev backup fail, state.json write fail, formal binary replace fail)..."
# Fault 1: .prev 备份失败（将 .prev 占位为非空目录）→ 升级必须失败、不替换正式文件、旧进程恢复在线
remote "docker exec $C_AGENT sh -c 'rm -rf /usr/local/bin/zproxy-agent.prev && mkdir -p /usr/local/bin/zproxy-agent.prev/blocker'"
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
op.open(urllib.request.Request(BASE+'/api/nodes/$NODE_ID/upgrade', data=json.dumps({'version':'v1.2.0'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$NODE_ID').read().decode())
    if nd.get('online') and nd.get('upgrade_state') == 'failed' and nd.get('agent_version') == 'v1.2.1':
        print('  H10 Fault 1 (.prev backup fail) PASS: upgrade failed and v1.2.1 stayed online')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(f'H10 Fault 1 unexpected state: {nd}')
PYEOF" || fail "Case 4d H10 Fault 1 (.prev backup fail) failed"
remote "docker exec $C_AGENT sh -c 'rm -rf /usr/local/bin/zproxy-agent.prev'"

# Fault 2: 写 unconfirmed 状态失败（将 state.json 占位为非空目录）→ 升级必须失败、正式文件从 .prev 恢复、旧进程恢复在线
remote "docker exec $C_AGENT sh -c 'rm -rf /var/lib/zproxy-agent/upgrade/state.json && mkdir -p /var/lib/zproxy-agent/upgrade/state.json/blocker'"
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
op.open(urllib.request.Request(BASE+'/api/nodes/$NODE_ID/upgrade', data=json.dumps({'version':'v1.2.0'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$NODE_ID').read().decode())
    if nd.get('online') and nd.get('upgrade_state') == 'failed' and nd.get('agent_version') == 'v1.2.1':
        print('  H10 Fault 2 (MarkUnconfirmed fail) PASS: upgrade failed and v1.2.1 stayed online')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(f'H10 Fault 2 unexpected state: {nd}')
PYEOF" || fail "Case 4d H10 Fault 2 (state.json write fail) failed"
remote "docker exec $C_AGENT python3 -c '
import subprocess
v = subprocess.check_output([\"/usr/local/bin/zproxy-agent\", \"-version\"], text=True).strip()
assert v.startswith(\"v1.2.1\"), f\"expected formal binary restored to v1.2.1, got {v}\"
print(\"  H10 Fault 2 disk check PASS:\", v)
'" || fail "Case 4d H10 Fault 2 disk check failed"
remote "docker exec $C_AGENT sh -c 'rm -rf /var/lib/zproxy-agent/upgrade/state.json'"

# Fault 3: 正式文件替换失败（将 /usr/local/bin/zproxy-agent 单文件只读 bind mount 触发 EBUSY/EROFS，但 .prev 目录可写）
remote "docker rm -f $C_AGENT_RO >/dev/null 2>&1 || true"
RO_NODE_JSON="$(remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
resp = json.loads(op.open(urllib.request.Request(BASE+'/api/nodes', data=json.dumps({'name':'f2-ro-node','address':'zproxy-f2-agent-ro'}).encode(), headers={'Content-Type':'application/json'})).read().decode())
print(json.dumps({'id': resp['node']['id'], 'token': resp['token']}))
PYEOF")"
RO_NODE_ID="$(printf '%s' "$RO_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
RO_NODE_TOKEN="$(printf '%s' "$RO_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
remote "mkdir -p $WORK_DIR/agent-ro-data $WORK_DIR/agent-ro-conf && cat > $WORK_DIR/agent-ro-conf/config.yaml <<EOF
master_url: http://zproxy-f2-master:8080
token: $RO_NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
remote "RO_BIN=\$(ls $WORK_DIR/dl/v1.2.1/zproxy-agent-linux-* | head -n 1); \
  docker run -d --name $C_AGENT_RO --network $NET_NAME \
  -v \"\$RO_BIN:/usr/local/bin/zproxy-agent:ro\" \
  -v \"$WORK_DIR/agent-ro-conf:/etc/zproxy-agent:ro\" \
  -v \"$WORK_DIR/agent-ro-data:/var/lib/zproxy-agent\" \
  $PY_IMAGE /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$RO_NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v1.2.1':
        break
    time.sleep(0.5)
else:
    raise SystemExit(f'ro agent did not come online: {nd}')
op.open(urllib.request.Request(BASE+'/api/nodes/$RO_NODE_ID/upgrade', data=json.dumps({'version':'v1.2.0'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$RO_NODE_ID').read().decode())
    if nd.get('online') and nd.get('upgrade_state') == 'failed' and nd.get('agent_version') == 'v1.2.1':
        print('  H10 Fault 3 (formal binary replace fail) PASS: upgrade failed and v1.2.1 stayed online')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(f'H10 Fault 3 unexpected state: {nd}')
PYEOF" || { remote "docker logs --tail 40 $C_AGENT_RO 2>&1 || true" >&2; remote "docker rm -f $C_AGENT_RO >/dev/null 2>&1 || true"; fail "Case 4d H10 Fault 3 (formal binary replace fail) failed"; }
remote "docker rm -f $C_AGENT_RO >/dev/null 2>&1 || true"

echo "[7.95/8] Case 4e (B-01/B-02/M36): Execute master-generated /dl/install-agent.sh end-to-end (signed manifest + numeric size + connect)..."
# 清理 Case 3 专用的故意崩溃桩 v1.3.0，使 /dl/agent/latest 指向真实可运行的 v1.2.1
remote "rm -rf $WORK_DIR/dl/v1.3.0"
remote "docker rm -f $C_INSTALLER >/dev/null 2>&1 || true"
INST_NODE_JSON="$(remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
op.open(urllib.request.Request(BASE+'/api/settings', data=json.dumps({'panel_url':'http://zproxy-f2-master:8080'}).encode(), method='PUT', headers={'Content-Type':'application/json','X-ZProxy-Request':'1'}))
resp = json.loads(op.open(urllib.request.Request(BASE+'/api/nodes', data=json.dumps({'name':'f2-install-node','address':'zproxy-f2-installer'}).encode(), headers={'Content-Type':'application/json'})).read().decode())
print(json.dumps({'id': resp['node']['id'], 'token': resp['token']}))
PYEOF")"
INST_NODE_ID="$(printf '%s' "$INST_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
INST_NODE_TOKEN="$(printf '%s' "$INST_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
remote "docker run -d --name $C_INSTALLER --network $NET_NAME alpine:3.21 sleep 300 >/dev/null"
remote "docker exec $C_INSTALLER sh -eu -c '
  apk add --no-cache openssl curl >/dev/null
  mkdir -p /etc/init.d /usr/local/bin /var/log/zproxy-agent
  printf \"#!/bin/sh\nexit 0\n\" > /usr/local/bin/rc-update
  printf \"#!/bin/sh\nif [ \\\"\\\$2\\\" = start ]; then nohup /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/var/log/zproxy-agent/stdout.log 2>&1 & fi\nexit 0\n\" > /usr/local/bin/rc-service
  chmod +x /usr/local/bin/rc-update /usr/local/bin/rc-service
  curl -fsSL http://zproxy-f2-master:8080/dl/install-agent.sh | sh -s -- --token \"$INST_NODE_TOKEN\" > /tmp/install.out 2>&1
  cat /tmp/install.out
  grep -q \"发布清单 Ed25519 签名校验通过\" /tmp/install.out
  grep -q \"SHA-256 校验通过\" /tmp/install.out
  grep -q \"安装成功: ZProxy Agent 已启动并连接到主控\" /tmp/install.out
'" || { remote "docker exec $C_INSTALLER sh -c 'cat /tmp/install.out; cat /var/log/zproxy-agent/stdout.log 2>/dev/null; cat /var/log/zproxy-agent/agent.log 2>/dev/null' 2>&1 || true" >&2; fail "Case 4e install-agent.sh execution failed"; }
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(20):
    nd = json.loads(op.open(BASE+'/api/nodes/$INST_NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version'):
        print('  Case 4e install-agent.sh PASS: node online, version=' + str(nd.get('agent_version')))
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(f'installed agent did not come online: {nd}')
PYEOF" || fail "Case 4e installed node online check failed"
remote "docker rm -f $C_INSTALLER >/dev/null 2>&1 || true"

echo "[7.98/8] Case 4f (R2-07): Kill -9 immediately after formal binary replace (before state.json) -> restart recovers via install-journal and rolls back..."
remote "docker rm -f $C_AGENT_CRASH >/dev/null 2>&1 || true"
CRASH_NODE_JSON="$(remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
resp = json.loads(op.open(urllib.request.Request(BASE+'/api/nodes', data=json.dumps({'name':'f2-crash-node','address':'zproxy-f2-agent-crash'}).encode(), headers={'Content-Type':'application/json'})).read().decode())
print(json.dumps({'id': resp['node']['id'], 'token': resp['token']}))
PYEOF")"
CRASH_NODE_ID="$(printf '%s' "$CRASH_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
CRASH_NODE_TOKEN="$(printf '%s' "$CRASH_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
remote "rm -rf $WORK_DIR/crash-cfg $WORK_DIR/crash-data $WORK_DIR/crash-bin && mkdir -p $WORK_DIR/crash-cfg $WORK_DIR/crash-data $WORK_DIR/crash-bin && cp $WORK_DIR/dl/v1.1.0/zproxy-agent-linux-\$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') $WORK_DIR/crash-bin/zproxy-agent && chmod 0755 $WORK_DIR/crash-bin/zproxy-agent && cat > $WORK_DIR/crash-cfg/config.yaml <<EOF
master_url: http://zproxy-f2-master:8080
token: $CRASH_NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
  output: stdout
  format: text
EOF
docker run -d --name $C_AGENT_CRASH --network $NET_NAME --network-alias zproxy-f2-agent-crash \
  -e ZPROXY_UPGRADE_TEST_PAUSE_AFTER_REPLACE_FILE=/var/lib/zproxy-agent/upgrade/pause-after-replace \
  -v $WORK_DIR/crash-bin:/opt/crash-bin:ro \
  -v $WORK_DIR/crash-cfg:/etc/zproxy-agent \
  -v $WORK_DIR/crash-data:/var/lib/zproxy-agent \
  -v $WORK_DIR/scripts/supervisor.py:/usr/local/sbin/supervisor.py:ro \
  $PY_IMAGE sh -c 'cp /opt/crash-bin/zproxy-agent /usr/local/bin/zproxy-agent && chmod 0755 /usr/local/bin/zproxy-agent && exec python3 /usr/local/sbin/supervisor.py' >/dev/null"
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(30):
    nd = json.loads(op.open(BASE+'/api/nodes/$CRASH_NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v1.1.0':
        break
    time.sleep(0.5)
else:
    raise SystemExit(f'crash-node did not come online at v1.1.0: {nd}')
op.open(urllib.request.Request(BASE+'/api/nodes/$CRASH_NODE_ID/upgrade', data=json.dumps({'version':'v1.2.0'}).encode(), headers={'Content-Type':'application/json'}))
PYEOF" || fail "Case 4f trigger upgrade failed"

# 等待替换完成标记出现（此时 formal binary 已是 v1.2.0、install-journal.json 存在、state.json 尚未落盘），立刻 kill -9 所有 agent 进程
remote "docker exec $C_AGENT_CRASH python3 -c '
import os, signal, subprocess, time
marker = \"/var/lib/zproxy-agent/upgrade/pause-after-replace\"
journal = \"/var/lib/zproxy-agent/upgrade/install-journal.json\"
state = \"/var/lib/zproxy-agent/upgrade/state.json\"
for _ in range(60):
    if os.path.exists(marker):
        break
    time.sleep(0.25)
assert os.path.exists(marker), \"pause-after-replace marker did not appear\"
assert os.path.exists(journal), \"install-journal.json missing after replace\"
assert not os.path.exists(state), \"state.json should not exist yet before MarkUnconfirmed\"
disk_ver = subprocess.check_output([\"/usr/local/bin/zproxy-agent\", \"-version\"], text=True).strip()
assert disk_ver.startswith(\"v1.2.0\"), f\"expected v1.2.0 on disk at crash point, got {disk_ver}\"
my_pid = os.getpid()
killed = []
for entry in os.listdir(\"/proc\"):
    if not entry.isdigit() or entry == \"1\" or int(entry) == my_pid:
        continue
    try:
        argv0 = open(f\"/proc/{entry}/cmdline\", \"rb\").read().split(b\"\x00\")[0]
        if argv0.endswith(b\"zproxy-agent\") or argv0.endswith(b\"zproxy-agent.new\"):
            os.kill(int(entry), signal.SIGKILL)
            killed.append(int(entry))
    except Exception:
        pass
assert killed, \"no zproxy-agent processes found to kill -9\"
print(f\"  Case 4f injected kill -9 right after replace (disk={disk_ver}, killed={killed})\")
'" || fail "Case 4f kill -9 injection failed"

# 验证 supervisor 拉起 -check-rollback 后从 install-journal.json 恢复并自动回滚到 v1.1.0，且向主控上报 rolled_back
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$CRASH_NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v1.1.0' and nd.get('upgrade_state') == 'rolled_back':
        print('  Case 4f R2-07 PASS: kill -9 after replace recovered via journal and rolled back to v1.1.0')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(f'Case 4f unexpected node state after kill -9 recovery: {nd}')
PYEOF" || { remote "docker logs --tail 50 $C_AGENT_CRASH 2>&1 || true" >&2; fail "Case 4f recovery verification failed"; }

remote "docker exec $C_AGENT_CRASH python3 -c '
import os, subprocess
assert not os.path.exists(\"/var/lib/zproxy-agent/upgrade/install-journal.json\"), \"install-journal.json should be cleaned up\"
v = subprocess.check_output([\"/usr/local/bin/zproxy-agent\", \"-version\"], text=True).strip()
assert v.startswith(\"v1.1.0\"), f\"expected formal binary rolled back to v1.1.0, got {v}\"
print(\"  Case 4f disk verification PASS:\", v)
'" || fail "Case 4f disk verification failed"
remote "docker rm -f $C_AGENT_CRASH >/dev/null 2>&1 || true"

echo "[7.985/8] Case 4g (N09): Power-off exceeding confirm window -> first boot MUST NOT confirm until full continuous uptime..."
remote "docker rm -f $C_AGENT_POWEROFF >/dev/null 2>&1 || true"
PO_NODE_JSON="$(remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
resp = json.loads(op.open(urllib.request.Request(BASE+'/api/nodes', data=json.dumps({'name':'f2-poweroff-node','address':'zproxy-f2-agent-poweroff'}).encode(), headers={'Content-Type':'application/json'})).read().decode())
print(json.dumps({'id': resp['node']['id'], 'token': resp['token']}))
PYEOF")"
PO_NODE_ID="$(printf '%s' "$PO_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
PO_NODE_TOKEN="$(printf '%s' "$PO_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
PO_CONFIRM_SEC=12
PO_POWEROFF_SLEEP=$((PO_CONFIRM_SEC + 2))
remote "rm -rf $WORK_DIR/po-cfg $WORK_DIR/po-data $WORK_DIR/po-bin && mkdir -p $WORK_DIR/po-cfg $WORK_DIR/po-data $WORK_DIR/po-bin && cp $WORK_DIR/dl/v1.1.0/zproxy-agent-linux-\$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') $WORK_DIR/po-bin/zproxy-agent && chmod 0755 $WORK_DIR/po-bin/zproxy-agent && cat > $WORK_DIR/po-cfg/config.yaml <<EOF
master_url: http://zproxy-f2-master:8080
token: $PO_NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
  output: stdout
  format: text
EOF
docker run -d --name $C_AGENT_POWEROFF --network $NET_NAME --network-alias zproxy-f2-agent-poweroff \
  -e ZPROXY_UPGRADE_CONFIRM_SEC=$PO_CONFIRM_SEC \
  -v $WORK_DIR/po-bin:/opt/po-bin:ro \
  -v $WORK_DIR/po-cfg:/etc/zproxy-agent \
  -v $WORK_DIR/po-data:/var/lib/zproxy-agent \
  -v $WORK_DIR/scripts/supervisor.py:/usr/local/sbin/supervisor.py:ro \
  $PY_IMAGE sh -c 'if [ ! -x /usr/local/bin/zproxy-agent ]; then cp /opt/po-bin/zproxy-agent /usr/local/bin/zproxy-agent && chmod 0755 /usr/local/bin/zproxy-agent; fi; exec python3 /usr/local/sbin/supervisor.py' >/dev/null"

remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(30):
    nd = json.loads(op.open(BASE+'/api/nodes/$PO_NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v1.1.0':
        break
    time.sleep(0.5)
else:
    raise SystemExit(f'poweroff-node did not come online at v1.1.0: {nd}')
op.open(urllib.request.Request(BASE+'/api/nodes/$PO_NODE_ID/upgrade', data=json.dumps({'version':'v1.2.0'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$PO_NODE_ID').read().decode())
    if nd.get('agent_version') == 'v1.2.0' and nd.get('upgrade_state') == 'installed':
        break
    time.sleep(0.25)
else:
    raise SystemExit(f'poweroff-node did not reach installed: {nd}')
PYEOF" || fail "Case 4g upgrade to installed failed"

# 模拟主机突然断电，且断电时长（${PO_POWEROFF_SLEEP}s）超过观察期（${PO_CONFIRM_SEC}s）
remote "docker kill -s KILL $C_AGENT_POWEROFF >/dev/null"
sleep "$PO_POWEROFF_SLEEP"
remote "docker start $C_AGENT_POWEROFF >/dev/null"

# 首次启动后立刻检查（连续存活远不足 ${PO_CONFIRM_SEC}s）：
# 用同一宿主机内核时钟从 /proc/<agent_pid>/stat 读取新进程精确启动时刻，确保与 $C_TESTER 的 time.time() 同源；
# state.json 必须保持 unconfirmed + boot_observed=true，主控不得已为 succeeded
PO_AGENT_START_TS="$(remote "docker exec $C_AGENT_POWEROFF python3 -c '
import json, os, time
for _ in range(30):
    try:
        st = json.load(open(\"/var/lib/zproxy-agent/upgrade/state.json\"))
        if st.get(\"boot_observed\"):
            break
    except Exception:
        pass
    time.sleep(0.1)
st = json.load(open(\"/var/lib/zproxy-agent/upgrade/state.json\"))
assert st.get(\"phase\") == \"unconfirmed\", f\"N09 VIOLATION: power-off boot prematurely set phase={st.get(\"phase\")}\"
assert st.get(\"boot_observed\") is True, f\"expected boot_observed=true, got {st}\"

btime = None
with open(\"/proc/stat\") as f:
    for line in f:
        if line.startswith(\"btime \"):
            btime = int(line.split()[1])
            break
assert btime is not None, \"failed to read btime from /proc/stat\"
clk_tck = os.sysconf(\"SC_CLK_TCK\")
agent_start = None
for entry in os.listdir(\"/proc\"):
    if not entry.isdigit() or entry == \"1\":
        continue
    try:
        argv0 = open(f\"/proc/{entry}/cmdline\", \"rb\").read().split(b\"\x00\")[0]
        if argv0.endswith(b\"zproxy-agent\") or argv0.endswith(b\"zproxy-agent.new\"):
            stat_tail = open(f\"/proc/{entry}/stat\").read().rsplit(\")\", 1)[1].split()
            start_ticks = int(stat_tail[19])
            agent_start = btime + start_ticks / float(clk_tck)
            break
    except Exception:
        pass
assert agent_start is not None, \"failed to locate running zproxy-agent pid for start time\"
print(f\"AGENT_START_TS={agent_start:.6f}\")
'" | tee /dev/stderr | awk -F= '/^AGENT_START_TS=/{print $2}')" || fail "Case 4g first-boot non-confirm check failed"
[[ -n "$PO_AGENT_START_TS" ]] || fail "Case 4g failed to capture same-clock AGENT_START_TS"
echo "  Case 4g first-boot check PASS: phase=unconfirmed, boot_observed=true, agent_start_ts=$PO_AGENT_START_TS"

# 连续存活满 ${PO_CONFIRM_SEC}s 观察期后才确认 succeeded（同源时钟严格校验 elapsed >= CONFIRM_SEC）
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
CONFIRM_SEC = float('$PO_CONFIRM_SEC')
AGENT_START_TS = float('$PO_AGENT_START_TS')
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
nd0 = json.loads(op.open(BASE+'/api/nodes/$PO_NODE_ID').read().decode())
assert nd0.get('upgrade_state') != 'succeeded', f'N09 VIOLATION: master already succeeded immediately after power-off boot: {nd0}'
last_state = nd0.get('upgrade_state')
print(f'  Case 4g state transition: t={time.time()-AGENT_START_TS:.2f}s state={last_state}')
for _ in range(60):
    nd = json.loads(op.open(BASE+'/api/nodes/$PO_NODE_ID').read().decode())
    st = nd.get('upgrade_state')
    elapsed = time.time() - AGENT_START_TS
    if st != last_state:
        print(f'  Case 4g state transition: t={elapsed:.2f}s state={last_state} -> {st}')
        last_state = st
    if nd.get('online') and nd.get('agent_version') == 'v1.2.0' and st == 'succeeded':
        assert elapsed >= CONFIRM_SEC, f'R5-20/N09 VIOLATION: confirmed before full window ({elapsed:.2f}s < {CONFIRM_SEC:.2f}s)'
        print(f'  Case 4g R5-20/N09 PASS: confirmed succeeded only after continuous uptime {elapsed:.2f}s >= {CONFIRM_SEC:.2f}s (same kernel clock)')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(f'Case 4g did not confirm after continuous uptime ({CONFIRM_SEC}s): {nd}')
PYEOF" || fail "Case 4g post-uptime confirmation check failed"
remote "docker rm -f $C_AGENT_POWEROFF >/dev/null 2>&1 || true"

echo "[7.99/8] Case 4h (N10/N26): Kill -9 mid-rollback -> restart recovers rollback journal idempotently and delivers ACKed outbox..."
remote "docker rm -f $C_AGENT_RBCRASH >/dev/null 2>&1 || true"
RB_NODE_JSON="$(remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
resp = json.loads(op.open(urllib.request.Request(BASE+'/api/nodes', data=json.dumps({'name':'f2-rbcrash-node','address':'zproxy-f2-agent-rbcrash'}).encode(), headers={'Content-Type':'application/json'})).read().decode())
print(json.dumps({'id': resp['node']['id'], 'token': resp['token']}))
PYEOF")"
RB_NODE_ID="$(printf '%s' "$RB_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
RB_NODE_TOKEN="$(printf '%s' "$RB_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
remote "rm -rf $WORK_DIR/rb-cfg $WORK_DIR/rb-data $WORK_DIR/rb-bin && mkdir -p $WORK_DIR/rb-cfg $WORK_DIR/rb-data $WORK_DIR/rb-bin && cp $WORK_DIR/dl/v1.1.0/zproxy-agent-linux-\$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') $WORK_DIR/rb-bin/zproxy-agent && chmod 0755 $WORK_DIR/rb-bin/zproxy-agent && cat > $WORK_DIR/rb-cfg/config.yaml <<EOF
master_url: http://zproxy-f2-master:8080
token: $RB_NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
  output: stdout
  format: text
EOF
docker run -d --name $C_AGENT_RBCRASH --network $NET_NAME --network-alias zproxy-f2-agent-rbcrash \
  -e ZPROXY_UPGRADE_CONFIRM_SEC=60 \
  -e ZPROXY_UPGRADE_TEST_PAUSE_AFTER_ROLLBACK_REPLACE_FILE=/var/lib/zproxy-agent/upgrade/pause-after-rollback \
  -v $WORK_DIR/rb-bin:/opt/rb-bin:ro \
  -v $WORK_DIR/rb-cfg:/etc/zproxy-agent \
  -v $WORK_DIR/rb-data:/var/lib/zproxy-agent \
  -v $WORK_DIR/scripts/supervisor.py:/usr/local/sbin/supervisor.py:ro \
  $PY_IMAGE sh -c 'cp /opt/rb-bin/zproxy-agent /usr/local/bin/zproxy-agent && chmod 0755 /usr/local/bin/zproxy-agent && exec python3 /usr/local/sbin/supervisor.py' >/dev/null"

remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(30):
    nd = json.loads(op.open(BASE+'/api/nodes/$RB_NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v1.1.0':
        break
    time.sleep(0.5)
else:
    raise SystemExit(f'rbcrash-node did not come online at v1.1.0: {nd}')
op.open(urllib.request.Request(BASE+'/api/nodes/$RB_NODE_ID/upgrade', data=json.dumps({'version':'v1.2.0'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$RB_NODE_ID').read().decode())
    if nd.get('agent_version') == 'v1.2.0' and nd.get('upgrade_state') == 'installed':
        break
    time.sleep(0.25)
else:
    raise SystemExit(f'rbcrash-node did not reach installed: {nd}')
PYEOF" || fail "Case 4h upgrade to installed failed"

# 1. 在观察期内 kill -9 v1.2.0 触发回滚；2. 等待回滚替换正式二进制后暂停标记出现，立刻再次 kill -9 回滚进程！
remote "docker exec $C_AGENT_RBCRASH python3 -c '
import json, os, signal, subprocess, time
my_pid = os.getpid()
for entry in os.listdir(\"/proc\"):
    if not entry.isdigit() or entry == \"1\" or int(entry) == my_pid:
        continue
    try:
        argv0 = open(f\"/proc/{entry}/cmdline\", \"rb\").read().split(b\"\x00\")[0]
        if argv0.endswith(b\"zproxy-agent\") or argv0.endswith(b\"zproxy-agent.new\"):
            os.kill(int(entry), signal.SIGKILL)
    except Exception:
        pass
marker = \"/var/lib/zproxy-agent/upgrade/pause-after-rollback\"
journal = \"/var/lib/zproxy-agent/upgrade/install-journal.json\"
state = \"/var/lib/zproxy-agent/upgrade/state.json\"
for _ in range(60):
    if os.path.exists(marker):
        break
    time.sleep(0.2)
assert os.path.exists(marker), \"pause-after-rollback marker did not appear\"
rb_pid = int(open(marker).read().strip())
j = json.load(open(journal))
assert j.get(\"op\") == \"rollback\", f\"expected rollback journal, got {j}\"
st = json.load(open(state))
assert st.get(\"phase\") == \"unconfirmed\", f\"expected state.json still unconfirmed mid-rollback, got {st}\"
v = subprocess.check_output([\"/usr/local/bin/zproxy-agent\", \"-version\"], text=True).strip()
assert v.startswith(\"v1.1.0\"), f\"expected v1.1.0 restored mid-rollback, got {v}\"
os.kill(rb_pid, signal.SIGKILL)
print(f\"  Case 4h injected second kill -9 mid-rollback (rb_pid={rb_pid}, disk={v})\")
'" || fail "Case 4h mid-rollback kill -9 injection failed"

# 验证重启后幂等恢复 rollback journal，v1.1.0 上线并上报 rolled_back，主控 ACK 后 outbox.json 清理、state.json 保持 rolled_back
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(40):
    nd = json.loads(op.open(BASE+'/api/nodes/$RB_NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v1.1.0' and nd.get('upgrade_state') == 'rolled_back':
        print('  Case 4h N10/N26 PASS: mid-rollback kill -9 recovered idempotently, v1.1.0 online & rolled_back reported')
        raise SystemExit(0)
    time.sleep(0.5)
raise SystemExit(f'Case 4h unexpected node state after mid-rollback kill -9: {nd}')
PYEOF" || { remote "docker logs --tail 50 $C_AGENT_RBCRASH 2>&1 || true" >&2; fail "Case 4h recovery check failed"; }

RB_ACK_KEY="$(remote "docker exec $C_AGENT_RBCRASH python3 -c '
import json, os, subprocess, time
assert not os.path.exists(\"/var/lib/zproxy-agent/upgrade/install-journal.json\"), \"rollback journal should be cleaned up\"
st = None
for _ in range(30):
    st = json.load(open(\"/var/lib/zproxy-agent/upgrade/state.json\"))
    if st.get(\"pending_delivery\") is None and st.get(\"acked_delivery_key\") and not os.path.exists(\"/var/lib/zproxy-agent/upgrade/outbox.json\"):
        break
    time.sleep(0.2)
assert st is not None, \"state.json missing\"
assert st.get(\"phase\") == \"rolled_back\", f\"N26: state.json must remain rolled_back (never mutated to confirmed), got {st}\"
assert st.get(\"pending_delivery\") is None, f\"R5-20: state.json.pending_delivery must be cleared after ACK, got {st.get(\"pending_delivery\")}\"
ack_key = (st.get(\"acked_delivery_key\") or \"\").strip()
upg_id = st.get(\"upgrade_id\")
assert isinstance(upg_id, int) and upg_id > 0, f\"R6-05: expected positive int upgrade_id in state.json, got {upg_id!r} ({st})\"
db_inst = (st.get(\"db_instance_id\") or \"\").strip()
task_uid = (st.get(\"task_uid\") or \"\").strip()
expected_ack_key = f\"{db_inst}:{task_uid}:{upg_id}:rolled_back\"
assert ack_key == expected_ack_key, f\"R6-05: acked_delivery_key mismatch: got {ack_key!r}, expected {expected_ack_key!r} (state={st})\"
assert not os.path.exists(\"/var/lib/zproxy-agent/upgrade/outbox.json\"), \"N26: outbox.json should be cleared after master ACK\"
v = subprocess.check_output([\"/usr/local/bin/zproxy-agent\", \"-version\"], text=True).strip()
assert v.startswith(\"v1.1.0\"), f\"expected v1.1.0 on disk, got {v}\"
print(f\"ACK_KEY={ack_key}\")
'" | tee /dev/stderr | awk -F= '/^ACK_KEY=/{print $2}')" || fail "Case 4h disk & ACK verification failed"
[[ -n "$RB_ACK_KEY" ]] || fail "Case 4h failed to capture acked_delivery_key"

# R5-20：重启容器触发重连，验证已 ACK 的终态不会重新进入 pending_delivery / outbox 重复投递
remote "docker restart $C_AGENT_RBCRASH >/dev/null"
remote "docker exec -i $C_TESTER python3 - <<'PYEOF'
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-f2-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(30):
    nd = json.loads(op.open(BASE+'/api/nodes/$RB_NODE_ID').read().decode())
    if nd.get('online') and nd.get('agent_version') == 'v1.1.0' and nd.get('upgrade_state') == 'rolled_back':
        break
    time.sleep(0.5)
else:
    raise SystemExit(f'Case 4h node did not reconnect cleanly after restart: {nd}')
time.sleep(1.5)
PYEOF" || fail "Case 4h post-reconnect online check failed"

remote "docker exec $C_AGENT_RBCRASH python3 -c '
import json, os
st = json.load(open(\"/var/lib/zproxy-agent/upgrade/state.json\"))
assert st.get(\"phase\") == \"rolled_back\", f\"R5-20: phase mutated after reconnect: {st}\"
assert st.get(\"pending_delivery\") is None, f\"R5-20: pending_delivery reappeared after reconnect: {st}\"
assert st.get(\"acked_delivery_key\") == \"$RB_ACK_KEY\", f\"R5-20: acked_delivery_key changed after reconnect: {st}\"
assert not os.path.exists(\"/var/lib/zproxy-agent/upgrade/outbox.json\"), \"R5-20: outbox.json reappeared after reconnect\"
print(\"  Case 4h R5-20 reconnect no-redelivery PASS: pending_delivery=None, acked_delivery_key=\", st.get(\"acked_delivery_key\"))
'" || fail "Case 4h post-reconnect no-redelivery check failed"
remote "docker rm -f $C_AGENT_RBCRASH >/dev/null 2>&1 || true"

echo "[8/8] Case 5: Normal SIGTERM (systemctl stop with KillMode=process) cleans up all snell-server subprocesses..."
remote "docker exec $C_AGENT python3 -c '
import os, signal, time
open(\"/run/zproxy-no-restart\", \"w\").write(\"1\")
my_pid = os.getpid()
agent_pids = []
for entry in os.listdir(\"/proc\"):
    if not entry.isdigit() or entry == \"1\" or int(entry) == my_pid:
        continue
    try:
        argv0 = open(f\"/proc/{entry}/cmdline\", \"rb\").read().split(b\"\x00\")[0]
        if argv0.endswith(b\"zproxy-agent\") or argv0.endswith(b\"zproxy-agent.new\"):
            agent_pids.append(int(entry))
    except Exception:
        pass
assert agent_pids, \"no zproxy-agent pid found\"
for p in agent_pids:
    os.kill(p, signal.SIGTERM)
# 等待 Agent 与 Snell 子进程全部退出
for _ in range(40):
    leftovers = []
    for entry in os.listdir(\"/proc\"):
        if not entry.isdigit() or entry == \"1\" or int(entry) == my_pid:
            continue
        try:
            cmd = open(f\"/proc/{entry}/cmdline\", \"rb\").read()
            if b\"snell-server\" in cmd or b\"zproxy-agent\" in cmd:
                leftovers.append((int(entry), cmd.decode(\"utf-8\", \"replace\")))
        except Exception:
            pass
    if not leftovers:
        print(\"CASE5 PASS: zero residual zproxy-agent or snell-server processes after SIGTERM!\")
        raise SystemExit(0)
    time.sleep(0.25)
print(\"LEFTOVERS:\", leftovers)
raise SystemExit(1)
'" || fail "Case 5 (SIGTERM snell cleanup) failed"

echo "ALL F2b E2E TESTS PASSED!"
