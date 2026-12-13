#!/usr/bin/env bash
# UPG-REAL：真实跨版本（agent-v0.0.15 -> 新版）在线升级端到端联调脚本（systemd 与 OpenRC 两种 init）。
# 容器与网络名一律使用 zproxy-ul-* 前缀，仅使用容器内网络不占宿主机端口，不干扰测试服务器上其他服务。
# 用法：scripts/dev/e2e-upg-legacy.sh [--mode all|systemd|openrc]
set -euo pipefail
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

MODE="all"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="${2:-all}"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

ADMIN_PASS="zproxy-ul-e2e-2026"
NET_NAME="zproxy-ul-net"
C_MASTER="zproxy-ul-master"
C_TARGET="zproxy-ul-target"
C_TESTER="zproxy-ul-tester"
WORK_DIR="$REMOTE_DIR/.devdata/ul"
LOCAL_OLD_SRC="$ROOT/.devdata/agent-v0.0.15"
PY_IMAGE="python:3.12-slim-bookworm"

cleanup_ul() {
  remote "docker ps -a --format '{{.Names}}' | grep '^zproxy-ul-' | xargs -r docker rm -f >/dev/null 2>&1 || true
    docker network rm $NET_NAME >/dev/null 2>&1 || true"
}
trap cleanup_ul EXIT

echo "[1/5] Exporting real agent-v0.0.15 source & syncing workspace..."
cleanup_ul
"$(dirname "$0")/sync.sh" >/dev/null

rm -rf "$LOCAL_OLD_SRC"
mkdir -p "$LOCAL_OLD_SRC"
git -C "$ROOT" archive agent-v0.0.15 | tar -xf - -C "$LOCAL_OLD_SRC"

remote "rm -rf $WORK_DIR && mkdir -p $WORK_DIR/bin $WORK_DIR/dl $WORK_DIR/master-data $WORK_DIR/scripts $WORK_DIR/nodes $WORK_DIR/src-0015"
COPYFILE_DISABLE=1 tar -cf - -C "$LOCAL_OLD_SRC" . | "${SSH[@]}" "tar -xf - -C $WORK_DIR/src-0015"

echo "[2/5] Building signed releases (master v1.0.0, agent v0.0.15 / v1.0.0 / v1.1.0 / v1.0.99-crash) on test server..."
remote "docker run --rm -v $REMOTE_DIR:/src -w /src \
  -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
  -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 $GO_IMAGE sh -ec '
  ARCH=\$(go env GOARCH)
  OUT=/src/.devdata/ul
  go build -trimpath -o \$OUT/bin/zproxy-release ./cmd/zproxy-release

  \$OUT/bin/zproxy-release keygen > \$OUT/keys.txt
  PUB=\$(grep \"^PUBLIC_KEY=\" \$OUT/keys.txt | cut -d= -f2-)
  PRIV=\$(grep \"^PRIVATE_KEY=\" \$OUT/keys.txt | cut -d= -f2-)
  export ZPROXY_RELEASE_KEY=\"\$PRIV\"

  go build -trimpath \
    -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=v1.0.0 -X zproxy/internal/release.PublicKeys=\$PUB\" \
    -o \$OUT/bin/zproxy-master ./cmd/master

  for ver in v1.0.0 v1.1.0 v1.0.99-crash; do
    mkdir -p \$OUT/dl/\$ver
    go build -trimpath \
      -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=\$ver -X zproxy/internal/release.PublicKeys=\$PUB\" \
      -o \$OUT/dl/\$ver/zproxy-agent-linux-\$ARCH ./cmd/agent
    \$OUT/bin/zproxy-release manifest -version \$ver -dir \$OUT/dl/\$ver -out \$OUT/dl/\$ver/manifest.json
    \$OUT/bin/zproxy-release sign -manifest \$OUT/dl/\$ver/manifest.json
  done

  (
    cd \$OUT/src-0015
    go build -trimpath \
      -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=v0.0.15 -X zproxy/internal/release.PublicKeys=\$PUB\" \
      -o \$OUT/bin/zproxy-agent-0.0.15 ./cmd/agent
  )
  chmod 0755 \$OUT/bin/zproxy-agent-0.0.15
  echo \"Built master(v1.0.0), real agent(v0.0.15), releases(v1.0.0, v1.1.0, v1.0.99-crash) for linux-\$ARCH\"
'"

echo "[3/5] Writing systemd & OpenRC supervisors and target HTTP server..."
remote "cat > $WORK_DIR/scripts/supervisor.py <<'PYEOF'
#!/usr/bin/env python3
import os, signal, socket, subprocess, sys, time

INIT_MODE = os.environ.get('UL_INIT_MODE', 'systemd')
CRASH_VERSION = os.environ.get('UL_CRASH_VERSION', '')
NOTIFY_SOCK = '/run/zproxy-notify.sock'
BIN = '/usr/local/bin/zproxy-agent'
CFG = '/etc/zproxy-agent/config.yaml'

env = os.environ.copy()
sock = None
if INIT_MODE == 'systemd':
    if os.path.exists(NOTIFY_SOCK):
        os.unlink(NOTIFY_SOCK)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.bind(NOTIFY_SOCK)
    sock.settimeout(0.2)
    env['NOTIFY_SOCKET'] = NOTIFY_SOCK
    env['ZPROXY_OPENRC'] = '0'
else:
    env.pop('NOTIFY_SOCKET', None)
    env['ZPROXY_OPENRC'] = '1'

def bin_version():
    try:
        return subprocess.check_output([BIN, '-version'], text=True, timeout=5).strip()
    except Exception as e:
        return f'err:{e}'

def start_agent():
    print(f'[supervisor:{INIT_MODE}] pre-start -check-rollback (bin={bin_version()})', flush=True)
    rc = subprocess.run([BIN, '-c', CFG, '-check-rollback'], env=env, check=False).returncode
    print(f'[supervisor:{INIT_MODE}] -check-rollback rc={rc} (bin_after={bin_version()})', flush=True)
    if rc != 0:
        time.sleep(2.0)
        return -1, bin_version(), time.time()
    ver = bin_version()
    p = subprocess.Popen([BIN, '-c', CFG], env=env)
    print(f'[supervisor:{INIT_MODE}] started pid={p.pid} ver={ver}', flush=True)
    return p.pid, ver, time.time()

def pid_alive(pid):
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True

main_pid, cur_ver, start_ts = start_agent()
killed_crash_pids = set()

while True:
    while True:
        try:
            wpid, status = os.waitpid(-1, os.WNOHANG)
            if wpid == 0:
                break
            print(f'[supervisor:{INIT_MODE}] reaped pid={wpid} status={status}', flush=True)
        except ChildProcessError:
            break

    if sock is not None:
        try:
            data = sock.recv(4096).decode('utf-8', 'replace').strip()
            if data:
                print(f'[supervisor:{INIT_MODE}] sd_notify: {data!r}', flush=True)
                for line in data.splitlines():
                    if line.startswith('MAINPID='):
                        new_pid = int(line.split('=', 1)[1].strip())
                        print(f'[supervisor:{INIT_MODE}] switched main_pid {main_pid} -> {new_pid}', flush=True)
                        main_pid = new_pid
                        cur_ver = bin_version()
                        start_ts = time.time()
        except socket.timeout:
            pass
    else:
        time.sleep(0.2)

    # 模拟 Case 3 新版本在启动后立即崩溃退出（在观察期内，触发真实 -check-rollback 回滚）
    if CRASH_VERSION and main_pid > 0 and main_pid not in killed_crash_pids:
        if time.time() - start_ts >= 1.5:
            cur_ver = bin_version()
            if cur_ver.startswith(CRASH_VERSION):
                print(f'[supervisor:{INIT_MODE}] simulating crash of {cur_ver} (pid={main_pid})', flush=True)
                killed_crash_pids.add(main_pid)
                try:
                    os.kill(main_pid, signal.SIGKILL)
                except Exception:
                    pass

    if not pid_alive(main_pid):
        delay = 1.0 if INIT_MODE == 'systemd' else 2.0
        print(f'[supervisor:{INIT_MODE}] main_pid={main_pid} exited, restarting in {delay}s...', flush=True)
        time.sleep(delay)
        main_pid, cur_ver, start_ts = start_agent()
PYEOF
chmod 0755 $WORK_DIR/scripts/supervisor.py"

remote "cat > $WORK_DIR/scripts/target.py <<'PYEOF'
#!/usr/bin/env python3
import http.server, socketserver

PAYLOAD = b'Z' * (256 * 1024)  # 256 KiB

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        if self.path == '/payload':
            self.send_response(200)
            self.send_header('Content-Length', str(len(PAYLOAD)))
            self.end_headers()
            self.wfile.write(PAYLOAD)
            return
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'OK')

class ReuseTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

ReuseTCPServer(('0.0.0.0', 8080), Handler).serve_forever()
PYEOF
chmod 0755 $WORK_DIR/scripts/target.py"

echo "[4/5] Starting zproxy-ul-net, master, target, and tester..."
remote "docker network create $NET_NAME >/dev/null
cat > $WORK_DIR/master-data/config.yaml <<'EOF'
listen: \":8080\"
data_dir: /var/lib/zproxy
log:
  level: info
EOF
docker run -d --name $C_MASTER --network $NET_NAME --network-alias zproxy-ul-master \
  -e ZPROXY_AGENT_DL_DIR=/var/lib/zproxy/dl/agent \
  -v $WORK_DIR/bin/zproxy-master:/usr/local/bin/zproxy-master:ro \
  -v $WORK_DIR/master-data:/var/lib/zproxy \
  -v $WORK_DIR/dl:/var/lib/zproxy/dl/agent \
  $PY_IMAGE /usr/local/bin/zproxy-master -c /var/lib/zproxy/config.yaml >/dev/null

docker run -d --name $C_TARGET --network $NET_NAME --network-alias zproxy-ul-target \
  -v $WORK_DIR/scripts/target.py:/target.py:ro \
  $PY_IMAGE python3 /target.py >/dev/null

docker run -d --name $C_TESTER --network $NET_NAME \
  $PY_IMAGE sleep 1800 >/dev/null"

remote "docker exec $C_TESTER python3 -c '
import time, urllib.request
for _ in range(30):
    try:
        with urllib.request.urlopen(\"http://zproxy-ul-master:8080/healthz\", timeout=2) as r:
            if r.status == 200:
                print(\"master healthy\")
                raise SystemExit(0)
    except Exception:
        time.sleep(0.5)
raise SystemExit(1)
'"
setup_admin_from_logs_via_exec "$C_MASTER" "$C_TESTER" "http://zproxy-ul-master:8080" "$ADMIN_PASS" || fail "setup admin failed"

remote "docker exec $C_MASTER python3 -c '
import sqlite3
conn = sqlite3.connect(\"/var/lib/zproxy/zproxy.db\")
conn.execute(\"INSERT OR REPLACE INTO settings(key, value) VALUES (\\\"block_private_ip\\\", \\\"false\\\")\")
conn.commit()
conn.close()
'"

# 通用助手函数：创建节点 + 启动 0.0.15 Agent 容器 + 校验磁盘状态
start_legacy_agent() {
  local mode="$1" label="$2" confirm_sec="$3" crash_ver="${4:-}"
  local cname="zproxy-ul-agent-${mode}-${label}"
  local ndir="$WORK_DIR/nodes/${mode}-${label}"

  local njson
  njson="$(remote "docker exec -i $C_TESTER python3 - <<PYEOF
import http.cookiejar, json, urllib.request
BASE = 'http://zproxy-ul-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
resp = json.loads(op.open(urllib.request.Request(BASE+'/api/nodes', data=json.dumps({'name':'ul-${mode}-${label}','address':'${cname}'}).encode(), headers={'Content-Type':'application/json'})).read().decode())
print(json.dumps({'id': resp['node']['id'], 'token': resp['token']}))
PYEOF")"
  local nid tok
  nid="$(printf '%s' "$njson" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
  tok="$(printf '%s' "$njson" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

  remote "rm -rf $ndir && mkdir -p $ndir/cfg $ndir/data && cat > $ndir/cfg/config.yaml <<EOF
master_url: http://zproxy-ul-master:8080
token: $tok
data_dir: /var/lib/zproxy-agent
log:
  level: info
  output: stdout
  format: text
EOF
docker rm -f $cname >/dev/null 2>&1 || true
docker run -d --name $cname --network $NET_NAME --network-alias $cname \
  -e UL_INIT_MODE=$mode \
  -e UL_CRASH_VERSION=$crash_ver \
  -e ZPROXY_UPGRADE_CONFIRM_SEC=$confirm_sec \
  -v $WORK_DIR/bin/zproxy-agent-0.0.15:/opt/init-agent:ro \
  -v $ndir/cfg:/etc/zproxy-agent \
  -v $ndir/data:/var/lib/zproxy-agent \
  -v $WORK_DIR/scripts/supervisor.py:/usr/local/sbin/supervisor.py:ro \
  $PY_IMAGE sh -c 'cp /opt/init-agent /usr/local/bin/zproxy-agent && chmod 0755 /usr/local/bin/zproxy-agent && exec python3 /usr/local/sbin/supervisor.py' >/dev/null"

  printf '%s' "$nid"
}

check_disk_clean() {
  local cname="$1" want_ver="$2" allow_no_state="${3:-0}"
  remote "docker exec -i $cname python3 - <<'PYEOF'
import json, os, subprocess, time
want_ver = '$want_ver'
allow_no_state = '$allow_no_state'
ver = subprocess.check_output(['/usr/local/bin/zproxy-agent', '-version'], text=True).strip()
assert ver.startswith(want_ver), f'binary -version={ver!r}, want prefix {want_ver}'
state_p = '/var/lib/zproxy-agent/upgrade/state.json'
outbox_p = '/var/lib/zproxy-agent/upgrade/outbox.json'
for _ in range(30):
    ob_exists = os.path.exists(outbox_p)
    st = None
    if os.path.exists(state_p):
        try:
            st = json.load(open(state_p))
        except Exception:
            st = {}
    pend = st.get('pending_delivery') if isinstance(st, dict) else None
    if not ob_exists and pend is None:
        break
    time.sleep(0.3)
assert not os.path.exists(outbox_p), f'outbox.json still exists: {open(outbox_p).read()}'
if os.path.exists(state_p):
    st = json.load(open(state_p))
    assert st.get('pending_delivery') is None, f'state.json.pending_delivery still set: {st}'
    phase = st.get('phase')
    ack_key = st.get('acked_delivery_key')
    print(f'  disk OK: -version={ver}, state.phase={phase}, acked_key={ack_key!r}, outbox=absent')
else:
    assert allow_no_state == '1', 'state.json missing unexpectedly'
    print(f'  disk OK: -version={ver}, state.json=absent, outbox=absent')
PYEOF"
}

FAIL_COUNT=0
RESULTS=""
record_result() {
  local mode="$1" cid="$2" status="$3" detail="$4"
  RESULTS+="${mode}|${cid}|${status}|${detail}"$'\n'
  if [[ "$status" != "PASS" ]]; then
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

run_suite_for_mode() {
  local mode="$1"
  echo ""
  echo "============================================================"
  echo "  Running UPG-REAL suite for init mode: $mode"
  echo "============================================================"

  # -------------------- Case 1 & Case 5 --------------------
  echo "[$mode][Case 1] 0.0.15 -> v1.0.0 upgrade + real SOCKS5 traffic accounting..."
  local nid1 cname1
  nid1="$(start_legacy_agent "$mode" "c1" 8 "")"
  cname1="zproxy-ul-agent-${mode}-c1"

  if remote "docker exec -i $C_TESTER python3 - <<PYEOF
import http.cookiejar, json, socket, struct, time, urllib.request
BASE = 'http://zproxy-ul-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def req(m, p, d=None):
    b = json.dumps(d).encode() if d is not None else None
    r = urllib.request.Request(BASE+p, data=b, method=m, headers={'Content-Type':'application/json'})
    with op.open(r, timeout=15) as resp:
        return json.loads(resp.read().decode())

req('POST', '/api/auth/login', {'username':'admin','password':'$ADMIN_PASS'})
u = req('POST', '/api/users', {'name':'ul-${mode}-user1'})
uid = u['id']
socks_user = u['socks_user']
socks_pass = u['socks_pass']
req('POST', '/api/nodes/$nid1/inbounds', {
    'tag': 'socks5-ul-$mode',
    'protocol': 'socks5',
    'listen': '0.0.0.0',
    'port': 18108,
    'settings': {'udp': False},
    'user_ids': [uid],
})

for _ in range(40):
    nd = req('GET', '/api/nodes/$nid1')
    if nd.get('online') and nd.get('agent_version') == 'v0.0.15':
        break
    time.sleep(0.5)
else:
    raise SystemExit(f'node did not come online at v0.0.15: {nd}')

disp = req('POST', '/api/nodes/$nid1/upgrade', {'version': 'v1.0.0'})
upg_id = disp['id']
print(f'  dispatched upgrade id={upg_id} state={disp.get(\"state\")} msg={disp.get(\"message\")!r}')

final = None
for _ in range(90):
    uinfo = req('GET', '/api/nodes/$nid1/upgrade')['upgrade']
    nd = req('GET', '/api/nodes/$nid1')
    if uinfo and uinfo['id'] == upg_id and uinfo['state'] == 'succeeded' and nd.get('online') and nd.get('agent_version') == 'v1.0.0':
        final = uinfo
        break
    if uinfo and uinfo['id'] == upg_id and uinfo['state'] in ('failed', 'rolled_back'):
        raise SystemExit(f'upgrade failed unexpectedly: {uinfo} node={nd}')
    time.sleep(0.5)
else:
    raise SystemExit(f'upgrade timed out: uinfo={uinfo} node={nd}')
assert final.get('message'), f'empty message: {final}'
print(f'  Case 1 upgrade succeeded: id={final[\"id\"]} state={final[\"state\"]} msg={final[\"message\"]!r}')

# 发送真实 SOCKS5 流量（请求 target /payload 256 KiB）
def socks5_fetch(host, port, user, pwd, target_host, target_port, path):
    s = socket.create_connection((host, port), timeout=10)
    s.sendall(b'\x05\x01\x02')
    assert s.recv(2) == b'\x05\x02', 'socks5 auth method rejected'
    ub, pb = user.encode(), pwd.encode()
    s.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
    assert s.recv(2) == b'\x01\x00', 'socks5 auth failed'
    tb = target_host.encode()
    s.sendall(b'\x05\x01\x00\x03' + bytes([len(tb)]) + tb + struct.pack('!H', target_port))
    hdr = s.recv(4)
    assert hdr[:2] == b'\x05\x00', f'socks5 connect failed: {hdr!r}'
    if hdr[3] == 1: s.recv(6)
    elif hdr[3] == 3: s.recv(s.recv(1)[0] + 2)
    elif hdr[3] == 4: s.recv(18)
    s.sendall(f'GET {path} HTTP/1.1\r\nHost: {target_host}\r\nConnection: close\r\n\r\n'.encode())
    total = 0
    while True:
        chunk = s.recv(16384)
        if not chunk:
            break
        total += len(chunk)
    s.close()
    return total

time.sleep(1.0)
got_bytes = socks5_fetch('$cname1', 18108, socks_user, socks_pass, 'zproxy-ul-target', 8080, '/payload')
assert got_bytes >= 256*1024, f'proxy fetch too small: {got_bytes}'
print(f'  SOCKS5 fetched {got_bytes} bytes through upgraded v1.0.0 agent')

# 等待主控记录用户流量增长（默认 30s 周期，最多等 45s）
for _ in range(45):
    u2 = req('GET', f'/api/users/{uid}')
    used = int(u2.get('today_up', 0)) + int(u2.get('today_down', 0))
    if used >= 200*1024:
        print(f'  traffic accounting OK: user {uid} today_up={u2.get(\"today_up\")} today_down={u2.get(\"today_down\")} (total={used} bytes)')
        raise SystemExit(0)
    time.sleep(1.0)
raise SystemExit(f'user traffic did not grow after upgrade: {u2}')
PYEOF" && check_disk_clean "$cname1" "v1.0.0" 0; then
    record_result "$mode" "Case1(0.0.15->v1.0.0+traffic)" "PASS" "succeeded, v1.0.0 online, traffic accounted"
  else
    remote "docker logs --tail 50 $cname1 2>&1 || true"
    record_result "$mode" "Case1(0.0.15->v1.0.0+traffic)" "FAIL" "see logs above"
  fi

  # Case 5：复用 c1（已为 v1.0.0）做新 Agent -> 更新的新 Agent（v1.1.0 强绑定路径）
  echo "[$mode][Case 5] New Agent v1.0.0 -> v1.1.0 (strong-binding upgrade)..."
  if remote "docker exec -i $C_TESTER python3 - <<PYEOF
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-ul-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def req(m, p, d=None):
    b = json.dumps(d).encode() if d is not None else None
    r = urllib.request.Request(BASE+p, data=b, method=m, headers={'Content-Type':'application/json'})
    with op.open(r, timeout=15) as resp:
        return json.loads(resp.read().decode())

req('POST', '/api/auth/login', {'username':'admin','password':'$ADMIN_PASS'})
disp = req('POST', '/api/nodes/$nid1/upgrade', {'version': 'v1.1.0'})
upg_id = disp['id']
assert disp.get('task_uid'), f'expected strong-binding task_uid on v1.0.0->v1.1.0, got {disp}'
print(f'  dispatched strong-binding upgrade id={upg_id} task_uid={disp.get(\"task_uid\")}')
for _ in range(90):
    uinfo = req('GET', '/api/nodes/$nid1/upgrade')['upgrade']
    nd = req('GET', '/api/nodes/$nid1')
    if uinfo and uinfo['id'] == upg_id and uinfo['state'] == 'succeeded' and nd.get('online') and nd.get('agent_version') == 'v1.1.0':
        assert uinfo.get('message'), f'empty message: {uinfo}'
        print(f'  Case 5 PASS: id={upg_id} state=succeeded msg={uinfo[\"message\"]!r}')
        raise SystemExit(0)
    if uinfo and uinfo['id'] == upg_id and uinfo['state'] in ('failed', 'rolled_back'):
        raise SystemExit(f'Case 5 failed: {uinfo} node={nd}')
    time.sleep(0.5)
raise SystemExit(f'Case 5 timed out: uinfo={uinfo} node={nd}')
PYEOF" && check_disk_clean "$cname1" "v1.1.0" 0; then
    record_result "$mode" "Case5(v1.0.0->v1.1.0_bind)" "PASS" "strong-binding succeeded, v1.1.0 online"
  else
    remote "docker logs --tail 50 $cname1 2>&1 || true"
    record_result "$mode" "Case5(v1.0.0->v1.1.0_bind)" "FAIL" "see logs above"
  fi
  remote "docker rm -f $cname1 >/dev/null 2>&1 || true"

  # -------------------- Case 2：下载/切换期间断网 25s 重连 --------------------
  echo "[$mode][Case 2] Disconnect 25s during download/switchover -> reconnect -> succeeded..."
  local nid2 cname2
  nid2="$(start_legacy_agent "$mode" "c2" 8 "")"
  cname2="zproxy-ul-agent-${mode}-c2"

  if remote "docker exec -i $C_TESTER python3 - <<PYEOF
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-ul-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def req(m, p, d=None):
    b = json.dumps(d).encode() if d is not None else None
    r = urllib.request.Request(BASE+p, data=b, method=m, headers={'Content-Type':'application/json'})
    with op.open(r, timeout=15) as resp:
        return json.loads(resp.read().decode())
req('POST', '/api/auth/login', {'username':'admin','password':'$ADMIN_PASS'})
for _ in range(40):
    nd = req('GET', '/api/nodes/$nid2')
    if nd.get('online') and nd.get('agent_version') == 'v0.0.15':
        break
    time.sleep(0.5)
else:
    raise SystemExit(f'c2 did not come online: {nd}')
disp = req('POST', '/api/nodes/$nid2/upgrade', {'version': 'v1.0.0'})
print(f'UPG_ID={disp[\"id\"]}')
PYEOF" && \
     sleep 0.5 && \
     remote "docker network disconnect $NET_NAME $cname2" && \
     echo "  disconnected $cname2 for 25s..." && \
     sleep 25 && \
     remote "docker exec -i $C_TESTER python3 - <<PYEOF
import http.cookiejar, json, urllib.request
BASE = 'http://zproxy-ul-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
uinfo = json.loads(op.open(BASE+'/api/nodes/$nid2/upgrade').read().decode())['upgrade']
assert uinfo['state'] not in ('failed', 'rolled_back'), f'falsely marked failed during 25s disconnect: {uinfo}'
print(f'  during disconnect state={uinfo[\"state\"]} (not falsely failed)')
PYEOF" && \
     remote "docker network connect --alias $cname2 $NET_NAME $cname2" && \
     echo "  reconnected $cname2, waiting for succeeded..." && \
     remote "docker exec -i $C_TESTER python3 - <<PYEOF
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-ul-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(urllib.request.Request(BASE+'/api/auth/login', data=json.dumps({'username':'admin','password':'$ADMIN_PASS'}).encode(), headers={'Content-Type':'application/json'}))
for _ in range(90):
    uinfo = json.loads(op.open(BASE+'/api/nodes/$nid2/upgrade').read().decode())['upgrade']
    nd = json.loads(op.open(BASE+'/api/nodes/$nid2').read().decode())
    if uinfo['state'] == 'succeeded' and nd.get('online') and nd.get('agent_version') == 'v1.0.0':
        assert uinfo.get('message'), f'empty message: {uinfo}'
        print(f'  Case 2 PASS: state=succeeded msg={uinfo[\"message\"]!r}')
        raise SystemExit(0)
    if uinfo['state'] in ('failed', 'rolled_back'):
        raise SystemExit(f'Case 2 failed after reconnect: {uinfo} node={nd}')
    time.sleep(0.5)
raise SystemExit(f'Case 2 timed out: uinfo={uinfo} node={nd}')
PYEOF" && check_disk_clean "$cname2" "v1.0.0" 0; then
    record_result "$mode" "Case2(disconnect_25s)" "PASS" "not falsely failed, succeeded after reconnect"
  else
    remote "docker network connect --alias $cname2 $NET_NAME $cname2 >/dev/null 2>&1 || true"
    remote "docker logs --tail 60 $cname2 2>&1 || true"
    record_result "$mode" "Case2(disconnect_25s)" "FAIL" "see logs above"
  fi
  remote "docker rm -f $cname2 >/dev/null 2>&1 || true"

  # -------------------- Case 3：新版本启动崩溃触发回滚 -> 回到 0.0.15 -> 重试 v1.0.0 成功 --------------------
  echo "[$mode][Case 3] New version v1.0.99-crash startup crash -> rollback to v0.0.15 -> retry v1.0.0..."
  local nid3 cname3
  nid3="$(start_legacy_agent "$mode" "c3" 10 "v1.0.99-crash")"
  cname3="zproxy-ul-agent-${mode}-c3"

  if remote "docker exec -i $C_TESTER python3 - <<PYEOF
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-ul-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def req(m, p, d=None):
    b = json.dumps(d).encode() if d is not None else None
    r = urllib.request.Request(BASE+p, data=b, method=m, headers={'Content-Type':'application/json'})
    with op.open(r, timeout=15) as resp:
        return json.loads(resp.read().decode())
req('POST', '/api/auth/login', {'username':'admin','password':'$ADMIN_PASS'})
for _ in range(40):
    nd = req('GET', '/api/nodes/$nid3')
    if nd.get('online') and nd.get('agent_version') == 'v0.0.15':
        break
    time.sleep(0.5)
else:
    raise SystemExit(f'c3 did not come online: {nd}')

disp1 = req('POST', '/api/nodes/$nid3/upgrade', {'version': 'v1.0.99-crash'})
upg1 = disp1['id']
print(f'  dispatched crashing upgrade id={upg1}')
for _ in range(80):
    uinfo = req('GET', '/api/nodes/$nid3/upgrade')['upgrade']
    nd = req('GET', '/api/nodes/$nid3')
    if uinfo and uinfo['id'] == upg1 and uinfo['state'] in ('rolled_back', 'failed') and nd.get('online') and nd.get('agent_version') == 'v0.0.15':
        assert uinfo.get('message'), f'empty message: {uinfo}'
        print(f'  rolled back/failed: id={upg1} state={uinfo[\"state\"]} msg={uinfo[\"message\"]!r} ver={nd[\"agent_version\"]}')
        break
    time.sleep(0.5)
else:
    raise SystemExit(f'Case 3 rollback did not converge to rolled_back/failed+v0.0.15: uinfo={uinfo} node={nd}')

# 校验槽位已释放，立刻派发 v1.0.0 并成功
disp2 = req('POST', '/api/nodes/$nid3/upgrade', {'version': 'v1.0.0'})
upg2 = disp2['id']
print(f'  retry dispatched id={upg2}')
for _ in range(90):
    uinfo2 = req('GET', '/api/nodes/$nid3/upgrade')['upgrade']
    nd2 = req('GET', '/api/nodes/$nid3')
    if uinfo2 and uinfo2['id'] == upg2 and uinfo2['state'] == 'succeeded' and nd2.get('online') and nd2.get('agent_version') == 'v1.0.0':
        assert uinfo2.get('message'), f'empty message: {uinfo2}'
        print(f'  Case 3 retry PASS: id={upg2} state=succeeded msg={uinfo2[\"message\"]!r}')
        raise SystemExit(0)
    if uinfo2 and uinfo2['id'] == upg2 and uinfo2['state'] in ('failed', 'rolled_back'):
        raise SystemExit(f'Case 3 retry failed: {uinfo2} node={nd2}')
    time.sleep(0.5)
raise SystemExit(f'Case 3 retry timed out: uinfo2={uinfo2} node={nd2}')
PYEOF" && check_disk_clean "$cname3" "v1.0.0" 0; then
    record_result "$mode" "Case3(crash_rollback+retry)" "PASS" "rolled_back to v0.0.15, slot released, retry succeeded"
  else
    remote "docker logs --tail 70 $cname3 2>&1 || true"
    record_result "$mode" "Case3(crash_rollback+retry)" "FAIL" "see logs above"
  fi
  remote "docker rm -f $cname3 >/dev/null 2>&1 || true"

  # -------------------- Case 4：手动标记失败并释放 -> 迟到结果被 ACK 不无限重发 -> 再次派发成功 --------------------
  echo "[$mode][Case 4] Manual cancel during observation -> late result ACKed -> retry v1.1.0 succeeds..."
  local nid4 cname4
  nid4="$(start_legacy_agent "$mode" "c4" 18 "")"
  cname4="zproxy-ul-agent-${mode}-c4"

  if remote "docker exec -i $C_TESTER python3 - <<PYEOF
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-ul-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def req(m, p, d=None):
    b = json.dumps(d).encode() if d is not None else None
    r = urllib.request.Request(BASE+p, data=b, method=m, headers={'Content-Type':'application/json'})
    with op.open(r, timeout=15) as resp:
        return json.loads(resp.read().decode())
req('POST', '/api/auth/login', {'username':'admin','password':'$ADMIN_PASS'})
for _ in range(40):
    nd = req('GET', '/api/nodes/$nid4')
    if nd.get('online') and nd.get('agent_version') == 'v0.0.15':
        break
    time.sleep(0.5)
else:
    raise SystemExit(f'c4 did not come online: {nd}')

disp1 = req('POST', '/api/nodes/$nid4/upgrade', {'version': 'v1.0.0'})
upg1 = disp1['id']
# 等待进入 installed（新 v1.0.0 已上线但仍在 18s 观察期内）
for _ in range(60):
    uinfo = req('GET', '/api/nodes/$nid4/upgrade')['upgrade']
    nd = req('GET', '/api/nodes/$nid4')
    if uinfo and uinfo['id'] == upg1 and uinfo['state'] == 'installed' and nd.get('agent_version') == 'v1.0.0':
        break
    time.sleep(0.5)
else:
    raise SystemExit(f'c4 did not reach installed: uinfo={uinfo} node={nd}')

# 手动标记失败并释放槽
cresp = req('POST', f'/api/upgrades/{upg1}/cancel', {'reason': 'manual cancel in UPG-REAL Case 4'})
print(f'  canceled upgrade id={upg1}: {cresp}')
uinfo_after = req('GET', '/api/nodes/$nid4/upgrade')['upgrade']
assert uinfo_after['state'] == 'failed', f'expected failed after cancel, got {uinfo_after}'

# 等待超过 18s 观察期，让迟到的 confirmed 结果上报给主控并获得 ACK
time.sleep(20.0)
uinfo_late = req('GET', '/api/nodes/$nid4/upgrade')['upgrade']
assert uinfo_late['id'] == upg1 and uinfo_late['state'] == 'failed', f'late result overwrote canceled task: {uinfo_late}'
print(f'  after late result: id={upg1} still failed msg={uinfo_late.get(\"message\")!r}')
PYEOF" && check_disk_clean "$cname4" "v1.0.0" 0 && \
     remote "docker exec -i $C_TESTER python3 - <<PYEOF
import http.cookiejar, json, time, urllib.request
BASE = 'http://zproxy-ul-master:8080'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def req(m, p, d=None):
    b = json.dumps(d).encode() if d is not None else None
    r = urllib.request.Request(BASE+p, data=b, method=m, headers={'Content-Type':'application/json'})
    with op.open(r, timeout=15) as resp:
        return json.loads(resp.read().decode())
req('POST', '/api/auth/login', {'username':'admin','password':'$ADMIN_PASS'})
disp2 = req('POST', '/api/nodes/$nid4/upgrade', {'version': 'v1.1.0'})
upg2 = disp2['id']
for _ in range(90):
    uinfo2 = req('GET', '/api/nodes/$nid4/upgrade')['upgrade']
    nd2 = req('GET', '/api/nodes/$nid4')
    if uinfo2 and uinfo2['id'] == upg2 and uinfo2['state'] == 'succeeded' and nd2.get('online') and nd2.get('agent_version') == 'v1.1.0':
        assert uinfo2.get('message'), f'empty message: {uinfo2}'
        print(f'  Case 4 retry PASS: id={upg2} state=succeeded msg={uinfo2[\"message\"]!r}')
        raise SystemExit(0)
    if uinfo2 and uinfo2['id'] == upg2 and uinfo2['state'] in ('failed', 'rolled_back'):
        raise SystemExit(f'Case 4 retry failed: {uinfo2} node={nd2}')
    time.sleep(0.5)
raise SystemExit(f'Case 4 retry timed out: uinfo2={uinfo2} node={nd2}')
PYEOF" && check_disk_clean "$cname4" "v1.1.0" 0; then
    record_result "$mode" "Case4(cancel+late_ack+retry)" "PASS" "canceled failed kept, late ACKed, retry v1.1.0 succeeded"
  else
    remote "docker logs --tail 70 $cname4 2>&1 || true"
    record_result "$mode" "Case4(cancel+late_ack+retry)" "FAIL" "see logs above"
  fi
  remote "docker rm -f $cname4 >/dev/null 2>&1 || true"
}

echo "[5/5] Executing test suites (mode=$MODE)..."
if [[ "$MODE" == "all" || "$MODE" == "systemd" ]]; then
  run_suite_for_mode "systemd"
fi
if [[ "$MODE" == "all" || "$MODE" == "openrc" ]]; then
  run_suite_for_mode "openrc"
fi

echo ""
echo "==================== UPG-REAL SUMMARY ===================="
printf "%-10s %-30s %-8s %s\n" "INIT" "CASE" "STATUS" "DETAIL"
while IFS='|' read -r m c s d; do
  [[ -z "$m" ]] && continue
  printf "%-10s %-30s %-8s %s\n" "$m" "$c" "$s" "$d"
done <<<"$RESULTS"
echo "=========================================================="

if [[ "$FAIL_COUNT" -ne 0 ]]; then
  echo "--- master logs (tail 80) ---" >&2
  remote "docker logs --tail 80 $C_MASTER 2>&1 || true" >&2
  exit 1
fi
echo "ALL UPG-REAL CASES PASSED!"
