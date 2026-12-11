#!/usr/bin/env bash
# LOG1 完整日志与快速排障端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-log1-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 60 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 60 $DEV_AGENT 2>&1 || true" >&2
  exit 1
}

wait_master() {
  for i in $(seq 1 30); do
    if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then return 0; fi
    sleep 1
  done
  return 1
}

echo "[1/8] Cleaning env, building, starting master with watchdog stall injection & test hook..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data"
"$(dirname "$0")/build.sh" e2e-log1 >/dev/null

ZPROXY_INIT_ADMIN_PASSWORD="$ADMIN_PASS" \
ZPROXY_ENABLE_LOG1_TEST_HOOK=1 \
ZPROXY_WATCHDOG_CHECK_MS=200 \
ZPROXY_WATCHDOG_INJECT_STALL_MS=1200 \
  "$(dirname "$0")/up.sh" $DEV_MASTER
wait_master || fail "master did not become healthy"

LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed: HTTP $LOGIN_CODE"

echo "[2/8] Triggering 500 error & verifying request_id, master.log, and error_logs..."
RESP_500="$(remote "curl -sS -D $DEVDATA/resp500.hdr -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/system/test-500")"
HDR_REQ_ID="$(remote "grep -i '^X-Request-Id:' $DEVDATA/resp500.hdr | awk '{print \$2}' | tr -d '\r\n'")"
[ "${#HDR_REQ_ID}" -eq 12 ] || fail "expected 12-char X-Request-Id header, got '$HDR_REQ_ID'"

printf '%s' "$RESP_500" | python3 -c "
import json, sys
d = json.load(sys.stdin)
err = d.get('error', {})
assert err.get('code') == 'internal_error', d
assert err.get('request_id') == '$HDR_REQ_ID', d
" || fail "500 body mismatch: $RESP_500"

# 查询主控日志（按 request_id 过滤）
MLOG_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/system/logs?request_id=$HDR_REQ_ID\"")"
printf '%s' "$MLOG_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
items = d.get('items', [])
assert any(it.get('request_id') == '$HDR_REQ_ID' for it in items), d
" || fail "master.log did not contain request_id $HDR_REQ_ID: $MLOG_JSON"

# 查询问题库（按 request_id 过滤）
ERRLOG_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/system/error-logs?q=$HDR_REQ_ID\"")"
printf '%s' "$ERRLOG_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
items = d.get('items', [])
assert any(it.get('last_request_id') == '$HDR_REQ_ID' and it.get('source') == 'master' for it in items), d
" || fail "error_logs did not contain request_id $HDR_REQ_ID: $ERRLOG_JSON"

echo "[3/8] Verifying watchdog stall detection (stall-*.txt & error_logs & /api/system/tasks)..."
sleep 2
STALL_FILES="$(remote "ls -1 $DEVDATA/master/logs/stall-*.txt 2>/dev/null || true")"
[ -n "$STALL_FILES" ] || fail "no stall-*.txt generated in $DEVDATA/master/logs"

STALL_ERRS="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/system/error-logs?q=stalled\"")"
printf '%s' "$STALL_ERRS" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert any('stalled' in (it.get('message') or '') for it in d.get('items', [])), d
" || fail "stall error not found in error_logs: $STALL_ERRS"

TASKS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/system/tasks")"
printf '%s' "$TASKS_JSON" | python3 -c "
import json, sys
names = {t['name'] for t in json.load(sys.stdin).get('items', [])}
for req in ('plan_evaluate', 'node_quota', 'alert_check', 'cert_renew', 'auto_backup', 'daily_cleanup', 'update_check', 'ipgeo_update', 'ip_list_refresh', 'config_reconcile'):
    assert req in names, f'missing task {req} in {names}'
" || fail "tasks list incomplete: $TASKS_JSON"

echo "[4/8] Starting Agent with test error, verifying report persists after Agent goes offline..."
CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-log1-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

ZPROXY_INIT_ADMIN_PASSWORD="$ADMIN_PASS" \
ZPROXY_AGENT_TEST_ERROR="e2e-agent-injected-error-log1" \
  "$(dirname "$0")/up.sh" $DEV_AGENT

for i in $(seq 1 25); do
  AGENT_ERRS="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/system/error-logs?source=agent&q=e2e-agent-injected-error-log1\"")"
  if printf '%s' "$AGENT_ERRS" | python3 -c "import json,sys; sys.exit(0 if json.load(sys.stdin).get('items') else 1)"; then
    break
  fi
  [ "$i" -eq 25 ] && fail "agent error not reported to master: $AGENT_ERRS"
  sleep 1
done

# 停止 Agent（节点离线），确认面板仍能看到该错误
remote "docker rm -f $DEV_AGENT >/dev/null 2>&1 || true"
sleep 1
OFFLINE_ERRS="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/system/error-logs?source=agent&q=e2e-agent-injected-error-log1\"")"
printf '%s' "$OFFLINE_ERRS" | python3 -c "
import json, sys
items = json.load(sys.stdin).get('items', [])
assert len(items) >= 1 and items[0]['node_id'] == $NODE_ID, items
" || fail "agent error disappeared after agent offline: $OFFLINE_ERRS"

echo "[5/8] Recreating master container & verifying master.log persists..."
remote "docker rm -f $DEV_MASTER >/dev/null 2>&1 || true"
ZPROXY_INIT_ADMIN_PASSWORD="$ADMIN_PASS" \
  "$(dirname "$0")/up.sh" $DEV_MASTER
wait_master || fail "master did not recover after recreate"

# 重新登录后查旧的 HDR_REQ_ID 日志仍在 master.log 中
MLOG_AFTER="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/system/logs?request_id=$HDR_REQ_ID\"")"
printf '%s' "$MLOG_AFTER" | python3 -c "
import json, sys
items = json.load(sys.stdin).get('items', [])
assert any(it.get('request_id') == '$HDR_REQ_ID' for it in items), items
" || fail "master.log lost after container recreate: $MLOG_AFTER"

echo "[6/8] Verifying client-errors, debug log level toggle, and diagnostics.zip redaction..."
remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  -d '{\"level\":\"error\",\"component\":\"web.e2e\",\"message\":\"ui crash token=secret-ui-tok\",\"stack\":\"at App.tsx:1\"}' \
  $BASE_URL/api/client-errors >/dev/null"
WEB_ERRS="$(remote "curl -fsS -b $DEVDATA/cookies.txt \"$BASE_URL/api/system/error-logs?source=web\"")"
printf '%s' "$WEB_ERRS" | python3 -c "
import json, sys
items = json.load(sys.stdin).get('items', [])
assert any(it.get('component') == 'web.e2e' and 'secret-ui-tok' not in it.get('message','') for it in items), items
" || fail "web client error not recorded or leaked secret: $WEB_ERRS"

# 切换日志级别 debug -> info
LVL_DEBUG="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -d '{\"level\":\"debug\",\"duration_minutes\":30}' $BASE_URL/api/system/log-level")"
printf '%s' "$LVL_DEBUG" | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['level']=='debug' and d['expires_at']>0, d" || fail "set debug level failed: $LVL_DEBUG"
LVL_INFO="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -d '{\"level\":\"info\"}' $BASE_URL/api/system/log-level")"
printf '%s' "$LVL_INFO" | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['level']=='info', d" || fail "set info level failed: $LVL_INFO"

# 下载并校验 diagnostics.zip 不含敏感信息
remote "curl -fsS -b $DEVDATA/cookies.txt -o $DEVDATA/diag.zip $BASE_URL/api/system/diagnostics.zip"
remote "python3 - <<'PY'
import zipfile
with zipfile.ZipFile('$DEVDATA/diag.zip') as zf:
    names = set(zf.namelist())
    for req in ('runtime.json', 'goroutines.txt', 'tasks.json', 'error_logs.json', 'nodes.json', 'sqlite.json', 'settings.json', 'master.log'):
        assert req in names, f'missing {req} in {names}'
    for name in names:
        data = zf.read(name).decode('utf-8', errors='replace')
        for secret in ('$ADMIN_PASS', '$NODE_TOKEN', 'secret-ui-tok'):
            assert secret not in data, f'secret leaked in {name}: {secret}'
print('diagnostics.zip verified OK')
PY" || fail "diagnostics.zip verification failed"

echo "[7/8] Verifying compatibility: Old Agent (0.0.15) -> New Master..."
remote "python3 - <<'PY'
import base64, hashlib, json, os, socket, struct

host, port = '127.0.0.1', int('$MASTER_PORT')
key = base64.b64encode(os.urandom(16)).decode()
s = socket.create_connection((host, port), timeout=10)
req = (
    f'GET /api/agent/ws HTTP/1.1\r\nHost: {host}:{port}\r\n'
    f'Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n'
    f'Sec-WebSocket-Key: {key}\r\nAuthorization: Bearer $NODE_TOKEN\r\n\r\n'
)
s.sendall(req.encode())
resp = b''
while b'\r\n\r\n' not in resp:
    resp += s.recv(1024)
assert b'101' in resp.split(b'\r\n', 1)[0], resp

def ws_send(obj):
    data = json.dumps(obj).encode()
    mask = os.urandom(4)
    hdr = bytearray([0x81])
    n = len(data)
    if n < 126:
        hdr.append(0x80 | n)
    else:
        hdr.append(0x80 | 126)
        hdr += struct.pack('!H', n)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    s.sendall(bytes(hdr) + mask + masked)

def ws_recv():
    b1, b2 = s.recv(2)
    n = b2 & 0x7f
    if n == 126:
        n = struct.unpack('!H', s.recv(2))[0]
    elif n == 127:
        n = struct.unpack('!Q', s.recv(8))[0]
    buf = b''
    while len(buf) < n:
        buf += s.recv(n - len(buf))
    return json.loads(buf.decode())

ws_send({'type': 'hello', 'data': {'agent_version': '0.0.15', 'protocol_version': 1, 'capabilities': ['routing.v1']}})
env = ws_recv()
assert env['type'] == 'welcome', env
assert 'log.report.v1' in (env.get('data', {}).get('capabilities') or []), env
ws_send({'type': 'heartbeat', 'data': {'uptime_sec': 5}})
s.close()
print('old agent 0.0.15 -> new master OK')
PY" || fail "old agent 0.0.15 compatibility check failed"

echo "[8/8] Verifying compatibility: New Agent -> Old Master (0.0.18, no log.report.v1)..."
remote "python3 - <<'PY'
import base64, hashlib, json, socket, struct, subprocess, threading, time

# 启动一个极简 mock 旧主控（0.0.18，welcome 不带 capabilities），让真实新 Agent 连接并验证不会发送 log.report
received = []
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('0.0.0.0', 0))
mock_port = srv.getsockname()[1]
srv.listen(2)

def handle():
    srv.settimeout(15)
    conn, _ = srv.accept()
    req = b''
    while b'\r\n\r\n' not in req:
        req += conn.recv(1024)
    key = ''
    for line in req.decode().split('\r\n'):
        if line.lower().startswith('sec-websocket-key:'):
            key = line.split(':', 1)[1].strip()
    accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
    conn.sendall((
        'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
        f'Sec-WebSocket-Accept: {accept}\r\n\r\n'
    ).encode())

    def send_text(obj):
        data = json.dumps(obj).encode()
        hdr = bytearray([0x81])
        if len(data) < 126:
            hdr.append(len(data))
        else:
            hdr.append(126)
            hdr += struct.pack('!H', len(data))
        conn.sendall(bytes(hdr) + data)

    def recv_frame():
        h = conn.recv(2)
        if len(h) < 2:
            return None
        masked = (h[1] & 0x80) != 0
        n = h[1] & 0x7f
        if n == 126:
            n = struct.unpack('!H', conn.recv(2))[0]
        elif n == 127:
            n = struct.unpack('!Q', conn.recv(8))[0]
        mask = conn.recv(4) if masked else b''
        buf = b''
        while len(buf) < n:
            buf += conn.recv(n - len(buf))
        if masked:
            buf = bytes(b ^ mask[i % 4] for i, b in enumerate(buf))
        return json.loads(buf.decode())

    hello = recv_frame()
    received.append(hello['type'])
    # 旧主控 0.0.18 返回的 welcome 不包含 capabilities 字段
    send_text({'type': 'welcome', 'data': {'node_id': 1, 'node_name': 'compat-node', 'server_time': int(time.time()), 'heartbeat_interval_sec': 2, 'traffic_interval_sec': 30}})
    conn.settimeout(4)
    end = time.time() + 3.5
    while time.time() < end:
        try:
            msg = recv_frame()
            if msg:
                received.append(msg['type'])
        except socket.timeout:
            break
    conn.close()
    srv.close()

t = threading.Thread(target=handle, daemon=True)
t.start()

cfg_path = '$DEVDATA/agent/old_master_compat.yaml'
with open(cfg_path, 'w') as f:
    f.write(f'master_url: http://127.0.0.1:{mock_port}\ntoken: compat-tok\ndata_dir: $DEVDATA/agent-compat\nlog:\n  level: info\n')

p = subprocess.Popen(
    ['$ZPROXY_BIN_DIR/zproxy-agent-linux-amd64', '-c', cfg_path],
    env={'PATH': '/usr/bin:/bin', 'ZPROXY_AGENT_TEST_ERROR': 'should-not-send-to-old-master'},
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
t.join(timeout=12)
p.terminate()
try:
    p.wait(timeout=3)
except subprocess.TimeoutExpired:
    p.kill()

assert 'hello' in received and 'heartbeat' in received, f'unexpected messages: {received}'
assert 'log.report' not in received, f'new agent sent log.report to old master 0.0.18! {received}'
print('new agent -> old master 0.0.18 OK:', received)
PY" || fail "new agent -> old master 0.0.18 compatibility check failed"

"$(dirname "$0")/down.sh"
echo "PASS: e2e-log1"
