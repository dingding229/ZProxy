#!/usr/bin/env bash
# PK3 Agent 按「用户 × 入站」限速、并发上限、移除即断开、1 秒峰值采样 端到端验收脚本。
# 覆盖 5 种协议：ss2022、vless-reality、anytls、hysteria2、snell。
# 支持多槽位并发（ZPROXY_SLOT_AWARE=1），使用独立全新数据目录与轻量模拟主控（不依赖 PK1 主控接口）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

PK3_NET="zproxy-pk3-net${SLOT_SUFFIX}"
PK3_MASTER="zproxy-pk3-master${SLOT_SUFFIX}"
PK3_AGENT="zproxy-pk3-agent${SLOT_SUFFIX}"
PK3_MIHOMO="zproxy-pk3-mihomo${SLOT_SUFFIX}"
PK3_DATA="$DEVDATA/pk3"
PK3_API_PORT=$((MASTER_PORT + 50))
PK3_SOCKS_SS2022=$((MASTER_PORT + 60))
PK3_SOCKS_VLESS=$((MASTER_PORT + 61))
PK3_SOCKS_ANYTLS=$((MASTER_PORT + 62))
PK3_SOCKS_HY2=$((MASTER_PORT + 63))
PK3_SOCKS_SNELL=$((MASTER_PORT + 64))

MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
XRAY_IMAGE="ghcr.io/xtls/xray-core:26.11.9"

cleanup_pk3() {
  remote "docker rm -f $PK3_MIHOMO $PK3_AGENT $PK3_MASTER >/dev/null 2>&1 || true"
  remote "docker network rm $PK3_NET >/dev/null 2>&1 || true"
}
trap cleanup_pk3 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- mockmaster logs ---" >&2
  remote "docker logs --tail 40 $PK3_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 60 $PK3_AGENT 2>&1 || true" >&2
  echo "--- mihomo logs ---" >&2
  remote "docker logs --tail 40 $PK3_MIHOMO 2>&1 || true" >&2
  exit 1
}

echo "==> [PK3 slot=$ZPROXY_SLOT] 1. 同步代码并在容器内编译 zproxy-agent 与 pk3-mockmaster"
"$ROOT/scripts/dev/sync.sh" >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") .devdata $PK3_DATA/bin $PK3_DATA/agent-data && rm -rf $PK3_DATA/agent-data/* && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") bash scripts/fetch-snell.sh internal/agent/snell/bundled/bin"
remote "docker run --rm -v $REMOTE_DIR:/src -v zproxy-go-cache:/go/pkg/mod -v zproxy-go-build:/root/.cache/go-build -w /src \
  -e CGO_ENABLED=0 -e GOOS=linux -e GOARCH=amd64 $GO_IMAGE \
  sh -c 'go build -tags snell_bundled -o $PK3_DATA/bin/zproxy-agent ./cmd/agent && go build -o $PK3_DATA/bin/pk3-mockmaster ./scripts/dev/pk3-mockmaster'"

echo "==> [PK3] 2. 生成测试证书与 REALITY 密钥对"
KEYS_OUT="$(remote "docker run --rm $XRAY_IMAGE x25519")"
REALITY_PRIV="$(printf '%s\n' "$KEYS_OUT" | awk -F': ' '/Private/ {print $2}' | tr -d '\r\n ')"
REALITY_PUB="$(printf '%s\n' "$KEYS_OUT" | awk -F': ' '/Public|Password/ {print $2}' | head -n1 | tr -d '\r\n ')"
[[ -n "$REALITY_PRIV" && -n "$REALITY_PUB" ]] || fail "parse x25519 keys failed: $KEYS_OUT"

remote "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout $PK3_DATA/key.pem -out $PK3_DATA/cert.pem -days 7 -nodes \
  -subj '/CN=pk3.test' -addext 'subjectAltName=DNS:pk3.test,IP:127.0.0.1' >/dev/null 2>&1"

SS_SRV_KEY="$(remote "openssl rand -base64 16")"
SS_USR_KEY="$(remote "openssl rand -base64 16")"
VLESS_UUID="11111111-2222-4333-8444-555555555555"
ANYTLS_PASS="pk3-anytls-pass-2026"
HY2_PASS="pk3-hy2-pass-2026"
SNELL_PSK="pk3-snell-psk-0123456789abcdef"
SHORT_ID="0123456789abcdef"

echo "==> [PK3] 3. 启动隔离网络、模拟主控、真实 Agent（含 NET_ADMIN）与 Mihomo 客户端"
cleanup_pk3
remote "docker network create $PK3_NET >/dev/null"

remote "docker run -d --name $PK3_MASTER --network $PK3_NET --network-alias pk3-master \
  -p 127.0.0.1:${PK3_API_PORT}:8080 \
  -v $REMOTE_DIR/$PK3_DATA/bin/pk3-mockmaster:/usr/local/bin/pk3-mockmaster:ro \
  --entrypoint /usr/local/bin/pk3-mockmaster \
  zproxy-dev-agent:local -api :8080 -payload :8081 >/dev/null"

remote "cat > $PK3_DATA/agent.yaml <<EOF
master_url: http://pk3-master:8080
token: pk3-test-token
data_dir: /data
log:
  level: debug
EOF"

remote "docker run -d --name $PK3_AGENT --network $PK3_NET --network-alias pk3-agent \
  --cap-add=NET_ADMIN \
  -v $REMOTE_DIR/$PK3_DATA/bin/zproxy-agent:/usr/local/bin/zproxy-agent:ro \
  -v $REMOTE_DIR/$PK3_DATA/agent.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v $REMOTE_DIR/$PK3_DATA/agent-data:/data \
  --entrypoint /usr/local/bin/zproxy-agent \
  zproxy-dev-agent:local -c /etc/zproxy-agent/config.yaml >/dev/null"

# 等待 Agent 连上模拟主控
for i in $(seq 1 30); do
  if remote "curl -fsS http://127.0.0.1:${PK3_API_PORT}/admin/status | grep -q '\"connected\":true'"; then
    break
  fi
  sleep 0.5
  [[ "$i" -eq 30 ]] && fail "agent did not connect to mock master"
done

# 构造下发配置的辅助函数（使用 python3 读入 cert.pem / key.pem，避免 shell 转义问题）
apply_config() {
  local rev="$1" rate_down="$2" max_conns="$3" remove_tag="${4:-}"
  local res
  res="$(remote "python3 - <<'PY' | curl -fsS -X POST -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:${PK3_API_PORT}/admin/apply
import json

cert = open('$PK3_DATA/cert.pem').read()
key = open('$PK3_DATA/key.pem').read()
remove_tag = '$remove_tag'
rate_down = int('$rate_down')
max_conns = int('$max_conns')

def users_for(tag, cred):
    if tag == remove_tag:
        return []
    u = dict(cred)
    u['id'] = 1
    u['name'] = 'pk3-user'
    u['rate_down_bps'] = rate_down
    u['max_conns'] = max_conns
    return [u]

cfg = {
    'revision': int('$rev'),
    'outbound': {'block_private_ip': False},
    'log': {'level': 'debug'},
    'inbounds': [
        {
            'tag': 'in-ss2022',
            'protocol': 'ss2022',
            'listen': '0.0.0.0',
            'port': 20001,
            'settings': {'method': '2022-blake3-aes-128-gcm', 'server_key': '$SS_SRV_KEY', 'udp': True},
            'users': users_for('in-ss2022', {'key': '$SS_USR_KEY'}),
        },
        {
            'tag': 'in-vless',
            'protocol': 'vless',
            'listen': '0.0.0.0',
            'port': 20002,
            'settings': {
                'udp': True,
                'transport': {'type': 'tcp'},
                'security': {
                    'type': 'reality',
                    'reality': {
                        'dest': 'www.microsoft.com:443',
                        'server_names': ['www.microsoft.com'],
                        'private_key': '$REALITY_PRIV',
                        'short_ids': ['$SHORT_ID'],
                    },
                },
            },
            'users': users_for('in-vless', {'uuid': '$VLESS_UUID'}),
        },
        {
            'tag': 'in-anytls',
            'protocol': 'anytls',
            'listen': '0.0.0.0',
            'port': 20003,
            'settings': {'security': 'tls', 'cert_pem': cert, 'key_pem': key},
            'users': users_for('in-anytls', {'password': '$ANYTLS_PASS'}),
        },
        {
            'tag': 'in-hy2',
            'protocol': 'hysteria2',
            'listen': '0.0.0.0',
            'port': 20004,
            'settings': {'cert_pem': cert, 'key_pem': key, 'udp': True},
            'users': users_for('in-hy2', {'password': '$HY2_PASS'}),
        },
        {
            'tag': 'in-snell',
            'protocol': 'snell',
            'listen': '0.0.0.0',
            'port': 0,
            'settings': {'version': 5, 'port_range_start': 20005, 'port_range_end': 20010},
            'users': users_for('in-snell', {'psk': '$SNELL_PSK', 'port': 20005}),
        },
    ],
}
print(json.dumps(cfg))
PY")"
  if ! printf '%s' "$res" | grep -q '"ok":true'; then
    fail "apply_config rev=$rev failed: $res"
  fi
}

echo "==> [PK3] 4. 下发 5 种协议配置（下行限速 500 KB/s，不限并发）"
apply_config 1 500000 0 ""

# 启动 Mihomo 客户端（5 个独立 socks5 listener 分别对应 5 个入站）
remote "cat > $PK3_DATA/mihomo.yaml <<EOF
log-level: warning
allow-lan: true
listeners:
  - name: l-ss2022
    type: socks
    port: 10001
    listen: 0.0.0.0
    proxy: p-ss2022
  - name: l-vless
    type: socks
    port: 10002
    listen: 0.0.0.0
    proxy: p-vless
  - name: l-anytls
    type: socks
    port: 10003
    listen: 0.0.0.0
    proxy: p-anytls
  - name: l-hy2
    type: socks
    port: 10004
    listen: 0.0.0.0
    proxy: p-hy2
  - name: l-snell
    type: socks
    port: 10005
    listen: 0.0.0.0
    proxy: p-snell
proxies:
  - name: p-ss2022
    type: ss
    server: pk3-agent
    port: 20001
    cipher: 2022-blake3-aes-128-gcm
    password: '${SS_SRV_KEY}:${SS_USR_KEY}'
    udp: true
  - name: p-vless
    type: vless
    server: pk3-agent
    port: 20002
    uuid: '${VLESS_UUID}'
    network: tcp
    tls: true
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: '${REALITY_PUB}'
      short-id: '${SHORT_ID}'
  - name: p-anytls
    type: anytls
    server: pk3-agent
    port: 20003
    password: '${ANYTLS_PASS}'
    sni: pk3.test
    skip-cert-verify: true
  - name: p-hy2
    type: hysteria2
    server: pk3-agent
    port: 20004
    password: '${HY2_PASS}'
    sni: pk3.test
    skip-cert-verify: true
  - name: p-snell
    type: snell
    server: pk3-agent
    port: 20005
    psk: '${SNELL_PSK}'
    version: 5
EOF"

remote "docker run -d --name $PK3_MIHOMO --network $PK3_NET \
  -p 127.0.0.1:${PK3_SOCKS_SS2022}:10001 \
  -p 127.0.0.1:${PK3_SOCKS_VLESS}:10002 \
  -p 127.0.0.1:${PK3_SOCKS_ANYTLS}:10003 \
  -p 127.0.0.1:${PK3_SOCKS_HY2}:10004 \
  -p 127.0.0.1:${PK3_SOCKS_SNELL}:10005 \
  -v $REMOTE_DIR/$PK3_DATA/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE >/dev/null"

sleep 2

echo "==> [PK3] 5. 验证 5 种协议下行限速（500 KB/s 下载 2.5 MB，预期 ~4.5–5.5s；Snell nft 丢包限速预期 3.5–12s）"
test_rate_limit() {
  local name="$1" port="$2" min_ms="$3" max_ms="$4"
  local out
  out="$(remote "python3 - <<'PY'
import subprocess, time, sys
t0 = time.monotonic()
r = subprocess.run([
    'curl', '-fsS', '--max-time', '20',
    '--socks5-hostname', '127.0.0.1:$port',
    '-o', '/dev/null', '-w', '%{size_download}',
    'http://pk3-master:8081/download?bytes=2500000'
], capture_output=True, text=True)
dt_ms = int((time.monotonic() - t0) * 1000)
if r.returncode != 0:
    print(f'ERR rc={r.returncode} stderr={r.stderr.strip()}')
    sys.exit(1)
sz = int(r.stdout.strip() or '0')
rate = sz / (dt_ms / 1000.0) / 1000.0 if dt_ms > 0 else 0
print(f'{sz} {dt_ms} {rate:.1f}')
PY")" || fail "rate limit curl failed for $name: $out"

  local sz dt_ms rate_kbs
  read -r sz dt_ms rate_kbs <<< "$out"
  [[ "$sz" -eq 2500000 ]] || fail "$name downloaded $sz bytes, want 2500000"
  if [[ "$dt_ms" -lt "$min_ms" || "$dt_ms" -gt "$max_ms" ]]; then
    fail "$name rate limit out of range: 2.5MB took ${dt_ms}ms (${rate_kbs} KB/s), want ${min_ms}–${max_ms}ms"
  fi
  echo "  [OK] $name: 2.5 MB in ${dt_ms} ms (${rate_kbs} KB/s)"
}

test_rate_limit "ss2022"        "$PK3_SOCKS_SS2022" 3800 6800
test_rate_limit "vless-reality" "$PK3_SOCKS_VLESS"  3800 6800
test_rate_limit "anytls"        "$PK3_SOCKS_ANYTLS" 3800 6800
test_rate_limit "hysteria2"     "$PK3_SOCKS_HY2"    3500 7500
test_rate_limit "snell"         "$PK3_SOCKS_SNELL"  3000 14000

echo "==> [PK3] 6. 验证 1 秒峰值采样已通过 TrafficReport 上报（PeakDownBps > 0）"
PEAK_OK=0
for _i in $(seq 1 20); do
  TRAFFIC_JSON="$(remote "curl -fsS http://127.0.0.1:${PK3_API_PORT}/admin/traffic" || true)"
  if remote "python3 - <<'PY'
import json, sys
data = json.loads('''$TRAFFIC_JSON''')
peaks = {}
for rep in data:
    for it in rep.get('items', []):
        tag = it['inbound_tag']
        p = it.get('peak_down_bps', 0)
        if p > peaks.get(tag, 0):
            peaks[tag] = p
for tag in ['in-ss2022', 'in-vless', 'in-anytls', 'in-hy2']:
    if peaks.get(tag, 0) <= 0:
        sys.exit(1)
print('  observed peak_down_bps:', peaks)
PY" 2>/dev/null; then
    PEAK_OK=1
    break
  fi
  sleep 1
done
[ "$PEAK_OK" = "1" ] || fail "peak_down_bps check failed"

echo "==> [PK3] 7. 验证 MaxConns=2 并发上限（前 2 条成功，第 3 条被拒）"
apply_config 2 0 2 ""
remote "python3 - <<'PY'
import subprocess, time, sys
p1 = subprocess.Popen(['curl', '-fsS', '--socks5-hostname', '127.0.0.1:${PK3_SOCKS_SS2022}', 'http://pk3-master:8081/stream'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
p2 = subprocess.Popen(['curl', '-fsS', '--socks5-hostname', '127.0.0.1:${PK3_SOCKS_SS2022}', 'http://pk3-master:8081/stream'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.8)
r3 = subprocess.run(['curl', '-fsS', '--max-time', '3', '--socks5-hostname', '127.0.0.1:${PK3_SOCKS_SS2022}', '-o', '/dev/null', 'http://pk3-master:8081/download?bytes=4096'], capture_output=True)
p1.terminate(); p2.terminate()
p1.wait(); p2.wait()
if r3.returncode == 0:
    print('3rd concurrent connection unexpectedly succeeded', file=sys.stderr)
    sys.exit(1)
time.sleep(0.5)
r4 = subprocess.run(['curl', '-fsS', '--max-time', '5', '--socks5-hostname', '127.0.0.1:${PK3_SOCKS_SS2022}', '-o', '/dev/null', 'http://pk3-master:8081/download?bytes=4096'], capture_output=True)
if r4.returncode != 0:
    print('connection after release failed', file=sys.stderr)
    sys.exit(1)
print('  [OK] MaxConns=2: 3rd rejected, post-release succeeded')
PY" || fail "MaxConns check failed"

echo "==> [PK3] 8. 验证 5 种协议移除用户后已有长连接立即断开"
REV=10
test_remove_disconnect() {
  local name="$1" tag="$2" port="$3"
  REV=$((REV + 1))
  apply_config "$REV" 0 0 ""
  sleep 0.3

  # 单脚本：先启动流，读取 32KB 后直接 POST /admin/apply 移除用户并计时
  REV=$((REV + 1))
  local disc_out
  disc_out="$(remote "python3 - <<'PY'
import subprocess, time, sys, urllib.request, json

cert = open('$PK3_DATA/cert.pem').read()
key = open('$PK3_DATA/key.pem').read()

p = subprocess.Popen(
    ['curl', '-sS', '--max-time', '15', '--socks5-hostname', '127.0.0.1:$port', 'http://pk3-master:8081/stream'],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE
)
got = 0
deadline = time.monotonic() + 5.0
while got < 32768 and time.monotonic() < deadline:
    chunk = p.stdout.read(8192)
    if not chunk:
        break
    got += len(chunk)
if got < 32768:
    p.kill()
    print(f'ERR stream did not establish (got={got}) stderr={p.stderr.read().decode(errors=\"ignore\")}')
    sys.exit(1)

def users_for(t, cred):
    if t == '$tag':
        return []
    u = dict(cred)
    u['id'] = 1
    u['name'] = 'pk3-user'
    return [u]

cfg = {
    'revision': int('$REV'),
    'outbound': {'block_private_ip': False},
    'log': {'level': 'debug'},
    'inbounds': [
        {'tag': 'in-ss2022', 'protocol': 'ss2022', 'listen': '0.0.0.0', 'port': 20001,
         'settings': {'method': '2022-blake3-aes-128-gcm', 'server_key': '$SS_SRV_KEY', 'udp': True},
         'users': users_for('in-ss2022', {'key': '$SS_USR_KEY'})},
        {'tag': 'in-vless', 'protocol': 'vless', 'listen': '0.0.0.0', 'port': 20002,
         'settings': {'udp': True, 'transport': {'type': 'tcp'},
                      'security': {'type': 'reality', 'reality': {'dest': 'www.microsoft.com:443', 'server_names': ['www.microsoft.com'], 'private_key': '$REALITY_PRIV', 'short_ids': ['$SHORT_ID']}}},
         'users': users_for('in-vless', {'uuid': '$VLESS_UUID'})},
        {'tag': 'in-anytls', 'protocol': 'anytls', 'listen': '0.0.0.0', 'port': 20003,
         'settings': {'security': 'tls', 'cert_pem': cert, 'key_pem': key},
         'users': users_for('in-anytls', {'password': '$ANYTLS_PASS'})},
        {'tag': 'in-hy2', 'protocol': 'hysteria2', 'listen': '0.0.0.0', 'port': 20004,
         'settings': {'cert_pem': cert, 'key_pem': key, 'udp': True},
         'users': users_for('in-hy2', {'password': '$HY2_PASS'})},
        {'tag': 'in-snell', 'protocol': 'snell', 'listen': '0.0.0.0', 'port': 0,
         'settings': {'version': 5, 'port_range_start': 20005, 'port_range_end': 20010},
         'users': users_for('in-snell', {'psk': '$SNELL_PSK', 'port': 20005})},
    ],
}

t0 = time.monotonic()
req = urllib.request.Request(
    'http://127.0.0.1:${PK3_API_PORT}/admin/apply',
    data=json.dumps(cfg).encode(),
    headers={'Content-Type': 'application/json'},
    method='POST'
)
with urllib.request.urlopen(req, timeout=10) as resp:
    res = json.loads(resp.read().decode())
    if not res.get('ok'):
        p.kill()
        print(f'ERR apply failed: {res}')
        sys.exit(1)

# 读完剩余缓冲，等待连接断开（最多 3 秒）
while time.monotonic() - t0 < 3.5:
    if p.poll() is not None:
        break
    chunk = p.stdout.read(8192)
    if not chunk:
        break
rc = p.poll()
if rc is None:
    try:
        p.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        p.kill()
        print('ERR active stream did NOT disconnect within 3.5s after user removal')
        sys.exit(1)
dt_ms = int((time.monotonic() - t0) * 1000)
print(f'OK {dt_ms}')
PY")" || fail "remove-user disconnect failed for $name: $disc_out"

  echo "  [OK] $name: active stream disconnected in ${disc_out#OK } ms after user removal"
}

test_remove_disconnect "ss2022"        "in-ss2022" "$PK3_SOCKS_SS2022"
test_remove_disconnect "vless-reality" "in-vless"  "$PK3_SOCKS_VLESS"
test_remove_disconnect "anytls"        "in-anytls" "$PK3_SOCKS_ANYTLS"
test_remove_disconnect "hysteria2"     "in-hy2"    "$PK3_SOCKS_HY2"
test_remove_disconnect "snell"         "in-snell"  "$PK3_SOCKS_SNELL"

echo "==> [PK3] ALL CHECKS PASSED!"
