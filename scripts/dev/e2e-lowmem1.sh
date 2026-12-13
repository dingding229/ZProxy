#!/usr/bin/env bash
# LOWMEM1 小内存机器端到端回归测试：
#   1. coloc-256m: 主控 + 1 个 Agent 同机单容器（--memory=256m --memory-swap=256m），默认 15 分钟持续负载
#   2. coloc-128m: 主控 + 1 个 Agent 同机单容器（--memory=128m --memory-swap=128m），默认 2 分钟持续负载
#   3. agent-128m: 主控独立容器 + Agent 单独 128m 容器（--memory=128m --memory-swap=128m），默认 2 分钟持续负载
#
# 每个场景均运行：50 用户 × 6 协议（VLESS REALITY / VMess / Trojan / SS2022 / Hysteria2 / AnyTLS），
# 各协议 10 条并发长连接（共 60 条）+ 持续 ≥5 MB/s 总吞吐；期间依次执行：
#   配置热更新、本地备份 + 恢复、国家 IP 名单编译下发、Agent 在线无缝升级（v1.0.0 -> v1.1.0）。
# 断言：OOMKilled=false、dmesg 无 OOM、非升级窗口 0 断连、峰值工作集 RSS < 限额 85%、GC CPU 占比合理，
# 并记录自动配置的 GOMEMLIMIT 日志值。
set -euo pipefail
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-lowmem1-pass-2026"
SFX="${SLOT_SUFFIX:-}"
NET_NAME="zproxy-lowmem1-net${SFX}"
C_TARGET="zproxy-lowmem1-target${SFX}"
C_SINGBOX="zproxy-lowmem1-singbox${SFX}"
C_LOAD="zproxy-lowmem1-load${SFX}"
C_MASTER="zproxy-lowmem1-master${SFX}"
C_AGENT="zproxy-lowmem1-agent${SFX}"
C_COLOC="zproxy-lowmem1-coloc${SFX}"
WORK_DIR="$REMOTE_DIR/.devdata/lowmem1${SFX}"
PY_IMAGE="python:3.12-slim-bookworm"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.14.8"

COLOC256_SEC="${LOWMEM_COLOC256_SEC:-900}"
COLOC128_SEC="${LOWMEM_COLOC128_SEC:-120}"
AGENT128_SEC="${LOWMEM_AGENT128_SEC:-120}"
RATE_MBPS="${LOWMEM_RATE_MBPS:-5.2}"

cleanup_all() {
  remote "docker rm -f $C_LOAD $C_SINGBOX $C_TARGET $C_COLOC $C_AGENT $C_MASTER >/dev/null 2>&1 || true
    docker network rm $NET_NAME >/dev/null 2>&1 || true"
}
trap cleanup_all EXIT

fail() {
  echo "FAIL: $*" >&2
  for c in "$C_COLOC" "$C_MASTER" "$C_AGENT" "$C_SINGBOX" "$C_LOAD"; do
    remote "if docker ps -a --format '{{.Names}}' | grep -qx '$c'; then echo '--- $c logs (tail 40) ---'; docker logs --tail 40 '$c' 2>&1 || true; fi" >&2 || true
  done
  exit 1
}

echo "[lowmem1] slot=$ZPROXY_SLOT coloc256=${COLOC256_SEC}s coloc128=${COLOC128_SEC}s agent128=${AGENT128_SEC}s rate=${RATE_MBPS}MB/s"
echo "[1/5] Syncing source & building master, signed agent v1.0.0/v1.1.0, and lowmem1-loadgen..."
cleanup_all
"$(dirname "$0")/sync.sh" >/dev/null
remote "rm -rf $WORK_DIR && mkdir -p $WORK_DIR/bin $WORK_DIR/dl $WORK_DIR/scripts"

remote "docker run --rm -v $REMOTE_DIR:/src -w /src \
  -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
  -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 $GO_IMAGE sh -ec '
  ARCH=\$(go env GOARCH)
  OUT=/src/.devdata/lowmem1${SFX}
  go build -trimpath -o \$OUT/bin/zproxy-release ./cmd/zproxy-release
  go build -trimpath -o \$OUT/bin/lowmem1-loadgen ./scripts/dev/lowmem1-loadgen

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

  echo \"Built lowmem1 artifacts for linux-\$ARCH\"
'"

echo "[2/5] Writing PID 1 supervisor & helper scripts..."
remote "cat > $WORK_DIR/scripts/supervisor.py <<'PYEOF'
#!/usr/bin/env python3
import os, signal, socket, subprocess, sys, time

MODE = os.environ.get('LOWMEM_SUP_MODE', 'agent')  # 'coloc' or 'agent'
NOTIFY_SOCK = '/run/zproxy-notify.sock'
AGENT_BIN = '/usr/local/bin/zproxy-agent'
AGENT_CFG = '/etc/zproxy-agent/config.yaml'
MASTER_BIN = '/usr/local/bin/zproxy-master'
MASTER_CFG = '/etc/zproxy-master/config.yaml'

if os.path.exists(NOTIFY_SOCK):
    os.unlink(NOTIFY_SOCK)

sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
sock.bind(NOTIFY_SOCK)
sock.settimeout(0.2)

env = os.environ.copy()
env['NOTIFY_SOCKET'] = NOTIFY_SOCK

master_proc = None
if MODE == 'coloc':
    print('[supervisor] starting zproxy-master', flush=True)
    m_env = os.environ.copy()
    m_env.pop('NOTIFY_SOCKET', None)
    master_proc = subprocess.Popen([MASTER_BIN, '-c', MASTER_CFG], env=m_env)
    print(f'[supervisor] master_pid={master_proc.pid}', flush=True)

agent_pid = None

def start_agent():
    print('[supervisor] ExecStartPre: -check-rollback', flush=True)
    subprocess.run([AGENT_BIN, '-c', AGENT_CFG, '-check-rollback'], env=env, check=False)
    print('[supervisor] ExecStart:', AGENT_BIN, flush=True)
    p = subprocess.Popen([AGENT_BIN, '-c', AGENT_CFG], env=env)
    print(f'[supervisor] agent_main_pid={p.pid}', flush=True)
    return p.pid

def pid_alive(pid):
    if pid is None:
        return False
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

    if agent_pid is None and os.path.exists(AGENT_CFG):
        agent_pid = start_agent()

    try:
        data = sock.recv(4096).decode('utf-8', 'replace').strip()
        if data:
            print(f'[supervisor] sd_notify: {data!r}', flush=True)
            for line in data.splitlines():
                if line.startswith('MAINPID='):
                    new_pid = int(line.split('=', 1)[1].strip())
                    print(f'[supervisor] switched agent_main_pid {agent_pid} -> {new_pid}', flush=True)
                    agent_pid = new_pid
    except socket.timeout:
        pass

    if agent_pid is not None and not pid_alive(agent_pid):
        print(f'[supervisor] agent_main_pid={agent_pid} exited, restarting in 1s...', flush=True)
        time.sleep(1.0)
        agent_pid = start_agent()
PYEOF
chmod 0755 $WORK_DIR/scripts/supervisor.py"

SUMMARY_NOTES=""

run_scenario() {
  local SCEN_NAME="$1"
  local MODE="$2"       # coloc | split
  local MEM_MB="$3"     # 256 | 128
  local DUR_SEC="$4"

  local SDIR="$WORK_DIR/$SCEN_NAME"
  local MAX_RSS_MB
  MAX_RSS_MB="$(python3 -c "print(f'{${MEM_MB} * 0.85:.2f}')")"

  echo ""
  echo "=================================================================="
  echo "[lowmem1] Scenario: $SCEN_NAME (mode=$MODE limit=${MEM_MB}m dur=${DUR_SEC}s max_rss=${MAX_RSS_MB}MiB)"
  echo "=================================================================="

  remote "docker rm -f $C_LOAD $C_SINGBOX $C_TARGET $C_COLOC $C_AGENT $C_MASTER >/dev/null 2>&1 || true
    docker network rm $NET_NAME >/dev/null 2>&1 || true
    docker network create $NET_NAME >/dev/null
    rm -rf $SDIR && mkdir -p $SDIR/master-data $SDIR/master-cfg $SDIR/agent-cfg $SDIR/agent-data $SDIR/agent-bin $SDIR/singbox $SDIR/run"

  # 复制一份 v1.0.0 agent 二进制供当前场景升级替换
  remote "ARCH=\$(uname -m); [ \"\$ARCH\" = 'x86_64' ] && ARCH=amd64; [ \"\$ARCH\" = 'aarch64' ] && ARCH=arm64; \
    cp $WORK_DIR/dl/v1.0.0/zproxy-agent-linux-\$ARCH $SDIR/agent-bin/zproxy-agent && chmod 0755 $SDIR/agent-bin/zproxy-agent"

  # 启动本地 echo + TLS target（供压测与 VLESS REALITY dest 使用）
  remote "docker run -d --name $C_TARGET --network $NET_NAME \
    -v $WORK_DIR/bin/lowmem1-loadgen:/usr/local/bin/lowmem1-loadgen:ro \
    $PY_IMAGE /usr/local/bin/lowmem1-loadgen -mode=target -listen=:19000 -tls-listen=:19443 >/dev/null"
  local TARGET_IP
  TARGET_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $C_TARGET")"

  # 生成 10,000 条真实规模的测试 ASN IP 库，供 Op 3 离线编译与下发 IP 名单
  remote "mkdir -p $SDIR/ipgeo && python3 - <<'PY'
with open('$SDIR/ipgeo/dbip-asn-lite.csv', 'w') as f:
    for b in range(0, 40):
        for c in range(0, 250):
            f.write(f'198.{b+18}.{c}.0,198.{b+18}.{c}.255,13335,Lowmem Test ASN\n')
PY"

  # 写 Master 配置
  remote "cat > $SDIR/master-cfg/config.yaml <<'YAML'
listen: 0.0.0.0:8080
data_dir: /data/master
ipgeo_dir: /usr/share/zproxy/ipgeo
log:
  level: info
  format: json
YAML"

  local MONITOR_CTN=""
  local MASTER_IP=""
  local AGENT_IP=""

  # 记录 dmesg 起始时间（用于事后断言无 OOM）
  local DMESG_BEFORE
  DMESG_BEFORE="$(remote "dmesg -T 2>/dev/null | grep -iE 'oom-killer|out of memory|killed process' | wc -l || echo 0")"

  if [ "$MODE" = "coloc" ]; then
    MONITOR_CTN="$C_COLOC"
    remote "docker run -d --name $C_COLOC --network $NET_NAME \
      --memory=${MEM_MB}m --memory-swap=${MEM_MB}m \
      -e LOWMEM_SUP_MODE=coloc \
      -e GODEBUG=gctrace=1 \
      -e ZPROXY_AGENT_DL_DIR=/data/releases \
      -v $WORK_DIR/bin/zproxy-master:/usr/local/bin/zproxy-master:ro \
      -v $SDIR/agent-bin:/usr/local/bin-agent \
      -v $SDIR/master-cfg:/etc/zproxy-master:ro \
      -v $SDIR/master-data:/data/master \
      -v $SDIR/ipgeo:/usr/share/zproxy/ipgeo:ro \
      -v $SDIR/agent-cfg:/etc/zproxy-agent \
      -v $SDIR/agent-data:/data/agent \
      -v $WORK_DIR/dl:/data/releases:ro \
      -v $WORK_DIR/scripts/supervisor.py:/supervisor.py:ro \
      $PY_IMAGE sh -ec 'cp /usr/local/bin-agent/zproxy-agent /usr/local/bin/zproxy-agent && chmod 0755 /usr/local/bin/zproxy-agent && exec python3 -u /supervisor.py' >/dev/null"
    MASTER_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $C_COLOC")"
    AGENT_IP="$MASTER_IP"
  else
    MONITOR_CTN="$C_AGENT"
    remote "docker run -d --name $C_MASTER --network $NET_NAME \
      --memory=256m --memory-swap=256m \
      -e GODEBUG=gctrace=1 \
      -e ZPROXY_AGENT_DL_DIR=/data/releases \
      -v $WORK_DIR/bin/zproxy-master:/usr/local/bin/zproxy-master:ro \
      -v $SDIR/master-cfg:/etc/zproxy-master:ro \
      -v $SDIR/master-data:/data/master \
      -v $SDIR/ipgeo:/usr/share/zproxy/ipgeo:ro \
      -v $WORK_DIR/dl:/data/releases:ro \
      $PY_IMAGE /usr/local/bin/zproxy-master -c /etc/zproxy-master/config.yaml >/dev/null"
    MASTER_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $C_MASTER")"
  fi

  local MASTER_URL="http://${MASTER_IP}:8080"
  for i in $(seq 1 40); do
    if remote "curl -fsS $MASTER_URL/healthz >/dev/null 2>&1"; then break; fi
    [ "$i" -eq 40 ] && fail "$SCEN_NAME: master did not become healthy"
    sleep 1
  done

  # 注册 + 登录 + 允许直连私网 target + 创建节点
  local SETUP_CTN="$C_MASTER"
  [ "$MODE" = "coloc" ] && SETUP_CTN="$C_COLOC"
  setup_admin_from_logs "$SETUP_CTN" "$MASTER_URL" "$ADMIN_PASS" || fail "$SCEN_NAME: setup admin failed"
  remote "curl -fsS -c $SDIR/cookies.txt -H 'Content-Type: application/json' \
    -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $MASTER_URL/api/auth/login >/dev/null"
  remote "python3 -c \"import sqlite3; db=sqlite3.connect('$SDIR/master-data/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

  local NODE_JSON NODE_ID NODE_TOKEN
  NODE_JSON="$(remote "curl -fsS -b $SDIR/cookies.txt -H 'Content-Type: application/json' \
    -d '{\"name\":\"lowmem-node\",\"address\":\"$MASTER_IP\"}' $MASTER_URL/api/nodes")"
  NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
  NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

  local AGENT_MASTER_URL="$MASTER_URL"
  if [ "$MODE" = "coloc" ]; then
    AGENT_MASTER_URL="http://127.0.0.1:8080"
  fi

  remote "cat > $SDIR/agent-cfg/config.yaml <<YAML
master_url: $AGENT_MASTER_URL
token: $NODE_TOKEN
data_dir: /data/agent
log:
  level: info
  format: json
YAML"

  if [ "$MODE" = "split" ]; then
    remote "docker run -d --name $C_AGENT --network $NET_NAME \
      --memory=${MEM_MB}m --memory-swap=${MEM_MB}m \
      -e LOWMEM_SUP_MODE=agent \
      -e GODEBUG=gctrace=1 \
      -v $SDIR/agent-bin:/usr/local/bin-agent \
      -v $SDIR/agent-cfg:/etc/zproxy-agent \
      -v $SDIR/agent-data:/data/agent \
      -v $WORK_DIR/scripts/supervisor.py:/supervisor.py:ro \
      $PY_IMAGE sh -ec 'cp /usr/local/bin-agent/zproxy-agent /usr/local/bin/zproxy-agent && chmod 0755 /usr/local/bin/zproxy-agent && exec python3 -u /supervisor.py' >/dev/null"
    AGENT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $C_AGENT")"
  fi

  # 等待 Agent 上线
  for i in $(seq 1 40); do
    local nj
    nj="$(remote "curl -fsS -b $SDIR/cookies.txt $MASTER_URL/api/nodes/$NODE_ID" 2>/dev/null || true)"
    if printf '%s' "$nj" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)' 2>/dev/null; then
      break
    fi
    [ "$i" -eq 40 ] && fail "$SCEN_NAME: agent did not come online"
    sleep 1
  done

  # 记录 GOMEMLIMIT 自动设置日志
  local MEMLIMIT_LOGS
  MEMLIMIT_LOGS="$(remote "docker logs $MONITOR_CTN 2>&1 | grep 'configured runtime memory limit' || true")"
  echo "  [$SCEN_NAME] GOMEMLIMIT logs:"
  printf '%s\n' "$MEMLIMIT_LOGS" | sed 's/^/    /'
  [ -n "$MEMLIMIT_LOGS" ] || fail "$SCEN_NAME: missing 'configured runtime memory limit' log"

  # 配置 50 用户 + 6 协议入站 + 生成 sing-box 配置（一次 python3 脚本调用完成，快且干净）
  remote "python3 - <<'PY'
import base64, json, subprocess, urllib.request

base = '$MASTER_URL'
cookie_path = '$SDIR/cookies.txt'
node_id = $NODE_ID
agent_ip = '$AGENT_IP'
target_ip = '$TARGET_IP'

def api(method, path, body=None):
    cmd = ['curl', '-fsS', '-X', method, '-b', cookie_path, '-H', 'Content-Type: application/json']
    if body is not None:
        cmd += ['-d', json.dumps(body)]
    cmd.append(base + path)
    out = subprocess.check_output(cmd)
    return json.loads(out.decode()) if out.strip() else {}

# 1. 创建 50 个用户
users = []
for i in range(1, 51):
    u = api('POST', '/api/users', {'name': f'lowmem-u{i:02d}'})
    users.append(u)
user_ids = [u['id'] for u in users]
u1 = users[0]
u50 = users[-1]

# 2. 生成 REALITY 密钥对 & 自签 TLS 证书
kp = api('POST', '/api/inbounds/reality-keypair', {})
cert = api('POST', '/api/inbounds/anytls-selfsigned', {'server_name': 'lowmem.local'})
cert_pem = cert['cert_pem']
key_pem = cert['key_pem']
short_id = 'a1b2c3d4'
ss_server_pwd = base64.b64encode(b'0123456789abcdef').decode()

# 3. 创建 6 种协议入站（端口 18201..18206）
tls_sec = {'type': 'tls', 'cert_pem': cert_pem, 'key_pem': key_pem}
reality_sec = {
    'type': 'reality',
    'reality': {
        'dest': f'{target_ip}:19443',
        'server_names': ['lowmem-dest.local'],
        'private_key': kp['private_key'],
        'short_ids': [short_id],
    },
}
inbounds = [
    {
        'tag': 'in-vless', 'protocol': 'vless', 'listen': '0.0.0.0', 'port': 18201, 'enabled': True,
        'settings': {'flow': '', 'decryption': 'none', 'udp': True, 'transport': {'type': 'tcp'}, 'security': reality_sec},
    },
    {
        'tag': 'in-vmess', 'protocol': 'vmess', 'listen': '0.0.0.0', 'port': 18202, 'enabled': True,
        'settings': {'udp': True, 'transport': {'type': 'tcp'}, 'security': {'type': 'none'}},
    },
    {
        'tag': 'in-trojan', 'protocol': 'trojan', 'listen': '0.0.0.0', 'port': 18203, 'enabled': True,
        'settings': {'udp': True, 'transport': {'type': 'tcp'}, 'security': tls_sec},
    },
    {
        'tag': 'in-ss2022', 'protocol': 'ss2022', 'listen': '0.0.0.0', 'port': 18204, 'enabled': True,
        'settings': {'method': '2022-blake3-aes-128-gcm', 'server_key': ss_server_pwd, 'udp': True},
    },
    {
        'tag': 'in-hy2', 'protocol': 'hysteria2', 'listen': '0.0.0.0', 'port': 18205, 'enabled': True,
        'settings': {'cert_pem': cert_pem, 'key_pem': key_pem},
    },
    {
        'tag': 'in-anytls', 'protocol': 'anytls', 'listen': '0.0.0.0', 'port': 18206, 'enabled': True,
        'settings': {'security': 'tls', 'cert_pem': cert_pem, 'key_pem': key_pem},
    },
]

for spec in inbounds:
    api('POST', f'/api/nodes/{node_id}/inbounds', spec)

all_sns = api('GET', '/api/sub-nodes').get('sub_nodes', [])
lm_plan = api('POST', '/api/plans', {
    'name': 'lowmem-plan', 'quota_bytes': 0, 'period_kind': 'none', 'count_mode': 'both',
    'multiplier': 1.0, 'duration_days': 0, 'sub_node_ids': [x['id'] for x in all_sns],
})
for uid in user_ids:
    api('POST', f'/api/users/{uid}/plans', {'plan_id': lm_plan['id']})

# 派生 SS2022 16B key
raw_k = base64.b64decode(u1['ss_key'])
u1_ss16 = base64.b64encode(raw_k[:16]).decode()

sb_cfg = {
    'log': {'level': 'warn'},
    'inbounds': [
        {'type': 'socks', 'tag': 's-vless',  'listen': '127.0.0.1', 'listen_port': 21001},
        {'type': 'socks', 'tag': 's-vmess',  'listen': '127.0.0.1', 'listen_port': 21002},
        {'type': 'socks', 'tag': 's-trojan', 'listen': '127.0.0.1', 'listen_port': 21003},
        {'type': 'socks', 'tag': 's-ss2022', 'listen': '127.0.0.1', 'listen_port': 21004},
        {'type': 'socks', 'tag': 's-hy2',    'listen': '127.0.0.1', 'listen_port': 21005},
        {'type': 'socks', 'tag': 's-anytls', 'listen': '127.0.0.1', 'listen_port': 21006},
    ],
    'outbounds': [
        {
            'type': 'vless', 'tag': 'o-vless', 'server': agent_ip, 'server_port': 18201,
            'uuid': u1['uuid'],
            'tls': {
                'enabled': True, 'server_name': 'lowmem-dest.local',
                'utls': {'enabled': True, 'fingerprint': 'chrome'},
                'reality': {'enabled': True, 'public_key': kp['public_key'], 'short_id': short_id},
            },
        },
        {
            'type': 'vmess', 'tag': 'o-vmess', 'server': agent_ip, 'server_port': 18202,
            'uuid': u1['uuid'], 'security': 'auto',
        },
        {
            'type': 'trojan', 'tag': 'o-trojan', 'server': agent_ip, 'server_port': 18203,
            'password': u1['uuid'],
            'tls': {'enabled': True, 'server_name': 'lowmem.local', 'insecure': True},
        },
        {
            'type': 'shadowsocks', 'tag': 'o-ss2022', 'server': agent_ip, 'server_port': 18204,
            'method': '2022-blake3-aes-128-gcm', 'password': f'{ss_server_pwd}:{u1_ss16}',
        },
        {
            'type': 'hysteria2', 'tag': 'o-hy2', 'server': agent_ip, 'server_port': 18205,
            'password': u1['uuid'],
            'tls': {'enabled': True, 'server_name': 'lowmem.local', 'insecure': True},
        },
        {
            'type': 'anytls', 'tag': 'o-anytls', 'server': agent_ip, 'server_port': 18206,
            'password': u1['anytls_pass'],
            'tls': {'enabled': True, 'server_name': 'lowmem.local', 'insecure': True},
        },
    ],
    'route': {
        'rules': [
            {'inbound': ['s-vless'],  'outbound': 'o-vless'},
            {'inbound': ['s-vmess'],  'outbound': 'o-vmess'},
            {'inbound': ['s-trojan'], 'outbound': 'o-trojan'},
            {'inbound': ['s-ss2022'], 'outbound': 'o-ss2022'},
            {'inbound': ['s-hy2'],    'outbound': 'o-hy2'},
            {'inbound': ['s-anytls'], 'outbound': 'o-anytls'},
        ],
    },
}
with open('$SDIR/singbox/config.json', 'w') as f:
    json.dump(sb_cfg, f, indent=2)
with open('$SDIR/meta.json', 'w') as f:
    json.dump({'u1_id': u1['id'], 'u50_id': u50['id'], 'node_id': node_id}, f)
print(f'Configured 50 users and 6 inbounds on node {node_id}')
PY"

  # 等待 Agent 应用全部 6 个入站
  for i in $(seq 1 40); do
    local nj
    nj="$(remote "curl -fsS -b $SDIR/cookies.txt $MASTER_URL/api/nodes/$NODE_ID" 2>/dev/null || true)"
    if printf '%s' "$nj" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("revision",0)>0 and d.get("applied_rev")==d.get("revision") else 1)' 2>/dev/null; then
      break
    fi
    [ "$i" -eq 40 ] && fail "$SCEN_NAME: agent did not apply 6 inbounds"
    sleep 1
  done

  # 启动 sing-box 客户端容器
  remote "docker run -d --name $C_SINGBOX --network $NET_NAME \
    -v $SDIR/singbox/config.json:/etc/sing-box/config.json:ro \
    $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
  sleep 2

  # 启动后台内存采样器（每 2 秒采样 cgroup v2 working set = memory.current - inactive_file 与进程 RSS）
  remote "cat > $SDIR/sampler.sh <<'SHEOF'
#!/usr/bin/env bash
CTN=\"\$1\"
OUT=\"\$2\"
echo \"ts,mem_current_kb,inactive_file_kb,working_set_kb,rss_kb\" > \"\$OUT\"
while [ -f \"$SDIR/run/sampling\" ]; do
  ts=\$(date +%s)
  vals=\$(docker exec \"\$CTN\" sh -c '
    cur=\$(cat /sys/fs/cgroup/memory.current 2>/dev/null || echo 0)
    inact=\$(awk \"/^(inactive_file) /{print \\\$2}\" /sys/fs/cgroup/memory.stat 2>/dev/null || echo 0)
    [ -z \"\$inact\" ] && inact=0
    rss=\$(awk \"FNR==1{m=0} /^Name:[[:space:]]*zproxy-/{m=1} /^VmRSS:/{if(m){s+=\\\$2;m=0}} END{print s+0}\" /proc/[0-9]*/status 2>/dev/null || echo 0)
    echo \"\$((cur/1024)),\$((inact/1024)),\$(((cur-inact)/1024)),\$rss\"
  ' 2>/dev/null || echo \"0,0,0,0\")
  echo \"\$ts,\$vals\" >> \"\$OUT\"
  sleep 2
done
SHEOF
chmod +x $SDIR/sampler.sh
touch $SDIR/run/sampling
nohup $SDIR/sampler.sh $MONITOR_CTN $SDIR/mem.csv >/dev/null 2>&1 &"

  # 启动 60 条并发长连接压测（共享 C_SINGBOX 网络命名空间）
  local PROXIES="vless=127.0.0.1:21001,vmess=127.0.0.1:21002,trojan=127.0.0.1:21003,ss2022=127.0.0.1:21004,hy2=127.0.0.1:21005,anytls=127.0.0.1:21006"
  remote "docker run -d --name $C_LOAD --network container:$C_SINGBOX \
    -v $WORK_DIR/bin/lowmem1-loadgen:/usr/local/bin/lowmem1-loadgen:ro \
    -v $SDIR/run:/run-ctl \
    $PY_IMAGE /usr/local/bin/lowmem1-loadgen \
      -mode=load \
      -proxies=$PROXIES \
      -target=${TARGET_IP}:19000 \
      -conns-per-proto=10 \
      -rate-mbps=$RATE_MBPS \
      -duration=$DUR_SEC \
      -upgrade-flag=/run-ctl/upgrading \
      -report=/run-ctl/report.json >/dev/null"

  # 等待 loadgen 建立完 60 条连接
  for i in $(seq 1 30); do
    if remote "docker logs $C_LOAD 2>&1 | grep -q 'all 60 connections established'"; then
      break
    fi
    if ! remote "docker ps --format '{{.Names}}' | grep -qx '$C_LOAD'"; then
      fail "$SCEN_NAME: loadgen exited prematurely"
    fi
    [ "$i" -eq 30 ] && fail "$SCEN_NAME: loadgen did not establish 60 connections"
    sleep 1
  done
  echo "  [$SCEN_NAME] 60 concurrent connections established across 6 protocols"

  # 计算 4 次运维操作的触发间隔
  local STEP_WAIT=$(( DUR_SEC / 5 ))
  [ "$STEP_WAIT" -lt 10 ] && STEP_WAIT=10

  local U50_ID
  U50_ID="$(remote "python3 -c 'import json; print(json.load(open(\"$SDIR/meta.json\"))[\"u50_id\"])'")"

  # Op 1: 配置热更新（停用未在压测中使用的第 50 号用户，触发全入站热更新推送）
  sleep "$STEP_WAIT"
  echo "  [$SCEN_NAME] Op 1/4: Config hot-reload..."
  remote "curl -fsS -X PUT -b $SDIR/cookies.txt -H 'Content-Type: application/json' \
    -d '{\"enabled\":false,\"note\":\"hot-reloaded\"}' $MASTER_URL/api/users/$U50_ID >/dev/null"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $SDIR/cookies.txt $MASTER_URL/api/nodes/$NODE_ID" 2>/dev/null || true)"
    if printf '%s' "$nj" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("applied_rev")==d.get("revision") else 1)' 2>/dev/null; then
      break
    fi
    [ "$i" -eq 30 ] && fail "$SCEN_NAME: config hot-reload not applied"
    sleep 1
  done
  echo "  [$SCEN_NAME] Op 1/4 OK"

  # Op 2: 本地备份 + 恢复
  sleep "$STEP_WAIT"
  echo "  [$SCEN_NAME] Op 2/4: Backup + Restore..."
  local BK_JSON BK_NAME
  BK_JSON="$(remote "curl -fsS -X POST -b $SDIR/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{}' $MASTER_URL/api/backups")"
  BK_NAME="$(printf '%s' "$BK_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["file"]["name"])')"
  remote "curl -fsS -X POST -b $SDIR/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
    -d '{\"name\":\"$BK_NAME\",\"password\":\"$ADMIN_PASS\"}' $MASTER_URL/api/backups/restore >/dev/null"
  # 恢复后会清掉 cookie，重新登录
  remote "curl -fsS -c $SDIR/cookies.txt -H 'Content-Type: application/json' \
    -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $MASTER_URL/api/auth/login >/dev/null"
  echo "  [$SCEN_NAME] Op 2/4 OK (backup=$BK_NAME)"

  # Op 3: IP 名单（10,000 条 CIDR）编译与下发（GeoData/IP 名单更新）
  sleep "$STEP_WAIT"
  echo "  [$SCEN_NAME] Op 3/4: IP List / GeoData update (10k CIDRs, observe)..."
  remote "curl -fsS -X POST -b $SDIR/cookies.txt -H 'Content-Type: application/json' \
    -d '{\"name\":\"Lowmem 10k Observe\",\"kind\":\"asn\",\"asns\":[13335],\"action\":\"observe\",\"enabled\":true,\"node_ids\":[]}' \
    $MASTER_URL/api/ip-lists >/dev/null"
  for i in $(seq 1 30); do
    local st
    st="$(remote "curl -fsS -b $SDIR/cookies.txt $MASTER_URL/api/ip-lists/nodes" 2>/dev/null || true)"
    if printf '%s' "$st" | python3 -c 'import json,sys; items=json.load(sys.stdin).get("items") or []; sys.exit(0 if any(it.get("state") in ("active","userspace_only") for it in items) else 1)' 2>/dev/null; then
      break
    fi
    [ "$i" -eq 30 ] && fail "$SCEN_NAME: agent did not sync ip_list"
    sleep 1
  done
  echo "  [$SCEN_NAME] Op 3/4 OK"

  # Op 4: Agent 在线升级 v1.0.0 -> v1.1.0
  sleep "$STEP_WAIT"
  echo "  [$SCEN_NAME] Op 4/4: Agent online upgrade v1.0.0 -> v1.1.0..."
  remote "touch $SDIR/run/upgrading"
  remote "curl -fsS -X POST -b $SDIR/cookies.txt -H 'Content-Type: application/json' \
    -d '{\"version\":\"v1.1.0\"}' \
    $MASTER_URL/api/nodes/$NODE_ID/upgrade >/dev/null"
  for i in $(seq 1 60); do
    local nj
    nj="$(remote "curl -fsS -b $SDIR/cookies.txt $MASTER_URL/api/nodes/$NODE_ID" 2>/dev/null || true)"
    if printf '%s' "$nj" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("online") and d.get("agent_version")=="v1.1.0" else 1)' 2>/dev/null; then
      break
    fi
    [ "$i" -eq 60 ] && fail "$SCEN_NAME: agent did not upgrade to v1.1.0"
    sleep 1
  done
  sleep 8
  remote "rm -f $SDIR/run/upgrading"
  echo "  [$SCEN_NAME] Op 4/4 OK (upgraded to v1.1.0)"

  # 等待 loadgen 正常完成全部时长
  echo "  [$SCEN_NAME] Waiting for loadgen to complete remaining duration..."
  remote "docker wait $C_LOAD >/dev/null"
  remote "rm -f $SDIR/run/sampling"
  sleep 2

  # 校验 OOMKilled 与 dmesg
  local OOM_KILLED
  OOM_KILLED="$(remote "docker inspect -f '{{.State.OOMKilled}}' $MONITOR_CTN")"
  [ "$OOM_KILLED" = "false" ] || fail "$SCEN_NAME: container $MONITOR_CTN OOMKilled=$OOM_KILLED"

  local DMESG_AFTER
  DMESG_AFTER="$(remote "dmesg -T 2>/dev/null | grep -iE 'oom-killer|out of memory|killed process' | wc -l || echo 0")"
  if [ "$DMESG_AFTER" -gt "$DMESG_BEFORE" ]; then
    remote "dmesg -T 2>/dev/null | grep -iE 'oom-killer|out of memory|killed process' | tail -n 10" >&2 || true
    fail "$SCEN_NAME: dmesg recorded new OOM events ($DMESG_BEFORE -> $DMESG_AFTER)"
  fi

  # 汇总校验：吞吐、断连数、峰值 RSS、GC CPU 占比
  local RESULT_LINE
  RESULT_LINE="$(remote "python3 - <<'PY'
import csv, json, re, subprocess, sys

mem_limit_mb = $MEM_MB
max_rss_pct = 85.0

with open('$SDIR/run/report.json') as f:
    rep = json.load(f)

peak_ws_kb = 0
peak_rss_kb = 0
samples = 0
with open('$SDIR/mem.csv') as f:
    for row in csv.DictReader(f):
        ws = int(row['working_set_kb'])
        rss = int(row['rss_kb'])
        if ws > peak_ws_kb:
            peak_ws_kb = ws
        if rss > peak_rss_kb:
            peak_rss_kb = rss
        samples += 1

peak_ws_mb = peak_ws_kb / 1024.0
peak_rss_mb = peak_rss_kb / 1024.0
ws_pct = (peak_ws_mb / mem_limit_mb) * 100.0
rss_pct = (peak_rss_mb / mem_limit_mb) * 100.0

logs = subprocess.check_output(['docker', 'logs', '$MONITOR_CTN'], stderr=subprocess.STDOUT).decode('utf-8', 'replace')
gc_pcts = [int(m.group(1)) for m in re.finditer(r'gc \d+ @[0-9.]+s (\d+)%:', logs)]
final_gc_pct = gc_pcts[-1] if gc_pcts else 0
max_gc_pct = max(gc_pcts) if gc_pcts else 0

memlimits = re.findall(r'\"avail_mb\":(\d+),\"limit_mb\":(\d+)', logs)
ml_str = ','.join(f'{a}->{l}m' for a, l in memlimits[:4]) if memlimits else 'none'

print(f'REPORT: dur={rep[\"duration_sec\"]:.1f}s one_way={rep[\"one_way_mbps\"]:.2f}MB/s bidir={rep[\"throughput_mbps\"]:.2f}MB/s disc_out={rep[\"disconnects_outside_upgrade\"]} disc_upg={rep[\"disconnects_during_upgrade\"]} dial_err={rep[\"dial_errors_outside_upgrade\"]} peak_rss={peak_rss_mb:.1f}MiB({rss_pct:.1f}%) peak_ws={peak_ws_mb:.1f}MiB({ws_pct:.1f}%) gc_cpu={final_gc_pct}%(max={max_gc_pct}%) memlimit=[{ml_str}] samples={samples}')

errs = []
if rep['disconnects_outside_upgrade'] > 0:
    errs.append(f'disconnects_outside_upgrade={rep[\"disconnects_outside_upgrade\"]} per_proto={rep[\"per_proto\"]}')
if rep['dial_errors_outside_upgrade'] > 0:
    errs.append(f'dial_errors_outside_upgrade={rep[\"dial_errors_outside_upgrade\"]}')
if rep['throughput_mbps'] < 5.0:
    errs.append(f'throughput_mbps={rep[\"throughput_mbps\"]:.2f} < 5.0')
if peak_rss_mb >= mem_limit_mb * (max_rss_pct / 100.0):
    errs.append(f'peak_rss={peak_rss_mb:.1f}MiB ({rss_pct:.1f}%) >= {max_rss_pct}% of {mem_limit_mb}MiB')
if peak_ws_mb >= mem_limit_mb * (max_rss_pct / 100.0):
    errs.append(f'peak_ws={peak_ws_mb:.1f}MiB ({ws_pct:.1f}%) >= {max_rss_pct}% of {mem_limit_mb}MiB')
if final_gc_pct > 25:
    errs.append(f'gc_cpu_pct={final_gc_pct}% > 25%')

if errs:
    print('ASSERT_FAIL: ' + '; '.join(errs), file=sys.stderr)
    sys.exit(1)
PY")" || fail "$SCEN_NAME: assertions failed"

  echo "  [$SCEN_NAME] PASS: $RESULT_LINE"
  local SHORT_NOTE
  SHORT_NOTE="$(printf '%s' "$RESULT_LINE" | sed -n 's/.*peak_rss=\([^ ]*\) peak_ws=\([^ ]*\) gc_cpu=\([^ ]*\) memlimit=\([^ ]*\).*/rss=\1 ws=\2 gc=\3 ml=\4/p')"
  SUMMARY_NOTES="${SUMMARY_NOTES}${SCEN_NAME}(${SHORT_NOTE}) "
}

echo "[3/5] Running Scenario 1: coloc-256m..."
run_scenario "coloc-256m" "coloc" 256 "$COLOC256_SEC"

echo "[4/5] Running Scenario 2: coloc-128m..."
run_scenario "coloc-128m" "coloc" 128 "$COLOC128_SEC"

echo "[5/5] Running Scenario 3: agent-128m..."
run_scenario "agent-128m" "split" 128 "$AGENT128_SEC"

echo ""
echo "PASS: lowmem1 all 3 scenarios succeeded!"
echo "NOTE: ${SUMMARY_NOTES}"
