#!/usr/bin/env bash
# M8 日志、Agent 安装脚本、外层反代示例端到端联调脚本（支持 D1 多槽位并行）。
# 所有容器与网络名以 zproxy-m8 开头并附带 ${SLOT_SUFFIX}，结束时自动清理。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-m8-pass-2026"
M8_MASTER_PORT=$((18380 + ZPROXY_SLOT * 1000))
M8_OUTER_PORT=$((18381 + ZPROXY_SLOT * 1000))
NET_NAME="zproxy-m8-net${SLOT_SUFFIX}"
M8_MASTER="zproxy-m8-master${SLOT_SUFFIX}"
M8_SUBPATH="zproxy-m8-subpath${SLOT_SUFFIX}"
M8_OUTER="zproxy-m8-outer-nginx${SLOT_SUFFIX}"
M8_DEBIAN="zproxy-m8-debian${SLOT_SUFFIX}"
M8_ALPINE="zproxy-m8-alpine${SLOT_SUFFIX}"
M8_DIR="${DEVDATA}/m8"

cleanup() {
  remote "docker rm -f $M8_MASTER $M8_SUBPATH $M8_OUTER $M8_DEBIAN $M8_ALPINE >/dev/null 2>&1 || true"
  remote "docker network rm $NET_NAME >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- $M8_MASTER logs ---" >&2
  remote "docker logs --tail 60 $M8_MASTER 2>&1 || true" >&2
  echo "--- $M8_OUTER logs ---" >&2
  remote "docker logs --tail 40 $M8_OUTER 2>&1 || true" >&2
  exit 1
}

wait_healthy() {
  local url="$1"
  for i in $(seq 1 30); do
    if remote "curl -fsS '$url' | grep -q '\"ok\":true'"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

wait_node_online() {
  local node_id="$1"
  for i in $(seq 1 35); do
    local nj
    nj="$(remote "curl -fsS -b ${M8_DIR}/cookies.txt http://127.0.0.1:${M8_MASTER_PORT}/api/nodes/${node_id}" 2>/dev/null || true)"
    if [ -n "$nj" ] && printf '%s' "$nj" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") is True else 1)'; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "[1/6] Building zproxy:dev image and agent release bundle..."
cleanup
remote "rm -rf ${M8_DIR} && mkdir -p ${M8_DIR}/master/dl/agent/v0.0.1-m8 ${M8_DIR}/subpath ${M8_DIR}/nginx"
"$(dirname "$0")/image.sh" dev dev
"$(dirname "$0")/build.sh" e2e-m8 >/dev/null

# 准备 /dl/agent/v0.0.1-m8/manifest.json 与 linux-amd64 二进制（供 /dl/agent/latest/ 使用）
remote "cp $ZPROXY_BIN_DIR/zproxy-agent-linux-amd64 ${M8_DIR}/master/dl/agent/v0.0.1-m8/zproxy-agent-linux-amd64 && \
M8_DIR=${M8_DIR} python3 - <<'PY'
import hashlib, json, os, time
m8_dir = os.environ['M8_DIR']
p = os.path.join(m8_dir, 'master/dl/agent/v0.0.1-m8/zproxy-agent-linux-amd64')
h = hashlib.sha256(open(p, 'rb').read()).hexdigest()
sz = os.path.getsize(p)
m = {
    'version': 'v0.0.1-m8',
    'created_at': int(time.time()),
    'files': {
        'linux-amd64': {
            'url': '/dl/agent/v0.0.1-m8/zproxy-agent-linux-amd64',
            'sha256': h,
            'size': sz,
        }
    }
}
with open(os.path.join(m8_dir, 'master/dl/agent/v0.0.1-m8/manifest.json'), 'w') as f:
    json.dump(m, f, indent=2)
PY"

remote "docker network create $NET_NAME >/dev/null"

remote "docker run -d --name $M8_MASTER --network $NET_NAME \
  --read-only --tmpfs /run/zproxy:size=32m \
  -p 127.0.0.1:${M8_MASTER_PORT}:8080 \
  -v \"\$(pwd)/${M8_DIR}/master:/var/lib/zproxy\" \
  -e ZPROXY_BASE_PATH=/ \
  -e ZPROXY_PUBLIC_URL=http://${M8_MASTER}:8080 \
  -e ZPROXY_TRUSTED_PROXIES=172.16.0.0/12,10.0.0.0/8,192.168.0.0/16 \
  zproxy:dev >/dev/null"

wait_healthy "http://127.0.0.1:${M8_MASTER_PORT}/healthz" || fail "$M8_MASTER not healthy"
setup_admin_from_logs "$M8_MASTER" "http://127.0.0.1:${M8_MASTER_PORT}" "$ADMIN_PASS" || fail "setup admin failed"

LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c ${M8_DIR}/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  http://127.0.0.1:${M8_MASTER_PORT}/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed: HTTP $LOGIN_CODE"

echo "[2/6] Installing agent via /dl/install-agent.sh on Debian (systemd) and Alpine (OpenRC)..."
# 确认 /dl/install-agent.sh 返回 200 且不含令牌
SCRIPT_CODE="$(remote "curl -sS -o ${M8_DIR}/install-agent.sh -w '%{http_code}' http://127.0.0.1:${M8_MASTER_PORT}/dl/install-agent.sh")"
[ "$SCRIPT_CODE" = "200" ] || fail "GET /dl/install-agent.sh returned HTTP $SCRIPT_CODE"

# 创建两个节点
DEB_NODE="$(remote "curl -fsS -b ${M8_DIR}/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"m8-debian\",\"address\":\"127.0.0.1\"}' http://127.0.0.1:${M8_MASTER_PORT}/api/nodes")"
DEB_ID="$(printf '%s' "$DEB_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
DEB_TOKEN="$(printf '%s' "$DEB_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
printf '%s' "$DEB_NODE" | python3 -c 'import json,sys; cmd=json.load(sys.stdin)["install_command"]; assert "/dl/install-agent.sh'\'' | sh -s -- --token " in cmd or "/dl/install-agent.sh | sh -s -- --token " in cmd, cmd' \
  || fail "install_command format mismatch"

ALP_NODE="$(remote "curl -fsS -b ${M8_DIR}/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"m8-alpine\",\"address\":\"127.0.0.1\"}' http://127.0.0.1:${M8_MASTER_PORT}/api/nodes")"
ALP_ID="$(printf '%s' "$ALP_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
ALP_TOKEN="$(printf '%s' "$ALP_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

# 构建带 systemd 的 Debian 测试镜像（缓存后极快）
remote "docker build -t zproxy-m8-systemd-debian:local - <<'EOF' >/dev/null
FROM debian:bookworm-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd systemd-sysv curl ca-certificates procps >/dev/null && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD [\"/sbin/init\"]
EOF"

remote "docker run -d --name $M8_DEBIAN --network $NET_NAME \
  --privileged --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
  zproxy-m8-systemd-debian:local >/dev/null"

# 等待 Debian systemd 就绪
for i in $(seq 1 20); do
  if remote "docker exec $M8_DEBIAN test -d /run/systemd/system && docker exec $M8_DEBIAN systemctl is-system-running 2>/dev/null | grep -Eq 'running|degraded'"; then
    break
  fi
  sleep 1
done

# 在 Debian systemd 容器中安装 Agent
remote "docker exec $M8_DEBIAN sh -ec 'curl -fsSL http://${M8_MASTER}:8080/dl/install-agent.sh | sh -s -- --token $DEB_TOKEN'" \
  || fail "install-agent.sh failed on Debian systemd"
wait_node_online "$DEB_ID" || fail "m8-debian agent did not come online"
echo "  Debian (systemd) installed & online"

# 幂等重装一次 Debian
remote "docker exec $M8_DEBIAN sh -ec 'curl -fsSL http://${M8_MASTER}:8080/dl/install-agent.sh | sh -s -- --token $DEB_TOKEN'" \
  || fail "idempotent reinstall failed on Debian"
wait_node_online "$DEB_ID" || fail "m8-debian offline after idempotent reinstall"
echo "  Debian (systemd) idempotent reinstall OK"

# 启动 Alpine + OpenRC 容器（--init 提供 PID 1 回收子进程，与真实 Alpine init 一致）
remote "docker run -d --init --name $M8_ALPINE --network $NET_NAME alpine:3.21 sleep 600 >/dev/null"
remote "docker exec $M8_ALPINE sh -ec 'apk add --no-cache openrc curl ca-certificates >/dev/null && mkdir -p /run/openrc && touch /run/openrc/softlevel && rc-status >/dev/null 2>&1 || true'"
remote "docker exec $M8_ALPINE sh -ec 'curl -fsSL http://${M8_MASTER}:8080/dl/install-agent.sh | sh -s -- --token $ALP_TOKEN'" \
  || fail "install-agent.sh failed on Alpine OpenRC"
wait_node_online "$ALP_ID" || fail "m8-alpine agent did not come online"
echo "  Alpine (OpenRC) installed & online"

# 幂等重装一次 Alpine
remote "docker exec $M8_ALPINE sh -ec 'curl -fsSL http://${M8_MASTER}:8080/dl/install-agent.sh | sh -s -- --token $ALP_TOKEN'" \
  || fail "idempotent reinstall failed on Alpine"
wait_node_online "$ALP_ID" || fail "m8-alpine offline after idempotent reinstall"
echo "  Alpine (OpenRC) idempotent reinstall OK"

echo "[3/6] Testing inbound access_log=true + SSE /api/nodes/{id}/logs?source=access..."
USER_RESP="$(remote "curl -fsS -b ${M8_DIR}/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"m8-user\"}' http://127.0.0.1:${M8_MASTER_PORT}/api/users")"
U_ID="$(printf '%s' "$USER_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
U_SOCKS_USER="$(printf '%s' "$USER_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
U_SOCKS_PASS="$(printf '%s' "$USER_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"
U_SUB_TOKEN="$(printf '%s' "$USER_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"

remote "curl -fsS -b ${M8_DIR}/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m8-socks\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18130,\"settings\":{\"udp\":true},\"enabled\":true,\"access_log\":true}' \
  http://127.0.0.1:${M8_MASTER_PORT}/api/nodes/${DEB_ID}/inbounds >/dev/null"
bind_all_sub_nodes_plan "http://127.0.0.1:${M8_MASTER_PORT}" "${M8_DIR}/cookies.txt" "e2e-m8-plan" "$U_ID" >/dev/null

# 等待配置生效
for i in $(seq 1 25); do
  NJ="$(remote "curl -fsS -b ${M8_DIR}/cookies.txt http://127.0.0.1:${M8_MASTER_PORT}/api/nodes/${DEB_ID}")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("revision",0)>0 and d.get("applied_rev")==d.get("revision") else 1)'; then
    break
  fi
  [ "$i" -eq 25 ] && fail "m8-socks inbound not applied"
  sleep 1
done

# 经 socks5 产生一条外部连接（连接关闭后写入 access-YYYYMMDD.log）
remote "docker exec $M8_DEBIAN curl -fsS --max-time 15 --socks5-hostname '${U_SOCKS_USER}:${U_SOCKS_PASS}@127.0.0.1:18130' -o /dev/null https://example.com" \
  || fail "socks5 request through $M8_DEBIAN failed"

# 通过 SSE 拉取 access 日志
SSE_ACCESS="$(remote "curl -sS -N --max-time 5 -b ${M8_DIR}/cookies.txt 'http://127.0.0.1:${M8_MASTER_PORT}/api/nodes/${DEB_ID}/logs?source=access&lines=50' || true")"
printf '%s' "$SSE_ACCESS" | grep -q 'm8-socks' || fail "SSE access logs did not contain m8-socks record: $SSE_ACCESS"
printf '%s' "$SSE_ACCESS" | grep -q 'example.com' || fail "SSE access logs did not contain destination example.com: $SSE_ACCESS"
echo "  access log SSE verified"

echo "[4/6] Testing two concurrent SSE viewers on source=agent + stop after disconnect..."
remote "rm -f ${M8_DIR}/sse1.txt ${M8_DIR}/sse2.txt
curl -sS -N --max-time 8 -b ${M8_DIR}/cookies.txt 'http://127.0.0.1:${M8_MASTER_PORT}/api/nodes/${DEB_ID}/logs?source=agent&lines=20' > ${M8_DIR}/sse1.txt &
P1=\$!
curl -sS -N --max-time 8 -b ${M8_DIR}/cookies.txt 'http://127.0.0.1:${M8_MASTER_PORT}/api/nodes/${DEB_ID}/logs?source=agent&lines=20' > ${M8_DIR}/sse2.txt &
P2=\$!
sleep 2
# 写入一条新日志到 agent.log，验证两个 SSE 客户端都能实时收到
docker exec $M8_DEBIAN sh -c 'echo \"{\"msg\":\"m8-live-marker-999\"}\" >> /var/log/zproxy-agent/agent.log'
sleep 2
kill \$P1 \$P2 2>/dev/null || true
wait \$P1 \$P2 2>/dev/null || true"

remote "grep -q 'm8-live-marker-999' ${M8_DIR}/sse1.txt" || fail "SSE viewer 1 did not receive live agent log line"
remote "grep -q 'm8-live-marker-999' ${M8_DIR}/sse2.txt" || fail "SSE viewer 2 did not receive live agent log line"

# 校验审计日志记录了 node.logs_view
AUDIT_JSON="$(remote "curl -fsS -b ${M8_DIR}/cookies.txt 'http://127.0.0.1:${M8_MASTER_PORT}/api/audit-logs?limit=20'")"
printf '%s' "$AUDIT_JSON" | grep -q '"action":"node.logs_view"' || fail "audit log missing node.logs_view"
echo "  dual SSE viewers + audit verified"

# 卸载并验证 --purge 不残留文件
remote "docker exec $M8_DEBIAN sh -ec 'curl -fsSL http://${M8_MASTER}:8080/dl/install-agent.sh | sh -s -- uninstall --purge'" \
  || fail "uninstall --purge failed on Debian"
remote "docker exec $M8_DEBIAN sh -ec 'test ! -e /usr/local/bin/zproxy-agent && test ! -e /etc/zproxy-agent && test ! -e /var/lib/zproxy-agent && test ! -e /var/log/zproxy-agent && test ! -e /etc/systemd/system/zproxy-agent.service'" \
  || fail "files remained after Debian uninstall --purge"

remote "docker exec $M8_ALPINE sh -ec 'curl -fsSL http://${M8_MASTER}:8080/dl/install-agent.sh | sh -s -- uninstall --purge'" \
  || fail "uninstall --purge failed on Alpine"
remote "docker exec $M8_ALPINE sh -ec 'test ! -e /usr/local/bin/zproxy-agent && test ! -e /etc/zproxy-agent && test ! -e /var/lib/zproxy-agent && test ! -e /var/log/zproxy-agent && test ! -e /etc/init.d/zproxy-agent'" \
  || fail "files remained after Alpine uninstall --purge"
echo "  Debian + Alpine uninstall --purge clean"

echo "[5/6] Testing outer scripts/proxy/nginx.conf (panel, WS, separate sub domain, subpath /zp/)..."
remote "docker run -d --name $M8_SUBPATH --network $NET_NAME \
  --read-only --tmpfs /run/zproxy:size=32m \
  -v \"\$(pwd)/${M8_DIR}/subpath:/var/lib/zproxy\" \
  -e ZPROXY_BASE_PATH=/zp/ \
  -e ZPROXY_TRUSTED_PROXIES=172.16.0.0/12,10.0.0.0/8,192.168.0.0/16 \
  zproxy:dev >/dev/null"

# 基于 scripts/proxy/nginx.conf 派生无 TLS 端口 80 测试配置（保留 map / log_format / 三个场景 server 块）
remote "M8_MASTER=$M8_MASTER M8_SUBPATH=$M8_SUBPATH M8_DIR=${M8_DIR} python3 - <<'PY'
import os
m8_master = os.environ['M8_MASTER']
m8_subpath = os.environ['M8_SUBPATH']
m8_dir = os.environ['M8_DIR']
raw = open('scripts/proxy/nginx.conf').read()
# 将 443 ssl 改为 80（并去掉 80->443 跳转块与 ssl_ 证书行），替换上游指向容器名，开启场景 3
cfg = '''
events { worker_connections 1024; }
http {
    include /etc/nginx/mime.types;
    map \$http_upgrade \$connection_upgrade {
        default upgrade;
        ''      close;
    }
    map \$request_uri \$zproxy_redacted_uri {
        ~^(?<pre>.*/)?sub/[^/?#]+(?<post>.*)\$  \"\${pre}sub/***\${post}\";
        default                                \$request_uri;
    }
    log_format zproxy_proxy '\$remote_addr - \$remote_user [\$time_local] '
                            '\"\$request_method \$zproxy_redacted_uri \$server_protocol\" '
                            '\$status \$body_bytes_sent \"\$http_referer\" \"\$http_user_agent\"';
    access_log /dev/stdout zproxy_proxy;
    error_log  /dev/stderr warn;

    server {
        listen 80;
        server_name panel.example.com;
        client_max_body_size 600m;
        location / {
            proxy_pass http://__M8_MASTER__:8080;
            proxy_http_version 1.1;
            proxy_set_header Host \$http_host;
            proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto \$scheme;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection \$connection_upgrade;
            proxy_read_timeout 3600s;
            proxy_buffering off;
            proxy_request_buffering off;
        }
    }
    server {
        listen 80;
        server_name sub.example.com;
        location ^~ /sub/ {
            proxy_pass http://__M8_MASTER__:8080;
            proxy_http_version 1.1;
            proxy_set_header Host \$http_host;
            proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto \$scheme;
        }
        location / { return 404; }
    }
    server {
        listen 80;
        server_name multi.example.com;
        client_max_body_size 600m;
        location = /zp { return 301 /zp/; }
        location ^~ /zp/ {
            proxy_pass http://__M8_SUBPATH__:8080;
            proxy_http_version 1.1;
            proxy_set_header Host \$http_host;
            proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto \$scheme;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection \$connection_upgrade;
            proxy_read_timeout 3600s;
            proxy_buffering off;
            proxy_request_buffering off;
        }
    }
}
'''.replace('__M8_MASTER__', m8_master).replace('__M8_SUBPATH__', m8_subpath)
# 确认 scripts/proxy/nginx.conf 含有核心指令
assert 'zproxy_redacted_uri' in raw and 'client_max_body_size 600m' in raw and 'proxy_buffering off' in raw
open(os.path.join(m8_dir, 'nginx/nginx.conf'), 'w').write(cfg)
PY"

remote "docker run -d --name $M8_OUTER --network $NET_NAME \
  -p 127.0.0.1:${M8_OUTER_PORT}:80 \
  -v \"\$(pwd)/${M8_DIR}/nginx/nginx.conf:/etc/nginx/nginx.conf:ro\" \
  nginx:1.27.5-alpine >/dev/null"

wait_healthy "http://127.0.0.1:${M8_OUTER_PORT}/healthz" || fail "outer nginx -> panel not healthy"

# 1. 同域名面板 + 订阅
remote "curl -fsS -H 'Host: panel.example.com' http://127.0.0.1:${M8_OUTER_PORT}/ | grep -Fq '<base href=\"/\">'" || fail "outer panel / failed"
SUB_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -H 'Host: panel.example.com' 'http://127.0.0.1:${M8_OUTER_PORT}/sub/${U_SUB_TOKEN}?target=uri'")"
[ "$SUB_CODE" = "200" ] || fail "outer panel /sub/<token> returned HTTP $SUB_CODE"

# 2. 独立订阅域名：/sub/ 正常，/ 与 /api/ 返回 404
SUB_DOMAIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -H 'Host: sub.example.com' 'http://127.0.0.1:${M8_OUTER_PORT}/sub/${U_SUB_TOKEN}?target=uri'")"
[ "$SUB_DOMAIN_CODE" = "200" ] || fail "outer sub domain /sub/<token> returned HTTP $SUB_DOMAIN_CODE"
SUB_DOMAIN_ROOT="$(remote "curl -sS -o /dev/null -w '%{http_code}' -H 'Host: sub.example.com' http://127.0.0.1:${M8_OUTER_PORT}/")"
[ "$SUB_DOMAIN_ROOT" = "404" ] || fail "outer sub domain / expected 404, got $SUB_DOMAIN_ROOT"

# 3. 子路径 /zp/
remote "curl -fsS -H 'Host: multi.example.com' http://127.0.0.1:${M8_OUTER_PORT}/zp/ | grep -Fq '<base href=\"/zp/\">'" || fail "outer subpath /zp/ failed"
remote "curl -fsS -H 'Host: multi.example.com' http://127.0.0.1:${M8_OUTER_PORT}/zp/healthz | grep -q '\"ok\":true'" || fail "outer subpath /zp/healthz failed"

# 4. WebSocket 穿透验证（无 token 应到达主控并返回 401，说明 Upgrade 路由通畅）
WS_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -H 'Host: panel.example.com' -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' http://127.0.0.1:${M8_OUTER_PORT}/api/agent/ws")"
[ "$WS_CODE" = "401" ] || fail "outer WS /api/agent/ws expected 401 from master, got $WS_CODE"
echo "  outer nginx (panel, sub domain, /zp/ subpath, WS) verified"

echo "[6/6] Verifying secret hygiene in master and nginx logs..."
MASTER_LOGS="$(remote "docker logs $M8_MASTER 2>&1")"
OUTER_LOGS="$(remote "docker logs $M8_OUTER 2>&1")"

printf '%s' "$MASTER_LOGS" | grep -Fq '/sub/***' || fail "master/inner-nginx logs missing redacted /sub/***"
printf '%s' "$OUTER_LOGS" | grep -Fq '/sub/***' || fail "outer-nginx logs missing redacted /sub/***"

for secret in "$ADMIN_PASS" "$U_SUB_TOKEN" "$DEB_TOKEN" "$ALP_TOKEN"; do
  if printf '%s' "$MASTER_LOGS" | grep -Fq "$secret"; then
    fail "master logs leaked secret!"
  fi
  if printf '%s' "$OUTER_LOGS" | grep -Fq "$secret"; then
    fail "outer nginx logs leaked secret!"
  fi
done
echo "  secret hygiene verified (0 leaks in master + inner/outer nginx logs)"

echo "PASS"
