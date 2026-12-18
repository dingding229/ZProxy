#!/usr/bin/env bash
# SNA1 回归：snell-server 位于 0700 目录且文件 0700（通过 snell_server_v6_path 指定），
# 同时 Agent data_dir 为 0700，开启 Snell 访问日志后：
# 1) Agent 不修改原二进制/目录和 data_dir 的 0700 权限；
# 2) 自动复制可执行副本到 snell-audit/<sha256>/snell-v6 并把审计配置放到可穿越目录；
# 3) Snell v6 流量正常连通且 /api/users/{id}/access 记录到 Snell 访问日志条目。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
SNA1_DIR="$DEVDATA/sna1"
AGENT_CTR="zproxy-sna1-agent${SLOT_SUFFIX}"
ECHO_CTR="zproxy-sna1-echo${SLOT_SUFFIX}"
MH_CTR="zproxy-sna1-mihomo${SLOT_SUFFIX}"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
ZPROXY_ARCH="${ZPROXY_ARCH:-amd64}"

cleanup_sna1() {
  remote "docker rm -f $MH_CTR $ECHO_CTR $AGENT_CTR >/dev/null 2>&1 || true"
}
trap cleanup_sna1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 30 $DEV_MASTER 2>&1 || true" >&2
  echo "--- sna1 agent logs ---" >&2
  remote "docker logs --tail 60 $AGENT_CTR 2>&1 || true" >&2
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

echo "[1/5] Cleaning slot $ZPROXY_SLOT, building snell_bundled binaries, starting master + echo..."
cleanup_sna1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $SNA1_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $SNA1_DIR"
ZPROXY_BUILD_TAGS="snell_bundled" "$(dirname "$0")/build.sh" e2e-sna1 >/dev/null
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

remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"SNA1-Node\",\"address\":\"$AGENT_CTR\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

# 1. 先从内置包把真实 snell-server-v6 提取到宿主机，放进容器内 0700 目录（文件 0700），
#    并把 /var/lib/zproxy-agent 设为 0700，完整复现生产 Debian 12 现场！
remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
snell_server_v6_path: /opt/snell-restricted/snell-v6
# Simulate an inaccessible OpenWrt extraction ancestor in this container.
snell_extract_dir: /opt/snell-restricted/lib/zproxy-agent/snell
log:
  level: info
EOF"

# 构造启动命令：从 zproxy-agent 静态二进制同目录里的 bundled 拷贝方式：先用一次性容器触发解压拿到真 snell-server-v6，再放入 0700 目录启动正式 Agent
remote "docker run -d --name $AGENT_CTR --network $DEV_NET --cap-add NET_ADMIN \
  -e ZPROXY_ONLINE_IP_REPORT_SEC=2 \
  --sysctl net.netfilter.nf_conntrack_acct=1 \
  --sysctl net.netfilter.nf_conntrack_timestamp=1 \
  --sysctl net.netfilter.nf_conntrack_tcp_timeout_time_wait=2 \
  --sysctl net.netfilter.nf_conntrack_tcp_timeout_close=2 \
  -v \"\$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-$ZPROXY_ARCH:/usr/local/bin/zproxy-agent:ro\" \
  -v \"\$(pwd)/$DEVDATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro\" \
  -v \"\$(pwd)/internal/agent/snell/bundled/bin/linux_$ZPROXY_ARCH/snell-server-v6:/tmp/snell-v6-src:ro\" \
  zproxy-dev-agent:local sh -c '
    mkdir -p /opt/snell-restricted /var/lib/zproxy-agent &&
    cp /tmp/snell-v6-src /opt/snell-restricted/snell-v6 &&
    chmod 0700 /opt/snell-restricted /opt/snell-restricted/snell-v6 /var/lib/zproxy-agent &&
    exec /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml
  ' >/dev/null"

remote "docker run -d --name $ECHO_CTR --network $DEV_NET --network-alias web.sna1.example \
  node:22-bookworm node -e 'require(\"http\").createServer((req,res)=>{if(req.url===\"/slow\"){setTimeout(()=>res.end(\"SNA1_SLOW_OK\"),3500)}else{res.end(\"SNA1_OK_\"+\"A\".repeat(2048))}}).listen(18080,\"0.0.0.0\")' >/dev/null"

wait_online "$NODE_ID" || fail "sna1 agent did not come online"

echo "[2/5] Creating user + Snell v6 inbound (access_log=true)..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"sna1-user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_PSK="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"

SNELL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"snell-sna1\",\"name\":\"SNA1 | Snell\",\"protocol\":\"snell\",\"port\":0,\"access_log\":true,\"settings\":{\"version\":6,\"mode\":\"default\",\"port_range_start\":35200,\"port_range_end\":35205}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
SNELL_ID="$(printf '%s' "$SNELL_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-sna1-plan" "$USER_ID" >/dev/null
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

wait_applied "$NODE_ID" 1 || fail "sna1 inbound did not apply"

echo "[3/5] Sending traffic via mihomo Snell v6 -> web.sna1.example:18080..."
remote "cat > $SNA1_DIR/mihomo.yaml <<EOF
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
listeners:
  - name: socks-snell
    type: socks
    port: 10806
    listen: 0.0.0.0
    proxy: snell-out
EOF
docker run -d --name $MH_CTR --network $DEV_NET \
  -v \"\$(pwd)/$SNA1_DIR/mihomo.yaml:/root/.config/mihomo/config.yaml:ro\" \
  $MIHOMO_IMAGE -d /root/.config/mihomo >/dev/null"

SNELL_OK=0
for i in $(seq 1 15); do
  OUT="$(remote "docker run --rm --network $DEV_NET node:22-bookworm curl -fsS --max-time 8 --proxy socks5h://$MH_CTR:10806 http://web.sna1.example:18080/sna1 2>/dev/null" || true)"
  if printf '%s' "$OUT" | grep -q "SNA1_OK_"; then SNELL_OK=1; break; fi
  sleep 1
done
[ "$SNELL_OK" = "1" ] || fail "Snell v6 traffic failed under 0700 binary dir + 0700 data_dir"

MH_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $MH_CTR")"
[ -n "$MH_IP" ] || fail "failed to get mihomo IP"
# Keep a Snell connection open >2s so periodic sampling records the sole client IP before flow completion
SLOW_OUT="$(remote "docker run --rm --network $DEV_NET node:22-bookworm curl -fsS --max-time 12 --proxy socks5h://$MH_CTR:10806 http://web.sna1.example:18080/slow 2>/dev/null" || true)"
[ "$SLOW_OUT" = "SNA1_SLOW_OK" ] || fail "Snell v6 /slow request failed: $SLOW_OUT"

echo "[4/5] Verifying original 0700 permissions were NOT modified..."
PERMS="$(remote "docker exec $AGENT_CTR stat -c '%a' /opt/snell-restricted /opt/snell-restricted/snell-v6 /var/lib/zproxy-agent | tr '\n' ' ' | sed 's/ $//'")"
[ "$PERMS" = "700 700 700" ] || fail "expected original paths to remain 700 700 700, got: $PERMS"

remote "docker exec $AGENT_CTR sh -ec 'test -x /var/lib/zproxy-agent-audit/.exec/*/snell-v6'" || fail "missing safe Snell audit fallback"
echo "  [OK] PRODFIX: alternate executable selected, restricted ancestor still 0700"

echo "[5/5] Verifying Snell audit access log entry (with non-empty source=$MH_IP) appears in /api/users/$USER_ID/access..."
FOUND=0
for i in $(seq 1 15); do
  ACCESS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER_ID/access?group_by=none&limit=50'")"
  if printf '%s' "$ACCESS_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for e in (d.get('entries') or []):
    if e.get('inbound') == 'snell-sna1' and 'web.sna1.example' in (e.get('destination') or '') and e.get('source') == '$MH_IP':
        sys.exit(0)
sys.exit(1)
"; then
    FOUND=1
    break
  fi
  sleep 1
done
[ "$FOUND" = "1" ] || fail "Snell access log entry with source=$MH_IP not found in /api/users/$USER_ID/access: $ACCESS_JSON"

echo "PASS: SNA1 e2e passed (0700 snell_server_v6_path + 0700 data_dir -> Snell works & audit log recorded without chmodding user paths)"
