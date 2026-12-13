#!/usr/bin/env bash
# ALS1 访问记录统计视图端到端联调脚本：
#   - 启动真实 Master + Agent + Echo 目标容器（双域名别名 web.als1.example / api.als1.example）
#   - 创建 2 个用户与开启 access_log 的 Socks5 入站，通过 Socks5 产生真实访问日志
#   - 验证节点心跳上报 access_log_bytes > 0 与 access_log_days >= 1
#   - 验证 GET /api/settings 返回全局 access_log_total_bytes > 0
#   - 验证 GET /api/access-stats（全用户与单用户）返回按天趋势、Top 域名（按次数/按流量）、按节点分布及旧版节点 unsupported_nodes
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
ECHO_CTR="zproxy-als1-echo${SLOT_SUFFIX}"
SOCKS_PORT="${AGENT_PORT_BASE}"

cleanup_als1() {
  remote "docker rm -f $ECHO_CTR >/dev/null 2>&1 || true"
}
trap cleanup_als1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 40 $DEV_AGENT 2>&1 || true" >&2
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

echo "[1/5] Cleaning slot $ZPROXY_SLOT, building binaries, starting master + agent + echo server..."
cleanup_als1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data"
"$(dirname "$0")/build.sh" e2e-als1 >/dev/null

"$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

# 允许直连内网以便访问测试网络内的 echo 容器
remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"ALS1-Node\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

# 额外创建一个未连接过的旧节点，验证 unsupported_nodes 标注
LEGACY_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"ALS1-Legacy\",\"address\":\"198.51.100.99\"}' $BASE_URL/api/nodes")"
LEGACY_ID="$(printf '%s' "$LEGACY_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

"$(dirname "$0")/up.sh" "$DEV_AGENT"

# 启动 HTTP echo 容器（带两个不同注册域别名：alpha.example / beta.example）
remote "docker run -d --name $ECHO_CTR --network $DEV_NET \
  --network-alias web.alpha.example --network-alias api.beta.example \
  $NODE_IMAGE node -e 'require(\"http\").createServer((req,res)=>{const n=req.url.includes(\"big\")?16384:256;res.end(\"ALS1_OK_\"+\"X\".repeat(n))}).listen(18080,\"0.0.0.0\")' >/dev/null"

wait_online "$NODE_ID" || fail "agent did not come online"

echo "[2/5] Creating 2 users and Socks5 inbound (access_log=true)..."
U1_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"als1-u1\"}' $BASE_URL/api/users")"
U1_ID="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
U1_USER="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
U1_PASS="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

U2_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"als1-u2\"}' $BASE_URL/api/users")"
U2_ID="$(printf '%s' "$U2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
U2_USER="$(printf '%s' "$U2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
U2_PASS="$(printf '%s' "$U2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"socks-als1\",\"name\":\"ALS1 | Socks5\",\"protocol\":\"socks5\",\"port\":$SOCKS_PORT,\"access_log\":true,\"all_users\":true,\"settings\":{\"udp\":false}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"

wait_applied "$NODE_ID" 1 || fail "agent did not apply socks5 inbound"

echo "[3/5] Sending real proxy traffic for both users via Socks5..."
# u1 访问 web.alpha.example 3 次（小包），u2 访问 api.beta.example 1 次（大包）
for _ in 1 2 3; do
  remote "curl -fsS --socks5-hostname $U1_USER:$U1_PASS@127.0.0.1:$SOCKS_PORT http://web.alpha.example:18080/small >/dev/null" || fail "u1 socks5 request failed"
done
remote "curl -fsS --socks5-hostname $U2_USER:$U2_PASS@127.0.0.1:$SOCKS_PORT http://api.beta.example:18080/big >/dev/null" || fail "u2 socks5 request failed"

echo "[4/5] Verifying Heartbeat access_log_bytes/days and GET /api/settings total..."
for i in $(seq 1 25); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c '
import json, sys
d = json.load(sys.stdin)
st = d.get("status") or {}
sys.exit(0 if st.get("access_log_bytes", 0) > 0 and st.get("access_log_days", 0) >= 1 else 1)
'; then
    break
  fi
  [ "$i" -eq 25 ] && fail "node heartbeat did not report access_log_bytes/days: $NJ"
  sleep 1
done

SET_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/settings")"
printf '%s' "$SET_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("access_log_total_bytes", 0) > 0, f"expected access_log_total_bytes > 0: {d}"
assert d.get("access_log_nodes_reporting", 0) >= 1, f"expected reporting nodes >= 1: {d}"
print("Verified settings access_log_total_bytes:", d["access_log_total_bytes"], "nodes:", d["access_log_nodes_reporting"])
' || fail "settings access log usage check failed: $SET_JSON"

echo "[5/5] Verifying GET /api/access-stats (all users & single user)..."
ALL_STATS="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/access-stats'")"
printf '%s' "$ALL_STATS" | python3 -c "
import json, sys
d = json.load(sys.stdin)
sm = d['summary']
daily = d['daily']
nodes = d['nodes']
unsup = d['unsupported_nodes']
assert sm['count'] == 4, f'expected total count=4, got {sm}'
assert sm['domains'] >= 2, f'expected >=2 domains, got {sm}'
assert len(daily) >= 1 and daily[0]['count'] == 4, f'unexpected daily: {daily}'
by_cnt = d['top_domains_by_count']
assert len(by_cnt) >= 2 and by_cnt[0]['domain'] == 'alpha.example' and by_cnt[0]['count'] == 3, f'unexpected top_domains_by_count: {by_cnt}'
by_tr = d['top_domains_by_traffic']
assert len(by_tr) >= 2 and by_tr[0]['domain'] == 'beta.example', f'unexpected top_domains_by_traffic: {by_tr}'
assert len(nodes) == 1 and nodes[0]['node_id'] == $NODE_ID and nodes[0]['count'] == 4, f'unexpected nodes: {nodes}'
unsup_ids = [x['node_id'] for x in unsup]
assert $LEGACY_ID in unsup_ids, f'expected legacy node in unsupported_nodes: {unsup}'
print('Verified global access-stats:', sm, 'top_count[0]=', by_cnt[0]['domain'], 'top_traffic[0]=', by_tr[0]['domain'])
" || fail "global access-stats check failed: $ALL_STATS"

U1_STATS="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/access-stats?user_id=$U1_ID'")"
printf '%s' "$U1_STATS" | python3 -c '
import json, sys
d = json.load(sys.stdin)
sm = d["summary"]
assert sm["count"] == 3, f"expected u1 count=3, got {sm}"
assert sm["domains"] == 1, f"expected u1 domains=1, got {sm}"
print("Verified per-user access-stats:", sm)
' || fail "per-user access-stats check failed: $U1_STATS"

echo "PASS: ALS1 e2e completed successfully!"
