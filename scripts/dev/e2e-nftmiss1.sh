#!/usr/bin/env bash
# DIAGFIX2-A 端到端联调：缺少 nftables 时的 Snell 计量缺口与事后安装自动恢复。
# 验证流程（全部使用 zproxy- 前缀容器与独立网络，禁用 --network host）：
#   1. 在隐藏了 nft 命令的 Agent 容器中启动 Snell 入站并跑真实流量；
#   2. 断言面板 API 返回 snell_nft_missing=true 且节点状态含 Snell 计量告警，同时无端口跳跃重复告警；
#   3. 断言恢复前流量未计入用户；
#   4. 在运行中的 Agent 容器内恢复 nft 命令（不重启 Agent、不下发配置）；
#   5. 等待 Agent 退避自动恢复，断言警告清除、snell_nft_missing=false、恢复前字节不被补记；
#   6. 再跑真实流量，断言恢复后的流量准确计入对应用户。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
NFT_AGENT="zproxy-nftmiss-agent${SLOT_SUFFIX}"
NFT_MIHOMO="zproxy-nftmiss-mihomo${SLOT_SUFFIX}"
NFT_TESTER="zproxy-nftmiss-tester${SLOT_SUFFIX}"

cleanup_all() {
  remote "docker rm -f $NFT_AGENT $NFT_MIHOMO $NFT_TESTER >/dev/null 2>&1 || true"
}
trap cleanup_all EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 80 $NFT_AGENT 2>&1 || true" >&2
  echo "--- mihomo logs ---" >&2
  remote "docker logs --tail 40 $NFT_MIHOMO 2>&1 || true" >&2
  exit 1
}

wait_applied() {
  local node_id="$1"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get("revision", 0) > 0 and d.get("applied_rev") == d.get("revision") else 1)
'; then
      return 0
    fi
    sleep 1
  done
  return 1
}

get_user_stats() {
  local uid="$1"
  local ov
  ov="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/stats/overview")"
  printf '%s' "$ov" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for u in d.get('users', []):
    if u['user_id'] == $uid:
        print(u['today_up'], u['today_down'])
        sys.exit(0)
print('0 0')
"
}

run_snell_traffic() {
  remote "docker exec $NFT_TESTER sh -c '
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
      curl -fsS --max-time 8 -x socks5h://${NFT_MIHOMO}:10801 http://${DEV_MASTER}:8080/healthz >/dev/null
    done
  '"
}

echo "[1/7] Preparing binaries, agent image, and starting master..."
cleanup_all
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/nftmiss && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/nftmiss"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-nftmiss1 >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"
ZPROXY_TRAFFIC_INTERVAL_SEC=3 "$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

echo "[2/7] Creating Demo server, user, and Snell inbound..."
CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"Demo NFT Server\",\"address\":\"203.0.113.10\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

CREATE_USER="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"demo-nft-u1\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$CREATE_USER" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_PSK="$(printf '%s' "$CREATE_USER" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"

INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"demo-snell\",\"name\":\"Demo Snell\",\"protocol\":\"snell\",\"listen\":\"::\",\"port\":0,\"settings\":{\"version\":6,\"mode\":\"default\",\"ipv6\":false,\"port_range_start\":30810,\"port_range_end\":30815},\"enabled\":true}' \
  $BASE_URL/api/nodes/${NODE_ID}/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-nftmiss-plan" "$USER_ID" >/dev/null
INB_DETAIL="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/${INB_ID}")"
SNELL_PORT="$(printf '%s' "$INB_DETAIL" | python3 -c "import json,sys; d=json.load(sys.stdin); print([x['port'] for x in d['user_ports'] if x['user_id']==${USER_ID}][0])")"
echo "  snell allocated port for user ${USER_ID}: ${SNELL_PORT}"

echo "[3/7] Starting Agent container WITHOUT nft binary (moved aside before agent start)..."
remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://${DEV_MASTER}:8080
token: ${NODE_TOKEN}
data_dir: /var/lib/zproxy-agent
log_level: info
EOF"

remote "docker run -d --name $NFT_AGENT --network $DEV_NET --cap-add NET_ADMIN \
  -v $REMOTE_DIR/$ZPROXY_BIN_DIR/zproxy-agent-linux-amd64:/usr/local/bin/zproxy-agent:ro \
  -v $REMOTE_DIR/$DEVDATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v $REMOTE_DIR/$DEVDATA/agent-data:/var/lib/zproxy-agent \
  zproxy-dev-agent:local \
  sh -c '
    NFT_BIN=\$(command -v nft || true)
    if [ -n \"\$NFT_BIN\" ]; then
      echo \"\$NFT_BIN\" > /tmp/nft.origpath
      mv \"\$NFT_BIN\" /tmp/nft.hidden
    fi
    exec /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml
  ' >/dev/null"

wait_applied "$NODE_ID" || fail "agent did not apply Snell inbound config"

echo "[4/7] Verifying missing-nftables warning on API and zero port-hop retry spam..."
NODES_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes")"
printf '%s' "$NODES_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for n in d.get('nodes', []):
    if n['id'] == ${NODE_ID}:
        assert n.get('snell_nft_missing') is True, f'expected snell_nft_missing=true, got {n.get(\"snell_nft_missing\")}'
        sys.exit(0)
raise SystemExit('node not found')
" || fail "GET /api/nodes missing snell_nft_missing=true"

STATUS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/${NODE_ID}/status")"
printf '%s' "$STATUS_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
errs = (d.get("config_result") or {}).get("errors") or []
assert any("snell traffic accounting unavailable" in e.get("error", "").lower() for e in errs), f"missing snell nft warning in status: {errs}"
' || fail "GET /api/nodes/${NODE_ID}/status missing snell nft warning"

AGENT_LOGS_PRE="$(remote "docker logs $NFT_AGENT 2>&1 || true")"
if printf '%s' "$AGENT_LOGS_PRE" | grep -q "retry pending nft port hops failed"; then
  fail "unexpected 'retry pending nft port hops failed' log when no port hops configured"
fi

echo "[5/7] Running Snell traffic BEFORE nft recovery (must connect, must NOT be accounted)..."
remote "cat > $DEVDATA/nftmiss/mihomo.yaml <<EOF
log-level: warning
allow-lan: true
listeners:
  - name: in-a
    type: socks
    port: 10801
    listen: 0.0.0.0
    udp: true
    proxy: out-a
proxies:
  - name: out-a
    type: snell
    server: ${NFT_AGENT}
    port: ${SNELL_PORT}
    psk: \"${USER_PSK}\"
    version: 6
    udp: true
EOF"

remote "docker run -d --name $NFT_MIHOMO --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/nftmiss/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE >/dev/null"
remote "docker run -d --name $NFT_TESTER --network $DEV_NET alpine:3.21 sleep 300 >/dev/null"
remote "docker exec $NFT_TESTER sh -c 'apk add --no-cache -q curl >/dev/null'"
sleep 2

run_snell_traffic || fail "Snell traffic before nft recovery failed to connect"
sleep 5
read -r PRE_UP PRE_DOWN < <(get_user_stats "$USER_ID")
if [ "$PRE_UP" -ne 0 ] || [ "$PRE_DOWN" -ne 0 ]; then
  fail "expected 0 accounted traffic while nft is missing, got up=$PRE_UP down=$PRE_DOWN"
fi
echo "  Confirmed: Snell connected, pre-recovery traffic=0/0, API warning present, no port-hop spam."

echo "[6/7] Restoring nft binary inside running Agent container (no restart, no config push)..."
remote "docker exec $NFT_AGENT sh -c 'ORIG=\$(cat /tmp/nft.origpath) && mv /tmp/nft.hidden \"\$ORIG\" && command -v nft'"

# 默认恢复退避起始 30 秒，轮询最多 50 秒等待自动恢复与警告清除
RECOVERED=0
for i in $(seq 1 50); do
  NODES_AFTER="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes")"
  if printf '%s' "$NODES_AFTER" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for n in d.get('nodes', []):
    if n['id'] == ${NODE_ID}:
        sys.exit(0 if not n.get('snell_nft_missing') else 1)
sys.exit(1)
"; then
    RECOVERED=1
    break
  fi
  sleep 1
done
[ "$RECOVERED" -eq 1 ] || fail "Agent did not auto-recover nftables within 50s"

# 确认恢复前的字节未被补记
sleep 5
read -r BASE_UP BASE_DOWN < <(get_user_stats "$USER_ID")
if [ "$BASE_UP" -ne 0 ] || [ "$BASE_DOWN" -ne 0 ]; then
  fail "pre-recovery bytes should not be accounted after recovery, got up=$BASE_UP down=$BASE_DOWN"
fi

echo "[7/7] Running Snell traffic AFTER auto-recovery (must be accounted to user)..."
run_snell_traffic || fail "Snell traffic after nft recovery failed"

ACCOUNTED=0
for i in $(seq 1 15); do
  read -r POST_UP POST_DOWN < <(get_user_stats "$USER_ID")
  if [ "$POST_UP" -gt 0 ] && [ "$POST_DOWN" -gt 0 ]; then
    ACCOUNTED=1
    break
  fi
  sleep 1
done
[ "$ACCOUNTED" -eq 1 ] || fail "post-recovery Snell traffic was not accounted (up=${POST_UP:-0}, down=${POST_DOWN:-0})"

echo "PASS: e2e-nftmiss1 (auto-recovered without restart/push; pre=0/0, post=${POST_UP}/${POST_DOWN})"
