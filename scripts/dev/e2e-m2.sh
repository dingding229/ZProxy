#!/usr/bin/env bash
# M2 端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 可重复运行，开始前自动清理上一次的环境。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 60 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 60 $DEV_AGENT 2>&1 || true" >&2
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

get_user_down() {
  local uid="$1"
  local ov
  ov="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/stats/overview")"
  printf '%s' "$ov" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for u in d.get('users', []):
    if u['user_id'] == $uid:
        print(u['today_down'])
        sys.exit(0)
print(0)
"
}

echo "[1/8] Cleaning previous env, building, starting master & agent..."
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-m2 >/dev/null
"$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed: HTTP $LOGIN_CODE"

CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-m2-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: debug
EOF"
"$(dirname "$0")/up.sh" $DEV_AGENT

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/8] Creating users A and B, and socks5 inbound on port $AGENT_PORT_BASE..."
USER_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"user-a\",\"note\":\"e2e\"}' $BASE_URL/api/users")"
USER_B="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"user-b\",\"note\":\"e2e\"}' $BASE_URL/api/users")"

A_ID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
A_USER="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
A_PASS="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

B_ID="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
B_USER="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
B_PASS="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"socks-main\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":$AGENT_PORT_BASE,\"settings\":{\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-m2-plan" "$A_ID" "$B_ID" >/dev/null

echo "[3/8] Waiting for applied_rev == revision..."
wait_applied "$NODE_ID" || fail "config was not applied"

echo "[4/8] Testing socks5 download (5,000,000 bytes) with user A and wrong-password rejection..."
remote "curl -fsS --max-time 60 --socks5-hostname '$A_USER:$A_PASS@127.0.0.1:$AGENT_PORT_BASE' -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
  || fail "socks5 download with user A failed"

if remote "curl -fsS --max-time 15 --socks5-hostname '$A_USER:wrongpassword@127.0.0.1:$AGENT_PORT_BASE' -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "wrong password should have been rejected"
fi

echo "[5/8] Waiting for traffic report and verifying user A/B stats (ratio 1.0-1.05)..."
A_DOWN=0
for i in $(seq 1 45); do
  A_DOWN="$(get_user_down "$A_ID")"
  if [ "$A_DOWN" -ge 5000000 ]; then
    break
  fi
  sleep 1
done
B_DOWN="$(get_user_down "$B_ID")"
echo "  user A today_down=$A_DOWN, user B today_down=$B_DOWN"
[ "$A_DOWN" -ge 5000000 ] && [ "$A_DOWN" -le 5250000 ] || fail "user A today_down=$A_DOWN out of expected [5000000, 5250000]"
[ "$B_DOWN" -eq 0 ] || fail "user B today_down=$B_DOWN, expected 0"

echo "[6/8] Disabling user A and verifying A fails while B succeeds..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"enabled\":false}' $BASE_URL/api/users/$A_ID >/dev/null"
wait_applied "$NODE_ID" || fail "disable user A config not applied"

if remote "curl -fsS --max-time 15 --socks5-hostname '$A_USER:$A_PASS@127.0.0.1:$AGENT_PORT_BASE' -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "disabled user A should not be able to connect"
fi
remote "curl -fsS --max-time 30 --socks5-hostname '$B_USER:$B_PASS@127.0.0.1:$AGENT_PORT_BASE' -o /dev/null 'https://speed.cloudflare.com/__down?bytes=1000'" \
  || fail "enabled user B should be able to connect"

echo "[7/8] Testing pending traffic persistence across agent restart (download 2MB then restart immediately)..."
# 等待刚才 1000B 上报或直接记录基线
B_BEFORE="$(get_user_down "$B_ID")"
remote "curl -fsS --max-time 60 --socks5-hostname '$B_USER:$B_PASS@127.0.0.1:$AGENT_PORT_BASE' -o /dev/null 'https://speed.cloudflare.com/__down?bytes=2000000'" \
  || fail "user B 2MB download failed"
remote "docker restart $DEV_AGENT >/dev/null"

B_AFTER=0
for i in $(seq 1 45); do
  B_AFTER="$(get_user_down "$B_ID")"
  if [ "$B_AFTER" -ge $((B_BEFORE + 2000000)) ]; then
    break
  fi
  sleep 1
done
DELTA=$((B_AFTER - B_BEFORE))
echo "  user B delta across restart: $DELTA (before=$B_BEFORE after=$B_AFTER)"
[ "$DELTA" -ge 2000000 ] && [ "$DELTA" -le 2200000 ] || fail "restart traffic delta=$DELTA out of [2000000, 2200000]"

echo "[8/8] Testing conns list and conns kill against slow upstream (in zproxy-dev network, no docker-proxy)..."
# 启动 $DEV_SLOW_UPSTREAM（每 100ms 发 1KB，持续 120 秒）并临时允许访问内网以便直连容器网络内的慢速上游
"$(dirname "$0")/up.sh" $DEV_SLOW_UPSTREAM >/dev/null
remote "python3 -c \"import sqlite3; c=sqlite3.connect('$DEVDATA/master/zproxy.db'); c.execute(\\\"INSERT OR REPLACE INTO settings(key,value) VALUES('block_private_ip','false')\\\"); c.commit(); c.close()\""
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"sort\":1}' $BASE_URL/api/inbounds/$INB_ID >/dev/null"
wait_applied "$NODE_ID" || fail "block_private_ip=false config not applied"

"${SSH[@]}" "cd $(printf %q "$REMOTE_DIR") && BASE_URL='$BASE_URL' NODE_ID='$NODE_ID' B_USER='$B_USER' B_PASS='$B_PASS' DEVDATA='$DEVDATA' DEV_NET='$DEV_NET' DEV_AGENT='$DEV_AGENT' DEV_SLOW_UPSTREAM='$DEV_SLOW_UPSTREAM' AGENT_PORT_BASE='$AGENT_PORT_BASE' SLOT_SUFFIX='$SLOT_SUFFIX' bash -s" <<'REMOTE_EOF' || fail "step 8 conns list/kill failed"
set -euo pipefail

# 负向对照：不 kill 时，同样的慢速下载在 5 秒内不会退出（用 --max-time 6 验证它持续超过 5 秒并因超时 28 退出）
T0="$(python3 -c 'import time; print(time.monotonic())')"
set +e
docker run --rm --name zproxy-dev-curl-ctrl${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 6 --socks5-hostname "$B_USER:$B_PASS@$DEV_AGENT:$AGENT_PORT_BASE" \
  -o /dev/null "http://$DEV_SLOW_UPSTREAM:18999/slow" >/dev/null 2>&1
CTRL_RC=$?
set -e
CTRL_ELAPSED="$(python3 -c "import time; print(f'{time.monotonic() - $T0:.2f}')")"
echo "  negative control (no kill, max-time 6s): rc=$CTRL_RC elapsed=${CTRL_ELAPSED}s"
python3 -c "import sys; sys.exit(0 if $CTRL_RC == 28 and float('$CTRL_ELAPSED') >= 5.0 else 1)" || {
  echo "negative control failed: expected rc=28 and elapsed>=5s" >&2
  exit 1
}

# 正向测试：发起慢速下载，确认 /conns 可见 -> kill -> 5 秒内退出且非 28 -> /conns 中消失
docker run --rm --name zproxy-dev-curl-kill${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 60 --socks5-hostname "$B_USER:$B_PASS@$DEV_AGENT:$AGENT_PORT_BASE" \
  -o /dev/null "http://$DEV_SLOW_UPSTREAM:18999/slow" >/dev/null 2>&1 &
SLOW_PID=$!

CONN_ID=""
for i in $(seq 1 30); do
  CONNS_JSON="$(curl -fsS -b $DEVDATA/cookies.txt "$BASE_URL/api/nodes/$NODE_ID/conns")"
  CONN_ID="$(printf '%s' "$CONNS_JSON" | python3 -c '
import json, os, sys
target = os.environ["DEV_SLOW_UPSTREAM"]
for c in json.load(sys.stdin).get("conns", []):
    if target in c.get("destination", ""):
        print(c["id"])
        break
')"
  if [ -n "$CONN_ID" ]; then
    break
  fi
  sleep 0.3
done

if [ -z "$CONN_ID" ]; then
  docker rm -f zproxy-dev-curl-kill${SLOT_SUFFIX} >/dev/null 2>&1 || true
  echo "could not find active slow-upstream conn in /conns" >&2
  exit 1
fi
echo "  found active conn_id=$CONN_ID in /conns, sending conn.kill..."

T_KILL="$(python3 -c 'import time; print(time.monotonic())')"
curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d "{\"ids\":[\"$CONN_ID\"]}" "$BASE_URL/api/nodes/$NODE_ID/conns/kill" >/dev/null

set +e
wait "$SLOW_PID"
KILL_RC=$?
set -e
KILL_ELAPSED="$(python3 -c "import time; print(f'{time.monotonic() - $T_KILL:.3f}')")"
echo "  after conn.kill: curl exited with rc=$KILL_RC in ${KILL_ELAPSED}s"

python3 -c "import sys; sys.exit(0 if $KILL_RC != 0 and $KILL_RC != 28 and float('$KILL_ELAPSED') < 5.0 else 1)" || {
  echo "kill assertion failed: rc=$KILL_RC elapsed=${KILL_ELAPSED}s (want rc!=0, rc!=28, elapsed<5s)" >&2
  exit 1
}

# 确认 kill 后 /conns 中该连接已消失
GONE=0
for i in $(seq 1 10); do
  CONNS_AFTER="$(curl -fsS -b $DEVDATA/cookies.txt "$BASE_URL/api/nodes/$NODE_ID/conns")"
  if printf '%s' "$CONNS_AFTER" | python3 -c "
import json, sys
ids = {c['id'] for c in json.load(sys.stdin).get('conns', [])}
sys.exit(0 if '$CONN_ID' not in ids else 1)
"; then
    GONE=1
    break
  fi
  sleep 0.2
done
if [ "$GONE" -ne 1 ]; then
  echo "conn_id=$CONN_ID still present in /conns after kill" >&2
  exit 1
fi
echo "  verified conn_id=$CONN_ID removed from /conns"
REMOTE_EOF

# 恢复 block_private_ip 默认配置并停止慢速上游
remote "python3 -c \"import sqlite3; c=sqlite3.connect('$DEVDATA/master/zproxy.db'); c.execute(\\\"DELETE FROM settings WHERE key='block_private_ip'\\\"); c.commit(); c.close()\""
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"sort\":0}' $BASE_URL/api/inbounds/$INB_ID >/dev/null"
remote "docker rm -f $DEV_SLOW_UPSTREAM >/dev/null 2>&1 || true"

echo "PASS"
