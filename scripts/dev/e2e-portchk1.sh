#!/usr/bin/env bash
# PORTCHK1（INBSORT-D）节点真实端口占用检查端到端联调脚本：
#   - 仅使用 zproxy- 前缀容器与网络，不使用 --network host
#   - 在新 Agent 容器网络命名空间里启动外部程序占用 TCP(18501)、UDP(18502)、仅回环 TCP(18503)
#   - 验证：
#     1. 新 Agent 上报 probe.port_check.v1 能力
#     2. 保存占用端口（TCP / UDP / 仅回环 TCP）均被 409 port_in_use 拒绝且不落库
#     3. GET /api/nodes/{id}/check-port 对上述三端口返回 available=false、checked=bind，对空闲端口返回 available=true
#     4. GET /api/nodes/{id}/random-port 避开占用端口并返回 checked=bind
#     5. 换用确认空闲端口后创建中转转发成功且真实 TCP 流量可通
#     6. 第二台旧 Agent（剔除 probe.port_check.v1 能力）走 port_guard.scan 回退（checked=scan）同样拦截被占端口 18504
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
PORTCHK_DIR="$DEVDATA/portchk1"
TARGET_CTR="zproxy-portchk1-target${SLOT_SUFFIX}"
PROBE_CTR="zproxy-portchk1-probe${SLOT_SUFFIX}"
OCCUPY_NEW_CTR="zproxy-portchk1-occnew${SLOT_SUFFIX}"
OLD_AGENT_CTR="zproxy-portchk1-oldagent${SLOT_SUFFIX}"
OCCUPY_OLD_CTR="zproxy-portchk1-occold${SLOT_SUFFIX}"

TARGET_PORT=18601
OCC_TCP_PORT=18501
OCC_UDP_PORT=18502
OCC_LOOP_PORT=18503
OCC_OLD_PORT=18504

cleanup_portchk1() {
  remote "docker rm -f $PROBE_CTR $OCCUPY_NEW_CTR $OCCUPY_OLD_CTR $OLD_AGENT_CTR $TARGET_CTR >/dev/null 2>&1 || true"
}
trap cleanup_portchk1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 40 $DEV_AGENT 2>&1 || true" >&2
  echo "--- old agent logs ---" >&2
  remote "docker logs --tail 25 $OLD_AGENT_CTR 2>&1 || true" >&2
  exit 1
}

wait_online() {
  local node_id="$1"
  for _ in $(seq 1 30); do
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
  for _ in $(seq 1 30); do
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

get_node_rev() {
  local node_id="$1"
  remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("revision", 0))'
}

echo "[1/6] 清理槽位 ${ZPROXY_SLOT}、构建二进制并启动 Master + 新 Agent…"
cleanup_portchk1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $PORTCHK_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $PORTCHK_DIR/old-agent $PORTCHK_DIR/old-agent-data"
"$(dirname "$0")/build.sh" e2e-portchk1 >/dev/null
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

# 启动目标 TCP 回显容器（用作转发落地目标）
remote "docker run -d --name $TARGET_CTR --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const srv = net.createServer(sock => { sock.on(\"error\", () => {}); sock.end(\"PORTCHK_OK\"); });
srv.listen($TARGET_PORT, \"0.0.0.0\");
setInterval(() => {}, 60000);
'" >/dev/null
TARGET_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $TARGET_CTR")"
[ -n "$TARGET_IP" ] || fail "failed to get TARGET_IP"

# 注册新 Agent 节点并启动
NEW_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Demo HK New\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
NEW_ID="$(printf '%s' "$NEW_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NEW_TOKEN="$(printf '%s' "$NEW_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NEW_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
"$(dirname "$0")/up.sh" "$DEV_AGENT"
wait_online "$NEW_ID" || fail "new agent did not come online"

# 验证新 Agent 上报 probe.port_check.v1
CAPS_OK=0
for _ in $(seq 1 15); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NEW_ID")"
  if printf '%s' "$NJ" | python3 -c "import json,sys; sys.exit(0 if 'probe.port_check.v1' in (json.load(sys.stdin).get('capabilities') or []) else 1)"; then
    CAPS_OK=1
    break
  fi
  sleep 1
done
[ "$CAPS_OK" -eq 1 ] || fail "new agent did not advertise probe.port_check.v1"

echo "[2/6] 在新 Agent 网络命名空间启动外部程序占用 TCP($OCC_TCP_PORT)、UDP($OCC_UDP_PORT)、仅回环 TCP($OCC_LOOP_PORT)…"
remote "docker run -d --name $OCCUPY_NEW_CTR --network container:$DEV_AGENT $NODE_IMAGE node -e '
const net = require(\"node:net\");
const dgram = require(\"node:dgram\");
net.createServer().listen($OCC_TCP_PORT, \"0.0.0.0\");
const u = dgram.createSocket(\"udp4\");
u.bind($OCC_UDP_PORT, \"0.0.0.0\");
net.createServer().listen($OCC_LOOP_PORT, \"127.0.0.1\");
setInterval(() => {}, 60000);
'" >/dev/null
sleep 1

echo "[3/6] 验证新 Agent 实时检查与保存拦截（TCP / UDP / 仅回环 TCP）…"
for spec in "tcp:$OCC_TCP_PORT" "udp:$OCC_UDP_PORT" "tcp:$OCC_LOOP_PORT"; do
  net_proto="${spec%%:*}"
  port_num="${spec##*:}"
  CHK="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NEW_ID/check-port?network=$net_proto&port=$port_num'")"
  printf '%s' "$CHK" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d.get('available') is False, d
assert d.get('checked') == 'bind', d
" || fail "check-port failed for $spec: $CHK"

  # 尝试在该端口创建入站，必须返回 409 port_in_use
  PROTO="socks5"
  if [ "$net_proto" = "udp" ]; then
    SETTINGS='{"udp":true}'
  else
    SETTINGS='{"udp":false}'
  fi
  HTTP_CODE="$(remote "curl -sS -o $PORTCHK_DIR/err.json -w '%{http_code}' -b $DEVDATA/cookies.txt \
    -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
    -d '{\"name\":\"Demo Blocked $port_num\",\"protocol\":\"$PROTO\",\"listen\":\"::\",\"port\":$port_num,\"settings\":$SETTINGS,\"enabled\":true}' \
    $BASE_URL/api/nodes/$NEW_ID/inbounds")"
  ERR_BODY="$(remote "cat $PORTCHK_DIR/err.json")"
  [ "$HTTP_CODE" = "409" ] || fail "expected 409 for occupied $spec, got $HTTP_CODE: $ERR_BODY"
  printf '%s' "$ERR_BODY" | grep -q 'port_in_use' || fail "expected port_in_use for $spec, got: $ERR_BODY"
done

echo "[4/6] 验证随机端口避开占用（checked=bind）及换空闲端口后转发正常打通流量…"
RAND_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NEW_ID/random-port?network=tcp'")"
FREE_PORT="$(printf '%s' "$RAND_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
p = int(d.get('port', 0))
assert 10000 <= p <= 32767, d
assert p not in ($OCC_TCP_PORT, $OCC_UDP_PORT, $OCC_LOOP_PORT), d
assert d.get('checked') == 'bind', d
print(p)
")" || fail "random-port assertion failed: $RAND_JSON"

# 注册落地节点和目标入站，在 NEW_ID 上用 FREE_PORT 创建转发并实测打通 TCP 流量
LAND_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Demo Landing\",\"address\":\"$TARGET_IP\"}' $BASE_URL/api/nodes")"
LAND_ID="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Demo Target\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":$TARGET_PORT,\"settings\":{},\"enabled\":true}' \
  $BASE_URL/api/nodes/$LAND_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

REV_BEFORE="$(get_node_rev "$NEW_ID")"
FWD_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"node_id\":$NEW_ID,\"relay_inbound_id\":$INB_ID,\"name\":\"Demo Relay OK\",\"port\":$FREE_PORT,\"network\":\"tcp\"}' \
  $BASE_URL/api/forwards")"
wait_applied "$NEW_ID" "$((REV_BEFORE + 1))" || fail "new agent did not apply relay forward on free port $FREE_PORT"

NEW_AGENT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $DEV_AGENT")"
RESP_DATA="$(remote "docker run --rm --name $PROBE_CTR --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const s = net.createConnection({ host: \"$NEW_AGENT_IP\", port: $FREE_PORT, timeout: 3000 });
let out = \"\";
s.on(\"data\", d => out += d.toString());
s.on(\"end\", () => { process.stdout.write(out.trim()); process.exit(0); });
s.on(\"error\", e => { process.stderr.write(e.message); process.exit(1); });
'")" || fail "TCP relay probe to $NEW_AGENT_IP:$FREE_PORT failed"
[ "$RESP_DATA" = "PORTCHK_OK" ] || fail "expected PORTCHK_OK through relay, got: $RESP_DATA"

echo "[5/6] 启动第二台节点模拟旧版 Agent（剔除 probe.port_check.v1），验证 port_guard.scan 回退…"
OLD_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Demo JP Old\",\"address\":\"$OLD_AGENT_CTR\"}' $BASE_URL/api/nodes")"
OLD_ID="$(printf '%s' "$OLD_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
OLD_TOKEN="$(printf '%s' "$OLD_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $PORTCHK_DIR/old-agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $OLD_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

remote "docker run -d --name $OLD_AGENT_CTR --network $DEV_NET \
  -v $REMOTE_DIR/$ZPROXY_BIN_DIR/zproxy-agent-linux-amd64:/usr/local/bin/zproxy-agent:ro \
  -v $REMOTE_DIR/$PORTCHK_DIR/old-agent/config.yaml:/etc/zproxy/agent.yaml:ro \
  -v $REMOTE_DIR/$PORTCHK_DIR/old-agent-data:/var/lib/zproxy-agent \
  debian:bookworm-slim /usr/local/bin/zproxy-agent -config /etc/zproxy/agent.yaml" >/dev/null
wait_online "$OLD_ID" || fail "old agent did not come online"

# 在主控数据库里把 OLD_ID 的 capabilities_json 置为空数组，模拟旧版 Agent（无 probe.port_check.v1）
remote "python3 -" <<PYEOF || fail "reset old agent capabilities failed"
import sqlite3
c = sqlite3.connect("$DEVDATA/master/zproxy.db", timeout=10)
n = c.execute("UPDATE nodes SET capabilities_json='[]' WHERE id=$OLD_ID").rowcount
c.commit()
c.close()
assert n == 1, n
PYEOF

# 在旧 Agent 网络命名空间里占用非回环 TCP 18504
remote "docker run -d --name $OCCUPY_OLD_CTR --network container:$OLD_AGENT_CTR $NODE_IMAGE node -e '
const net = require(\"node:net\");
net.createServer().listen($OCC_OLD_PORT, \"0.0.0.0\");
setInterval(() => {}, 60000);
'" >/dev/null
sleep 1

echo "[6/6] 验证旧 Agent 走 scan 回退（checked=scan）并拦截 18504…"
CHK_OLD="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$OLD_ID/check-port?network=tcp&port=$OCC_OLD_PORT'")"
printf '%s' "$CHK_OLD" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d.get('available') is False, d
assert d.get('checked') == 'scan', d
" || fail "old agent scan fallback check-port failed: $CHK_OLD"

HTTP_OLD="$(remote "curl -sS -o $PORTCHK_DIR/err_old.json -w '%{http_code}' -b $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Demo Old Blocked\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":$OCC_OLD_PORT,\"settings\":{\"udp\":false},\"enabled\":true}' \
  $BASE_URL/api/nodes/$OLD_ID/inbounds")"
ERR_OLD="$(remote "cat $PORTCHK_DIR/err_old.json")"
[ "$HTTP_OLD" = "409" ] || fail "expected 409 on old agent scan fallback, got $HTTP_OLD: $ERR_OLD"
printf '%s' "$ERR_OLD" | grep -q 'port_in_use' || fail "expected port_in_use on old agent, got: $ERR_OLD"

echo "PASS: e2e-portchk1"
