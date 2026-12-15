#!/usr/bin/env bash
# FWDIP 转发规则入口监听 IP（listen）与出口源 IP（send_through）端到端联调脚本：
#   - 仅使用 zproxy- 前缀容器与网络，不使用 --network host
#   - 给 Agent 容器 eth0 绑定同网段第二 IP（IP_B），验证：
#     1. Agent 上报 forward.send_through.v1 能力及包含 IP_A/IP_B 的 local_addrs
#     2. listen=IP_A 时仅 IP_A:port 可连，IP_B:port 被拒；切到 listen=IP_B 后反转
#     3. send_through="" 时目标观测来源 IP 为 IP_A；设 send_through=IP_B 后 TCP 与 UDP 目标均观测到 IP_B
#     4. 旧 Agent（无 forward.send_through.v1）配置 send_through 返回 send_through_status=stripped 及 warnings
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
FWDIP_DIR="$DEVDATA/fwdip1"
TARGET_CTR="zproxy-fwdip1-target${SLOT_SUFFIX}"
PROBE_CTR="zproxy-fwdip1-probe${SLOT_SUFFIX}"
TARGET_PORT=19001
FWD_PORT=19100

cleanup_fwdip1() {
  remote "docker rm -f $PROBE_CTR $TARGET_CTR >/dev/null 2>&1 || true"
}
trap cleanup_fwdip1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 40 $DEV_AGENT 2>&1 || true" >&2
  echo "--- target logs ---" >&2
  remote "docker logs --tail 20 $TARGET_CTR 2>&1 || true" >&2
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

probe_tcp_src() {
  local host="$1" port="$2"
  remote "docker run --rm --name $PROBE_CTR --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const sock = net.createConnection({ host: \"$host\", port: $port, timeout: 3000 });
let out = \"\";
sock.on(\"data\", d => { out += d.toString(); });
sock.on(\"end\", () => { const s = out.trim(); if (!s) { process.stderr.write(\"EMPTY_EOF\"); process.exit(3); } process.stdout.write(s); process.exit(0); });
sock.on(\"error\", e => { process.stderr.write(e.code || e.message); process.exit(1); });
sock.on(\"timeout\", () => { sock.destroy(); process.stderr.write(\"TIMEOUT\"); process.exit(2); });
'"
}

probe_udp_src() {
  local host="$1" port="$2"
  remote "docker run --rm --name $PROBE_CTR --network $DEV_NET $NODE_IMAGE node -e '
const dgram = require(\"node:dgram\");
const sock = dgram.createSocket(\"udp4\");
const timer = setTimeout(() => { sock.close(); process.stderr.write(\"TIMEOUT\"); process.exit(2); }, 3000);
sock.on(\"message\", msg => { clearTimeout(timer); process.stdout.write(msg.toString().trim()); sock.close(); process.exit(0); });
sock.on(\"error\", e => { clearTimeout(timer); process.stderr.write(e.code || e.message); sock.close(); process.exit(1); });
sock.send(Buffer.from(\"ping\"), $port, \"$host\");
'"
}

echo "[1/6] 清理槽位 ${ZPROXY_SLOT}、构建二进制并启动 Master + Agent…"
cleanup_fwdip1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $FWDIP_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $FWDIP_DIR"
"$(dirname "$0")/build.sh" e2e-fwdip1 >/dev/null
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

echo "[2/6] 启动目标 TCP+UDP 来源 IP 回显服务，并给 Agent 绑定同网段第二 IP…"
remote "docker run -d --name $TARGET_CTR --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const dgram = require(\"node:dgram\");
const norm = ip => (ip || \"\").replace(/^::ffff:/, \"\");
const srv = net.createServer(sock => {
  sock.on(\"error\", () => {});
  sock.end(norm(sock.remoteAddress));
});
srv.on(\"error\", () => {});
srv.listen($TARGET_PORT, \"0.0.0.0\");
const u = dgram.createSocket(\"udp4\");
u.on(\"error\", () => {});
u.on(\"message\", (msg, rinfo) => {
  u.send(Buffer.from(norm(rinfo.address)), rinfo.port, rinfo.address, () => {});
});
u.bind($TARGET_PORT, \"0.0.0.0\");
setInterval(() => {}, 60000);
'" >/dev/null

TARGET_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $TARGET_CTR")"
[ -n "$TARGET_IP" ] || fail "failed to get TARGET_IP"

# 注册 Relay Agent 节点并启动
RELAY_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"FWDIP-Relay\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
RELAY_ID="$(printf '%s' "$RELAY_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
RELAY_TOKEN="$(printf '%s' "$RELAY_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $RELAY_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

"$(dirname "$0")/up.sh" "$DEV_AGENT"
wait_online "$RELAY_ID" || fail "relay agent did not come online"

# 获取 Agent 的 IP_A 与子网掩码，在 eth0 上绑定同网段第二 IP（IP_B）
IP_A_CIDR="$(remote "docker exec $DEV_AGENT ip -4 -o addr show dev eth0 | awk 'NR==1{print \$4}'")"
IP_A="${IP_A_CIDR%/*}"
PREFIX="${IP_A_CIDR#*/}"
IP_B="$(python3 -c "
import ipaddress
iface = ipaddress.IPv4Interface('$IP_A_CIDR')
net = iface.network
taken = {ipaddress.IPv4Address('$IP_A'), ipaddress.IPv4Address('$TARGET_IP'), net.network_address, net.broadcast_address}
for h in reversed(list(net.hosts())):
    if h not in taken:
        print(h)
        break
")"
[ -n "$IP_B" ] || fail "failed to compute IP_B in subnet $IP_A_CIDR"
remote "docker exec $DEV_AGENT ip addr add ${IP_B}/${PREFIX} dev eth0"
echo "  Agent IP_A=$IP_A IP_B=$IP_B/$PREFIX Target=$TARGET_IP:$TARGET_PORT"

# 等待 Agent 心跳上报包含 IP_A 和 IP_B 的 local_addrs 以及 forward.send_through.v1 能力
LOCAL_OK=0
for _ in $(seq 1 25); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$RELAY_ID")"
  if printf '%s' "$NJ" | python3 -c "
import json, sys
d = json.load(sys.stdin)
caps = set(d.get('capabilities') or [])
ips = {a.get('ip') for a in (d.get('local_addrs') or [])}
sys.exit(0 if 'forward.send_through.v1' in caps and '$IP_A' in ips and '$IP_B' in ips else 1)
"; then
    LOCAL_OK=1
    break
  fi
  sleep 1
done
[ "$LOCAL_OK" -eq 1 ] || fail "agent did not report forward.send_through.v1 + IP_A/IP_B in local_addrs"

echo "[3/6] 创建落地入站（指向目标回显容器）与默认转发规则（listen=IP_A, send_through=\"\"）…"
LAND_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"FWDIP-Landing\",\"address\":\"$TARGET_IP\"}' $BASE_URL/api/nodes")"
LAND_ID="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"

INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"fwdip-target\",\"name\":\"FWDIP Target\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":$TARGET_PORT,\"settings\":{},\"enabled\":true}' \
  $BASE_URL/api/nodes/$LAND_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

REV_BEFORE="$(get_node_rev "$RELAY_ID")"
FWD_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"node_id\":$RELAY_ID,\"relay_inbound_id\":$INB_ID,\"name\":\"fwdip-rule\",\"port\":$FWD_PORT,\"network\":\"tcp+udp\",\"listen\":\"$IP_A\",\"send_through\":\"\"}' \
  $BASE_URL/api/forwards")"
FWD_ID="$(printf '%s' "$FWD_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
wait_applied "$RELAY_ID" "$((REV_BEFORE + 1))" || fail "relay did not apply initial forward"

echo "[4/6] 验证 listen=IP_A 隔离及默认出口源 IP（应为 IP_A）…"
SRC_TCP_DEFAULT="$(probe_tcp_src "$IP_A" "$FWD_PORT")" || fail "TCP probe to IP_A:$FWD_PORT failed"
[ "$SRC_TCP_DEFAULT" = "$IP_A" ] || fail "expected default TCP src=$IP_A, got $SRC_TCP_DEFAULT"
SRC_UDP_DEFAULT="$(probe_udp_src "$IP_A" "$FWD_PORT")" || fail "UDP probe to IP_A:$FWD_PORT failed"
[ "$SRC_UDP_DEFAULT" = "$IP_A" ] || fail "expected default UDP src=$IP_A, got $SRC_UDP_DEFAULT"

# IP_B 未被监听，必须连接失败
if probe_tcp_src "$IP_B" "$FWD_PORT" >/dev/null 2>&1; then
  fail "expected TCP connect to unlistened IP_B:$FWD_PORT to be refused, but succeeded"
fi

echo "[5/6] 切换 listen=IP_B 且 send_through=IP_B，验证入口监听切换与 TCP/UDP 出口源 IP=IP_B…"
REV_BEFORE="$(get_node_rev "$RELAY_ID")"
UPD_JSON="$(remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"listen\":\"$IP_B\",\"send_through\":\"$IP_B\"}' \
  $BASE_URL/api/forwards/$FWD_ID")"
printf '%s' "$UPD_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d.get('listen') == '$IP_B', d
assert d.get('send_through') == '$IP_B', d
assert d.get('send_through_status') == 'applied', d
assert not d.get('warnings'), d
" || fail "unexpected updated forward DTO: $UPD_JSON"
wait_applied "$RELAY_ID" "$((REV_BEFORE + 1))" || fail "relay did not apply listen=IP_B send_through=IP_B"

# 现在 IP_A 不再监听，IP_B 可连且目标观测到来源 IP_B（TCP + UDP）
if probe_tcp_src "$IP_A" "$FWD_PORT" >/dev/null 2>&1; then
  fail "expected TCP connect to old listen IP_A:$FWD_PORT to be refused after switching to IP_B"
fi
SRC_TCP_B="$(probe_tcp_src "$IP_B" "$FWD_PORT")" || fail "TCP probe to IP_B:$FWD_PORT failed"
[ "$SRC_TCP_B" = "$IP_B" ] || fail "expected TCP src=$IP_B with send_through=IP_B, got $SRC_TCP_B"
SRC_UDP_B="$(probe_udp_src "$IP_B" "$FWD_PORT")" || fail "UDP probe to IP_B:$FWD_PORT failed"
[ "$SRC_UDP_B" = "$IP_B" ] || fail "expected UDP src=$IP_B with send_through=IP_B, got $SRC_UDP_B"

echo "[6/6] 验证旧 Agent（无 forward.send_through.v1 能力）剥离状态与未知 IP warnings…"
OLD_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"FWDIP-OldAgent\",\"address\":\"198.51.100.50\"}' $BASE_URL/api/nodes")"
OLD_ID="$(printf '%s' "$OLD_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"

OLD_FWD_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"node_id\":$OLD_ID,\"relay_inbound_id\":$INB_ID,\"name\":\"old-agent-fwd\",\"port\":19101,\"network\":\"tcp\",\"listen\":\"198.51.100.50\",\"send_through\":\"198.51.100.51\"}' \
  $BASE_URL/api/forwards")"
printf '%s' "$OLD_FWD_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d.get('send_through') == '198.51.100.51', d
assert d.get('send_through_status') == 'stripped', d
assert len(d.get('warnings') or []) >= 1, d
" || fail "unexpected old agent forward DTO: $OLD_FWD_JSON"

echo "PASS: e2e-fwdip1"
