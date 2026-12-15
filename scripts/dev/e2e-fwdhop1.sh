#!/usr/bin/env bash
# FWDHOP 链式转发（A → B → 落地）入口 IP 联动端到端联调脚本：
#   - 仅使用 zproxy- 前缀容器与网络，不使用 --network host
#   - 创建独立 TEST-NET-3（非私网 203.0.113.x/26，按槽位隔离）Docker 桥接网络，模拟双公网 IP 场景：
#     * 中间节点 B 拥有 IP_B1 与 IP_B2，节点地址为 IP_B2，转发规则设为 listen=IP_B1、send_through=IP_B2
#     * 入口节点 A 创建指向 B 的链式转发，验证主控自动推导 A 的 target 为 IP_B1:port（而非节点地址 IP_B2）
#     * 客户端经 A 发起 TCP 与 UDP 流量：A → B(IP_B1 进, IP_B2 出) → 落地回显服务，验证双向畅通且落地看到源地址 IP_B2
#     * 修改 B 的 listen 从 IP_B1 切到 IP_B2，验证 A 的 targets 自动级联更新为 IP_B2:port 且流量继续畅通
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
FWDHOP_DIR="$DEVDATA/fwdhop1"
PUB_NET="zproxy-fwdhop1-pub${SLOT_SUFFIX}"
TARGET_CTR="zproxy-fwdhop1-target${SLOT_SUFFIX}"
PROBE_CTR="zproxy-fwdhop1-probe${SLOT_SUFFIX}"
TARGET_PORT=19001
HOP_B_PORT=19200
HOP_A_PORT=19100

# 按槽位分配互不重叠的 TEST-NET-3 /26 子网（非 RFC1918 私网，命中 RelayForwardTargetHostPort 公网单播规则）
SLOT_NUM="${ZPROXY_SLOT:-0}"
SUBNET_BASE=$((SLOT_NUM * 64))
PUB_SUBNET="203.0.113.${SUBNET_BASE}/26"
IP_A="203.0.113.$((SUBNET_BASE + 10))"
IP_B1="203.0.113.$((SUBNET_BASE + 20))"
IP_B2="203.0.113.$((SUBNET_BASE + 21))"
TARGET_PUB_IP="203.0.113.$((SUBNET_BASE + 30))"

cleanup_fwdhop1() {
  remote "docker rm -f $PROBE_CTR $TARGET_CTR $DEV_AGENT2 >/dev/null 2>&1 || true"
  remote "docker network disconnect -f $PUB_NET $DEV_AGENT >/dev/null 2>&1 || true"
  remote "docker network rm $PUB_NET >/dev/null 2>&1 || true"
}
trap cleanup_fwdhop1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- entry agent A logs ---" >&2
  remote "docker logs --tail 30 $DEV_AGENT 2>&1 || true" >&2
  echo "--- mid agent B logs ---" >&2
  remote "docker logs --tail 30 $DEV_AGENT2 2>&1 || true" >&2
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
  remote "docker run --rm --name $PROBE_CTR --network $PUB_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const sock = net.createConnection({ host: \"$host\", port: $port, timeout: 4000 });
let out = \"\";
sock.on(\"data\", d => { out += d.toString(); });
sock.on(\"end\", () => { const s = out.trim(); if (!s) { process.stderr.write(\"EMPTY_EOF\"); process.exit(3); } process.stdout.write(s); process.exit(0); });
sock.on(\"error\", e => { process.stderr.write(e.code || e.message); process.exit(1); });
sock.on(\"timeout\", () => { sock.destroy(); process.stderr.write(\"TIMEOUT\"); process.exit(2); });
'"
}

probe_udp_src() {
  local host="$1" port="$2"
  remote "docker run --rm --name $PROBE_CTR --network $PUB_NET $NODE_IMAGE node -e '
const dgram = require(\"node:dgram\");
const sock = dgram.createSocket(\"udp4\");
const timer = setTimeout(() => { sock.close(); process.stderr.write(\"TIMEOUT\"); process.exit(2); }, 4000);
sock.on(\"message\", msg => { clearTimeout(timer); process.stdout.write(msg.toString().trim()); sock.close(); process.exit(0); });
sock.on(\"error\", e => { clearTimeout(timer); process.stderr.write(e.code || e.message); sock.close(); process.exit(1); });
sock.send(Buffer.from(\"ping\"), $port, \"$host\");
'"
}

echo "[1/6] 清理槽位 ${ZPROXY_SLOT}、构建二进制并启动 Master…"
cleanup_fwdhop1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $DEVDATA/cookies.txt $FWDHOP_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $FWDHOP_DIR"
"$(dirname "$0")/build.sh" e2e-fwdhop1 >/dev/null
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

echo "[2/6] 创建隔离测试网 $PUB_NET ($PUB_SUBNET)，启动落地回显服务与入口 A / 中间 B 节点…"
remote "docker network create --subnet $PUB_SUBNET $PUB_NET >/dev/null"

remote "docker run -d --name $TARGET_CTR --network $PUB_NET --ip $TARGET_PUB_IP $NODE_IMAGE node -e '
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

# 注册节点 A（入口）与节点 B（中间节点：节点默认 address 故意设为 IP_B2，与后续 listen=IP_B1 不同）
NODEA_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"FWDHOP-Entry-A\",\"address\":\"$IP_A\"}' $BASE_URL/api/nodes")"
NODEA_ID="$(printf '%s' "$NODEA_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODEA_TOKEN="$(printf '%s' "$NODEA_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

NODEB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"FWDHOP-Mid-B\",\"address\":\"$IP_B2\"}' $BASE_URL/api/nodes")"
NODEB_ID="$(printf '%s' "$NODEB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODEB_TOKEN="$(printf '%s' "$NODEB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODEA_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF
cat > $DEVDATA/agent2/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODEB_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

"$(dirname "$0")/up.sh" "$DEV_AGENT" "$DEV_AGENT2"
wait_online "$NODEA_ID" || fail "entry agent A did not come online"
wait_online "$NODEB_ID" || fail "mid agent B did not come online"

# 将 A、B 接入 PUB_NET，并给 B 额外绑定第二公网 IP（IP_B2）
remote "docker network connect --ip $IP_A $PUB_NET $DEV_AGENT"
remote "docker network connect --ip $IP_B1 $PUB_NET $DEV_AGENT2"
B_PUB_IFACE="$(remote "docker exec $DEV_AGENT2 sh -c \"ip -4 -o addr show | awk '\\\$4 ~ /^${IP_B1}\\//{print \\\$2; exit}'\"")"
[ -n "$B_PUB_IFACE" ] || fail "failed to locate interface for $IP_B1 on $DEV_AGENT2"
remote "docker exec $DEV_AGENT2 ip addr add ${IP_B2}/26 dev $B_PUB_IFACE"
echo "  Entry A=$IP_A | Mid B listen=$IP_B1 egress=$IP_B2 (iface=$B_PUB_IFACE) | Target=$TARGET_PUB_IP:$TARGET_PORT"

# 等待节点 B 心跳上报包含 IP_B1 和 IP_B2 的 local_addrs（供后续 relay_target_host 校验）
B_LOCAL_OK=0
for _ in $(seq 1 25); do
  BJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODEB_ID")"
  if printf '%s' "$BJ" | python3 -c "
import json, sys
ips = {a.get('ip') for a in (json.load(sys.stdin).get('local_addrs') or [])}
sys.exit(0 if '$IP_B1' in ips and '$IP_B2' in ips else 1)
"; then
    B_LOCAL_OK=1
    break
  fi
  sleep 1
done
[ "$B_LOCAL_OK" -eq 1 ] || fail "node B did not report IP_B1/IP_B2 in local_addrs"

echo "[3/6] 创建落地入站、中间转发 B（listen=IP_B1, send_through=IP_B2）与入口链式转发 A…"
LAND_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"FWDHOP-Landing\",\"address\":\"$TARGET_PUB_IP\"}' $BASE_URL/api/nodes")"
LAND_ID="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"

INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"fwdhop-target\",\"name\":\"FWDHOP Target\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":$TARGET_PORT,\"settings\":{},\"enabled\":true}' \
  $BASE_URL/api/nodes/$LAND_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

REV_B="$(get_node_rev "$NODEB_ID")"
FWDB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"node_id\":$NODEB_ID,\"relay_inbound_id\":$INB_ID,\"name\":\"hop-B\",\"port\":$HOP_B_PORT,\"network\":\"tcp+udp\",\"listen\":\"$IP_B1\",\"send_through\":\"$IP_B2\"}' \
  $BASE_URL/api/forwards")"
FWDB_ID="$(printf '%s' "$FWDB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
wait_applied "$NODEB_ID" "$((REV_B + 1))" || fail "node B did not apply hop-B"

REV_A="$(get_node_rev "$NODEA_ID")"
FWDA_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"node_id\":$NODEA_ID,\"relay_forward_id\":$FWDB_ID,\"name\":\"hop-A\",\"port\":$HOP_A_PORT,\"network\":\"tcp+udp\",\"listen\":\"$IP_A\"}' \
  $BASE_URL/api/forwards")"
FWDA_ID="$(printf '%s' "$FWDA_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
printf '%s' "$FWDA_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
targets = d.get('targets') or []
assert len(targets) == 1 and targets[0].get('addr') == '${IP_B1}:${HOP_B_PORT}', d
" || fail "hop-A target did not use hop-B listen IP ${IP_B1}:${HOP_B_PORT}: $FWDA_JSON"
wait_applied "$NODEA_ID" "$((REV_A + 1))" || fail "node A did not apply hop-A"

echo "[4/6] 验证首跳 A → 中间 B(IP_B1进 / IP_B2出) → 落地 TCP 与 UDP 均畅通且源 IP 为 IP_B2…"
SRC_TCP="$(probe_tcp_src "$IP_A" "$HOP_A_PORT")" || fail "TCP probe via hop-A ($IP_A:$HOP_A_PORT) failed"
[ "$SRC_TCP" = "$IP_B2" ] || fail "expected landing TCP src=$IP_B2, got $SRC_TCP"
SRC_UDP="$(probe_udp_src "$IP_A" "$HOP_A_PORT")" || fail "UDP probe via hop-A ($IP_A:$HOP_A_PORT) failed"
[ "$SRC_UDP" = "$IP_B2" ] || fail "expected landing UDP src=$IP_B2, got $SRC_UDP"

echo "[5/6] 修改 B 的入口 IP 从 IP_B1 切到 IP_B2，验证 A 的 targets 自动级联更新…"
REV_A="$(get_node_rev "$NODEA_ID")"
REV_B="$(get_node_rev "$NODEB_ID")"
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"listen\":\"$IP_B2\"}' $BASE_URL/api/forwards/$FWDB_ID >/dev/null"

FWDA_AFTER="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/forwards/$FWDA_ID")"
printf '%s' "$FWDA_AFTER" | python3 -c "
import json, sys
d = json.load(sys.stdin)
targets = d.get('targets') or []
assert len(targets) == 1 and targets[0].get('addr') == '${IP_B2}:${HOP_B_PORT}', d
" || fail "hop-A target did not cascade to ${IP_B2}:${HOP_B_PORT}: $FWDA_AFTER"
wait_applied "$NODEB_ID" "$((REV_B + 1))" || fail "node B did not apply listen=IP_B2"
wait_applied "$NODEA_ID" "$((REV_A + 1))" || fail "node A did not apply cascaded target=IP_B2"

echo "[6/7] 验证级联更新后首跳 A → B(IP_B2) → 落地 TCP 与 UDP 依然畅通…"
SRC_TCP2="$(probe_tcp_src "$IP_A" "$HOP_A_PORT")" || fail "TCP probe via hop-A after cascade failed"
[ "$SRC_TCP2" = "$IP_B2" ] || fail "expected landing TCP src=$IP_B2 after cascade, got $SRC_TCP2"
SRC_UDP2="$(probe_udp_src "$IP_A" "$HOP_A_PORT")" || fail "UDP probe via hop-A after cascade failed"
[ "$SRC_UDP2" = "$IP_B2" ] || fail "expected landing UDP src=$IP_B2 after cascade, got $SRC_UDP2"

echo "[7/7] 验证显式 relay_target_host=IP_B1（中间转发 B 设为 listen=::, send_through=IP_B2）…"
REV_A="$(get_node_rev "$NODEA_ID")"
REV_B="$(get_node_rev "$NODEB_ID")"
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"listen\":\"::\",\"send_through\":\"$IP_B2\"}' $BASE_URL/api/forwards/$FWDB_ID >/dev/null"
wait_applied "$NODEB_ID" "$((REV_B + 1))" || fail "node B did not apply listen=::"

REV_A="$(get_node_rev "$NODEA_ID")"
FWDA_EXPLICIT="$(remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"relay_target_host\":\"$IP_B1\"}' $BASE_URL/api/forwards/$FWDA_ID")"
printf '%s' "$FWDA_EXPLICIT" | python3 -c "
import json, sys
d = json.load(sys.stdin)
targets = d.get('targets') or []
assert d.get('relay_target_host') == '${IP_B1}', d
assert len(targets) == 1 and targets[0].get('addr') == '${IP_B1}:${HOP_B_PORT}', d
assert not d.get('warnings'), d
" || fail "hop-A explicit relay_target_host failed: $FWDA_EXPLICIT"
wait_applied "$NODEA_ID" "$((REV_A + 1))" || fail "node A did not apply explicit relay_target_host=IP_B1"

SRC_TCP3="$(probe_tcp_src "$IP_A" "$HOP_A_PORT")" || fail "TCP probe via hop-A (relay_target_host=IP_B1) failed"
[ "$SRC_TCP3" = "$IP_B2" ] || fail "expected landing TCP src=$IP_B2 with relay_target_host=IP_B1, got $SRC_TCP3"
SRC_UDP3="$(probe_udp_src "$IP_A" "$HOP_A_PORT")" || fail "UDP probe via hop-A (relay_target_host=IP_B1) failed"
[ "$SRC_UDP3" = "$IP_B2" ] || fail "expected landing UDP src=$IP_B2 with relay_target_host=IP_B1, got $SRC_UDP3"

echo "PASS: e2e-fwdhop1"
