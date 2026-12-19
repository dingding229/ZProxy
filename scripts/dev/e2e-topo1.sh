#!/usr/bin/env bash
# TOPO1（TOPOLOGY）网络拓扑后端 + Agent 端到端联调脚本：
#   - 仅使用 zproxy- 前缀容器与网络，不使用 --network host
#   - 拓扑：真实 Master + Entry Agent -> Relay Agent -> Landing Agent（SOCKS5 入站）+ Old Agent（无 probe.tcp_dial.v1）+ Echo 目标 + 真实长连接客户端
#   - 校验：
#     1. 新 Agent 上报 probe.tcp_dial.v1，GET /api/topology 返回 entry/relay/landing 角色与 depth=0/1/2、3 跳路径与 ok 状态
#     2. 真实客户端经 Entry -> Relay -> Landing 保持长连接，校验 summary.connections==1（不重复计数）、sources 归属（via=relay, ambiguous=false, 2 跳 link_ids, unknown_relay）与 destinations
#     3. POST /api/topology/links/{id}/probe：新 Agent 成功、5 秒内限频 429、旧 Agent 返回 409 agent_upgrade_required、外部入口返回 400
#     4. 停掉 Relay Agent 后，验证上游链路立即检测返回 down（具体故障原因）且 GET /api/topology 显示故障与 source_offline
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
TOPO_DIR="$DEVDATA/topo1"

RELAY_CTR="zproxy-topo1-relay${SLOT_SUFFIX}"
LAND_CTR="zproxy-topo1-landing${SLOT_SUFFIX}"
OLD_CTR="zproxy-topo1-old${SLOT_SUFFIX}"
ECHO_CTR="zproxy-topo1-echo${SLOT_SUFFIX}"
CLIENT_CTR="zproxy-topo1-client${SLOT_SUFFIX}"
CLIENT2_CTR="zproxy-topo1-client2${SLOT_SUFFIX}"
EXT_CTR="zproxy-topo1-ext${SLOT_SUFFIX}"
CLIENT_EXT1_CTR="zproxy-topo1-cext1${SLOT_SUFFIX}"
CLIENT_EXT2_CTR="zproxy-topo1-cext2${SLOT_SUFFIX}"

ECHO_PORT=19201
LAND_SOCKS_PORT=19208
RELAY_FWD_PORT=19209
ENTRY_FWD_PORT=19210
EXT_LAND_PORT=19220
EXT_ENTRY_PORT=19221

cleanup_topo1() {
  remote "docker rm -f $CLIENT_CTR $CLIENT2_CTR $CLIENT_EXT1_CTR $CLIENT_EXT2_CTR $EXT_CTR $ECHO_CTR $RELAY_CTR $LAND_CTR $OLD_CTR >/dev/null 2>&1 || true"
}
trap cleanup_topo1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- entry agent logs ---" >&2
  remote "docker logs --tail 25 $DEV_AGENT 2>&1 || true" >&2
  echo "--- relay agent logs ---" >&2
  remote "docker logs --tail 25 $RELAY_CTR 2>&1 || true" >&2
  echo "--- landing agent logs ---" >&2
  remote "docker logs --tail 25 $LAND_CTR 2>&1 || true" >&2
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

start_extra_agent() {
  local ctr="$1" cfg_dir="$2" data_dir="$3" token="$4"
  remote "mkdir -p $cfg_dir $data_dir && cat > $cfg_dir/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $token
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
  remote "docker run -d --name $ctr --network $DEV_NET \
    -v $REMOTE_DIR/$ZPROXY_BIN_DIR/zproxy-agent-linux-amd64:/usr/local/bin/zproxy-agent:ro \
    -v $REMOTE_DIR/$cfg_dir:/etc/zproxy-agent:ro \
    -v $REMOTE_DIR/$data_dir:/var/lib/zproxy-agent \
    zproxy-dev-agent:local /usr/local/bin/zproxy-agent -config /etc/zproxy-agent/config.yaml >/dev/null"
}

echo "[1/7] 清理槽位 ${ZPROXY_SLOT}、构建二进制并启动 Master…"
cleanup_topo1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $TOPO_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $TOPO_DIR"
"$(dirname "$0")/build.sh" e2e-topo1 >/dev/null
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

echo "[2/7] 启动 Echo 目标与 Entry / Relay / Landing / Old 四台 Agent…"
remote "docker run -d --name $ECHO_CTR --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const srv = net.createServer(sock => {
  sock.on(\"error\", () => {});
  sock.on(\"data\", d => sock.write(d));
});
srv.listen($ECHO_PORT, \"0.0.0.0\");
setInterval(() => {}, 60000);
'" >/dev/null
ECHO_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $ECHO_CTR")"
[ -n "$ECHO_IP" ] || fail "failed to get ECHO_IP"

create_node() {
  local name="$1" addr="$2"
  remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
    -d '{\"name\":\"$name\",\"address\":\"$addr\"}' $BASE_URL/api/nodes"
}

ENTRY_J="$(create_node "Demo Entry" "$DEV_AGENT")"
ENTRY_ID="$(printf '%s' "$ENTRY_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
ENTRY_TOK="$(printf '%s' "$ENTRY_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

RELAY_J="$(create_node "Demo Relay" "$RELAY_CTR")"
RELAY_ID="$(printf '%s' "$RELAY_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
RELAY_TOK="$(printf '%s' "$RELAY_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

LAND_J="$(create_node "Demo Landing" "$LAND_CTR")"
LAND_ID="$(printf '%s' "$LAND_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
LAND_TOK="$(printf '%s' "$LAND_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

OLD_J="$(create_node "Demo Old" "$OLD_CTR")"
OLD_ID="$(printf '%s' "$OLD_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
OLD_TOK="$(printf '%s' "$OLD_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $ENTRY_TOK
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
"$(dirname "$0")/up.sh" "$DEV_AGENT"
start_extra_agent "$RELAY_CTR" "$TOPO_DIR/relay-cfg" "$TOPO_DIR/relay-data" "$RELAY_TOK"
start_extra_agent "$LAND_CTR" "$TOPO_DIR/land-cfg" "$TOPO_DIR/land-data" "$LAND_TOK"
start_extra_agent "$OLD_CTR" "$TOPO_DIR/old-cfg" "$TOPO_DIR/old-data" "$OLD_TOK"

wait_online "$ENTRY_ID" || fail "entry agent offline"
wait_online "$RELAY_ID" || fail "relay agent offline"
wait_online "$LAND_ID" || fail "landing agent offline"
wait_online "$OLD_ID" || fail "old agent offline"

# 将各节点容器真实 IP 写入 egress_ips / address（确保落地机收到中转源 IP 时精确识别中转服务器）
ENTRY_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $DEV_AGENT")"
RELAY_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $RELAY_CTR")"
LAND_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $LAND_CTR")"
OLD_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $OLD_CTR")"

remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Demo Entry\",\"address\":\"$ENTRY_IP\",\"egress_ips\":\"$ENTRY_IP\",\"enabled\":true}' $BASE_URL/api/nodes/$ENTRY_ID >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Demo Relay\",\"address\":\"$RELAY_IP\",\"egress_ips\":\"$RELAY_IP\",\"enabled\":true}' $BASE_URL/api/nodes/$RELAY_ID >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Demo Landing\",\"address\":\"$LAND_IP\",\"egress_ips\":\"$LAND_IP\",\"enabled\":true}' $BASE_URL/api/nodes/$LAND_ID >/dev/null"

echo "[3/7] 创建用户、落地 SOCKS5 入站、2 跳中转转发与套餐…"
# 允许落地机访问内网 echo 容器（仅本测试容器网络）
remote "python3 -c \"import sqlite3; db=sqlite3.connect('$REMOTE_DIR/$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

USER_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"topo-alice\"}' $BASE_URL/api/users")"
read -r USER_ID SOCKS_USER SOCKS_PASS < <(printf '%s' "$USER_J" | python3 -c 'import json,sys; u=json.load(sys.stdin); print(u["id"], u["socks_user"], u["socks_pass"])')

USER2_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"topo-bob\"}' $BASE_URL/api/users")"
read -r USER2_ID SOCKS2_USER SOCKS2_PASS < <(printf '%s' "$USER2_J" | python3 -c 'import json,sys; u=json.load(sys.stdin); print(u["id"], u["socks_user"], u["socks_pass"])')

INB_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"topo-socks\",\"name\":\"Landing Socks5\",\"protocol\":\"socks5\",\"port\":$LAND_SOCKS_PORT,\"settings\":{\"udp\":false},\"enabled\":true}' $BASE_URL/api/nodes/$LAND_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

RELAY_FWD_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"node_id\":$RELAY_ID,\"name\":\"Relay->Landing\",\"port\":$RELAY_FWD_PORT,\"network\":\"tcp\",\"relay_inbound_id\":$INB_ID,\"health_check\":true,\"enabled\":true}' $BASE_URL/api/forwards")"
RELAY_FWD_ID="$(printf '%s' "$RELAY_FWD_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

ENTRY_FWD_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"node_id\":$ENTRY_ID,\"name\":\"Entry->Relay\",\"port\":$ENTRY_FWD_PORT,\"network\":\"tcp\",\"relay_forward_id\":$RELAY_FWD_ID,\"health_check\":true,\"enabled\":true}' $BASE_URL/api/forwards")"
ENTRY_FWD_ID="$(printf '%s' "$ENTRY_FWD_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

OLD_FWD_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"node_id\":$OLD_ID,\"name\":\"Old->Landing\",\"port\":19211,\"network\":\"tcp\",\"relay_inbound_id\":$INB_ID,\"enabled\":true}' $BASE_URL/api/forwards")"
OLD_FWD_ID="$(printf '%s' "$OLD_FWD_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# 启动无 Agent 的外部 nftables 转发容器（仅 zproxy- 容器网络，禁止 --network host）
remote "docker run -d --name $EXT_CTR --network $DEV_NET --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 alpine:3.20 sh -c 'apk add --no-cache nftables >/dev/null 2>&1 && sleep 3600'" >/dev/null
EXT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $EXT_CTR")"
for _ in $(seq 1 30); do
  if remote "docker exec $EXT_CTR which nft >/dev/null 2>&1"; then break; fi
  sleep 1
done
remote "docker exec -i $EXT_CTR nft -f - <<EOF
table ip zproxy_topo_ext {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    tcp dport ${EXT_LAND_PORT} dnat to ${LAND_IP}:${LAND_SOCKS_PORT}
    tcp dport ${EXT_ENTRY_PORT} dnat to ${ENTRY_IP}:${ENTRY_FWD_PORT}
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip daddr ${LAND_IP} masquerade
    ip daddr ${ENTRY_IP} masquerade
  }
}
EOF" || fail "apply nftables rules on external container"

# 为落地入站与入口中转转发各创建一个外部入口
EXT_LAND_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Ext->Landing\",\"host\":\"$EXT_IP\",\"port\":$EXT_LAND_PORT,\"enabled\":true}' $BASE_URL/api/inbounds/$INB_ID/ext-entries")"
EXT_LAND_ID="$(printf '%s' "$EXT_LAND_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ext_entry"]["id"])')"

EXT_ENTRY_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Ext->EntryFwd\",\"host\":\"$EXT_IP\",\"port\":$EXT_ENTRY_PORT,\"enabled\":true}' $BASE_URL/api/forwards/$ENTRY_FWD_ID/ext-entries")"
EXT_ENTRY_ID="$(printf '%s' "$EXT_ENTRY_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ext_entry"]["id"])')"

# 绑定套餐（包含全部订阅节点）
SN_IDS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/sub-nodes" | python3 -c 'import json,sys; print(json.dumps([x["id"] for x in json.load(sys.stdin)["sub_nodes"]]))')"
PLAN_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"Topo Plan\",\"quota_bytes\":0,\"period_kind\":\"none\",\"count_mode\":\"both\",\"multiplier\":1.0,\"duration_days\":0,\"sub_node_ids\":$SN_IDS_JSON}' $BASE_URL/api/plans")"
PLAN_ID="$(printf '%s' "$PLAN_J" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"plan_id\":$PLAN_ID}' $BASE_URL/api/users/$USER_ID/plans >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"plan_id\":$PLAN_ID}' $BASE_URL/api/users/$USER2_ID/plans >/dev/null"

wait_applied "$LAND_ID" 1 || fail "landing config not applied"
wait_applied "$RELAY_ID" 1 || fail "relay config not applied"
wait_applied "$ENTRY_ID" 1 || fail "entry config not applied"

# 模拟旧版 Agent：仅清除 OLD_ID 在 DB 中的 probe.tcp_dial.v1 能力
remote "python3 -c '
import sqlite3
conn = sqlite3.connect(\"$REMOTE_DIR/$DEVDATA/master/zproxy.db\")
conn.execute(\"UPDATE nodes SET capabilities_json = ? WHERE id = ?\", (\"[]\", $OLD_ID))
conn.commit()
conn.close()
'"

echo "[4/7] 等待健康检查收敛，并启动真实客户端长连接（Entry -> Relay -> Landing -> Echo）…"
HEALTH_OK=0
for _ in $(seq 1 25); do
  TOPO_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/topology")"
  if printf '%s' "$TOPO_J" | python3 -c "
import json, sys
d = json.load(sys.stdin)
by_id = {lk['id']: lk for lk in d['links']}
e = by_id.get('fwd:$ENTRY_FWD_ID')
r = by_id.get('fwd:$RELAY_FWD_ID')
sys.exit(0 if e and r and e['status'] == 'ok' and r['status'] == 'ok' else 1)
"; then
    HEALTH_OK=1
    break
  fi
  sleep 2
done
[ "$HEALTH_OK" -eq 1 ] || fail "links did not reach status=ok via health check"

# 启动长连接 SOCKS5 客户端，经 Entry -> Relay -> Landing 访问 Echo 并保持连接活跃
remote "docker run -d --name $CLIENT_CTR --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const sock = net.connect($ENTRY_FWD_PORT, \"$ENTRY_IP\", () => {
  // SOCKS5 greeting: ver=5, 1 method: user/pass (0x02)
  require(\"node:fs\").writeFileSync(\"/tmp/client-source\", sock.localAddress + \":\" + sock.localPort);
  sock.write(Buffer.from([0x05, 0x01, 0x02]));
});
let step = 0;
sock.on(\"data\", buf => {
  if (step === 0) {
    step = 1;
    const u = Buffer.from(\"$SOCKS_USER\");
    const p = Buffer.from(\"$SOCKS_PASS\");
    sock.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
  } else if (step === 1) {
    step = 2;
    const ipParts = \"$ECHO_IP\".split(\".\").map(Number);
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE($ECHO_PORT, 0);
    sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x01]), Buffer.from(ipParts), portBuf]));
  } else if (step === 2) {
    step = 3;
    sock.write(\"HELLO_TOPO\\n\");
    setInterval(() => { try { sock.write(\"PING_TOPO\\n\"); } catch {} }, 1500);
  }
});
sock.on(\"error\", () => {});
setInterval(() => {}, 60000);
'" >/dev/null

# 等待至少 5 秒让连接建立并越过 4 秒缓存窗口
sleep 6

echo "[5/7] 校验 /api/topology、/api/topology/sources、/api/topology/destinations、/api/topology/links/{id}…"
TOPO_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/topology")"
SRC_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/topology/sources")"
DST_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/topology/destinations")"
DETAIL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/topology/links/fwd:$ENTRY_FWD_ID")"

python3 - "$ENTRY_ID" "$RELAY_ID" "$LAND_ID" "$ENTRY_FWD_ID" "$RELAY_FWD_ID" "$USER_ID" "$ECHO_IP" <<PYEOF
import json, sys

entry_id, relay_id, land_id = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
entry_fwd, relay_fwd, user_id = int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6])
echo_ip = sys.argv[7]

topo = json.loads('''$TOPO_JSON''')
src = json.loads('''$SRC_JSON''')
dst = json.loads('''$DST_JSON''')
detail = json.loads('''$DETAIL_JSON''')

srv = {s['id']: s for s in topo['servers']}
assert srv[entry_id]['role'] == 'entry' and srv[entry_id]['depth'] == 0 and srv[entry_id]['can_probe'] is True, srv[entry_id]
assert srv[relay_id]['role'] == 'relay' and srv[relay_id]['depth'] == 1 and srv[relay_id]['can_probe'] is True, srv[relay_id]
assert srv[land_id]['role'] == 'landing' and srv[land_id]['depth'] == 2 and srv[land_id]['can_probe'] is True, srv[land_id]
assert len(topo['ext_entries']) == 2, topo['ext_entries']
assert topo['summary']['connections'] == 1, f"expected 1 landing conn (no double counting), got {topo['summary']}"

# 校验 3 跳路径
three_hop = [p for p in topo['paths'] if len(p['hops']) == 3]
assert len(three_hop) >= 1, f"expected 3-hop path in {topo['paths']}"
hops = three_hop[0]['hops']
assert [h['server_id'] for h in hops] == [entry_id, relay_id, land_id], hops

# 校验用户归属（不重复计数；仅经 Entry->Relay->Landing 进入时，Relay 上 fwd-$RELAY_FWD_ID 来源全为 Entry IP，
# 基于事实排除 1 跳 Relay->Landing 候选，唯一确定 Entry->Relay->Landing，ambiguous=false）
assert src['total_connections'] == 1, src
assert len(src['users']) == 1 and src['users'][0]['user_id'] == user_id, src['users']
u = src['users'][0]
assert u['connections'] == 1 and u['via'] == 'relay', u
assert len(u['routes']) == 1, u['routes']
rt = u['routes'][0]
assert rt['first_server_id'] == entry_id and rt['landing_server_id'] == land_id and rt['ambiguous'] is False and rt['link_ids'] == [f"fwd:{entry_fwd}", f"fwd:{relay_fwd}"], rt
assert len(u['sources']) == 1 and u['sources'][0]['kind'] == 'unknown_relay' and u['sources'][0]['ip'] is None, u['sources']

# 校验目的服务聚合
assert any(item['host'] == echo_ip and item['connections'] == 1 for item in dst['items']), dst

# 校验链路详情
assert detail['link']['id'] == f"fwd:{entry_fwd}", detail['link']
assert len(detail['users']) == 2, detail['users']
assert len(detail['connections']) >= 1, detail['connections']
print("  [OK] topology / sources (unique 2-hop) / destinations / link detail verified")
PYEOF

# CONNUI: use the live client's socket endpoint, not just the container IP.
check_connui() {
  local client="$1" user="$2" hops="$3" query="$4"
  remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/conns$query' | docker exec -i $client node -e '
    const assert = require(\"node:assert/strict\");
    const rows = JSON.parse(require(\"node:fs\").readFileSync(0)).conns;
    assert.equal(rows.length, 1);
    const c = rows[0];
    assert.equal(c.source, require(\"node:fs\").readFileSync(\"/tmp/client-source\", \"utf8\"));
    assert.equal(c.user_id, $user);
    assert.equal(c.node_id, $LAND_ID);
    assert.ok(c.up > 0 && c.down > 0);
    assert.deepEqual(c.via.map(h => h.node_id), [$ENTRY_ID,$RELAY_ID].slice(-$hops));
    assert.deepEqual(c.via.map(h => h.forward_id), [$ENTRY_FWD_ID,$RELAY_FWD_ID].slice(-$hops));
    for (const hop of [...c.via,c]) {
      assert.match(hop.id, /^c-[0-9]+$/);
      console.log(hop.node_id, hop.id);
    }
  '"
}
check_connui "$CLIENT_CTR" "$USER_ID" 2 '' >/dev/null
check_connui "$CLIENT_CTR" "$USER_ID" 2 "?node_id=$ENTRY_ID&user_id=$USER_ID" >/dev/null
echo '  [OK] CONNUI two-hop path and filtered source'

# 再并发启动第二个用户直接从 Relay -> Landing 进入，校验两种来源并存时 ambiguous=true 且 first_server_id=relay_id
remote "docker run -d --name $CLIENT2_CTR --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const sock = net.connect($RELAY_FWD_PORT, \"$RELAY_IP\", () => {
  require(\"node:fs\").writeFileSync(\"/tmp/client-source\", sock.localAddress + \":\" + sock.localPort);
  sock.write(Buffer.from([0x05, 0x01, 0x02]));
});
let step = 0;
sock.on(\"data\", buf => {
  if (step === 0) {
    step = 1;
    const u = Buffer.from(\"$SOCKS2_USER\");
    const p = Buffer.from(\"$SOCKS2_PASS\");
    sock.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
  } else if (step === 1) {
    step = 2;
    const ipParts = \"$ECHO_IP\".split(\".\").map(Number);
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE($ECHO_PORT, 0);
    sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x01]), Buffer.from(ipParts), portBuf]));
  } else if (step === 2) {
    step = 3;
    sock.write(\"HELLO_DIRECT_RELAY\\n\");
    setInterval(() => { try { sock.write(\"PING_DIRECT_RELAY\\n\"); } catch {} }, 1500);
  }
});
sock.on(\"error\", () => {});
setInterval(() => {}, 60000);
'" >/dev/null

sleep 6
SRC_AMBIG_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/topology/sources")"
python3 - "$RELAY_ID" "$LAND_ID" "$USER_ID" "$USER2_ID" <<PYEOF
import json, sys
relay_id, land_id, u1_id, u2_id = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
src = json.loads('''$SRC_AMBIG_JSON''')
assert src['total_connections'] == 2, src
by_u = {u['user_id']: u for u in src['users']}
assert u1_id in by_u and u2_id in by_u, by_u
for uid in (u1_id, u2_id):
    rt = by_u[uid]['routes'][0]
    assert rt['ambiguous'] is True and rt['first_server_id'] == relay_id and rt['landing_server_id'] == land_id and rt['link_ids'] == [], (uid, rt)
print("  [OK] coexisting Entry->Relay and direct Relay->Landing accurately reported as ambiguous=true")
PYEOF
# Leave the second TCP client running while killing its relay and landing sockets.
remote "docker rm -f $CLIENT_CTR >/dev/null"
sleep 2
KILL_ROWS="$(check_connui "$CLIENT2_CTR" "$USER2_ID" 1 '')"
while read -r nid cid; do
  remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
    -d '{\"ids\":[\"$cid\"]}' $BASE_URL/api/nodes/$nid/conns/kill >/dev/null"
done <<< "$KILL_ROWS"
sleep 1
for nid in "$RELAY_ID" "$LAND_ID"; do
  remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$nid/conns | docker exec -i $CLIENT2_CTR node -e '
    const rows = JSON.parse(require(\"node:fs\").readFileSync(0)).conns;
    require(\"node:assert/strict\").equal(rows.length, 0);
  '"
done
echo '  [OK] CONNUI single relay: one live row, real source, traffic and both sockets gone'
remote "docker rm -f $CLIENT2_CTR $CLIENT_CTR >/dev/null 2>&1 || true"

# 启动两个经外部入口访问的真实 SOCKS5 客户端：
#   - topo-alice 经 Ext->Landing ($EXT_IP:$EXT_LAND_PORT -> Landing)
#   - topo-bob   经 Ext->EntryFwd ($EXT_IP:$EXT_ENTRY_PORT -> Entry -> Relay -> Landing)
remote "docker run -d --name $CLIENT_EXT1_CTR --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const sock = net.connect($EXT_LAND_PORT, \"$EXT_IP\", () => {
  sock.write(Buffer.from([0x05, 0x01, 0x02]));
});
let step = 0;
sock.on(\"data\", buf => {
  if (step === 0) {
    step = 1;
    const u = Buffer.from(\"$SOCKS_USER\");
    const p = Buffer.from(\"$SOCKS_PASS\");
    sock.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
  } else if (step === 1) {
    step = 2;
    const ipParts = \"$ECHO_IP\".split(\".\").map(Number);
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE($ECHO_PORT, 0);
    sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x01]), Buffer.from(ipParts), portBuf]));
  } else if (step === 2) {
    step = 3;
    sock.write(\"HELLO_EXT_LAND\\n\");
    setInterval(() => { try { sock.write(\"PING_EXT_LAND\\n\"); } catch {} }, 1500);
  }
});
sock.on(\"error\", () => {});
setInterval(() => {}, 60000);
'" >/dev/null

remote "docker run -d --name $CLIENT_EXT2_CTR --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const sock = net.connect($EXT_ENTRY_PORT, \"$EXT_IP\", () => {
  sock.write(Buffer.from([0x05, 0x01, 0x02]));
});
let step = 0;
sock.on(\"data\", buf => {
  if (step === 0) {
    step = 1;
    const u = Buffer.from(\"$SOCKS2_USER\");
    const p = Buffer.from(\"$SOCKS2_PASS\");
    sock.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
  } else if (step === 1) {
    step = 2;
    const ipParts = \"$ECHO_IP\".split(\".\").map(Number);
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE($ECHO_PORT, 0);
    sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x01]), Buffer.from(ipParts), portBuf]));
  } else if (step === 2) {
    step = 3;
    sock.write(\"HELLO_EXT_ENTRY\\n\");
    setInterval(() => { try { sock.write(\"PING_EXT_ENTRY\\n\"); } catch {} }, 1500);
  }
});
sock.on(\"error\", () => {});
setInterval(() => {}, 60000);
'" >/dev/null

sleep 6
TOPO_EXT_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/topology")"
SRC_EXT_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/topology/sources")"
python3 - "$ENTRY_ID" "$RELAY_ID" "$LAND_ID" "$ENTRY_FWD_ID" "$RELAY_FWD_ID" "$EXT_LAND_ID" "$EXT_ENTRY_ID" "$USER_ID" "$USER2_ID" "$EXT_IP" <<PYEOF
import json, sys
entry_id, relay_id, land_id = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
entry_fwd, relay_fwd = int(sys.argv[4]), int(sys.argv[5])
ext_land_id, ext_entry_id = int(sys.argv[6]), int(sys.argv[7])
u1_id, u2_id, ext_ip = int(sys.argv[8]), int(sys.argv[9]), sys.argv[10]

topo = json.loads('''$TOPO_EXT_JSON''')
src = json.loads('''$SRC_EXT_JSON''')

# 校验 ext_entry 链路与 external 路径
links_by_id = {lk['id']: lk for lk in topo['links']}
lk_ext_land = links_by_id[f"ext:{ext_land_id}"]
lk_ext_entry = links_by_id[f"ext:{ext_entry_id}"]
assert lk_ext_land['kind'] == 'ext_entry' and lk_ext_land['status'] == 'unknown' and lk_ext_land['reason'] == 'ext_no_agent', lk_ext_land
assert lk_ext_entry['kind'] == 'ext_entry' and lk_ext_entry['status'] == 'unknown' and lk_ext_entry['reason'] == 'ext_no_agent', lk_ext_entry

ext_paths = [p for p in topo['paths'] if p['kind'] == 'external']
assert any(len(p['hops']) == 2 and p['hops'][0]['ext_entry_id'] == ext_land_id and p['hops'][1]['server_id'] == land_id for p in ext_paths), ext_paths
assert any(len(p['hops']) == 4 and p['hops'][0]['ext_entry_id'] == ext_entry_id and [h['server_id'] for h in p['hops'][1:]] == [entry_id, relay_id, land_id] for p in ext_paths), ext_paths

# 校验两个外部入口用户的 via=ext_entry, kind=hidden_ext, ip=None, 完整 link_ids，且响应中任何 source.ip 都不等于外部服务器 IP
assert src['total_connections'] == 2, src
by_u = {u['user_id']: u for u in src['users']}
u1, u2 = by_u[u1_id], by_u[u2_id]
assert u1['via'] == 'ext_entry' and u1['sources'][0]['kind'] == 'hidden_ext' and u1['sources'][0]['ip'] is None, u1
assert u1['routes'][0]['link_ids'] == [f"ext:{ext_land_id}"] and u1['routes'][0]['ambiguous'] is False, u1['routes']
assert u2['via'] == 'ext_entry' and u2['sources'][0]['kind'] == 'hidden_ext' and u2['sources'][0]['ip'] is None, u2
assert u2['routes'][0]['link_ids'] == [f"ext:{ext_entry_id}", f"fwd:{entry_fwd}", f"fwd:{relay_fwd}"] and u2['routes'][0]['ambiguous'] is False, u2['routes']

for u in src['users']:
    for s in u['sources']:
        assert s.get('ip') != ext_ip, f"external server IP {ext_ip} leaked as visitor IP: {s}"
print("  [OK] external entries (landing + entry-fwd): paths, links, via=ext_entry, hidden_ext, no ext IP leak verified")
PYEOF
remote "docker rm -f $CLIENT_EXT1_CTR $CLIENT_EXT2_CTR >/dev/null 2>&1 || true"

echo "[6/7] 校验 POST /api/topology/links/{id}/probe（新 Agent 成功、5s 限频、旧 Agent 拒绝、外部入口拒绝）…"
# 两次请求在同一 SSH 会话内紧邻执行，避免建连耗时跨过 5s 冷却期。
PROBE_PAIR="$(remote "set -e
  curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{}' $BASE_URL/api/topology/links/fwd:$ENTRY_FWD_ID/probe
  curl -sS -o /dev/null -w '\n%{http_code}' -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{}' $BASE_URL/api/topology/links/fwd:$ENTRY_FWD_ID/probe")" || fail "immediate probe requests failed"
PROBE_OK="${PROBE_PAIR%$'\n'*}"
RL_CODE="${PROBE_PAIR##*$'\n'}"
printf '%s' "$PROBE_OK" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "ok", d
assert d["loss_percent"] == 0 and d["latency_ms"] is not None, d
assert len(d["targets"]) == 1 and d["targets"][0]["ok"] is True, d
print("  [OK] immediate probe succeeded:", d["status"], "latency_ms=", d["latency_ms"])
'

[ "$RL_CODE" = "429" ] || fail "expected 429 rate_limited within 5s, got $RL_CODE"

OLD_CODE="$(remote "curl -s -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{}' $BASE_URL/api/topology/links/fwd:$OLD_FWD_ID/probe")"
[ "$OLD_CODE" = "409" ] || fail "expected 409 agent_upgrade_required for old agent, got $OLD_CODE"

EXT_CODE="$(remote "curl -s -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{}' $BASE_URL/api/topology/links/ext:1/probe")"
[ "$EXT_CODE" = "400" ] || fail "expected 400 unsupported_ext_entry, got $EXT_CODE"

echo "[7/7] 停掉 Relay Agent，验证故障原因与立即检测失败…"
remote "docker stop $RELAY_CTR >/dev/null"
# 等待 6 秒越过 5 秒立即检测冷却与 4 秒快照缓存
sleep 6

PROBE_DOWN="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{}' $BASE_URL/api/topology/links/fwd:$ENTRY_FWD_ID/probe")"
printf '%s' "$PROBE_DOWN" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "down", d
assert d["reason"] in ("timeout", "refused", "dns", "unreachable", "connect"), d
print("  [OK] probe after stopping relay reported down:", d["reason"], d["reason_text"])
'

TOPO_AFTER="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/topology")"
printf '%s' "$TOPO_AFTER" | python3 -c "
import json, sys
d = json.load(sys.stdin)
by_id = {lk['id']: lk for lk in d['links']}
e = by_id['fwd:$ENTRY_FWD_ID']
r = by_id['fwd:$RELAY_FWD_ID']
assert e['status'] == 'down', e
assert r['status'] == 'down' and r['reason'] == 'source_offline', r
print('  [OK] topology reflects entry->relay down & relay->landing source_offline')
"

echo "PASS: e2e-topo1"
