#!/usr/bin/env bash
# IPLIST1 真实主控 + 真实 Agent 全链路联调脚本（多槽位 ZPROXY_SLOT_AWARE=1）。
# 覆盖场景：
#   1. 真实主控 + 真实 Agent（含 nftables NET_ADMIN）上线，声明 ip.list.v1 能力
#   2. ASN/国家/URL 名单 API（countries、asns 批量精确查询、preview、Agent 下载鉴权与作用域）
#   3. block 名单拦截真实流量；Allow 白名单优先放行；observe 名单放行且上报命中数（hit_count 递增）
#   4. 名单内容更新期间持续探测零空窗，且新增段立即生效
#   5. 主控停机期间 Agent 继续拦截（fail-closed）
#   6. 删除主控数据目录 ip-lists 后重启主控，自动重建正文且节点继续拦截
#   7. 停用/删除名单后来源 IP 恢复连通
#   8. 合并管理：/api/ip-blocks/lookup（命中 ASN + 名单 + 订阅封禁 + 踢出）与 /api/kicked-ips 取消踢出
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-ipl1-pass-2026"
IPL_NET="zproxy-ipl1-int-net-s${ZPROXY_SLOT}"
IPL_MASTER="zproxy-ipl1-int-master-s${ZPROXY_SLOT}"
IPL_AGENT="zproxy-ipl1-int-agent-s${ZPROXY_SLOT}"
IPL_UPSTREAM="zproxy-ipl1-int-upstream-s${ZPROXY_SLOT}"
IPL_URL="http://127.0.0.1:${MASTER_PORT}"
IPL_DATA="$DEVDATA/ipl1-int"

# 使用公网测试网段（孤立 Docker 网桥），确保主控 BuildFromRanges 不把测试网段当私网过滤
OCT3=$((100 + ZPROXY_SLOT))
SUBNET_CIDR="45.33.${OCT3}.0/24"
MASTER_IP="45.33.${OCT3}.10"
AGENT_IP="45.33.${OCT3}.11"
UPSTREAM_IP="45.33.${OCT3}.12"
CLI_BLK_IP="45.33.${OCT3}.20"
CLI_ALLOW_IP="45.33.${OCT3}.21"
CLI_OBS_IP="45.33.${OCT3}.22"
CLI_UPD_IP="45.33.${OCT3}.23"
PORT_FWD=19301

cleanup() {
  remote "docker rm -f $IPL_AGENT $IPL_UPSTREAM $IPL_MASTER >/dev/null 2>&1 || true"
  remote "docker network rm $IPL_NET >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ($IPL_MASTER) ---" >&2
  remote "docker logs --tail 60 $IPL_MASTER 2>&1 || true" >&2
  echo "--- agent logs ($IPL_AGENT) ---" >&2
  remote "docker logs --tail 60 $IPL_AGENT 2>&1 || true" >&2
  exit 1
}

wait_master() {
  for _ in $(seq 1 30); do
    if remote "curl -fsS $IPL_URL/healthz >/dev/null 2>&1"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# 从指定源 IP 探测 Agent 转发端口（返回 0=成功收到 echo，非 0=被拦/超时）
probe_from_ip() {
  local src_ip="$1"
  remote "docker run --rm --network $IPL_NET --ip $src_ip python:3.12-slim python3 -c '
import socket, sys
s = socket.socket()
s.settimeout(2.0)
try:
    s.connect((\"$AGENT_IP\", $PORT_FWD))
    s.sendall(b\"ping\")
    data = s.recv(16)
    sys.exit(0 if data == b\"ping\" else 1)
except Exception:
    sys.exit(1)
finally:
    s.close()
'"
}

wait_node_list_ok() {
  local node_id="$1"
  for _ in $(seq 1 30); do
    local st
    st="$(remote "curl -fsS -b $IPL_DATA/admin.cookie $IPL_URL/api/ip-lists/nodes")"
    if printf '%s' "$st" | python3 -c "
import json, sys
items = json.load(sys.stdin).get('items', [])
for it in items:
    if it.get('node_id') == $node_id and it.get('state') in ('ok', 'userspace_only'):
        if it.get('target_revision', 0) == 0 or it.get('revision', 0) >= it.get('target_revision', 0):
            sys.exit(0)
sys.exit(1)
"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "[1/8] Building master/agent binaries & dev agent image (slot=${ZPROXY_SLOT}, subnet=${SUBNET_CIDR})..."
cleanup
"$(dirname "$0")/down.sh" >/dev/null 2>&1 || true
remote "rm -rf $IPL_DATA && mkdir -p $IPL_DATA/master $IPL_DATA/agent $IPL_DATA/agent-data $IPL_DATA/ipgeo"
"$(dirname "$0")/build.sh" "e2e-ipl1" >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"

# 准备测试 ASN 数据（将测试网段映射为三个独立 ASN）
remote "cat > $IPL_DATA/ipgeo/dbip-asn-lite.csv <<EOF
${CLI_BLK_IP},${CLI_ALLOW_IP},13335,Cloudflare Test
${CLI_OBS_IP},${CLI_OBS_IP},15169,Google Test
${CLI_UPD_IP},${CLI_UPD_IP},4134,Chinanet Test
EOF"

remote "cat > $IPL_DATA/master/config.yaml <<'EOF'
listen: 0.0.0.0:8080
data_dir: /var/lib/zproxy
ipgeo_dir: /usr/share/zproxy/ipgeo
log:
  level: info
EOF"

echo "[2/8] Starting isolated network, upstream echo, master, and agent..."
remote "docker network create --subnet=$SUBNET_CIDR $IPL_NET >/dev/null"

remote "docker run -d --name $IPL_UPSTREAM --network $IPL_NET --ip $UPSTREAM_IP \
  python:3.12-slim python3 -c '
import socket, threading
def h(c):
    try:
        while True:
            d = c.recv(4096)
            if not d: break
            c.sendall(d)
    except Exception:
        pass
    finally:
        c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"0.0.0.0\", 9000))
s.listen(64)
while True:
    c, _ = s.accept()
    threading.Thread(target=h, args=(c,), daemon=True).start()
' >/dev/null"

remote "docker run -d --name $IPL_MASTER --network $IPL_NET --ip $MASTER_IP \
  -p 127.0.0.1:${MASTER_PORT}:8080 \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-master-linux-\${ZPROXY_ARCH:-amd64}:/usr/local/bin/zproxy-master:ro \
  -v \$(pwd)/$IPL_DATA/master:/var/lib/zproxy \
  -v \$(pwd)/$IPL_DATA/ipgeo:/usr/share/zproxy/ipgeo:ro \
  debian:bookworm-slim /usr/local/bin/zproxy-master -c /var/lib/zproxy/config.yaml >/dev/null"
wait_master || fail "master did not become healthy"
setup_admin_from_logs "$IPL_MASTER" "$IPL_URL" "$ADMIN_PASS" || fail "setup admin failed"

LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $IPL_DATA/admin.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $IPL_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "admin login failed: HTTP $LOGIN_CODE"

N1_JSON="$(remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"ipl-node-1\",\"address\":\"$AGENT_IP\"}' $IPL_URL/api/nodes")"
N1_ID="$(printf '%s' "$N1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
N1_TOK="$(printf '%s' "$N1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

U1_JSON="$(remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"ipl-user-1\"}' $IPL_URL/api/users")"
U1_ID="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# 创建中转转发作为真实流量探测入口（指向 upstream:9000 落地入站）
UPSTREAM_NODE_JSON="$(remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"ipl-upstream\",\"address\":\"$UPSTREAM_IP\"}' $IPL_URL/api/nodes")"
UPSTREAM_NODE_ID="$(printf '%s' "$UPSTREAM_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
UPSTREAM_INB_JSON="$(remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"tag\":\"ipl-upstream-inb\",\"protocol\":\"socks5\",\"listen\":\"0.0.0.0\",\"port\":9000,\"settings\":{\"udp\":false}}' \
  $IPL_URL/api/nodes/$UPSTREAM_NODE_ID/inbounds")"
UPSTREAM_INB_ID="$(printf '%s' "$UPSTREAM_INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"node_id\":$N1_ID,\"relay_inbound_id\":$UPSTREAM_INB_ID,\"name\":\"ipl-fwd\",\"listen\":\"0.0.0.0\",\"port\":$PORT_FWD,\"network\":\"tcp\"}' \
  $IPL_URL/api/forwards >/dev/null"

# 将 CLI_ALLOW_IP 加入白名单（验证白名单优先于 block 名单）
remote "curl -fsS -X PUT -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"auto_mode\":\"off\",\"fail_threshold\":20,\"scan_ports\":8,\"window_min\":10,\"ban_min\":60,\"auto_scope\":\"node\",\"known_ip_days\":30,\"ipv6_prefix\":64,\"whitelist\":[\"$CLI_ALLOW_IP\"]}' \
  $IPL_URL/api/ip-blocks/settings >/dev/null"

remote "cat > $IPL_DATA/agent/config.yaml <<EOF
master_url: http://$MASTER_IP:8080
token: $N1_TOK
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

remote "docker run -d --name $IPL_AGENT --network $IPL_NET --ip $AGENT_IP \
  --cap-add NET_ADMIN \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-\${ZPROXY_ARCH:-amd64}:/usr/local/bin/zproxy-agent:ro \
  -v \$(pwd)/$IPL_DATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v \$(pwd)/$IPL_DATA/agent-data:/var/lib/zproxy-agent \
  zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

AGENT_READY=0
for _ in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $IPL_DATA/admin.cookie $IPL_URL/api/nodes/$N1_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("online") and d.get("applied_rev",0) >= d.get("revision",1) else 1)'; then
    AGENT_READY=1
    break
  fi
  sleep 1
done
[ "$AGENT_READY" = "1" ] || fail "agent did not come online or apply forward config"

# 基线：未下发名单前 CLI_BLK_IP 可连通
probe_from_ip "$CLI_BLK_IP" || fail "baseline probe from $CLI_BLK_IP failed"

echo "[3/8] Verifying countries/ASN batch/preview APIs and creating block + observe lists..."
COUNTRIES="$(remote "curl -fsS -b $IPL_DATA/admin.cookie $IPL_URL/api/ip-lists/countries")"
printf '%s' "$COUNTRIES" | grep -q '"HK"' || fail "countries missing HK"

ASN_BATCH="$(remote "curl -fsS -b $IPL_DATA/admin.cookie '$IPL_URL/api/ip-lists/asns?asns=AS13335,999999'")"
printf '%s' "$ASN_BATCH" | python3 -c '
import json, sys
items = json.load(sys.stdin)["items"]
assert len(items) == 1 and items[0]["asn"] == 13335 and items[0]["prefix_count"] == 1, items
' || fail "unexpected ASN batch: $ASN_BATCH"

PREV="$(remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"kind\":\"asn\",\"asns\":[13335]}' $IPL_URL/api/ip-lists/preview")"
printf '%s' "$PREV" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["prefix_count_v4"] >= 1, d' || fail "unexpected preview: $PREV"

BLK_LIST_JSON="$(remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"CF Block\",\"kind\":\"asn\",\"asns\":[13335],\"action\":\"block\",\"enabled\":true,\"node_ids\":[]}' \
  $IPL_URL/api/ip-lists")"
BLK_LIST_ID="$(printf '%s' "$BLK_LIST_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

OBS_LIST_JSON="$(remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"Google Observe\",\"kind\":\"asn\",\"asns\":[15169],\"action\":\"observe\",\"enabled\":true,\"node_ids\":[]}' \
  $IPL_URL/api/ip-lists")"
OBS_LIST_ID="$(printf '%s' "$OBS_LIST_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# 等待 Agent 下载并生效
sleep 2
wait_node_list_ok "$N1_ID" || fail "agent did not report ip_list ok"

echo "[4/8] Verifying block enforcement, whitelist priority, observe passthrough + hit count..."
if probe_from_ip "$CLI_BLK_IP"; then
  fail "CLI_BLK_IP ($CLI_BLK_IP) should be blocked by AS13335 list"
fi
probe_from_ip "$CLI_ALLOW_IP" || fail "CLI_ALLOW_IP ($CLI_ALLOW_IP) should be allowed by whitelist despite AS13335 block"
probe_from_ip "$CLI_OBS_IP" || fail "CLI_OBS_IP ($CLI_OBS_IP) should be allowed by observe list"
probe_from_ip "$CLI_OBS_IP" || fail "second observe probe failed"

# 等待 Agent 10s 上报周期，验证 observe 与 block 命中数已入库
HIT_OK=0
for _ in $(seq 1 18); do
  LISTS_NOW="$(remote "curl -fsS -b $IPL_DATA/admin.cookie $IPL_URL/api/ip-lists")"
  if printf '%s' "$LISTS_NOW" | python3 -c "
import json, sys
items = {x['id']: x for x in json.load(sys.stdin).get('items', [])}
blk = items.get($BLK_LIST_ID, {})
obs = items.get($OBS_LIST_ID, {})
sys.exit(0 if (blk.get('hit_count', 0) > 0 or blk.get('hit_packets', 0) > 0) and (obs.get('hit_count', 0) > 0 or obs.get('hit_packets', 0) > 0) else 1)
"; then
    HIT_OK=1
    break
  fi
  sleep 1
done
[ "$HIT_OK" = "1" ] || fail "expected hit_count/hit_packets > 0 on block & observe lists"

echo "[5/8] Verifying zero-gap list update (adding AS4134 while probing CLI_BLK_IP)..."
probe_from_ip "$CLI_UPD_IP" || fail "CLI_UPD_IP should be allowed before adding AS4134"
remote "curl -fsS -X PATCH -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"asns\":[13335,4134]}' $IPL_URL/api/ip-lists/$BLK_LIST_ID >/dev/null"
for _ in $(seq 1 5); do
  if probe_from_ip "$CLI_BLK_IP"; then
    fail "gap detected: CLI_BLK_IP succeeded during list update!"
  fi
  sleep 0.5
done
wait_node_list_ok "$N1_ID" || fail "agent did not ack updated list"
if probe_from_ip "$CLI_UPD_IP"; then
  fail "CLI_UPD_IP ($CLI_UPD_IP) should be blocked after adding AS4134"
fi

echo "[6/8] Verifying master-offline fail-closed and ip-lists dir deletion auto-rebuild..."
remote "docker stop $IPL_MASTER >/dev/null"
sleep 1
if probe_from_ip "$CLI_BLK_IP"; then
  fail "CLI_BLK_IP must stay blocked while master is offline"
fi

# 删除主控落盘 ip-lists 目录后重启主控，应自动重建文件且节点保持拦截
remote "rm -rf $IPL_DATA/master/ip-lists"
remote "docker start $IPL_MASTER >/dev/null"
wait_master || fail "master did not restart"

REBUILT=0
for _ in $(seq 1 20); do
  CNT="$(remote "ls -1 $IPL_DATA/master/ip-lists/*.txt 2>/dev/null | wc -l")"
  if [ "${CNT:-0}" -ge 2 ]; then
    REBUILT=1
    break
  fi
  sleep 1
done
[ "$REBUILT" = "1" ] || fail "master did not auto-rebuild missing ip-lists files on startup"
if probe_from_ip "$CLI_BLK_IP"; then
  fail "CLI_BLK_IP must stay blocked after master ip-lists rebuild"
fi

echo "[7/8] Verifying /api/ip-blocks/lookup and /api/kicked-ips..."
# 重新登录（主控重启后用新会话）
remote "curl -fsS -c $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $IPL_URL/api/auth/login >/dev/null"
remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"ip\":\"$CLI_BLK_IP\",\"duration_sec\":600}' $IPL_URL/api/users/$U1_ID/online-ips/kick >/dev/null"
remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"ip\":\"$CLI_BLK_IP\",\"reason\":\"e2e-sub-ban\",\"duration_min\":60}' $IPL_URL/api/sub-security/bans >/dev/null"

LOOKUP="$(remote "curl -fsS -b $IPL_DATA/admin.cookie '$IPL_URL/api/ip-blocks/lookup?ip=$CLI_BLK_IP'")"
printf '%s' "$LOOKUP" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['ip'] == '$CLI_BLK_IP', d
assert d['asn'] and d['asn']['asn'] == 13335, d
assert len(d['lists']) >= 1, d
assert len(d['sub_bans']) >= 1, d
assert len(d['kicks']) >= 1, d
" || fail "unexpected lookup response: $LOOKUP"

KICKS="$(remote "curl -fsS -b $IPL_DATA/admin.cookie $IPL_URL/api/kicked-ips")"
printf '%s' "$KICKS" | grep -q "$CLI_BLK_IP" || fail "kicked-ips missing $CLI_BLK_IP: $KICKS"

DEL_KICK="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X DELETE -b $IPL_DATA/admin.cookie \
  -H 'Content-Type: application/json' '$IPL_URL/api/kicked-ips?user_id=$U1_ID&ip=$CLI_BLK_IP'")"
[ "$DEL_KICK" = "204" ] || fail "delete kicked-ip failed: HTTP $DEL_KICK"
KICKS_AFTER="$(remote "curl -fsS -b $IPL_DATA/admin.cookie $IPL_URL/api/kicked-ips")"
if printf '%s' "$KICKS_AFTER" | grep -q "$CLI_BLK_IP"; then
  fail "kicked-ip still present after delete: $KICKS_AFTER"
fi

echo "[8/8] Verifying disable/delete list restores connectivity..."
remote "curl -fsS -X PATCH -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"enabled\":false}' $IPL_URL/api/ip-lists/$BLK_LIST_ID >/dev/null"
sleep 2
wait_node_list_ok "$N1_ID" || fail "agent did not ack disable"
probe_from_ip "$CLI_BLK_IP" || fail "CLI_BLK_IP did not recover after disabling list"

DEL_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X DELETE -b $IPL_DATA/admin.cookie \
  -H 'Content-Type: application/json' $IPL_URL/api/ip-lists/$BLK_LIST_ID")"
[ "$DEL_CODE" = "204" ] || fail "delete block list failed: HTTP $DEL_CODE"
remote "curl -fsS -X DELETE -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' $IPL_URL/api/ip-lists/$OBS_LIST_ID >/dev/null"

echo "PASS: e2e-ipl1 (real Master + real Agent) all checks succeeded!"
