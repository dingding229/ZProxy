#!/usr/bin/env bash
# IPBLOCK1 节点来源 IP 屏蔽端到端联调脚本（多槽位 ZPROXY_SLOT_AWARE=1）。
# 覆盖场景：
#   1. 保护地址 409 protected_ip（回环 / 节点上报 IP）
#   2. SS2022 + 端口转发 + Snell 三种入口：屏蔽来源 IP 后新连接失败且已有长连接立即断开
#   3. 屏蔽期间同一 IP 访问 Agent 容器上非 ZProxy 端口（模拟 SSH）不受影响
#   4. 主控停掉后 Agent 仍保留名单继续拦截（fail-closed）；Agent 重启后从落盘文件加载继续拦截
#   5. 删除屏蔽条目后恢复连接；清空名单后重启 Agent，来源 IP 可连通且 nft 表 inet zproxy_ipblock 已不存在
#   6. 主控停掉期间条目到期后 Agent 本地自动失效并恢复连接
#   7. 开启自动封禁后使用错误密码触发自动屏蔽（使用测试网段 203.0.113.0/24 避免私网跳过）
#   8. 旧 revision 不会覆盖新名单
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-ib1-pass-2026"
IB_NET="zproxy-ib1-net-s${ZPROXY_SLOT}"
IB_MASTER="zproxy-ib1-master-s${ZPROXY_SLOT}"
IB_AGENT="zproxy-ib1-agent-s${ZPROXY_SLOT}"
IB_UPSTREAM="zproxy-ib1-upstream-s${ZPROXY_SLOT}"
IB_CLIENT="zproxy-ib1-client-s${ZPROXY_SLOT}"
IB_FAKESSH="zproxy-ib1-fakessh-s${ZPROXY_SLOT}"
IB_DATA="$DEVDATA/ib1"
IB_URL="http://127.0.0.1:${MASTER_PORT}"

# 使用 RFC 5737 TEST-NET-3，确保客户端来源 IP 属于公网地址段，可验证自动封禁逻辑
SUBNET_CIDR="203.0.113.$((ZPROXY_SLOT * 64))/26"
MASTER_IP="203.0.113.$((ZPROXY_SLOT * 64 + 10))"
AGENT_IP="203.0.113.$((ZPROXY_SLOT * 64 + 11))"
UPSTREAM_IP="203.0.113.$((ZPROXY_SLOT * 64 + 12))"
CLIENT_IP="203.0.113.$((ZPROXY_SLOT * 64 + 20))"
CLIENT2_IP="203.0.113.$((ZPROXY_SLOT * 64 + 21))"
CLIENT3_IP="203.0.113.$((ZPROXY_SLOT * 64 + 22))"
CLIENT4_IP="203.0.113.$((ZPROXY_SLOT * 64 + 23))"

PORT_FWD=19101
PORT_SS=19102
PORT_SOCKS=19104
PORT_FAKE_SSH=2222
SNELL_RANGE_START=$((35300 + ZPROXY_SLOT * 20))
SNELL_RANGE_END=$((SNELL_RANGE_START + 5))

cleanup() {
  remote "docker rm -f $IB_FAKESSH $IB_CLIENT $IB_UPSTREAM $IB_AGENT $IB_MASTER >/dev/null 2>&1 || true"
  remote "docker network rm $IB_NET >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ($IB_MASTER) ---" >&2
  remote "docker logs --tail 60 $IB_MASTER 2>&1 || true" >&2
  echo "--- agent logs ($IB_AGENT) ---" >&2
  remote "docker logs --tail 60 $IB_AGENT 2>&1 || true" >&2
  exit 1
}

wait_master() {
  for i in $(seq 1 30); do
    if remote "curl -fsS $IB_URL/healthz >/dev/null 2>&1"; then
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
    nj="$(remote "curl -fsS -b $IB_DATA/cookies.txt $IB_URL/api/nodes/$node_id")"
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

start_fake_ssh_on_agent() {
  remote "docker exec -d $IB_AGENT sh -c 'python3 -c \"
import socket, threading
def h(c):
    try:
        c.sendall(b\\\"SSH-OK\\\")
    except Exception:
        pass
    finally:
        c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\\\"0.0.0.0\\\", $PORT_FAKE_SSH))
s.listen(32)
while True:
    c, _ = s.accept()
    threading.Thread(target=h, args=(c,), daemon=True).start()
\" 2>/dev/null || true'"
}

echo "[1/9] Building master & snell_bundled agent binaries (slot=${ZPROXY_SLOT})..."
cleanup
"$(dirname "$0")/down.sh" >/dev/null 2>&1 || true
remote "rm -rf $IB_DATA && mkdir -p $IB_DATA/master $IB_DATA/agent $IB_DATA/agent-data"
ZPROXY_BUILD_TAGS="snell_bundled" "$(dirname "$0")/build.sh" e2e-ib1 >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"

echo "[2/9] Starting isolated network ($SUBNET_CIDR), master, upstream, and agent..."
remote "docker network create --subnet=$SUBNET_CIDR $IB_NET >/dev/null"
remote "cat > $IB_DATA/master/config.yaml <<EOF
listen: 0.0.0.0:8080
base_path: /
data_dir: /var/lib/zproxy
log:
  level: info
EOF"

remote "docker run -d --name $IB_MASTER --network $IB_NET --ip $MASTER_IP \
  -p 127.0.0.1:${MASTER_PORT}:8080 \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-master-linux-\${ZPROXY_ARCH:-amd64}:/usr/local/bin/zproxy-master:ro \
  -v \$(pwd)/$IB_DATA/master/config.yaml:/etc/zproxy/config.yaml:ro \
  -v \$(pwd)/$IB_DATA/master:/var/lib/zproxy \
  debian:bookworm-slim /usr/local/bin/zproxy-master -c /etc/zproxy/config.yaml >/dev/null"
wait_master || fail "master did not become healthy"
setup_admin_from_logs "$IB_MASTER" "$IB_URL" "$ADMIN_PASS" || fail "setup admin failed"

# 启动上游 TCP echo 目标服务（供端口转发测试）
remote "docker run -d --name $IB_UPSTREAM --network $IB_NET --ip $UPSTREAM_IP \
  python:3.12-slim python3 -c '
import socket, threading
def handle(c):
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
    threading.Thread(target=handle, args=(c,), daemon=True).start()
' >/dev/null"

LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $IB_DATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $IB_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "admin login failed: HTTP $LOGIN_CODE"

NODE_JSON="$(remote "curl -fsS -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"ib1-node\",\"address\":\"$AGENT_IP\"}' \
  $IB_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $IB_DATA/agent/config.yaml <<EOF
master_url: http://$MASTER_IP:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

remote "docker run -d --name $IB_AGENT --network $IB_NET --ip $AGENT_IP --cap-add NET_ADMIN \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-\${ZPROXY_ARCH:-amd64}:/usr/local/bin/zproxy-agent:ro \
  -v \$(pwd)/$IB_DATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v \$(pwd)/$IB_DATA/agent-data:/var/lib/zproxy-agent \
  zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

# 在 Agent 同网络命名空间内起一个普通 TCP 监听（PORT_FAKE_SSH），模拟非 ZProxy 服务（如 SSH），共享同一套 nftables
remote "docker run -d --name $IB_FAKESSH --network container:$IB_AGENT \
  python:3.12-slim python3 -c '
import socket, threading
def h(c):
    try:
        c.sendall(b\"SSH-OK\")
    except Exception:
        pass
    finally:
        c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"0.0.0.0\", $PORT_FAKE_SSH))
s.listen(32)
while True:
    c, _ = s.accept()
    threading.Thread(target=h, args=(c,), daemon=True).start()
' >/dev/null"

AGENT_READY=0
for i in $(seq 1 30); do
  NODES_NOW="$(remote "curl -fsS -b $IB_DATA/cookies.txt $IB_URL/api/nodes")"
  if printf '%s' "$NODES_NOW" | python3 -c 'import json,sys; arr=json.load(sys.stdin).get("nodes",[]); sys.exit(0 if any(n.get("online") for n in arr) else 1)'; then
    AGENT_READY=1
    break
  fi
  sleep 1
done
[ "$AGENT_READY" = "1" ] || fail "agent did not come online"

echo "[3/9] Creating test user + TCP forward, SS2022, Snell, SOCKS5 inbounds..."
USER_JSON="$(remote "curl -fsS -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"ib1user\"}' $IB_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# 端口转发（中转转发 TCP -> upstream:9000）
UPSTREAM_NODE_JSON="$(remote "curl -fsS -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"ib1-upstream\",\"address\":\"$UPSTREAM_IP\"}' $IB_URL/api/nodes")"
UPSTREAM_NODE_ID="$(printf '%s' "$UPSTREAM_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
UPSTREAM_INB_JSON="$(remote "curl -fsS -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"ib1-upstream-inb\",\"protocol\":\"socks5\",\"listen\":\"0.0.0.0\",\"port\":9000,\"settings\":{\"udp\":false}}' \
  $IB_URL/api/nodes/$UPSTREAM_NODE_ID/inbounds")"
UPSTREAM_INB_ID="$(printf '%s' "$UPSTREAM_INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

FWD_CODE="$(remote "curl -sS -o $IB_DATA/fwd.out -w '%{http_code}' -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"node_id\":$NODE_ID,\"relay_inbound_id\":$UPSTREAM_INB_ID,\"name\":\"ib1-fwd\",\"listen\":\"0.0.0.0\",\"port\":$PORT_FWD,\"network\":\"tcp\"}' \
  $IB_URL/api/forwards")"
[ "$FWD_CODE" = "201" ] || [ "$FWD_CODE" = "200" ] || fail "create forward failed: HTTP $FWD_CODE ($(remote "cat $IB_DATA/fwd.out"))"

# SS2022 入站
SS_CODE="$(remote "curl -sS -o $IB_DATA/ss.out -w '%{http_code}' -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"ib1-ss\",\"protocol\":\"ss2022\",\"listen\":\"0.0.0.0\",\"port\":$PORT_SS,\"settings\":{\"method\":\"2022-blake3-aes-128-gcm\"}}' \
  $IB_URL/api/nodes/$NODE_ID/inbounds")"
[ "$SS_CODE" = "201" ] || [ "$SS_CODE" = "200" ] || fail "create ss2022 inbound failed: HTTP $SS_CODE ($(remote "cat $IB_DATA/ss.out"))"

# Snell v6 入站（port=0 + 端口范围）
SNELL_CODE="$(remote "curl -sS -o $IB_DATA/snell.out -w '%{http_code}' -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"ib1-snell\",\"protocol\":\"snell\",\"port\":0,\"settings\":{\"version\":6,\"mode\":\"default\",\"port_range_start\":$SNELL_RANGE_START,\"port_range_end\":$SNELL_RANGE_END}}' \
  $IB_URL/api/nodes/$NODE_ID/inbounds")"
[ "$SNELL_CODE" = "201" ] || [ "$SNELL_CODE" = "200" ] || fail "create snell inbound failed: HTTP $SNELL_CODE ($(remote "cat $IB_DATA/snell.out"))"
SNELL_ID="$(remote "cat $IB_DATA/snell.out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# SOCKS5 入站（用于错误密码触发自动封禁）
SOCKS_CODE="$(remote "curl -sS -o $IB_DATA/socks.out -w '%{http_code}' -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"ib1-socks\",\"protocol\":\"socks5\",\"listen\":\"0.0.0.0\",\"port\":$PORT_SOCKS,\"settings\":{}}' \
  $IB_URL/api/nodes/$NODE_ID/inbounds")"
[ "$SOCKS_CODE" = "201" ] || [ "$SOCKS_CODE" = "200" ] || fail "create socks5 inbound failed: HTTP $SOCKS_CODE ($(remote "cat $IB_DATA/socks.out"))"

bind_all_sub_nodes_plan "$IB_URL" "$IB_DATA/cookies.txt" "e2e-ib1-plan" "$USER_ID" >/dev/null
SNELL_JSON="$(remote "curl -fsS -b $IB_DATA/cookies.txt $IB_URL/api/inbounds/$SNELL_ID")"
PORT_SNELL="$(printf '%s' "$SNELL_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for up in d.get('user_ports') or []:
    if up.get('user_id') == $USER_ID:
        print(up['port'])
        sys.exit(0)
sys.exit(1)
")" || fail "failed to get snell user port: $SNELL_JSON"

wait_applied "$NODE_ID" 4 || fail "inbounds/forward did not apply to agent"

echo "[4/9] Verifying protected IP rejection (409 protected_ip)..."
PROT_CODE="$(remote "curl -sS -o $IB_DATA/prot.out -w '%{http_code}' -b $IB_DATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"prefixes\":[\"127.0.0.1\",\"$AGENT_IP\"]}' \
  $IB_URL/api/ip-blocks")"
[ "$PROT_CODE" = "409" ] || fail "expected 409 for protected IPs, got $PROT_CODE ($(remote "cat $IB_DATA/prot.out"))"
remote "grep -q 'protected_ip' $IB_DATA/prot.out" || fail "missing protected_ip code"

echo "[5/9] Verifying manual block drops existing long connection, blocks Forward/SS2022/Snell, and leaves non-ZProxy port unaffected..."
remote "docker run -d --name $IB_CLIENT --network $IB_NET --ip $CLIENT_IP \
  python:3.12-slim sleep 600 >/dev/null"

# 验证屏蔽前转发、SS2022、Snell 与模拟 SSH 端口均可建连
remote "docker exec $IB_CLIENT python3 -c '
import socket
for port in ($PORT_FWD, $PORT_SS, $PORT_SNELL, $PORT_FAKE_SSH):
    s = socket.create_connection((\"$AGENT_IP\", port), timeout=3)
    if port == $PORT_FWD:
        s.sendall(b\"ping\")
        assert s.recv(4) == b\"ping\"
    elif port == $PORT_FAKE_SSH:
        assert s.recv(6) == b\"SSH-OK\"
    s.close()
'" || fail "pre-block connectivity check failed (fwd=$PORT_FWD ss=$PORT_SS snell=$PORT_SNELL ssh=$PORT_FAKE_SSH)"

# 后台保持一条长连接，检测屏蔽后是否被立即断开
remote "docker exec -d $IB_CLIENT sh -c 'python3 -c \"
import socket, time
s = socket.create_connection((\\\"$AGENT_IP\\\", $PORT_FWD), timeout=5)
s.settimeout(12)
s.sendall(b\\\"hello\\\")
assert s.recv(5) == b\\\"hello\\\"
open(\\\"/tmp/conn_ready\\\", \\\"w\\\").write(\\\"1\\\")
try:
    while True:
        time.sleep(0.5)
        s.sendall(b\\\"x\\\")
        d = s.recv(1)
        if not d:
            break
except Exception:
    pass
open(\\\"/tmp/conn_dropped\\\", \\\"w\\\").write(\\\"1\\\")
\"'"

for i in $(seq 1 15); do
  if remote "docker exec $IB_CLIENT test -f /tmp/conn_ready"; then break; fi
  sleep 0.5
done

# 添加屏蔽条目
BLK_JSON="$(remote "curl -fsS -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"prefixes\":[\"$CLIENT_IP\"],\"remark\":\"e2e-manual\",\"node_ids\":[$NODE_ID]}' \
  $IB_URL/api/ip-blocks")"
BLK_ID="$(printf '%s' "$BLK_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["items"][0]["id"])')"
sleep 2

# 断言已有长连接已断开
remote "docker exec $IB_CLIENT test -f /tmp/conn_dropped" || fail "existing long connection was not dropped after blocking"

# 断言新连接在 Forward / SS2022 / Snell 均被拒绝
remote "docker exec $IB_CLIENT python3 -c '
import socket, sys
for port in ($PORT_FWD, $PORT_SS, $PORT_SNELL):
    try:
        s = socket.create_connection((\"$AGENT_IP\", port), timeout=2)
        s.settimeout(2)
        s.sendall(b\"ping\")
        d = s.recv(4)
        s.close()
        if d:
            print(f\"port {port} still responded: {d}\", file=sys.stderr)
            sys.exit(1)
    except Exception:
        pass
'" || fail "blocked client was still able to communicate on ZProxy ports"

# 断言屏蔽期间同一 IP 访问 Agent 容器上非 ZProxy 端口（模拟 SSH）不受影响
remote "docker exec $IB_CLIENT python3 -c '
import socket
s = socket.create_connection((\"$AGENT_IP\", $PORT_FAKE_SSH), timeout=3)
assert s.recv(6) == b\"SSH-OK\"
s.close()
'" || fail "non-ZProxy port ($PORT_FAKE_SSH) was unexpectedly blocked for $CLIENT_IP"
remote "docker rm -f $IB_FAKESSH >/dev/null 2>&1 || true"

echo "[6/9] Verifying persistence across Master stop (fail-closed) and Agent restart..."
remote "docker stop $IB_MASTER >/dev/null"
sleep 1
remote "docker exec $IB_CLIENT python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=2)
    s.settimeout(2)
    s.sendall(b\"ping\")
    if s.recv(4):
        sys.exit(1)
except Exception:
    pass
'" || fail "block did not persist when master stopped"

remote "docker restart $IB_AGENT >/dev/null"
sleep 3
remote "docker exec $IB_CLIENT python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=2)
    s.settimeout(2)
    s.sendall(b\"ping\")
    if s.recv(4):
        sys.exit(1)
except Exception:
    pass
'" || fail "block did not persist after agent restart while master offline"

remote "docker start $IB_MASTER >/dev/null"
wait_master || fail "master failed to restart"
sleep 3

echo "[7/9] Verifying delete restores access, empty list + restart removes nft table, and offline expiry auto-restores..."
DEL_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X DELETE -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' $IB_URL/api/ip-blocks/$BLK_ID")"
[ "$DEL_CODE" = "204" ] || fail "delete block failed: HTTP $DEL_CODE"
sleep 2

remote "docker exec $IB_CLIENT python3 -c '
import socket
s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=3)
s.sendall(b\"ok\")
assert s.recv(2) == b\"ok\"
s.close()
'" || fail "connectivity did not restore after deleting block"

# 清空名单后重启 Agent：来源 IP 仍能连通且 nft 表 inet zproxy_ipblock 已不存在
remote "docker restart $IB_AGENT >/dev/null"
sleep 3
remote "docker exec $IB_CLIENT python3 -c '
import socket
s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=3)
s.sendall(b\"ok\")
assert s.recv(2) == b\"ok\"
s.close()
'" || fail "connectivity failed after clearing list and restarting agent"
if remote "docker exec $IB_AGENT nft list table inet zproxy_ipblock >/dev/null 2>&1"; then
  fail "nft table inet zproxy_ipblock still exists after clearing blocklist and restarting agent"
fi

# 主控停掉期间条目到期后 Agent 本地自动失效恢复连接
EXP_JSON="$(remote "curl -fsS -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"prefixes\":[\"$CLIENT_IP\"],\"duration_min\":1}' $IB_URL/api/ip-blocks")"
EXP_ID="$(printf '%s' "$EXP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["items"][0]["id"])')"
EXP_TS="$(remote "python3 -c 'import time; print(int(time.time()) + 16)'")"
remote "curl -fsS -X PATCH -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"expires_at\":$EXP_TS}' $IB_URL/api/ip-blocks/$EXP_ID >/dev/null"
sleep 2

# 确认已生效屏蔽，随后立即停掉主控
remote "docker exec $IB_CLIENT python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=2)
    s.settimeout(2)
    s.sendall(b\"ping\")
    if s.recv(4):
        sys.exit(1)
except Exception:
    pass
'" || fail "short-TTL block did not take effect before stopping master"

remote "docker stop $IB_MASTER >/dev/null"

# 等待条目在主控离线期间到期并由 Agent 10s 巡检自动解除
RESTORED_OFFLINE=0
for i in $(seq 1 25); do
  if remote "docker exec $IB_CLIENT python3 -c '
import socket
s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=2)
s.sendall(b\"ok\")
assert s.recv(2) == b\"ok\"
s.close()
' >/dev/null 2>&1"; then
    RESTORED_OFFLINE=1
    break
  fi
  sleep 1
done
[ "$RESTORED_OFFLINE" = "1" ] || fail "connectivity did not auto-restore after expiry while master was stopped"

remote "docker start $IB_MASTER >/dev/null"
wait_master || fail "master failed to restart after offline expiry check"
sleep 2

echo "[8/9] Verifying auto-ban trigger via repeated wrong SOCKS5 auth..."
remote "curl -fsS -X PUT -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"auto_mode\":\"enforce\",\"fail_threshold\":5,\"scan_ports\":3,\"window_min\":5,\"ban_min\":5,\"auto_scope\":\"node\",\"known_ip_days\":30,\"ipv6_prefix\":64,\"whitelist\":[]}' \
  $IB_URL/api/ip-blocks/settings >/dev/null"
sleep 2

# 使用独立公网测试 IP $CLIENT2_IP 发送 8 次错误 SOCKS5 用户名/密码认证
remote "docker run --rm --network $IB_NET --ip $CLIENT2_IP python:3.12-slim python3 -c '
import socket
for _ in range(8):
    try:
        s = socket.create_connection((\"$AGENT_IP\", $PORT_SOCKS), timeout=2)
        s.sendall(b\"\x05\x01\x02\")
        s.recv(2)
        s.sendall(b\"\x01\x03bad\x05wrong\")
        s.recv(2)
        s.close()
    except Exception:
        pass
'"

AUTO_FOUND=0
for i in $(seq 1 20); do
  LIST_AUTO="$(remote "curl -fsS -b $IB_DATA/cookies.txt '$IB_URL/api/ip-blocks?source=auto&q=$CLIENT2_IP'")"
  if printf '%s' "$LIST_AUTO" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("total",0)>=1 else 1)'; then
    AUTO_FOUND=1
    break
  fi
  sleep 1
done
[ "$AUTO_FOUND" = "1" ] || fail "auto-ban did not trigger for $CLIENT2_IP"

echo "[B-observe] Verifying observe mode records would_block candidate without blocking..."
remote "curl -fsS -X PUT -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"auto_mode\":\"observe\",\"fail_threshold\":5,\"scan_ports\":3,\"window_min\":5,\"ban_min\":5,\"auto_scope\":\"node\",\"known_ip_days\":30,\"ipv6_prefix\":64,\"whitelist\":[]}' \
  $IB_URL/api/ip-blocks/settings >/dev/null"
sleep 2

remote "docker run --rm --network $IB_NET --ip $CLIENT3_IP python:3.12-slim python3 -c '
import socket
for _ in range(8):
    try:
        s = socket.create_connection((\"$AGENT_IP\", $PORT_SOCKS), timeout=2)
        s.sendall(b\"\x05\x01\x02\")
        s.recv(2)
        s.sendall(b\"\x01\x03bad\x05wrong\")
        s.recv(2)
        s.close()
    except Exception:
        pass
'"

OBS_FOUND=0
for i in $(seq 1 20); do
  CANDS="$(remote "curl -fsS -b $IB_DATA/cookies.txt '$IB_URL/api/ip-blocks/candidates?page=1&page_size=50'")"
  if printf '%s' "$CANDS" | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if any(c.get('prefix')=='$CLIENT3_IP/32' and c.get('verdict')=='would_block' for c in d.get('items',[])) else 1)"; then
    OBS_FOUND=1
    break
  fi
  sleep 1
done
[ "$OBS_FOUND" = "1" ] || fail "observe mode did not record would_block candidate for $CLIENT3_IP"
OBS_BLKS="$(remote "curl -fsS -b $IB_DATA/cookies.txt '$IB_URL/api/ip-blocks?source=auto&q=$CLIENT3_IP'")"
printf '%s' "$OBS_BLKS" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("total",0)==0 else 1)' || fail "observe mode unexpectedly blocked $CLIENT3_IP"

echo "[B-known-user] Verifying known user IP is protected from auto-ban and recorded as known_user candidate..."
# 在 known_client_ips 写入 ib1user 的已知来源 IP $CLIENT4_IP（模拟历史已认证用户），切到 enforce 模式触发错误密码
remote "python3 -c \"import sqlite3, time; db=sqlite3.connect('$IB_DATA/master/zproxy.db'); db.execute('INSERT OR REPLACE INTO known_client_ips (ip, user_id, ip_prefix64, last_seen) VALUES (?, ?, ?, ?)', ('$CLIENT4_IP', $USER_ID, '', int(time.time())-3600)); db.commit(); db.close()\""
remote "curl -fsS -X PUT -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"auto_mode\":\"enforce\",\"fail_threshold\":5,\"scan_ports\":3,\"window_min\":5,\"ban_min\":5,\"auto_scope\":\"node\",\"known_ip_days\":30,\"ipv6_prefix\":64,\"whitelist\":[]}' \
  $IB_URL/api/ip-blocks/settings >/dev/null"
sleep 2

remote "docker run --rm --network $IB_NET --ip $CLIENT4_IP python:3.12-slim python3 -c '
import socket
for _ in range(8):
    try:
        s = socket.create_connection((\"$AGENT_IP\", $PORT_SOCKS), timeout=2)
        s.sendall(b\"\x05\x01\x02\")
        s.recv(2)
        s.sendall(b\"\x01\x03bad\x05wrong\")
        s.recv(2)
        s.close()
    except Exception:
        pass
'"

KNOWN_FOUND=0
for i in $(seq 1 20); do
  CANDS="$(remote "curl -fsS -b $IB_DATA/cookies.txt '$IB_URL/api/ip-blocks/candidates?page=1&page_size=50'")"
  if printf '%s' "$CANDS" | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if any(c.get('prefix')=='$CLIENT4_IP/32' and c.get('verdict')=='known_user' for c in d.get('items',[])) else 1)"; then
    KNOWN_FOUND=1
    break
  fi
  sleep 1
done
[ "$KNOWN_FOUND" = "1" ] || fail "known user IP $CLIENT4_IP was not recorded as known_user candidate"
KNOWN_BLKS="$(remote "curl -fsS -b $IB_DATA/cookies.txt '$IB_URL/api/ip-blocks?source=auto&q=$CLIENT4_IP'")"
printf '%s' "$KNOWN_BLKS" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("total",0)==0 else 1)' || fail "known user IP $CLIENT4_IP was unexpectedly auto-banned"

remote "curl -fsS -X DELETE -b $IB_DATA/cookies.txt -H 'Content-Type: application/json' $IB_URL/api/ip-blocks/candidates >/dev/null"

echo "[9/9] Verifying stale revision does not overwrite newer Agent blocklist..."
# 在 Agent 落盘文件写入一条带超大 revision 的屏蔽条目，重启 Agent 后与主控重连（主控下发较小 revision），验证旧 revision 不会覆盖新名单
remote "docker stop $IB_AGENT >/dev/null"
remote "python3 -c '
import json
p = \"$IB_DATA/agent-data/ip-blocks.json\"
d = {\"revision\": 9999999999999, \"entries\": [{\"id\": 999999, \"prefix\": \"$CLIENT_IP/32\", \"expires_at\": 0}], \"allow\": [], \"auto_watch\": False}
open(p, \"w\").write(json.dumps(d))
' && chmod 600 $IB_DATA/agent-data/ip-blocks.json"
remote "docker start $IB_AGENT >/dev/null"
sleep 4

# 即使主控上线推送了较低 revision 的空/旧名单，Agent 仍保留高 revision 的屏蔽条目
remote "docker exec $IB_CLIENT python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=2)
    s.settimeout(2)
    s.sendall(b\"ping\")
    if s.recv(4):
        sys.exit(1)
except Exception:
    pass
'" || fail "stale revision from master overwrote newer agent blocklist"

echo "[A-IPBLOCK2] Verifying nftables lease renewal (no gap) and auto-expiry after Agent stop..."
# 以短租约（9s，约每 3s 续租一次）重启 Agent，验证续租期间持续探测始终被拦截，且无空窗
remote "docker rm -f $IB_AGENT >/dev/null 2>&1 || true"
remote "docker run -d --name $IB_AGENT --network $IB_NET --ip $AGENT_IP --cap-add NET_ADMIN \
  -e ZPROXY_IPBLOCK_LEASE_SEC=9 \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-\${ZPROXY_ARCH:-amd64}:/usr/local/bin/zproxy-agent:ro \
  -v \$(pwd)/$IB_DATA/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v \$(pwd)/$IB_DATA/agent-data:/var/lib/zproxy-agent \
  zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"
sleep 3

# 确认 nft 集合带 timeout 9s 租约与 blocked_v4_conn 连接计数集合
remote "docker exec $IB_AGENT nft list set inet zproxy_ipblock blocked_v4 | grep -q 'timeout 9s'" \
  || fail "blocked_v4 does not carry expected 9s lease timeout"
remote "docker exec $IB_AGENT nft list set inet zproxy_ipblock blocked_v4_conn >/dev/null 2>&1" \
  || fail "blocked_v4_conn set missing in inet zproxy_ipblock"

# 跨 13 秒（超过 9 秒租约，覆盖多次续租）每秒探测一次，必须始终被拦截、无空窗
remote "docker exec $IB_CLIENT python3 -c '
import socket, sys, time
for i in range(13):
    try:
        s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=1)
        s.settimeout(1)
        s.sendall(b\"ping\")
        d = s.recv(4)
        s.close()
        if d:
            print(f\"probe {i} bypassed block during lease renewal: {d}\", file=sys.stderr)
            sys.exit(1)
    except Exception:
        pass
    time.sleep(1)
'" || fail "blocked IP bypassed nftables during lease renewal window"

# 停掉 Agent 后在独立容器里建立同样的短租约表（timeout 6s，无 Agent 续租），验证最迟租约到期后自动失效恢复连通
IB_LEASE="zproxy-ib1-lease-s${ZPROXY_SLOT}"
IB_LEASE_SRV="zproxy-ib1-lease-srv-s${ZPROXY_SLOT}"
remote "docker rm -f $IB_AGENT $IB_LEASE_SRV $IB_LEASE >/dev/null 2>&1 || true"
remote "docker run -d --name $IB_LEASE --network $IB_NET --ip $AGENT_IP --cap-add NET_ADMIN \
  zproxy-dev-agent:local sleep 60 >/dev/null"
remote "docker run -d --name $IB_LEASE_SRV --network container:$IB_LEASE \
  python:3.12-slim python3 -c '
import socket, threading
def h(c):
    try:
        d = c.recv(16)
        if d: c.sendall(d)
    finally:
        c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"0.0.0.0\", $PORT_FWD))
s.listen(16)
while True:
    c, _ = s.accept()
    threading.Thread(target=h, args=(c,), daemon=True).start()
' >/dev/null"
sleep 1

# 服务就绪后再下发 6s 短租约表，避免容器启动耗时提前耗尽租约
remote "docker exec -i $IB_LEASE nft -f - <<NFT
add table inet zproxy_ipblock
add chain inet zproxy_ipblock input { type filter hook input priority filter; policy accept; }
add set inet zproxy_ipblock ports_tcp { type inet_service; flags interval; auto-merge; }
add element inet zproxy_ipblock ports_tcp { $PORT_FWD }
add set inet zproxy_ipblock blocked_v4 { type ipv4_addr; flags interval,timeout; counter; }
add element inet zproxy_ipblock blocked_v4 { $CLIENT_IP/32 timeout 6s }
add rule inet zproxy_ipblock input tcp dport @ports_tcp ip saddr @blocked_v4 drop
NFT"

# 租约期内应被拦截
remote "docker exec $IB_CLIENT python3 -c '
import socket, sys
try:
    s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=1)
    s.settimeout(1)
    s.sendall(b\"ok\")
    if s.recv(2):
        sys.exit(1)
except Exception:
    pass
'" || { remote "docker rm -f $IB_LEASE_SRV $IB_LEASE >/dev/null 2>&1 || true"; fail "manual short-lease nft table did not block client initially"; }

# 等待 7 秒（超过 6s 租约且无 Agent 续租），应自动失效恢复连通
sleep 7
remote "docker exec $IB_CLIENT python3 -c '
import socket
s = socket.create_connection((\"$AGENT_IP\", $PORT_FWD), timeout=2)
s.sendall(b\"ok\")
assert s.recv(2) == b\"ok\"
s.close()
'" || { remote "docker rm -f $IB_LEASE_SRV $IB_LEASE >/dev/null 2>&1 || true"; fail "short-lease nft entry did not auto-expire after stopping agent"; }
remote "docker rm -f $IB_LEASE_SRV $IB_LEASE >/dev/null 2>&1 || true"

echo "PASS: e2e-ib1 all checks succeeded!"
