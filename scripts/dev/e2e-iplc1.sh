#!/usr/bin/env bash
# IPLC1 入口端口映射 + 出口 IP 端到端联调脚本（多槽位 ZPROXY_SLOT_AWARE=1）。
# 仅使用 zproxy- 前缀的容器与独立桥接网络（不使用 --network host）。
# 覆盖场景：
#   1. socat 模拟 IPLC 入口：ENTRY_IP:21080 -> IPLC_AGENT_IP:11080；
#      节点 address=ENTRY_IP，SOCKS5 入站 port=11080 / public_port=21080；
#      验证订阅输出 ENTRY_IP:21080，客户端按订阅地址和端口连通上游 HTTP。
#   2. 另一中转节点通过 relay_inbound_id 中转到该 IPLC 入站：
#      - 落地节点未设 relay_address 时，中转目标自动使用 address:public_port (ENTRY_IP:21080) 并连通；
#      - 落地节点设置 relay_address=IPLC_AGENT_IP 后，中转目标自动切为 relay_address:listen_port (IPLC_AGENT_IP:11080) 并连通。
#   3. 出口 IP（egress_ips）：
#      - 中转服务器会话地址受保护；独立出口容器模拟未上报的出口 IP；
#      - 未填 egress_ips 时封禁生效，经中转的流量被落地节点拦截；
#      - 填写 egress_ips=EGRESS_IP 后自动进入落地白名单并放行，且该出口 IP 受保护无法被再次手动封禁。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-iplc1-pass-2026"
IPLC_NET="zproxy-iplc1-net-s${ZPROXY_SLOT}"
IPLC_MASTER="zproxy-iplc1-master-s${ZPROXY_SLOT}"
IPLC_ENTRY="zproxy-iplc1-entry-s${ZPROXY_SLOT}"
EGRESS_CONT="zproxy-iplc1-egress-s${ZPROXY_SLOT}"
IPLC_AGENT="zproxy-iplc1-agent-iplc-s${ZPROXY_SLOT}"
RELAY_AGENT="zproxy-iplc1-agent-relay-s${ZPROXY_SLOT}"
IPLC_UPSTREAM="zproxy-iplc1-upstream-s${ZPROXY_SLOT}"
IPLC_URL="http://127.0.0.1:${MASTER_PORT}"
IPLC_DATA="$DEVDATA/iplc1"

# 使用公网测试网段（孤立 Docker 网桥），确保 IP 封禁与白名单完整生效
OCT3=$((140 + ZPROXY_SLOT))
SUBNET_CIDR="45.34.${OCT3}.0/24"
MASTER_IP="45.34.${OCT3}.10"
ENTRY_IP="45.34.${OCT3}.11"
IPLC_AGENT_IP="45.34.${OCT3}.12"
RELAY_AGENT_IP="45.34.${OCT3}.13"
RELAY_PUBLIC_ADDR="45.34.${OCT3}.99"
UPSTREAM_IP="45.34.${OCT3}.15"
CLIENT_IP="45.34.${OCT3}.20"

LISTEN_PORT=11080
PUBLIC_PORT=21080
RELAY_LISTEN_PORT=18080
RELAY_PUBLIC_PORT=28080

cleanup() {
  remote "docker rm -f $EGRESS_CONT $RELAY_AGENT $IPLC_AGENT $IPLC_ENTRY $IPLC_UPSTREAM $IPLC_MASTER >/dev/null 2>&1 || true"
  remote "docker network rm $IPLC_NET >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ($IPLC_MASTER) ---" >&2
  remote "docker logs --tail 60 $IPLC_MASTER 2>&1 || true" >&2
  echo "--- iplc agent logs ($IPLC_AGENT) ---" >&2
  remote "docker logs --tail 60 $IPLC_AGENT 2>&1 || true" >&2
  echo "--- relay agent logs ($RELAY_AGENT) ---" >&2
  remote "docker logs --tail 60 $RELAY_AGENT 2>&1 || true" >&2
  exit 1
}

wait_master() {
  for _ in $(seq 1 30); do
    if remote "curl -fsS $IPLC_URL/healthz >/dev/null 2>&1"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

wait_node_applied() {
  local node_id="$1"
  for _ in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $IPLC_DATA/admin.cookie $IPLC_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("online") and d.get("revision",0) > 0 and d.get("applied_rev") == d.get("revision") else 1)'; then
      return 0
    fi
    sleep 1
  done
  return 1
}

probe_socks5() {
  local host="$1"
  local port="$2"
  local user="$3"
  local pass="$4"
  remote "docker run --rm --name zproxy-iplc1-client-s${ZPROXY_SLOT}-$$ --network $IPLC_NET --ip $CLIENT_IP \
    curlimages/curl:8.12.1 -fsS --max-time 5 \
    --socks5-hostname '${user}:${pass}@${host}:${port}' \
    http://${UPSTREAM_IP}:8080/ok"
}

echo "[1/7] Building binaries & dev agent image (slot=${ZPROXY_SLOT}, subnet=${SUBNET_CIDR})..."
cleanup
"$(dirname "$0")/down.sh" >/dev/null 2>&1 || true
remote "rm -rf $IPLC_DATA && mkdir -p $IPLC_DATA/master $IPLC_DATA/agent-iplc $IPLC_DATA/agent-iplc-data $IPLC_DATA/agent-relay $IPLC_DATA/agent-relay-data"
"$(dirname "$0")/build.sh" "e2e-iplc1" >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"

remote "cat > $IPLC_DATA/master/config.yaml <<'EOF'
listen: 0.0.0.0:8080
data_dir: /var/lib/zproxy
log:
  level: info
EOF"

echo "[2/7] Starting isolated network, upstream HTTP, socat IPLC entry, and master..."
remote "docker network create --subnet=$SUBNET_CIDR $IPLC_NET >/dev/null"

remote "docker run -d --name $IPLC_UPSTREAM --network $IPLC_NET --ip $UPSTREAM_IP \
  python:3.12-slim python3 -c '
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header(\"Content-Type\", \"text/plain\")
        self.end_headers()
        self.wfile.write(b\"iplc-ok\")
    def log_message(self, *args):
        pass
HTTPServer((\"0.0.0.0\", 8080), H).serve_forever()
' >/dev/null"

remote "docker run -d --name $IPLC_ENTRY --network $IPLC_NET --ip $ENTRY_IP \
  alpine:3.21 sh -c 'apk add --no-cache socat >/dev/null && exec socat TCP-LISTEN:${PUBLIC_PORT},fork,reuseaddr TCP:${IPLC_AGENT_IP}:${LISTEN_PORT}' >/dev/null"

remote "docker run -d --name $IPLC_MASTER --network $IPLC_NET --ip $MASTER_IP \
  -p 127.0.0.1:${MASTER_PORT}:8080 \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-master-linux-\${ZPROXY_ARCH:-amd64}:/usr/local/bin/zproxy-master:ro \
  -v \$(pwd)/$IPLC_DATA/master:/var/lib/zproxy \
  debian:bookworm-slim /usr/local/bin/zproxy-master -c /var/lib/zproxy/config.yaml >/dev/null"

wait_master || fail "master did not become healthy"
setup_admin_from_logs "$IPLC_MASTER" "$IPLC_URL" "$ADMIN_PASS" || fail "setup admin failed"

LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $IPLC_DATA/admin.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $IPLC_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "admin login failed: HTTP $LOGIN_CODE"

echo "[3/7] Creating IPLC landing node, relay node, user, and mapped SOCKS5 inbound..."
# 落地 IPLC 节点：address 指向 socat 入口容器 ENTRY_IP，入站监听 LISTEN_PORT，对外映射 PUBLIC_PORT
IPLC_NODE_JSON="$(remote "curl -fsS -b $IPLC_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"iplc-landing\",\"address\":\"$ENTRY_IP\"}' $IPLC_URL/api/nodes")"
IPLC_NODE_ID="$(printf '%s' "$IPLC_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
IPLC_NODE_TOK="$(printf '%s' "$IPLC_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

# 上游中转节点：address 设为外部入口地址 RELAY_PUBLIC_ADDR（不同于实际容器出口 IP RELAY_AGENT_IP）
RELAY_NODE_JSON="$(remote "curl -fsS -b $IPLC_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"iplc-relay\",\"address\":\"$RELAY_PUBLIC_ADDR\"}' $IPLC_URL/api/nodes")"
RELAY_NODE_ID="$(printf '%s' "$RELAY_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
RELAY_NODE_TOK="$(printf '%s' "$RELAY_NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

USER_JSON="$(remote "curl -fsS -b $IPLC_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"iplc-user\"}' $IPLC_URL/api/users")"
SUB_TOKEN="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"
SOCKS_USER="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
SOCKS_PASS="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

INB_JSON="$(remote "curl -fsS -b $IPLC_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"tag\":\"iplc-s5\",\"protocol\":\"socks5\",\"listen\":\"0.0.0.0\",\"port\":$LISTEN_PORT,\"public_port\":$PUBLIC_PORT,\"settings\":{\"udp\":false},\"enabled\":true}' \
  $IPLC_URL/api/nodes/$IPLC_NODE_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$IPLC_URL" "$IPLC_DATA/admin.cookie" "iplc-plan" "$USER_ID" >/dev/null

# 启动两个真实 Agent（落地节点加 NET_ADMIN 以验证 IP 封禁）
remote "cat > $IPLC_DATA/agent-iplc/config.yaml <<EOF
master_url: http://$MASTER_IP:8080
token: $IPLC_NODE_TOK
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
remote "cat > $IPLC_DATA/agent-relay/config.yaml <<EOF
master_url: http://$MASTER_IP:8080
token: $RELAY_NODE_TOK
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

remote "docker run -d --name $IPLC_AGENT --network $IPLC_NET --ip $IPLC_AGENT_IP \
  --cap-add NET_ADMIN \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-\${ZPROXY_ARCH:-amd64}:/usr/local/bin/zproxy-agent:ro \
  -v \$(pwd)/$IPLC_DATA/agent-iplc/config.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v \$(pwd)/$IPLC_DATA/agent-iplc-data:/var/lib/zproxy-agent \
  zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

remote "docker run -d --name $RELAY_AGENT --network $IPLC_NET --cap-add NET_ADMIN --ip $RELAY_AGENT_IP \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-\${ZPROXY_ARCH:-amd64}:/usr/local/bin/zproxy-agent:ro \
  -v \$(pwd)/$IPLC_DATA/agent-relay/config.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v \$(pwd)/$IPLC_DATA/agent-relay-data:/var/lib/zproxy-agent \
  zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

wait_node_applied "$IPLC_NODE_ID" || fail "iplc landing agent did not apply config"
# 等待 socat 容器安装完毕开始监听 PUBLIC_PORT
for _ in $(seq 1 30); do
  if remote "docker exec $IPLC_ENTRY sh -c 'pgrep -x socat >/dev/null 2>&1'"; then
    break
  fi
  sleep 1
done

echo "[4/7] Verifying subscription uses address:public_port ($ENTRY_IP:$PUBLIC_PORT) and client connects..."
SUB_URI_B64="$(remote "curl -fsS '$IPLC_URL/sub/$SUB_TOKEN?target=uri'")"
SUB_HOST_PORT="$(printf '%s' "$SUB_URI_B64" | python3 -c '
import base64, sys, urllib.parse
raw = base64.b64decode(sys.stdin.read().strip()).decode("utf-8", "replace")
for line in raw.splitlines():
    line = line.strip()
    if line.startswith("socks5://") or line.startswith("socks://"):
        u = urllib.parse.urlparse(line)
        print(f"{u.hostname}:{u.port}")
        sys.exit(0)
sys.exit(1)
')" || fail "no socks5:// URI found in subscription: $SUB_URI_B64"
[ "$SUB_HOST_PORT" = "${ENTRY_IP}:${PUBLIC_PORT}" ] || fail "subscription host:port = $SUB_HOST_PORT, want ${ENTRY_IP}:${PUBLIC_PORT}"

SUB_HOST="${SUB_HOST_PORT%:*}"
SUB_PORT="${SUB_HOST_PORT#*:}"
RESP="$(probe_socks5 "$SUB_HOST" "$SUB_PORT" "$SOCKS_USER" "$SOCKS_PASS")" || fail "direct client connect via subscription $SUB_HOST_PORT failed"
[ "$RESP" = "iplc-ok" ] || fail "unexpected direct response: $RESP"

echo "[5/7] Verifying relay via relay_inbound_id uses address:public_port and connects..."
FWD_JSON="$(remote "curl -fsS -b $IPLC_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"node_id\":$RELAY_NODE_ID,\"relay_inbound_id\":$INB_ID,\"name\":\"iplc-fwd\",\"listen\":\"0.0.0.0\",\"port\":$RELAY_LISTEN_PORT,\"public_port\":$RELAY_PUBLIC_PORT,\"network\":\"tcp\"}' \
  $IPLC_URL/api/forwards")"
FWD_ID="$(printf '%s' "$FWD_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
FWD_TARGET="$(printf '%s' "$FWD_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["targets"][0]["addr"])')"
[ "$FWD_TARGET" = "${ENTRY_IP}:${PUBLIC_PORT}" ] || fail "relay target = $FWD_TARGET, want ${ENTRY_IP}:${PUBLIC_PORT}"
# 新建转发生成了新的中转订阅节点，再建一个包含全部订阅节点的套餐绑定给用户
bind_all_sub_nodes_plan "$IPLC_URL" "$IPLC_DATA/admin.cookie" "iplc-plan-relay" "$USER_ID" >/dev/null

wait_node_applied "$RELAY_NODE_ID" || fail "relay agent did not apply forward config"

# 校验订阅中的中转入口也使用了 RELAY_PUBLIC_ADDR:RELAY_PUBLIC_PORT
SUB_URI2_B64="$(remote "curl -fsS '$IPLC_URL/sub/$SUB_TOKEN?target=uri'")"
SUB_URI2="$(printf '%s' "$SUB_URI2_B64" | python3 -c 'import base64,sys; print(base64.b64decode(sys.stdin.read().strip()).decode("utf-8","replace"))')"
printf '%s' "$SUB_URI2" | grep -q "${RELAY_PUBLIC_ADDR}:${RELAY_PUBLIC_PORT}" || fail "subscription missing mapped relay entry ${RELAY_PUBLIC_ADDR}:${RELAY_PUBLIC_PORT}: $SUB_URI2"

RESP_RELAY="$(probe_socks5 "$RELAY_AGENT_IP" "$RELAY_LISTEN_PORT" "$SOCKS_USER" "$SOCKS_PASS")" || fail "relay connect via address:public_port failed"
[ "$RESP_RELAY" = "iplc-ok" ] || fail "unexpected relay response: $RESP_RELAY"

echo "[6/7] Verifying relay_address switches target to listen_port ($IPLC_AGENT_IP:$LISTEN_PORT)..."
remote "curl -fsS -X PUT -b $IPLC_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"relay_address\":\"$IPLC_AGENT_IP\"}' $IPLC_URL/api/nodes/$IPLC_NODE_ID >/dev/null"
FWD_TARGET2="$(remote "curl -fsS -b $IPLC_DATA/admin.cookie $IPLC_URL/api/forwards/$FWD_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["targets"][0]["addr"])')"
[ "$FWD_TARGET2" = "${IPLC_AGENT_IP}:${LISTEN_PORT}" ] || fail "relay target after relay_address = $FWD_TARGET2, want ${IPLC_AGENT_IP}:${LISTEN_PORT}"
wait_node_applied "$RELAY_NODE_ID" || fail "relay agent did not apply relay_address update"

RESP_DIRECT_RELAY="$(probe_socks5 "$RELAY_AGENT_IP" "$RELAY_LISTEN_PORT" "$SOCKS_USER" "$SOCKS_PASS")" || fail "relay connect via relay_address:listen_port failed"
[ "$RESP_DIRECT_RELAY" = "iplc-ok" ] || fail "unexpected direct relay response: $RESP_DIRECT_RELAY"

echo "[7/7] Verifying egress_ips blocks when unset and allows + protects when set..."
# SRCFIX: the Agent's actual session IP is known even with egress_ips unset.
KNOWN_CODE="$(remote "curl -sS -o $IPLC_DATA/known.out -w '%{http_code}' -b $IPLC_DATA/admin.cookie -H 'Content-Type: application/json' \
  -H 'X-ZProxy-Request: 1' -d '{\"prefixes\":[\"$RELAY_AGENT_IP\"],\"node_ids\":[$IPLC_NODE_ID]}' $IPLC_URL/api/ip-blocks")"
[ "$KNOWN_CODE" = 409 ] || fail "expected session IP to be protected, got $KNOWN_CODE"
remote "grep -q protected_ip $IPLC_DATA/known.out" || fail "missing session IP protection reason"

# Use a separate egress socket not registered with Master. Redirect only this
# fixture's landing port, inside the isolated relay container's network namespace.
remote "docker run -d --name $EGRESS_CONT --network $IPLC_NET alpine:3.21 sh -c 'apk add --no-cache socat >/dev/null && exec socat TCP-LISTEN:${LISTEN_PORT},fork,reuseaddr TCP:${IPLC_AGENT_IP}:${LISTEN_PORT}' >/dev/null"
EGRESS_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $EGRESS_CONT")"
remote "docker exec $EGRESS_CONT sh -ec 'for i in \$(seq 1 30); do pgrep -x socat >/dev/null && exit 0; sleep 1; done; exit 1'" || fail "egress not ready"
remote "docker exec -i $RELAY_AGENT nft -f - <<'NFT'
table ip zproxy_srcfix {
  chain output {
    type nat hook output priority -100; policy accept;
    ip daddr $IPLC_AGENT_IP tcp dport $LISTEN_PORT dnat to $EGRESS_IP:$LISTEN_PORT
  }
}
NFT" || fail "fixture egress redirect failed"
RESP_UNKNOWN_EGRESS="$(probe_socks5 "$RELAY_AGENT_IP" "$RELAY_LISTEN_PORT" "$SOCKS_USER" "$SOCKS_PASS")" || fail "relay connect via relay_address:listen_port failed"
[ "$RESP_UNKNOWN_EGRESS" = "iplc-ok" ] || fail "unexpected direct relay response: $RESP_UNKNOWN_EGRESS"

BLK_CODE="$(remote "curl -sS -o $IPLC_DATA/blk.out -w '%{http_code}' -b $IPLC_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"prefixes\":[\"$EGRESS_IP\"],\"node_ids\":[$IPLC_NODE_ID],\"remark\":\"iplc-egress-test\"}' \
  $IPLC_URL/api/ip-blocks")"
[ "$BLK_CODE" = "200" ] || [ "$BLK_CODE" = "201" ] || fail "expected block on unset egress IP to succeed, got HTTP $BLK_CODE: $(remote "cat $IPLC_DATA/blk.out")"

# 等待防抖推送生效并确认经中转的连接被落地节点拦截
BLOCKED=0
for _ in $(seq 1 15); do
  if ! probe_socks5 "$RELAY_AGENT_IP" "$RELAY_LISTEN_PORT" "$SOCKS_USER" "$SOCKS_PASS" >/dev/null 2>&1; then
    BLOCKED=1
    break
  fi
  sleep 1
done
[ "$BLOCKED" = "1" ] || fail "expected relay traffic from $EGRESS_IP to be blocked before egress_ips is set"

# 给中转节点填写 egress_ips=EGRESS_IP -> 自动进入落地节点白名单，流量恢复放行
remote "curl -fsS -X PUT -b $IPLC_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"egress_ips\":\"$EGRESS_IP\"}' $IPLC_URL/api/nodes/$RELAY_NODE_ID >/dev/null"

ALLOWED=0
for _ in $(seq 1 15); do
  if RESP_AFTER="$(probe_socks5 "$RELAY_AGENT_IP" "$RELAY_LISTEN_PORT" "$SOCKS_USER" "$SOCKS_PASS" 2>/dev/null)" && [ "$RESP_AFTER" = "iplc-ok" ]; then
    ALLOWED=1
    break
  fi
  sleep 1
done
[ "$ALLOWED" = "1" ] || fail "expected relay traffic from $EGRESS_IP to be allowed after setting egress_ips"

# 再次尝试手动封禁该出口 IP 应被保护列表拒绝（409 protected_ip）
PROT_CODE="$(remote "curl -sS -o $IPLC_DATA/prot.out -w '%{http_code}' -b $IPLC_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"prefixes\":[\"$EGRESS_IP\"],\"node_ids\":[$IPLC_NODE_ID],\"remark\":\"should-be-protected\"}' \
  $IPLC_URL/api/ip-blocks")"
[ "$PROT_CODE" = "409" ] || fail "expected 409 protected_ip for egress_ips, got HTTP $PROT_CODE: $(remote "cat $IPLC_DATA/prot.out")"
remote "grep -q 'protected_ip' $IPLC_DATA/prot.out" || fail "expected protected_ip error body, got: $(remote "cat $IPLC_DATA/prot.out")"

echo "PASS: e2e-iplc1 all checks succeeded."
