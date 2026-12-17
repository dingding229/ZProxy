#!/usr/bin/env bash
# EXTENTRY1：入站与中转转发「外部入口」端到端联调脚本：
#   - 仅使用 zproxy- 前缀容器与网络，不使用 --network host
#   - 场景：
#     1. 启动 Master + 落地 Agent（Socks5 18105 + Snell 端口段 20000-20004）+ 中转 Agent（20001 -> 落地 18105）
#     2. 启动无 Agent 的纯 Alpine nftables 容器做端口转发 + MASQUERADE：
#        - 外部 30001 -> 落地 Agent 18105（指向入站的外部入口）
#        - 外部 30002 -> 中转 Agent 20001 -> 落地 Agent 18105（指向中转转发的外部入口）
#        - 外部 31000-31004 -> 落地 Agent 20000-20004（Snell 端口段逐端口映射）
#     3. 为用户创建「仅含外部入口」的套餐（不含直连与中转），验证：
#        - 订阅只包含外部节点，不包含直连和中转
#        - Snell 端口段外部节点端口偏移正确（31000 + userPort - 20000）
#        - 客户端按订阅中的外部入口（30001 与 30002）真实连通目标服务并产生流量，准确计入该用户
#        - 原直连（18105）与原中转（20001）仍可正常连通
#     4. 停用外部入口后，订阅中立即消失
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
EE_DIR="$DEVDATA/extentry1"
RELAY_CTR="zproxy-extentry1-relay${SLOT_SUFFIX}"
NFT_CTR="zproxy-extentry1-nft${SLOT_SUFFIX}"
TARGET_CTR="zproxy-extentry1-target${SLOT_SUFFIX}"
CLIENT_CTR="zproxy-extentry1-client${SLOT_SUFFIX}"

SOCKS_PORT=18105
RELAY_PORT=20001
EXT_DIRECT_PORT=30001
EXT_RELAY_PORT=30002
SNELL_START=20000
SNELL_END=20004
EXT_SNELL_START=31000

cleanup_extentry1() {
  remote "docker rm -f $CLIENT_CTR $NFT_CTR $RELAY_CTR $TARGET_CTR >/dev/null 2>&1 || true"
}
trap cleanup_extentry1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- landing agent logs ---" >&2
  remote "docker logs --tail 30 $DEV_AGENT 2>&1 || true" >&2
  echo "--- relay agent logs ---" >&2
  remote "docker logs --tail 30 $RELAY_CTR 2>&1 || true" >&2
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

echo "[1/7] 清理槽位 ${ZPROXY_SLOT}、构建二进制并启动 Master…"
cleanup_extentry1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $EE_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $EE_DIR/relay $EE_DIR/relay-data"
"$(dirname "$0")/build.sh" e2e-extentry1 >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"
"$(dirname "$0")/up.sh" "$DEV_MASTER"

for _ in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  sleep 1
done
setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" "admin"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"
# 允许代理访问容器私网内的测试目标 HTTP 服务（沿用 e2e-subn1）
remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

echo "[2/7] 启动目标 HTTP 容器、落地 Agent、中转 Agent 与无 Agent 的 nftables 容器…"
# 目标容器：返回 64 KiB 测试数据（沿用 e2e-subn1 的 node HTTP 服务）
remote "docker run -d --name $TARGET_CTR --network $DEV_NET $NODE_IMAGE node -e 'require(\"http\").createServer((_,res)=>{res.writeHead(200,{\"Content-Type\":\"application/octet-stream\",\"Content-Length\":\"65536\"});res.end(Buffer.alloc(65536,65));}).listen(8080)'" >/dev/null
TARGET_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $TARGET_CTR")"

# 创建落地与中转节点记录
LANDING_CREATE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"Demo JP\",\"address\":\"198.51.100.10\"}' $BASE_URL/api/nodes")"
LANDING_ID="$(printf '%s' "$LANDING_CREATE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
LANDING_TOKEN="$(printf '%s' "$LANDING_CREATE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

RELAY_CREATE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"Demo HK\",\"address\":\"198.51.100.20\"}' $BASE_URL/api/nodes")"
RELAY_ID="$(printf '%s' "$RELAY_CREATE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
RELAY_TOKEN="$(printf '%s' "$RELAY_CREATE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

# 写入 Agent 配置并启动落地 Agent
remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://${DEV_MASTER}:8080
token: ${LANDING_TOKEN}
data_dir: /data
traffic_interval: 2s
EOF"
"$(dirname "$0")/up.sh" "$DEV_AGENT"
wait_online "$LANDING_ID" || fail "landing agent did not come online"
LANDING_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $DEV_AGENT")"

# 启动中转 Agent（使用已构建的 dev agent 镜像与二进制）
AGENT_IMAGE="$(remote "docker inspect -f '{{.Config.Image}}' $DEV_AGENT")"
AGENT_BIN_HOST="$(remote "docker inspect -f '{{range .Mounts}}{{if eq .Destination \"/usr/local/bin/zproxy-agent\"}}{{.Source}}{{end}}{{end}}' $DEV_AGENT")"
remote "cat > $EE_DIR/relay/config.yaml <<EOF
master_url: http://${DEV_MASTER}:8080
token: ${RELAY_TOKEN}
data_dir: /var/lib/zproxy-agent
traffic_interval: 2s
EOF"
remote "docker run -d --name $RELAY_CTR --network $DEV_NET --cap-add NET_ADMIN -v ${AGENT_BIN_HOST}:/usr/local/bin/zproxy-agent:ro -v $EE_DIR/relay/config.yaml:/etc/zproxy-agent/config.yaml:ro -v $EE_DIR/relay-data:/var/lib/zproxy-agent $AGENT_IMAGE /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml" >/dev/null
wait_online "$RELAY_ID" || fail "relay agent did not come online"
RELAY_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $RELAY_CTR")"

# 更新两台服务器的真实容器内网 IP（作为 address）以便中转连接与测试
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"address\":\"${LANDING_IP}\"}' $BASE_URL/api/nodes/$LANDING_ID >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"address\":\"${RELAY_IP}\"}' $BASE_URL/api/nodes/$RELAY_ID >/dev/null"

# 启动无 Agent 的外部 nftables 容器
remote "docker run -d --name $NFT_CTR --network $DEV_NET --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 alpine:3.20 sh -c 'apk add --no-cache nftables >/dev/null 2>&1 && sleep 3600'" >/dev/null
NFT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $NFT_CTR")"
# 等待 nftables 安装完成
for _ in $(seq 1 30); do
  if remote "docker exec $NFT_CTR which nft >/dev/null 2>&1"; then break; fi
  sleep 1
done
remote "docker exec -i $NFT_CTR nft -f - <<EOF
table ip zproxy_ext_e2e {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    tcp dport ${EXT_DIRECT_PORT} dnat to ${LANDING_IP}:${SOCKS_PORT}
    tcp dport ${EXT_RELAY_PORT} dnat to ${RELAY_IP}:${RELAY_PORT}
    tcp dport 31000 dnat to ${LANDING_IP}:20000
    tcp dport 31001 dnat to ${LANDING_IP}:20001
    tcp dport 31002 dnat to ${LANDING_IP}:20002
    tcp dport 31003 dnat to ${LANDING_IP}:20003
    tcp dport 31004 dnat to ${LANDING_IP}:20004
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip daddr ${LANDING_IP} masquerade
    ip daddr ${RELAY_IP} masquerade
  }
}
EOF" || fail "apply nftables rules on external container"

echo "[3/7] 创建落地入站（Socks5 + Snell 端口段）、中转转发与三个外部入口…"
SOCKS_INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"tag\":\"socks-jp\",\"name\":\"JP Socks5\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":${SOCKS_PORT},\"settings\":{\"udp\":false},\"enabled\":true}' $BASE_URL/api/nodes/$LANDING_ID/inbounds")"
SOCKS_INB_ID="$(printf '%s' "$SOCKS_INB_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("id") or d["inbound"]["id"])')"

SNELL_INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"tag\":\"snell-jp\",\"name\":\"JP Snell\",\"protocol\":\"snell\",\"listen\":\"::\",\"port\":${SNELL_START},\"settings\":{\"version\":5,\"port_range_start\":${SNELL_START},\"port_range_end\":${SNELL_END},\"ipv6\":false},\"enabled\":true}' $BASE_URL/api/nodes/$LANDING_ID/inbounds")"
SNELL_INB_ID="$(printf '%s' "$SNELL_INB_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("id") or d["inbound"]["id"])')"

RELAY_FWD_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"items\":[{\"node_id\":${RELAY_ID},\"port\":${RELAY_PORT},\"network\":\"tcp\",\"name\":\"HK->JP Socks5\"}]}' $BASE_URL/api/inbounds/$SOCKS_INB_ID/relays")"
RELAY_FWD_ID="$(printf '%s' "$RELAY_FWD_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); arr=d.get("relays") or d.get("forwards") or []; print(arr[0]["id"])')"

EXT_DIRECT_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"Ext-Direct\",\"host\":\"${NFT_IP}\",\"port\":${EXT_DIRECT_PORT},\"enabled\":true}' $BASE_URL/api/inbounds/$SOCKS_INB_ID/ext-entries")"
EXT_DIRECT_ID="$(printf '%s' "$EXT_DIRECT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ext_entry"]["id"])')"
EXT_DIRECT_SN_ID="$(printf '%s' "$EXT_DIRECT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ext_entry"]["sub_node_id"])')"

EXT_RELAY_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"Ext-Relay\",\"host\":\"${NFT_IP}\",\"port\":${EXT_RELAY_PORT},\"enabled\":true}' $BASE_URL/api/forwards/$RELAY_FWD_ID/ext-entries")"
EXT_RELAY_ID="$(printf '%s' "$EXT_RELAY_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ext_entry"]["id"])')"
EXT_RELAY_SN_ID="$(printf '%s' "$EXT_RELAY_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ext_entry"]["sub_node_id"])')"

EXT_SNELL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"Ext-Snell\",\"host\":\"${NFT_IP}\",\"port\":${EXT_SNELL_START},\"enabled\":true}' $BASE_URL/api/inbounds/$SNELL_INB_ID/ext-entries")"
EXT_SNELL_SN_ID="$(printf '%s' "$EXT_SNELL_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ext_entry"]["sub_node_id"])')"

echo "[4/7] 创建「仅含外部入口」套餐并分配给用户，验证订阅输出与 Snell 端口偏移…"
api_req() {
  local method="$1" url="$2" body="${3:-}"
  local out code
  if [ -n "$body" ]; then
    out="$(remote "curl -sS -w '\n%{http_code}' -X $method -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d $(printf %q "$body") $(printf %q "$url")")"
  else
    out="$(remote "curl -sS -w '\n%{http_code}' -X $method -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' $(printf %q "$url")")"
  fi
  code="${out##*$'\n'}"
  out="${out%$'\n'*}"
  if [ "$code" -lt 200 ] || [ "$code" -ge 300 ]; then
    fail "HTTP $code on $method $url: $out"
  fi
  printf '%s' "$out"
}

PLAN_JSON="$(api_req POST "$BASE_URL/api/plans" "{\"name\":\"ExtOnlyPlan\",\"quota_bytes\":0,\"period_kind\":\"none\",\"count_mode\":\"both\",\"multiplier\":1.0,\"duration_days\":0,\"sub_node_ids\":[${EXT_DIRECT_SN_ID},${EXT_RELAY_SN_ID},${EXT_SNELL_SN_ID}]}")"
PLAN_ID="$(printf '%s' "$PLAN_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("id") or d["plan"]["id"])')"

USER_JSON="$(api_req POST "$BASE_URL/api/users" "{\"name\":\"extuser\"}")"
read -r USER_ID SUB_TOKEN SOCKS_USER SOCKS_PASS < <(printf '%s' "$USER_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
u = d.get("user") or d
print(u["id"], u["sub_token"], u["socks_user"], u["socks_pass"])
')

api_req POST "$BASE_URL/api/users/$USER_ID/plans" "{\"plan_id\":${PLAN_ID}}" >/dev/null

wait_applied "$LANDING_ID" 2 || fail "landing agent did not apply config"
wait_applied "$RELAY_ID" 1 || fail "relay agent did not apply config"

# 获取订阅（URI 格式为 base64 编码，Surge 格式包含 Snell）
SUB_URI="$(remote "curl -fsS $BASE_URL/sub/${SUB_TOKEN}?target=uri" | base64 -d)"
SUB_SURGE="$(remote "curl -fsS $BASE_URL/sub/${SUB_TOKEN}?target=surge")"

# 校验订阅中不包含直连（LANDING_IP:18105）与原中转（RELAY_IP:20001），且包含两个 Socks5 外部入口
printf '%s' "$SUB_URI" | grep -q "${NFT_IP}:${EXT_DIRECT_PORT}" || fail "URI sub missing direct ext entry ${NFT_IP}:${EXT_DIRECT_PORT}: $SUB_URI"
printf '%s' "$SUB_URI" | grep -q "${NFT_IP}:${EXT_RELAY_PORT}" || fail "URI sub missing relay ext entry ${NFT_IP}:${EXT_RELAY_PORT}: $SUB_URI"
if printf '%s' "$SUB_URI" | grep -q "${LANDING_IP}:${SOCKS_PORT}"; then
  fail "URI sub should NOT contain direct landing node ${LANDING_IP}:${SOCKS_PORT}: $SUB_URI"
fi
if printf '%s' "$SUB_URI" | grep -q "${RELAY_IP}:${RELAY_PORT}"; then
  fail "URI sub should NOT contain original relay node ${RELAY_IP}:${RELAY_PORT}: $SUB_URI"
fi

# 校验 Snell 外部入口端口偏移
SNELL_USER_PORT="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$SNELL_INB_ID" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for up in d.get('user_ports') or []:
    if up.get('user_id') == $USER_ID:
        print(up.get('port', 0))
        break
")"
[ -n "$SNELL_USER_PORT" ] && [ "$SNELL_USER_PORT" -ge "$SNELL_START" ] || fail "user not allocated snell port: $SNELL_USER_PORT"
WANT_EXT_SNELL_PORT=$((EXT_SNELL_START + SNELL_USER_PORT - SNELL_START))
printf '%s' "$SUB_SURGE" | grep -q "${NFT_IP}, ${WANT_EXT_SNELL_PORT}" || fail "Surge sub missing shifted Snell ext port ${WANT_EXT_SNELL_PORT}: $SUB_SURGE"
echo "  订阅校验通过：仅输出外部入口，Snell 端口偏移 ${SNELL_USER_PORT} -> ${WANT_EXT_SNELL_PORT} 精确匹配"

echo "[5/7] 真实流量连通性验证（外部->落地、外部->中转->落地、原中转、原直连）…"
# 先确认目标 HTTP 服务本身在容器网络内可达
TARGET_SELF_BYTES="$(remote "docker run --rm --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 5 http://${TARGET_CTR}:8080/ | wc -c" | tr -d '[:space:]')"
[ "$TARGET_SELF_BYTES" = "65536" ] || fail "target httpd self-check failed: got=${TARGET_SELF_BYTES} logs=$(remote "docker logs $TARGET_CTR 2>&1 || true")"

run_socks_fetch() {
  local proxy_host="$1" proxy_port="$2"
  local got_bytes
  got_bytes="$(remote "docker run --rm --name $CLIENT_CTR --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 15 --socks5-hostname '${SOCKS_USER}:${SOCKS_PASS}@${proxy_host}:${proxy_port}' http://${TARGET_CTR}:8080/ | wc -c" || echo 0)"
  got_bytes="$(printf '%s' "$got_bytes" | tr -d '[:space:]')"
  [ "$got_bytes" = "65536" ] || fail "socks fetch via ${proxy_host}:${proxy_port} returned ${got_bytes} bytes, want 65536"
}

run_socks_fetch "$NFT_IP" "$EXT_DIRECT_PORT"
echo "  外部->落地 (${NFT_IP}:${EXT_DIRECT_PORT}) 连通并传输 65536 字节"
run_socks_fetch "$NFT_IP" "$EXT_RELAY_PORT"
echo "  外部->中转->落地 (${NFT_IP}:${EXT_RELAY_PORT}) 连通并传输 65536 字节"
run_socks_fetch "$RELAY_IP" "$RELAY_PORT"
echo "  原中转 (${RELAY_IP}:${RELAY_PORT}) 仍可用"
run_socks_fetch "$LANDING_IP" "$SOCKS_PORT"
echo "  原直连 (${LANDING_IP}:${SOCKS_PORT}) 仍可用"

echo "[6/7] 等待流量上报并核对计入正确用户…"
USER_DOWN=0
for _ in $(seq 1 45); do
  USER_DOWN="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users/$USER_ID" | python3 -c 'import json,sys; u=json.load(sys.stdin); print(u.get("month_down", 0) + u.get("today_down", 0))')"
  if [ "$USER_DOWN" -ge 131072 ]; then
    break
  fi
  sleep 1
done
[ "$USER_DOWN" -ge 131072 ] || fail "expected user traffic >= 131072 bytes, got $USER_DOWN"
echo "  用户用量已入账（累计统计值=${USER_DOWN} 字节）"

echo "[7/8] 停用外部入口后验证从订阅消失…"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"enabled\":false}' $BASE_URL/api/ext-entries/$EXT_DIRECT_ID >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"enabled\":false}' $BASE_URL/api/ext-entries/$EXT_RELAY_ID >/dev/null"

SUB_URI_AFTER="$(remote "curl -fsS $BASE_URL/sub/${SUB_TOKEN}?target=uri" | base64 -d || true)"
if printf '%s' "$SUB_URI_AFTER" | grep -q "${NFT_IP}:${EXT_DIRECT_PORT}"; then
  fail "disabled direct ext entry still present in sub: $SUB_URI_AFTER"
fi
if printf '%s' "$SUB_URI_AFTER" | grep -q "${NFT_IP}:${EXT_RELAY_PORT}"; then
  fail "disabled relay ext entry still present in sub: $SUB_URI_AFTER"
fi

echo "[8/8] 验证删除中转转发后，仅分配该转发外部入口的用户在落地服务器上连接被拒…"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"enabled\":true}' $BASE_URL/api/ext-entries/$EXT_RELAY_ID >/dev/null"
FWD_ONLY_PLAN_JSON="$(api_req POST "$BASE_URL/api/plans" "{\"name\":\"FwdExtOnlyPlan\",\"quota_bytes\":0,\"period_kind\":\"none\",\"count_mode\":\"both\",\"multiplier\":1.0,\"duration_days\":0,\"sub_node_ids\":[${EXT_RELAY_SN_ID}]}")"
FWD_ONLY_PLAN_ID="$(printf '%s' "$FWD_ONLY_PLAN_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("id") or d["plan"]["id"])')"

FWD_USER_JSON="$(api_req POST "$BASE_URL/api/users" "{\"name\":\"extfwduser\"}")"
read -r FWD_USER_ID FWD_SOCKS_USER FWD_SOCKS_PASS < <(printf '%s' "$FWD_USER_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
u = d.get("user") or d
print(u["id"], u["socks_user"], u["socks_pass"])
')
api_req POST "$BASE_URL/api/users/$FWD_USER_ID/plans" "{\"plan_id\":${FWD_ONLY_PLAN_ID}}" >/dev/null

LANDING_REV_BEFORE="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$LANDING_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
wait_applied "$LANDING_ID" "$LANDING_REV_BEFORE" || fail "landing agent did not apply fwd-only user config"

# 删除转发前，extfwduser 可以通过落地服务器 Socks5 连通
BEFORE_DEL_BYTES="$(remote "docker run --rm --name $CLIENT_CTR --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 15 --socks5-hostname '${FWD_SOCKS_USER}:${FWD_SOCKS_PASS}@${LANDING_IP}:${SOCKS_PORT}' http://${TARGET_CTR}:8080/ | wc -c" || echo 0)"
BEFORE_DEL_BYTES="$(printf '%s' "$BEFORE_DEL_BYTES" | tr -d '[:space:]')"
[ "$BEFORE_DEL_BYTES" = "65536" ] || fail "extfwduser should connect before deleting forward, got ${BEFORE_DEL_BYTES}"

# 删除中转转发：应级联删掉 EXT_RELAY，递增落地服务器 revision 并撤销 extfwduser 授权
api_req DELETE "$BASE_URL/api/forwards/$RELAY_FWD_ID" >/dev/null
wait_applied "$LANDING_ID" "$((LANDING_REV_BEFORE + 1))" || fail "landing agent did not apply revoked config after deleting relay forward"

# 删除转发后，extfwduser 在落地服务器连接必须被拒
AFTER_DEL_BYTES="$(remote "docker run --rm --name $CLIENT_CTR --network $DEV_NET curlimages/curl:8.11.1 -fsS --max-time 10 --socks5-hostname '${FWD_SOCKS_USER}:${FWD_SOCKS_PASS}@${LANDING_IP}:${SOCKS_PORT}' http://${TARGET_CTR}:8080/ 2>/dev/null | wc -c" || echo 0)"
AFTER_DEL_BYTES="$(printf '%s' "$AFTER_DEL_BYTES" | tr -d '[:space:]')"
[ "$AFTER_DEL_BYTES" = "0" ] || fail "extfwduser should be rejected on landing server after deleting relay forward, but got ${AFTER_DEL_BYTES} bytes"
echo "  删除中转转发后，仅分配该转发外部入口的用户在落地服务器上已被拒绝连接"

echo "[9/9] 验证单用户绑定外部入口（EXTUSER）：仅用户 B 可见、端口不加偏移且经 nftables 真实连通…"
USER_B_JSON="$(api_req POST "$BASE_URL/api/users" "{\"name\":\"extuserb\"}")"
read -r USER_B_ID USER_B_SUB_TOKEN < <(printf '%s' "$USER_B_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
u = d.get("user") or d
print(u["id"], u["sub_token"])
')
api_req POST "$BASE_URL/api/users/$USER_B_ID/plans" "{\"plan_id\":${PLAN_ID}}" >/dev/null

# 等待落地服务器应用包含用户 B 的 Snell 端口分配
LANDING_REV_B="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$LANDING_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
wait_applied "$LANDING_ID" "$LANDING_REV_B" || fail "landing agent did not apply user B snell port"

USER_B_SNELL_PORT="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$SNELL_INB_ID" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for up in d.get('user_ports') or []:
    if up.get('user_id') == $USER_B_ID:
        print(up.get('port', 0))
        break
")"
[ -n "$USER_B_SNELL_PORT" ] && [ "$USER_B_SNELL_PORT" -ge "$SNELL_START" ] || fail "user B not allocated snell port: $USER_B_SNELL_PORT"

# 仅为用户 B 创建单端口外部入口（外部端口 35001，不同于其落地端口）
EXT_USER_B_PORT=35001
EXT_USER_B_JSON="$(api_req POST "$BASE_URL/api/inbounds/$SNELL_INB_ID/ext-entries" "{\"name\":\"Ext-Snell-OnlyB\",\"host\":\"${NFT_IP}\",\"port\":${EXT_USER_B_PORT},\"user_id\":${USER_B_ID},\"enabled\":true}")"
EXT_USER_B_SN_ID="$(printf '%s' "$EXT_USER_B_JSON" | python3 -c "
import json, sys
e = json.load(sys.stdin)['ext_entry']
assert e['user_id'] == $USER_B_ID, e
assert e['port_span'] == 1 and e['port_end'] == $EXT_USER_B_PORT, e
assert e['user_port'] == $USER_B_SNELL_PORT and e['target_listen_port'] == $USER_B_SNELL_PORT, e
assert e['user_port_unassigned'] is False, e
print(e['sub_node_id'])
")" || fail "unexpected single-user ext_entry response: $EXT_USER_B_JSON"

# 将该单用户外部订阅节点加入两人共用的套餐
api_req PUT "$BASE_URL/api/plans/$PLAN_ID" "{\"name\":\"ExtOnlyPlan\",\"quota_bytes\":0,\"period_kind\":\"none\",\"count_mode\":\"both\",\"multiplier\":1.0,\"duration_days\":0,\"sub_node_ids\":[${EXT_SNELL_SN_ID},${EXT_USER_B_SN_ID}]}" >/dev/null

# 核对订阅：用户 A 看不到 35001，用户 B 看到精确端口 35001（不加偏移）
SUB_A_SURGE="$(remote "curl -fsS $BASE_URL/sub/${SUB_TOKEN}?target=surge")"
SUB_B_SURGE="$(remote "curl -fsS $BASE_URL/sub/${USER_B_SUB_TOKEN}?target=surge")"
if printf '%s' "$SUB_A_SURGE" | grep -q "${NFT_IP}, ${EXT_USER_B_PORT}"; then
  fail "user A must NOT see user B's bound ext entry port ${EXT_USER_B_PORT}: $SUB_A_SURGE"
fi
printf '%s' "$SUB_B_SURGE" | grep -q "${NFT_IP}, ${EXT_USER_B_PORT}" || fail "user B Surge sub missing exact bound port ${EXT_USER_B_PORT}: $SUB_B_SURGE"

# 在无 Agent nftables 容器中增加单端口映射 35001 -> LANDING_IP:USER_B_SNELL_PORT 并真实连通验证
remote "docker exec $NFT_CTR nft add rule ip zproxy_ext_e2e prerouting tcp dport ${EXT_USER_B_PORT} dnat to ${LANDING_IP}:${USER_B_SNELL_PORT}" || fail "add single-user nft rule"
remote "docker run --rm --name $CLIENT_CTR --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const s = net.connect($EXT_USER_B_PORT, \"$NFT_IP\", () => { s.end(); process.exit(0); });
s.setTimeout(5000, () => { process.exit(1); });
s.on(\"error\", () => { process.exit(1); });
'" || fail "TCP connect to user B single-port ext entry ${NFT_IP}:${EXT_USER_B_PORT} -> ${LANDING_IP}:${USER_B_SNELL_PORT} failed"
echo "  单用户外部入口校验通过：A 不可见，B 订阅精确输出 ${NFT_IP}:${EXT_USER_B_PORT} 并经 nftables 打通落地端口 ${USER_B_SNELL_PORT}"

# CONNFIX: 保持真实 TCP 连接，不发送 Snell 握手，不依赖第三方客户端。
SNELL_RELAY_BASE=21000
SNELL_RELAY_PORT=$((SNELL_RELAY_BASE + USER_B_SNELL_PORT - SNELL_START))
SNELL_RELAY_ID="$(api_req POST "$BASE_URL/api/forwards" "{\"name\":\"Demo HK Snell\",\"node_id\":$RELAY_ID,\"relay_inbound_id\":$SNELL_INB_ID,\"port\":$SNELL_RELAY_BASE,\"network\":\"tcp\",\"enabled\":true}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
SNELL_RELAY_REV="$(api_req GET "$BASE_URL/api/nodes/$RELAY_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
wait_applied "$RELAY_ID" "$SNELL_RELAY_REV" || fail "Snell relay not applied"

# 建连、采样与断开在一次 SSH 中完成，避免未认证连接先超时。断言在客户端容器内执行。
remote "set -eu
  docker run -d --name $CLIENT_CTR --network $DEV_NET $NODE_IMAGE node -e '
    const fs = require(\"node:fs\");
    const sock = require(\"node:net\").connect($SNELL_RELAY_PORT, \"$RELAY_IP\", () => {
      fs.writeFileSync(\"/tmp/source\", sock.localAddress + \":\" + sock.localPort);
    });
    sock.on(\"close\", () => fs.writeFileSync(\"/tmp/closed\", \"1\"));
    sock.on(\"error\", err => console.error(err.code));
    setTimeout(() => process.exit(1), 30000);
  ' >/dev/null
  docker exec $CLIENT_CTR sh -ec 'for i in 1 2 3 4 5 6 7 8 9 10; do test -s /tmp/source && exit 0; sleep 0.2; done; exit 1'
  sleep 0.3
  curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/conns | docker exec -i $CLIENT_CTR node -e '
    const fs = require(\"node:fs\");
    const assert = require(\"node:assert/strict\");
    const rows = JSON.parse(fs.readFileSync(0)).conns;
    assert.equal(rows.length, 1, \"Snell expected one merged row\");
    const c = rows[0];
    assert.ok(!fs.existsSync(\"/tmp/closed\"), \"Snell TCP closed before snapshot\");
    assert.equal(c.source, fs.readFileSync(\"/tmp/source\", \"utf8\"));
    assert.equal(c.node_id, $LANDING_ID);
    assert.equal(c.user_id, $USER_B_ID);
    assert.equal(c.inbound_tag, \"snell-jp\");
    assert.ok(c.id.startsWith(\"snell-tcp-$USER_B_SNELL_PORT-\"));
    assert.equal(c.via?.length, 1);
    assert.equal(c.via[0].node_id, $RELAY_ID);
    assert.equal(c.via[0].forward_id, $SNELL_RELAY_ID);
    for (const h of [...c.via,c]) fs.writeFileSync(\"/tmp/kill-\" + h.node_id, JSON.stringify({ids:[h.id]}));
  '
  for nid in $RELAY_ID $LANDING_ID; do
    docker exec $CLIENT_CTR cat /tmp/kill-\$nid | curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' --data-binary @- $BASE_URL/api/nodes/\$nid/conns/kill >/dev/null
  done
  sleep 1
  docker exec $CLIENT_CTR test -f /tmp/closed
  for nid in $RELAY_ID $LANDING_ID; do
    curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/\$nid/conns | docker exec -i $CLIENT_CTR node -e '
      const rows = JSON.parse(require(\"node:fs\").readFileSync(0)).conns;
      require(\"node:assert/strict\").equal(rows.length, 0, \"Snell socket still present\");
    '
  done"
echo "  [OK] CONNFIX Snell TCP: one merged row, client source, landing user and tag, one relay, both ends gone"

echo "PASS: e2e-extentry1 全部场景验证通过"
