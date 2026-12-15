#!/usr/bin/env bash
# SUBN1 订阅节点管理 + 仅按套餐授权端到端联调脚本。
# 验证：
#   1. 落地入站 + 2 条中转转发自动生成 3 个订阅节点（1 直连 + 2 中转）
#   2. 隐藏直连节点，套餐仅勾选 1 个中转节点
#   3. 未绑定套餐前：订阅为空且无法连通
#   4. 绑定套餐后：订阅只含该 1 个中转节点，且通过该中转能成功连通落地入站
#   5. 解绑套餐后：订阅重新为空，且无法连通
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
NODE_IMAGE="node:22-bookworm"
RELAY_AGENT="zproxy-subn1-relay${SLOT_SUFFIX}"
TARGET_HOST="zproxy-subn1-target${SLOT_SUFFIX}"

cleanup_subn1() {
  remote "docker rm -f $RELAY_AGENT $TARGET_HOST zproxy-subn1-curl${SLOT_SUFFIX} >/dev/null 2>&1 || true"
}
trap cleanup_subn1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- landing agent logs ---" >&2
  remote "docker logs --tail 50 $DEV_AGENT 2>&1 || true" >&2
  echo "--- relay agent logs ---" >&2
  remote "docker logs --tail 50 $RELAY_AGENT 2>&1 || true" >&2
  exit 1
}

wait_online() {
  local node_id="$1"
  for i in $(seq 1 30); do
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

socks_probe() {
  local proxy_host="$1"
  local proxy_port="$2"
  local su="$3"
  local sp="$4"
  remote "docker run --rm --name zproxy-subn1-curl${SLOT_SUFFIX} --network $DEV_NET curlimages/curl:8.11.1 \
    -fsS --max-time 6 --socks5-hostname '${su}:${sp}@${proxy_host}:${proxy_port}' \
    http://${TARGET_HOST}:8080/ 2>/dev/null"
}

echo "[1/7] Preparing environment, building binaries, starting master & landing/relay agents..."
cleanup_subn1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/subn1 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/subn1/relay $DEVDATA/subn1/relay-data"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-subn1 >/dev/null
"$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

# 允许代理访问内网目标容器
remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

# 创建落地节点与中转节点
CREATE_LANDING="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"subn1-landing\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
LANDING_ID="$(printf '%s' "$CREATE_LANDING" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
LANDING_TOKEN="$(printf '%s' "$CREATE_LANDING" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

CREATE_RELAY="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"subn1-relay\",\"address\":\"$RELAY_AGENT\"}' $BASE_URL/api/nodes")"
RELAY_ID="$(printf '%s' "$CREATE_RELAY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
RELAY_TOKEN="$(printf '%s' "$CREATE_RELAY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $LANDING_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
"$(dirname "$0")/up.sh" $DEV_AGENT

remote "cat > $DEVDATA/subn1/relay/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $RELAY_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
remote "docker run -d --name $RELAY_AGENT --network $DEV_NET \
  -v $REMOTE_DIR/$ZPROXY_BIN_DIR/zproxy-agent-linux-amd64:/usr/local/bin/zproxy-agent:ro \
  -v $REMOTE_DIR/$DEVDATA/subn1/relay/config.yaml:/etc/zproxy/agent.yaml:ro \
  -v $REMOTE_DIR/$DEVDATA/subn1/relay-data:/var/lib/zproxy-agent \
  debian:bookworm-slim /usr/local/bin/zproxy-agent -config /etc/zproxy/agent.yaml >/dev/null"

remote "docker run -d --name $TARGET_HOST --network $DEV_NET $NODE_IMAGE node -e '
const http = require(\"node:http\");
http.createServer((req, res) => { res.writeHead(200); res.end(\"SUBN1_OK\"); }).listen(8080, \"0.0.0.0\");
' >/dev/null"

wait_online "$LANDING_ID" || fail "landing agent did not come online"
wait_online "$RELAY_ID" || fail "relay agent did not come online"

echo "[2/7] Creating landing inbound + 2 relay forwards..."
INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"s5-subn1\",\"name\":\"Landing S5\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18101,\"settings\":{\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$LANDING_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

FWD_A_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"node_id\":$RELAY_ID,\"name\":\"relay-a\",\"port\":28101,\"network\":\"tcp+udp\",\"relay_inbound_id\":$INB_ID}' \
  $BASE_URL/api/forwards")"
FWD_A_ID="$(printf '%s' "$FWD_A_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

FWD_B_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"node_id\":$RELAY_ID,\"name\":\"relay-b\",\"port\":28102,\"network\":\"tcp+udp\",\"relay_inbound_id\":$INB_ID}' \
  $BASE_URL/api/forwards")"
FWD_B_ID="$(printf '%s' "$FWD_B_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

wait_applied "$LANDING_ID" || fail "landing config not applied"
wait_applied "$RELAY_ID" || fail "relay config not applied"

echo "[3/7] Verifying auto-generated sub_nodes and hiding direct sub_node..."
SN_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/sub-nodes?inbound_id=$INB_ID'")"
read -r DIRECT_SN_ID RELAY_A_SN_ID RELAY_B_SN_ID < <(printf '%s' "$SN_JSON" | python3 -c "
import json, sys
items = json.load(sys.stdin)['sub_nodes']
assert len(items) == 3, f'expected 3 sub_nodes, got {len(items)}: {items}'
direct = [x['id'] for x in items if x['kind'] == 'direct']
ra = [x['id'] for x in items if x['kind'] == 'relay' and x.get('forward_id') == $FWD_A_ID]
rb = [x['id'] for x in items if x['kind'] == 'relay' and x.get('forward_id') == $FWD_B_ID]
assert len(direct) == 1 and len(ra) == 1 and len(rb) == 1, f'unexpected sub_nodes: {items}'
print(direct[0], ra[0], rb[0])
") || fail "sub_nodes auto-generation check failed"

# 隐藏直连节点
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"visible\":false}' $BASE_URL/api/sub-nodes/$DIRECT_SN_ID >/dev/null"

# 校验：套餐新增已隐藏的订阅节点应被 API 拒绝（400）
BAD_PLAN_CODE="$(remote "curl -s -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"subn1-bad-hidden\",\"quota_bytes\":0,\"period_kind\":\"none\",\"count_mode\":\"both\",\"multiplier\":1.0,\"duration_days\":0,\"sub_node_ids\":[$DIRECT_SN_ID]}' \
  $BASE_URL/api/plans")"
[ "$BAD_PLAN_CODE" = "400" ] || fail "expected HTTP 400 when creating plan with hidden sub_node, got $BAD_PLAN_CODE"

echo "[4/7] Creating user without plan: verify empty subscription and rejected connection..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"subn1-alice\"}' $BASE_URL/api/users")"
read -r USER_ID SUB_TOKEN SOCKS_USER SOCKS_PASS < <(printf '%s' "$USER_JSON" | python3 -c '
import json, sys
u = json.load(sys.stdin)
print(u["id"], u["sub_token"], u["socks_user"], u["socks_pass"])
')

SUB_EMPTY="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_EMPTY" | python3 -c '
import sys
txt = sys.stdin.read()
assert "28101" not in txt and "28102" not in txt and "18101" not in txt, f"expected empty sub for no-plan user, got:\n{txt}"
' || fail "no-plan user subscription was not empty"

if socks_probe "$RELAY_AGENT" 28101 "$SOCKS_USER" "$SOCKS_PASS" >/dev/null 2>&1; then
  fail "no-plan user should NOT be able to connect through relay-a"
fi

echo "[5/7] Creating plan with ONLY relay-a sub_node and binding to user..."
PLAN_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"subn1-relay-a-only\",\"quota_bytes\":0,\"period_kind\":\"none\",\"count_mode\":\"both\",\"multiplier\":1.0,\"duration_days\":0,\"sub_node_ids\":[$RELAY_A_SN_ID]}' \
  $BASE_URL/api/plans")"
PLAN_ID="$(printf '%s' "$PLAN_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

UP_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"plan_id\":$PLAN_ID}' $BASE_URL/api/users/$USER_ID/plans")"
UP_ID="$(printf '%s' "$UP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

wait_applied "$LANDING_ID" || fail "landing config not applied after plan bind"

echo "[6/7] Verifying subscription contains ONLY relay-a and proxy traffic succeeds..."
SUB_ONE="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_ONE" | python3 -c "
import sys
txt = sys.stdin.read()
assert '28101' in txt and '$RELAY_AGENT' in txt, f'expected relay-a in sub, got:\n{txt}'
assert '28102' not in txt, f'relay-b must NOT appear in sub:\n{txt}'
assert '18101' not in txt, f'hidden direct node must NOT appear in sub:\n{txt}'
# 校验 proxies 段中只有 1 个节点（不含 proxy-groups 策略组）
txt = txt.split('\nproxy-groups:', 1)[0]
proxy_lines = [l for l in txt.splitlines() if l.strip().startswith('- {name:') or l.strip().startswith('- name:')]
assert len(proxy_lines) == 1, f'expected exactly 1 proxy in clash yaml, got {len(proxy_lines)}: {proxy_lines}'
" || fail "subscription content check failed"

RESP="$(socks_probe "$RELAY_AGENT" 28101 "$SOCKS_USER" "$SOCKS_PASS")" || fail "socks5 via relay-a failed"
[ "$RESP" = "SUBN1_OK" ] || fail "unexpected socks5 response: $RESP"

# SUBNAME：手动修改 relay-a 订阅节点名称并验证订阅输出，再恢复默认
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"name\":\"专线-{entry}=>{landing}\"}' $BASE_URL/api/sub-nodes/$RELAY_A_SN_ID >/dev/null"
SUB_RENAMED="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_RENAMED" | python3 -c "
import sys
txt = sys.stdin.read()
assert '专线-subn1-relay=>subn1-landing' in txt, f'expected renamed proxy in clash sub, got:\n{txt}'
" || fail "renamed sub_node name not reflected in clash subscription"

remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"name\":\"\"}' $BASE_URL/api/sub-nodes/$RELAY_A_SN_ID >/dev/null"
SUB_RESET="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_RESET" | python3 -c "
import sys
txt = sys.stdin.read()
assert '专线-subn1-relay=>subn1-landing' not in txt, f'expected custom name removed after reset:\n{txt}'
assert 'subn1-relay -> subn1-landing | Socks5' in txt, f'expected default template name after reset, got:\n{txt}'
" || fail "reset sub_node name did not restore default template"

# SUBSORT：套餐同时包含 relay-a 和 relay-b，重排 relay-b 到最前，验证 sort 连续规范化且订阅输出顺序一致
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"sub_node_ids\":[$RELAY_A_SN_ID,$RELAY_B_SN_ID]}' $BASE_URL/api/plans/$PLAN_ID >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"items\":[{\"id\":$RELAY_B_SN_ID,\"sort\":5},{\"id\":$RELAY_A_SN_ID,\"sort\":25},{\"id\":$DIRECT_SN_ID,\"sort\":99}]}' \
  $BASE_URL/api/sub-nodes/reorder >/dev/null"
SN_REORDERED="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/sub-nodes?inbound_id=$INB_ID'")"
printf '%s' "$SN_REORDERED" | python3 -c "
import json, sys
items = json.load(sys.stdin)['sub_nodes']
ids = [x['id'] for x in items]
sorts = [x['sort'] for x in items]
assert ids == [$RELAY_B_SN_ID, $RELAY_A_SN_ID, $DIRECT_SN_ID], f'unexpected order: {ids}'
assert sorts == [10, 20, 30], f'expected normalized sorts [10,20,30], got {sorts}'
" || fail "sub_nodes reorder normalization check failed"
SUB_REORDERED="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_REORDERED" | python3 -c "
import sys
txt = sys.stdin.read()
p_b = txt.find('28102')
p_a = txt.find('28101')
assert p_b >= 0 and p_a >= 0 and p_b < p_a, f'expected relay-b (28102) before relay-a (28101) in clash sub:\n{txt}'
" || fail "reordered subscription order check failed"

echo "[7/7] Unbinding plan: verify subscription becomes empty and connection fails..."
remote "curl -fsS -b $DEVDATA/cookies.txt -X DELETE -H 'Content-Type: application/json' $BASE_URL/api/user-plans/$UP_ID >/dev/null"
wait_applied "$LANDING_ID" || fail "landing config not applied after unbind"

SUB_AFTER="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_AFTER" | python3 -c '
import sys
txt = sys.stdin.read()
assert "28101" not in txt and "28102" not in txt and "18101" not in txt, f"expected empty sub after unbind, got:\n{txt}"
' || fail "subscription was not empty after unbind"

if socks_probe "$RELAY_AGENT" 28101 "$SOCKS_USER" "$SOCKS_PASS" >/dev/null 2>&1; then
  fail "unbound user should NOT be able to connect through relay-a"
fi

echo "PASS: e2e-subn1 completed successfully!"
