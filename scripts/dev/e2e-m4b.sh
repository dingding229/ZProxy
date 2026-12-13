#!/usr/bin/env bash
# M4b 后端新增接口端到端联调脚本（覆盖任务单 2.1–2.6 全部接口）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"

cleanup() {
  remote "docker rm -f zproxy-m4b-slow-client${SLOT_SUFFIX} >/dev/null 2>&1 || true"
  remote "docker rm -f $DEV_SLOW_UPSTREAM >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 50 $DEV_AGENT 2>&1 || true" >&2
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

echo "[1/7] Starting master (online_user_timeout=10s, traffic_interval=3s), agent, and slow upstream..."
cleanup
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/cookies2.txt && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-m4b >/dev/null

ZPROXY_ONLINE_USER_TIMEOUT_SEC=10 \
ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

CREATE_N1="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"m4b-node-1\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE1_ID="$(printf '%s' "$CREATE_N1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE1_TOKEN="$(printf '%s' "$CREATE_N1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

CREATE_N2="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"m4b-node-2-off\",\"address\":\"127.0.0.2\"}' $BASE_URL/api/nodes")"
NODE2_ID="$(printf '%s' "$CREATE_N2" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE1_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

# 允许测试环境直连容器内网慢速上游
remote "python3 -c \"import sqlite3; c=sqlite3.connect('$DEVDATA/master/zproxy.db'); c.execute(\\\"INSERT OR REPLACE INTO settings(key,value) VALUES('block_private_ip','false')\\\"); c.commit(); c.close()\""

ZPROXY_ONLINE_USER_TIMEOUT_SEC=10 \
ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" $DEV_AGENT

"$(dirname "$0")/up.sh" $DEV_SLOW_UPSTREAM >/dev/null

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE1_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/7] Creating users & inbounds, verifying §2.3 GET /api/inbounds (cross-node, no private_key)..."
USER_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"m4b-alice\"}' $BASE_URL/api/users")"
A_ID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
A_SU="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
A_SP="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

INB1="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"s5-m4b\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18100,\"settings\":{\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds")"
INB1_ID="$(printf '%s' "$INB1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

KP="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/inbounds/reality-keypair")"
PRIV="$(printf '%s' "$KP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["private_key"])')"
PUB="$(printf '%s' "$KP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"vr-m4b\",\"protocol\":\"vless\",\"listen\":\"::\",\"port\":18104,\"settings\":{\"decryption\":\"none\",\"transport\":{\"type\":\"tcp\"},\"security\":{\"type\":\"reality\",\"reality\":{\"dest\":\"www.microsoft.com:443\",\"server_names\":[\"www.microsoft.com\"],\"private_key\":\"$PRIV\",\"short_ids\":[\"a1b2\"]}}},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE2_ID/inbounds >/dev/null"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-m4b-plan" "$A_ID" >/dev/null

wait_applied "$NODE1_ID" || fail "node1 config not applied"

ALL_INBS="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/inbounds'")"
printf '%s' "$ALL_INBS" | grep -q "$PRIV" && fail "GET /api/inbounds leaked private_key"
printf '%s' "$ALL_INBS" | python3 -c "
import json, sys
d = json.load(sys.stdin)
inbs = d['inbounds']
assert len(inbs) == 2, f'expected 2 inbounds, got {len(inbs)}'
names = {i['node_name'] for i in inbs}
assert 'm4b-node-1' in names and 'm4b-node-2-off' in names, names
vr = [i for i in inbs if i['protocol'] == 'vless'][0]
assert vr.get('public_key') == '$PUB', vr
" || fail "GET /api/inbounds verification failed"

FILT_INBS="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/inbounds?protocol=socks5&node_id=$NODE1_ID'")"
printf '%s' "$FILT_INBS" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert len(d["inbounds"]) == 1 and d["inbounds"][0]["tag"] == "s5-m4b"
' || fail "GET /api/inbounds filter failed"
echo "  §2.3 GET /api/inbounds ok"

echo "[3/7] Verifying §2.1 user online status (true during active conn, false after timeout) & GET /api/conns..."
remote "docker run -d --name zproxy-m4b-slow-client${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -sS --max-time 60 --socks5-hostname '$A_SU:$A_SP@$DEV_AGENT:18100' -o /dev/null 'http://$DEV_SLOW_UPSTREAM:18999/slow' >/dev/null"

# 等待 traffic.report 上报，确认 GET /api/users 和 GET /api/users/{id} 显示 online=true
online_ok=0
for i in $(seq 1 20); do
  USERS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users'")"
  if printf '%s' "$USERS_JSON" | python3 -c "
import json, sys
for u in json.load(sys.stdin)['users']:
    if u['id'] == $A_ID and u.get('online') is True and u.get('online_conns', 0) >= 1 and u.get('last_active_at', 0) > 0:
        sys.exit(0)
sys.exit(1)
"; then
    online_ok=1
    break
  fi
  sleep 1
done
[ "$online_ok" = "1" ] || fail "user A did not become online=true during active connection"

DETAIL_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$A_ID'")"
printf '%s' "$DETAIL_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['online'] is True and d['online_conns'] >= 1
nodes = d['online_nodes']
assert len(nodes) == 1 and nodes[0]['node_id'] == $NODE1_ID and nodes[0]['conns'] >= 1
" || fail "GET /api/users/{id} online_nodes check failed: $DETAIL_JSON"

CONNS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/conns?user_id=$A_ID'")"
printf '%s' "$CONNS_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert len(d['conns']) >= 1, d
assert d['conns'][0]['node_id'] == $NODE1_ID
assert d['conns'][0]['user_id'] == $A_ID
assert d['partial_nodes'] == []
" || fail "GET /api/conns check failed: $CONNS_JSON"

CONNS_OFF_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/conns?node_id=$NODE2_ID'")"
printf '%s' "$CONNS_OFF_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['partial_nodes'] == [$NODE2_ID], d
" || fail "GET /api/conns partial_nodes check failed: $CONNS_OFF_JSON"

# 断开客户端连接，等待下一次空报告或超过 online_user_timeout (10s) 后验证 online=false
remote "docker rm -f zproxy-m4b-slow-client${SLOT_SUFFIX} >/dev/null 2>&1 || true"
offline_ok=0
for i in $(seq 1 20); do
  USERS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users'")"
  if printf '%s' "$USERS_JSON" | python3 -c "
import json, sys
for u in json.load(sys.stdin)['users']:
    if u['id'] == $A_ID and u.get('online') is False and u.get('online_conns') == 0 and u.get('last_active_at', 0) > 0:
        sys.exit(0)
sys.exit(1)
"; then
    offline_ok=1
    break
  fi
  sleep 1
done
[ "$offline_ok" = "1" ] || fail "user A did not transition back to online=false after disconnect"
echo "  §2.1 online=true -> online=false and GET /api/conns ok"

echo "[4/7] Verifying §2.2 GET /api/stats/traffic (inbound_id + group_by=user|node|inbound)..."
for gb in user node inbound; do
  G_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/stats/traffic?granularity=hour&inbound_id=$INB1_ID&group_by=$gb'")"
  printf '%s' "$G_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['group_by'] == '$gb', d
assert len(d['series']) >= 1, d
pt = d['series'][0]['points'][0]
assert 't' in pt and (pt['up'] + pt['down']) > 0, pt
" || fail "GET /api/stats/traffic?group_by=$gb failed: $G_JSON"
done
echo "  §2.2 GET /api/stats/traffic group_by ok"

echo "[5/7] Verifying §2.4 GET /api/nodes/{id}/metrics..."
METRICS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NODE1_ID/metrics?minutes=60'")"
printf '%s' "$METRICS_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d['node_id'] == $NODE1_ID and len(d['points']) >= 1, d
p = d['points'][-1]
for k in ('t', 'cpu_pct', 'mem_used', 'net_rx_bps', 'net_tx_bps', 'proxy_conns'):
    assert k in p, p
" || fail "GET /api/nodes/{id}/metrics failed: $METRICS_JSON"
echo "  §2.4 GET /api/nodes/{id}/metrics ok"

echo "[6/7] Verifying §2.5 settings & auth sessions..."
PUT_SET="$(remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"panel_url\":\"https://panel.example.com\",\"sub_url\":\"https://sub.example.com\",\"trusted_proxies\":[\"10.0.0.0/8\"],\"timezone\":\"Asia/Tokyo\"}' \
  $BASE_URL/api/settings")"
printf '%s' "$PUT_SET" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["panel_url"] == "https://panel.example.com"
assert d["timezone"] == "Asia/Tokyo"
assert d["trusted_proxies"] == ["10.0.0.0/8"]
assert not d.get("restart_required"), d
assert "trusted_proxies_auto" in d, d
' || fail "PUT /api/settings failed: $PUT_SET"

# 登录第二个会话，测试 GET /api/auth/sessions、DELETE /{id}、POST /revoke-others
remote "curl -fsS -c $DEVDATA/cookies2.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"
SESS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/auth/sessions'")"
CUR_SID="$(printf '%s' "$SESS_JSON" | python3 -c 'import json,sys; print([s["id"] for s in json.load(sys.stdin)["sessions"] if s["current"]][0])')"
OTH_SID="$(printf '%s' "$SESS_JSON" | python3 -c 'import json,sys; print([s["id"] for s in json.load(sys.stdin)["sessions"] if not s["current"]][0])')"

# 不能注销当前会话 -> 400
CODE_CUR="$(remote "curl -s -o /dev/null -w '%{http_code}' -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/auth/sessions/$CUR_SID")"
[ "$CODE_CUR" = "400" ] || fail "revoking current session should return 400, got $CODE_CUR"

# 注销其他会话 -> 200 且 cookies2 失效
remote "curl -fsS -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/auth/sessions/$OTH_SID >/dev/null"
CODE_ME2="$(remote "curl -s -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies2.txt $BASE_URL/api/auth/me")"
[ "$CODE_ME2" = "401" ] || fail "revoked session should get 401, got $CODE_ME2"

# 再登录一个并用 revoke-others 清除
remote "curl -fsS -c $DEVDATA/cookies2.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"
remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/auth/sessions/revoke-others >/dev/null"
CODE_ME3="$(remote "curl -s -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies2.txt $BASE_URL/api/auth/me")"
[ "$CODE_ME3" = "401" ] || fail "revoke-others did not revoke other session, got $CODE_ME3"
echo "  §2.5 settings & auth sessions ok"

echo "[7/7] Verifying §2.6 POST /api/nodes/{id}/resync (online 200, offline 409)..."
CODE_RESYNC_OFF="$(remote "curl -s -o /dev/null -w '%{http_code}' -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/nodes/$NODE2_ID/resync")"
[ "$CODE_RESYNC_OFF" = "409" ] || fail "resync offline node should return 409, got $CODE_RESYNC_OFF"

RESYNC_ON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/nodes/$NODE1_ID/resync")"
printf '%s' "$RESYNC_ON" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("ok") is True and d.get("revision", 0) > 0' \
  || fail "resync online node failed: $RESYNC_ON"
wait_applied "$NODE1_ID" || fail "resynced revision not applied"
echo "  §2.6 POST /api/nodes/{id}/resync ok"

echo "PASS"
