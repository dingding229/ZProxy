#!/usr/bin/env bash
# RELAYADDR1 中转专用地址自动识别端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 拓扑：1 台落地节点 + 2 台转发节点 + 1 台无关诱饵容器（同私网可达且监听落地入站端口 21443，验证不会误认）。
# 所有容器与网络均以 zproxy- 开头，禁止 host 网络。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
ZPROXY_ARCH="${ZPROXY_ARCH:-amd64}"

RA_DIR="$DEVDATA/relayaddr1"
PRIV_NET="zproxy-relayaddr1-priv${SLOT_SUFFIX}"
LAND_CTR="zproxy-relayaddr1-land${SLOT_SUFFIX}"
RELAY1_CTR="zproxy-relayaddr1-r1${SLOT_SUFFIX}"
RELAY2_CTR="zproxy-relayaddr1-r2${SLOT_SUFFIX}"
DECOY_CTR="zproxy-relayaddr1-decoy${SLOT_SUFFIX}"

cleanup_ra() {
  remote "docker rm -f $LAND_CTR $RELAY1_CTR $RELAY2_CTR $DECOY_CTR >/dev/null 2>&1 || true"
  remote "docker network rm $PRIV_NET >/dev/null 2>&1 || true"
}
trap cleanup_ra EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- landing agent logs ---" >&2
  remote "docker logs --tail 30 $LAND_CTR 2>&1 || true" >&2
  echo "--- relay1 agent logs ---" >&2
  remote "docker logs --tail 30 $RELAY1_CTR 2>&1 || true" >&2
  echo "--- relay2 agent logs ---" >&2
  remote "docker logs --tail 30 $RELAY2_CTR 2>&1 || true" >&2
  exit 1
}

wait_online() {
  local node_id="$1"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("online") and "probe.relay_path.v1" in (d.get("capabilities") or []) else 1)'; then
      return 0
    fi
    sleep 1
  done
  return 1
}

wait_local_addrs() {
  local node_id="$1" want_ip="$2"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c "
import json, sys
d = json.load(sys.stdin)
ips = [a.get('ip') for a in (d.get('local_addrs') or [])]
sys.exit(0 if '$want_ip' in ips else 1)
"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "[1/5] Cleaning slot $ZPROXY_SLOT, building binaries, starting master & private bridge network..."
cleanup_ra
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/cookies.txt $RA_DIR && mkdir -p $DEVDATA/master $RA_DIR/land $RA_DIR/land-data $RA_DIR/r1 $RA_DIR/r1-data $RA_DIR/r2 $RA_DIR/r2-data"
"$(dirname "$0")/build.sh" e2e-relayaddr1 >/dev/null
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

remote "docker network create --driver bridge $PRIV_NET >/dev/null"

echo "[2/5] Creating 1 landing node + 2 relay nodes and starting Agents + unrelated decoy container..."
LAND_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"ra-landing\",\"address\":\"$LAND_CTR\"}' $BASE_URL/api/nodes")"
LAND_ID="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
LAND_TOKEN="$(printf '%s' "$LAND_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

R1_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"ra-relay-1\",\"address\":\"$RELAY1_CTR\"}' $BASE_URL/api/nodes")"
R1_ID="$(printf '%s' "$R1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
R1_TOKEN="$(printf '%s' "$R1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

R2_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"ra-relay-2\",\"address\":\"$RELAY2_CTR\"}' $BASE_URL/api/nodes")"
R2_ID="$(printf '%s' "$R2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
R2_TOKEN="$(printf '%s' "$R2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

for pair in "land:$LAND_TOKEN" "r1:$R1_TOKEN" "r2:$R2_TOKEN"; do
  dir="${pair%%:*}"
  tok="${pair#*:}"
  remote "cat > $RA_DIR/$dir/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $tok
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
done

start_agent() {
  local ctr="$1" dir="$2"
  remote "docker run -d --name $ctr --network $DEV_NET \
    -v \"\$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-$ZPROXY_ARCH:/usr/local/bin/zproxy-agent:ro\" \
    -v \"\$(pwd)/$RA_DIR/$dir/config.yaml:/etc/zproxy-agent/config.yaml:ro\" \
    -v \"\$(pwd)/$RA_DIR/${dir}-data:/var/lib/zproxy-agent\" \
    zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"
  remote "docker network connect $PRIV_NET $ctr"
}

start_agent "$LAND_CTR" "land"
start_agent "$RELAY1_CTR" "r1"
start_agent "$RELAY2_CTR" "r2"

# 无关诱饵容器：接入同一私网并在落地入站端口 21443 上监听 TCP，验证不会被误认为已验证的本节点
remote "docker run -d --name $DECOY_CTR --network $PRIV_NET \
  node:22-bookworm node -e 'require(\"net\").createServer(s=>s.end()).listen(21443,\"0.0.0.0\")' >/dev/null"

wait_online "$LAND_ID" || fail "landing agent did not come online with probe.relay_path.v1"
wait_online "$R1_ID" || fail "relay1 agent did not come online with probe.relay_path.v1"
wait_online "$R2_ID" || fail "relay2 agent did not come online with probe.relay_path.v1"

LAND_PRIV_IP="$(remote "docker inspect -f '{{(index .NetworkSettings.Networks \"$PRIV_NET\").IPAddress}}' $LAND_CTR")"
DECOY_IP="$(remote "docker inspect -f '{{(index .NetworkSettings.Networks \"$PRIV_NET\").IPAddress}}' $DECOY_CTR")"
[ -n "$LAND_PRIV_IP" ] || fail "failed to get landing private IP"
[ -n "$DECOY_IP" ] || fail "failed to get decoy IP"
echo "  landing private IP=$LAND_PRIV_IP, decoy IP=$DECOY_IP"

wait_local_addrs "$LAND_ID" "$LAND_PRIV_IP" || fail "landing local_addrs did not report $LAND_PRIV_IP"

echo "[3/5] Creating enabled TCP inbound (21443) on landing and 2 relay forwards from relay1 & relay2..."
INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"ss-ra1\",\"name\":\"RA1 | SS\",\"protocol\":\"shadowsocks\",\"port\":21443,\"settings\":{\"method\":\"aes-128-gcm\"}}' \
  $BASE_URL/api/nodes/$LAND_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"items\":[{\"node_id\":$R1_ID,\"port\":31443},{\"node_id\":$R2_ID,\"port\":31443}]}' \
  $BASE_URL/api/inbounds/$INB_ID/relays >/dev/null"

echo "[4/5] Running POST /api/nodes/$LAND_ID/relay-address/detect with extra_addresses=[\"$DECOY_IP\"]..."
DETECT_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"extra_addresses\":[\"$DECOY_IP\"]}' $BASE_URL/api/nodes/$LAND_ID/relay-address/detect")"

printf '%s' "$DETECT_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d.get('source_mode') == 'relays', f'expected source_mode=relays, got {d}'
sources = d.get('sources') or []
assert len(sources) == 2 and all(s.get('status') == 'ok' for s in sources), f'unexpected sources: {sources}'
cands = {c['address']: c for c in (d.get('candidates') or [])}
assert '$LAND_PRIV_IP' in cands, f'missing landing private IP $LAND_PRIV_IP in {list(cands.keys())}'
assert '$DECOY_IP' in cands, f'missing decoy IP $DECOY_IP in {list(cands.keys())}'

land_c = cands['$LAND_PRIV_IP']
assert land_c['status'] == 'verified', f'expected landing private IP verified, got {land_c}'
assert land_c['scope'] == 'private', f'expected private scope, got {land_c}'
assert land_c['verified_count'] == 2, f'expected verified_count=2, got {land_c}'

decoy_c = cands['$DECOY_IP']
assert decoy_c['status'] == 'reachable', f'expected decoy IP reachable (unverified via fallback port 21443), got {decoy_c}'
assert not decoy_c.get('recommended'), f'decoy IP must NEVER be recommended: {decoy_c}'

rec = d.get('recommended')
assert rec is not None, f'expected a recommendation, got {d}'
assert rec.get('address') != '$DECOY_IP', f'decoy IP must NEVER be recommended: {rec}'
print('  verified landing private IP + rejected decoy misidentification OK!')
" || fail "relay-address detect assertions failed: $DETECT_JSON"

echo "[5/5] Verifying audit log recorded node.relay_address_detect and node config unchanged..."
AUDIT_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/audit-logs?limit=20'")"
printf '%s' "$AUDIT_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
logs = d.get("logs") or []
assert any(l.get("action") == "node.relay_address_detect" for l in logs), f"missing audit log: {logs}"
' || fail "missing node.relay_address_detect audit log: $AUDIT_JSON"

LAND_AFTER="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$LAND_ID")"
printf '%s' "$LAND_AFTER" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert (d.get("relay_address") or "") == "", f"detect must not auto-save relay_address: {d}"
' || fail "relay_address was modified by detect: $LAND_AFTER"

echo "PASS"
