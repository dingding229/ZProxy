#!/usr/bin/env bash
# M6 Snell (v4/v5/v6) 端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 客户端镜像（版本写死）：metacubex/mihomo:v1.19.34（支持 Snell v6）
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"

cleanup_clients() {
  remote "docker rm -f zproxy-m6-mihomo${SLOT_SUFFIX} zproxy-m6-tester${SLOT_SUFFIX} >/dev/null 2>&1 || true"
}
trap cleanup_clients EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 60 $DEV_AGENT 2>&1 || true" >&2
  echo "--- mihomo logs ---" >&2
  remote "docker logs --tail 40 zproxy-m6-mihomo${SLOT_SUFFIX} 2>&1 || true" >&2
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

get_user_stats() {
  local uid="$1"
  local ov
  ov="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/stats/overview")"
  printf '%s' "$ov" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for u in d.get('users', []):
    if u['user_id'] == $uid:
        print(u['today_up'], u['today_down'])
        sys.exit(0)
print('0 0')
"
}

get_snell_pid() {
  local tag="$1" uid="$2"
  remote "docker exec $DEV_AGENT sh -c '
    for p in /proc/[0-9]*; do
      pid=\$(basename \"\$p\")
      [ \"\$pid\" = \"\$\$\" ] && continue
      [ -r \"\$p/cmdline\" ] || continue
      cmd=\$(tr \"\\0\" \" \" < \"\$p/cmdline\")
      case \"\$cmd\" in
        /*snell-server-*\"/snell/${tag}/user-${uid}.conf\"*)
          echo \"\$pid\"
          exit 0
          ;;
      esac
    done
    echo 0
  '"
}

write_mihomo_cfg() {
  local port_a="$1" psk_a="$2" port_b="$3" psk_b="$4"
  remote "mkdir -p $DEVDATA/m6 && cat > $DEVDATA/m6/mihomo.yaml <<EOF
log-level: warning
allow-lan: true
listeners:
  - name: in-a
    type: socks
    port: 10801
    listen: 0.0.0.0
    udp: true
    proxy: out-a
  - name: in-b
    type: socks
    port: 10802
    listen: 0.0.0.0
    udp: true
    proxy: out-b
proxies:
  - name: out-a
    type: snell
    server: $DEV_AGENT
    port: ${port_a}
    psk: \"${psk_a}\"
    version: 6
    udp: true
  - name: out-b
    type: snell
    server: $DEV_AGENT
    port: ${port_b}
    psk: \"${psk_b}\"
    version: 6
    udp: true
EOF"
}

echo "[1/8] Cleaning previous env, building agent image (no preinstalled snell) + snell-bundled binaries, starting master & agent..."
cleanup_clients
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/m6 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/m6"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-m6 >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") docker compose -f deploy/dev/compose.yml build zproxy-dev-agent >/dev/null"
ZPROXY_TRAFFIC_INTERVAL_SEC=5 "$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-m6-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
ZPROXY_TRAFFIC_INTERVAL_SEC=5 "$(dirname "$0")/up.sh" $DEV_AGENT

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("online") and "snell.v1" in (d.get("capabilities") or []) else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/8] Creating users A & B, and Snell v6 (:30100-30105) + Snell v5 (:30200-30205) inbounds..."
USER_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"snell-user-a\"}' $BASE_URL/api/users")"
USER_B="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"snell-user-b\"}' $BASE_URL/api/users")"

A_ID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
A_PSK="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"
B_ID="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
B_PSK="$(printf '%s' "$USER_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"

INB_V6="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{
  \"tag\": \"snell-v6\",
  \"protocol\": \"snell\",
  \"listen\": \"::\",
  \"port\": 0,
  \"settings\": {
    \"version\": 6,
    \"mode\": \"default\",
    \"ipv6\": false,
    \"port_range_start\": 30100,
    \"port_range_end\": 30105
  },
  \"enabled\": true
}' $BASE_URL/api/nodes/$NODE_ID/inbounds")"
INB_V6_ID="$(printf '%s' "$INB_V6" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

INB_V5="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{
  \"tag\": \"snell-v5\",
  \"protocol\": \"snell\",
  \"listen\": \"::\",
  \"port\": 0,
  \"settings\": {
    \"version\": 5,
    \"obfs\": \"off\",
    \"ipv6\": false,
    \"port_range_start\": 30200,
    \"port_range_end\": 30205
  },
  \"enabled\": true
}' $BASE_URL/api/nodes/$NODE_ID/inbounds")"
INB_V5_ID="$(printf '%s' "$INB_V5" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-m6-plan" "$A_ID" "$B_ID" >/dev/null
INB_V6="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/inbounds/$INB_V6_ID")"
A_PORT_V6="$(printf '%s' "$INB_V6" | python3 -c "import json,sys; d=json.load(sys.stdin); print([x['port'] for x in d['user_ports'] if x['user_id']==$A_ID][0])")"
B_PORT_V6="$(printf '%s' "$INB_V6" | python3 -c "import json,sys; d=json.load(sys.stdin); print([x['port'] for x in d['user_ports'] if x['user_id']==$B_ID][0])")"
echo "  snell-v6 allocated ports: userA=$A_PORT_V6 userB=$B_PORT_V6"
wait_applied "$NODE_ID" || fail "snell inbounds not applied"
sleep 2

echo "[3/8] Verifying snell-server v5/v6 processes & nft list table inet zproxy..."
PID_A_V6="$(get_snell_pid snell-v6 "$A_ID")"
PID_B_V6="$(get_snell_pid snell-v6 "$B_ID")"
PID_A_V5="$(get_snell_pid snell-v5 "$A_ID")"
[ "$PID_A_V6" -gt 0 ] || fail "snell-v6 user A process not running"
[ "$PID_B_V6" -gt 0 ] || fail "snell-v6 user B process not running"
[ "$PID_A_V5" -gt 0 ] || fail "snell-v5 user A process not running"
echo "  initial PIDs: v6-A=$PID_A_V6 v6-B=$PID_B_V6 v5-A=$PID_A_V5"

NFT_OUT="$(remote "docker exec $DEV_AGENT nft list table inet zproxy")"
echo "--- nft list table inet zproxy ---"
echo "$NFT_OUT"
printf '%s' "$NFT_OUT" | grep -q "snell_in_${A_PORT_V6}" || fail "missing nft counter snell_in_${A_PORT_V6}"
printf '%s' "$NFT_OUT" | grep -q "snell_out_${B_PORT_V6}" || fail "missing nft counter snell_out_${B_PORT_V6}"

echo "[4/8] Running mihomo ($MIHOMO_IMAGE) against Snell v6: 2 users × 5,000,000 bytes (ratio 1.0-1.10)..."
write_mihomo_cfg "$A_PORT_V6" "$A_PSK" "$B_PORT_V6" "$B_PSK"
remote "docker run -d --name zproxy-m6-mihomo${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m6/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
sleep 2

read -r _ A_DOWN0 <<<"$(get_user_stats "$A_ID")"
read -r _ B_DOWN0 <<<"$(get_user_stats "$B_ID")"

remote "docker run --rm --name zproxy-m6-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 60 --socks5-hostname zproxy-m6-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
  || fail "mihomo Snell v6 user A 5MB download failed"
remote "docker run --rm --name zproxy-m6-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 60 --socks5-hostname zproxy-m6-mihomo${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=5000000'" \
  || fail "mihomo Snell v6 user B 5MB download failed"

A_DELTA=0
B_DELTA=0
for i in $(seq 1 30); do
  read -r _ A_DOWN1 <<<"$(get_user_stats "$A_ID")"
  read -r _ B_DOWN1 <<<"$(get_user_stats "$B_ID")"
  A_DELTA=$((A_DOWN1 - A_DOWN0))
  B_DELTA=$((B_DOWN1 - B_DOWN0))
  if [ "$A_DELTA" -ge 5000000 ] && [ "$B_DELTA" -ge 5000000 ]; then
    break
  fi
  sleep 1
done
RATIO_A="$(python3 -c "print(f'{$A_DELTA / 5000000:.4f}')")"
RATIO_B="$(python3 -c "print(f'{$B_DELTA / 5000000:.4f}')")"
echo "  [mihomo-v1.19.34 Snell v6] TCP 5MB deltas: userA=$A_DELTA (ratio=$RATIO_A) userB=$B_DELTA (ratio=$RATIO_B)"
[ "$A_DELTA" -ge 5000000 ] && [ "$A_DELTA" -le 5500000 ] || fail "userA delta $A_DELTA out of [5000000, 5500000]"
[ "$B_DELTA" -ge 5000000 ] && [ "$B_DELTA" -le 5500000 ] || fail "userB delta $B_DELTA out of [5000000, 5500000]"

echo "[5/8] Resetting user A credentials: A restarts with new PSK, B PID unchanged..."
RESET_A="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{}' $BASE_URL/api/users/$A_ID/reset-credentials")"
NEW_A_PSK="$(printf '%s' "$RESET_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["snell_psk"])')"
[ "$NEW_A_PSK" != "$A_PSK" ] || fail "reset-credentials did not change snell_psk"
wait_applied "$NODE_ID" || fail "reset-credentials not applied"
sleep 1

PID_A_AFTER="$(get_snell_pid snell-v6 "$A_ID")"
PID_B_AFTER="$(get_snell_pid snell-v6 "$B_ID")"
echo "  after reset PIDs: v6-A=$PID_A_AFTER (was $PID_A_V6) v6-B=$PID_B_AFTER (was $PID_B_V6)"
[ "$PID_A_AFTER" -gt 0 ] && [ "$PID_A_AFTER" != "$PID_A_V6" ] || fail "expected user A PID to change after reset"
[ "$PID_B_AFTER" = "$PID_B_V6" ] || fail "expected user B PID to stay unchanged ($PID_B_V6 -> $PID_B_AFTER)"

if remote "docker run --rm --name zproxy-m6-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 10 --socks5-hostname zproxy-m6-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100' 2>/dev/null"; then
  fail "old user A PSK should fail after reset-credentials"
fi
remote "docker run --rm --name zproxy-m6-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m6-mihomo${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user B should stay unaffected after user A reset-credentials"

remote "docker rm -f zproxy-m6-mihomo${SLOT_SUFFIX} >/dev/null 2>&1 || true"
write_mihomo_cfg "$A_PORT_V6" "$NEW_A_PSK" "$B_PORT_V6" "$B_PSK"
remote "docker run -d --name zproxy-m6-mihomo${SLOT_SUFFIX} --network $DEV_NET \
  -v $REMOTE_DIR/$DEVDATA/m6/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE -f /root/.config/mihomo/config.yaml >/dev/null"
sleep 2
remote "docker run --rm --name zproxy-m6-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m6-mihomo${SLOT_SUFFIX}:10801 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user A with new PSK failed"

echo "[6/8] Disabling user A: process stops, port ${A_PORT_V6} stops listening, B continues working..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"enabled\":false}' $BASE_URL/api/users/$A_ID >/dev/null"
wait_applied "$NODE_ID" || fail "disable user A not applied"
sleep 1

PID_A_DIS="$(get_snell_pid snell-v6 "$A_ID")"
[ "$PID_A_DIS" = "0" ] || fail "expected user A process stopped, still PID=$PID_A_DIS"
if remote "docker run --rm --name zproxy-m6-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  bash -c 'exec 3<>/dev/tcp/$DEV_AGENT/${A_PORT_V6}' 2>/dev/null"; then
  fail "port ${A_PORT_V6} should no longer be listening after disabling user A"
fi
remote "docker run --rm --name zproxy-m6-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m6-mihomo${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=100'" \
  || fail "user B should still succeed after user A disabled"

echo "[7/8] Restarting $DEV_AGENT: processes recover & no duplicate traffic counting..."
# 等一次流量上报落库，记录重启前 B 的累计值
sleep 7
read -r _ B_BEFORE_RESTART <<<"$(get_user_stats "$B_ID")"
remote "docker restart $DEV_AGENT >/dev/null"

for i in $(seq 1 30); do
  PID_B_REC="$(get_snell_pid snell-v6 "$B_ID")"
  if [ "$PID_B_REC" -gt 0 ]; then break; fi
  [ "$i" -eq 30 ] && fail "user B snell process did not recover after agent restart"
  sleep 1
done
echo "  recovered user B PID=$PID_B_REC after agent restart"

# 等待一个上报周期，确认没有重复计入重启前的 5MB
sleep 8
read -r _ B_AFTER_IDLE <<<"$(get_user_stats "$B_ID")"
IDLE_DELTA=$((B_AFTER_IDLE - B_BEFORE_RESTART))
echo "  user B idle delta across agent restart: ${IDLE_DELTA} bytes (before=${B_BEFORE_RESTART}, after=${B_AFTER_IDLE})"
[ "$IDLE_DELTA" -ge 0 ] && [ "$IDLE_DELTA" -lt 100000 ] || fail "duplicate traffic counted across agent restart: delta=${IDLE_DELTA}"

remote "docker run --rm --name zproxy-m6-tester${SLOT_SUFFIX} --network $DEV_NET golang:1.26-bookworm \
  curl -fsS --max-time 20 --socks5-hostname zproxy-m6-mihomo${SLOT_SUFFIX}:10802 -o /dev/null 'https://speed.cloudflare.com/__down?bytes=10000'" \
  || fail "user B download failed after agent restart"

echo "[8/8] Deleting Snell inbounds & verifying all processes stopped and nft counters cleaned..."
remote "curl -fsS -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' $BASE_URL/api/inbounds/$INB_V6_ID >/dev/null"
remote "curl -fsS -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' $BASE_URL/api/inbounds/$INB_V5_ID >/dev/null"
wait_applied "$NODE_ID" || fail "delete snell inbounds not applied"
sleep 1

PID_B_DEL="$(get_snell_pid snell-v6 "$B_ID")"
[ "$PID_B_DEL" = "0" ] || fail "expected user B snell-v6 stopped after inbound delete, still PID=$PID_B_DEL"
NFT_AFTER="$(remote "docker exec $DEV_AGENT nft list table inet zproxy")"
echo "--- nft list table inet zproxy (after delete) ---"
echo "$NFT_AFTER"
if printf '%s' "$NFT_AFTER" | grep -q "snell_in_${B_PORT_V6}"; then
  fail "nft counter snell_in_${B_PORT_V6} was not cleaned after deleting inbound"
fi

cleanup_clients
echo "PASS"
