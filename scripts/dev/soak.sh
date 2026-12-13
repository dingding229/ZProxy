#!/usr/bin/env bash
# ZProxy 长时间稳定性测试（S2 Soak Test）。
# 不使用 e2e- 前缀，避免被 regress.sh 默认全量带上。
# 用法：
#   scripts/dev/soak.sh [--duration 2h] [--interval 60s] [--slot 2]
set -euo pipefail

DURATION_STR="2h"
INTERVAL_STR="60s"
SLOT_ARG=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --duration) DURATION_STR="$2"; shift 2 ;;
    --interval) INTERVAL_STR="$2"; shift 2 ;;
    --slot) SLOT_ARG="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: scripts/dev/soak.sh [--duration 2h] [--interval 60s] [--slot 2]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

parse_duration_sec() {
  python3 - "$1" <<'PY'
import re, sys
s = sys.argv[1].strip().lower()
m = re.fullmatch(r'(\d+)\s*([smh]?)', s)
if not m:
    sys.exit(f"invalid duration: {s}")
val = int(m.group(1))
unit = m.group(2) or 's'
mul = {'s': 1, 'm': 60, 'h': 3600}[unit]
print(val * mul)
PY
}

DURATION_SEC="$(parse_duration_sec "$DURATION_STR")"
INTERVAL_SEC="$(parse_duration_sec "$INTERVAL_STR")"

# 默认占用槽位 2，以便 slots.sh 中清晰显示 soak.sh 持有者，且不干扰槽位 0/1 的日常 e2e。
ZPROXY_SLOT_AWARE=1
export ZPROXY_SLOT="${SLOT_ARG:-${ZPROXY_SLOT:-2}}"
source "$(dirname "$0")/env.sh"
acquire_env_lock

ADMIN_PASS="zproxy-soak-pass-2026"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.12.12"
TS_RUN="$(date '+%Y%m%d-%H%M%S')"
LOCAL_OUT_DIR="$ROOT/.devdata/soak/$TS_RUN"
CSV_FILE="$LOCAL_OUT_DIR/samples.csv"
mkdir -p "$LOCAL_OUT_DIR"

C_TARGET="zproxy-soak-target${SLOT_SUFFIX}"
C_SINGBOX="zproxy-soak-singbox${SLOT_SUFFIX}"
C_LOAD="zproxy-soak-load${SLOT_SUFFIX}"

cleanup_soak() {
  remote "docker rm -f $C_LOAD $C_SINGBOX $C_TARGET >/dev/null 2>&1 || true"
}
trap cleanup_soak EXIT

fail() {
  echo "FAIL: $*" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  remote "docker logs --tail 40 $DEV_AGENT 2>&1 || true" >&2
  remote "docker logs --tail 30 $C_SINGBOX 2>&1 || true" >&2
  remote "docker logs --tail 30 $C_LOAD 2>&1 || true" >&2
  exit 1
}

wait_master() {
  for _ in $(seq 1 40); do
    if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then return 0; fi
    sleep 1
  done
  return 1
}

wait_online() {
  local nid="$1"
  for _ in $(seq 1 40); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$nid" 2>/dev/null || true)"
    if printf '%s' "$nj" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)' 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

wait_applied() {
  local nid="$1"
  for _ in $(seq 1 40); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$nid" 2>/dev/null || true)"
    if printf '%s' "$nj" | python3 -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get("revision", 0) > 0 and d.get("applied_rev") == d.get("revision") else 1)
' 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

derive_key_16() {
  python3 -c "import base64,sys; print(base64.b64encode(base64.b64decode(sys.argv[1])[:16]).decode())" "$1"
}

echo "[soak] slot=$ZPROXY_SLOT duration=${DURATION_STR} (${DURATION_SEC}s) interval=${INTERVAL_STR} (${INTERVAL_SEC}s) csv=$CSV_FILE"
echo "[1/5] Cleaning slot $ZPROXY_SLOT, building binaries, starting master & agent..."
cleanup_soak
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/soak && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/soak"

"$(dirname "$0")/build.sh" soak >/dev/null
"$(dirname "$0")/up.sh" $DEV_MASTER
wait_master || fail "master did not become healthy"

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

# Allow private IPs so all soak traffic stays inside $DEV_NET (zero external traffic)
remote "python3 -c \"import sqlite3; c=sqlite3.connect('$DEVDATA/master/zproxy.db'); c.execute(\\\"INSERT OR REPLACE INTO settings(key,value) VALUES('block_private_ip','false')\\\"); c.commit(); c.close()\""

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"soak-node\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: warn
EOF"
"$(dirname "$0")/up.sh" $DEV_AGENT
wait_online "$NODE_ID" || fail "agent did not come online"

echo "[2/5] Starting internal target server (HTTP :8080, DNS :5353, SOCKS5 :1088)..."
remote "docker run -d --name $C_TARGET --network $DEV_NET \
  -v \$PWD/scripts/dev/soak/target.mjs:/srv/target.mjs:ro \
  $NODE_IMAGE node /srv/target.mjs >/dev/null"
for _ in $(seq 1 20); do
  if remote "docker logs $C_TARGET 2>&1 | grep -q 'socks5 :1088 ready'"; then break; fi
  sleep 1
done
TARGET_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $C_TARGET")"
[ -n "$TARGET_IP" ] || fail "failed to get $C_TARGET IP"

echo "[3/5] Creating 3 users, 6 protocol inbounds, 1 TCP forward, 1 E2 socks5 outbound + route set..."
U1_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"soak-u1\"}' $BASE_URL/api/users")"
U2_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"soak-u2\"}' $BASE_URL/api/users")"
U3_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"soak-u3\"}' $BASE_URL/api/users")"

U1_ID="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
U2_ID="$(printf '%s' "$U2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
U3_ID="$(printf '%s' "$U3_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
U1_UUID="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"
U1_SOCKS_USER="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
U1_SOCKS_PASS="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"
U1_SS_KEY="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["ss_key"])')"
U1_SS_KEY16="$(derive_key_16 "$U1_SS_KEY")"
U1_ANYTLS_PASS="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["anytls_pass"])')"

# Generate self-signed cert in certificate library for TLS protocols
CERT_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"soak-tls-cert\",\"domains\":[\"soak.internal\"],\"days\":30}' $BASE_URL/api/certificates/selfsigned")"
CERT_ID="$(printf '%s' "$CERT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# Generate REALITY keypair for VLESS+REALITY
KP_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/inbounds/reality-keypair")"
REALITY_PRIV="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["private_key"])')"
REALITY_PUB="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')"
REALITY_SID="a1b2c3d4"

# 1) Socks5 :18100
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"soak-socks5\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18100,\"settings\":{\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"

# 2) SS2022 :18101
SS_INB="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"soak-ss2022\",\"protocol\":\"ss2022\",\"listen\":\"::\",\"port\":18101,\"settings\":{\"method\":\"2022-blake3-aes-128-gcm\",\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
SS_SRV_KEY="$(printf '%s' "$SS_INB" | python3 -c 'import json,sys; print(json.load(sys.stdin)["settings"]["server_key"])')"

# 3) VLESS+REALITY (Xray) :18102
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"soak-vless\",\"protocol\":\"vless\",\"listen\":\"::\",\"port\":18102,\"settings\":{\"flow\":\"xtls-rprx-vision\",\"transport\":{\"type\":\"tcp\"},\"security\":{\"type\":\"reality\",\"reality\":{\"dest\":\"www.microsoft.com:443\",\"server_names\":[\"www.microsoft.com\"],\"private_key\":\"$REALITY_PRIV\",\"short_ids\":[\"$REALITY_SID\"]}}},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"

# 4) AnyTLS :18103
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"soak-anytls\",\"protocol\":\"anytls\",\"listen\":\"::\",\"port\":18103,\"settings\":{\"cert_id\":$CERT_ID},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"

# 5) Hysteria2 :18104
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"soak-hy2\",\"protocol\":\"hysteria2\",\"listen\":\"::\",\"port\":18104,\"settings\":{\"cert_id\":$CERT_ID,\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"

# 6) Trojan+TLS :18105
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"soak-trojan\",\"protocol\":\"trojan\",\"listen\":\"::\",\"port\":18105,\"settings\":{\"transport\":{\"type\":\"tcp\"},\"security\":{\"type\":\"tls\",\"cert_id\":$CERT_ID}},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"

# Dedicated churn inbound (port toggles 18108 <-> 18109 every 10 minutes)
CHURN_INB="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"soak-churn\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18108,\"settings\":{\"udp\":false},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
CHURN_INB_ID="$(printf '%s' "$CHURN_INB" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
CHURN_PORT=18108

bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "soak-plan" "$U1_ID" "$U2_ID" "$U3_ID" >/dev/null

# 7) TCP Forward :18106 -> $C_TARGET:8080
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"node_id\":$NODE_ID,\"name\":\"soak-tcp-fwd\",\"listen\":\"::\",\"port\":18106,\"network\":\"tcp\",\"targets\":[{\"addr\":\"$TARGET_IP:8080\",\"weight\":1}]}' \
  $BASE_URL/api/forwards >/dev/null"

# 8) E2 Socks5 Outbound + Route Set (domain_suffix route-via-socks.internal -> socks5 outbound)
OB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"soak-ob-socks\",\"type\":\"socks5\",\"settings\":{\"server\":\"$TARGET_IP\",\"port\":1088,\"udp\":false}}' \
  $BASE_URL/api/outbounds")"
OB_ID="$(printf '%s' "$OB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
OB_TAG="out-$OB_ID"

RS_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"soak-rs\",\"default_outbound\":\"direct\",\"rules\":[{\"outbound\":\"$OB_TAG\",\"remark\":\"soak-socks-rule\",\"conditions\":{\"domain_suffix\":[\"route-via-socks.internal\"]}}]}' \
  $BASE_URL/api/route-sets")"
RS_ID="$(printf '%s' "$RS_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"route_set_id\":$RS_ID}' $BASE_URL/api/nodes/$NODE_ID >/dev/null"

wait_applied "$NODE_ID" || fail "initial soak config was not applied"
echo "  all 6 protocol inbounds + TCP forward + E2 route set applied cleanly"

echo "[4/5] Starting sing-box bridge and continuous load generator..."
remote "cat > $DEVDATA/soak/singbox.json <<EOF
{
  \"log\": { \"level\": \"warn\" },
  \"inbounds\": [
    { \"type\": \"socks\", \"tag\": \"in-ss\", \"listen\": \"0.0.0.0\", \"listen_port\": 10801 },
    { \"type\": \"socks\", \"tag\": \"in-vless\", \"listen\": \"0.0.0.0\", \"listen_port\": 10802 },
    { \"type\": \"socks\", \"tag\": \"in-anytls\", \"listen\": \"0.0.0.0\", \"listen_port\": 10803 },
    { \"type\": \"socks\", \"tag\": \"in-hy2\", \"listen\": \"0.0.0.0\", \"listen_port\": 10804 },
    { \"type\": \"socks\", \"tag\": \"in-trojan\", \"listen\": \"0.0.0.0\", \"listen_port\": 10805 }
  ],
  \"outbounds\": [
    { \"type\": \"shadowsocks\", \"tag\": \"out-ss\", \"server\": \"$DEV_AGENT\", \"server_port\": 18101, \"method\": \"2022-blake3-aes-128-gcm\", \"password\": \"${SS_SRV_KEY}:${U1_SS_KEY16}\" },
    { \"type\": \"vless\", \"tag\": \"out-vless\", \"server\": \"$DEV_AGENT\", \"server_port\": 18102, \"uuid\": \"$U1_UUID\", \"flow\": \"xtls-rprx-vision\", \"tls\": { \"enabled\": true, \"server_name\": \"www.microsoft.com\", \"utls\": { \"enabled\": true, \"fingerprint\": \"chrome\" }, \"reality\": { \"enabled\": true, \"public_key\": \"$REALITY_PUB\", \"short_id\": \"$REALITY_SID\" } } },
    { \"type\": \"anytls\", \"tag\": \"out-anytls\", \"server\": \"$DEV_AGENT\", \"server_port\": 18103, \"password\": \"$U1_ANYTLS_PASS\", \"tls\": { \"enabled\": true, \"server_name\": \"soak.internal\", \"insecure\": true } },
    { \"type\": \"hysteria2\", \"tag\": \"out-hy2\", \"server\": \"$DEV_AGENT\", \"server_port\": 18104, \"password\": \"$U1_UUID\", \"tls\": { \"enabled\": true, \"server_name\": \"soak.internal\", \"insecure\": true } },
    { \"type\": \"trojan\", \"tag\": \"out-trojan\", \"server\": \"$DEV_AGENT\", \"server_port\": 18105, \"password\": \"$U1_UUID\", \"tls\": { \"enabled\": true, \"server_name\": \"soak.internal\", \"insecure\": true } }
  ],
  \"route\": {
    \"rules\": [
      { \"inbound\": \"in-ss\", \"outbound\": \"out-ss\" },
      { \"inbound\": \"in-vless\", \"outbound\": \"out-vless\" },
      { \"inbound\": \"in-anytls\", \"outbound\": \"out-anytls\" },
      { \"inbound\": \"in-hy2\", \"outbound\": \"out-hy2\" },
      { \"inbound\": \"in-trojan\", \"outbound\": \"out-trojan\" }
    ]
  }
}
EOF"

remote "docker run -d --name $C_SINGBOX --network $DEV_NET \
  -v \$PWD/$DEVDATA/soak/singbox.json:/etc/sing-box/config.json:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2

remote "cat > $DEVDATA/soak/load.json <<EOF
{
  \"channels\": [
    { \"name\": \"socks5\", \"kind\": \"socks5\", \"host\": \"$DEV_AGENT\", \"port\": 18100, \"user\": \"$U1_SOCKS_USER\", \"pass\": \"$U1_SOCKS_PASS\", \"dst_host\": \"$TARGET_IP\", \"dst_port\": 8080, \"short_rps\": 6, \"long_conns\": 2, \"udp_rps\": 2, \"dns_ip\": \"$TARGET_IP\", \"dns_port\": 5353 },
    { \"name\": \"ss2022\", \"kind\": \"socks5\", \"host\": \"$C_SINGBOX\", \"port\": 10801, \"dst_host\": \"$TARGET_IP\", \"dst_port\": 8080, \"short_rps\": 6, \"long_conns\": 2 },
    { \"name\": \"vless_reality\", \"kind\": \"socks5\", \"host\": \"$C_SINGBOX\", \"port\": 10802, \"dst_host\": \"$TARGET_IP\", \"dst_port\": 8080, \"short_rps\": 6, \"long_conns\": 2 },
    { \"name\": \"anytls\", \"kind\": \"socks5\", \"host\": \"$C_SINGBOX\", \"port\": 10803, \"dst_host\": \"$TARGET_IP\", \"dst_port\": 8080, \"short_rps\": 6, \"long_conns\": 2 },
    { \"name\": \"hysteria2\", \"kind\": \"socks5\", \"host\": \"$C_SINGBOX\", \"port\": 10804, \"dst_host\": \"$TARGET_IP\", \"dst_port\": 8080, \"short_rps\": 6, \"long_conns\": 2, \"udp_rps\": 2, \"dns_ip\": \"$TARGET_IP\", \"dns_port\": 5353 },
    { \"name\": \"trojan_tls\", \"kind\": \"socks5\", \"host\": \"$C_SINGBOX\", \"port\": 10805, \"dst_host\": \"$TARGET_IP\", \"dst_port\": 8080, \"short_rps\": 6, \"long_conns\": 2 },
    { \"name\": \"tcp_forward\", \"kind\": \"direct\", \"host\": \"$DEV_AGENT\", \"port\": 18106, \"dst_host\": \"$TARGET_IP\", \"dst_port\": 8080, \"short_rps\": 6, \"long_conns\": 2 },
    { \"name\": \"e2_routing\", \"kind\": \"socks5\", \"host\": \"$DEV_AGENT\", \"port\": 18100, \"user\": \"$U1_SOCKS_USER\", \"pass\": \"$U1_SOCKS_PASS\", \"dst_host\": \"route-via-socks.internal\", \"dst_port\": 8080, \"short_rps\": 2, \"long_conns\": 0 }
  ]
}
EOF"

remote "docker run -d --name $C_LOAD --network $DEV_NET \
  -v \$PWD/scripts/dev/soak/loadgen.mjs:/srv/loadgen.mjs:ro \
  -v \$PWD/$DEVDATA/soak/load.json:/cfg/load.json:ro \
  $NODE_IMAGE node /srv/loadgen.mjs /cfg/load.json >/dev/null"
sleep 2

echo "elapsed_s,ts_utc,master_rss_kb,master_threads,master_fds,agent_rss_kb,agent_threads,agent_fds,interval_ok,interval_err,fail_rate_pct,events" > "$CSV_FILE"

echo "[5/5] Running soak loop for ${DURATION_STR} (sampling every ${INTERVAL_STR}, churn every 10m, master restart every 30m)..."
T_START="$(date +%s)"
NEXT_CHURN=$((T_START + 600))
NEXT_RESTART=$((T_START + 1800))
CHURN_SEQ=0
CHURN_UID=""

sample_proc() {
  local ctr="$1"
  remote "docker exec $ctr sh -c '
    rss=\$(awk \"/^VmRSS:/{print \\\$2}\" /proc/1/status 2>/dev/null || echo 0)
    thr=\$(awk \"/^Threads:/{print \\\$2}\" /proc/1/status 2>/dev/null || echo 0)
    fds=\$(ls -1 /proc/1/fd 2>/dev/null | wc -l)
    echo \"\$rss \$thr \$fds\"
  ' 2>/dev/null || echo '0 0 0'"
}

LAST_METRICS_JSON=""
while :; do
  sleep "$INTERVAL_SEC"
  NOW="$(date +%s)"
  ELAPSED=$((NOW - T_START))
  EVENTS=""

  # Every 10 minutes: config churn (create/delete temp user + toggle churn inbound port)
  if [ "$NOW" -ge "$NEXT_CHURN" ] && [ "$ELAPSED" -lt "$DURATION_SEC" ]; then
    CHURN_SEQ=$((CHURN_SEQ + 1))
    if [ -n "$CHURN_UID" ]; then
      remote "curl -fsS -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/users/$CHURN_UID >/dev/null" || true
      CHURN_UID=""
    fi
    CU="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"soak-churn-$CHURN_SEQ\"}' $BASE_URL/api/users")"
    CHURN_UID="$(printf '%s' "$CU" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
    if [ "$CHURN_PORT" -eq 18108 ]; then CHURN_PORT=18109; else CHURN_PORT=18108; fi
    remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
      -d '{\"port\":$CHURN_PORT}' $BASE_URL/api/inbounds/$CHURN_INB_ID >/dev/null"
    wait_applied "$NODE_ID" || echo "WARN: churn #$CHURN_SEQ not applied within timeout" >&2
    EVENTS="churn#${CHURN_SEQ}(port=${CHURN_PORT})"
    NEXT_CHURN=$((NOW + 600))
  fi

  # Every 30 minutes: restart master and verify agent auto-reconnects
  if [ "$NOW" -ge "$NEXT_RESTART" ] && [ "$ELAPSED" -lt "$DURATION_SEC" ]; then
    remote "docker restart $DEV_MASTER >/dev/null"
    wait_master || fail "master failed to recover after scheduled restart"
    wait_online "$NODE_ID" || fail "agent failed to reconnect after scheduled master restart"
    EVENTS="${EVENTS:+$EVENTS;}master_restart"
    NEXT_RESTART=$((NOW + 1800))
  fi

  read -r M_RSS M_THR M_FDS <<<"$(sample_proc "$DEV_MASTER")"
  read -r A_RSS A_THR A_FDS <<<"$(sample_proc "$DEV_AGENT")"

  LAST_METRICS_JSON="$(remote "docker exec $C_LOAD node -e 'fetch(\"http://127.0.0.1:9100/metrics?reset=1\").then(r=>r.text()).then(t=>process.stdout.write(t))'" 2>/dev/null || echo '{"interval_ok":0,"interval_err":0,"total_ok":0,"total_err":0,"by_channel":{}}')"
  read -r I_OK I_ERR F_RATE <<<"$(printf '%s' "$LAST_METRICS_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
ok, err = int(d.get("interval_ok", 0)), int(d.get("interval_err", 0))
tot = ok + err
rate = (err * 100.0 / tot) if tot > 0 else 0.0
print(f"{ok} {err} {rate:.3f}")
')"
  TS_UTC="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "${ELAPSED},${TS_UTC},${M_RSS},${M_THR},${M_FDS},${A_RSS},${A_THR},${A_FDS},${I_OK},${I_ERR},${F_RATE},${EVENTS}" >> "$CSV_FILE"
  printf '[soak +%4ds] master(rss=%.1fMiB thr=%s fd=%s) agent(rss=%.1fMiB thr=%s fd=%s) ok=%s err=%s fail=%s%% %s\n' \
    "$ELAPSED" "$(python3 -c "print($M_RSS/1024)")" "$M_THR" "$M_FDS" \
    "$(python3 -c "print($A_RSS/1024)")" "$A_THR" "$A_FDS" \
    "$I_OK" "$I_ERR" "$F_RATE" "$EVENTS"

  if [ "$ELAPSED" -ge "$DURATION_SEC" ]; then
    break
  fi
done

printf '%s\n' "$LAST_METRICS_JSON" > "$LOCAL_OUT_DIR/final_metrics.json"

set +e
python3 - "$CSV_FILE" "$LOCAL_OUT_DIR/final_metrics.json" "$DURATION_SEC" <<'PY'
import csv, json, sys

csv_path, metrics_path, dur_sec = sys.argv[1], sys.argv[2], int(sys.argv[3])
rows = list(csv.DictReader(open(csv_path)))
metrics = json.load(open(metrics_path))

warmup = 600 if dur_sec >= 1200 else int(dur_sec * 0.2)
steady = [r for r in rows if int(r["elapsed_s"]) >= warmup]
if len(steady) < 2:
    steady = rows

def linreg_per_hour(xs, ys):
    n = len(xs)
    if n < 2:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    den = sum((x - mx) ** 2 for x in xs)
    if den == 0:
        return 0.0
    return (num / den) * 3600.0

xs = [float(r["elapsed_s"]) for r in steady]
m_rss_h = linreg_per_hour(xs, [float(r["master_rss_kb"]) / 1024.0 for r in steady])
m_fd_h  = linreg_per_hour(xs, [float(r["master_fds"]) for r in steady])
m_thr_h = linreg_per_hour(xs, [float(r["master_threads"]) for r in steady])
a_rss_h = linreg_per_hour(xs, [float(r["agent_rss_kb"]) / 1024.0 for r in steady])
a_fd_h  = linreg_per_hour(xs, [float(r["agent_fds"]) for r in steady])
a_thr_h = linreg_per_hour(xs, [float(r["agent_threads"]) for r in steady])

tot_ok = int(metrics.get("total_ok", 0))
tot_err = int(metrics.get("total_err", 0))
tot_all = tot_ok + tot_err
tot_fail_pct = (tot_err * 100.0 / tot_all) if tot_all > 0 else 0.0

print("\n=== SOAK SUMMARY (steady-state after {}s warmup, {} samples) ===".format(warmup, len(steady)))
print(f"Master slopes: RSS={m_rss_h:+.2f} MiB/h  FDs={m_fd_h:+.2f}/h  Threads={m_thr_h:+.2f}/h")
print(f"Agent  slopes: RSS={a_rss_h:+.2f} MiB/h  FDs={a_fd_h:+.2f}/h  Threads={a_thr_h:+.2f}/h")
print(f"Total requests: ok={tot_ok} err={tot_err} fail_rate={tot_fail_pct:.3f}%")
print("\n=== PER-CHANNEL STATS ===")
print(f"{'CHANNEL':<20} {'OK':<10} {'ERR':<8} {'FAIL%':<8} {'LAST_ERR'}")
for ch, st in sorted(metrics.get("by_channel", {}).items()):
    ok, err = st.get("ok", 0), st.get("err", 0)
    r = (err * 100.0 / (ok + err)) if (ok + err) > 0 else 0.0
    print(f"{ch:<20} {ok:<10} {err:<8} {r:<8.3f} {st.get('last_err','')}")

print("\n=== 10-MINUTE CURVE POINTS ===")
print(f"{'MIN':<6} {'M_RSS(MiB)':<12} {'M_FD':<6} {'M_THR':<6} {'A_RSS(MiB)':<12} {'A_FD':<6} {'A_THR':<6} {'FAIL%':<8} {'EVENTS'}")
last_bucket = -1
for r in rows:
    el = int(r["elapsed_s"])
    bucket = el // 600
    if bucket != last_bucket or r is rows[-1]:
        last_bucket = bucket
        print(f"{el/60.0:<6.1f} {float(r['master_rss_kb'])/1024.0:<12.2f} {r['master_fds']:<6} {r['master_threads']:<6} {float(r['agent_rss_kb'])/1024.0:<12.2f} {r['agent_fds']:<6} {r['agent_threads']:<6} {r['fail_rate_pct']:<8} {r['events']}")

suspicious = []
if tot_fail_pct > 0.5:
    suspicious.append(f"fail_rate={tot_fail_pct:.3f}% > 0.5%")
if m_fd_h > 50 or a_fd_h > 50:
    suspicious.append(f"fd_growth_per_hour master={m_fd_h:.1f}/h agent={a_fd_h:.1f}/h > 50/h")
if suspicious:
    print("\nVERDICT: SUSPICIOUS -> " + "; ".join(suspicious))
    sys.exit(2)
else:
    print("\nVERDICT: PASS (no leak detected)")
PY
VERDICT_RC=$?
set -e
if [ "$VERDICT_RC" -ne 0 ]; then
  echo "--- singbox logs (last 40) ---" >&2
  remote "docker logs --tail 40 $C_SINGBOX 2>&1 || true" >&2
  echo "--- agent logs (last 40) ---" >&2
  remote "docker logs --tail 40 $DEV_AGENT 2>&1 || true" >&2
fi
exit "$VERDICT_RC"
