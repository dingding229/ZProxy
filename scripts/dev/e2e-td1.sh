#!/usr/bin/env bash
# TD1 流量明细多维度端到端联调脚本（servers / users / inbounds / ips / peaks / forwards / unattributed + 保留策略）。
# 容器名统一以 zproxy-td1- 开头并带 ${SLOT_SUFFIX}；支持多槽位（ZPROXY_SLOT_AWARE=1）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
DL_CONT="zproxy-td1-dl${SLOT_SUFFIX}"
CLIENT_CONT="zproxy-td1-client${SLOT_SUFFIX}"

cleanup_td1() {
  remote "docker rm -f $DL_CONT $CLIENT_CONT >/dev/null 2>&1 || true"
}
trap cleanup_td1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 40 $DEV_AGENT 2>&1 || true" >&2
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

echo "[1/5] Starting fresh master (traffic_interval=3s), agent, and internal download server..."
cleanup_td1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-td1 >/dev/null

ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" zproxy-dev-master

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

# 允许直连访问容器内网下载源 $DL_CONT
remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

remote "docker run -d --name $DL_CONT --network $DEV_NET $NODE_IMAGE node -e '
const http = require(\"node:http\");
const chunk = Buffer.alloc(65536, 0x61);
http.createServer((req, res) => {
  const u = new URL(req.url, \"http://localhost\");
  let rem = Math.max(0, Math.min(50 * 1024 * 1024, parseInt(u.searchParams.get(\"bytes\") || \"0\", 10) || 0));
  const delayMs = Math.max(0, Math.min(10000, parseInt(u.searchParams.get(\"delay_ms\") || \"0\", 10) || 0));
  res.writeHead(200, {\"Content-Type\": \"application/octet-stream\", \"Content-Length\": String(rem)});
  function start() {
    (function pump() {
      while (rem > 0) {
        const n = Math.min(rem, chunk.length);
        rem -= n;
        if (!res.write(n === chunk.length ? chunk : chunk.subarray(0, n))) {
          res.once(\"drain\", pump);
          return;
        }
      }
      res.end();
    })();
  }
  if (delayMs > 0) setTimeout(start, delayMs); else start();
}).listen(8080, \"0.0.0.0\");
' >/dev/null"

CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"td1-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
ZPROXY_TRAFFIC_INTERVAL_SEC=3 \
  "$(dirname "$0")/up.sh" zproxy-dev-agent

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/5] Creating user, SOCKS5 inbound, and TCP forward..."
USER_A="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"td1-alice\"}' $BASE_URL/api/users")"
A_ID="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
A_SUSER="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
A_SPASS="$(printf '%s' "$USER_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"td1-socks\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18105,\"settings\":{\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"

LANDING_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"td1-landing\",\"address\":\"$DL_CONT\"}' $BASE_URL/api/nodes")"
LANDING_NODE_ID="$(printf '%s' "$LANDING_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
LANDING_INB="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"td1-landing-up\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":8080,\"settings\":{\"udp\":false},\"enabled\":true}' \
  $BASE_URL/api/nodes/$LANDING_NODE_ID/inbounds")"
LANDING_INB_ID="$(printf '%s' "$LANDING_INB" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"node_id\":$NODE_ID,\"relay_inbound_id\":$LANDING_INB_ID,\"name\":\"td1-fwd\",\"listen\":\"::\",\"port\":18106,\"network\":\"tcp\",\"enabled\":true}' \
  $BASE_URL/api/forwards >/dev/null"

bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-td1-plan" "$A_ID" >/dev/null
wait_applied "$NODE_ID" || fail "inbound & forward not applied"

echo "[3/5] Generating proxy (2MB) & forward (1MB) traffic from client container..."
remote "docker run -d --name $CLIENT_CONT --network $DEV_NET $GO_IMAGE sleep 300 >/dev/null"
CLIENT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $CLIENT_CONT")"
[ -n "$CLIENT_IP" ] || fail "failed to get client container IP"
echo "  client container IP = $CLIENT_IP"

# 启动一个保持 5 秒的代理连接确保 TrafficReport.Online[].IPs 捕获到 CLIENT_IP，同时完成 2MB 代理下载与 1MB 转发下载
remote "docker exec $CLIENT_CONT sh -c '
  curl -fsS --max-time 20 --socks5-hostname $A_SUSER:$A_SPASS@$DEV_AGENT:18105 -o /dev/null \"http://$DL_CONT:8080/__down?bytes=2000000&delay_ms=4500\" &
  P1=\$!
  curl -fsS --max-time 20 -o /dev/null \"http://$DEV_AGENT:18106/__down?bytes=1000000\" &
  P2=\$!
  wait \$P1 && wait \$P2
'" || fail "traffic generation failed"

echo "[4/5] Waiting for traffic & heartbeat reports and verifying all 7 /api/traffic/* endpoints..."
# 等待至少一次流量上报与心跳上报（heartbeat 周期 15s）
ready=0
for i in $(seq 1 25); do
  SRV_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/traffic/servers?range=today'")"
  IPS_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/traffic/ips?range=today'")"
  PEAKS_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/traffic/peaks?range=today'")"
  if python3 - "$SRV_J" "$IPS_J" "$PEAKS_J" "$CLIENT_IP" <<'PY'
import json, sys
srv = json.loads(sys.argv[1])
ips = json.loads(sys.argv[2])
peaks = json.loads(sys.argv[3])
cip = sys.argv[4]
ok_srv = srv["summary"]["proxy_total"] >= 2000000 and srv["summary"]["forward_total"] >= 1000000
ok_ip = any(it["ip"] == cip for it in ips.get("items", []))
ok_peak = any((n["peak_rx"] > 0 or n["peak_tx"] > 0) for n in peaks.get("nodes", []))
sys.exit(0 if (ok_srv and ok_ip and ok_peak) else 1)
PY
  then
    ready=1
    break
  fi
  sleep 1
done
[ "$ready" = "1" ] || fail "timed out waiting for servers/ips/peaks data (srv=$SRV_J ips=$IPS_J peaks=$PEAKS_J)"

USERS_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/traffic/users?range=today'")"
INBS_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/traffic/inbounds?range=today'")"
FWDS_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/traffic/forwards?range=today'")"
UNAT_J="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/traffic/unattributed?range=today'")"

python3 - "$SRV_J" "$USERS_J" "$INBS_J" "$IPS_J" "$PEAKS_J" "$FWDS_J" "$UNAT_J" "$CLIENT_IP" "$A_ID" <<'PY'
import json, sys
srv, users, inbs, ips, peaks, fwds, unat = [json.loads(a) for a in sys.argv[1:8]]
cip = sys.argv[8]
aid = int(sys.argv[9])

# 1. servers
assert srv["summary"]["proxy_total"] >= 2000000, srv
assert srv["summary"]["forward_total"] >= 1000000, srv
assert len(srv["servers"]) >= 1 and len(srv["daily"]) >= 1, srv

# 2. users
u_list = [u for u in users["users"] if u["user_id"] == aid]
assert len(u_list) == 1 and u_list[0]["total"] >= 2000000, users
assert any(ib["inbound_tag"] == "td1-socks" for ib in u_list[0]["inbounds"]), users

# 3. inbounds
ib_list = [i for i in inbs["inbounds"] if i["inbound_tag"] == "td1-socks"]
assert len(ib_list) == 1 and ib_list[0]["total"] >= 2000000, inbs
assert any(u["user_id"] == aid for u in ib_list[0]["top_users"]), inbs

# 4. ips
ip_rows = [it for it in ips["items"] if it["ip"] == cip and it["user_id"] == aid]
assert len(ip_rows) >= 1 and ip_rows[0]["max_conns"] >= 1, ips

# 5. peaks
assert any((n["peak_rx"] > 0 or n["peak_tx"] > 0) for n in peaks["nodes"]), peaks

# 6. forwards
f_list = [f for f in fwds["forwards"] if f["name"] == "td1-fwd"]
assert len(f_list) == 1 and f_list[0]["total"] >= 1000000, fwds

# 7. unattributed
assert len(unat["nodes"]) >= 1 and all(n["other"] >= 0 for n in unat["nodes"]), unat

print("  verified all 7 /api/traffic/* endpoints; client IP =", cip,
      "proxy =", srv["summary"]["proxy_total"],
      "fwd =", srv["summary"]["forward_total"],
      "node_peak_rx/tx =", peaks["nodes"][0]["peak_rx"], peaks["nodes"][0]["peak_tx"])
PY

echo "[5/5] Verifying retention settings in /api/settings..."
SET_J="$(remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"traffic_hourly_keep_days\":45,\"traffic_daily_keep_days\":365,\"user_ip_daily_keep_days\":90}' \
  $BASE_URL/api/settings")"
printf '%s' "$SET_J" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["traffic_hourly_keep_days"] == 45, d
assert d["traffic_daily_keep_days"] == 365, d
assert d["user_ip_daily_keep_days"] == 90, d
' || fail "retention settings update failed: $SET_J"

cleanup_td1
echo "PASS"
