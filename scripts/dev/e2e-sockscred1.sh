#!/usr/bin/env bash
# SOCKSCRED 端到端联调脚本：
#   - 启动真实 Master + Agent + TCP/UDP Echo 容器
#   - 创建用户 A、用户 B 与启用 UDP 的 Socks5 入站，验证默认账号可代理 TCP + UDP
#   - 通过 PUT /api/users/{id}/socks-credentials 自定义用户 A 的 Socks5 用户名和密码
#   - 验证：旧账号被拒、新账号可代理 TCP 与 UDP、重复用户名（不区分大小写）返回 409、流量仍计入同一用户
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
ECHO_CTR="zproxy-sockscred1-echo${SLOT_SUFFIX}"
SOCKS_PORT="${AGENT_PORT_BASE}"

cleanup_sockscred1() {
  remote "docker rm -f $ECHO_CTR >/dev/null 2>&1 || true"
}
trap cleanup_sockscred1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 40 $DEV_AGENT 2>&1 || true" >&2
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
  local node_id="$1" min_rev="${2:-1}"
  for i in $(seq 1 30); do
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

get_node_rev() {
  local node_id="$1"
  remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("revision", 0))'
}

get_user_traffic_total() {
  local user_id="$1"
  remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users/$user_id" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(int(d.get("today_up",0))+int(d.get("today_down",0)))'
}

# 通过 Socks5 UDP ASSOCIATE 向 echo 容器发送 UDP 报文并验证回显
probe_socks5_udp() {
  local suser="$1" spass="$2" echo_ip="$3"
  remote "docker run --rm --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"net\");
const dgram = require(\"dgram\");
const host = \"$DEV_AGENT\", port = $SOCKS_PORT;
const user = process.argv[1], pass = process.argv[2], dstIp = process.argv[3], dstPort = 19091;
const sock = net.createConnection({ host, port });
const timer = setTimeout(() => { console.error(\"UDP probe timeout\"); process.exit(1); }, 10000);
let step = 0, buf = Buffer.alloc(0);
sock.on(\"error\", (e) => { console.error(\"tcp err:\", e.message); process.exit(1); });
sock.on(\"connect\", () => sock.write(Buffer.from([0x05, 0x01, 0x02])));
sock.on(\"data\", (chunk) => {
  buf = Buffer.concat([buf, chunk]);
  if (step === 0 && buf.length >= 2) {
    if (buf[0] !== 5 || buf[1] !== 2) process.exit(2);
    buf = buf.slice(2); step = 1;
    const ub = Buffer.from(user), pb = Buffer.from(pass);
    sock.write(Buffer.concat([Buffer.from([1, ub.length]), ub, Buffer.from([pb.length]), pb]));
  }
  if (step === 1 && buf.length >= 2) {
    if (buf[1] !== 0) { console.error(\"auth failed\", buf[1]); process.exit(3); }
    buf = buf.slice(2); step = 2;
    sock.write(Buffer.from([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]));
  }
  if (step === 2 && buf.length >= 10) {
    if (buf[1] !== 0) { console.error(\"udp assoc failed\", buf[1]); process.exit(4); }
    const atyp = buf[3];
    let relayPort;
    if (atyp === 1) relayPort = buf.readUInt16BE(8);
    else if (atyp === 4 && buf.length >= 22) relayPort = buf.readUInt16BE(20);
    else process.exit(5);
    step = 3;
    const udp = dgram.createSocket(\"udp4\");
    udp.on(\"error\", (e) => { console.error(\"udp err:\", e.message); process.exit(6); });
    udp.on(\"message\", (msg) => {
      const payload = msg.slice(10).toString();
      if (payload === \"UDP_PING_OK\") {
        clearTimeout(timer);
        udp.close(); sock.end();
        process.exit(0);
      }
    });
    const ipParts = dstIp.split(\".\").map(Number);
    const hdr = Buffer.alloc(10);
    hdr[3] = 1;
    hdr[4] = ipParts[0]; hdr[5] = ipParts[1]; hdr[6] = ipParts[2]; hdr[7] = ipParts[3];
    hdr.writeUInt16BE(dstPort, 8);
    const pkt = Buffer.concat([hdr, Buffer.from(\"UDP_PING_OK\")]);
    udp.send(pkt, relayPort, host);
  }
});
' '$suser' '$spass' '$echo_ip'"
}

echo "[1/6] Cleaning slot $ZPROXY_SLOT, building binaries, starting master + agent + echo server..."
cleanup_sockscred1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data"
"$(dirname "$0")/build.sh" e2e-sockscred1

"$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"SocksCred-Node\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

"$(dirname "$0")/up.sh" "$DEV_AGENT"

# 启动 TCP HTTP + UDP Echo 容器（全部 socket 均绑定 error 处理）
remote "docker run -d --name $ECHO_CTR --network $DEV_NET $NODE_IMAGE node -e '
const http = require(\"http\");
const dgram = require(\"dgram\");
const srv = http.createServer((req, res) => { res.end(\"TCP_ECHO_OK_\" + \"A\".repeat(4096)); });
srv.on(\"clientError\", (err, sock) => { try { sock.destroy(); } catch {} });
srv.on(\"error\", () => {});
srv.listen(19090, \"0.0.0.0\");
const udp = dgram.createSocket(\"udp4\");
udp.on(\"error\", () => {});
udp.on(\"message\", (msg, rinfo) => { udp.send(msg, rinfo.port, rinfo.address, () => {}); });
udp.bind(19091, \"0.0.0.0\");
' >/dev/null"

ECHO_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $ECHO_CTR")"
[ -n "$ECHO_IP" ] || fail "failed to get echo container IP"

wait_online "$NODE_ID" || fail "agent did not come online"

echo "[2/6] Creating 2 users and UDP-enabled Socks5 inbound..."
U1_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"demo-user-a\"}' $BASE_URL/api/users")"
U1_ID="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
OLD_USER="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
OLD_PASS="$(printf '%s' "$U1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

U2_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{\"name\":\"demo-user-b\"}' $BASE_URL/api/users")"
U2_ID="$(printf '%s' "$U2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"socks-cred1\",\"name\":\"SocksCred1\",\"protocol\":\"socks5\",\"port\":$SOCKS_PORT,\"settings\":{\"udp\":true}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-sockscred1-plan" "$U1_ID" "$U2_ID" >/dev/null

wait_applied "$NODE_ID" 1 || fail "agent did not apply initial socks5 inbound"

echo "[3/6] Verifying initial credentials work for TCP and UDP..."
BODY="$(remote "curl -fsS --max-time 10 --socks5-hostname $OLD_USER:$OLD_PASS@127.0.0.1:$SOCKS_PORT http://$ECHO_IP:19090/")"
[[ "$BODY" == TCP_ECHO_OK_* ]] || fail "initial TCP proxy failed: $BODY"
probe_socks5_udp "$OLD_USER" "$OLD_PASS" "$ECHO_IP" || fail "initial UDP proxy failed"

echo "[4/6] Updating user A Socks5 credentials via PUT /api/users/$U1_ID/socks-credentials..."
NEW_USER="demo.custom_01@example"
NEW_PASS="Custom#Pass2026!OK"
REV_BEFORE="$(get_node_rev "$NODE_ID")"
UPD_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"username\":\"$NEW_USER\",\"password\":\"$NEW_PASS\"}' $BASE_URL/api/users/$U1_ID/socks-credentials")"
GOT_USER="$(printf '%s' "$UPD_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
[ "$GOT_USER" = "$NEW_USER" ] || fail "expected socks_user=$NEW_USER got $GOT_USER"

# 验证大小写不敏感冲突返回 409
CONFLICT_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"username\":\"DEMO.CUSTOM_01@example\"}' $BASE_URL/api/users/$U2_ID/socks-credentials")"
[ "$CONFLICT_CODE" = "409" ] || fail "expected 409 on case-insensitive conflict, got $CONFLICT_CODE"

wait_applied "$NODE_ID" "$((REV_BEFORE + 1))" || fail "agent did not apply updated socks5 credentials"

echo "[5/6] Verifying old credentials rejected and new credentials proxy TCP + UDP..."
if remote "curl -fsS --max-time 5 --socks5-hostname $OLD_USER:$OLD_PASS@127.0.0.1:$SOCKS_PORT http://$ECHO_IP:19090/ >/dev/null 2>&1"; then
  fail "old credentials should have been rejected for TCP"
fi
if probe_socks5_udp "$OLD_USER" "$OLD_PASS" "$ECHO_IP" >/dev/null 2>&1; then
  fail "old credentials should have been rejected for UDP"
fi

TRAFFIC_BEFORE="$(get_user_traffic_total "$U1_ID")"
for _ in 1 2 3 4; do
  BODY="$(remote "curl -fsS --max-time 10 --proxy-user '$NEW_USER:$NEW_PASS' --socks5-hostname 127.0.0.1:$SOCKS_PORT http://$ECHO_IP:19090/")"
  [[ "$BODY" == TCP_ECHO_OK_* ]] || fail "new credentials TCP proxy failed: $BODY"
done
probe_socks5_udp "$NEW_USER" "$NEW_PASS" "$ECHO_IP" || fail "new credentials UDP proxy failed"

echo "[6/6] Waiting for traffic report and verifying attribution to same user ($U1_ID)..."
TRAFFIC_OK=0
for i in $(seq 1 25); do
  TRAFFIC_NOW="$(get_user_traffic_total "$U1_ID")"
  if [ "$TRAFFIC_NOW" -gt "$TRAFFIC_BEFORE" ]; then
    echo "  PASS: user $U1_ID traffic increased after credential change ($TRAFFIC_BEFORE -> $TRAFFIC_NOW bytes)"
    TRAFFIC_OK=1
    break
  fi
  sleep 1
done
[ "$TRAFFIC_OK" -eq 1 ] || fail "traffic after credential change was not attributed to user $U1_ID (before=$TRAFFIC_BEFORE)"

echo "PASS: e2e-sockscred1 completed"
