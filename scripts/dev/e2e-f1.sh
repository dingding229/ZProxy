#!/usr/bin/env bash
# F1 端口转发端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 容器名一律以 zproxy-f1-* 开头，测试环境通过 env.sh 自动排队。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
NODE_IMAGE="node:22-bookworm"

FWD_TCP_PORT=18201
FWD_UDP_PORT=18202
FWD_RR_PORT=18203
FWD_FO_PORT=18204
FWD_HOT_PORT=18205
CONFLICT_PORT=18206

cleanup_f1() {
  remote "docker rm -f zproxy-f1-target-a${SLOT_SUFFIX} zproxy-f1-target-b${SLOT_SUFFIX} zproxy-f1-tester${SLOT_SUFFIX} >/dev/null 2>&1 || true"
}
trap cleanup_f1 EXIT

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

get_fwd_stats() {
  local fid="$1"
  local j
  j="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/forwards/$fid")"
  printf '%s' "$j" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(d.get("today_up", 0), d.get("today_down", 0))
'
}

echo "[1/9] Preparing test server, building binaries, starting master & agent..."
cleanup_f1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/f1 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/f1"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-f1 >/dev/null
"$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-f1-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
"$(dirname "$0")/up.sh" $DEV_AGENT

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/9] Starting target containers zproxy-f1-target-a${SLOT_SUFFIX} and zproxy-f1-target-b${SLOT_SUFFIX}..."
remote "cat > $DEVDATA/f1/target.js <<'EOF'
const http = require('node:http');
const net = require('node:net');
const dgram = require('node:dgram');

const name = process.env.TARGET_NAME || 'target';

// HTTP server on 8080: /id, /down?bytes=N, /up
const chunk = Buffer.alloc(65536, 0x61);
const srv = http.createServer((req, res) => {
  if (req.url.startsWith('/id')) {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Connection': 'close' });
    res.end(name);
    return;
  }
  if (req.url.startsWith('/down')) {
    const u = new URL(req.url, 'http://localhost');
    let rem = parseInt(u.searchParams.get('bytes') || '0', 10);
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(rem), 'Connection': 'close' });
    function writeMore() {
      while (rem > 0) {
        const n = Math.min(rem, chunk.length);
        rem -= n;
        if (!res.write(chunk.subarray(0, n))) {
          res.once('drain', writeMore);
          return;
        }
      }
      res.end();
    }
    writeMore();
    return;
  }
  if (req.url.startsWith('/up')) {
    let total = 0;
    req.on('data', (d) => { total += d.length; });
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'text/plain', 'Connection': 'close' });
      res.end(String(total));
    });
    return;
  }
  res.writeHead(404);
  res.end('not found');
});
srv.listen(8080, '0.0.0.0');

// TCP echo server on 8081: prefix each line with target name
const tcpSrv = net.createServer((sock) => {
  sock.on('data', (d) => {
    sock.write(Buffer.concat([Buffer.from(name + ':'), d]));
  });
});
tcpSrv.listen(8081, '0.0.0.0');

// UDP echo server on 8082
const udpSrv = dgram.createSocket('udp4');
udpSrv.on('message', (msg, rinfo) => {
  udpSrv.send(Buffer.concat([Buffer.from(name + ':'), msg]), rinfo.port, rinfo.address);
});
udpSrv.bind(8082, '0.0.0.0');
EOF"

remote "docker run -d --name zproxy-f1-target-a${SLOT_SUFFIX} --network $DEV_NET -e TARGET_NAME=target-a \
  -v $REMOTE_DIR/$DEVDATA/f1/target.js:/app/target.js:ro $NODE_IMAGE node /app/target.js >/dev/null"
remote "docker run -d --name zproxy-f1-target-b${SLOT_SUFFIX} --network $DEV_NET -e TARGET_NAME=target-b \
  -v $REMOTE_DIR/$DEVDATA/f1/target.js:/app/target.js:ro $NODE_IMAGE node /app/target.js >/dev/null"
sleep 1

echo "[3/9] Testing TCP 5,000,000B upload & download + traffic stats ratio [1.0, 1.05]..."
FWD_TCP_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"node_id\":$NODE_ID,\"name\":\"f1-tcp-5m\",\"listen\":\"::\",\"port\":$FWD_TCP_PORT,\"network\":\"tcp\",\"targets\":[{\"addr\":\"zproxy-f1-target-a${SLOT_SUFFIX}:8080\",\"weight\":1}],\"balance\":\"roundrobin\",\"conn_log\":true}' \
  $BASE_URL/api/forwards")"
FWD_TCP_ID="$(printf '%s' "$FWD_TCP_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
wait_applied "$NODE_ID" || fail "tcp forward not applied"

remote "docker run --rm --name zproxy-f1-tester${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE node -e '
const http = require(\"node:http\");
async function run() {
  // Download 5,000,000 bytes
  const downBytes = await new Promise((resolve, reject) => {
    http.get(\"http://$DEV_AGENT:$FWD_TCP_PORT/down?bytes=5000000\", (res) => {
      let n = 0;
      res.on(\"data\", (d) => n += d.length);
      res.on(\"end\", () => resolve(n));
      res.on(\"error\", reject);
    }).on(\"error\", reject);
  });
  if (downBytes !== 5000000) throw new Error(\"down mismatch: \" + downBytes);

  // Upload 5,000,000 bytes
  const upResp = await new Promise((resolve, reject) => {
    const req = http.request(\"http://$DEV_AGENT:$FWD_TCP_PORT/up\", { method: \"POST\", headers: { \"Content-Length\": \"5000000\" } }, (res) => {
      let body = \"\";
      res.on(\"data\", (d) => body += d);
      res.on(\"end\", () => resolve(body));
      res.on(\"error\", reject);
    });
    req.on(\"error\", reject);
    const buf = Buffer.alloc(65536, 0x62);
    let rem = 5000000;
    function pump() {
      while (rem > 0) {
        const n = Math.min(rem, buf.length);
        rem -= n;
        if (!req.write(buf.subarray(0, n))) {
          req.once(\"drain\", pump);
          return;
        }
      }
      req.end();
    }
    pump();
  });
  if (upResp.trim() !== \"5000000\") throw new Error(\"up mismatch: \" + upResp);
}
run().catch((e) => { console.error(e); process.exit(1); });
'" || fail "TCP 5MB up/down transfer failed"

UP_STAT=0
DOWN_STAT=0
for i in $(seq 1 40); do
  read -r UP_STAT DOWN_STAT <<<"$(get_fwd_stats "$FWD_TCP_ID")"
  if [ "$UP_STAT" -ge 5000000 ] && [ "$DOWN_STAT" -ge 5000000 ]; then
    break
  fi
  sleep 1
done
echo "  TCP 5MB forward stats: up=$UP_STAT down=$DOWN_STAT"
[ "$UP_STAT" -ge 5000000 ] && [ "$UP_STAT" -le 5250000 ] || fail "TCP up stat $UP_STAT out of [5000000, 5250000]"
[ "$DOWN_STAT" -ge 5000000 ] && [ "$DOWN_STAT" -le 5250000 ] || fail "TCP down stat $DOWN_STAT out of [5000000, 5250000]"

echo "[4/9] Testing UDP echo forward..."
FWD_UDP_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"node_id\":$NODE_ID,\"name\":\"f1-udp-echo\",\"listen\":\"::\",\"port\":$FWD_UDP_PORT,\"network\":\"udp\",\"targets\":[{\"addr\":\"zproxy-f1-target-b${SLOT_SUFFIX}:8082\",\"weight\":1}],\"conn_log\":true,\"udp_idle_sec\":30}' \
  $BASE_URL/api/forwards")"
FWD_UDP_ID="$(printf '%s' "$FWD_UDP_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
wait_applied "$NODE_ID" || fail "udp forward not applied"

remote "docker run --rm --name zproxy-f1-tester${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE node -e '
const dgram = require(\"node:dgram\");
const sock = dgram.createSocket(\"udp4\");
const timer = setTimeout(() => { console.error(\"udp timeout\"); process.exit(1); }, 5000);
sock.on(\"message\", (msg) => {
  if (msg.toString() === \"target-b:hello-udp\") {
    clearTimeout(timer);
    sock.close();
    process.exit(0);
  }
  console.error(\"unexpected udp reply:\", msg.toString());
  process.exit(2);
});
sock.send(Buffer.from(\"hello-udp\"), $FWD_UDP_PORT, \"$DEV_AGENT\");
'" || fail "UDP echo failed"
echo "  UDP echo OK"

echo "[5/9] Testing roundrobin 3:1 weight distribution across 100 requests..."
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"node_id\":$NODE_ID,\"name\":\"f1-rr-3-1\",\"listen\":\"::\",\"port\":$FWD_RR_PORT,\"network\":\"tcp\",\"targets\":[{\"addr\":\"zproxy-f1-target-a${SLOT_SUFFIX}:8080\",\"weight\":3},{\"addr\":\"zproxy-f1-target-b${SLOT_SUFFIX}:8080\",\"weight\":1}],\"balance\":\"roundrobin\"}' \
  $BASE_URL/api/forwards >/dev/null"
wait_applied "$NODE_ID" || fail "roundrobin forward not applied"

RR_OUT="$(remote "docker run --rm --name zproxy-f1-tester${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE node -e '
const http = require(\"node:http\");
async function one() {
  return new Promise((resolve, reject) => {
    http.get(\"http://$DEV_AGENT:$FWD_RR_PORT/id\", { agent: false }, (res) => {
      let s = \"\";
      res.on(\"data\", (d) => s += d);
      res.on(\"end\", () => resolve(s.trim()));
      res.on(\"error\", reject);
    }).on(\"error\", reject);
  });
}
(async () => {
  const counts = {};
  for (let i = 0; i < 100; i++) {
    const id = await one();
    counts[id] = (counts[id] || 0) + 1;
  }
  console.log(JSON.stringify(counts));
  const a = counts[\"target-a\"] || 0;
  const b = counts[\"target-b\"] || 0;
  if (a < 70 || a > 80 || b < 20 || b > 30) {
    console.error(\"weight distribution out of range:\", counts);
    process.exit(1);
  }
})().catch((e) => { console.error(e); process.exit(1); });
'")" || fail "roundrobin 3:1 distribution failed"
echo "  roundrobin 3:1 counts: $RR_OUT"

echo "[6/9] Testing failover switch (<30s) and switchback (<30s)..."
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"node_id\":$NODE_ID,\"name\":\"f1-failover\",\"listen\":\"::\",\"port\":$FWD_FO_PORT,\"network\":\"tcp\",\"targets\":[{\"addr\":\"zproxy-f1-target-a${SLOT_SUFFIX}:8080\",\"weight\":1},{\"addr\":\"zproxy-f1-target-b${SLOT_SUFFIX}:8080\",\"weight\":1}],\"balance\":\"failover\",\"health_check\":true}' \
  $BASE_URL/api/forwards >/dev/null"
wait_applied "$NODE_ID" || fail "failover forward not applied"

probe_id() {
  remote "docker run --rm --name zproxy-f1-tester${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE node -e '
const http = require(\"node:http\");
http.get(\"http://$DEV_AGENT:$FWD_FO_PORT/id\", { agent: false, timeout: 4000 }, (res) => {
  let s = \"\";
  res.on(\"data\", (d) => s += d);
  res.on(\"end\", () => console.log(s.trim()));
}).on(\"error\", () => process.exit(1));
'"
}

INIT_ID="$(probe_id)" || fail "failover initial probe failed"
[ "$INIT_ID" = "target-a" ] || fail "expected initial failover target-a, got $INIT_ID"

echo "  stopping zproxy-f1-target-a${SLOT_SUFFIX}..."
remote "docker stop zproxy-f1-target-a${SLOT_SUFFIX} >/dev/null"
SWITCHED=0
for i in $(seq 1 30); do
  GOT="$(probe_id 2>/dev/null || true)"
  if [ "$GOT" = "target-b" ]; then
    SWITCHED=1
    echo "  switched to target-b after ${i}s"
    break
  fi
  sleep 1
done
[ "$SWITCHED" = "1" ] || fail "failover did not switch to target-b within 30s"

echo "  starting zproxy-f1-target-a${SLOT_SUFFIX}..."
remote "docker start zproxy-f1-target-a${SLOT_SUFFIX} >/dev/null"
SWITCHED_BACK=0
for i in $(seq 1 30); do
  GOT="$(probe_id 2>/dev/null || true)"
  if [ "$GOT" = "target-a" ]; then
    SWITCHED_BACK=1
    echo "  switched back to target-a after ${i}s"
    break
  fi
  sleep 1
done
[ "$SWITCHED_BACK" = "1" ] || fail "failover did not switch back to target-a within 30s"

echo "[7/9] Testing in-place target update without breaking active TCP connection..."
FWD_HOT_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"node_id\":$NODE_ID,\"name\":\"f1-hot\",\"listen\":\"::\",\"port\":$FWD_HOT_PORT,\"network\":\"tcp\",\"targets\":[{\"addr\":\"zproxy-f1-target-a${SLOT_SUFFIX}:8081\",\"weight\":1}]}' \
  $BASE_URL/api/forwards")"
FWD_HOT_ID="$(printf '%s' "$FWD_HOT_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
wait_applied "$NODE_ID" || fail "hot forward not applied"

remote "docker run -d --name zproxy-f1-tester${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const fs = require(\"node:fs\");
const sock = net.connect($FWD_HOT_PORT, \"$DEV_AGENT\");
let okCount = 0;
sock.on(\"connect\", () => {
  const iv = setInterval(() => {
    sock.write(\"ping\");
  }, 300);
  setTimeout(() => {
    clearInterval(iv);
    sock.end();
    if (okCount >= 10) {
      console.log(\"HOT_OK:\" + okCount);
      process.exit(0);
    } else {
      console.error(\"HOT_TOO_FEW:\" + okCount);
      process.exit(1);
    }
  }, 6000);
});
sock.on(\"data\", (d) => {
  if (d.toString().includes(\"target-a:ping\")) okCount++;
});
sock.on(\"error\", (e) => { console.error(\"HOT_ERR:\", e.message); process.exit(2); });
' >/dev/null"
sleep 1

# Update target from target-a:8081 to target-b:8081 while connection is streaming
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"targets\":[{\"addr\":\"zproxy-f1-target-b${SLOT_SUFFIX}:8081\",\"weight\":1}]}' \
  $BASE_URL/api/forwards/$FWD_HOT_ID >/dev/null"
wait_applied "$NODE_ID" || fail "hot forward update not applied"

EXIT_CODE="$(remote "docker wait zproxy-f1-tester${SLOT_SUFFIX}")"
HOT_LOGS="$(remote "docker logs zproxy-f1-tester${SLOT_SUFFIX} 2>&1")"
remote "docker rm -f zproxy-f1-tester${SLOT_SUFFIX} >/dev/null 2>&1 || true"
echo "  active connection result: exit=$EXIT_CODE logs=$HOT_LOGS"
[ "$EXIT_CODE" = "0" ] || fail "active TCP connection broke during in-place target update: $HOT_LOGS"

# Verify new connection now routes to target-b
NEW_ECHO="$(remote "docker run --rm --name zproxy-f1-tester${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const sock = net.connect($FWD_HOT_PORT, \"$DEV_AGENT\");
sock.on(\"connect\", () => sock.write(\"hello\"));
sock.on(\"data\", (d) => { console.log(d.toString().trim()); sock.end(); });
sock.on(\"error\", () => process.exit(1));
'")" || fail "new connection after hot update failed"
[ "$NEW_ECHO" = "target-b:hello" ] || fail "expected target-b:hello after hot update, got $NEW_ECHO"

echo "[8/9] Verifying connection logs API & disabling rule stops listening..."
CONN_LOGS_OK=0
for i in $(seq 1 35); do
  CL="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/forwards/$FWD_TCP_ID/conn-logs")"
  if printf '%s' "$CL" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if len(d.get("logs", [])) >= 1 else 1)'; then
    CONN_LOGS_OK=1
    break
  fi
  sleep 1
done
[ "$CONN_LOGS_OK" = "1" ] || fail "connection logs did not appear for forward $FWD_TCP_ID"

ALL_CL="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/forward-conn-logs?node_id=$NODE_ID'")"
printf '%s' "$ALL_CL" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if len(d.get("logs", [])) >= 1 else 1)' \
  || fail "cross-rule /api/forward-conn-logs returned empty"

remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/forwards/$FWD_HOT_ID/disable >/dev/null"
wait_applied "$NODE_ID" || fail "disable forward not applied"

if remote "docker run --rm --name zproxy-f1-tester${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"node:net\");
const sock = net.connect($FWD_HOT_PORT, \"$DEV_AGENT\");
sock.on(\"connect\", () => { sock.end(); process.exit(0); });
sock.on(\"error\", () => process.exit(1));
' 2>/dev/null"; then
  fail "disabled forward port $FWD_HOT_PORT is still accepting connections"
fi
echo "  conn-logs OK, disabled port closed OK"

echo "[9/9] Verifying port conflict with inbound returns 409 port_conflict..."
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"f1-socks\",\"protocol\":\"socks5\",\"port\":$CONFLICT_PORT,\"settings\":{\"udp\":false}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"

CONFLICT_CODE="$(remote "curl -sS -o $DEVDATA/f1/conflict.json -w '%{http_code}' -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"node_id\":$NODE_ID,\"name\":\"f1-conflict\",\"listen\":\"::\",\"port\":$CONFLICT_PORT,\"network\":\"tcp\",\"targets\":[{\"addr\":\"zproxy-f1-target-a${SLOT_SUFFIX}:8080\",\"weight\":1}]}' \
  $BASE_URL/api/forwards")"
CONFLICT_BODY="$(remote "cat $DEVDATA/f1/conflict.json")"
echo "  conflict response: HTTP $CONFLICT_CODE $CONFLICT_BODY"
[ "$CONFLICT_CODE" = "409" ] || fail "expected HTTP 409 on port conflict, got $CONFLICT_CODE"
printf '%s' "$CONFLICT_BODY" | grep -q "port_conflict" || fail "expected port_conflict error code"

cleanup_f1
echo "PASS"
