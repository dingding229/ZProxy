#!/usr/bin/env bash
# T1 流量计费链路端到端验收脚本（TRAFFIC-V1：H05/H06/H07/M14/M15/M16/M30）。
# 覆盖：
#   1. 断线 >= 2 分钟持续跑代理流量（验证进程级采样落盘，H06）；
#   2. 断线期间对 Agent 执行 SIGKILL 异常重启（验证 spool 崩溃恢复与水位原子性，H06/M30）；
#   3. 重连后执行一次 0.0.1 -> 0.0.2 平滑升级，且升级期间父进程排空旧连接 + 子进程并行承接新连接（验证每代独立 spool 与 drain 交接，H07）；
#   4. 核对最终主控入账总字节数（up+down）与客户端实际传输字节数误差 < 0.1%。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-t1-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
FEED_CONT="zproxy-t1-feed${SLOT_SUFFIX}"
ECHO_CONT="zproxy-t1-echo${SLOT_SUFFIX}"
AGENT_CONT="zproxy-t1-agent${SLOT_SUFFIX}"
LAND_CONT="zproxy-t1-land${SLOT_SUFFIX}"
T1_DIR="${DEVDATA}/t1"

cleanup() {
  remote "docker network connect $DEV_NET $DEV_MASTER >/dev/null 2>&1 || true"
  remote "docker rm -f $FEED_CONT $ECHO_CONT $AGENT_CONT $LAND_CONT >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 80 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker exec $AGENT_CONT tail -n 80 /var/log/zproxy-agent/agent.log 2>&1 || true" >&2
  exit 1
}

wait_node_online() {
  local node_id="$1"
  local want_ver="${2:-}"
  for i in $(seq 1 45); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id" 2>/dev/null || true)"
    if [ -n "$nj" ] && printf '%s' "$nj" | WANT_VER="$want_ver" python3 -c '
import json, os, sys
d = json.load(sys.stdin)
wv = os.environ.get("WANT_VER", "")
ok = bool(d.get("online")) and (not wv or d.get("agent_version") == wv)
sys.exit(0 if ok else 1)
'; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# applied_rev 持久化，掉线后仍能等于 revision；必须在同一响应中确认在线。
wait_applied() {
  local node_id="$1" timeout="${2:-30}" nj
  local deadline=$((SECONDS + timeout))
  while (( SECONDS < deadline )); do
    nj="$(remote "curl --max-time 5 -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id" 2>/dev/null || true)"
    if [ -n "$nj" ] && printf '%s' "$nj" | python3 -c '
import json, sys
d = json.load(sys.stdin)
rev = d.get("revision", 0)
online = d.get("online") is True
print("T1 readiness:", {k: d.get(k) for k in ("id", "online", "revision", "applied_rev")}, file=sys.stderr)
sys.exit(0 if online and rev > 0 and d.get("applied_rev") == rev else 1)
'; then
      return 0
    fi
    sleep 1
  done
  return 1
}

get_user_traffic() {
  local uid="$1"
  remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/stats/overview" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for u in d.get('users', []):
    if u['user_id'] == $uid:
        print(u['today_up'], u['today_down'])
        sys.exit(0)
print(0, 0)
"
}

echo "[1/8] Cleaning slot $ZPROXY_SLOT and syncing source..."
cleanup
"$(dirname "$0")/down.sh"
"$(dirname "$0")/sync.sh" >/dev/null
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $T1_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $T1_DIR/feed/0.0.2 $T1_DIR/bin"

echo "[2/8] Building master 0.0.1, agent 0.0.1 and signed agent 0.0.2..."
remote "docker run --rm -v $REMOTE_DIR:/src -w /src \
  -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
  -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 \
  -e T1_DIR=$T1_DIR \
  $GO_IMAGE sh -ec '
  go run ./cmd/zproxy-release keygen -out-pub \"/src/\$T1_DIR/good.pub\" -out-priv \"/src/\$T1_DIR/good.priv\"
  PUB=\$(tr -d \" \\t\\r\\n\" < \"/src/\$T1_DIR/good.pub\")

  GOOS=linux GOARCH=amd64 go build -trimpath \
    -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=0.0.1 -X zproxy/internal/release.PublicKeys=\$PUB\" \
    -o \"/src/\$T1_DIR/bin/zproxy-master\" ./cmd/master
  GOOS=linux GOARCH=amd64 go build -trimpath \
    -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=0.0.1 -X zproxy/internal/release.PublicKeys=\$PUB\" \
    -o \"/src/\$T1_DIR/bin/zproxy-agent-0.0.1\" ./cmd/agent
  GOOS=linux GOARCH=amd64 go build -trimpath \
    -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=0.0.2 -X zproxy/internal/release.PublicKeys=\$PUB\" \
    -o \"/src/\$T1_DIR/feed/0.0.2/zproxy-agent-linux-amd64\" ./cmd/agent

  go run ./cmd/zproxy-release manifest -version 0.0.2 -dir \"/src/\$T1_DIR/feed/0.0.2\"
  go run ./cmd/zproxy-release sign -manifest \"/src/\$T1_DIR/feed/0.0.2/manifest.json\" -key-file \"/src/\$T1_DIR/good.priv\"
  rm -f \"/src/\$T1_DIR/good.priv\"
'"

echo "[3/8] Starting master, fake release feed, and local TCP echo server..."
ZPROXY_MASTER_BIN="${DEVDATA_COMPOSE}/t1/bin/zproxy-master" \
  ZPROXY_AGENT_RELEASE_SOURCE="http://$FEED_CONT:8080/releases" \
  "$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

remote "FEED_CONT=$FEED_CONT T1_DIR=$T1_DIR python3 - <<'PY'
import json, os
host = os.environ['FEED_CONT']
d = os.environ['T1_DIR']
feed = [{
    'tag_name': 'agent-v0.0.2',
    'draft': False,
    'assets': [
        {'name': 'manifest.json', 'browser_download_url': f'http://{host}:8080/0.0.2/manifest.json'},
        {'name': 'manifest.json.sig', 'browser_download_url': f'http://{host}:8080/0.0.2/manifest.json.sig'},
        {'name': 'zproxy-agent-linux-amd64', 'browser_download_url': f'http://{host}:8080/0.0.2/zproxy-agent-linux-amd64'},
    ],
}]
with open(os.path.join(d, 'feed/releases'), 'w') as f:
    json.dump(feed, f)
PY"

remote "docker run -d --name $FEED_CONT --network $DEV_NET \
  -v \"\$(pwd)/$T1_DIR/feed:/srv:ro\" \
  -w /srv python:3.12-slim python3 -m http.server 8080 >/dev/null"

# 启动纯 TCP Echo 服务器（收到多少字节原样回写多少字节，无 HTTP/TLS 额外协议头）
remote "docker run -d --name $ECHO_CONT --network $DEV_NET python:3.12-slim python3 -u -c '
import asyncio
async def handle(r, w):
    try:
        while True:
            data = await r.read(65536)
            if not data:
                break
            w.write(data)
            await w.drain()
    except Exception:
        pass
    finally:
        w.close()
async def main():
    srv = await asyncio.start_server(handle, \"0.0.0.0\", 9000)
    async with srv:
        await srv.serve_forever()
asyncio.run(main())
' >/dev/null"

echo "[4/8] Logging in, creating node/user/socks5 inbound, and starting agent 0.0.1..."
setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed: HTTP $LOGIN_CODE"

# 允许访问容器私网以便 SOCKS5 直连本地 echo 容器
remote "python3 -c \"import sqlite3; db=sqlite3.connect('$DEVDATA/master/zproxy.db'); db.execute(\\\"INSERT OR REPLACE INTO settings (key, value) VALUES ('block_private_ip', 'false')\\\"); db.commit(); db.close()\""

CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"t1-node\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"t1-user\",\"note\":\"traffic-v1\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
SOCKS_USER="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_user"])')"
SOCKS_PASS="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["socks_pass"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
drain_timeout_sec: 30
log:
  level: info
EOF"

remote "docker run -d --init --name $AGENT_CONT --network $DEV_NET -p 127.0.0.1:${AGENT_PORT_BASE}:${AGENT_PORT_BASE} python:3.12-slim sleep 900 >/dev/null"
remote "docker cp \"$T1_DIR/bin/zproxy-agent-0.0.1\" $AGENT_CONT:/usr/local/bin/zproxy-agent && \
  docker exec $AGENT_CONT mkdir -p /etc/zproxy-agent /var/lib/zproxy-agent /var/log/zproxy-agent && \
  docker cp \"$DEVDATA/agent/config.yaml\" $AGENT_CONT:/etc/zproxy-agent/config.yaml && \
  docker exec $AGENT_CONT chmod 0755 /usr/local/bin/zproxy-agent && \
  docker exec -d $AGENT_CONT /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml"

wait_node_online "$NODE_ID" "0.0.1" || fail "agent 0.0.1 did not come online"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"t1-socks\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":$AGENT_PORT_BASE,\"settings\":{\"udp\":false},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null"
# SRCFIX: second Agent is the landing server; all ports stay on the slot network.
remote "docker run -d --init --name $LAND_CONT --network $DEV_NET python:3.12-slim sleep 900 >/dev/null
 docker cp '$T1_DIR/bin/zproxy-agent-0.0.1' $LAND_CONT:/usr/local/bin/zproxy-agent"
LAND_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $LAND_CONT")"
LAND_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
 -d '{\"name\":\"Demo HK\",\"address\":\"$LAND_IP\"}' $BASE_URL/api/nodes | docker exec -i $LAND_CONT python3 -c '
import sys,json,os
obj=json.load(sys.stdin)
os.umask(0o077)
with open(\"/tmp/landing.yaml\",\"w\") as f:
    json.dump(dict(master_url=\"http://$DEV_MASTER:8080\",token=obj[\"token\"],data_dir=\"/var/lib/zproxy-agent\"),f)
print(obj[\"node\"][\"id\"])
'")"
remote "docker exec -d $LAND_CONT /usr/local/bin/zproxy-agent -c /tmp/landing.yaml"
wait_node_online "$LAND_ID" "0.0.1" || fail "landing offline"
LAND_INB="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
 -d '{\"tag\":\"demo-land\",\"protocol\":\"socks5\",\"port\":21081,\"settings\":{\"udp\":false},\"enabled\":true}' $BASE_URL/api/nodes/$LAND_ID/inbounds | docker exec -i $LAND_CONT python3 -c 'import json,sys; print(json.load(sys.stdin)[\"id\"])'")"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
 -d '{\"name\":\"Demo GZ\",\"node_id\":$NODE_ID,\"relay_inbound_id\":$LAND_INB,\"network\":\"tcp\",\"port\":21082,\"enabled\":true}' $BASE_URL/api/forwards >/dev/null"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-t1-plan" "$USER_ID" >/dev/null
wait_applied "$NODE_ID" || fail "socks5 inbound not applied"

# 预检发布源，把 0.0.2 准备好供后续平滑升级使用
remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{}' $BASE_URL/api/agent-releases/check >/dev/null"

# 写入 SOCKS5 精确字节压测客户端脚本到 AGENT_CONT 内（直连 127.0.0.1:AGENT_PORT_BASE -> ECHO_CONT:9000）
remote "docker exec -i $AGENT_CONT tee /tmp/socks_xfer.py >/dev/null <<'PY'
import socket, struct, sys, time

def socks5_echo(port, user, pwd, dst_host, dst_port, total_bytes, duration_sec=0.0, relay=None):
    s = socket.create_connection((relay or '127.0.0.1', port), timeout=15)
    s.settimeout(30)
    # greeting: user/pass auth (0x02)
    s.sendall(b'\x05\x01\x02')
    resp = s.recv(2)
    assert resp == b'\x05\x02', f'bad greeting: {resp!r}'
    ub, pb = user.encode(), pwd.encode()
    s.sendall(b'\x01' + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)
    resp = s.recv(2)
    assert resp == b'\x01\x00', f'auth failed: {resp!r}'
    hb = dst_host.encode()
    s.sendall(b'\x05\x01\x00\x03' + bytes([len(hb)]) + hb + struct.pack('!H', dst_port))
    hdr = s.recv(4)
    assert len(hdr) == 4 and hdr[1] == 0, f'connect failed: {hdr!r}'
    atyp = hdr[3]
    if atyp == 1:
        s.recv(4 + 2)
    elif atyp == 3:
        ln = s.recv(1)[0]
        s.recv(ln + 2)
    elif atyp == 4:
        s.recv(16 + 2)

    if relay:
        # No payload: do not change the existing byte-accounting assertions.
        from pathlib import Path
        Path('/tmp/srcfix-source').write_text('%s:%d' % s.getsockname())
        s.settimeout(90)
        try:
            assert s.recv(1) == b''
        except ConnectionResetError:
            pass
        Path('/tmp/srcfix-closed').touch()
        return
    chunk = b'Z' * 65536
    sent = 0
    recvd = 0
    steps = max(1, (total_bytes + len(chunk) - 1) // len(chunk))
    sleep_per = duration_sec / steps if duration_sec > 0 else 0.0
    while sent < total_bytes:
        n = min(len(chunk), total_bytes - sent)
        payload = chunk[:n]
        s.sendall(payload)
        sent += n
        got = 0
        while got < n:
            buf = s.recv(n - got)
            if not buf:
                raise RuntimeError(f'premature EOF after sent={sent} recvd={recvd}')
            got += len(buf)
            recvd += len(buf)
        if sleep_per > 0:
            time.sleep(sleep_per)
    s.close()
    print(f'{sent} {recvd}')

if __name__ == '__main__':
    port = int(sys.argv[1])
    user = sys.argv[2]
    pwd = sys.argv[3]
    host = sys.argv[4]
    dport = int(sys.argv[5])
    total = int(sys.argv[6])
    dur = float(sys.argv[7]) if len(sys.argv) > 7 else 0.0
    socks5_echo(port, user, pwd, host, dport, total, dur)
PY"

CLIENT_UP=0
CLIENT_DOWN=0
run_xfer() {
  local bytes="$1"
  local dur="${2:-0}"
  local out
  out="$(remote "docker exec $AGENT_CONT python3 /tmp/socks_xfer.py $AGENT_PORT_BASE '$SOCKS_USER' '$SOCKS_PASS' '$ECHO_CONT' 9000 $bytes $dur")" || fail "socks_xfer($bytes, $dur) failed"
  local su sd
  read -r su sd <<<"$out"
  CLIENT_UP=$((CLIENT_UP + su))
  CLIENT_DOWN=$((CLIENT_DOWN + sd))
}

echo "[4.5/8] Verifying N13 online_users snapshot continuously across billing frames..."
# R5-20 说明：此处 1s HTTP 连续轮询用于端到端观测活跃流全程是否掉零；
# 两个轮询点之间是否曾出现瞬时闪空由帧级单测严格保障（不得移除）：
#   - internal/master/hub/r3_n12_n13_n22_test.go (TestN13_OnlineSnapshotExplicitAndLegacyCompat)
#   - internal/agent/client/traffic_v1_internal_test.go (billing/online 分帧断言)
ONLINE_PRE="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/stats/overview" | python3 -c "import sys, json; print(json.load(sys.stdin).get('online_users', 0))" 2>/dev/null || echo 0)"
if [[ "$ONLINE_PRE" -ne 0 ]]; then
  fail "N13 check failed: expected online_users=0 before active stream starts, got $ONLINE_PRE"
fi
mkdir -p "$ROOT/.devdata"
ONLINE_TMP="$(mktemp "$ROOT/.devdata/t1_online_xfer.XXXXXX")"
ONLINE_STREAM_DUR=36
ONLINE_T0="$(date +%s)"
remote "docker exec $AGENT_CONT python3 /tmp/socks_xfer.py $AGENT_PORT_BASE '$SOCKS_USER' '$SOCKS_PASS' '$ECHO_CONT' 9000 1048576 $ONLINE_STREAM_DUR" >"$ONLINE_TMP" &
ONLINE_PID=$!
ONLINE_SEEN=0
ONLINE_LAST="$ONLINE_PRE"
ONLINE_TRANSITIONS="t=0s:${ONLINE_PRE}"
ONLINE_DROPPED_MID_STREAM=0
while kill -0 "$ONLINE_PID" 2>/dev/null; do
  now_ts="$(date +%s)"
  elapsed=$((now_ts - ONLINE_T0))
  cur_online="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/stats/overview" | python3 -c "import sys, json; print(json.load(sys.stdin).get('online_users', 0))" 2>/dev/null || echo 0)"
  if [[ "$cur_online" != "$ONLINE_LAST" ]]; then
    ONLINE_TRANSITIONS="${ONLINE_TRANSITIONS} -> t=${elapsed}s:${cur_online}"
    echo "  N13 online_users transition: t=${elapsed}s ${ONLINE_LAST} -> ${cur_online}"
    ONLINE_LAST="$cur_online"
  fi
  if [[ "$cur_online" -ge 1 ]]; then
    ONLINE_SEEN=1
  elif [[ "$ONLINE_SEEN" -eq 1 && "$elapsed" -lt $((ONLINE_STREAM_DUR - 2)) ]]; then
    # 已在流期间观测到在线且主控已收到计费帧/状态后，活跃流尚未结束却意外清空为 0
    ONLINE_DROPPED_MID_STREAM=1
    echo "  N13 ERROR: online_users unexpectedly dropped to 0 at t=${elapsed}s while stream still active"
  fi
  sleep 1
done
wait "$ONLINE_PID" || fail "N13 online streaming transfer failed"
read -r osu osd <"$ONLINE_TMP"
rm -f "$ONLINE_TMP"
CLIENT_UP=$((CLIENT_UP + osu))
CLIENT_DOWN=$((CLIENT_DOWN + osd))
echo "  N13 online_users trace: $ONLINE_TRANSITIONS"
[[ "$ONLINE_SEEN" -eq 1 ]] || fail "N13 check failed: online_users never reached >=1 during active ${ONLINE_STREAM_DUR}s stream (trace: $ONLINE_TRANSITIONS)"
[[ "$ONLINE_DROPPED_MID_STREAM" -eq 0 ]] || fail "N13 check failed: online_users unexpectedly cleared to 0 after billing frame during active stream (trace: $ONLINE_TRANSITIONS)"

echo "[5/8] Disconnecting master from $DEV_NET for >= 2 minutes while streaming traffic + SIGKILL crash restart..."
DISCONN_T0="$(date +%s)"
remote "docker network disconnect $DEV_NET $DEV_MASTER"

# 阶段 A（断线 0~35s）：持续跑 3 MiB，等待进程级采样落盘（30s 周期）
run_xfer 3145728 18
sleep 16
# 验证断线期间 spool 目录已落盘非空批次（H06）
remote "docker exec $AGENT_CONT python3 -c '
import glob, json
files = glob.glob(\"/var/lib/zproxy-agent/traffic-spool/active-*.json\")
assert files, \"no active spool file created during disconnect\"
total_batches = sum(len(json.load(open(f)).get(\"batches\", [])) for f in files)
assert total_batches >= 1, f\"expected >=1 persisted batch during disconnect, got {total_batches}\"
print(\"offline spool verified, batches=\", total_batches)
'" || fail "H06 check failed: no offline persisted batches during disconnect"

# 阶段 B（断线 35~85s）：继续跑 3 MiB，等待超过完整 30s 采样周期确保全部落盘后再对 Agent 执行 SIGKILL 异常重启
run_xfer 3145728 18
sleep 32
echo "  triggering abnormal SIGKILL crash restart of agent during disconnect..."
remote "docker exec $AGENT_CONT python3 -c '
import glob, os, signal
killed = []
for p in glob.glob(\"/proc/[0-9]*/comm\"):
    try:
        if open(p).read().strip() == \"zproxy-agent\":
            pid = int(p.split(\"/\")[2])
            os.kill(pid, signal.SIGKILL)
            killed.append(pid)
    except OSError:
        pass
assert killed, \"no zproxy-agent process found to SIGKILL\"
print(\"  SIGKILLed zproxy-agent pids:\", killed)
'" || fail "failed to SIGKILL zproxy-agent"
sleep 2
remote "docker exec -d $AGENT_CONT /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml"
sleep 3

# 阶段 C（断线 73~122s）：重启后的 Agent 在断线状态下继续跑 3 MiB，补足 >= 120s 断线窗口
run_xfer 3145728 20
NOW_T="$(date +%s)"
ELAPSED=$((NOW_T - DISCONN_T0))
if [ "$ELAPSED" -lt 122 ]; then
  sleep $((122 - ELAPSED))
fi
echo "  reconnecting master after $(( $(date +%s) - DISCONN_T0 ))s disconnect..."
remote "docker network connect $DEV_NET $DEV_MASTER"
wait_node_online "$NODE_ID" "0.0.1" || fail "agent 0.0.1 did not reconnect after 2-min disconnect"

echo "[6/8] Performing graceful upgrade 0.0.1 -> 0.0.2 with concurrent parent drain + child traffic..."
# 两个 Agent 独立重连。在启动长连接与 30s 排空窗口之前等落地恢复，
# 覆盖退避 60s × 1.2、拨号 15s、心跳 15s，另留少量调度余量。
wait_applied "$LAND_ID" 110 || fail "landing not online with applied revision within 110s"
remote "docker exec $AGENT_CONT cat /tmp/socks_xfer.py | docker exec -i $ECHO_CONT tee /tmp/socks_xfer.py >/dev/null
 docker exec -d -w /tmp $ECHO_CONT python3 -c 'from socks_xfer import socks5_echo; socks5_echo(21082,\"$SOCKS_USER\",\"$SOCKS_PASS\",\"$ECHO_CONT\",9000,0,relay=\"$AGENT_CONT\")'
 docker exec $ECHO_CONT sh -ec 'for i in 1 2 3 4 5; do test -s /tmp/srcfix-source && exit 0; sleep 1; done; exit 1'" || fail "pre-upgrade relay client failed"
# 启动一条持续 12s 的父进程长连接（3 MiB），确保切换时仍由父进程排空并在排空后通过 drain handoff 交接
remote "docker exec -d $AGENT_CONT sh -ec 'python3 /tmp/socks_xfer.py $AGENT_PORT_BASE \"$SOCKS_USER\" \"$SOCKS_PASS\" \"$ECHO_CONT\" 9000 3145728 12 > /tmp/parent_drain.out 2> /tmp/parent_drain.err'"
sleep 2

UP_CODE="$(remote "curl -sS -o $T1_DIR/up.json -w '%{http_code}' -X POST -b $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"version\":\"0.0.2\"}' $BASE_URL/api/nodes/$NODE_ID/upgrade")"
[ "$UP_CODE" = "202" ] || fail "upgrade returned HTTP $UP_CODE: $(remote "cat $T1_DIR/up.json")"

wait_node_online "$NODE_ID" "0.0.2" || fail "node did not upgrade to 0.0.2"

# Kill only the old forward. Closing the landing first would mask broken IPC.
remote "set -e
 docker exec -i $ECHO_CONT sh -c 'cat > /tmp/srcfix-check.py' <<'PY_CHECK'
import json, pathlib, sys

phase, attempt, land, relay = sys.argv[1:]
if phase == 'kill':
    body, _, status = sys.stdin.read().rpartition('\n')
    print('SRCFIX kill HTTP', status)
    result = json.loads(body)
    print('SRCFIX kill:', {k: result[k] for k in ('ok', 'code') if k in result})
    sys.exit(0 if status == '200' and result.get('ok') is True else 1)
result = json.load(sys.stdin)

def summary(row):
    return {k: row.get(k) for k in ('id', 'node_id', 'draining', 'source', 'inbound_tag')}

rows = result['conns']
expected = pathlib.Path('/tmp/srcfix-source').read_text()
print('SRCFIX', phase, attempt, 'expected_source=', expected, 'partial_nodes=', result.get('partial_nodes'),
      'rows=', [dict(summary(c), via=[summary(h) for h in c.get('via', [])]) for c in rows], file=sys.stderr)
if result.get('partial_nodes'):
    sys.exit(1)  # 离线或超时返回的空列表不能证明连接已消失。
if phase == 'after-kill':
    sys.exit(0 if not rows else 1)
if len(rows) != 1:
    sys.exit(1)
c = rows[0]
if not c.get('draining') or len(c.get('via', [])) != 1:
    sys.exit(1)
assert c['node_id'] == int(land) and c['inbound_tag'] == 'demo-land'
assert c['source'] == expected
h = c['via'][0]
assert h['node_id'] == int(relay) and h['draining']
print(json.dumps(dict(ids=[h['id']])))
PY_CHECK
 check_rows() {
   curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/conns?node_id=$LAND_ID' | docker exec -i $ECHO_CONT python3 /tmp/srcfix-check.py \$1 \$2 $LAND_ID $NODE_ID
 }
 for i in 1 2 3 4 5; do
   if cid=\$(check_rows merge \$i); then break; fi
   sleep 0.5
 done
 test -n \"\$cid\"
 docker exec $ECHO_CONT sh -ec 'if test -f /tmp/srcfix-closed; then echo SRCFIX srcfix-closed=1 before-kill; exit 1; fi; echo SRCFIX srcfix-closed=0 before-kill'
 curl -sS -w '\n%{http_code}' -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d \"\$cid\" $BASE_URL/api/nodes/$NODE_ID/conns/kill | docker exec -i $ECHO_CONT python3 /tmp/srcfix-check.py kill 1 $LAND_ID $NODE_ID
 docker exec $ECHO_CONT sh -ec 'for i in 1 2 3 4; do
   if test -f /tmp/srcfix-closed; then echo SRCFIX srcfix-closed=1 attempt=\$i; exit 0; fi
   echo SRCFIX srcfix-closed=0 attempt=\$i; sleep 0.5
 done; exit 1'
 sleep 2.2
 check_rows after-kill 1" || { echo 'FAIL: draining relay merge or kill failed' >&2; exit 1; }
echo '  [OK] SRCFIX: merged draining relay, real client and old-generation kill verified'

# 在父进程排空尚未完全结束/刚结束期间，通过新进程 0.0.2 再跑 3 MiB 新连接流量
run_xfer 3145728 4

# 等待父进程排空长连接完成并累加入客户端总字节
for i in $(seq 1 30); do
  if remote "docker exec $AGENT_CONT test -s /tmp/parent_drain.out"; then break; fi
  [ "$i" -eq 30 ] && fail "parent drain transfer did not complete: $(remote "docker exec $AGENT_CONT cat /tmp/parent_drain.err 2>&1 || true")"
  sleep 1
done
DRAIN_OUT="$(remote "docker exec $AGENT_CONT cat /tmp/parent_drain.out")"
read -r DU DD <<<"$DRAIN_OUT"
CLIENT_UP=$((CLIENT_UP + DU))
CLIENT_DOWN=$((CLIENT_DOWN + DD))
CLIENT_TOTAL=$((CLIENT_UP + CLIENT_DOWN))
echo "  client total transferred: up=$CLIENT_UP down=$CLIENT_DOWN total=$CLIENT_TOTAL"

echo "[7/8] Waiting for master to account all offline + crash-recovered + parent-drain + child traffic..."
MASTER_UP=0
MASTER_DOWN=0
MASTER_TOTAL=0
for i in $(seq 1 45); do
  read -r MASTER_UP MASTER_DOWN <<<"$(get_user_traffic "$USER_ID")"
  MASTER_TOTAL=$((MASTER_UP + MASTER_DOWN))
  if [ "$MASTER_TOTAL" -ge $((CLIENT_TOTAL * 999 / 1000)) ]; then
    break
  fi
  sleep 2
done

echo "[8/8] Verifying byte accuracy (< 0.1% error)..."
echo "  master accounted: up=$MASTER_UP down=$MASTER_DOWN total=$MASTER_TOTAL"
echo "  client actual:    up=$CLIENT_UP down=$CLIENT_DOWN total=$CLIENT_TOTAL"
python3 - "$MASTER_TOTAL" "$CLIENT_TOTAL" <<'PY' || fail "traffic accounting error >= 0.1%"
import sys
master = int(sys.argv[1])
client = int(sys.argv[2])
assert client > 0, "client bytes must be > 0"
diff = abs(master - client)
err_pct = diff / client * 100.0
print(f"  accounting diff={diff} bytes ({err_pct:.5f}%)")
assert err_pct < 0.1, f"error {err_pct:.5f}% >= 0.1% (master={master}, client={client})"
PY

echo "PASS: e2e-t1 all checks succeeded!"
