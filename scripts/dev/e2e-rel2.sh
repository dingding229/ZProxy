#!/usr/bin/env bash
# REL2 主控与 Agent 独立版本端到端联调脚本（支持 D1 多槽位并行，使用全新数据库）。
# 验证：
#   1. 在测试服务器临时生成 Ed25519 密钥对（不使用真实密钥）；
#   2. 启动本地假 HTTP 发布源容器（提供签名正确的 agent-v0.0.2 与签名错误的 agent-v0.0.3）；
#   3. 主控检查更新（POST /api/agent-releases/check）→ 仅落盘 0.0.2，丢弃 0.0.3；
#   4. 对运行 0.0.1 的在线 Agent 发起升级到 0.0.2 → 升级成功并上报 agent_version=0.0.2。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-rel2-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
FEED_CONT="zproxy-rel2-feed${SLOT_SUFFIX}"
AGENT_CONT="zproxy-rel2-agent${SLOT_SUFFIX}"
REL2_DIR="${DEVDATA}/rel2"

cleanup() {
  remote "docker rm -f $FEED_CONT $AGENT_CONT >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 60 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker exec $AGENT_CONT tail -n 60 /var/log/zproxy-agent/agent.log 2>&1 || true" >&2
  exit 1
}

echo "[1/7] Cleaning slot $ZPROXY_SLOT and syncing source..."
cleanup
"$(dirname "$0")/down.sh"
"$(dirname "$0")/sync.sh" >/dev/null
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $REL2_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $REL2_DIR/feed/0.0.2 $REL2_DIR/feed/0.0.3 $REL2_DIR/bin"

echo "[2/7] Generating ephemeral Ed25519 test keys and building 0.0.1 / 0.0.2 / bad-0.0.3..."
remote "docker run --rm -v $REMOTE_DIR:/src -w /src \
  -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
  -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 \
  -e REL2_DIR=$REL2_DIR \
  $GO_IMAGE sh -ec '
  go run ./cmd/zproxy-release keygen -out-pub \"/src/\$REL2_DIR/good.pub\" -out-priv \"/src/\$REL2_DIR/good.priv\"
  go run ./cmd/zproxy-release keygen -out-pub \"/src/\$REL2_DIR/bad.pub\"  -out-priv \"/src/\$REL2_DIR/bad.priv\"
  PUB=\$(tr -d \" \\t\\r\\n\" < \"/src/\$REL2_DIR/good.pub\")

  # 构建主控 0.0.1 与 Agent 0.0.1（注入临时公钥 PUB）
  GOOS=linux GOARCH=amd64 go build -trimpath \
    -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=0.0.1 -X zproxy/internal/release.PublicKeys=\$PUB\" \
    -o \"/src/\$REL2_DIR/bin/zproxy-master\" ./cmd/master
  GOOS=linux GOARCH=amd64 go build -trimpath \
    -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=0.0.1 -X zproxy/internal/release.PublicKeys=\$PUB\" \
    -o \"/src/\$REL2_DIR/bin/zproxy-agent-0.0.1\" ./cmd/agent

  # 构建 Agent 0.0.2（签名正确）
  GOOS=linux GOARCH=amd64 go build -trimpath \
    -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=0.0.2 -X zproxy/internal/release.PublicKeys=\$PUB\" \
    -o \"/src/\$REL2_DIR/feed/0.0.2/zproxy-agent-linux-amd64\" ./cmd/agent
  go run ./cmd/zproxy-release manifest -version 0.0.2 -dir \"/src/\$REL2_DIR/feed/0.0.2\"
  go run ./cmd/zproxy-release sign -manifest \"/src/\$REL2_DIR/feed/0.0.2/manifest.json\" -key-file \"/src/\$REL2_DIR/good.priv\"

  # 构造 Agent 0.0.3（用错误私钥签名）
  cp \"/src/\$REL2_DIR/feed/0.0.2/zproxy-agent-linux-amd64\" \"/src/\$REL2_DIR/feed/0.0.3/zproxy-agent-linux-amd64\"
  go run ./cmd/zproxy-release manifest -version 0.0.3 -dir \"/src/\$REL2_DIR/feed/0.0.3\"
  go run ./cmd/zproxy-release sign -manifest \"/src/\$REL2_DIR/feed/0.0.3/manifest.json\" -key-file \"/src/\$REL2_DIR/bad.priv\"
  rm -f \"/src/\$REL2_DIR/good.priv\" \"/src/\$REL2_DIR/bad.priv\"
'"

echo "[3/7] Starting $DEV_MASTER and local fake release feed container ($FEED_CONT)..."
# 使用本测试专属的主控二进制（注入了临时公钥），避免与并行测试共用的 bin/zproxy-master-linux-amd64 互相覆盖
ZPROXY_MASTER_BIN="${DEVDATA_COMPOSE}/rel2/bin/zproxy-master" \
  ZPROXY_INIT_ADMIN_PASSWORD="$ADMIN_PASS" "$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then
    break
  fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

# 生成假发布源的 /releases JSON（GitHub Releases 数组格式）
remote "FEED_CONT=$FEED_CONT REL2_DIR=$REL2_DIR python3 - <<'PY'
import json, os
host = os.environ['FEED_CONT']
d = os.environ['REL2_DIR']
feed = []
for ver in ('0.0.2', '0.0.3'):
    feed.append({
        'tag_name': 'agent-v' + ver,
        'draft': False,
        'assets': [
            {'name': 'manifest.json', 'browser_download_url': f'http://{host}:8080/{ver}/manifest.json'},
            {'name': 'manifest.json.sig', 'browser_download_url': f'http://{host}:8080/{ver}/manifest.json.sig'},
            {'name': 'zproxy-agent-linux-amd64', 'browser_download_url': f'http://{host}:8080/{ver}/zproxy-agent-linux-amd64'},
        ],
    })
with open(os.path.join(d, 'feed/releases'), 'w') as f:
    json.dump(feed, f)
PY"

remote "docker run -d --name $FEED_CONT --network $DEV_NET \
  -v \"\$(pwd)/$REL2_DIR/feed:/srv:ro\" \
  -w /srv python:3.12-slim python3 -m http.server 8080 >/dev/null"

echo "[4/7] Logging in, creating node & starting $DEV_AGENT (v0.0.1)..."
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed: HTTP $LOGIN_CODE"

CREATE_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"rel2-node\",\"address\":\"127.0.0.1\"}' \
  $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
drain_timeout_sec: 15
log:
  level: info
EOF"

# 在独立容器中运行 Agent 0.0.1（/usr/local/bin/zproxy-agent 为容器内真实文件，避免单文件挂载导致 rename EBUSY）
remote "docker run -d --init --name $AGENT_CONT --network $DEV_NET debian:bookworm-slim sleep 600 >/dev/null"
remote "docker cp \"$REL2_DIR/bin/zproxy-agent-0.0.1\" $AGENT_CONT:/usr/local/bin/zproxy-agent && \
  docker exec $AGENT_CONT mkdir -p /etc/zproxy-agent /var/lib/zproxy-agent /var/log/zproxy-agent && \
  docker cp \"$DEVDATA/agent/config.yaml\" $AGENT_CONT:/etc/zproxy-agent/config.yaml && \
  docker exec $AGENT_CONT chmod 0755 /usr/local/bin/zproxy-agent && \
  docker exec -d $AGENT_CONT /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml"

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID" 2>/dev/null || true)"
  if [ -n "$NJ" ] && printf '%s' "$NJ" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("online") and d.get("agent_version")=="0.0.1" else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent 0.0.1 did not come online: $NJ"
  sleep 1
done
echo "  node $NODE_ID online at agent_version=0.0.1"

echo "[5/7] Configuring agent_release_source and triggering POST /api/agent-releases/check..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"agent_release_source\":\"http://$FEED_CONT:8080/releases\"}' \
  $BASE_URL/api/settings >/dev/null"

CHK_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{}' $BASE_URL/api/agent-releases/check")"
printf '%s' "$CHK_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["downloaded"] == ["0.0.2"], d
rej = [r["version"] for r in d["rejected"]]
assert rej == ["0.0.3"], d
vers = {r["version"]: r for r in d["releases"]}
assert "0.0.2" in vers and "0.0.3" not in vers, vers
assert vers["0.0.2"]["source"] == "downloaded" and vers["0.0.2"]["signed"] is True and vers["0.0.2"]["compatible"] is True, vers["0.0.2"]
assert d["latest"] == "0.0.2", d
' || fail "unexpected check result: $CHK_JSON"
echo "  check succeeded: 0.0.2 downloaded & verified, bad-sig 0.0.3 rejected"

echo "[6/7] Upgrading node $NODE_ID from 0.0.1 to 0.0.2..."
# 确保容器内 zproxy-agent 二进制可写（dev compose 挂的是 bin/，默认可写）
UP_CODE="$(remote "curl -sS -o $REL2_DIR/up.json -w '%{http_code}' -X POST -b $DEVDATA/cookies.txt \
  -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"version\":\"0.0.2\"}' $BASE_URL/api/nodes/$NODE_ID/upgrade")"
[ "$UP_CODE" = "202" ] || fail "POST /api/nodes/$NODE_ID/upgrade returned HTTP $UP_CODE: $(remote "cat $REL2_DIR/up.json")"

echo "[7/7] Waiting for node $NODE_ID to report agent_version=0.0.2..."
for i in $(seq 1 40); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID" 2>/dev/null || true)"
  if [ -n "$NJ" ] && printf '%s' "$NJ" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("online") and d.get("agent_version")=="0.0.2" else 1)'; then
    break
  fi
  [ "$i" -eq 40 ] && fail "node did not upgrade to 0.0.2: $NJ (upgrade: $(remote "curl -sS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID/upgrade"))"
  sleep 1
done
echo "  node $NODE_ID upgraded and online at agent_version=0.0.2!"

echo "PASS"
