#!/usr/bin/env bash
# P1（E5 REALITY 伪装目标检测 + E6 节点延迟探测）端到端联调脚本。
# 本地执行，所有操作通过 SSH 在测试服务器上完成；容器名一律以 zproxy-p1-* 开头。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
NODE_IMAGE="node:22-bookworm"

cleanup_p1() {
  remote "docker rm -f zproxy-p1-tls12${SLOT_SUFFIX} zproxy-p1-target${SLOT_SUFFIX} zproxy-p1-node2${SLOT_SUFFIX} >/dev/null 2>&1 || true"
}
trap cleanup_p1 EXIT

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

echo "[1/7] Preparing environment, building binaries, starting master & agent..."
cleanup_p1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DEVDATA/p1 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/p1"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-p1 >/dev/null
"$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

CREATE_NODE1="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-p1-node-1\",\"address\":\"127.0.0.1\"}' $BASE_URL/api/nodes")"
NODE1_ID="$(printf '%s' "$CREATE_NODE1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE1_TOKEN="$(printf '%s' "$CREATE_NODE1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

CREATE_NODE2="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e2e-p1-node-2\",\"address\":\"zproxy-p1-node2${SLOT_SUFFIX}\"}' $BASE_URL/api/nodes")"
NODE2_ID="$(printf '%s' "$CREATE_NODE2" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE1_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
"$(dirname "$0")/up.sh" $DEV_AGENT

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE1_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/7] Starting local test containers (TLS 1.2 only, custom TCP target, node-2 TCP target)..."
remote "docker run -d --name zproxy-p1-tls12${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE bash -c '
openssl req -x509 -newkey rsa:2048 -keyout /tmp/k.pem -out /tmp/c.pem -days 1 -nodes -subj \"/CN=zproxy-p1-tls12${SLOT_SUFFIX}\" >/dev/null 2>&1
node -e \"
const tls = require(\\\"tls\\\"), fs = require(\\\"fs\\\");
const srv = tls.createServer({
  key: fs.readFileSync(\\\"/tmp/k.pem\\\"),
  cert: fs.readFileSync(\\\"/tmp/c.pem\\\"),
  minVersion: \\\"TLSv1.2\\\",
  maxVersion: \\\"TLSv1.2\\\",
}, s => s.end(\\\"HTTP/1.1 200 OK\\\\r\\\\nContent-Length: 2\\\\r\\\\n\\\\r\\\\nok\\\"));
srv.listen(8443, \\\"0.0.0.0\\\");
\"'" >/dev/null

remote "docker run -d --name zproxy-p1-target${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"net\");
net.createServer(s => s.end()).listen(9000, \"0.0.0.0\");
'" >/dev/null

remote "docker run -d --name zproxy-p1-node2${SLOT_SUFFIX} --network $DEV_NET $NODE_IMAGE node -e '
const net = require(\"net\");
net.createServer(s => s.end()).listen(9001, \"0.0.0.0\");
'" >/dev/null

sleep 2

echo "[3/7] Testing E5 REALITY candidates & dest probe (microsoft, apple, local TLS 1.2)..."
CAND_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/probe/reality-candidates")"
printf '%s' "$CAND_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
cands = d.get("candidates", [])
assert len(cands) >= 25, f"too few candidates: {len(cands)}"
' || fail "reality-candidates check failed: $CAND_JSON"

REALITY_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"targets\":[\"www.microsoft.com\",\"www.apple.com\",\"zproxy-p1-tls12${SLOT_SUFFIX}:8443\"]}' \
  $BASE_URL/api/nodes/$NODE1_ID/probe/reality")"
echo "REALITY probe response: $REALITY_JSON"

printf '%s' "$REALITY_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("kind") == "reality_dest", d
items = d.get("reality", [])
assert len(items) == 3, items

ms, ap, bad = items[0], items[1], items[2]
for name, it in [("microsoft", ms), ("apple", ap)]:
    assert it.get("suitable") is True, f"{name} expected suitable=true: {it}"
    assert it.get("tls13") is True, f"{name} expected tls13=true: {it}"
    assert it.get("h2") is True, f"{name} expected h2=true: {it}"
    assert it.get("x25519") is True, f"{name} expected x25519=true: {it}"
    assert it.get("cert_match") is True, f"{name} expected cert_match=true: {it}"
    assert it.get("latency_ms", -1) >= 0, f"{name} latency_ms missing: {it}"
    assert it.get("ip"), f"{name} ip missing: {it}"
    assert it.get("issuer"), f"{name} issuer missing: {it}"

assert bad.get("suitable") is False, f"tls12 expected suitable=false: {bad}"
assert bad.get("tls13") is False, f"tls12 expected tls13=false: {bad}"
assert bad.get("error") == "tls", f"tls12 expected error=tls: {bad}"
' || fail "E5 REALITY probe validation failed"

echo "[4/7] Configuring E6 probe settings (interval=30s, count=3) and adding custom + node targets..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"interval_sec\":30,\"count\":3}' $BASE_URL/api/probe-settings >/dev/null"

T_CUSTOM="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"Custom Container\",\"kind\":\"custom\",\"addr\":\"zproxy-p1-target${SLOT_SUFFIX}:9000\"}' \
  $BASE_URL/api/probe-targets")"
CUSTOM_ID="$(printf '%s' "$T_CUSTOM" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

T_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"Node 2 Port 9001\",\"kind\":\"node\",\"node_id\":$NODE2_ID,\"port\":9001}' \
  $BASE_URL/api/probe-targets")"
NODE_TGT_ID="$(printf '%s' "$T_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

wait_applied "$NODE1_ID" || fail "node 1 did not apply probe config"

echo "[5/7] Waiting for 2 probe intervals (~65s) and verifying curve & matrix..."
sleep 65

NOW_TS="$(remote "date +%s")"
FROM_TS="$((NOW_TS - 300))"

CURVE_CUSTOM="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NODE1_ID/probes?target_id=$CUSTOM_ID&from=$FROM_TS&to=$NOW_TS'")"
CURVE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NODE1_ID/probes?target_id=$NODE_TGT_ID&from=$FROM_TS&to=$NOW_TS'")"
MATRIX_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/probe-matrix")"

printf '%s' "$CURVE_CUSTOM" | python3 -c '
import json, sys
d = json.load(sys.stdin)
pts = d.get("points", [])
assert len(pts) >= 2, f"expected >=2 custom probe points, got {len(pts)}: {d}"
for p in pts:
    assert p["sent"] >= 1 and p["lost"] == 0 and p["loss_pct"] == 0, f"unexpected point: {p}"
' || fail "custom target curve check failed: $CURVE_CUSTOM"

printf '%s' "$CURVE_NODE" | python3 -c '
import json, sys
d = json.load(sys.stdin)
pts = d.get("points", [])
assert len(pts) >= 2, f"expected >=2 node probe points, got {len(pts)}: {d}"
for p in pts:
    assert p["sent"] >= 1 and p["lost"] == 0 and p["loss_pct"] == 0, f"unexpected point: {p}"
' || fail "node target curve check failed: $CURVE_NODE"

printf '%s' "$MATRIX_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
cells = {(c['node_id'], c['target_id']): c for c in d.get('cells', [])}
for tid in ($CUSTOM_ID, $NODE_TGT_ID):
    c = cells.get(($NODE1_ID, tid))
    assert c is not None, f'missing matrix cell for target {tid}: {d}'
    assert c['sent'] >= 2 and c['loss_pct'] == 0, f'unexpected matrix cell: {c}'
" || fail "probe matrix check failed: $MATRIX_JSON"

echo "[6/7] Stopping zproxy-p1-target${SLOT_SUFFIX} and waiting for 100% packet loss report (~45s)..."
remote "docker rm -f zproxy-p1-target${SLOT_SUFFIX} >/dev/null 2>&1 || true"
STOP_TS="$(remote "date +%s")"

LOSS_OK=0
for i in $(seq 1 15); do
  sleep 5
  NOW2="$(remote "date +%s")"
  CURVE_AFTER="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/nodes/$NODE1_ID/probes?target_id=$CUSTOM_ID&from=$STOP_TS&to=$NOW2'")"
  if printf '%s' "$CURVE_AFTER" | python3 -c '
import json, sys
d = json.load(sys.stdin)
pts = d.get("points", [])
ok = any(p["sent"] > 0 and p["lost"] == p["sent"] and p["loss_pct"] == 100 for p in pts)
sys.exit(0 if ok else 1)
'; then
    LOSS_OK=1
    echo "Verified 100% loss point: $CURVE_AFTER"
    break
  fi
done
[ "$LOSS_OK" = "1" ] || fail "did not observe 100% packet loss after stopping zproxy-p1-target${SLOT_SUFFIX}: $CURVE_AFTER"

echo "[7/7] Verifying audit logs..."
AUDIT_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/audit-logs?limit=50'")"
printf '%s' "$AUDIT_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
actions = {item["action"] for item in d.get("logs", [])}
required = {"probe.reality", "probe_target.create", "probe_settings.update"}
missing = required - actions
if missing:
    print("missing audit actions:", sorted(missing), file=sys.stderr)
    sys.exit(1)
' || fail "audit logs missing expected probe actions"

echo "PASS"
