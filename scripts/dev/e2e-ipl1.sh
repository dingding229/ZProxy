#!/usr/bin/env bash
# IPLIST1 主控端到端测试脚本（B 线，多槽位 ZPROXY_SLOT_AWARE=1；联调时补入 A 线 Agent 拦截与 nftables 验证）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-ipl1-pass-2026"
IPL_NET="zproxy-ipl1-net-s${ZPROXY_SLOT}"
IPL_MASTER="zproxy-ipl1-master-s${ZPROXY_SLOT}"
IPL_URL="http://127.0.0.1:${MASTER_PORT}"
IPL_DATA="$DEVDATA/ipl1"

cleanup() {
  remote "docker rm -f $IPL_MASTER >/dev/null 2>&1 || true"
  remote "docker network rm $IPL_NET >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  remote "docker logs --tail 60 $IPL_MASTER 2>&1 || true" >&2
  exit 1
}

echo "[1/6] Building master binary and preparing ipgeo test dataset (slot=${ZPROXY_SLOT}, port=${MASTER_PORT})..."
cleanup
"$(dirname "$0")/down.sh" >/dev/null 2>&1 || true
remote "rm -rf $IPL_DATA && mkdir -p $IPL_DATA/master $IPL_DATA/ipgeo"
"$(dirname "$0")/build.sh" "e2e-ipl1" >/dev/null

# 准备轻量 ASN 数据（若主目录存在内置 ipgeo 也可叠加）
remote "cat > $IPL_DATA/ipgeo/dbip-asn-lite.csv <<'EOF'
1.0.0.0,1.0.0.255,13335,Cloudflare Inc
1.1.1.0,1.1.1.255,13335,Cloudflare Inc
8.8.8.0,8.8.8.255,15169,Google LLC
2606:4700:4700::,2606:4700:4700::ffff,13335,Cloudflare Inc
EOF"

remote "cat > $IPL_DATA/master/config.yaml <<'EOF'
listen: 0.0.0.0:8080
data_dir: /var/lib/zproxy
ipgeo_dir: /usr/share/zproxy/ipgeo
log:
  level: info
EOF"

echo "[2/6] Starting master container $IPL_MASTER..."
remote "docker network create $IPL_NET >/dev/null"
remote "docker run -d --name $IPL_MASTER --network $IPL_NET \
  -p 127.0.0.1:${MASTER_PORT}:8080 \
  -e ZPROXY_INIT_ADMIN_PASSWORD='$ADMIN_PASS' \
  -v \$(pwd)/$ZPROXY_BIN_DIR/zproxy-master-linux-\${ZPROXY_ARCH:-amd64}:/usr/local/bin/zproxy-master:ro \
  -v \$(pwd)/$IPL_DATA/master:/var/lib/zproxy \
  -v \$(pwd)/$IPL_DATA/ipgeo:/usr/share/zproxy/ipgeo:ro \
  debian:bookworm-slim /usr/local/bin/zproxy-master -c /var/lib/zproxy/config.yaml >/dev/null"

for i in $(seq 1 30); do
  if remote "curl -fsS $IPL_URL/healthz >/dev/null 2>&1"; then
    break
  fi
  sleep 1
done
remote "curl -fsS $IPL_URL/healthz >/dev/null 2>&1" || fail "master did not become healthy"

echo "[3/6] Logging in, creating nodes/users, testing countries & ASN search/batch APIs..."
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $IPL_DATA/admin.cookie \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $IPL_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "admin login failed: HTTP $LOGIN_CODE"

N1_JSON="$(remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"ipl-node-1\",\"address\":\"198.18.0.11\"}' $IPL_URL/api/nodes")"
N1_ID="$(printf '%s' "$N1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
N1_TOK="$(printf '%s' "$N1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

N2_JSON="$(remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"ipl-node-2\",\"address\":\"198.18.0.12\"}' $IPL_URL/api/nodes")"
N2_TOK="$(printf '%s' "$N2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

COUNTRIES="$(remote "curl -fsS -b $IPL_DATA/admin.cookie $IPL_URL/api/ip-lists/countries")"
printf '%s' "$COUNTRIES" | grep -q '"HK"' || fail "countries missing HK: $COUNTRIES"

ASN_BATCH="$(remote "curl -fsS -b $IPL_DATA/admin.cookie '$IPL_URL/api/ip-lists/asns?asns=AS13335,999999'")"
printf '%s' "$ASN_BATCH" | python3 -c '
import json, sys
items = json.load(sys.stdin)["items"]
assert len(items) == 1 and items[0]["asn"] == 13335 and items[0]["prefix_count"] == 3, items
' || fail "unexpected ASN batch response: $ASN_BATCH"

echo "[4/6] Previewing and creating ASN list, verifying Agent download auth & scope..."
PREV="$(remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"kind\":\"asn\",\"asns\":[13335]}' $IPL_URL/api/ip-lists/preview")"
printf '%s' "$PREV" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["prefix_count_v4"] == 2 and d["prefix_count_v6"] == 1 and len(d["samples"]) >= 2, d
' || fail "unexpected preview: $PREV"

LIST_JSON="$(remote "curl -fsS -b $IPL_DATA/admin.cookie -H 'Content-Type: application/json' \
  -d '{\"name\":\"CF ASN\",\"kind\":\"asn\",\"asns\":[13335],\"action\":\"block\",\"enabled\":true,\"node_ids\":[$N1_ID]}' \
  $IPL_URL/api/ip-lists")"
LIST_ID="$(printf '%s' "$LIST_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["prefix_count_v4"]==2 and d["asns"][0]["name"]=="Cloudflare Inc", d; print(d["id"])')"

# 计算正文 sha256（1.0.0.0/24\n1.1.1.0/24\n2606:4700:4700::/112\n）
SHA="$(python3 -c 'import hashlib; print(hashlib.sha256(b"1.0.0.0/24\n1.1.1.0/24\n2606:4700:4700::/112\n").hexdigest())')"

UNAUTH_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' $IPL_URL/api/agent/ip-lists/$SHA")"
[ "$UNAUTH_CODE" = "401" ] || fail "expected 401 without token, got $UNAUTH_CODE"

N2_DL_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer $N2_TOK' $IPL_URL/api/agent/ip-lists/$SHA")"
[ "$N2_DL_CODE" = "404" ] || fail "expected 404 for unassigned node-2, got $N2_DL_CODE"

N1_DL="$(remote "curl -fsS --compressed -H 'Authorization: Bearer $N1_TOK' $IPL_URL/api/agent/ip-lists/$SHA")"
printf '%s' "$N1_DL" | grep -q '1.1.1.0/24' || fail "unexpected downloaded list: $N1_DL"

echo "[5/6] Verifying /api/ip-blocks/lookup (with ASN & list hit) and /api/kicked-ips..."
LOOKUP="$(remote "curl -fsS -b $IPL_DATA/admin.cookie '$IPL_URL/api/ip-blocks/lookup?ip=1.1.1.42'")"
printf '%s' "$LOOKUP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["ip"] == "1.1.1.42", d
assert d["asn"] and d["asn"]["asn"] == 13335, d
assert len(d["lists"]) == 1 and d["lists"][0]["name"] == "CF ASN", d
' || fail "unexpected lookup response: $LOOKUP"

KICKS="$(remote "curl -fsS -b $IPL_DATA/admin.cookie $IPL_URL/api/kicked-ips")"
printf '%s' "$KICKS" | python3 -c 'import json,sys; assert isinstance(json.load(sys.stdin)["items"], list)' || fail "unexpected kicked-ips: $KICKS"

NODES_ST="$(remote "curl -fsS -b $IPL_DATA/admin.cookie $IPL_URL/api/ip-lists/nodes")"
printf '%s' "$NODES_ST" | python3 -c 'import json,sys; assert len(json.load(sys.stdin)["items"]) == 2' || fail "unexpected nodes status: $NODES_ST"

echo "[6/6] Deleting list and verifying cleanup..."
DEL_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -X DELETE -b $IPL_DATA/admin.cookie \
  -H 'Content-Type: application/json' $IPL_URL/api/ip-lists/$LIST_ID")"
[ "$DEL_CODE" = "204" ] || fail "delete ip-list failed: HTTP $DEL_CODE"

echo "PASS: e2e-ipl1 (Master) all checks succeeded!"
