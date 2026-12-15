#!/usr/bin/env bash
# EXTSUB1 外部代理来源与订阅合并端到端联调脚本（slot-aware）。
# 验证：
#   1. 默认配置下，SSRF 防护拦截 zproxy- 容器私网上的假订阅服务（preview 返回 400）；
#   2. 仅在测试容器开启 ZPROXY_EXTSUB_TEST_ALLOW_CIDR=<mock_ip>/32 后：
#      - 门户用户 A 添加 URL 来源并自动异步拉取成功（node_count=2, skipped_count=1）；
#      - 管理端只读接口仅显示 url_host，不泄露 token；
#      - 用户隔离：用户 B 访问 A 的来源返回 404；
#      - 开启合并后，/sub/<token> 的 clash（含「外部节点」组）、singbox、uri（按能力过滤 Snell）均正确输出；
#      - 关闭合并开关后不再输出外部节点。
set -euo pipefail
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-extsub-admin-2026"
PORTAL_PASS="PortalPass2026!"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
MOCK_NAME="zproxy-extsub1-mock${SLOT_SUFFIX}"
MASTER2_NAME="zproxy-extsub1-master2${SLOT_SUFFIX}"
NODE_IMAGE="node:22-bookworm"

cleanup_extsub1() {
  remote "docker rm -f $MOCK_NAME $MASTER2_NAME >/dev/null 2>&1 || true"
}
trap cleanup_extsub1 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 60 $DEV_MASTER 2>&1 || true" >&2
  echo "--- master2 logs ---" >&2
  remote "docker logs --tail 60 $MASTER2_NAME 2>&1 || true" >&2
  exit 1
}

wait_health() {
  local url="$1"
  for i in $(seq 1 30); do
    if remote "curl -fsS '$url/healthz' >/dev/null 2>&1"; then return 0; fi
    sleep 1
  done
  return 1
}

echo "[1/7] Preparing environment, building binaries, starting master & mock external subscription server..."
cleanup_extsub1
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/cookies.txt $DEVDATA/extsub1 && mkdir -p $DEVDATA/master $DEVDATA/extsub1"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
MASTER_BUILD_TAGS=zproxy_e2e "$(dirname "$0")/build.sh" e2e-extsub1 >/dev/null
"$(dirname "$0")/up.sh" "$DEV_MASTER"
wait_health "$BASE_URL" || fail "master did not become healthy"

# 启动容器内假订阅服务（在 DEV_NET 上，纯构造 fixture；支持 ETag/304 与维护页切换）
remote "docker run -d --name $MOCK_NAME --network $DEV_NET $NODE_IMAGE node -e '
const http = require(\"node:http\");
let mode = \"ok\";
const body = [
  \"proxies:\",
  \"  - name: Mock-VLESS\",
  \"    type: vless\",
  \"    server: 198.51.100.80\",
  \"    port: 443\",
  \"    uuid: 44444444-4444-4444-4444-444444444444\",
  \"    tls: true\",
  \"    servername: mock.example.com\",
  \"  - name: Mock-Snell\",
  \"    type: snell\",
  \"    server: 198.51.100.81\",
  \"    port: 9001\",
  \"    psk: mockpsk123\",
  \"    version: 4\",
  \"  - name: Mock-TUIC\",
  \"    type: tuic\",
  \"    server: 198.51.100.82\",
  \"    port: 443\",
].join(\"\\n\") + \"\\n\";
http.createServer((req, res) => {
  if (req.url.startsWith(\"/__mode\")) {
    mode = req.url.includes(\"maint\") ? \"maint\" : \"ok\";
    res.writeHead(200);
    res.end(mode);
    return;
  }
  if (mode === \"maint\") {
    res.writeHead(200, { \"Content-Type\": \"text/html; charset=utf-8\" });
    res.end(\"<!DOCTYPE html><html><body>503 Maintenance</body></html>\");
    return;
  }
  if (req.headers[\"if-none-match\"] === \"\\\"extsub-v1\\\"\") {
    res.writeHead(304, { \"ETag\": \"\\\"extsub-v1\\\"\" });
    res.end();
    return;
  }
  res.writeHead(200, { \"Content-Type\": \"text/yaml; charset=utf-8\", \"ETag\": \"\\\"extsub-v1\\\"\" });
  res.end(body);
}).listen(8080, \"0.0.0.0\");
' >/dev/null"

MOCK_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $MOCK_NAME")"
[ -n "$MOCK_IP" ] || fail "failed to resolve $MOCK_NAME IP"

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

echo "[2/7] Enabling portal_ext_sources_enabled and creating users Alice & Bob..."
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"portal_ext_sources_enabled\":true}' $BASE_URL/api/settings >/dev/null"

ALICE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"extsub-alice\"}' $BASE_URL/api/users")"
read -r ALICE_ID ALICE_SUB_TOKEN < <(printf '%s' "$ALICE_JSON" | python3 -c 'import json,sys; u=json.load(sys.stdin); print(u["id"], u["sub_token"])')

BOB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"extsub-bob\"}' $BASE_URL/api/users")"
BOB_ID="$(printf '%s' "$BOB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"login_enabled\":true,\"password\":\"$PORTAL_PASS\"}' $BASE_URL/api/users/$ALICE_ID/portal >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"login_enabled\":true,\"password\":\"$PORTAL_PASS\"}' $BASE_URL/api/users/$BOB_ID/portal >/dev/null"

remote "curl -fsS -c $DEVDATA/extsub1/alice.cookies -H 'Content-Type: application/json' \
  -d '{\"username\":\"extsub-alice\",\"password\":\"$PORTAL_PASS\"}' $BASE_URL/api/portal/auth/login >/dev/null"
remote "curl -fsS -c $DEVDATA/extsub1/bob.cookies -H 'Content-Type: application/json' \
  -d '{\"username\":\"extsub-bob\",\"password\":\"$PORTAL_PASS\"}' $BASE_URL/api/portal/auth/login >/dev/null"

echo "[3/7] Verifying default SSRF protection blocks private container address..."
SSRF_CODE="$(remote "curl -s -o $DEVDATA/extsub1/ssrf.out -w '%{http_code}' -b $DEVDATA/extsub1/alice.cookies \
  -X POST -H 'Content-Type: application/json' \
  -d '{\"kind\":\"url\",\"url\":\"http://${MOCK_IP}:8080/sub?token=secret_ssrf_tok\"}' \
  $BASE_URL/api/portal/ext-sources/preview")"
[ "$SSRF_CODE" = "400" ] || fail "expected HTTP 400 from SSRF block, got $SSRF_CODE ($(remote "cat $DEVDATA/extsub1/ssrf.out"))"
if remote "grep -q 'secret_ssrf_tok' $DEVDATA/extsub1/ssrf.out"; then
  fail "SSRF error response leaked secret token"
fi

echo "[4/7] Restarting master with test-only ZPROXY_EXTSUB_TEST_ALLOW_CIDR=${MOCK_IP}/32..."
remote "docker stop $DEV_MASTER >/dev/null && docker rm $DEV_MASTER >/dev/null"
remote "docker run -d --name $MASTER2_NAME --network $DEV_NET -p 127.0.0.1:${MASTER_PORT}:8080 \
  -e ZPROXY_EXTSUB_TEST_ALLOW_CIDR=${MOCK_IP}/32 \
  -v $REMOTE_DIR/$ZPROXY_BIN_DIR/zproxy-master-linux-amd64:/usr/local/bin/zproxy-master:ro \
  -v $REMOTE_DIR/$DEVDATA/master:/var/lib/zproxy \
  -e ZPROXY_WEB_DIR=/usr/share/zproxy/web \
  -v $REMOTE_DIR/deploy/dev/master.yaml:/etc/zproxy/config.yaml:ro \
  -v $REMOTE_DIR/web/dist:/usr/share/zproxy/web:ro \
  debian:bookworm-slim /usr/local/bin/zproxy-master -c /etc/zproxy/config.yaml >/dev/null"
wait_health "$BASE_URL" || fail "master2 did not become healthy"

# 重新登录管理员与门户用户
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"
remote "curl -fsS -c $DEVDATA/extsub1/alice.cookies -H 'Content-Type: application/json' \
  -d '{\"username\":\"extsub-alice\",\"password\":\"$PORTAL_PASS\"}' $BASE_URL/api/portal/auth/login >/dev/null"
remote "curl -fsS -c $DEVDATA/extsub1/bob.cookies -H 'Content-Type: application/json' \
  -d '{\"username\":\"extsub-bob\",\"password\":\"$PORTAL_PASS\"}' $BASE_URL/api/portal/auth/login >/dev/null"

echo "[5/7] Alice creates URL source, waits for async fetch, verifies admin redaction & user isolation..."
SRC_JSON="$(remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies -X POST -H 'Content-Type: application/json' \
  -d '{\"kind\":\"url\",\"name\":\"测试外部订阅\",\"url\":\"http://${MOCK_IP}:8080/sub?token=secret_e2e_tok\",\"enabled\":true,\"options\":{\"prefix\":\"[外部] \"}}' \
  $BASE_URL/api/portal/ext-sources")"
SRC_ID="$(printf '%s' "$SRC_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# 等待异步拉取完成
FETCH_OK=0
for i in $(seq 1 20); do
  CUR="$(remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies $BASE_URL/api/portal/ext-sources/$SRC_ID")"
  if printf '%s' "$CUR" | python3 -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get("last_status") == "ok" and d.get("node_count") == 2 and d.get("skipped_count") == 1 else 1)
'; then
    FETCH_OK=1
    break
  fi
  sleep 0.5
done
[ "$FETCH_OK" = "1" ] || fail "async fetch did not reach ok(node_count=2,skipped_count=1): $(remote "curl -s -b $DEVDATA/extsub1/alice.cookies $BASE_URL/api/portal/ext-sources/$SRC_ID")"

# 管理端只读接口：仅 url_host，不含 token
ADMIN_SRC="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users/$ALICE_ID/ext-sources")"
printf '%s' "$ADMIN_SRC" | python3 -c "
import json, sys
txt = sys.stdin.read()
assert 'secret_e2e_tok' not in txt, f'admin endpoint leaked token: {txt}'
arr = json.loads(txt)
assert len(arr) == 1 and arr[0]['url_host'] == '$MOCK_IP', f'unexpected admin ext-sources: {arr}'
" || fail "admin redaction check failed"

# 用户隔离：Bob 访问 Alice 的来源返回 404
BOB_GET="$(remote "curl -s -o /dev/null -w '%{http_code}' -b $DEVDATA/extsub1/bob.cookies $BASE_URL/api/portal/ext-sources/$SRC_ID")"
[ "$BOB_GET" = "404" ] || fail "expected 404 for Bob GET Alice source, got $BOB_GET"
BOB_DEL="$(remote "curl -s -o /dev/null -w '%{http_code}' -b $DEVDATA/extsub1/bob.cookies -X DELETE -H 'Content-Type: application/json' $BASE_URL/api/portal/ext-sources/$SRC_ID")"
[ "$BOB_DEL" = "404" ] || fail "expected 404 for Bob DELETE Alice source, got $BOB_DEL"

echo "[6/7] Enabling merge and verifying clash, singbox, and uri subscription outputs..."
remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies -X PUT -H 'Content-Type: application/json' \
  -d '{\"merge_enabled\":true,\"merge_position\":\"after\"}' $BASE_URL/api/portal/ext-settings >/dev/null"

SUB_CLASH="$(remote "curl -fsS '$BASE_URL/sub/$ALICE_SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_CLASH" | python3 -c '
import sys
txt = sys.stdin.read()
assert "[外部] Mock-VLESS" in txt, f"clash missing Mock-VLESS:\n{txt}"
assert "[外部] Mock-Snell" in txt, f"clash missing Mock-Snell:\n{txt}"
assert "外部节点" in txt, f"clash missing 外部节点 group:\n{txt}"
' || fail "clash merged output check failed"

SUB_SB="$(remote "curl -fsS '$BASE_URL/sub/$ALICE_SUB_TOKEN?target=singbox'")"
printf '%s' "$SUB_SB" | python3 -c '
import sys
txt = sys.stdin.read()
assert "[外部] Mock-VLESS" in txt and "[外部] Mock-Snell" in txt, f"singbox missing external nodes:\n{txt}"
' || fail "singbox merged output check failed"

SUB_URI="$(remote "curl -fsS '$BASE_URL/sub/$ALICE_SUB_TOKEN?target=uri'")"
printf '%s' "$SUB_URI" | python3 -c '
import base64, sys
raw = base64.b64decode(sys.stdin.read().strip()).decode()
assert "198.51.100.80:443" in raw, f"uri missing Mock-VLESS:\n{raw}"
assert "198.51.100.81" not in raw, f"uri should filter out Snell:\n{raw}"
' || fail "uri merged output check failed"

# C24: 管理端预览不合并外部节点
ADMIN_PREV="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$ALICE_ID/subscription?preview=1&target=clash'")"
printf '%s' "$ADMIN_PREV" | python3 -c '
import sys
txt = sys.stdin.read()
assert "[外部] Mock-VLESS" not in txt and "外部节点" not in txt, f"C24 admin preview leaked external nodes:\n{txt}"
' || fail "C24 admin preview exclusion check failed"

# C06: 修改前缀后立即基于原始缓存生效，且上游返回 304 后仍保持新前缀
remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies -X PUT -H 'Content-Type: application/json' \
  -d '{\"options\":{\"prefix\":\"[新前缀] \"}}' $BASE_URL/api/portal/ext-sources/$SRC_ID >/dev/null"
remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies -X POST -H 'Content-Type: application/json' \
  -d '{}' $BASE_URL/api/portal/ext-sources/$SRC_ID/refresh >/dev/null"
SUB_304="$(remote "curl -fsS '$BASE_URL/sub/$ALICE_SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_304" | python3 -c '
import sys
txt = sys.stdin.read()
assert "[新前缀] Mock-VLESS" in txt, f"C06 prefix after 304 not applied:\n{txt}"
' || fail "C06 304 prefix check failed"

# C07: 上游返回 200 HTML 维护页时保留旧缓存并记录 last_error（用第二个来源避免触发 5 分钟手动刷新限频）
SRC2_JSON="$(remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies -X POST -H 'Content-Type: application/json' \
  -d '{\"kind\":\"url\",\"name\":\"维护页测试\",\"url\":\"http://${MOCK_IP}:8080/sub2\",\"enabled\":true,\"options\":{\"prefix\":\"[保底] \"}}' \
  $BASE_URL/api/portal/ext-sources")"
SRC2_ID="$(printf '%s' "$SRC2_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
for i in $(seq 1 20); do
  CUR2="$(remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies $BASE_URL/api/portal/ext-sources/$SRC2_ID")"
  if printf '%s' "$CUR2" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("last_status")=="ok" and d.get("node_count")==2 else 1)'; then
    break
  fi
  sleep 0.5
done
remote "docker exec $MOCK_NAME node -e 'fetch(\"http://127.0.0.1:8080/__mode?mode=maint\")'" >/dev/null
MAINT_REF="$(remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies -X POST -H 'Content-Type: application/json' \
  -d '{}' $BASE_URL/api/portal/ext-sources/$SRC2_ID/refresh")"
printf '%s' "$MAINT_REF" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("last_status") == "error" and d.get("last_error"), f"C07 expected error status, got {d}"
assert d.get("node_count") == 2, f"C07 expected old node_count=2 preserved, got {d}"
' || fail "C07 maintenance page cache preservation failed"
SUB_MAINT="$(remote "curl -fsS '$BASE_URL/sub/$ALICE_SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_MAINT" | python3 -c '
import sys
txt = sys.stdin.read()
assert "[保底] Mock-VLESS" in txt, f"C07 old cached nodes lost after maintenance page:\n{txt}"
' || fail "C07 subscription lost cached nodes"
remote "docker exec $MOCK_NAME node -e 'fetch(\"http://127.0.0.1:8080/__mode?mode=ok\")'" >/dev/null

# CS05: 全局关闭 + 单用户 allow 覆写仍可用；inherit 用户被拒绝
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"portal_ext_sources_enabled\":false}' $BASE_URL/api/settings >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"ext_sources_allowed\":\"allow\"}' $BASE_URL/api/users/$ALICE_ID >/dev/null"
ALICE_ALLOW="$(remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies $BASE_URL/api/portal/ext-settings")"
printf '%s' "$ALICE_ALLOW" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["feature_enabled"] is False and d["allowed"] is True, d' || fail "CS05 alice allow override failed"
BOB_DENY_CODE="$(remote "curl -s -o /dev/null -w '%{http_code}' -b $DEVDATA/extsub1/bob.cookies $BASE_URL/api/portal/ext-sources")"
[ "$BOB_DENY_CODE" = "403" ] || fail "CS05 expected 403 for bob inherit when global off, got $BOB_DENY_CODE"
SUB_OVERRIDE="$(remote "curl -fsS '$BASE_URL/sub/$ALICE_SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_OVERRIDE" | python3 -c 'import sys; assert "[新前缀] Mock-VLESS" in sys.stdin.read()' || fail "CS05 allow override missing in subscription"

# SUBORDER: 混排 ZProxy 节点与外部节点 -> 校验 uri/clash/singbox 输出顺序 -> 外部来源刷新后保持 -> 恢复默认
NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"SubOrder-JP\",\"address\":\"198.51.100.55\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"tag\":\"s5-ord\",\"name\":\"ZP-Ord\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":19555,\"settings\":{\"udp\":true},\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
SN_ID="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/sub-nodes'" | python3 -c "
import json, sys
arr = json.load(sys.stdin)
items = arr.get('sub_nodes', arr) if isinstance(arr, dict) else arr
for sn in items:
    if sn.get('inbound_id') == $INB_ID:
        print(sn['id']); break
")"
PLAN_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"suborder-plan\",\"period_kind\":\"none\",\"count_mode\":\"both\",\"multiplier\":1,\"sub_node_ids\":[$SN_ID]}' \
  $BASE_URL/api/plans")"
PLAN_ID="$(printf '%s' "$PLAN_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"plan_id\":$PLAN_ID}' $BASE_URL/api/users/$ALICE_ID/plans >/dev/null"

ORDER_BEFORE="$(remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies $BASE_URL/api/portal/sub-order")"
INTERLEAVED_BODY="$(printf '%s' "$ORDER_BEFORE" | python3 -c '
import json, sys
d = json.load(sys.stdin)
items = d["items"]
zp = [x["key"] for x in items if x["source"] == "zproxy"]
ext_snell = [x["key"] for x in items if x["source"] == "external" and x["type"] == "snell"]
ext_vless = [x["key"] for x in items if x["source"] == "external" and x["type"] == "vless"]
assert zp and ext_snell and ext_vless, f"missing expected items: {items}"
ordered = [ext_snell[0], zp[0], ext_vless[0]] + [x["key"] for x in items if x["key"] not in (ext_snell[0], zp[0], ext_vless[0])]
print(json.dumps({"keys": ordered}))
')" || fail "SUBORDER build interleaved keys failed"

remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies -X PUT -H 'Content-Type: application/json' \
  -d '$INTERLEAVED_BODY' $BASE_URL/api/portal/sub-order >/dev/null"

# 校验 clash / singbox（ext_snell 198.51.100.81 -> zp 198.51.100.55 -> ext_vless 198.51.100.80）与 uri（过滤 snell 后 zp -> ext_vless）
SUB_ORD_CLASH="$(remote "curl -fsS '$BASE_URL/sub/$ALICE_SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_ORD_CLASH" | python3 -c '
import sys
txt = sys.stdin.read()
a, b, c = txt.find("198.51.100.81"), txt.find("198.51.100.55"), txt.find("198.51.100.80")
assert 0 <= a < b < c, f"SUBORDER clash order wrong: a={a} b={b} c={c}\n{txt}"
' || fail "SUBORDER clash order check failed"

SUB_ORD_SB="$(remote "curl -fsS '$BASE_URL/sub/$ALICE_SUB_TOKEN?target=singbox'")"
printf '%s' "$SUB_ORD_SB" | python3 -c '
import sys
txt = sys.stdin.read()
a, b, c = txt.find("198.51.100.81"), txt.find("198.51.100.55"), txt.find("198.51.100.80")
assert 0 <= a < b < c, f"SUBORDER singbox order wrong: a={a} b={b} c={c}\n{txt}"
' || fail "SUBORDER singbox order check failed"

SUB_ORD_URI="$(remote "curl -fsS '$BASE_URL/sub/$ALICE_SUB_TOKEN?target=uri'")"
printf '%s' "$SUB_ORD_URI" | python3 -c '
import base64, sys
raw = base64.b64decode(sys.stdin.read().strip()).decode()
b, c = raw.find("198.51.100.55"), raw.find("198.51.100.80")
assert 0 <= b < c, f"SUBORDER uri order wrong: b={b} c={c}\n{raw}"
' || fail "SUBORDER uri order check failed"

# 外部来源前缀变更重处理后顺序保持不变
remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies -X PUT -H 'Content-Type: application/json' \
  -d '{\"options\":{\"prefix\":\"[稳态] \"}}' $BASE_URL/api/portal/ext-sources/$SRC_ID >/dev/null"
SUB_ORD_KEEP="$(remote "curl -fsS '$BASE_URL/sub/$ALICE_SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_ORD_KEEP" | python3 -c '
import sys
txt = sys.stdin.read()
a, b, c = txt.find("198.51.100.81"), txt.find("198.51.100.55"), txt.find("198.51.100.80")
assert 0 <= a < b < c, f"SUBORDER order not preserved after source update: a={a} b={b} c={c}\n{txt}"
' || fail "SUBORDER preserve after update failed"

# 恢复默认顺序（ZProxy 198.51.100.55 回到外部节点 198.51.100.80/81 之前）
remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies -X DELETE -H 'Content-Type: application/json' \
  -d '{}' $BASE_URL/api/portal/sub-order >/dev/null"
SUB_ORD_DEF="$(remote "curl -fsS '$BASE_URL/sub/$ALICE_SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_ORD_DEF" | python3 -c '
import sys
txt = sys.stdin.read()
b, c = txt.find("198.51.100.55"), txt.find("198.51.100.80")
assert 0 <= b < c, f"SUBORDER default order not restored: b={b} c={c}\n{txt}"
' || fail "SUBORDER reset default failed"

echo "[7/7] Disabling merge switch and verifying external nodes are no longer output..."
remote "curl -fsS -b $DEVDATA/extsub1/alice.cookies -X PUT -H 'Content-Type: application/json' \
  -d '{\"merge_enabled\":false}' $BASE_URL/api/portal/ext-settings >/dev/null"

SUB_OFF="$(remote "curl -fsS '$BASE_URL/sub/$ALICE_SUB_TOKEN?target=clash'")"
printf '%s' "$SUB_OFF" | python3 -c '
import sys
txt = sys.stdin.read()
assert "Mock-VLESS" not in txt and "外部节点" not in txt, f"external nodes should disappear when merge disabled:\n{txt}"
' || fail "disable merge check failed"

echo "PASS: e2e-extsub1 completed successfully!"
