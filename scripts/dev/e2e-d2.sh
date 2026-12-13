#!/usr/bin/env bash
# D2 前后端分离 + 单镜像端到端联调脚本（在测试服务器执行，通过 env.sh 自动加锁排队）。
# 所有容器与网络名均以 zproxy-d2 开头，结束时自动清理。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-d2-pass-2026"
ROOT_PORT=$((18280 + ZPROXY_SLOT * 1000))
SUB_PORT=$((18281 + ZPROXY_SLOT * 1000))
NET_NAME="zproxy-d2-net${SLOT_SUFFIX}"
PW_IMAGE="mcr.microsoft.com/playwright:v1.52.0-noble"

cleanup() {
  remote "docker rm -f zproxy-d2-root${SLOT_SUFFIX} zproxy-d2-sub${SLOT_SUFFIX} zproxy-d2-agent${SLOT_SUFFIX} zproxy-d2-pw${SLOT_SUFFIX} >/dev/null 2>&1 || true"
  remote "docker network rm $NET_NAME >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- zproxy-d2-root${SLOT_SUFFIX} logs ---" >&2
  remote "docker logs --tail 50 zproxy-d2-root${SLOT_SUFFIX} 2>&1 || true" >&2
  echo "--- zproxy-d2-sub${SLOT_SUFFIX} logs ---" >&2
  remote "docker logs --tail 50 zproxy-d2-sub${SLOT_SUFFIX} 2>&1 || true" >&2
  echo "--- zproxy-d2-agent${SLOT_SUFFIX} logs ---" >&2
  remote "docker logs --tail 50 zproxy-d2-agent${SLOT_SUFFIX} 2>&1 || true" >&2
  exit 1
}

wait_healthy() {
  local url="$1"
  for i in $(seq 1 30); do
    if remote "curl -fsS '$url' | grep -q '\"ok\":true'"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "[1/8] Building single image zproxy:dev via scripts/dev/image.sh..."
cleanup
remote "rm -rf $DEVDATA/d2 && mkdir -p $DEVDATA/d2/root $DEVDATA/d2/sub $DEVDATA/d2/agent $DEVDATA/d2/agent-data"
"$(dirname "$0")/image.sh" dev e2e-d2
remote "docker network create $NET_NAME >/dev/null"

echo "[2/8] Testing base_path=/ (read-only rootfs, SPA fallback, immutable assets, JSON 404, login & API)..."
remote "docker run -d --name zproxy-d2-root${SLOT_SUFFIX} --network $NET_NAME \
  --read-only --tmpfs /run/zproxy:size=32m \
  -p 127.0.0.1:${ROOT_PORT}:8080 \
  -v \"\$(pwd)/$DEVDATA/d2/root:/var/lib/zproxy\" \
  -e ZPROXY_BASE_PATH=/ \
  -e ZPROXY_TRUSTED_PROXIES_AUTO=false \
  zproxy:dev >/dev/null"

wait_healthy "http://127.0.0.1:${ROOT_PORT}/healthz" || fail "zproxy-d2-root${SLOT_SUFFIX} not healthy"
setup_admin_from_logs "zproxy-d2-root${SLOT_SUFFIX}" "http://127.0.0.1:${ROOT_PORT}" "$ADMIN_PASS" || fail "setup root admin failed"

# 首页 200 + <base href="/"> + Cache-Control: no-cache + 安全头
ROOT_HDR="$(remote "curl -fsS -D - -o $DEVDATA/d2/root-index.html http://127.0.0.1:${ROOT_PORT}/")"
printf '%s' "$ROOT_HDR" | grep -iq 'Cache-Control:.*no-cache' || fail "index.html missing Cache-Control: no-cache"
printf '%s' "$ROOT_HDR" | grep -iq 'Content-Security-Policy:' || fail "index.html missing CSP header"
remote "grep -Fq '<base href=\"/\">' $DEVDATA/d2/root-index.html" || fail "index.html missing <base href=\"/\">"

# 深层路由 /users/1 回退到 index.html
DEEP_HTML="$(remote "curl -fsS http://127.0.0.1:${ROOT_PORT}/users/1")"
printf '%s' "$DEEP_HTML" | grep -Fq '<base href="/">' || fail "/users/1 did not fallback to index.html"

# /assets/* 缓存头 immutable
JS_ASSET="$(remote "python3 -c '
import re
s = open(\"$DEVDATA/d2/root-index.html\").read()
m = re.search(r\"assets/[^\\\"'\''> ]+\\.js\", s)
print(m.group(0) if m else \"\")
'")"
[ -n "$JS_ASSET" ] || fail "no assets/*.js found in index.html"
ASSET_HDR="$(remote "curl -fsS -D - -o /dev/null http://127.0.0.1:${ROOT_PORT}/$JS_ASSET")"
printf '%s' "$ASSET_HDR" | grep -iq 'Cache-Control:.*max-age=31536000.*immutable' || fail "/$JS_ASSET missing immutable cache header"

# 登录并验证 API 与 /api/xxx-not-exist JSON 404
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/d2/root-cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  http://127.0.0.1:${ROOT_PORT}/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "root login failed: HTTP $LOGIN_CODE"

ME_JSON="$(remote "curl -fsS -b $DEVDATA/d2/root-cookies.txt http://127.0.0.1:${ROOT_PORT}/api/auth/me")"
printf '%s' "$ME_JSON" | grep -q '"username":"admin"' || fail "root /api/auth/me unexpected: $ME_JSON"

NOT_FOUND_OUT="$(remote "curl -sS -w '\n%{http_code}\n%{content_type}' -b $DEVDATA/d2/root-cookies.txt http://127.0.0.1:${ROOT_PORT}/api/xxx-not-exist")"
printf '%s' "$NOT_FOUND_OUT" | python3 -c '
import json, sys
lines = sys.stdin.read().splitlines()
code = lines[-2].strip()
ct = lines[-1].strip()
body = "\n".join(lines[:-2])
assert code == "404", f"expected 404, got {code}"
assert "application/json" in ct, f"expected json content-type, got {ct}"
d = json.loads(body)
assert d.get("error", {}).get("code") == "not_found", f"unexpected body: {body}"
' || fail "/api/xxx-not-exist did not return JSON 404"

echo "[3/8] Testing base_path=/zp/ (and confirming /api/* returns 404)..."
remote "docker run -d --name zproxy-d2-sub${SLOT_SUFFIX} --network $NET_NAME \
  --read-only --tmpfs /run/zproxy:size=32m \
  -p 127.0.0.1:${SUB_PORT}:8080 \
  -v \"\$(pwd)/$DEVDATA/d2/sub:/var/lib/zproxy\" \
  -e ZPROXY_BASE_PATH=/zp/ \
  -e ZPROXY_TRUSTED_PROXIES=172.16.0.0/12,10.0.0.0/8,192.168.0.0/16 \
  zproxy:dev >/dev/null"

wait_healthy "http://127.0.0.1:${SUB_PORT}/zp/healthz" || fail "zproxy-d2-sub${SLOT_SUFFIX} not healthy"
setup_admin_from_logs "zproxy-d2-sub${SLOT_SUFFIX}" "http://127.0.0.1:${SUB_PORT}/zp" "$ADMIN_PASS" || fail "setup sub admin failed"

SUB_HTML="$(remote "curl -fsS http://127.0.0.1:${SUB_PORT}/zp/")"
printf '%s' "$SUB_HTML" | grep -Fq '<base href="/zp/">' || fail "/zp/ missing <base href=\"/zp/\">"

SUB_DEEP="$(remote "curl -fsS http://127.0.0.1:${SUB_PORT}/zp/users/1")"
printf '%s' "$SUB_DEEP" | grep -Fq '<base href="/zp/">' || fail "/zp/users/1 did not fallback to index.html"

SUB_ASSET_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:${SUB_PORT}/zp/$JS_ASSET")"
[ "$SUB_ASSET_CODE" = "200" ] || fail "/zp/$JS_ASSET returned HTTP $SUB_ASSET_CODE"

# 未带 /zp 前缀的 /api/... 必须返回 404
BARE_API_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:${SUB_PORT}/api/auth/me")"
[ "$BARE_API_CODE" = "404" ] || fail "expected 404 for bare /api/auth/me when base_path=/zp/, got HTTP $BARE_API_CODE"

SUB_LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/d2/sub-cookies.txt \
  -H 'Content-Type: application/json' \
  -H 'X-Forwarded-For: 203.0.113.9' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  http://127.0.0.1:${SUB_PORT}/zp/api/auth/login")"
[ "$SUB_LOGIN_CODE" = "200" ] || fail "/zp/api/auth/login failed: HTTP $SUB_LOGIN_CODE"

SUB_404_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/d2/sub-cookies.txt http://127.0.0.1:${SUB_PORT}/zp/api/xxx-not-exist")"
[ "$SUB_404_CODE" = "404" ] || fail "/zp/api/xxx-not-exist expected 404, got HTTP $SUB_404_CODE"

echo "[4/8] Testing X-Forwarded-For (untrusted vs trusted ZPROXY_TRUSTED_PROXIES)..."
# 4a. zproxy-d2-root${SLOT_SUFFIX} 未配置 ZPROXY_TRUSTED_PROXIES，通过 docker bridge 发送伪造 XFF，审计日志不得出现 203.0.113.9
remote "curl -sS -o /dev/null -b $DEVDATA/d2/root-cookies.txt \
  -H 'Content-Type: application/json' \
  -H 'X-Forwarded-For: 203.0.113.9' \
  -d '{\"username\":\"admin\",\"password\":\"wrong-pass\"}' \
  http://127.0.0.1:${ROOT_PORT}/api/auth/login"
ROOT_AUDIT="$(remote "curl -fsS -b $DEVDATA/d2/root-cookies.txt 'http://127.0.0.1:${ROOT_PORT}/api/audit-logs?limit=10'")"
printf '%s' "$ROOT_AUDIT" | python3 -c '
import json, sys
logs = json.load(sys.stdin)["logs"]
failed = [l["ip"] for l in logs if l["action"] == "auth.login_failed"]
assert failed and failed[0] != "203.0.113.9", f"untrusted proxy should NOT accept spoofed XFF, got {failed}"
print("  untrusted XFF recorded IP:", failed[0])
' || fail "untrusted proxy accepted spoofed XFF"

# 4b. zproxy-d2-sub${SLOT_SUFFIX} 配置了 ZPROXY_TRUSTED_PROXIES，登录时带 X-Forwarded-For: 203.0.113.9，审计日志必须记录 203.0.113.9
SUB_AUDIT="$(remote "curl -fsS -b $DEVDATA/d2/sub-cookies.txt 'http://127.0.0.1:${SUB_PORT}/zp/api/audit-logs?limit=10'")"
printf '%s' "$SUB_AUDIT" | python3 -c '
import json, sys
logs = json.load(sys.stdin)["logs"]
logins = [l["ip"] for l in logs if l["action"] == "auth.login"]
assert logins and logins[0] == "203.0.113.9", f"expected trusted XFF IP 203.0.113.9, got {logins}"
print("  trusted XFF recorded IP:", logins[0])
' || fail "trusted proxy did not record XFF IP 203.0.113.9"

# 4c. 将 root 实例热更新开启 trusted_proxies_auto=true（不手填 trusted_proxies），经 docker 网关发来的 XFF 立即被采信为 203.0.113.9
remote "curl -fsS -X PUT -b $DEVDATA/d2/root-cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"trusted_proxies_auto\":true}' \
  http://127.0.0.1:${ROOT_PORT}/api/settings >/dev/null"
remote "curl -sS -o /dev/null -b $DEVDATA/d2/root-cookies.txt \
  -H 'Content-Type: application/json' \
  -H 'X-Forwarded-For: 203.0.113.9' \
  -d '{\"username\":\"admin\",\"password\":\"wrong-pass-auto\"}' \
  http://127.0.0.1:${ROOT_PORT}/api/auth/login"
ROOT_AUDIT_AUTO="$(remote "curl -fsS -b $DEVDATA/d2/root-cookies.txt 'http://127.0.0.1:${ROOT_PORT}/api/audit-logs?limit=10'")"
printf '%s' "$ROOT_AUDIT_AUTO" | python3 -c '
import json, sys
logs = json.load(sys.stdin)["logs"]
failed = [l["ip"] for l in logs if l["action"] == "auth.login_failed"]
assert failed and failed[0] == "203.0.113.9", f"auto trusted_proxies should accept Docker gateway XFF 203.0.113.9, got {failed}"
print("  auto-detected docker XFF recorded IP:", failed[0])
' || fail "auto trusted_proxies did not accept Docker gateway XFF"

echo "[5/8] Testing dev agent connecting through nginx WebSocket and applying config..."
"$(dirname "$0")/build.sh" e2e-d2 >/dev/null
CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/d2/root-cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"d2-node\",\"address\":\"127.0.0.1\"}' http://127.0.0.1:${ROOT_PORT}/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/d2/agent/config.yaml <<EOF
master_url: http://zproxy-d2-root${SLOT_SUFFIX}:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: debug
EOF"

remote "docker run -d --name zproxy-d2-agent${SLOT_SUFFIX} --network $NET_NAME \
  -v \"\$(pwd)/$ZPROXY_BIN_DIR/zproxy-agent-linux-amd64:/usr/local/bin/zproxy-agent:ro\" \
  -v \"\$(pwd)/$DEVDATA/d2/agent/config.yaml:/etc/zproxy-agent/config.yaml:ro\" \
  -v \"\$(pwd)/$DEVDATA/d2/agent-data:/var/lib/zproxy-agent\" \
  debian:bookworm-slim /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

remote "curl -fsS -b $DEVDATA/d2/root-cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"d2-socks\",\"protocol\":\"socks5\",\"listen\":\"::\",\"port\":18120,\"settings\":{\"udp\":true},\"all_users\":true,\"enabled\":true}' \
  http://127.0.0.1:${ROOT_PORT}/api/nodes/$NODE_ID/inbounds >/dev/null"

AGENT_OK=0
for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/d2/root-cookies.txt http://127.0.0.1:${ROOT_PORT}/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("online") and d.get("revision",0)>0 and d.get("applied_rev")==d.get("revision") else 1)'; then
    AGENT_OK=1
    break
  fi
  sleep 1
done
[ "$AGENT_OK" = "1" ] || fail "agent did not come online and apply config via nginx WS"
echo "  agent online and config applied via nginx WS"

echo "[6/8] Testing 100 MiB upload through nginx to master (must not return 413)..."
remote "dd if=/dev/zero of=$DEVDATA/d2/100m.bin bs=1M count=100 status=none"
UP_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' --max-time 60 -X POST \
  -H 'X-ZProxy-Request: 1' \
  -b $DEVDATA/d2/root-cookies.txt \
  -F 'password=$ADMIN_PASS' \
  -F 'file=@$DEVDATA/d2/100m.bin' \
  http://127.0.0.1:${ROOT_PORT}/api/backups/restore")"
remote "rm -f $DEVDATA/d2/100m.bin"
[ "$UP_CODE" = "400" ] || fail "expected 400 (reached master & rejected invalid backup, not 413), got HTTP $UP_CODE"
echo "  100 MiB upload reached master through nginx (HTTP 400, no 413)"

echo "[7/8] Testing headless Chromium under CSP (both / and /zp/users/1)..."
remote "docker run --rm --name zproxy-d2-pw${SLOT_SUFFIX} --network $NET_NAME $PW_IMAGE bash -lc '
npm --prefix /tmp/pw install --no-save playwright-core@1.52.0 >/dev/null 2>&1
NODE_PATH=/tmp/pw/node_modules node - <<\"JS\"
const { chromium } = require(\"playwright-core\");
(async () => {
  const browser = await chromium.launch({ headless: true });
  for (const tc of [
    { url: \"http://zproxy-d2-root${SLOT_SUFFIX}:8080/\", wantBase: \"/\" },
    { url: \"http://zproxy-d2-sub${SLOT_SUFFIX}:8080/zp/users/1\", wantBase: \"/zp/\" },
  ]) {
    const context = await browser.newContext();
    const page = await context.newPage();
    const errors = [];
    page.on(\"console\", (msg) => {
      if (msg.type() === \"error\") errors.push(\"console.error: \" + msg.text());
    });
    page.on(\"pageerror\", (err) => errors.push(\"pageerror: \" + err.message));
    const resp = await page.goto(tc.url, { waitUntil: \"networkidle\", timeout: 30000 });
    if (!resp || resp.status() !== 200) {
      throw new Error(tc.url + \" status=\" + (resp && resp.status()));
    }
    const baseHref = await page.evaluate(() => document.querySelector(\"base\")?.getAttribute(\"href\"));
    if (baseHref !== tc.wantBase) {
      throw new Error(tc.url + \" baseHref=\" + baseHref + \" want=\" + tc.wantBase);
    }
    const rootLen = await page.evaluate(() => (document.getElementById(\"root\")?.innerHTML || \"\").length);
    if (rootLen === 0) {
      throw new Error(tc.url + \" #root is empty\");
    }
    // 忽略未登录时 /api/auth/me 返回 401 产生的浏览器默认资源 401 提示，但绝不允许 CSP 或脚本错误
    const fatal = errors.filter((e) => !e.includes(\"401 (Unauthorized)\"));
    if (fatal.length > 0) {
      throw new Error(tc.url + \" console/CSP errors: \" + fatal.join(\" | \"));
    }
    console.log(\"  browser ok:\", tc.url, \"base=\" + baseHref, \"rootLen=\" + rootLen);
    await context.close();
  }
  await browser.close();
})().catch((err) => { console.error(err); process.exit(1); });
JS
'" || fail "headless browser CSP check failed"

echo "[7.5/8] Verifying M34/X03/X08 nginx & master access logs never leak query secrets, token variants, or Referer userinfo..."
remote "curl -sS -o /dev/null -H 'Referer: https://panel.example.com/sub/m34-ref-secret-01?token=m34-ref-tok-02' \
  'http://127.0.0.1:${ROOT_PORT}/sub/m34-sub-secret-03?token=m34-tok-04&key=m34-key-05&format=m34-nonsec-06'"
remote "curl -sS -o /dev/null -H 'Referer: https://panel.example.com/s/m34-ref-secret-07?key=m34-ref-key-08' \
  'http://127.0.0.1:${ROOT_PORT}/healthz?token=m34-tok-09&key=m34-key-10&secret=m34-sec-11'"
remote "curl -sS -o /dev/null -H 'Referer: https://panel.example.com/zp/sub/m34-subref-12?token=m34-subtok-13' \
  'http://127.0.0.1:${SUB_PORT}/zp/sub/m34-subpath-14?token=m34-subtok-15&key=m34-subkey-16'"
# X03/X08 变体：贪婪嵌套 /sub/<tok>/sub/x、重复斜杠、URL 编码 %2F、大写 /SUB/、Referer userinfo@
remote "curl -sS --path-as-is -o /dev/null -H 'Referer: https://x08-user:x08-ref-secret-17@panel.example.com/sub/x08-ref-path-18' \
  'http://127.0.0.1:${ROOT_PORT}/sub/x03-greedy-secret-19/sub/extra'"
remote "curl -sS --path-as-is -o /dev/null \
  'http://127.0.0.1:${ROOT_PORT}/sub///x03-slashes-secret-20/s/1'"
remote "curl -sS --path-as-is -o /dev/null \
  'http://127.0.0.1:${ROOT_PORT}/sub/x03-pct-secret-21%2Fsub%2Ftail'"
remote "curl -sS --path-as-is -o /dev/null \
  'http://127.0.0.1:${ROOT_PORT}/SUB/x03-upper-secret-22'"
remote "curl -sS --path-as-is -o /dev/null \
  'http://127.0.0.1:${SUB_PORT}/zp/sub/x03-zp-greedy-23/sub/tail'"
# X03 正常路径不得被误脱敏（/assets/sub/、/docs/sub/、/s/api/nodes）
remote "curl -sS -o /dev/null 'http://127.0.0.1:${ROOT_PORT}/assets/sub/x03-normal-asset.js'"
remote "curl -sS -o /dev/null 'http://127.0.0.1:${ROOT_PORT}/docs/sub/x03-normal-guide'"
remote "curl -sS -o /dev/null 'http://127.0.0.1:${ROOT_PORT}/s/api/x03-normal-nodes'"
sleep 1
D2_LOGS="$(remote "docker logs zproxy-d2-root${SLOT_SUFFIX} 2>&1; docker logs zproxy-d2-sub${SLOT_SUFFIX} 2>&1")"
for marker in \
  m34-ref-secret-01 m34-ref-tok-02 m34-sub-secret-03 m34-tok-04 m34-key-05 \
  m34-ref-secret-07 m34-ref-key-08 m34-tok-09 m34-key-10 m34-sec-11 \
  m34-subref-12 m34-subtok-13 m34-subpath-14 m34-subtok-15 m34-subkey-16 \
  x08-ref-secret-17 x08-ref-path-18 x03-greedy-secret-19 x03-slashes-secret-20 \
  x03-pct-secret-21 x03-upper-secret-22 x03-zp-greedy-23; do
  if printf '%s' "$D2_LOGS" | grep -q "$marker"; then
    fail "M34/X03/X08 log leak detected in container logs: found secret marker $marker"
  fi
done
# Nginx 访问日志（非 JSON 行）连普通查询参数也不得记录
if printf '%s' "$D2_LOGS" | grep -v '^{' | grep -q "m34-nonsec-06"; then
  fail "M34 nginx access log leaked raw query string (m34-nonsec-06)"
fi
# 正常路径必须完整保留在 Nginx 访问日志中，不得被误脱敏为 ***
NGINX_ONLY_LOGS="$(printf '%s' "$D2_LOGS" | grep -v '^{')"
for normal_path in \
  "/assets/sub/x03-normal-asset.js" \
  "/docs/sub/x03-normal-guide" \
  "/s/api/x03-normal-nodes"; do
  if ! printf '%s' "$NGINX_ONLY_LOGS" | grep -Fq "$normal_path"; then
    fail "X03 normal path was mis-redacted or missing in nginx access log: $normal_path"
  fi
done
echo "  M34/X03/X08 nginx/master container logs clean (0 secret markers leaked, normal paths preserved)"

echo "[8/8] Testing process supervision (kill master -> container exits non-zero) and graceful docker stop (<10s)..."
# 8a. 杀掉主控进程，容器应在几秒内以非 0 退出
remote "docker exec zproxy-d2-root${SLOT_SUFFIX} pkill -9 zproxy-master"
EXIT_CODE="$(remote "timeout 10 docker wait zproxy-d2-root${SLOT_SUFFIX}")" || fail "zproxy-d2-root${SLOT_SUFFIX} did not exit within 10s after killing master"
[ "$EXIT_CODE" != "0" ] || fail "expected non-zero exit code after killing master, got 0"
echo "  kill master -> container exited with code $EXIT_CODE"

# 8b. docker stop 应在 10 秒内优雅退出（退出码 0）
STOP_SEC="$(remote "python3 -c '
import subprocess, time
t0 = time.monotonic()
subprocess.run([\"docker\", \"stop\", \"-t\", \"10\", \"zproxy-d2-sub${SLOT_SUFFIX}\"], check=True, stdout=subprocess.DEVNULL)
dt = time.monotonic() - t0
print(f\"{dt:.2f}\")
'")"
SUB_EXIT="$(remote "docker inspect zproxy-d2-sub${SLOT_SUFFIX} --format '{{.State.ExitCode}}'")"
echo "  docker stop finished in ${STOP_SEC}s (exit=$SUB_EXIT)"
python3 -c "assert float('$STOP_SEC') < 10.0 and int('$SUB_EXIT') == 0" || fail "docker stop took ${STOP_SEC}s or exit=$SUB_EXIT"

echo "PASS"
