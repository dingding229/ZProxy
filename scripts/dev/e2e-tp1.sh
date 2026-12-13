#!/usr/bin/env bash
# TP1 可信代理（SEC-01）真实容器部署拓扑端到端回归脚本（多槽位 ZPROXY_SLOT_AWARE=1，不得使用 --network host）。
# 覆盖 4 种部署拓扑 + /healthz 状态页回环校验 + 迁移 00047 两种旧库升级验证：
#   1. 主控直接暴露（客户端容器经三层路由直连主控）：伪造 X-Forwarded-For / CF-Connecting-IP 无效，登录限流按真实源 IP 计数。
#   2. 官方单镜像（内置 Nginx）：ClientIP 为真实客户端容器 IP，伪造 XFF 前缀无效；状态页模式下外部伪造 XFF: 127.0.0.1 请求 /healthz 返回 404，容器本机 127.0.0.1 返回 200。
#   3. 外置反代容器（Nginx，跨 Docker 网桥）→ 主控：自动信任 Docker 网桥生效；非网桥私网（模拟 VPC 其他主机）发来的 XFF 不被信任。
#   4. Cloudflare 开关：默认关闭时 CF-Connecting-IP / XFF 均不采信；开启时仅 Cloudflare 段可信、非 Cloudflare 公网 IP 不采信；热关闭立即生效。
#      （注：容器网络内无法直接伪造 TCP 源 IP 为 Cloudflare 段，此处由外置 Nginx 透传模拟 Cloudflare→Nginx→主控链路，直连判定由 Go 单测/集成测试覆盖。）
#   5. 升级迁移 00047：对「无 trusted_proxies_auto 行」与「显式 trusted_proxies_auto=false」两种旧库用真实主控启动升级并验证结果。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-tp1-pass-2026"
IMAGE_TAG="dev-tp1-s${ZPROXY_SLOT}"
IMAGE_NAME="${TP1_IMAGE:-zproxy:${IMAGE_TAG}}"

S=$((10 + ZPROXY_SLOT * 10))
NET_MASTER="zproxy-tp1-mnet-s${ZPROXY_SLOT}"
NET_EDGE="zproxy-tp1-enet-s${ZPROXY_SLOT}"
NET_VPC="zproxy-tp1-vnet-s${ZPROXY_SLOT}"

SUB_MASTER="10.211.${S}.0/24"
SUB_EDGE="10.212.${S}.0/24"
SUB_VPC="10.213.${S}.0/24"

IP_MASTER="10.211.${S}.2"
IP_NGINX_M="10.211.${S}.3"
IP_ROUTER_M="10.211.${S}.4"
IP_SINGLE="10.211.${S}.5"

IP_NGINX_E="10.212.${S}.3"
IP_CLIENT_EDGE="10.212.${S}.10"

IP_ROUTER_V="10.213.${S}.4"
IP_CLIENT_VPC="10.213.${S}.10"

C_MASTER="zproxy-tp1-master-s${ZPROXY_SLOT}"
C_SINGLE="zproxy-tp1-single-s${ZPROXY_SLOT}"
C_NGINX="zproxy-tp1-nginx-s${ZPROXY_SLOT}"
C_ROUTER="zproxy-tp1-router-s${ZPROXY_SLOT}"
C_CLI_VPC="zproxy-tp1-clivpc-s${ZPROXY_SLOT}"
C_CLI_EDGE="zproxy-tp1-cliedge-s${ZPROXY_SLOT}"
C_UPG="zproxy-tp1-upg-s${ZPROXY_SLOT}"

TP1_DATA="$DEVDATA/tp1"

cleanup() {
  remote "docker rm -f $C_UPG $C_CLI_EDGE $C_CLI_VPC $C_NGINX $C_ROUTER $C_SINGLE $C_MASTER >/dev/null 2>&1 || true"
  remote "docker network rm $NET_VPC $NET_EDGE $NET_MASTER >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ($C_MASTER) ---" >&2
  remote "docker logs --tail 40 $C_MASTER 2>&1 || true" >&2
  echo "--- single logs ($C_SINGLE) ---" >&2
  remote "docker logs --tail 40 $C_SINGLE 2>&1 || true" >&2
  echo "--- nginx logs ($C_NGINX) ---" >&2
  remote "docker logs --tail 30 $C_NGINX 2>&1 || true" >&2
  exit 1
}

# 在指定客户端容器内执行 Python HTTP 请求：返回 "HTTP_CODE\nBODY"（支持自定义 Header 与自动登录取 session/audit IP）
cli_probe_login_ip() {
  local container="$1"
  local base_url="$2"
  local admin_prefix="$3"
  local extra_headers_json="$4"
  remote "docker exec -i $container python3 - '$base_url' '$admin_prefix' '$ADMIN_PASS' '$extra_headers_json'" <<'PY'
import http.cookiejar, json, sys, urllib.error, urllib.request

base_url, prefix, pwd, hdr_json = sys.argv[1:5]
extra = json.loads(hdr_json) if hdr_json else {}
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

def do_req(method, path, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base_url + prefix + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    req.add_header("X-ZProxy-Request", "1")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")

code, body = do_req("POST", "/api/auth/login", {"username": "admin", "password": pwd}, extra)
if code != 200:
    print(f"ERROR login {code}: {body}", file=sys.stderr)
    sys.exit(1)

code, sbody = do_req("GET", "/api/auth/sessions", None, extra)
if code != 200:
    print(f"ERROR sessions {code}: {sbody}", file=sys.stderr)
    sys.exit(1)
sess_ip = ""
for s in json.loads(sbody).get("sessions", []):
    if s.get("current"):
        sess_ip = s.get("ip", "")
        break

code, abody = do_req("GET", "/api/audit-logs?limit=20", None, extra)
if code != 200:
    print(f"ERROR audit {code}: {abody}", file=sys.stderr)
    sys.exit(1)
audit_ip = ""
for item in (json.loads(abody).get("logs") or []):
    if item.get("action") == "auth.login":
        audit_ip = item.get("ip", "")
        break

print(json.dumps({"session_ip": sess_ip, "audit_ip": audit_ip}))
PY
}

assert_login_ip() {
  local label="$1"
  local container="$2"
  local base_url="$3"
  local prefix="$4"
  local headers_json="$5"
  local want_ip="$6"
  local out
  out="$(cli_probe_login_ip "$container" "$base_url" "$prefix" "$headers_json")" || fail "$label: probe login failed"
  local got_sess got_audit
  got_sess="$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["session_ip"])')"
  got_audit="$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["audit_ip"])')"
  [ "$got_sess" = "$want_ip" ] || fail "$label: session_ip=$got_sess, want $want_ip (raw=$out)"
  [ "$got_audit" = "$want_ip" ] || fail "$label: audit_ip=$got_audit, want $want_ip (raw=$out)"
  echo "  OK [$label]: session_ip=$got_sess, audit_ip=$got_audit"
}

echo "[1/7] Preparing single-image ($IMAGE_NAME) and 3-network topology (slot=${ZPROXY_SLOT})..."
cleanup
"$(dirname "$0")/down.sh" >/dev/null 2>&1 || true
remote "rm -rf $TP1_DATA && mkdir -p $TP1_DATA/master $TP1_DATA/single $TP1_DATA/nginx $TP1_DATA/upg_no_auto $TP1_DATA/upg_auto_false"

if [ -z "${TP1_IMAGE:-}" ]; then
  "$(dirname "$0")/image.sh" "$IMAGE_TAG" "e2e-tp1" >/dev/null
fi

# 写外置 Nginx 配置：8080 正常追加 XFF；8082 透传上游 XFF/CF-Connecting-IP（用于模拟 Cloudflare 边缘→外置反代→主控）
remote "cat > $TP1_DATA/nginx/default.conf" <<EOF
server {
    listen 8080;
    location / {
        proxy_pass http://${IP_MASTER}:8080;
        proxy_http_version 1.1;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
server {
    listen 8082;
    location / {
        proxy_pass http://${IP_MASTER}:8080;
        proxy_http_version 1.1;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Forwarded-For \$http_x_forwarded_for;
        proxy_set_header CF-Connecting-IP \$http_cf_connecting_ip;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF

# 创建 3 个隔离的 zproxy-tp1 网络
remote "docker network create --subnet=$SUB_MASTER $NET_MASTER >/dev/null"
remote "docker network create --subnet=$SUB_EDGE $NET_EDGE >/dev/null"
remote "docker network create --subnet=$SUB_VPC $NET_VPC >/dev/null"

# 启动三层路由器（无 NAT，纯转发 NET_VPC <-> NET_MASTER；--sysctl 仅作用于该容器自身网络命名空间）
remote "docker run -d --name $C_ROUTER --network $NET_MASTER --ip $IP_ROUTER_M --sysctl net.ipv4.ip_forward=1 \
  alpine:3.21 sh -c 'sleep 3600' >/dev/null"
remote "docker network connect --ip $IP_ROUTER_V $NET_VPC $C_ROUTER"

# 启动裸主控容器（监听 0.0.0.0:8080，不使用内置 Nginx）
remote "docker run -d --name $C_MASTER --network $NET_MASTER --ip $IP_MASTER --cap-add NET_ADMIN \
  -e ZPROXY_LISTEN='0.0.0.0:8080' \
  -e ZPROXY_DATA_DIR='/var/lib/zproxy' \
  -e ZPROXY_WEB_DIR='/usr/share/zproxy/web' \
  -v \$(pwd)/$TP1_DATA/master:/var/lib/zproxy \
  --entrypoint /bin/sh \
  $IMAGE_NAME -c 'ip route add $SUB_VPC via $IP_ROUTER_M && exec /usr/local/bin/zproxy-master' >/dev/null"

# 启动官方单镜像容器（内置 Nginx :8080 -> master 127.0.0.1:8081）
remote "docker run -d --name $C_SINGLE --network $NET_MASTER --ip $IP_SINGLE --cap-add NET_ADMIN \
  -v \$(pwd)/$TP1_DATA/single:/var/lib/zproxy \
  $IMAGE_NAME >/dev/null"
remote "docker exec $C_SINGLE ip route add $SUB_VPC via $IP_ROUTER_M"

# 启动外置反代 Nginx（双网卡：NET_MASTER + NET_EDGE）
remote "docker run -d --name $C_NGINX --network $NET_MASTER --ip $IP_NGINX_M \
  -v \$(pwd)/$TP1_DATA/nginx/default.conf:/etc/nginx/conf.d/default.conf:ro \
  nginx:1.27.5-alpine >/dev/null"
remote "docker network connect --ip $IP_NGINX_E $NET_EDGE $C_NGINX"

# 启动两个客户端容器：client-vpc（模拟非网桥私网/直连外部客户端）与 client-edge（经外置 Nginx 访问）
remote "docker run -d --name $C_CLI_VPC --network $NET_VPC --ip $IP_CLIENT_VPC --cap-add NET_ADMIN \
  python:3.12-alpine sh -c 'ip route add $SUB_MASTER via $IP_ROUTER_V && sleep 3600' >/dev/null"
remote "docker run -d --name $C_CLI_EDGE --network $NET_EDGE --ip $IP_CLIENT_EDGE \
  python:3.12-alpine sh -c 'sleep 3600' >/dev/null"

# 等待主控与单镜像就绪
for i in $(seq 1 30); do
  if remote "docker exec $C_CLI_VPC python3 -c \"import urllib.request; urllib.request.urlopen('http://$IP_MASTER:8080/healthz', timeout=2); urllib.request.urlopen('http://$IP_SINGLE:8080/healthz', timeout=2)\" >/dev/null 2>&1"; then
    break
  fi
  if [ "$i" -eq 30 ]; then
    remote "docker exec $C_CLI_VPC python3 -c \"import urllib.request; print(urllib.request.urlopen('http://$IP_MASTER:8080/healthz', timeout=2).read())\" 2>&1 || true" >&2
    remote "docker exec $C_CLI_VPC python3 -c \"import urllib.request; print(urllib.request.urlopen('http://$IP_SINGLE:8080/healthz', timeout=2).read())\" 2>&1 || true" >&2
    fail "master or single-image did not become healthy"
  fi
  sleep 1
done
setup_admin_from_logs_via_exec "$C_MASTER" "$C_CLI_VPC" "http://$IP_MASTER:8080" "$ADMIN_PASS" || fail "setup master admin failed"
setup_admin_from_logs_via_exec "$C_SINGLE" "$C_CLI_VPC" "http://$IP_SINGLE:8080" "$ADMIN_PASS" || fail "setup single admin failed"

echo "[2/7] Topology 1: Direct master exposure (forged XFF/CF-Connecting-IP ignored)..."
assert_login_ip "direct-forged-xff" "$C_CLI_VPC" "http://$IP_MASTER:8080" "" \
  '{"X-Forwarded-For":"1.2.3.4","CF-Connecting-IP":"5.6.7.8"}' "$IP_CLIENT_VPC"

echo "[3/7] Topology 2: Official single-image (built-in Nginx) + /healthz under status page..."
assert_login_ip "single-image-forged-xff-prefix" "$C_CLI_VPC" "http://$IP_SINGLE:8080" "" \
  '{"X-Forwarded-For":"8.8.8.8"}' "$IP_CLIENT_VPC"

# 开启单镜像状态页并校验 /healthz：外部伪造 XFF: 127.0.0.1 必须 404；容器内 127.0.0.1(:8080 与 :8081) 必须 200
remote "docker exec -i $C_CLI_VPC python3 - 'http://$IP_SINGLE:8080' '$ADMIN_PASS'" <<'PY' || fail "enable status page on single-image failed"
import http.cookiejar, json, sys, urllib.request
base, pwd = sys.argv[1:3]
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def req(m, p, b):
    r = urllib.request.Request(base + p, data=json.dumps(b).encode(), method=m)
    r.add_header("Content-Type", "application/json")
    r.add_header("X-ZProxy-Request", "1")
    with op.open(r, timeout=10) as resp:
        assert resp.status == 200, resp.status
req("POST", "/api/auth/login", {"username": "admin", "password": pwd})
req("PUT", "/api/settings", {
    "admin_path": "/adm-tp1s",
    "portal_path": "/usr-tp1s",
    "status_page_enabled": True,
})
PY

SINGLE_EXT_H="$(remote "docker exec $C_CLI_VPC python3 -c \"import urllib.request,urllib.error
req=urllib.request.Request('http://$IP_SINGLE:8080/healthz', headers={'X-Forwarded-For':'127.0.0.1'})
try:
  r=urllib.request.urlopen(req, timeout=5); print(r.status)
except urllib.error.HTTPError as e:
  print(e.code)
\"")"
[ "$SINGLE_EXT_H" = "404" ] || fail "single-image external /healthz with forged XFF 127.0.0.1: got $SINGLE_EXT_H, want 404"

SINGLE_LOC_8080="$(remote "docker exec $C_SINGLE wget -qO- -S http://127.0.0.1:8080/healthz 2>&1 || true")"
printf '%s' "$SINGLE_LOC_8080" | grep -q '200 OK' || fail "single-image local 127.0.0.1:8080/healthz expected 200 OK, got: $SINGLE_LOC_8080"
SINGLE_LOC_8081="$(remote "docker exec $C_SINGLE wget -qO- -S http://127.0.0.1:8081/healthz 2>&1 || true")"
printf '%s' "$SINGLE_LOC_8081" | grep -q '200 OK' || fail "single-image local 127.0.0.1:8081/healthz expected 200 OK, got: $SINGLE_LOC_8081"
echo "  OK [single-image /healthz]: external forged XFF=404, local 127.0.0.1:8080=200, local 127.0.0.1:8081=200"

echo "[4/7] Topology 3: External Nginx (Docker bridge auto-trust) vs non-bridge private VPC peer..."
assert_login_ip "external-nginx-auto-bridge" "$C_CLI_EDGE" "http://$IP_NGINX_E:8080" "" \
  '{"X-Forwarded-For":"9.9.9.9"}' "$IP_CLIENT_EDGE"
assert_login_ip "non-bridge-vpc-private-untrusted" "$C_CLI_VPC" "http://$IP_MASTER:8080" "" \
  '{"X-Forwarded-For":"9.9.9.9"}' "$IP_CLIENT_VPC"

echo "[5/7] Topology 4: Cloudflare switch (OFF rejects CF XFF/CF-Connecting-IP; ON trusts only CF CIDRs)..."
# 5a. 默认关闭：CF 边缘 IP 104.16.132.229 不被信任，ClientIP 停在 104.16.132.229
assert_login_ip "cloudflare-off-default" "$C_CLI_EDGE" "http://$IP_NGINX_E:8082" "" \
  '{"X-Forwarded-For":"203.0.113.77, 104.16.132.229","CF-Connecting-IP":"203.0.113.77"}' "104.16.132.229"

# 5b. 开启 trusted_proxies_cloudflare=true
remote "docker exec -i $C_CLI_EDGE python3 - 'http://$IP_NGINX_E:8080' '$ADMIN_PASS' 'true'" <<'PY' || fail "enable cloudflare switch failed"
import http.cookiejar, json, sys, urllib.request
base, pwd, val = sys.argv[1:4]
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def req(m, p, b=None):
    data = json.dumps(b).encode() if b is not None else None
    r = urllib.request.Request(base + p, data=data, method=m)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    r.add_header("X-ZProxy-Request", "1")
    with op.open(r, timeout=10) as resp:
        return resp.status, json.loads(resp.read().decode())
c, _ = req("POST", "/api/auth/login", {"username": "admin", "password": pwd})
assert c == 200
c, st = req("GET", "/api/settings")
assert c == 200 and st["trusted_proxies_auto"] is True and st["trusted_proxies_cloudflare"] is False, st
c, _ = req("PUT", "/api/settings", {"trusted_proxies_cloudflare": val == "true"})
assert c == 200
PY

# Cloudflare IP 104.16.132.229 被信任 → 取到 203.0.113.77
assert_login_ip "cloudflare-on-cf-cidr-trusted" "$C_CLI_EDGE" "http://$IP_NGINX_E:8082" "" \
  '{"X-Forwarded-For":"203.0.113.77, 104.16.132.229"}' "203.0.113.77"
# 非 Cloudflare 公网 IP 198.51.100.99 不被信任 → 停在 198.51.100.99
assert_login_ip "cloudflare-on-non-cf-rejected" "$C_CLI_EDGE" "http://$IP_NGINX_E:8082" "" \
  '{"X-Forwarded-For":"203.0.113.77, 198.51.100.99"}' "198.51.100.99"

# 5c. 热关闭 trusted_proxies_cloudflare=false → 再次停在 104.16.132.229
remote "docker exec -i $C_CLI_EDGE python3 - 'http://$IP_NGINX_E:8080' '$ADMIN_PASS'" <<'PY' || fail "disable cloudflare switch failed"
import http.cookiejar, json, sys, urllib.request
base, pwd = sys.argv[1:3]
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def req(m, p, b):
    r = urllib.request.Request(base + p, data=json.dumps(b).encode(), method=m)
    r.add_header("Content-Type", "application/json")
    r.add_header("X-ZProxy-Request", "1")
    with op.open(r, timeout=10) as resp:
        assert resp.status == 200
req("POST", "/api/auth/login", {"username": "admin", "password": pwd})
req("PUT", "/api/settings", {"trusted_proxies_cloudflare": False})
PY

assert_login_ip "cloudflare-hot-disabled" "$C_CLI_EDGE" "http://$IP_NGINX_E:8082" "" \
  '{"X-Forwarded-For":"203.0.113.77, 104.16.132.229","CF-Connecting-IP":"203.0.113.77"}' "104.16.132.229"

echo "[6/7] Direct master: status-page /healthz check & login rate limit under rotating forged XFF..."
remote "docker exec -i $C_CLI_EDGE python3 - 'http://$IP_NGINX_E:8080' '$ADMIN_PASS'" <<'PY' || fail "enable status page on master failed"
import http.cookiejar, json, sys, urllib.request
base, pwd = sys.argv[1:3]
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def req(m, p, b):
    r = urllib.request.Request(base + p, data=json.dumps(b).encode(), method=m)
    r.add_header("Content-Type", "application/json")
    r.add_header("X-ZProxy-Request", "1")
    with op.open(r, timeout=10) as resp:
        assert resp.status == 200
req("POST", "/api/auth/login", {"username": "admin", "password": pwd})
req("PUT", "/api/settings", {
    "admin_path": "/adm-tp1m",
    "portal_path": "/usr-tp1m",
    "status_page_enabled": True,
})
PY

MASTER_EXT_H="$(remote "docker exec $C_CLI_VPC python3 -c \"import urllib.request,urllib.error
req=urllib.request.Request('http://$IP_MASTER:8080/healthz', headers={'X-Forwarded-For':'127.0.0.1'})
try:
  r=urllib.request.urlopen(req, timeout=5); print(r.status)
except urllib.error.HTTPError as e:
  print(e.code)
\"")"
[ "$MASTER_EXT_H" = "404" ] || fail "direct master external /healthz with forged XFF 127.0.0.1: got $MASTER_EXT_H, want 404"

MASTER_LOC_H="$(remote "docker exec $C_MASTER wget -qO- -S http://127.0.0.1:8080/healthz 2>&1 || true")"
printf '%s' "$MASTER_LOC_H" | grep -q '200 OK' || fail "direct master local 127.0.0.1:8080/healthz expected 200 OK, got: $MASTER_LOC_H"
echo "  OK [direct master /healthz]: external forged XFF=404, local 127.0.0.1=200"

# 登录限流：client-vpc 直连主控，每次更换不同伪造 X-Forwarded-For，超过管理员 IP 限流阈值（5 次/分钟）后第 6 次应返回 429
RL_CODE="$(remote "docker exec -i $C_CLI_VPC python3 - 'http://$IP_MASTER:8080/adm-tp1m/api/auth/login'" <<'PY'
import json, sys, urllib.error, urllib.request
url = sys.argv[1]
def attempt(i):
    data = json.dumps({"username": f"nouser-{i}", "password": "wrongpassword"}).encode()
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("X-Forwarded-For", f"198.51.100.{i+1}")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code
for i in range(5):
    c = attempt(i)
    if c != 401:
        print(f"unexpected_{i}_{c}")
        sys.exit(0)
print(attempt(5))
PY
)"
[ "$RL_CODE" = "429" ] || fail "direct master rate limit with rotating forged XFF: expected 429 on 6th attempt, got $RL_CODE"
echo "  OK [direct master rate-limit]: 6th attempt with rotating forged XFF returned 429"

echo "[7/7] Verifying migration 00047 on legacy DBs (no trusted_proxies_auto row vs explicit false)..."
remote "docker stop $C_MASTER >/dev/null"
remote "cp $TP1_DATA/master/zproxy.db $TP1_DATA/upg_no_auto/zproxy.db && cp $TP1_DATA/master/zproxy.db $TP1_DATA/upg_auto_false/zproxy.db"
remote "cp $TP1_DATA/master/secret.key $TP1_DATA/upg_no_auto/secret.key && cp $TP1_DATA/master/secret.key $TP1_DATA/upg_auto_false/secret.key"

# 通过 goose DownTo 将两份库真实回退到迁移 46（模拟升级前旧库，保留已有 admin 记录，不依赖手工删列）
remote "docker run --rm -v \$(pwd):/src -w /src -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 golang:1.26-bookworm sh -ec '
  go run ./scripts/dev/goose-down/main.go -db \"/src/$TP1_DATA/upg_no_auto/zproxy.db\" -version 46
  go run ./scripts/dev/goose-down/main.go -db \"/src/$TP1_DATA/upg_auto_false/zproxy.db\" -version 46
'" || fail "goose down-to 46 failed"

remote "python3 -" "$TP1_DATA/upg_no_auto/zproxy.db" "$TP1_DATA/upg_auto_false/zproxy.db" <<'PY'
import sqlite3, sys
for idx, path in enumerate(sys.argv[1:3]):
    conn = sqlite3.connect(path)
    conn.execute("DELETE FROM settings WHERE key IN ('trusted_proxies_cloudflare', 'trusted_proxies_auto', 'status_page_enabled', 'admin_path', 'portal_path')")
    if idx == 1:
        conn.execute("INSERT INTO settings (key, value) VALUES ('trusted_proxies_auto', 'false')")
    conn.commit()
    conn.close()
PY

verify_upgrade_db() {
  local label="$1"
  local dir="$2"
  local want_cf="$3"
  remote "docker rm -f $C_UPG >/dev/null 2>&1 || true"
  remote "docker run -d --name $C_UPG --network $NET_MASTER \
    -e ZPROXY_LISTEN='127.0.0.1:8080' \
    -e ZPROXY_DATA_DIR='/var/lib/zproxy' \
    -e ZPROXY_WEB_DIR='/usr/share/zproxy/web' \
    -v \$(pwd)/$dir:/var/lib/zproxy \
    --entrypoint /usr/local/bin/zproxy-master \
    $IMAGE_NAME >/dev/null"
  for i in $(seq 1 25); do
    if remote "docker exec $C_UPG wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1"; then
      break
    fi
    [ "$i" -lt 25 ] || fail "upgrade check ($label) master did not become healthy"
    sleep 1
  done
  remote "docker stop $C_UPG >/dev/null"
  local got_cf
  got_cf="$(remote "python3 -c \"import sqlite3; c=sqlite3.connect('$dir/zproxy.db'); r=c.execute(\\\"SELECT value FROM settings WHERE key='trusted_proxies_cloudflare'\\\").fetchone(); print(r[0] if r else '')\"")"
  [ "$got_cf" = "$want_cf" ] || fail "migration 00047 ($label): got trusted_proxies_cloudflare='$got_cf', want '$want_cf'"
  echo "  OK [migration 00047 $label]: trusted_proxies_cloudflare='$got_cf'"
}

verify_upgrade_db "no-auto-row" "$TP1_DATA/upg_no_auto" "true"
verify_upgrade_db "auto-explicit-false" "$TP1_DATA/upg_auto_false" ""

echo "PASS: e2e-tp1 (all 4 trusted-proxy topologies, /healthz loopback guard, and migration 00047 verified)"
