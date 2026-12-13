#!/usr/bin/env bash
# M7 / M7b 订阅输出端到端联调脚本（双 Agent + 真实客户端 mihomo / sing-box 逐节点连通验证 + XHTTP/ENC/Snell 校验）。
# 客户端镜像（写死稳定版）：
#   - metacubex/mihomo:v1.19.34
#   - ghcr.io/sagernet/sing-box:v1.14.6
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
MIHOMO_IMAGE="metacubex/mihomo:v1.19.34"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.14.6"
XRAY_IMAGE="ghcr.io/xtls/xray-core:26.11.9"
NGINX_IMAGE="nginx:1.27-alpine"
TEST_URL="http://www.gstatic.com/generate_204"
REALITY_SNI="www.microsoft.com"

MIHOMO_CTR="zproxy-m7-mihomo${SLOT_SUFFIX}"
SINGBOX_CTR="zproxy-m7-singbox${SLOT_SUFFIX}"
URI_SB_CTR="zproxy-m7-uri-sb${SLOT_SUFFIX}"
NGINX_CTR="zproxy-m7-nginx${SLOT_SUFFIX}"
XRAY_CTR="zproxy-m7-xray${SLOT_SUFFIX}"

cleanup_m7() {
  remote "docker rm -f $MIHOMO_CTR $SINGBOX_CTR $URI_SB_CTR $NGINX_CTR $XRAY_CTR $DEV_AGENT2 >/dev/null 2>&1 || true"
}
trap cleanup_m7 EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ($DEV_MASTER) ---" >&2
  remote "docker logs --tail 40 $DEV_MASTER 2>&1 || true" >&2
  echo "--- landing agent logs ($DEV_AGENT) ---" >&2
  remote "docker logs $DEV_AGENT 2>&1 | grep -iE 'vmess|xhttp|enc|snell|18206|18209|18210|18211|18213|18214|1824|ws|error|warn' | tail -n 40 || true" >&2
  echo "--- relay agent2 logs ($DEV_AGENT2) ---" >&2
  remote "docker logs --tail 20 $DEV_AGENT2 2>&1 || true" >&2
  echo "--- nginx logs ($NGINX_CTR) ---" >&2
  remote "docker logs --tail 20 $NGINX_CTR 2>&1 || true" >&2
  echo "--- mihomo logs ($MIHOMO_CTR) ---" >&2
  remote "docker logs --tail 30 $MIHOMO_CTR 2>&1 || true" >&2
  echo "--- xray logs ($XRAY_CTR) ---" >&2
  remote "docker logs --tail 30 $XRAY_CTR 2>&1 || true" >&2
  echo "--- singbox logs ($SINGBOX_CTR) ---" >&2
  remote "docker logs $SINGBOX_CTR 2>&1 | grep -iE 'vmess|snell|in-6|error|warn|fatal|urltest' | tail -n 50 || true" >&2
  echo "--- uri singbox logs ($URI_SB_CTR) ---" >&2
  remote "docker logs --tail 40 $URI_SB_CTR 2>&1 || true" >&2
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

echo "[1/8] Cleaning previous dev env (slot=${ZPROXY_SLOT}), building binaries, starting master + landing agent + relay agent2..."
cleanup_m7
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $DEVDATA/m7 $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/agent2 $DEVDATA/agent2-data $DEVDATA/m7"
"$(dirname "$0")/build.sh" e2e-m7 >/dev/null
"$(dirname "$0")/up.sh" zproxy-dev-master

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
LOGIN_CODE="$(remote "curl -sS -o /dev/null -w '%{http_code}' -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login")"
[ "$LOGIN_CODE" = "200" ] || fail "login failed: HTTP $LOGIN_CODE"

# 创建落地节点与中转节点
NODE1_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"Landing\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
NODE1_ID="$(printf '%s' "$NODE1_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE1_TOKEN="$(printf '%s' "$NODE1_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

NODE2_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"Relay\",\"address\":\"$DEV_AGENT2\"}' $BASE_URL/api/nodes")"
NODE2_ID="$(printf '%s' "$NODE2_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE2_TOKEN="$(printf '%s' "$NODE2_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE1_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: debug
EOF
cat > $DEVDATA/agent2/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE2_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"

"$(dirname "$0")/up.sh" zproxy-dev-agent
remote "docker run -d --name $DEV_AGENT2 --network $DEV_NET --cap-add NET_ADMIN \
  -v \$PWD/$ZPROXY_BIN_DIR/zproxy-agent-linux-amd64:/usr/local/bin/zproxy-agent:ro \
  -v \$PWD/$DEVDATA/agent2/config.yaml:/etc/zproxy-agent/config.yaml:ro \
  -v \$PWD/$DEVDATA/agent2-data:/var/lib/zproxy-agent \
  zproxy-dev-agent:local /usr/local/bin/zproxy-agent -c /etc/zproxy-agent/config.yaml >/dev/null"

wait_online "$NODE1_ID" || fail "landing node did not come online"
wait_online "$NODE2_ID" || fail "relay node did not come online"

echo "[2/8] Creating user, 18 protocol inbounds (incl. XHTTP, VLESS Encryption, Snell v4/v5/v6, E4 cert_id TLS, #12 XHTTP Split), and 2 relay entries..."
USER_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"name\":\"m7user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
SUB_TOKEN="$(printf '%s' "$USER_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sub_token"])')"

# 生成 REALITY 密钥对、VLESS Encryption 密钥对与自签证书
KP_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{}' $BASE_URL/api/inbounds/reality-keypair")"
REALITY_PRIV="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["private_key"])')"

ENC_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"mode\":\"x25519\"}' $BASE_URL/api/inbounds/vless-enc-keypair")"
VLESS_DEC="$(printf '%s' "$ENC_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["decryption"])')"
VLESS_ENC="$(printf '%s' "$ENC_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["encryption"])')"

make_selfsigned() {
  local sni="$1"
  remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d '{\"server_name\":\"$sni\"}' $BASE_URL/api/inbounds/anytls-selfsigned"
}
CERT_TROJAN="$(make_selfsigned trojan.m7.local)"
CERT_VMESS="$(make_selfsigned vmess.m7.local)"
CERT_ANYTLS="$(make_selfsigned anytls.m7.local)"
CERT_HY2="$(make_selfsigned hy2.m7.local)"
CERT_XHTTP="$(make_selfsigned xhttp.m7.local)"
CERT_LIB_RAW="$(make_selfsigned certlib.m7.local)"

# 上传自签证书到 E4 证书库，供 cert_id TLS 入站引用
CERT_LIB_UPLOAD="$(python3 -c 'import json, sys; c=json.loads(sys.argv[1]); print(json.dumps({"name":"m7-certlib","cert_pem":c["cert_pem"],"key_pem":c["key_pem"]}))' "$CERT_LIB_RAW")"
CERT_LIB_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -d $(printf %q "$CERT_LIB_UPLOAD") $BASE_URL/api/certificates/upload")"
CERT_LIB_ID="$(printf '%s' "$CERT_LIB_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
CERT_LIB_FP="$(printf '%s' "$CERT_LIB_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["fingerprint_sha256"].replace(":","").lower())')"
[ "${#CERT_LIB_FP}" = "64" ] || fail "unexpected cert library fingerprint: $CERT_LIB_RESP"

# 1. Socks5
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-socks5\",\"protocol\":\"socks5\",\"port\":18201,\"settings\":{\"udp\":true},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 2. SS2022 AES-128-GCM
SS22_KEY="$(python3 -c 'import base64, os; print(base64.b64encode(os.urandom(16)).decode())')"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-ss22-aes\",\"protocol\":\"ss2022\",\"port\":18202,\"settings\":{\"method\":\"2022-blake3-aes-128-gcm\",\"server_key\":\"$SS22_KEY\",\"udp\":true},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 3. SS2022 chacha20-poly1305 (每用户端口)
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-ss22-cc\",\"protocol\":\"ss2022\",\"port\":0,\"settings\":{\"method\":\"2022-blake3-chacha20-poly1305\",\"udp\":true,\"port_range_start\":18230,\"port_range_end\":18235},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 4. Shadowsocks AEAD
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-ss-aead\",\"protocol\":\"shadowsocks\",\"port\":18203,\"settings\":{\"method\":\"aes-256-gcm\",\"udp\":true},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 5. VLESS TCP + REALITY + Vision
VLESS_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-vless-reality\",\"protocol\":\"vless\",\"port\":18204,\"settings\":{\"flow\":\"xtls-rprx-vision\",\"decryption\":\"none\",\"udp\":true,\"transport\":{\"type\":\"tcp\"},\"security\":{\"type\":\"reality\",\"reality\":{\"dest\":\"$REALITY_SNI:443\",\"server_names\":[\"$REALITY_SNI\"],\"private_key\":\"$REALITY_PRIV\",\"short_ids\":[\"0123abcd\"]}}},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds")"
VLESS_INB_ID="$(printf '%s' "$VLESS_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# 6. Trojan TCP + TLS
TROJAN_PAYLOAD="$(python3 -c 'import json, sys; c=json.loads(sys.argv[1]); print(json.dumps({"tag":"m7-trojan-tls","protocol":"trojan","port":18205,"settings":{"udp":True,"transport":{"type":"tcp"},"security":{"type":"tls","cert_pem":c["cert_pem"],"key_pem":c["key_pem"]}},"all_users":True,"enabled":True}))' "$CERT_TROJAN")"
TROJAN_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d $(printf %q "$TROJAN_PAYLOAD") $BASE_URL/api/nodes/$NODE1_ID/inbounds")"
TROJAN_INB_ID="$(printf '%s' "$TROJAN_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# 7. VMess WS + TLS
VMESS_PAYLOAD="$(python3 -c 'import json, sys; c=json.loads(sys.argv[1]); print(json.dumps({"tag":"m7-vmess-ws","protocol":"vmess","port":18206,"settings":{"udp":True,"transport":{"type":"ws","path":"/vmess","host":"vmess.m7.local"},"security":{"type":"tls","cert_pem":c["cert_pem"],"key_pem":c["key_pem"]}},"all_users":True,"enabled":True}))' "$CERT_VMESS")"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d $(printf %q "$VMESS_PAYLOAD") $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 8. AnyTLS TLS
ANYTLS_PAYLOAD="$(python3 -c 'import json, sys; c=json.loads(sys.argv[1]); print(json.dumps({"tag":"m7-anytls","protocol":"anytls","port":18207,"settings":{"security":"tls","cert_pem":c["cert_pem"],"key_pem":c["key_pem"]},"all_users":True,"enabled":True}))' "$CERT_ANYTLS")"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d $(printf %q "$ANYTLS_PAYLOAD") $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 9. Hysteria2 + Salamander
HY2_PAYLOAD="$(python3 -c 'import json, sys; c=json.loads(sys.argv[1]); print(json.dumps({"tag":"m7-hy2","protocol":"hysteria2","port":18208,"settings":{"cert_pem":c["cert_pem"],"key_pem":c["key_pem"],"obfs_password":"m7obfs2026","udp":True},"all_users":True,"enabled":True}))' "$CERT_HY2")"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d $(printf %q "$HY2_PAYLOAD") $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 10. X2: VLESS XHTTP (packet-up) + REALITY
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-vless-xhttp-pkt\",\"protocol\":\"vless\",\"port\":18209,\"settings\":{\"decryption\":\"none\",\"udp\":true,\"transport\":{\"type\":\"xhttp\",\"path\":\"/xhttp-pkt\",\"mode\":\"packet-up\"},\"security\":{\"type\":\"reality\",\"reality\":{\"dest\":\"$REALITY_SNI:443\",\"server_names\":[\"$REALITY_SNI\"],\"private_key\":\"$REALITY_PRIV\",\"short_ids\":[\"abcd1234\"]}}},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 11. X2: VLESS XHTTP (stream-one) + TLS (自签证书固定)
XHTTP_TLS_PAYLOAD="$(python3 -c 'import json, sys; c=json.loads(sys.argv[1]); print(json.dumps({"tag":"m7-vless-xhttp-one","protocol":"vless","port":18210,"settings":{"decryption":"none","udp":True,"transport":{"type":"xhttp","path":"/xhttp-one","mode":"stream-one"},"security":{"type":"tls","cert_pem":c["cert_pem"],"key_pem":c["key_pem"],"alpn":["h2"]}},"all_users":True,"enabled":True}))' "$CERT_XHTTP")"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d $(printf %q "$XHTTP_TLS_PAYLOAD") $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 12. X2: VLESS TCP + Encryption (X25519)
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-vless-tcp-enc\",\"protocol\":\"vless\",\"port\":18211,\"settings\":{\"decryption\":\"$VLESS_DEC\",\"udp\":true,\"transport\":{\"type\":\"tcp\"},\"security\":{\"type\":\"none\"}},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 13–15. M6: Snell v4 (obfs=http), v5 (obfs=off), v6 (mode=default)
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-snell-v4\",\"protocol\":\"snell\",\"port\":0,\"settings\":{\"version\":4,\"obfs\":\"http\",\"port_range_start\":18240,\"port_range_end\":18242},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-snell-v5\",\"protocol\":\"snell\",\"port\":0,\"settings\":{\"version\":5,\"obfs\":\"off\",\"port_range_start\":18243,\"port_range_end\":18245},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-snell-v6\",\"protocol\":\"snell\",\"port\":0,\"settings\":{\"version\":6,\"mode\":\"default\",\"port_range_start\":18246,\"port_range_end\":18248},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 16. E4 证书库 cert_id 引用的 VLESS TCP + TLS 入站
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-vless-certlib\",\"protocol\":\"vless\",\"port\":18212,\"settings\":{\"decryption\":\"none\",\"udp\":true,\"transport\":{\"type\":\"tcp\"},\"security\":{\"type\":\"tls\",\"cert_id\":$CERT_LIB_ID}},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 17–18. #12 XHTTP 上下行分离（下行 REALITY 18213 + 上行 XHTTP 18214 经 nginx h2c）
SPLIT_REALITY_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-split-reality\",\"protocol\":\"vless\",\"port\":18213,\"settings\":{\"decryption\":\"none\",\"udp\":true,\"transport\":{\"type\":\"tcp\"},\"security\":{\"type\":\"reality\",\"reality\":{\"dest\":\"$REALITY_SNI:443\",\"server_names\":[\"$REALITY_SNI\"],\"private_key\":\"$REALITY_PRIV\",\"short_ids\":[\"5678efab\"]}}},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds")"
SPLIT_REALITY_ID="$(printf '%s' "$SPLIT_REALITY_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"tag\":\"m7-split-xhttp\",\"protocol\":\"vless\",\"port\":18214,\"settings\":{\"decryption\":\"none\",\"udp\":true,\"transport\":{\"type\":\"xhttp\",\"path\":\"/xh-split\",\"mode\":\"packet-up\"},\"security\":{\"type\":\"none\"}},\"xhttp_split\":{\"download_inbound_id\":$SPLIT_REALITY_ID,\"cdn_host\":\"cdn.m7.local\",\"cdn_port\":18443},\"all_users\":true,\"enabled\":true}' \
  $BASE_URL/api/nodes/$NODE1_ID/inbounds >/dev/null"

# 启动 #12 上行模拟 CDN 的 nginx (TLS + h2c grpc_pass -> $DEV_AGENT:18214，通过 network-alias 解析 cdn.m7.local)
CERT_NGINX="$(make_selfsigned cdn.m7.local)"
NGINX_CERT_FP="$(CERT_NGINX="$CERT_NGINX" python3 -c '
import base64, hashlib, json, os, re
c = json.loads(os.environ["CERT_NGINX"])
b64 = "".join(re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", c["cert_pem"], re.S)[0].split())
print(hashlib.sha256(base64.b64decode(b64)).hexdigest())
')"
remote "CERT_NGINX=$(printf %q "$CERT_NGINX") DEVDATA=$DEVDATA python3 - <<'PY'
import json, os
c = json.loads(os.environ['CERT_NGINX'])
d = os.environ['DEVDATA']
open(f'{d}/m7/nginx.crt', 'w').write(c['cert_pem'])
open(f'{d}/m7/nginx.key', 'w').write(c['key_pem'])
PY"
remote "cat > $DEVDATA/m7/nginx.conf <<EOF
events {}
http {
  server {
    listen 18443 ssl;
    http2 on;
    server_name cdn.m7.local;
    ssl_certificate /etc/nginx/nginx.crt;
    ssl_certificate_key /etc/nginx/nginx.key;
    client_max_body_size 0;
    grpc_read_timeout 315s;
    grpc_send_timeout 5m;
    location /xh-split {
      grpc_pass grpc://$DEV_AGENT:18214;
    }
  }
}
EOF
docker run -d --name $NGINX_CTR --network $DEV_NET --network-alias cdn.m7.local \
  -v \$PWD/$DEVDATA/m7/nginx.conf:/etc/nginx/nginx.conf:ro \
  -v \$PWD/$DEVDATA/m7/nginx.crt:/etc/nginx/nginx.crt:ro \
  -v \$PWD/$DEVDATA/m7/nginx.key:/etc/nginx/nginx.key:ro \
  $NGINX_IMAGE >/dev/null"

# 给 VLESS REALITY 和 Trojan TLS 添加中转入口
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"items\":[{\"node_id\":$NODE2_ID,\"port\":18304}]}' \
  $BASE_URL/api/inbounds/$VLESS_INB_ID/relays >/dev/null"
remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"items\":[{\"node_id\":$NODE2_ID,\"port\":18305}]}' \
  $BASE_URL/api/inbounds/$TROJAN_INB_ID/relays >/dev/null"

wait_applied "$NODE1_ID" || fail "landing node config did not apply"
wait_applied "$NODE2_ID" || fail "relay node config did not apply"
sleep 1

echo "[3/8] Verifying Clash subscription & preview API with real mihomo ($MIHOMO_IMAGE) across all 20 nodes (18 direct incl. E4 cert_id & #12 XHTTP Split + 2 relay)..."
# 校验订阅预览接口在 cert_id 与 #12 入站存在时不返回 500
PREVIEW_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt '$BASE_URL/api/users/$USER_ID/subscription?target=clash&preview=1'")"
printf '%s' "$PREVIEW_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
nodes = d.get("nodes", [])
assert len(nodes) == 20, f"expected 20 preview nodes, got {len(nodes)}"
assert all(n.get("included") for n in nodes), f"expected all 20 nodes included for clash: {nodes}"
assert any("分离" in n.get("name", "") for n in nodes), f"expected #12 split node name to include 分离: {nodes}"
' || fail "subscription preview validation failed"

remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=clash' > $DEVDATA/m7/clash-raw.yaml"
remote "DEVDATA=$DEVDATA VLESS_ENC=$VLESS_ENC CERT_LIB_FP=$CERT_LIB_FP NGINX_CERT_FP=$NGINX_CERT_FP python3 - <<'PY'
import os
devdata = os.environ['DEVDATA']
vless_enc = os.environ['VLESS_ENC']
cert_lib_fp = os.environ['CERT_LIB_FP']
nginx_fp = os.environ['NGINX_CERT_FP']
with open(f'{devdata}/m7/clash-raw.yaml') as f:
    raw = f.read()
assert 'fingerprint:' in raw, 'expected certificate pinning fingerprint in clash output'
assert f'fingerprint: {cert_lib_fp}' in raw, f'expected E4 cert_id fingerprint {cert_lib_fp} in clash output'
assert 'servername: certlib.m7.local' in raw, 'expected E4 cert_id SNI certlib.m7.local in clash output'
assert 'skip-cert-verify: true' not in raw, 'expected no skip-cert-verify when cert fingerprint is available'
assert 'network: xhttp' in raw, 'expected xhttp transport in clash output'
assert 'mode: packet-up' in raw and 'mode: stream-one' in raw, 'expected xhttp packet-up and stream-one modes in clash output'
assert f'encryption: {vless_enc}' in raw, 'expected derived VLESS encryption in clash output'
assert 'download-settings:' in raw and 'short-id: 5678efab' in raw, 'expected #12 download-settings in clash output'
# 仅在 e2e 容器内为模拟 CDN 的自签 nginx 注入证书指纹（生产环境 CDN 使用公信证书，订阅不写 fingerprint）
patched = raw.replace('    servername: cdn.m7.local\n', f'    fingerprint: {nginx_fp}\n    servername: cdn.m7.local\n', 1)
assert patched != raw, 'failed to inject test nginx cert fingerprint for #12'
prefix = 'mixed-port: 7890\nallow-lan: true\nexternal-controller: 0.0.0.0:9090\nlog-level: warning\n'
with open(f'{devdata}/m7/mihomo.yaml', 'w') as f:
    f.write(prefix + patched)
PY"

remote "docker run -d --name $MIHOMO_CTR --network $DEV_NET \
  -v \$PWD/$DEVDATA/m7/mihomo.yaml:/root/.config/mihomo/config.yaml:ro \
  $MIHOMO_IMAGE >/dev/null"

for i in $(seq 1 20); do
  if remote "docker exec $MIHOMO_CTR wget -qO- http://127.0.0.1:9090/version >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 20 ] && fail "mihomo controller did not become ready"
  sleep 1
done

remote "MIHOMO_CTR=$MIHOMO_CTR TEST_URL=$TEST_URL python3 - <<'PY'
import json, os, subprocess, sys, urllib.parse

ctr = os.environ['MIHOMO_CTR']
test_url = os.environ['TEST_URL']

out = subprocess.check_output(['docker', 'exec', ctr, 'wget', '-qO-', 'http://127.0.0.1:9090/proxies/Proxy'])
group = json.loads(out)
names = [n for n in group.get('all', []) if n != 'Auto']
assert len(names) == 20, f'expected 20 nodes in mihomo, got {len(names)}: {names}'
print(f'  mihomo loaded {len(names)} proxies (including XHTTP, VLESS ENC, Snell v4/v5/v6, E4 cert_id TLS, #12 XHTTP Split, and 2 relays)')

for name in names:
    qname = urllib.parse.quote(name, safe='')
    url = f'http://127.0.0.1:9090/proxies/{qname}/delay?timeout=10000&url={test_url}'
    p = subprocess.run(['docker', 'exec', ctr, 'wget', '-qO-', url], capture_output=True, text=True)
    if p.returncode != 0:
        print(f'mihomo delay test failed for {name}: {p.stderr}', file=sys.stderr)
        sys.exit(1)
    d = json.loads(p.stdout)
    delay = d.get('delay', 0)
    assert delay > 0, f'invalid delay for {name}: {d}'
    print(f'    OK mihomo: {name} ({delay}ms)')
PY" || fail "mihomo connectivity check failed"

echo "[4/8] Verifying sing-box subscription with real sing-box ($SINGBOX_IMAGE) across 16 supported nodes (incl. Snell v4/v5/v6 & E4 cert_id; 4 X2/#12 nodes filtered)..."
remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=singbox' > $DEVDATA/m7/singbox-raw.json"
remote "DEVDATA=$DEVDATA python3 - <<'PY'
import json, os
devdata = os.environ['DEVDATA']
with open(f'{devdata}/m7/singbox-raw.json') as f:
    raw = f.read()
assert '\"certificate_public_key_sha256\":' in raw, 'expected certificate_public_key_sha256 pinning in sing-box output'
assert '\"insecure\": true' not in raw, 'expected no insecure:true when cert pinning is available'
assert 'certlib.m7.local' in raw, 'expected E4 cert_id SNI certlib.m7.local in sing-box output'
assert 'xhttp' not in raw, 'sing-box must filter XHTTP and #12 split nodes'
assert 'mlkem768x25519plus' not in raw, 'sing-box must filter VLESS Encryption nodes'
doc = json.loads(raw)
node_obs = [o for o in doc['outbounds'] if o['type'] not in ('selector', 'urltest', 'direct')]
assert len(node_obs) == 16, f'expected 16 node outbounds (incl. Snell v4/v5/v6 & E4 cert_id, 4 X2/#12 filtered), got {len(node_obs)}'
inbounds = []
rules = []
mapping = []
for idx, ob in enumerate(node_obs):
    port = 21000 + idx
    itag = f'in-{idx}'
    inbounds.append({'type': 'socks', 'tag': itag, 'listen': '0.0.0.0', 'listen_port': port})
    rules.append({'inbound': [itag], 'outbound': ob['tag']})
    mapping.append((port, ob['tag']))
cfg = {
    'log': {'level': 'debug'},
    'inbounds': inbounds,
    'outbounds': doc['outbounds'],
    'route': {'rules': rules, 'final': 'direct'}
}
with open(f'{devdata}/m7/singbox.json', 'w') as f:
    json.dump(cfg, f, indent=2)
with open(f'{devdata}/m7/singbox-map.json', 'w') as f:
    json.dump(mapping, f)
PY"

remote "docker run -d --name $SINGBOX_CTR --network $DEV_NET \
  -v \$PWD/$DEVDATA/m7/singbox.json:/etc/sing-box/config.json:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
sleep 2

remote "docker run --rm --network $DEV_NET -v \$PWD/$DEVDATA/m7/singbox-map.json:/map.json:ro node:22-bookworm node -e '
const fs = require(\"fs\");
const cp = require(\"child_process\");
const mapping = JSON.parse(fs.readFileSync(\"/map.json\", \"utf8\"));
let failed = 0;
for (const [port, tag] of mapping) {
  const r = cp.spawnSync(\"curl\", [\"-fsS\", \"-o\", \"/dev/null\", \"-w\", \"%{http_code}\", \"--max-time\", \"10\", \"--retry\", \"1\", \"--retry-all-errors\", \"--socks5-hostname\", \"$SINGBOX_CTR:\" + port, \"$TEST_URL\"], {encoding: \"utf8\"});
  if (r.status !== 0 || r.stdout.trim() !== \"204\") {
    console.error(\"sing-box test failed for\", tag, \"port\", port, r.status, r.stdout, r.stderr);
    failed++;
  } else {
    console.log(\"    OK sing-box:\", tag);
  }
}
if (failed > 0) process.exit(1);
'" || fail "sing-box connectivity check failed"

echo "[5/8] Verifying URI subscription (17 lines incl. XHTTP, ENC, E4 cert_id & #12 Split; real Xray #12 + sing-box URI tests)..."
remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=uri' > $DEVDATA/m7/uri.b64"
remote "DEVDATA=$DEVDATA VLESS_ENC=$VLESS_ENC CERT_LIB_FP=$CERT_LIB_FP NGINX_CERT_FP=$NGINX_CERT_FP python3 - <<'PY'
import base64, json, os, urllib.parse

devdata = os.environ['DEVDATA']
vless_enc = os.environ['VLESS_ENC']
cert_lib_fp = os.environ['CERT_LIB_FP']
nginx_fp = os.environ['NGINX_CERT_FP']
raw = base64.b64decode(open(f'{devdata}/m7/uri.b64').read().strip()).decode()
lines = [l.strip() for l in raw.splitlines() if l.strip()]
assert len(lines) == 17, f'expected 17 URI lines, got {len(lines)}'

# 验证 X2 URI 参数、E4 cert_id 证书固定与 #12 downloadSettings
has_xhttp_pkt = any('type=xhttp' in l and 'mode=packet-up' in l and 'path=%2Fxhttp-pkt' in l for l in lines)
has_xhttp_one = any('type=xhttp' in l and 'mode=stream-one' in l and 'path=%2Fxhttp-one' in l and 'pcs=' in l for l in lines)
has_vless_enc = any(f'encryption={vless_enc}' in l and 'security=none' in l for l in lines)
has_certlib = any(f'pcs={cert_lib_fp}' in l and 'sni=certlib.m7.local' in l for l in lines)
assert has_xhttp_pkt, 'missing XHTTP packet-up URI'
assert has_xhttp_one, 'missing XHTTP stream-one TLS URI with pcs pinning'
assert has_vless_enc, 'missing VLESS Encryption URI'
assert has_certlib, 'missing E4 cert_id VLESS TLS URI with pcs pinning'

# 解析 #12 订阅 URI 生成真实 Xray 客户端配置
split_line = next((l for l in lines if 'downloadSettings' in urllib.parse.unquote(l)), None)
assert split_line is not None, 'missing #12 XHTTP split URI with downloadSettings'
su = urllib.parse.urlsplit(split_line)
sqs = urllib.parse.parse_qs(su.query)
sq = lambda k, d='': sqs.get(k, [d])[0]
extra_obj = json.loads(sq('extra'))
assert 'downloadSettings' in extra_obj and extra_obj['downloadSettings'].get('port') == 18213, f'bad #12 downloadSettings: {extra_obj}'
xray_cfg = {
    'log': {'loglevel': 'warning'},
    'inbounds': [{'tag': 'in-split', 'listen': '0.0.0.0', 'port': 23000, 'protocol': 'socks', 'settings': {'udp': True}}],
    'outbounds': [{
        'tag': 'out-split',
        'protocol': 'vless',
        'settings': {'vnext': [{'address': su.hostname, 'port': su.port, 'users': [{'id': su.username, 'encryption': sq('encryption', 'none')}]}]},
        'streamSettings': {
            'network': sq('type'),
            'security': sq('security'),
            'tlsSettings': {'serverName': sq('sni'), 'alpn': sq('alpn', 'h2').split(','), 'pinnedPeerCertSha256': nginx_fp},
            'xhttpSettings': {'host': sq('host'), 'path': sq('path'), 'mode': sq('mode'), 'extra': extra_obj},
        },
    }],
}
open(f'{devdata}/m7/xray-split.json', 'w').write(json.dumps(xray_cfg, indent=2))

outbounds = [{'type': 'direct', 'tag': 'direct'}]
inbounds = []
rules = []
mapping = []
want_schemes = {'vless': False, 'ss22': False, 'trojan': False, 'hysteria2': False}

for idx, line in enumerate(lines):
    u = urllib.parse.urlsplit(line)
    name = urllib.parse.unquote(u.fragment)
    qs = urllib.parse.parse_qs(u.query)
    q = lambda k, d='': qs.get(k, [d])[0]
    ob = None
    if u.scheme == 'vless' and not want_schemes['vless'] and q('security') == 'reality' and q('type') == 'tcp':
        want_schemes['vless'] = True
        ob = {
            'type': 'vless', 'tag': 'uri-vless', 'server': u.hostname, 'server_port': u.port,
            'uuid': u.username, 'flow': q('flow'),
            'tls': {
                'enabled': True, 'server_name': q('sni'),
                'utls': {'enabled': True, 'fingerprint': q('fp', 'chrome')},
                'reality': {'enabled': True, 'public_key': q('pbk'), 'short_id': q('sid')},
            }
        }
    elif u.scheme == 'ss' and not want_schemes['ss22'] and '2022-blake3-aes' in urllib.parse.unquote(u.username or ''):
        want_schemes['ss22'] = True
        ui = urllib.parse.unquote(u.username)
        method, password = ui.split(':', 1)
        ob = {'type': 'shadowsocks', 'tag': 'uri-ss22', 'server': u.hostname, 'server_port': u.port, 'method': method, 'password': password}
    elif u.scheme == 'trojan' and not want_schemes['trojan']:
        want_schemes['trojan'] = True
        assert len(q('pcs')) == 64 and not q('allowInsecure'), f'expected pcs pinning without allowInsecure in Trojan URI: {line}'
        ob = {
            'type': 'trojan', 'tag': 'uri-trojan', 'server': u.hostname, 'server_port': u.port,
            'password': urllib.parse.unquote(u.username or ''),
            'tls': {'enabled': True, 'server_name': q('sni'), 'insecure': bool(q('pcs') or q('allowInsecure') == '1')}
        }
    elif u.scheme == 'hysteria2' and not want_schemes['hysteria2']:
        want_schemes['hysteria2'] = True
        ob = {
            'type': 'hysteria2', 'tag': 'uri-hy2', 'server': u.hostname, 'server_port': u.port,
            'password': urllib.parse.unquote(u.username or ''),
            'tls': {'enabled': True, 'server_name': q('sni'), 'insecure': bool(q('pinSHA256') or q('insecure') == '1')}
        }
        if q('obfs') == 'salamander':
            ob['obfs'] = {'type': 'salamander', 'password': q('obfs-password')}
    if ob:
        port = 22000 + len(mapping)
        itag = f'in-{len(mapping)}'
        inbounds.append({'type': 'socks', 'tag': itag, 'listen': '0.0.0.0', 'listen_port': port})
        outbounds.append(ob)
        rules.append({'inbound': [itag], 'outbound': ob['tag']})
        mapping.append((port, ob['tag'], name))

assert all(want_schemes.values()), f'missing expected URI protocols: {want_schemes}'
cfg = {'log': {'level': 'warn'}, 'inbounds': inbounds, 'outbounds': outbounds, 'route': {'rules': rules, 'final': 'direct'}}
open(f'{devdata}/m7/uri-sb.json', 'w').write(json.dumps(cfg, indent=2))
open(f'{devdata}/m7/uri-map.json', 'w').write(json.dumps(mapping))
PY" || fail "URI parsing failed"

remote "docker run -d --name $URI_SB_CTR --network $DEV_NET \
  -v \$PWD/$DEVDATA/m7/uri-sb.json:/etc/sing-box/config.json:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json >/dev/null"
remote "docker run -d --name $XRAY_CTR --network $DEV_NET \
  -v \$PWD/$DEVDATA/m7/xray-split.json:/etc/xray/config.json:ro \
  $XRAY_IMAGE run -c /etc/xray/config.json >/dev/null"
sleep 2

remote "docker run --rm --network $DEV_NET -v \$PWD/$DEVDATA/m7/uri-map.json:/map.json:ro node:22-bookworm node -e '
const fs = require(\"fs\");
const cp = require(\"child_process\");
const mapping = JSON.parse(fs.readFileSync(\"/map.json\", \"utf8\"));
for (const [port, tag, name] of mapping) {
  const r = cp.spawnSync(\"curl\", [\"-fsS\", \"-o\", \"/dev/null\", \"-w\", \"%{http_code}\", \"--max-time\", \"10\", \"--socks5-hostname\", \"$URI_SB_CTR:\" + port, \"$TEST_URL\"], {encoding: \"utf8\"});
  if (r.status !== 0 || r.stdout.trim() !== \"204\") {
    console.error(\"URI test failed for\", tag, name, r.status, r.stdout, r.stderr);
    process.exit(1);
  }
  console.log(\"    OK URI:\", tag, \"(\" + name + \")\");
}
const xr = cp.spawnSync(\"curl\", [\"-fsS\", \"-o\", \"/dev/null\", \"-w\", \"%{http_code}\", \"--max-time\", \"15\", \"--retry\", \"1\", \"--retry-all-errors\", \"--socks5-hostname\", \"$XRAY_CTR:23000\", \"$TEST_URL\"], {encoding: \"utf8\"});
if (xr.status !== 0 || xr.stdout.trim() !== \"204\") {
  console.error(\"Xray #12 split URI test failed:\", xr.status, xr.stdout, xr.stderr);
  process.exit(1);
}
console.log(\"    OK Xray URI (#12 split): Landing · VLESS XHTTP 分离\");
'" || fail "URI / Xray #12 connectivity check failed"

echo "[6/8] Verifying Surge/sing-box/URI Snell v4/v5/v6 format & capability filtering..."

SURGE_OUT="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=surge'")"
printf '%s' "$SURGE_OUT" | VLESS_ENC="$VLESS_ENC" CERT_LIB_FP="$CERT_LIB_FP" python3 -c '
import os, sys
txt = sys.stdin.read()
vless_enc = os.environ["VLESS_ENC"]
cert_lib_fp = os.environ["CERT_LIB_FP"]
assert "[Proxy]" in txt and "[Proxy Group]" in txt
assert "2022-blake3-chacha20-poly1305" not in txt, "Surge should filter SS2022 chacha20"
assert "server-cert-fingerprint-sha256=" in txt, "Surge Hy2 should include pinSHA256"
assert f"sni=certlib.m7.local, server-cert-fingerprint-sha256={cert_lib_fp}" in txt, "Surge should include E4 cert_id pinning"
assert "Relay → Landing" in txt, "Surge should include relay entries"
assert "xhttp=true, xhttp-path=/xhttp-pkt, xhttp-mode=packet-up" in txt, "Surge should include XHTTP packet-up"
assert "xhttp=true, xhttp-path=/xhttp-one, xhttp-mode=stream-one" in txt, "Surge should include XHTTP stream-one"
assert f"encryption={vless_enc}" in txt, "Surge should include VLESS Encryption"
assert "version=4, obfs=http, reuse=true" in txt, "Surge should include Snell v4"
assert "version=5, reuse=true" in txt, "Surge should include Snell v5"
assert "version=6, mode=default, reuse=true" in txt, "Surge should include Snell v6"
assert "/xh-split" not in txt and "分离" not in txt, "Surge must filter #12 XHTTP split node"
' || fail "Surge output validation failed"

# 验证 Snell 在 URI 中完全过滤，在 sing-box 中输出 v4(obfs_mode=http) / v5(version=4) / v6(mode=default)
URI_AFTER_SNELL="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=uri'")"
printf '%s' "$URI_AFTER_SNELL" | python3 -c '
import base64, sys
raw = base64.b64decode(sys.stdin.read().strip()).decode()
lines = [l.strip() for l in raw.splitlines() if l.strip()]
assert len(lines) == 17, f"Snell must be filtered from URI target, expected 17 lines, got {len(lines)}"
assert "snell" not in raw.lower(), "Snell must not appear in URI output"
' || fail "URI Snell filtering check failed"

SB_AFTER_SNELL="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=singbox'")"
printf '%s' "$SB_AFTER_SNELL" | python3 -c '
import json, sys
doc = json.loads(sys.stdin.read())
snells = [o for o in doc["outbounds"] if o.get("type") == "snell"]
assert len(snells) == 3, f"expected 3 snell outbounds in sing-box, got {len(snells)}"
assert any(o.get("version") == 4 and o.get("obfs_mode") == "http" for o in snells), f"missing snell v4 obfs_mode=http: {snells}"
assert any(o.get("version") == 6 and o.get("mode") == "default" for o in snells), f"missing snell v6 mode=default: {snells}"
' || fail "sing-box Snell output validation failed"

echo "[7/8] Verifying sub_entries=direct excludes relay entries, 404 on invalid/disabled, and 429 rate limit..."
remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"sub_entries\":\"direct\"}' $BASE_URL/api/users/$USER_ID >/dev/null"
DIRECT_CLASH="$(remote "curl -fsS '$BASE_URL/sub/$SUB_TOKEN?target=clash'")"
printf '%s' "$DIRECT_CLASH" | python3 -c '
import sys
txt = sys.stdin.read()
assert "Relay → Landing" not in txt, "sub_entries=direct must not contain relay entries"
assert "Landing | VLESS" in txt, "sub_entries=direct should still contain direct entries"
' || fail "sub_entries=direct check failed"

# 404 校验
CODE_404="$(remote "curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/sub/does-not-exist-token'")"
[ "$CODE_404" = "404" ] || fail "expected 404 for nonexistent token, got $CODE_404"

# 429 限流校验（单次 SSH 内快速发 35 次请求，确保在 1 分钟窗口内超过 30 次）
GOT_429="$(remote "got=0; for i in \$(seq 1 35); do c=\$(curl -sS -o /dev/null -w '%{http_code}' '$BASE_URL/sub/$SUB_TOKEN?target=uri'); if [ \"\$c\" = \"429\" ]; then got=1; break; fi; done; echo \$got" | tr -d '\r\n')"
[ "$GOT_429" = "1" ] || fail "expected 429 after exceeding 30 req/min"

echo "[8/8] Verifying secret hygiene (sub_token not in master logs)..."
if remote "docker logs $DEV_MASTER 2>&1 | grep -Fq '$SUB_TOKEN'"; then
  fail "master logs leaked subscription token"
fi

echo "PASS"
