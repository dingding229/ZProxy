#!/usr/bin/env bash
# RS1 Reality「偷自己」+ 入站标识自动生成 + 卸载 --purge 端到端联调脚本（支持多槽位并行）。
# 验证：
#   1. 用自签 CA 签发 selfsteal.example.test 证书并上传为自定义证书；
#   2. 不传 tag 创建 VLESS + Reality + Vision「偷自己」入站（校验自动 tag、不泄露 self_key_pem）；
#   3. 官方 Xray 客户端连通该入站并完成真实流量往返校验；
#   4. 普通 HTTPS 客户端（curl --cacert --resolve）直连该端口，验证拿到本域名证书与内置诱饵页面；
#   5. 删除入站后诱饵站点正常关闭。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-rs1-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
XRAY_IMAGE="ghcr.io/xtls/xray-core:25.1.30"
DOMAIN="selfsteal.example.test"
INBOUND_PORT=18443
SHORT_ID="a1b2c3d4"
XRAY_CONT="zproxy-rs1-xray${SLOT_SUFFIX}"
CURL_CONT="zproxy-rs1-curl${SLOT_SUFFIX}"
RS1_DIR="${DEVDATA}/rs1"

cleanup() {
  remote "docker rm -f $XRAY_CONT $CURL_CONT >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 50 $DEV_AGENT 2>&1 || true" >&2
  echo "--- xray logs ---" >&2
  remote "docker logs --tail 30 $XRAY_CONT 2>&1 || true" >&2
  exit 1
}

wait_applied() {
  local node_id="$1"
  local want_rev="${2:-1}"
  for i in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c "
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if d.get('revision', 0) >= $want_rev and d.get('applied_rev') == d.get('revision') else 1)
"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "[1/6] Cleaning slot $ZPROXY_SLOT, building binaries, starting master & agent..."
cleanup
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $RS1_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $RS1_DIR"
"$(dirname "$0")/build.sh" e2e-rs1 >/dev/null
ZPROXY_TRAFFIC_INTERVAL_SEC=5 "$(dirname "$0")/up.sh" "$DEV_MASTER"

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

CREATE_NODE="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"RS1-Node-01\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
printf '%s' "$CREATE_NODE" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert "uninstall --purge" in d["uninstall_command"], d["uninstall_command"]
' || fail "uninstall_command missing --purge: $CREATE_NODE"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
log:
  level: info
EOF"
ZPROXY_TRAFFIC_INTERVAL_SEC=5 "$(dirname "$0")/up.sh" "$DEV_AGENT"

for i in $(seq 1 30); do
  NJ="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID")"
  if printf '%s' "$NJ" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("online") else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online"
  sleep 1
done

echo "[2/6] Generating self-signed CA + leaf cert for $DOMAIN and uploading..."
remote "openssl ecparam -name prime256v1 -genkey -noout -out $RS1_DIR/ca.key && \
  openssl req -x509 -new -nodes -key $RS1_DIR/ca.key -sha256 -days 30 -subj '/CN=RS1 Test CA' \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -out $RS1_DIR/ca.pem && \
  openssl ecparam -name prime256v1 -genkey -noout -out $RS1_DIR/leaf.key && \
  openssl req -new -key $RS1_DIR/leaf.key -subj '/CN=$DOMAIN' -out $RS1_DIR/leaf.csr && \
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' '$DOMAIN' > $RS1_DIR/ext.cnf && \
  openssl x509 -req -in $RS1_DIR/leaf.csr -CA $RS1_DIR/ca.pem -CAkey $RS1_DIR/ca.key -CAcreateserial \
    -out $RS1_DIR/leaf.pem -days 30 -sha256 -extfile $RS1_DIR/ext.cnf >/dev/null 2>&1"

CERT_ID="$(remote "RS1_DIR=$RS1_DIR BASE_URL=$BASE_URL DEVDATA=$DEVDATA python3 - <<'PY'
import json, os, subprocess
d = os.environ['RS1_DIR']
cert_pem = open(os.path.join(d, 'leaf.pem')).read().strip() + '\n' + open(os.path.join(d, 'ca.pem')).read().strip() + '\n'
key_pem = open(os.path.join(d, 'leaf.key')).read()
body = json.dumps({'name': 'rs1-selfsteal', 'cert_pem': cert_pem, 'key_pem': key_pem}).encode()
out = subprocess.check_output([
    'curl', '-fsS', '-b', os.environ['DEVDATA'] + '/cookies.txt',
    '-H', 'Content-Type: application/json', '-H', 'X-ZProxy-Request: 1',
    '-d', body.decode(), os.environ['BASE_URL'] + '/api/certificates/upload'
])
print(json.loads(out)['id'])
PY")"
[ -n "$CERT_ID" ] || fail "failed to upload cert"
echo "  uploaded cert_id=$CERT_ID"

echo "[3/6] Creating user & self-steal VLESS + Reality + Vision inbound (auto tag)..."
USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"rs1-user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_UUID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"

KP_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{}' $BASE_URL/api/inbounds/reality-keypair")"
PRIV_KEY="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["private_key"])')"
PUB_KEY="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')"

INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{
    \"protocol\":\"vless\",
    \"port\":$INBOUND_PORT,
    \"settings\":{
      \"flow\":\"xtls-rprx-vision\",
      \"decryption\":\"none\",
      \"udp\":true,
      \"transport\":{\"type\":\"tcp\"},
      \"security\":{
        \"type\":\"reality\",
        \"cert_id\":$CERT_ID,
        \"reality\":{
          \"server_names\":[\"$DOMAIN\"],
          \"private_key\":\"$PRIV_KEY\",
          \"short_ids\":[\"$SHORT_ID\"]
        }
      }
    }
  }' $BASE_URL/api/nodes/$NODE_ID/inbounds")"

INB_ID="$(printf '%s' "$INB_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["tag"] == "rs1node0-reality-18443", d["tag"]
assert "self_key_pem" not in json.dumps(d), "self_key_pem leaked"
print(d["id"])
')" || fail "create self-steal inbound check failed: $INB_JSON"

bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-rs1-plan" "$USER_ID" >/dev/null
wait_applied "$NODE_ID" 1 || fail "agent did not apply self-steal inbound"
echo "  applied self-steal inbound id=$INB_ID (auto tag=rs1node0-reality-18443)"

echo "[4/6] Testing real VLESS + Reality + Vision traffic via Xray client..."
remote "cat > $RS1_DIR/xray.json <<EOF
{
  \"log\": { \"loglevel\": \"warning\" },
  \"inbounds\": [
    { \"tag\": \"socks-in\", \"listen\": \"0.0.0.0\", \"port\": 10808, \"protocol\": \"socks\", \"settings\": { \"udp\": true } }
  ],
  \"outbounds\": [
    {
      \"tag\": \"proxy\",
      \"protocol\": \"vless\",
      \"settings\": {
        \"vnext\": [{
          \"address\": \"$DEV_AGENT\",
          \"port\": $INBOUND_PORT,
          \"users\": [{ \"id\": \"$USER_UUID\", \"encryption\": \"none\", \"flow\": \"xtls-rprx-vision\" }]
        }]
      },
      \"streamSettings\": {
        \"network\": \"raw\",
        \"security\": \"reality\",
        \"realitySettings\": {
          \"fingerprint\": \"chrome\",
          \"serverName\": \"$DOMAIN\",
          \"publicKey\": \"$PUB_KEY\",
          \"shortId\": \"$SHORT_ID\"
        }
      }
    }
  ]
}
EOF"

remote "docker run -d --name $XRAY_CONT --network $DEV_NET \
  -v \"\$(pwd)/$RS1_DIR/xray.json:/etc/xray/config.json:ro\" \
  $XRAY_IMAGE run -c /etc/xray/config.json >/dev/null"
sleep 2

TRACE_OUT="$(remote "docker run --rm --name $CURL_CONT --network $DEV_NET curlimages/curl:8.11.1 \
  -fsS --max-time 20 --socks5-hostname $XRAY_CONT:10808 https://cloudflare.com/cdn-cgi/trace")" || fail "xray client proxy roundtrip failed"
printf '%s' "$TRACE_OUT" | grep -q '^ip=' || fail "unexpected trace output via proxy: $TRACE_OUT"
echo "  Xray VLESS+Reality+Vision roundtrip OK ($(printf '%s' "$TRACE_OUT" | grep '^ip='))"

echo "[5/6] Probing port $INBOUND_PORT directly with normal HTTPS client (verifying CA cert + decoy page)..."
AGENT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $DEV_AGENT")"
[ -n "$AGENT_IP" ] || fail "failed to get $DEV_AGENT container IP"

DECOY_RESP="$(remote "docker run --rm --name $CURL_CONT --network $DEV_NET \
  -v \"\$(pwd)/$RS1_DIR/ca.pem:/certs/ca.pem:ro\" \
  curlimages/curl:8.11.1 -fsSi --max-time 15 --tlsv1.3 --http2 \
  --cacert /certs/ca.pem \
  --resolve ${DOMAIN}:${INBOUND_PORT}:${AGENT_IP} \
  https://${DOMAIN}:${INBOUND_PORT}/")" || fail "direct HTTPS probe to self-steal decoy failed"

printf '%s' "$DECOY_RESP" | grep -iq '^server: *caddy' || fail "expected Server: Caddy header in decoy response: $DECOY_RESP"
if printf '%s' "$DECOY_RESP" | grep -iqE 'zproxy|nginx'; then
  fail "decoy response must not mention zproxy or nginx: $DECOY_RESP"
fi
echo "  direct TLS 1.3 + H2 probe verified cert ($DOMAIN) and Caddy decoy OK!"

echo "[6/6] Deleting inbound and verifying decoy site stops cleanly..."
remote "curl -fsS -X DELETE -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' $BASE_URL/api/inbounds/$INB_ID >/dev/null"
wait_applied "$NODE_ID" 2 || fail "agent did not apply inbound deletion"
remote "docker logs $DEV_AGENT 2>&1 | grep -q 'stopped local decoy site'" || fail "expected decoy site stopped log after deleting inbound"
echo "  decoy site stopped cleanly!"

echo "PASS"
