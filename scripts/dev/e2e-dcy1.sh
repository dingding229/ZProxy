#!/usr/bin/env bash
# DCY1 Reality「偷自己」诱饵站点伪装改进（Caddy v2 + default/static/proxy 三模式）端到端联调脚本（支持多槽位并行）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-dcy1-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
XRAY_IMAGE="ghcr.io/xtls/xray-core:25.1.30"
UPSTREAM_IMAGE="nginx:1.27.5-alpine"
DOMAIN="dcy1.example.test"
INBOUND_PORT=18445
SHORT_ID="d1c2e3f4"
XRAY_CONT="zproxy-dcy1-xray${SLOT_SUFFIX}"
CURL_CONT="zproxy-dcy1-curl${SLOT_SUFFIX}"
UPSTREAM_CONT="zproxy-dcy1-upstream${SLOT_SUFFIX}"
DCY1_DIR="${DEVDATA}/dcy1"

cleanup() {
  remote "docker rm -f $XRAY_CONT $CURL_CONT $UPSTREAM_CONT >/dev/null 2>&1 || true"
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

probe_curl() {
  local extra_flags="$1"
  local path="${2:-/}"
  remote "docker run --rm --name $CURL_CONT --network $DEV_NET \
    -v \"\$(pwd)/$DCY1_DIR/ca.pem:/certs/ca.pem:ro\" \
    curlimages/curl:8.11.1 -sSi --max-time 15 $extra_flags \
    --cacert /certs/ca.pem \
    --resolve ${DOMAIN}:${INBOUND_PORT}:${AGENT_IP} \
    https://${DOMAIN}:${INBOUND_PORT}${path}"
}

assert_caddy_headers() {
  local resp="$1"
  local label="$2"
  printf '%s' "$resp" | grep -iq '^server: *caddy' || fail "$label: missing Server: Caddy header: $resp"
  if printf '%s' "$resp" | grep -iq '^alt-svc:'; then
    fail "$label: must not send Alt-Svc header: $resp"
  fi
  if printf '%s' "$resp" | grep -iq '^server:.*nginx'; then
    fail "$label: Server header must not mention nginx: $resp"
  fi
}

echo "[1/6] Cleaning slot $ZPROXY_SLOT, building binaries, starting master & agent..."
cleanup
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/cookies.txt $DCY1_DIR && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DCY1_DIR"
"$(dirname "$0")/build.sh" e2e-dcy1 >/dev/null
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
  -d '{\"name\":\"DCY1-Node-01\",\"address\":\"$DEV_AGENT\"}' $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$CREATE_NODE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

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
  if printf '%s' "$NJ" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("online") else 1)'; then
    break
  fi
  [ "$i" -eq 30 ] && fail "agent did not come online: $NJ"
  sleep 1
done
echo "  agent online!"

AGENT_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $DEV_AGENT")"
[ -n "$AGENT_IP" ] || fail "failed to get $DEV_AGENT container IP"

echo "[2/6] Generating self-signed CA + leaf cert for $DOMAIN and uploading..."
remote "openssl ecparam -name prime256v1 -genkey -noout -out $DCY1_DIR/ca.key && \
  openssl req -x509 -new -nodes -key $DCY1_DIR/ca.key -sha256 -days 30 -subj '/CN=DCY1 Test CA' \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -out $DCY1_DIR/ca.pem && \
  openssl ecparam -name prime256v1 -genkey -noout -out $DCY1_DIR/leaf.key && \
  openssl req -new -key $DCY1_DIR/leaf.key -subj '/CN=$DOMAIN' -out $DCY1_DIR/leaf.csr && \
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' '$DOMAIN' > $DCY1_DIR/ext.cnf && \
  openssl x509 -req -in $DCY1_DIR/leaf.csr -CA $DCY1_DIR/ca.pem -CAkey $DCY1_DIR/ca.key -CAcreateserial \
    -out $DCY1_DIR/leaf.pem -days 30 -sha256 -extfile $DCY1_DIR/ext.cnf >/dev/null 2>&1"

CERT_ID="$(remote "DCY1_DIR=$DCY1_DIR BASE_URL=$BASE_URL DEVDATA=$DEVDATA python3 - <<'PY'
import json, os, subprocess
d = os.environ['DCY1_DIR']
cert_pem = open(os.path.join(d, 'leaf.pem')).read().strip() + '\n' + open(os.path.join(d, 'ca.pem')).read().strip() + '\n'
key_pem = open(os.path.join(d, 'leaf.key')).read()
body = json.dumps({'name': 'dcy1-cert', 'cert_pem': cert_pem, 'key_pem': key_pem}).encode()
out = subprocess.check_output([
    'curl', '-fsS', '-b', os.environ['DEVDATA'] + '/cookies.txt',
    '-H', 'Content-Type: application/json', '-H', 'X-ZProxy-Request: 1',
    '-d', body.decode(), os.environ['BASE_URL'] + '/api/certificates/upload'
])
print(json.loads(out)['id'])
PY")"
[ -n "$CERT_ID" ] || fail "failed to upload cert"

USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"dcy1-user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_UUID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"

KP_JSON="$(remote "curl -fsS -X POST -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{}' $BASE_URL/api/inbounds/reality-keypair")"
PRIV_KEY="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["private_key"])')"
PUB_KEY="$(printf '%s' "$KP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')"

echo "[3/6] Creating self-steal inbound (default mode) and probing TLS 1.2, HTTP/1.1, HTTP/2..."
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
          \"short_ids\":[\"$SHORT_ID\"],
          \"decoy_mode\":\"default\"
        }
      }
    }
  }' $BASE_URL/api/nodes/$NODE_ID/inbounds")"
INB_ID="$(printf '%s' "$INB_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-dcy1-plan" "$USER_ID" >/dev/null
wait_applied "$NODE_ID" 1 || fail "agent did not apply default mode inbound"

R_TLS12="$(probe_curl "--tlsv1.2 --tls-max 1.2" "/")" || fail "default TLS 1.2 probe failed"
printf '%s' "$R_TLS12" | head -n 1 | grep -q ' 200' || fail "default TLS 1.2 expected 200: $R_TLS12"
assert_caddy_headers "$R_TLS12" "default/tls1.2"

R_H1="$(probe_curl "--http1.1" "/")" || fail "default HTTP/1.1 probe failed"
printf '%s' "$R_H1" | head -n 1 | grep -q 'HTTP/1\.1 200' || fail "default HTTP/1.1 expected HTTP/1.1 200: $R_H1"
assert_caddy_headers "$R_H1" "default/http1.1"

R_H2="$(probe_curl "--http2" "/")" || fail "default HTTP/2 probe failed"
printf '%s' "$R_H2" | head -n 1 | grep -q 'HTTP/2 200' || fail "default HTTP/2 expected HTTP/2 200: $R_H2"
assert_caddy_headers "$R_H2" "default/http2"
echo "  default mode passed TLS 1.2, HTTP/1.1, HTTP/2 probes with Server: Caddy!"

echo "[4/6] Switching to static mode and verifying content, no dir listing, symlink protection..."
remote "mkdir -p $DEVDATA/agent-data/decoy-static/sub && \
  printf '<!doctype html><h1>DCY1-STATIC-OK</h1>' > $DEVDATA/agent-data/decoy-static/index.html && \
  printf 'hidden' > $DEVDATA/agent-data/decoy-static/sub/a.txt && \
  ln -sf /etc/hostname $DEVDATA/agent-data/decoy-static/escape.txt"

remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{
    \"port\":$INBOUND_PORT,
    \"enabled\":true,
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
          \"short_ids\":[\"$SHORT_ID\"],
          \"decoy_mode\":\"static\",
          \"decoy_static_dir\":\"/var/lib/zproxy-agent/decoy-static\"
        }
      }
    }
  }' $BASE_URL/api/inbounds/$INB_ID >/dev/null"
wait_applied "$NODE_ID" 2 || fail "agent did not apply static mode"

R_STATIC="$(probe_curl "--http2" "/")" || fail "static HTTP/2 probe failed"
assert_caddy_headers "$R_STATIC" "static/http2"
printf '%s' "$R_STATIC" | grep -Fq 'DCY1-STATIC-OK' || fail "static body mismatch: $R_STATIC"

R_STATIC_TLS12="$(probe_curl "--tlsv1.2 --tls-max 1.2 --http1.1" "/")" || fail "static TLS1.2+H1 probe failed"
assert_caddy_headers "$R_STATIC_TLS12" "static/tls1.2+http1.1"
printf '%s' "$R_STATIC_TLS12" | grep -Fq 'DCY1-STATIC-OK' || fail "static TLS1.2 body mismatch: $R_STATIC_TLS12"

R_DIR="$(probe_curl "--http2" "/sub/")" || fail "static dir probe failed"
printf '%s' "$R_DIR" | head -n 1 | grep -q ' 404' || fail "static dir without index expected 404: $R_DIR"
assert_caddy_headers "$R_DIR" "static/dir-404"

R_SYM="$(probe_curl "--http2" "/escape.txt")" || fail "static symlink probe failed"
printf '%s' "$R_SYM" | head -n 1 | grep -q ' 404' || fail "static symlink escape expected 404: $R_SYM"
echo "  static mode passed (HTML, TLS 1.2/H1/H2, no dir listing, symlink blocked)!"

echo "[5/6] Switching to proxy mode (upstream nginx) and verifying Server: Caddy rewrite..."
remote "mkdir -p $DCY1_DIR/upstream && printf 'DCY1-PROXY-UPSTREAM-OK\n' > $DCY1_DIR/upstream/index.html"
remote "docker run -d --name $UPSTREAM_CONT --network $DEV_NET \
  -v \"\$(pwd)/$DCY1_DIR/upstream:/usr/share/nginx/html:ro\" \
  $UPSTREAM_IMAGE >/dev/null"
sleep 1

remote "curl -fsS -X PUT -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{
    \"port\":$INBOUND_PORT,
    \"enabled\":true,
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
          \"short_ids\":[\"$SHORT_ID\"],
          \"decoy_mode\":\"proxy\",
          \"decoy_upstream\":\"http://$UPSTREAM_CONT:80\"
        }
      }
    }
  }' $BASE_URL/api/inbounds/$INB_ID >/dev/null"
wait_applied "$NODE_ID" 3 || fail "agent did not apply proxy mode"

R_PROXY="$(probe_curl "--http2" "/")" || fail "proxy HTTP/2 probe failed"
assert_caddy_headers "$R_PROXY" "proxy/http2"
printf '%s' "$R_PROXY" | grep -Fq 'DCY1-PROXY-UPSTREAM-OK' || fail "proxy body mismatch: $R_PROXY"

R_PROXY_TLS12="$(probe_curl "--tlsv1.2 --tls-max 1.2 --http1.1" "/")" || fail "proxy TLS 1.2 probe failed"
assert_caddy_headers "$R_PROXY_TLS12" "proxy/tls1.2"
printf '%s' "$R_PROXY_TLS12" | grep -Fq 'DCY1-PROXY-UPSTREAM-OK' || fail "proxy TLS 1.2 body mismatch: $R_PROXY_TLS12"
echo "  proxy mode passed (upstream nginx Server header rewritten to Caddy)!"

echo "[6/6] Verifying REALITY proxy connectivity via official Xray client..."
remote "cat > $DCY1_DIR/xray.json <<EOF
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
  -v \"\$(pwd)/$DCY1_DIR/xray.json:/etc/xray/config.json:ro\" \
  $XRAY_IMAGE run -c /etc/xray/config.json >/dev/null"
sleep 2

TRACE_OUT="$(remote "docker run --rm --name $CURL_CONT --network $DEV_NET curlimages/curl:8.11.1 \
  -fsS --max-time 20 --socks5-hostname $XRAY_CONT:10808 https://cloudflare.com/cdn-cgi/trace")" || fail "xray client proxy roundtrip failed"
printf '%s' "$TRACE_OUT" | grep -q '^ip=' || fail "unexpected trace output via proxy: $TRACE_OUT"
echo "  Xray VLESS+Reality+Vision roundtrip OK ($(printf '%s' "$TRACE_OUT" | grep '^ip='))"

echo "PASS"
