#!/usr/bin/env bash
# E4 证书管理（证书库 + ACME DNS-01 Pebble + 热重载 + 409 引用保护 + Hysteria2 上传证书）端到端联调脚本。
# 所有容器以 zproxy-e4- 前缀命名，退出时自动清理。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
PEBBLE_IMAGE="ghcr.io/letsencrypt/pebble:2.7.0"
CHALLTESTSRV_IMAGE="ghcr.io/letsencrypt/pebble-challtestsrv:2.7.0"
SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.12.12"
HYSTERIA_IMAGE="tobyxdd/hysteria:v2.14.0"
TROJAN_PORT=18105
HY2_PORT=18106

cleanup() {
  remote "docker rm -f zproxy-e4-pebble${SLOT_SUFFIX} zproxy-e4-challtestsrv${SLOT_SUFFIX} zproxy-e4-singbox${SLOT_SUFFIX} zproxy-e4-hy2${SLOT_SUFFIX} zproxy-e4-probe${SLOT_SUFFIX} >/dev/null 2>&1 || true"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- agent logs ---" >&2
  remote "docker logs --tail 50 $DEV_AGENT 2>&1 || true" >&2
  echo "--- pebble logs ---" >&2
  remote "docker logs --tail 30 zproxy-e4-pebble${SLOT_SUFFIX} 2>&1 || true" >&2
  echo "--- singbox logs ---" >&2
  remote "docker logs --tail 30 zproxy-e4-singbox${SLOT_SUFFIX} 2>&1 || true" >&2
  echo "--- hy2 logs ---" >&2
  remote "docker logs --tail 30 zproxy-e4-hy2${SLOT_SUFFIX} 2>&1 || true" >&2
  exit 1
}

wait_applied() {
  local node_id="$1"
  local min_rev="${2:-1}"
  for _ in $(seq 1 30); do
    local nj
    nj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$node_id")"
    if printf '%s' "$nj" | python3 -c "
import json, sys
d = json.load(sys.stdin)
rev = d.get('revision', 0)
app = d.get('applied_rev', 0)
sys.exit(0 if rev >= $min_rev and app == rev else 1)
"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

poll_task() {
  local task_id="$1"
  for _ in $(seq 1 60); do
    local tj
    tj="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/certificates/tasks/$task_id")"
    local status
    status="$(printf '%s' "$tj" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("status",""))')"
    if [ "$status" = "succeeded" ]; then
      printf '%s' "$tj"
      return 0
    fi
    if [ "$status" = "failed" ]; then
      echo "Task failed: $tj" >&2
      return 1
    fi
    sleep 1
  done
  echo "Task timeout: $task_id" >&2
  return 1
}

probe_tls_fingerprint() {
  local host="$1" port="$2" sni="$3"
  remote "docker run --rm --name zproxy-e4-probe${SLOT_SUFFIX} --network $DEV_NET -v \$(pwd)/$DEVDATA/e4/pebble-root.pem:/ca.pem:ro $NODE_IMAGE node -e '
const tls = require(\"node:tls\");
const fs = require(\"node:fs\");
const sock = tls.connect({
  host: \"$host\",
  port: $port,
  servername: \"$sni\",
  ca: [fs.readFileSync(\"/ca.pem\")],
  rejectUnauthorized: true
}, () => {
  const cert = sock.getPeerCertificate();
  if (!cert || !cert.fingerprint256) { console.error(\"no peer cert\"); process.exit(2); }
  console.log(cert.fingerprint256.replace(/:/g, \"\").toLowerCase());
  sock.end();
});
sock.on(\"error\", (e) => { console.error(e.message); process.exit(1); });
'"
}

echo "[1/8] 构建 master & agent 二进制并清理旧环境…"
"$(dirname "$0")/build.sh" dev
"$(dirname "$0")/down.sh"
cleanup
remote "rm -rf $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/e4 && mkdir -p $DEVDATA/master $DEVDATA/agent $DEVDATA/agent-data $DEVDATA/e4"

echo "[2/8] 启动 Pebble + pebble-challtestsrv 并导出 CA 证书…"
remote "docker network inspect $DEV_NET >/dev/null 2>&1 || docker network create $DEV_NET"
remote "docker run -d --name zproxy-e4-challtestsrv${SLOT_SUFFIX} --network $DEV_NET $CHALLTESTSRV_IMAGE \
  -defaultIPv6 '' -defaultIPv4 127.0.0.1 -http01 '' -tlsalpn01 '' -dns01 ':8053' -management ':8055'"
remote "docker run -d --name zproxy-e4-pebble${SLOT_SUFFIX} --network $DEV_NET --network-alias pebble \
  -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
  $PEBBLE_IMAGE -config /test/config/pebble-config.json -dnsserver zproxy-e4-challtestsrv${SLOT_SUFFIX}:8053"

# 等待 Pebble 启动并提取：
# 1) Pebble HTTPS API CA (/test/certs/pebble.minica.pem) -> 给 master 信任 ACME 接口
# 2) Pebble 签发证书的 Root CA (https://zproxy-e4-pebble${SLOT_SUFFIX}:15000/roots/0) -> 给 sing-box 严格校验证书
remote "docker cp zproxy-e4-pebble${SLOT_SUFFIX}:/test/certs/pebble.minica.pem $DEVDATA/master/pebble.minica.pem"
for _ in $(seq 1 30); do
  if remote "docker run --rm --network $DEV_NET curlimages/curl:8.12.1 -fsSk https://zproxy-e4-pebble${SLOT_SUFFIX}:15000/roots/0 > $DEVDATA/e4/pebble-root.pem 2>/dev/null"; then
    break
  fi
  sleep 1
done
remote "test -s $DEVDATA/e4/pebble-root.pem" || fail "failed to fetch pebble issued root CA"

echo "[3/8] 启动 master (开启 challtestsrv + Pebble CA) 与 agent…"
ZPROXY_ACME_ALLOW_CHALLTESTSRV=true \
ZPROXY_ACME_CA_CERT=/var/lib/zproxy/pebble.minica.pem \
  "$(dirname "$0")/up.sh" $DEV_MASTER

for _ in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  sleep 1
done
remote "curl -fsS $BASE_URL/healthz >/dev/null" || fail "master healthz failed"

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' \
  $BASE_URL/api/auth/login >/dev/null" || fail "admin login failed"

NODE_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e4-node\",\"address\":\"$DEV_AGENT\"}' \
  $BASE_URL/api/nodes")"
NODE_ID="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"]["id"])')"
NODE_TOKEN="$(printf '%s' "$NODE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

remote "cat > $DEVDATA/agent/config.yaml <<EOF
master_url: http://$DEV_MASTER:8080
token: $NODE_TOKEN
data_dir: /var/lib/zproxy-agent
EOF"

ZPROXY_ACME_ALLOW_CHALLTESTSRV=true \
ZPROXY_ACME_CA_CERT=/var/lib/zproxy/pebble.minica.pem \
  "$(dirname "$0")/up.sh" $DEV_AGENT

for _ in $(seq 1 30); do
  ONLINE="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("online", False))')"
  if [ "$ONLINE" = "True" ]; then break; fi
  sleep 1
done
[ "$ONLINE" = "True" ] || fail "agent did not come online"

USER_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"name\":\"e4user\"}' $BASE_URL/api/users")"
USER_ID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
USER_UUID="$(printf '%s' "$USER_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')"

echo "[4/8] 配置 Pebble ACME 目录与 challtestsrv DNS 凭据，签发 a.zproxy.test + *.zproxy.test…"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"directory_url\":\"https://pebble:14000/dir\",\"default_email\":\"e4@zproxy.test\"}' \
  $BASE_URL/api/acme-settings >/dev/null" || fail "put acme settings failed"

CRED_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  -d '{\"name\":\"pebble-dns\",\"provider\":\"challtestsrv\",\"token\":\"http://zproxy-e4-challtestsrv${SLOT_SUFFIX}:8055\"}' \
  $BASE_URL/api/dns-credentials")"
CRED_ID="$(printf '%s' "$CRED_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

ISSUE_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  -d '{\"name\":\"wildcard-zproxy\",\"domains\":[\"a.zproxy.test\",\"*.zproxy.test\"],\"dns_credential_id\":'$CRED_ID',\"auto_renew\":true}' \
  $BASE_URL/api/certificates/acme")"
ISSUE_TASK="$(printf '%s' "$ISSUE_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["task_id"])')"
echo "  ACME 签发任务已提交: $ISSUE_TASK"

TASK_DONE="$(poll_task "$ISSUE_TASK")" || fail "ACME issue task failed"
CERT_ID="$(printf '%s' "$TASK_DONE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["cert_id"])')"
CERT_DETAIL="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/certificates/$CERT_ID")"
FP_BEFORE="$(printf '%s' "$CERT_DETAIL" | python3 -c 'import json,sys; print(json.load(sys.stdin)["fingerprint_sha256"])')"
echo "  签发成功: cert_id=$CERT_ID fingerprint=$FP_BEFORE"
if printf '%s' "$CERT_DETAIL" | grep -q "PRIVATE KEY"; then
  fail "private key leaked in certificate detail response"
fi

echo "[5/8] 创建引用 cert_id 的 Trojan TLS 入站，使用 sing-box 严格信任 Pebble Root CA（无 insecure）验证代理连通…"
INB_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  -d '{\"tag\":\"tr-e4\",\"protocol\":\"trojan\",\"port\":$TROJAN_PORT,\"settings\":{\"transport\":{\"type\":\"tcp\"},\"security\":{\"type\":\"tls\",\"cert_id\":$CERT_ID}}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds")"
E4_PLAN_ID="$(bind_all_sub_nodes_plan "$BASE_URL" "$DEVDATA/cookies.txt" "e2e-e4-plan" "$USER_ID")"
printf '%s' "$INB_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
ref = d.get('cert_ref')
assert ref and ref['id'] == $CERT_ID and ref['name'] == 'wildcard-zproxy', f'bad cert_ref: {ref}'
" || fail "inbound cert_ref assertion failed: $INB_JSON"

wait_applied "$NODE_ID" 1 || fail "agent did not apply Trojan inbound"

LIVE_FP_BEFORE="$(probe_tls_fingerprint $DEV_AGENT "$TROJAN_PORT" a.zproxy.test)" || fail "TLS probe before renew failed"
[ "$LIVE_FP_BEFORE" = "$FP_BEFORE" ] || fail "TLS fingerprint mismatch before renew: live=$LIVE_FP_BEFORE db=$FP_BEFORE"
echo "  TLS 严格校验通过，节点呈现证书指纹与库一致: $LIVE_FP_BEFORE"

remote "cat > $DEVDATA/e4/singbox.json <<EOF
{
  \"log\": { \"level\": \"warn\" },
  \"inbounds\": [
    { \"type\": \"socks\", \"tag\": \"socks-in\", \"listen\": \"0.0.0.0\", \"listen_port\": 10808 }
  ],
  \"outbounds\": [
    {
      \"type\": \"trojan\",
      \"tag\": \"proxy\",
      \"server\": \"$DEV_AGENT\",
      \"server_port\": $TROJAN_PORT,
      \"password\": \"$USER_UUID\",
      \"tls\": {
        \"enabled\": true,
        \"server_name\": \"a.zproxy.test\",
        \"certificate_path\": \"/etc/sing-box/pebble-root.pem\"
      }
    }
  ]
}
EOF"
remote "docker run -d --name zproxy-e4-singbox${SLOT_SUFFIX} --network $DEV_NET \
  -v \$(pwd)/$DEVDATA/e4/singbox.json:/etc/sing-box/config.json:ro \
  -v \$(pwd)/$DEVDATA/e4/pebble-root.pem:/etc/sing-box/pebble-root.pem:ro \
  $SINGBOX_IMAGE run -c /etc/sing-box/config.json"
sleep 2

remote "docker run --rm --network $DEV_NET curlimages/curl:8.12.1 \
  -fsS --max-time 15 --socks5-hostname zproxy-e4-singbox${SLOT_SUFFIX}:10808 https://example.com >/dev/null" \
  || fail "sing-box Trojan proxy request failed before renew"
echo "  sing-box Trojan 严格 CA 校验代理转发通过"

echo "[6/8] 手动触发证书续期，验证指纹变更与节点热重载…"
REV_BEFORE="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
RENEW_RESP="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' $BASE_URL/api/certificates/$CERT_ID/renew")"
RENEW_TASK="$(printf '%s' "$RENEW_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["task_id"])')"
poll_task "$RENEW_TASK" >/dev/null || fail "ACME renew task failed"

FP_AFTER="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/certificates/$CERT_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["fingerprint_sha256"])')"
[ "$FP_AFTER" != "$FP_BEFORE" ] || fail "fingerprint did not change after renew"
wait_applied "$NODE_ID" "$((REV_BEFORE + 1))" || fail "agent did not apply renewed cert revision"

LIVE_FP_AFTER="$(probe_tls_fingerprint $DEV_AGENT "$TROJAN_PORT" a.zproxy.test)" || fail "TLS probe after renew failed"
[ "$LIVE_FP_AFTER" = "$FP_AFTER" ] || fail "live TLS fingerprint did not update: live=$LIVE_FP_AFTER db=$FP_AFTER"
echo "  热重载成功，新 TLS 证书指纹生效: $LIVE_FP_AFTER"

remote "docker run --rm --network $DEV_NET curlimages/curl:8.12.1 \
  -fsS --max-time 15 --socks5-hostname zproxy-e4-singbox${SLOT_SUFFIX}:10808 https://example.com >/dev/null" \
  || fail "sing-box Trojan proxy request failed after renew"

echo "[7/8] 验证删除被引用证书返回 409 cert_in_use…"
DEL_CODE="$(remote "curl -sS -o $DEVDATA/e4/del409.json -w '%{http_code}' -b $DEVDATA/cookies.txt -X DELETE -H 'Content-Type: application/json' $BASE_URL/api/certificates/$CERT_ID")"
DEL_BODY="$(remote "cat $DEVDATA/e4/del409.json")"
[ "$DEL_CODE" = "409" ] || fail "expected 409 on delete referenced cert, got $DEL_CODE: $DEL_BODY"
printf '%s' "$DEL_BODY" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("error", {}).get("code") == "cert_in_use", d
inbs = d.get("inbounds", [])
assert any(i.get("tag") == "tr-e4" for i in inbs), d
' || fail "409 body assertion failed: $DEL_BODY"
echo "  409 cert_in_use 引用保护验证通过"

echo "[8/8] 上传自签证书到证书库，并创建 Hysteria2 入站引用 cert_id 验证官方客户端连通…"
remote "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout $DEVDATA/e4/hy2.key -out $DEVDATA/e4/hy2.crt -days 30 \
  -subj '/CN=hy2.e4.test' -addext 'subjectAltName=DNS:hy2.e4.test'"

UPLOAD_PAYLOAD="$(remote "python3 -c '
import json
print(json.dumps({
  \"name\": \"hy2-uploaded\",
  \"cert_pem\": open(\"$DEVDATA/e4/hy2.crt\").read(),
  \"key_pem\": open(\"$DEVDATA/e4/hy2.key\").read()
}))
'")"
UP_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  -d $(printf %q "$UPLOAD_PAYLOAD") $BASE_URL/api/certificates/upload")"
HY2_CERT_ID="$(printf '%s' "$UP_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

REV_BEFORE_HY2="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/nodes/$NODE_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin)["revision"])')"
remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' \
  -d '{\"tag\":\"hy2-e4\",\"protocol\":\"hysteria2\",\"port\":$HY2_PORT,\"settings\":{\"cert_id\":$HY2_CERT_ID}}' \
  $BASE_URL/api/nodes/$NODE_ID/inbounds >/dev/null" || fail "create hysteria2 inbound with cert_id failed"
ALL_SN_E4="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/sub-nodes" | python3 -c 'import json,sys; print(json.dumps([x["id"] for x in json.load(sys.stdin).get("sub_nodes", [])]))')"
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' \
  -d '{\"sub_node_ids\":$ALL_SN_E4}' $BASE_URL/api/plans/$E4_PLAN_ID >/dev/null"
wait_applied "$NODE_ID" "$((REV_BEFORE_HY2 + 1))" || fail "agent did not apply hysteria2 inbound"

remote "cat > $DEVDATA/e4/hy2-client.yaml <<EOF
server: $DEV_AGENT:$HY2_PORT
auth: \"$USER_UUID\"
tls:
  sni: hy2.e4.test
  ca: /etc/hysteria/hy2.crt
socks5:
  listen: 0.0.0.0:10809
EOF"
remote "docker run -d --name zproxy-e4-hy2${SLOT_SUFFIX} --network $DEV_NET \
  -v \$(pwd)/$DEVDATA/e4/hy2-client.yaml:/etc/hysteria/client.yaml:ro \
  -v \$(pwd)/$DEVDATA/e4/hy2.crt:/etc/hysteria/hy2.crt:ro \
  $HYSTERIA_IMAGE client -c /etc/hysteria/client.yaml"
sleep 2

remote "docker run --rm --network $DEV_NET curlimages/curl:8.12.1 \
  -fsS --max-time 15 --socks5-hostname zproxy-e4-hy2${SLOT_SUFFIX}:10809 https://example.com >/dev/null" \
  || fail "hysteria2 client proxy request failed"
echo "  Hysteria2 引用上传证书连通验证通过"

echo "PASS: E4 全部 8 步端到端联调通过！"
