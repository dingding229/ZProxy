#!/usr/bin/env bash
# BKR1 备份异地存放端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
# 在测试服务器启动临时 MinIO 容器（zproxy-minio-e2e），验证：
#   1. S3 远程配置保存、凭据/口令脱敏（***）与保留
#   2. 测试连接（写入并删除探测文件）
#   3. 手写 SigV4 加密上传（.db.gz.zenc）、列出远程备份与按保留份数清理旧远程备份
#   4. 从远程下载 → 流式解密 → 恢复数据库并验证数据回滚
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"
MINIO_IMAGE="cgr.dev/chainguard/minio:latest"
MINIO_CTN="zproxy-minio-e2e${SLOT_SUFFIX}"
MINIO_USER="zproxyminio"
MINIO_PASS="zproxyminiosecret"
BUCKET="zproxy-backups"
PASSPHRASE="e2e-bkr1-passphrase-2026"

cleanup_minio() {
  remote "docker rm -f $MINIO_CTN >/dev/null 2>&1 || true"
}
trap cleanup_minio EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  echo "--- minio logs ---" >&2
  remote "docker logs --tail 30 $MINIO_CTN 2>&1 || true" >&2
  exit 1
}

echo "[1/7] Cleaning previous env, building master binary, starting master..."
cleanup_minio
"$(dirname "$0")/down.sh"
remote "rm -rf $DEVDATA/master $DEVDATA/cookies.txt && mkdir -p $DEVDATA/master"
if ! remote "test -f web/dist/index.html"; then
  "$(dirname "$0")/web.sh" run build >/dev/null
fi
"$(dirname "$0")/build.sh" e2e-bkr1 >/dev/null
"$(dirname "$0")/up.sh" $DEV_MASTER

for i in $(seq 1 30); do
  if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then break; fi
  [ "$i" -eq 30 ] && fail "master did not become healthy"
  sleep 1
done

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

echo "[2/7] Starting temporary MinIO container ($MINIO_CTN) and creating bucket $BUCKET..."
remote "docker run -d --name $MINIO_CTN --network $DEV_NET \
  -e MINIO_ROOT_USER=$MINIO_USER -e MINIO_ROOT_PASSWORD=$MINIO_PASS \
  $MINIO_IMAGE server /tmp/minio-data >/dev/null"

MINIO_IP=""
for i in $(seq 1 30); do
  MINIO_IP="$(remote "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $MINIO_CTN" 2>/dev/null || true)"
  if [ -n "$MINIO_IP" ] && remote "curl -fsS http://$MINIO_IP:9000/minio/health/live >/dev/null 2>&1"; then
    break
  fi
  [ "$i" -eq 30 ] && fail "minio did not become healthy"
  sleep 1
done

# 用标准库 Python SigV4 创建测试 Bucket（无需额外拉取 mc 镜像）
remote "python3 - <<'PY'
import datetime, hashlib, hmac, urllib.request

host = '${MINIO_IP}:9000'
bucket = '${BUCKET}'
ak = '${MINIO_USER}'
sk = '${MINIO_PASS}'
region = 'us-east-1'
service = 's3'
now = datetime.datetime.now(datetime.timezone.utc)
amz_date = now.strftime('%Y%m%dT%H%M%SZ')
date_stamp = now.strftime('%Y%m%d')
empty_hash = hashlib.sha256(b'').hexdigest()

canonical_req = '\n'.join([
    'PUT',
    '/' + bucket,
    '',
    f'host:{host}\nx-amz-content-sha256:{empty_hash}\nx-amz-date:{amz_date}\n',
    'host;x-amz-content-sha256;x-amz-date',
    empty_hash,
])
scope = f'{date_stamp}/{region}/{service}/aws4_request'
sts = '\n'.join(['AWS4-HMAC-SHA256', amz_date, scope, hashlib.sha256(canonical_req.encode()).hexdigest()])

def sign(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()

k_signing = sign(sign(sign(sign(('AWS4' + sk).encode(), date_stamp), region), service), 'aws4_request')
sig = hmac.new(k_signing, sts.encode(), hashlib.sha256).hexdigest()
auth = f'AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}'

req = urllib.request.Request(f'http://{host}/{bucket}', method='PUT')
req.add_header('Host', host)
req.add_header('X-Amz-Date', amz_date)
req.add_header('X-Amz-Content-Sha256', empty_hash)
req.add_header('Authorization', auth)
with urllib.request.urlopen(req, timeout=10) as resp:
    assert resp.status in (200, 204), f'unexpected status {resp.status}'
PY"
echo "  MinIO ready with bucket $BUCKET"

echo "[3/7] Configuring S3 remote backup settings & verifying *** secret masking..."
PUT_RES="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"enabled\":true,\"type\":\"s3\",\"endpoint\":\"http://$MINIO_CTN:9000\",\"region\":\"us-east-1\",\"bucket\":\"$BUCKET\",\"path\":\"prod/zproxy\",\"path_style\":true,\"access_key\":\"$MINIO_USER\",\"secret_key\":\"$MINIO_PASS\",\"passphrase\":\"$PASSPHRASE\",\"keep\":2,\"allow_private_ip\":true}' \
  $BASE_URL/api/backups/remote/settings")"
printf '%s' "$PUT_RES" | grep -q "$MINIO_PASS" && fail "secret_key leaked in API response"
printf '%s' "$PUT_RES" | grep -q "$PASSPHRASE" && fail "passphrase leaked in API response"
printf '%s' "$PUT_RES" | grep -q '"secret_key":"\*\*\*"' || fail "secret_key not masked as ***: $PUT_RES"
printf '%s' "$PUT_RES" | grep -q '"passphrase":"\*\*\*"' || fail "passphrase not masked as ***: $PUT_RES"

# 提交 *** 保持原凭据不改
remote "curl -fsS -b $DEVDATA/cookies.txt -X PUT -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"secret_key\":\"***\",\"passphrase\":\"***\"}' \
  $BASE_URL/api/backups/remote/settings >/dev/null"

echo "[4/7] Testing S3 connection (write & delete probe file)..."
TEST_RES="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{}' $BASE_URL/api/backups/remote/test")"
printf '%s' "$TEST_RES" | grep -q '"ok":true' || fail "remote test failed: $TEST_RES"
echo "  S3 connection test OK: $TEST_RES"

echo "[5/7] Creating marker user, backing up, uploading to MinIO, and verifying keep=2 retention..."
U_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"bkr1-sentinel-user\"}' $BASE_URL/api/users")"
SENTINEL_UID="$(printf '%s' "$U_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

BK1="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{}' $BASE_URL/api/backups" | python3 -c 'import json,sys; print(json.load(sys.stdin)["file"]["name"])')"
remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"$BK1\"}' $BASE_URL/api/backups/remote/upload >/dev/null"

sleep 2
BK2="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{}' $BASE_URL/api/backups" | python3 -c 'import json,sys; print(json.load(sys.stdin)["file"]["name"])')"
remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"$BK2\"}' $BASE_URL/api/backups/remote/upload >/dev/null"

sleep 2
BK3="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' -d '{}' $BASE_URL/api/backups" | python3 -c 'import json,sys; print(json.load(sys.stdin)["file"]["name"])')"
remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"$BK3\"}' $BASE_URL/api/backups/remote/upload >/dev/null"

REMOTE_LIST="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/backups/remote/files")"
REMOTE_TARGET="$(printf '%s' "$REMOTE_LIST" | python3 -c '
import json, sys
files = json.load(sys.stdin).get("files") or []
assert len(files) == 2, f"expected 2 remote files after keep=2 prune, got {len(files)}: {files}"
assert all(f["name"].endswith(".db.gz.zenc") for f in files), f"unexpected remote names: {files}"
print(files[0]["name"])
')" || fail "remote list/retention verification failed: $REMOTE_LIST"
echo "  remote list & keep=2 retention OK, latest=$REMOTE_TARGET"

echo "[6/7] Deleting sentinel user, then restoring from encrypted remote backup ($REMOTE_TARGET)..."
remote "curl -fsS -b $DEVDATA/cookies.txt -X DELETE -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' $BASE_URL/api/users/$SENTINEL_UID >/dev/null"
USERS_AFTER_DEL="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users")"
printf '%s' "$USERS_AFTER_DEL" | grep -q "bkr1-sentinel-user" && fail "sentinel user should be deleted before restore"

RESTORE_RES="$(remote "curl -fsS -b $DEVDATA/cookies.txt -X POST -H 'Content-Type: application/json' -H 'X-ZProxy-Request: 1' \
  -d '{\"name\":\"$REMOTE_TARGET\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/backups/remote/restore")"
printf '%s' "$RESTORE_RES" | grep -q '"ok":true' || fail "remote restore failed: $RESTORE_RES"

echo "[7/7] Re-authenticating and verifying sentinel user restored from remote encrypted backup..."
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"
USERS_AFTER_RESTORE="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/users")"
printf '%s' "$USERS_AFTER_RESTORE" | grep -q "bkr1-sentinel-user" || fail "sentinel user missing after remote restore: $USERS_AFTER_RESTORE"

echo "PASS: BKR1 remote backup (MinIO S3 + SigV4 + AES-256-GCM/scrypt + retention + restore) all checks passed!"
