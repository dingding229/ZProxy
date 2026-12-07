#!/usr/bin/env bash
# Cloudflare DNS-01 真实凭据连通性验证脚本（默认不随 e2e 自动执行）。
# 用法：
#   TOKEN_FILE=/path/to/cf_token DOMAIN=test.example.com [BASE_URL=http://127.0.0.1:18080] [ISSUE_STAGING=1] \
#     scripts/dev/e4-cloudflare-check.sh
#
# 安全约定：
# - Token 从 TOKEN_FILE 读取，不通过命令行参数传递，不回显到终端或日志。
# - 建议 Cloudflare Token 仅授予单个测试域名的 Zone.DNS:Edit（以及 Zone.Zone:Read）权限。
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:18080}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-}"
TOKEN_FILE="${TOKEN_FILE:-}"
DOMAIN="${DOMAIN:-}"
ISSUE_STAGING="${ISSUE_STAGING:-0}"

if [ -z "$TOKEN_FILE" ] || [ ! -r "$TOKEN_FILE" ]; then
  echo "Usage: TOKEN_FILE=/path/to/cf_token DOMAIN=sub.example.com ADMIN_PASS=... $0" >&2
  exit 1
fi
if [ -z "$DOMAIN" ]; then
  echo "DOMAIN is required (e.g. sub.example.com)" >&2
  exit 1
fi
if [ -z "$ADMIN_PASS" ]; then
  echo "ADMIN_PASS is required" >&2
  exit 1
fi

TMPDIR="$(mktemp -d)"
CRED_ID=""
cleanup() {
  if [ -n "$CRED_ID" ]; then
    curl -fsS -b "$TMPDIR/cookies.txt" -X DELETE -H 'Content-Type: application/json' "$BASE_URL/api/dns-credentials/$CRED_ID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

echo "[1/3] 登录主控 $BASE_URL …"
curl -fsS -c "$TMPDIR/cookies.txt" -H 'Content-Type: application/json' \
  -d "$(python3 -c 'import json,os; print(json.dumps({"username":os.environ["ADMIN_USER"],"password":os.environ["ADMIN_PASS"]}))')" \
  "$BASE_URL/api/auth/login" >/dev/null

echo "[2/3] 创建临时 Cloudflare DNS 凭据并验证 Token…"
CRED_NAME="cf-check-$(date +%s)"
python3 - "$TOKEN_FILE" "$CRED_NAME" >"$TMPDIR/cred.json" <<'PY'
import json, sys
tok = open(sys.argv[1]).read().strip()
print(json.dumps({"name": sys.argv[2], "provider": "cloudflare", "token": tok}))
PY

CRED_RESP="$(curl -fsS -b "$TMPDIR/cookies.txt" -X POST -H 'Content-Type: application/json' \
  --data-binary "@$TMPDIR/cred.json" "$BASE_URL/api/dns-credentials")"
rm -f "$TMPDIR/cred.json"
CRED_ID="$(printf '%s' "$CRED_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

VERIFY_RESP="$(curl -fsS -b "$TMPDIR/cookies.txt" -X POST -H 'Content-Type: application/json' "$BASE_URL/api/dns-credentials/$CRED_ID/verify")"
echo "Verify result: $VERIFY_RESP"
printf '%s' "$VERIFY_RESP" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("ok") is True, d
'

if [ "$ISSUE_STAGING" = "1" ]; then
  echo "[3/3] 使用 Let's Encrypt Staging 为 $DOMAIN 签发测试证书…"
  curl -fsS -b "$TMPDIR/cookies.txt" -X PUT -H 'Content-Type: application/json' \
    -d '{"directory_url":"https://acme-staging-v02.api.letsencrypt.org/directory","default_email":"ops@'"$DOMAIN"'"}' \
    "$BASE_URL/api/acme-settings" >/dev/null
  TASK_RESP="$(curl -fsS -b "$TMPDIR/cookies.txt" -X POST -H 'Content-Type: application/json' \
    -d '{"name":"staging-'"$(date +%s)"'","domains":["'"$DOMAIN"'"],"dns_credential_id":'"$CRED_ID"',"auto_renew":false}' \
    "$BASE_URL/api/certificates/acme")"
  TASK_ID="$(printf '%s' "$TASK_RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["task_id"])')"
  echo "Task started: $TASK_ID (polling up to 180s)..."
  for _ in $(seq 1 90); do
    TJ="$(curl -fsS -b "$TMPDIR/cookies.txt" "$BASE_URL/api/certificates/tasks/$TASK_ID")"
    ST="$(printf '%s' "$TJ" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("status",""))')"
    if [ "$ST" = "succeeded" ]; then
      echo "PASS: Staging certificate issued! $TJ"
      exit 0
    elif [ "$ST" = "failed" ]; then
      echo "FAIL: Staging issue failed: $TJ" >&2
      exit 1
    fi
    sleep 2
  done
  echo "FAIL: Staging issue timed out" >&2
  exit 1
else
  echo "[3/3] 跳过 Staging 签发（如需真实签发测试，请加 ISSUE_STAGING=1）"
  echo "PASS: Cloudflare Token 验证通过！"
fi
