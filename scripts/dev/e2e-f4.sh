#!/usr/bin/env bash
# F4 IP 归属地端到端联调脚本（本地执行，所有操作通过 SSH 在测试服务器上完成）。
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"

ADMIN_PASS="zproxy-e2e-pass-2026"
BASE_URL="http://127.0.0.1:${MASTER_PORT}"

fail() {
  echo "FAIL: $*" >&2
  echo "--- master logs ---" >&2
  remote "docker logs --tail 50 $DEV_MASTER 2>&1 || true" >&2
  exit 1
}

wait_master() {
  for i in $(seq 1 30); do
    if remote "curl -fsS $BASE_URL/healthz >/dev/null 2>&1"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "[1/5] Fetching pinned ipgeo datasets (with SHA-256 verification) & building master..."
"$(dirname "$0")/down.sh"
"$(dirname "$0")/sync.sh" >/dev/null
remote "rm -rf $DEVDATA/master $DEVDATA/cookies.txt $DEVDATA/ipgeo && mkdir -p $DEVDATA/master $DEVDATA/ipgeo"

# 在测试服务器上复用已缓存的 ipgeo 数据（若已有则跳过重复下载，否则运行 scripts/fetch-ipgeo.sh）
remote "
if [ -f .devdata/ipgeo-cache/ip2region_v4.xdb.gz ] && [ -f .devdata/ipgeo-cache/dbip-country-ipv4.csv.gz ] && [ -f .devdata/ipgeo-cache/dbip-country-ipv6.csv.gz ] && [ -f .devdata/ipgeo-cache/dbip-asn-ipv6.csv.gz ]; then
  cp .devdata/ipgeo-cache/*.gz $DEVDATA/ipgeo/
else
  sh scripts/fetch-ipgeo.sh $DEVDATA/ipgeo
  mkdir -p .devdata/ipgeo-cache
  cp $DEVDATA/ipgeo/*.gz .devdata/ipgeo-cache/
fi
du -sh $DEVDATA/ipgeo
ls -lh $DEVDATA/ipgeo
"

"$(dirname "$0")/build.sh" e2e-f4 >/dev/null
"$(dirname "$0")/up.sh" $DEV_MASTER
wait_master || fail "master did not become healthy"

setup_admin_from_logs "$DEV_MASTER" "$BASE_URL" "$ADMIN_PASS" || fail "setup admin from logs failed"
remote "curl -fsS -c $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}' $BASE_URL/api/auth/login >/dev/null"

echo "[2/5] Verifying GET /api/ipgeo/info (license & attribution)..."
INFO_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt $BASE_URL/api/ipgeo/info")"
echo "  info: $INFO_JSON"
printf '%s' "$INFO_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("available") is True, f"not available: {d}"
licenses = {s["key"]: s["license"] for s in d.get("sources", [])}
assert licenses.get("dbip_country") == "CC BY 4.0", f"bad dbip_country license: {licenses}"
assert licenses.get("ip2region") == "Apache-2.0", f"bad ip2region license: {licenses}"
assert licenses.get("dbip_asn") == "CC BY 4.0", f"bad dbip license: {licenses}"
' || fail "GET /api/ipgeo/info check failed"

echo "[3/5] Verifying POST /api/ipgeo/lookup (8.8.8.8, 1.1.1.1, 114.114.114.114, 2001:4860:4860::8888, private, invalid)..."
LOOKUP_JSON="$(remote "curl -fsS -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"ips\":[\"8.8.8.8\",\"1.1.1.1\",\"114.114.114.114\",\"2001:4860:4860::8888\",\"10.0.0.1\",\"100.64.1.1\",\"not-an-ip\"]}' \
  $BASE_URL/api/ipgeo/lookup")"
echo "  lookup: $LOOKUP_JSON"
printf '%s' "$LOOKUP_JSON" | python3 -c '
import json, sys
res = json.load(sys.stdin)["results"]
assert "not-an-ip" not in res, "invalid IP should be ignored"

r8 = res["8.8.8.8"]
assert r8["private"] is False and r8.get("country") and r8.get("asn") == 15169, f"8.8.8.8 bad: {r8}"

r1 = res["1.1.1.1"]
assert r1["private"] is False and r1.get("country") and r1.get("asn") == 13335, f"1.1.1.1 bad: {r1}"

r114 = res["114.114.114.114"]
assert r114["private"] is False and "中国" in r114.get("country", ""), f"114.114.114.114 bad: {r114}"

rv6 = res["2001:4860:4860::8888"]
assert rv6["private"] is False and rv6.get("country") and rv6.get("asn") == 15169, f"v6 bad: {rv6}"

assert res["10.0.0.1"]["private"] is True, "10.0.0.1 should be private"
assert res["100.64.1.1"]["private"] is True, "100.64.1.1 should be private"
' || fail "lookup assertions failed"

echo "[4/5] Verifying 501 IPs returns HTTP 400..."
CODE_501="$(remote "python3 -c 'import json; print(json.dumps({\"ips\": [f\"1.1.{i//256}.{i%256}\" for i in range(501)]}))' | \
  curl -sS -o /dev/null -w '%{http_code}' -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' -d @- $BASE_URL/api/ipgeo/lookup")"
echo "  501 IPs HTTP status: $CODE_501"
[ "$CODE_501" = "400" ] || fail "expected HTTP 400 for 501 IPs, got $CODE_501"

echo "[5/5] Deleting ipgeo data directory, restarting master, verifying HTTP 503 ipgeo_unavailable..."
remote "rm -rf $DEVDATA/ipgeo/*"
remote "docker restart $DEV_MASTER >/dev/null"
wait_master || fail "master did not restart cleanly without ipgeo data"

CODE_503="$(remote "curl -sS -o $DEVDATA/f4_503.json -w '%{http_code}' -b $DEVDATA/cookies.txt -H 'Content-Type: application/json' \
  -d '{\"ips\":[\"8.8.8.8\"]}' $BASE_URL/api/ipgeo/lookup")"
BODY_503="$(remote "cat $DEVDATA/f4_503.json && rm -f $DEVDATA/f4_503.json")"
echo "  after delete HTTP status: $CODE_503 $BODY_503"
[ "$CODE_503" = "503" ] || fail "expected HTTP 503 when ipgeo dir empty, got $CODE_503"
printf '%s' "$BODY_503" | grep -q "ipgeo_unavailable" || fail "expected ipgeo_unavailable error code"

echo "PASS"
