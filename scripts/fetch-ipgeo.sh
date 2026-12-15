#!/bin/sh
# 下载固定版本的 ip2region xdb (v4/v6)、DB-IP Country Lite CSV (v4/v6) 与 DB-IP IP to ASN Lite CSV (v4/v6)，
# 校验 SHA-256 后以 gzip 压缩形式写入目标目录（默认 /usr/share/zproxy/ipgeo）。
set -eu

IP2REGION_BASE="https://raw.githubusercontent.com/lionsoul2014/ip2region/f1781b7f9b7a17c96246433d83804404f0a22120/data"
DBIP_COMMIT="12ef319c82cba6c079583a9317e2e96084fae1f6"
DBIP_ASN_BASE="https://raw.githubusercontent.com/sapics/ip-location-db/${DBIP_COMMIT}/dbip-asn"
DBIP_COUNTRY_BASE="https://raw.githubusercontent.com/sapics/ip-location-db/${DBIP_COMMIT}/dbip-country"

OUT_DIR="${1:-/usr/share/zproxy/ipgeo}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CHECKSUMS="${2:-$SCRIPT_DIR/../internal/master/ipgeo/checksums.txt}"

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
WORK="$(mktemp -d)"
cleanup() {
  rm -rf "$WORK"
  rm -f "$OUT_DIR"/.*.gz.tmp.$$
}
trap cleanup EXIT

fetch() {
  curl --fail --silent --show-error --location --proto '=https' --retry 3 --connect-timeout 15 --max-time 180 "$@"
}

cd "$WORK"
for family in 4 6; do
  fetch "$IP2REGION_BASE/ip2region_v${family}.xdb" -o "ip2region_v${family}.xdb"
  fetch "$DBIP_COUNTRY_BASE/dbip-country-ipv${family}.csv" -o "dbip-country-ipv${family}.csv"
  fetch "$DBIP_ASN_BASE/dbip-asn-ipv${family}.csv" -o "dbip-asn-ipv${family}.csv"
done

sha256sum -c "$CHECKSUMS"

for name in ip2region_v4.xdb ip2region_v6.xdb dbip-country-ipv4.csv dbip-country-ipv6.csv dbip-asn-ipv4.csv dbip-asn-ipv6.csv; do
  tmp="$OUT_DIR/.${name}.gz.tmp.$$"
  gzip -9n -c "$name" > "$tmp"
  gzip -t "$tmp"
  mv -f "$tmp" "$OUT_DIR/${name}.gz"
done

ls -lh "$OUT_DIR"
