#!/usr/bin/env bash
# 构建前获取官方 snell-server v5.0.1 / v6.0.0（linux amd64 / aarch64）并校验 SHA-256。
# 用法: scripts/fetch-snell.sh [输出目录]
# 默认输出目录: internal/agent/snell/bundled/bin
set -euo pipefail

OUT_DIR="${1:-internal/agent/snell/bundled/bin}"

SNELL_V5_VER="v5.0.1"
SNELL_V6_VER="v6.0.0"

# 与 install-agent.sh.tmpl 保持一致的官方发布包 SHA-256
SHA_V5_AMD64="9bea1c2b9e35b73b31634856c04d18c393072b9e5dcde6a32781d8b8f908c539"
SHA_V6_AMD64="8a9c4463ca87cfa5eaa37c6af0d37ab93ea275aa12391985bb2a375ca3abd7f2"
SHA_V5_ARM64="2f178bf5ac468ce1a130454efa40a0603fbbe4e47ecc4880a989f4abc7f824cf"
SHA_V6_ARM64="a0b2915cbc77dc3baf8fa069e741c20808d8a10c3a8a93e709a0a580645c3bd7"

if ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl is required" >&2
  exit 1
fi
if ! command -v unzip >/dev/null 2>&1; then
  echo "ERROR: unzip is required" >&2
  exit 1
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "ERROR: sha256sum or shasum is required" >&2
    exit 1
  fi
}

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

fetch_one() {
  local goarch="$1"
  local snell_arch="$2"
  local ver="$3"
  local bin_name="$4"
  local expected_sha="$5"

  local dest_dir="${OUT_DIR}/linux_${goarch}"
  local dest_bin="${dest_dir}/${bin_name}"
  local marker="${dest_bin}.zip.sha256"

  mkdir -p "$dest_dir"
  if [ -x "$dest_bin" ] && [ -f "$marker" ] && [ "$(cat "$marker")" = "$expected_sha" ]; then
    echo "cached: ${dest_bin} (${ver} ${snell_arch})"
    return 0
  fi

  local url="https://dl.nssurge.com/snell/snell-server-${ver}-linux-${snell_arch}.zip"
  local zip_path="${WORK_DIR}/${goarch}-${bin_name}.zip"
  local unpack_dir="${WORK_DIR}/${goarch}-${bin_name}"

  echo "downloading: ${url}"
  curl -fsSL "$url" -o "$zip_path"

  local got_sha
  got_sha="$(sha256_file "$zip_path")"
  if [ "$got_sha" != "$expected_sha" ]; then
    echo "ERROR: SHA-256 mismatch for ${url} (expected ${expected_sha}, got ${got_sha})" >&2
    exit 1
  fi

  mkdir -p "$unpack_dir"
  unzip -qo "$zip_path" -d "$unpack_dir"
  if [ ! -f "${unpack_dir}/snell-server" ]; then
    echo "ERROR: snell-server binary not found inside ${url}" >&2
    exit 1
  fi

  chmod 0755 "${unpack_dir}/snell-server"
  mv -f "${unpack_dir}/snell-server" "${dest_bin}.tmp"
  mv -f "${dest_bin}.tmp" "$dest_bin"
  printf '%s' "$expected_sha" > "$marker"
  echo "verified: ${dest_bin} (zip sha256=${got_sha})"
}

fetch_one "amd64" "amd64"   "$SNELL_V5_VER" "snell-server-v5" "$SHA_V5_AMD64"
fetch_one "amd64" "amd64"   "$SNELL_V6_VER" "snell-server-v6" "$SHA_V6_AMD64"
fetch_one "arm64" "aarch64" "$SNELL_V5_VER" "snell-server-v5" "$SHA_V5_ARM64"
fetch_one "arm64" "aarch64" "$SNELL_V6_VER" "snell-server-v6" "$SHA_V6_ARM64"
