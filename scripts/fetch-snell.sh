#!/usr/bin/env bash
# 构建前获取官方 snell-server v5.0.1 / v6.0.0（linux amd64 / aarch64）与
# 最小 Debian 12 (bookworm) glibc 运行时（供 OpenWrt/musl 节点通过 ld-linux 运行 Snell），全部校验 SHA-256。
# 用法: scripts/fetch-snell.sh [输出目录]
# 默认输出目录: internal/agent/snell/bundled/bin
set -euo pipefail

OUT_DIR="${1:-internal/agent/snell/bundled/bin}"

SNELL_V5_VER="v5.0.1"
SNELL_V6_VER="v6.0.0"

# 官方发布包 SHA-256
SHA_V5_AMD64="9bea1c2b9e35b73b31634856c04d18c393072b9e5dcde6a32781d8b8f908c539"
SHA_V6_AMD64="8a9c4463ca87cfa5eaa37c6af0d37ab93ea275aa12391985bb2a375ca3abd7f2"
SHA_V5_ARM64="2f178bf5ac468ce1a130454efa40a0603fbbe4e47ecc4880a989f4abc7f824cf"
SHA_V6_ARM64="a0b2915cbc77dc3baf8fa069e741c20808d8a10c3a8a93e709a0a580645c3bd7"

# Debian 12 (bookworm) 官方最小 glibc 运行时包（LGPL-2.1+ / GPL-3.0+ with GCC Runtime Exception）
# 版本与源码归档见 docs/THIRD_PARTY.md
DEB_LIBC6_AMD64_URL="https://security.debian.org/debian-security/pool/updates/main/g/glibc/libc6_2.36-9+deb12u15_amd64.deb"
DEB_LIBC6_AMD64_SHA="292f3899f35d62b04d97a519d099ed474bcf8208b4c2a367a80ed577810c2064"
DEB_LIBGCC_AMD64_URL="https://deb.debian.org/debian/pool/main/g/gcc-12/libgcc-s1_12.2.0-14+deb12u1_amd64.deb"
DEB_LIBGCC_AMD64_SHA="3016e62cb4b7cd8038822870601f5ed131befe942774d0f745622cc77d8a88f7"
DEB_LIBSTDCXX_AMD64_URL="https://deb.debian.org/debian/pool/main/g/gcc-12/libstdc++6_12.2.0-14+deb12u1_amd64.deb"
DEB_LIBSTDCXX_AMD64_SHA="5cd3171216d4ab0fc911cfe9c35509bf2dd8f47761c43b7f6a4296701551a24d"

DEB_LIBC6_ARM64_URL="https://security.debian.org/debian-security/pool/updates/main/g/glibc/libc6_2.36-9+deb12u15_arm64.deb"
DEB_LIBC6_ARM64_SHA="dff0a62dbb82a2ddb37dfd8e5726e283aa69c8fae4863effb06256a3989d154d"
DEB_LIBGCC_ARM64_URL="https://deb.debian.org/debian/pool/main/g/gcc-12/libgcc-s1_12.2.0-14+deb12u1_arm64.deb"
DEB_LIBGCC_ARM64_SHA="576926b283613db80168ddf76380a3bd877602778cf0d226caa7bfbfa71eacf3"
DEB_LIBSTDCXX_ARM64_URL="https://deb.debian.org/debian/pool/main/g/gcc-12/libstdc++6_12.2.0-14+deb12u1_arm64.deb"
DEB_LIBSTDCXX_ARM64_SHA="26e138c677a985775331373828a6c286c551ff397cb735d00e2383cb273d1cb2"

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

unpack_upx_in_place() {
  local bin="$1"
  # 仅对 UPX 压缩过的二进制（含 UPX! 标记）执行解压，使其具有标准 ELF 动态段以支持 ld-linux 启动。
  if ! grep -qa 'UPX!' "$bin" 2>/dev/null; then
    return 0
  fi
  if command -v upx >/dev/null 2>&1; then
    upx -q -d "$bin"
    return 0
  fi
  if command -v docker >/dev/null 2>&1; then
    local abs_dir abs_name
    abs_dir="$(cd "$(dirname "$bin")" && pwd)"
    abs_name="$(basename "$bin")"
    docker run --rm --name "zproxy-upx-$$" -v "${abs_dir}:/work" alpine:3.20 \
      sh -ec "apk add --no-cache upx >/dev/null && upx -q -d '/work/${abs_name}'"
    return 0
  fi
  echo "ERROR: upx (or docker) is required to unpack UPX-compressed ${bin} for OpenWrt glibc loader compatibility" >&2
  exit 1
}

extract_deb() {
  local deb="$1"
  local dst="$2"
  mkdir -p "$dst"
  if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb -x "$deb" "$dst"
  else
    local tmp_ar
    tmp_ar="$(mktemp -d "${WORK_DIR}/deb.XXXXXX")"
    (cd "$tmp_ar" && ar x "$deb")
    if [ -f "${tmp_ar}/data.tar.xz" ]; then
      tar -xJf "${tmp_ar}/data.tar.xz" -C "$dst"
    elif [ -f "${tmp_ar}/data.tar.gz" ]; then
      tar -xzf "${tmp_ar}/data.tar.gz" -C "$dst"
    else
      echo "ERROR: unsupported data.tar archive inside ${deb}" >&2
      exit 1
    fi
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
  local want_unpacked="${6:-0}"

  local dest_dir="${OUT_DIR}/linux_${goarch}"
  local dest_bin="${dest_dir}/${bin_name}"
  local marker="${dest_bin}.zip.sha256"
  local marker_val="$expected_sha"
  if [ "$want_unpacked" = "1" ]; then
    marker_val="${expected_sha}:unpacked"
  fi

  mkdir -p "$dest_dir"
  if [ -x "$dest_bin" ] && [ -f "$marker" ] && [ "$(cat "$marker")" = "$marker_val" ]; then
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

  if [ "$want_unpacked" = "1" ]; then
    unpack_upx_in_place "${unpack_dir}/snell-server"
  fi

  chmod 0755 "${unpack_dir}/snell-server"
  mv -f "${unpack_dir}/snell-server" "${dest_bin}.tmp"
  mv -f "${dest_bin}.tmp" "$dest_bin"
  printf '%s' "$marker_val" > "$marker"
  echo "verified: ${dest_bin} (zip sha256=${got_sha})"
}

fetch_glibc_runtime() {
  local goarch="$1"
  local multiarch="$2"
  local loader_name="$3"
  local libc_url="$4"
  local libc_sha="$5"
  local libgcc_url="$6"
  local libgcc_sha="$7"
  local libstdcxx_url="$8"
  local libstdcxx_sha="$9"

  local dest_dir="${OUT_DIR}/linux_${goarch}"
  local dest_tar="${dest_dir}/glibc-runtime.tar.gz"
  local marker="${dest_tar}.sha256"
  local expected_marker="${libc_sha}:${libgcc_sha}:${libstdcxx_sha}"

  mkdir -p "$dest_dir"
  if [ -f "$dest_tar" ] && [ -f "$marker" ] && [ "$(cat "$marker")" = "$expected_marker" ]; then
    echo "cached: ${dest_tar} (debian bookworm ${goarch})"
    return 0
  fi

  local root_dir="${WORK_DIR}/glibc-root-${goarch}"
  local pack_dir="${WORK_DIR}/glibc-pack-${goarch}"
  mkdir -p "$root_dir" "$pack_dir"

  local item url sha deb_file got_sha
  for item in \
    "libc6|${libc_url}|${libc_sha}" \
    "libgcc-s1|${libgcc_url}|${libgcc_sha}" \
    "libstdc++6|${libstdcxx_url}|${libstdcxx_sha}"; do
    local pkg="${item%%|*}"
    local rest="${item#*|}"
    url="${rest%%|*}"
    sha="${rest#*|}"
    deb_file="${WORK_DIR}/${pkg}-${goarch}.deb"
    echo "downloading: ${url}"
    curl -fsSL "$url" -o "$deb_file"
    got_sha="$(sha256_file "$deb_file")"
    if [ "$got_sha" != "$sha" ]; then
      echo "ERROR: SHA-256 mismatch for ${url} (expected ${sha}, got ${got_sha})" >&2
      exit 1
    fi
    extract_deb "$deb_file" "$root_dir"
  done

  # 仅收集 snell-server v5/v6 实际依赖的 7 个共享库（解引用符号链接为常规 ELF 文件）
  local so src
  for so in "$loader_name" libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 libgcc_s.so.1 libstdc++.so.6; do
    src=""
    for cand in \
      "${root_dir}/lib/${multiarch}/${so}" \
      "${root_dir}/usr/lib/${multiarch}/${so}" \
      "${root_dir}/lib64/${so}" \
      "${root_dir}/lib/${so}"; do
      if [ -e "$cand" ]; then
        src="$cand"
        break
      fi
    done
    if [ -z "$src" ]; then
      echo "ERROR: required glibc runtime library ${so} not found for ${goarch}" >&2
      exit 1
    fi
    cp -L "$src" "${pack_dir}/${so}"
    chmod 0755 "${pack_dir}/${so}"
  done

  # 生成归档（使用 -C 避免 cd 后相对路径失效）
  tar -C "$pack_dir" -czf "${dest_tar}.tmp" "$loader_name" libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 libgcc_s.so.1 libstdc++.so.6
  mv -f "${dest_tar}.tmp" "$dest_tar"
  printf '%s' "$expected_marker" > "$marker"
  echo "verified: ${dest_tar} ($(wc -c < "$dest_tar" | tr -d '[:space:]') bytes)"
}

fetch_one "amd64" "amd64"   "$SNELL_V5_VER" "snell-server-v5" "$SHA_V5_AMD64" 1
fetch_one "amd64" "amd64"   "$SNELL_V6_VER" "snell-server-v6" "$SHA_V6_AMD64" 0
fetch_one "arm64" "aarch64" "$SNELL_V5_VER" "snell-server-v5" "$SHA_V5_ARM64" 1
fetch_one "arm64" "aarch64" "$SNELL_V6_VER" "snell-server-v6" "$SHA_V6_ARM64" 0

fetch_glibc_runtime "amd64" "x86_64-linux-gnu" "ld-linux-x86-64.so.2" \
  "$DEB_LIBC6_AMD64_URL" "$DEB_LIBC6_AMD64_SHA" \
  "$DEB_LIBGCC_AMD64_URL" "$DEB_LIBGCC_AMD64_SHA" \
  "$DEB_LIBSTDCXX_AMD64_URL" "$DEB_LIBSTDCXX_AMD64_SHA"

fetch_glibc_runtime "arm64" "aarch64-linux-gnu" "ld-linux-aarch64.so.1" \
  "$DEB_LIBC6_ARM64_URL" "$DEB_LIBC6_ARM64_SHA" \
  "$DEB_LIBGCC_ARM64_URL" "$DEB_LIBGCC_ARM64_SHA" \
  "$DEB_LIBSTDCXX_ARM64_URL" "$DEB_LIBSTDCXX_ARM64_SHA"
