#!/usr/bin/env bash
# ZProxy 发布脚本（本地调用，全部编译、签名校验与镜像构建均在测试服务器容器内完成）。
#
# 用法：
#   ZPROXY_RELEASE_PUBLIC_KEYS="<pub1[,pub2]>" \
#   ZPROXY_RELEASE_KEY_FILE="/secure/path/release.key" \
#     scripts/release/release.sh <version> [--dry-run]
#
# 说明：
# - 私钥仅通过 ZPROXY_RELEASE_KEY_FILE 从文件读取，不进入命令行参数、日志或仓库。
# - --dry-run 或 version=dev 时不签名，并输出醒目警告。
# - 产物输出到测试服务器 /root/docker/ZProxy/dist/<version>/，附 SHA256SUMS。
# - 构建 D2 镜像 zproxy:<version>，并将本版本 Agent 二进制与（已签名）manifest 打包进镜像。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT/scripts/dev/env.sh"

VERSION=""
DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run)
      DRY_RUN=1
      ;;
    -h|--help)
      sed -n '2,15p' "$0"
      exit 0
      ;;
    -*)
      echo "ERROR: unknown option: $arg" >&2
      exit 2
      ;;
    *)
      if [[ -n "$VERSION" ]]; then
        echo "ERROR: unexpected extra argument: $arg" >&2
        exit 2
      fi
      VERSION="$arg"
      ;;
  esac
done

if [[ -z "$VERSION" ]]; then
  echo "Usage: scripts/release/release.sh <version> [--dry-run]" >&2
  exit 2
fi

if [[ ! "$VERSION" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "ERROR: invalid version string: $VERSION" >&2
  exit 2
fi

# 与 CI 保持一致：去除正式版本号前导 v（例如 v1.0.0 -> 1.0.0）
if [[ "$VERSION" =~ ^v[0-9] ]]; then
  VERSION="${VERSION#v}"
fi
COMMIT="$(git -C "$ROOT" rev-parse --short=7 HEAD 2>/dev/null || echo unknown)"
BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

PUBLIC_KEYS="${ZPROXY_RELEASE_PUBLIC_KEYS:-}"
KEY_FILE="${ZPROXY_RELEASE_KEY_FILE:-}"
SHOULD_SIGN=1

if [[ "$DRY_RUN" -eq 1 || "$VERSION" == "dev" ]]; then
  SHOULD_SIGN=0
  cat >&2 <<EOF
========================================================================
[WARNING] UNSIGNED RELEASE BUILD (version=$VERSION, dry_run=$DRY_RUN)
  - 不会生成 manifest.json.sig，产出的发布物仅用于开发或预演测试！
  - 正式版本切勿在未注入公钥与未签名的情况下对外发布。
========================================================================
EOF
else
  if [[ -z "$PUBLIC_KEYS" ]]; then
    echo "ERROR: ZPROXY_RELEASE_PUBLIC_KEYS is required for non-dev release builds" >&2
    exit 2
  fi
  if [[ -z "$KEY_FILE" || ! -r "$KEY_FILE" ]]; then
    echo "ERROR: ZPROXY_RELEASE_KEY_FILE must point to a readable Ed25519 private key file" >&2
    exit 2
  fi
fi

DIST_REL="dist/${VERSION}"
REMOTE_KEY_TMP=""

cleanup_release() {
  if [[ -n "$REMOTE_KEY_TMP" ]]; then
    remote "rm -f $(printf %q "$REMOTE_KEY_TMP") >/dev/null 2>&1 || true"
  fi
}
trap cleanup_release EXIT INT TERM

echo "[1/5] Syncing source tree to test server..."
"$ROOT/scripts/dev/sync.sh" >/dev/null

echo "[2/5] Cross-compiling master & agent (linux/amd64, linux/arm64) for version=$VERSION..."
remote "rm -rf $(printf %q "$DIST_REL") && mkdir -p $(printf %q "$DIST_REL")"

remote "docker run --rm -v $REMOTE_DIR:/src -w /src \
  -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
  -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 \
  -e REL_VERSION=$(printf %q "$VERSION") \
  -e REL_COMMIT=$(printf %q "$COMMIT") \
  -e REL_BUILD_TIME=$(printf %q "$BUILD_TIME") \
  -e REL_PUBKEYS=$(printf %q "$PUBLIC_KEYS") \
  $GO_IMAGE sh -ec '
  OUT=/src/dist/\$REL_VERSION
  LDFLAGS=\"-s -w -X zproxy/internal/buildinfo.Version=\$REL_VERSION -X zproxy/internal/buildinfo.Commit=\$REL_COMMIT -X zproxy/internal/buildinfo.BuildTime=\$REL_BUILD_TIME -X zproxy/internal/release.PublicKeys=\$REL_PUBKEYS\"
  bash scripts/fetch-snell.sh internal/agent/snell/bundled/bin
  for arch in amd64 arm64; do
    GOOS=linux GOARCH=\$arch go build -trimpath -ldflags \"\$LDFLAGS\" -o \"\$OUT/zproxy-master-linux-\$arch\" ./cmd/master
    GOOS=linux GOARCH=\$arch go build -trimpath -tags snell_bundled -ldflags \"\$LDFLAGS\" -o \"\$OUT/zproxy-agent-linux-\$arch\" ./cmd/agent
  done
  go run ./cmd/zproxy-release manifest -version \"\$REL_VERSION\" -dir \"\$OUT\" -out \"\$OUT/manifest.json\"
'"

if [[ "$SHOULD_SIGN" -eq 1 ]]; then
  echo "[3/5] Signing manifest.json via key file (key never enters CLI args or logs)..."
  # FA-J-07：在远端使用 mktemp 创建不可预测的 0600 临时文件，并在 EXIT/INT/TERM 时自动清理。
  REMOTE_KEY_TMP="$("${SSH[@]}" "umask 077 && mktemp /tmp/zproxy-rel-key.XXXXXXXXXX")"
  "${SSH[@]}" "umask 077 && cat > $(printf %q "$REMOTE_KEY_TMP")" < "$KEY_FILE"
  remote "docker run --rm -v $REMOTE_DIR:/src -w /src \
    -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
    -v $(printf %q "$REMOTE_KEY_TMP"):/run/release.key:ro \
    -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 \
    -e REL_VERSION=$(printf %q "$VERSION") \
    -e REL_PUBKEYS=$(printf %q "$PUBLIC_KEYS") \
    $GO_IMAGE sh -ec '
    OUT=/src/dist/\$REL_VERSION
    go run ./cmd/zproxy-release sign -manifest \"\$OUT/manifest.json\" -key-file /run/release.key
    go run ./cmd/zproxy-release verify -manifest \"\$OUT/manifest.json\" -sig \"\$OUT/manifest.json.sig\" -pub \"\$REL_PUBKEYS\" -dir \"\$OUT\"
  '"
  remote "rm -f $(printf %q "$REMOTE_KEY_TMP")"
  REMOTE_KEY_TMP=""
else
  echo "[3/5] Skipping manifest signing (dry-run or dev build)."
fi

echo "[4/5] Generating dist/$VERSION/SHA256SUMS..."
remote "cd $(printf %q "$DIST_REL") && sha256sum zproxy-master-linux-amd64 zproxy-master-linux-arm64 zproxy-agent-linux-amd64 zproxy-agent-linux-arm64 manifest.json \$( [ -f manifest.json.sig ] && echo manifest.json.sig ) > SHA256SUMS && cat SHA256SUMS"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[5/5] --dry-run: skipping Docker image build (would build zproxy:${VERSION})."
  echo "DRY-RUN COMPLETE: remote artifacts in $REMOTE_DIR/$DIST_REL"
  exit 0
fi

echo "[5/5] Building D2 Docker image zproxy:${VERSION} with signed agent artifacts embedded..."
# 先用 deploy/docker/Dockerfile 构建基础镜像，再用 dist/<version> 中已签名的 Agent 产物覆盖 /usr/share/zproxy/dl/agent/<version>，
# 确保镜像内二进制与 dist/<version>/manifest.json + manifest.json.sig 逐字节一致，且私钥绝不进入 Docker 构建上下文。
remote "docker build -f deploy/docker/Dockerfile \
  --build-arg VERSION=$(printf %q "$VERSION") \
  --build-arg COMMIT=$(printf %q "$COMMIT") \
  --build-arg BUILD_TIME=$(printf %q "$BUILD_TIME") \
  --build-arg RELEASE_PUBLIC_KEYS=$(printf %q "$PUBLIC_KEYS") \
  -t zproxy:${VERSION}-base .

STAGE_DIR=\$(mktemp -d /tmp/zproxy-img-stage.XXXXXX)
trap 'rm -rf \"\$STAGE_DIR\"' EXIT
mkdir -p \"\$STAGE_DIR/dl\"
cp $(printf %q "$DIST_REL")/zproxy-agent-linux-amd64 \"\$STAGE_DIR/dl/\"
cp $(printf %q "$DIST_REL")/zproxy-agent-linux-arm64 \"\$STAGE_DIR/dl/\"
cp $(printf %q "$DIST_REL")/manifest.json \"\$STAGE_DIR/dl/\"
if [ -f $(printf %q "$DIST_REL")/manifest.json.sig ]; then
  cp $(printf %q "$DIST_REL")/manifest.json.sig \"\$STAGE_DIR/dl/\"
fi
cat > \"\$STAGE_DIR/Dockerfile\" <<'DFEOF'
ARG BASE_IMG
FROM \${BASE_IMG}
ARG VERSION
RUN rm -rf /usr/share/zproxy/dl/agent/\${VERSION} && mkdir -p /usr/share/zproxy/dl/agent/\${VERSION}
COPY dl/ /usr/share/zproxy/dl/agent/\${VERSION}/
RUN chmod 0755 /usr/share/zproxy/dl/agent/\${VERSION}/zproxy-agent-linux-*
DFEOF
docker build --build-arg BASE_IMG=zproxy:${VERSION}-base --build-arg VERSION=$(printf %q "$VERSION") -t zproxy:${VERSION} \"\$STAGE_DIR\"
docker rmi zproxy:${VERSION}-base >/dev/null 2>&1 || true
docker images zproxy:${VERSION}"

echo "RELEASE COMPLETE:"
echo "  - Remote artifacts: $REMOTE_DIR/$DIST_REL"
echo "  - Docker image:     zproxy:${VERSION}"
