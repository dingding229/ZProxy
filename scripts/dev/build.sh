#!/usr/bin/env bash
# 在测试服务器交叉编译主控与 Agent 到远程 $ZPROXY_BIN_DIR（槽位 0 为 bin/，槽位 N 为 .devdata/slotN/bin；linux amd64 + arm64）。
# 使用独立 .devdata/build.lock 串行，并通过临时文件原子替换，不干扰其他槽位运行中的容器。
#   scripts/dev/build.sh [version]
source "$(dirname "$0")/env.sh"
VERSION="${1:-dev}"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
"$(dirname "$0")/sync.sh" >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") $(printf %q "$ZPROXY_BIN_DIR") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") bash scripts/fetch-snell.sh internal/agent/snell/bundled/bin && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") \
  docker run --rm -v $REMOTE_DIR:/src -w /src \
  -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
  -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 -e OUT_BIN_DIR=$(printf %q "$ZPROXY_BIN_DIR") -e MASTER_BUILD_TAGS=$(printf %q "${MASTER_BUILD_TAGS:-}") -e RELEASE_PUBLIC_KEYS=$(printf %q "${RELEASE_PUBLIC_KEYS:-}") $GO_IMAGE sh -ec '
  mkdir -p \"\$OUT_BIN_DIR\"
  MASTER_TAG_ARGS=\"\"
  if [ -n \"\$MASTER_BUILD_TAGS\" ]; then
    MASTER_TAG_ARGS=\"-tags \$MASTER_BUILD_TAGS\"
  fi
  PUB_LDFLAG=\"\"
  if [ -n \"\$RELEASE_PUBLIC_KEYS\" ]; then
    PUB_LDFLAG=\"-X zproxy/internal/release.PublicKeys=\$RELEASE_PUBLIC_KEYS\"
  fi
  for arch in amd64 arm64; do
    GOOS=linux GOARCH=\$arch go build -trimpath \$MASTER_TAG_ARGS \
      -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=$VERSION -X zproxy/internal/buildinfo.Commit=$COMMIT -X zproxy/internal/buildinfo.BuildTime=$BUILD_TIME \$PUB_LDFLAG\" \
      -o \"\$OUT_BIN_DIR/zproxy-master-linux-\$arch.tmp\" ./cmd/master
    mv -f \"\$OUT_BIN_DIR/zproxy-master-linux-\$arch.tmp\" \"\$OUT_BIN_DIR/zproxy-master-linux-\$arch\"

    GOOS=linux GOARCH=\$arch go build -trimpath -tags snell_bundled \
      -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=$VERSION -X zproxy/internal/buildinfo.Commit=$COMMIT -X zproxy/internal/buildinfo.BuildTime=$BUILD_TIME\" \
      -o \"\$OUT_BIN_DIR/zproxy-agent-linux-\$arch.tmp\" ./cmd/agent
    mv -f \"\$OUT_BIN_DIR/zproxy-agent-linux-\$arch.tmp\" \"\$OUT_BIN_DIR/zproxy-agent-linux-\$arch\"
  done
  ls -lh \"\$OUT_BIN_DIR/\"'"
