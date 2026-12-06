#!/usr/bin/env bash
# 在测试服务器交叉编译主控与 Agent 到远程 bin/（linux amd64 + arm64）。
#   scripts/dev/build.sh [version]
source "$(dirname "$0")/env.sh"
VERSION="${1:-dev}"
"$(dirname "$0")/sync.sh" >/dev/null
remote "docker run --rm -v $REMOTE_DIR:/src -w /src \
  -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
  -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 $GO_IMAGE sh -ec '
  for arch in amd64 arm64; do
    for app in master agent; do
      GOOS=linux GOARCH=\$arch go build -trimpath \
        -ldflags \"-s -w -X zproxy/internal/buildinfo.Version=$VERSION\" \
        -o bin/zproxy-\$app-linux-\$arch ./cmd/\$app
    done
  done
  ls -lh bin/'"
