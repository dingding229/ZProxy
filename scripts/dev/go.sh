#!/usr/bin/env bash
# 同步后在测试服务器的 Go 容器里执行 go 命令。
#   scripts/dev/go.sh build ./...
#   scripts/dev/go.sh test -race ./internal/...
#   scripts/dev/go.sh mod tidy      （之后自动拉回 go.mod / go.sum）
source "$(dirname "$0")/env.sh"
"$(dirname "$0")/sync.sh" >/dev/null
remote "docker run --rm --name zproxy-go-\$\$ \
  -v $REMOTE_DIR:/src -w /src \
  -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
  -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=${CGO_ENABLED:-0} \
  $GO_IMAGE go $(quote_args "$@")"
if [[ "${1:-}" == "mod" || "${1:-}" == "get" ]]; then
  "$(dirname "$0")/pull.sh" go.mod go.sum
fi
