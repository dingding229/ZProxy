#!/usr/bin/env bash
# 同步后在测试服务器的 Go 容器里执行 go 命令。
#   scripts/dev/go.sh build ./...
#   scripts/dev/go.sh test -race ./internal/...
#   scripts/dev/go.sh mod tidy      （之后自动拉回 go.mod / go.sum）
source "$(dirname "$0")/env.sh"
"$(dirname "$0")/sync.sh" >/dev/null
GO_ARGS=("$@")
if [[ "${1:-}" == "test" ]]; then
  has_timeout=0
  for arg in "${@:2}"; do
    case "$arg" in
      -timeout|-timeout=*) has_timeout=1; break ;;
    esac
  done
  if [[ "$has_timeout" -eq 0 ]]; then
    GO_ARGS=("$1" "-timeout" "30m" "${@:2}")
  fi
fi
remote "docker run --rm --name zproxy-go-\$\$ \
  -v $REMOTE_DIR:/src -w /src \
  -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
  -e ZPROXY_ARCH_ENFORCE=$(printf %q "${ZPROXY_ARCH_ENFORCE:-0}") \
  -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=${CGO_ENABLED:-0} \
  $GO_IMAGE go $(quote_args "${GO_ARGS[@]}")"
if [[ "${1:-}" == "mod" || "${1:-}" == "get" ]]; then
  "$(dirname "$0")/pull.sh" go.mod go.sum
fi
