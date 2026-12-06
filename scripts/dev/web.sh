#!/usr/bin/env bash
# 同步后在测试服务器的 Node 容器里执行 npm 命令（工作目录 web/）。
#   scripts/dev/web.sh install
#   scripts/dev/web.sh run build      （产物 web/dist 留在服务器，供 go build 嵌入）
source "$(dirname "$0")/env.sh"
"$(dirname "$0")/sync.sh" >/dev/null
remote "docker run --rm -v $REMOTE_DIR/web:/web -w /web \
  -v zproxy-npm:/root/.npm $NODE_IMAGE npm $(quote_args "$@")"
if [[ "${1:-}" == "install" || "${1:-}" == "i" ]]; then
  "$(dirname "$0")/pull.sh" web/package.json web/package-lock.json
fi
