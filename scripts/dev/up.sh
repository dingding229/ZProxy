#!/usr/bin/env bash
# 在测试服务器启动开发联调环境（deploy/dev/compose.yml）。
#   scripts/dev/up.sh [service...]
source "$(dirname "$0")/env.sh"
"$(dirname "$0")/sync.sh" >/dev/null
SERVICES="$(quote_args "$@")"
remote "mkdir -p .devdata/master .devdata/agent .devdata/agent-data && \
  ZPROXY_INIT_ADMIN_PASSWORD=$(printf %q "${ZPROXY_INIT_ADMIN_PASSWORD:-}") \
  docker compose -p zproxy-dev -f deploy/dev/compose.yml up -d $SERVICES"
