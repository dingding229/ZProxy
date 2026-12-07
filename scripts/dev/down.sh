#!/usr/bin/env bash
# 在测试服务器停止并清理当前槽位的开发联调容器与网络。
source "$(dirname "$0")/env.sh"
remote "DEV_NET=$(printf %q "$DEV_NET") \
  DEV_MASTER=$(printf %q "$DEV_MASTER") \
  DEV_WEB=$(printf %q "$DEV_WEB") \
  DEV_AGENT=$(printf %q "$DEV_AGENT") \
  DEV_AGENT2=$(printf %q "$DEV_AGENT2") \
  DEV_SLOW_UPSTREAM=$(printf %q "$DEV_SLOW_UPSTREAM") \
  DEVDATA_COMPOSE=$(printf %q "$DEVDATA_COMPOSE") \
  MASTER_PORT=$(printf %q "$MASTER_PORT") \
  WEB_PORT=$(printf %q "$WEB_PORT") \
  AGENT_PORT_BASE=$(printf %q "$AGENT_PORT_BASE") \
  AGENT_PORT_END=$(printf %q "$AGENT_PORT_END") \
  docker compose -p $(printf %q "$DEV_PROJECT") --profile test --profile relay -f deploy/dev/compose.yml down --remove-orphans || true"
