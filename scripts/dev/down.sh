#!/usr/bin/env bash
# 在测试服务器停止并清理开发联调容器与网络。
source "$(dirname "$0")/env.sh"
remote "docker compose -p zproxy-dev --profile test -f deploy/dev/compose.yml down --remove-orphans || true"
