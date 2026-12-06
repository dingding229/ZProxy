#!/usr/bin/env bash
# 在测试服务器的项目目录执行任意命令（用于运行与联调，例如 docker compose）。
#   scripts/dev/ssh.sh 'docker compose -f deploy/dev/compose.yml ps'
source "$(dirname "$0")/env.sh"
remote "$*"
