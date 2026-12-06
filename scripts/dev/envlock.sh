#!/usr/bin/env bash
# 持有测试环境锁执行任意本地命令，例如手动重启主控：
#   scripts/dev/envlock.sh scripts/dev/ssh.sh 'docker restart zproxy-dev-master'
source "$(dirname "$0")/env.sh"
acquire_env_lock
"$@"
