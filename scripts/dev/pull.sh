#!/usr/bin/env bash
# 把测试服务器上生成的文件拉回本地（例如 go.sum、package-lock.json）。
#   scripts/dev/pull.sh go.mod go.sum
source "$(dirname "$0")/env.sh"
for f in "$@"; do
  rsync -az -e "ssh -F $SSH_CONFIG" "$REMOTE:$REMOTE_DIR/$f" "$ROOT/$f" 2>/dev/null \
    && echo "pulled $f" || echo "skip $f (not found)"
done
