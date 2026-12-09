#!/usr/bin/env bash
# 把本地源码同步到测试服务器（本地为准，删除远程多余文件；构建产物与依赖目录除外）。
source "$(dirname "$0")/env.sh"
"${SSH[@]}" "mkdir -p $(printf %q "$REMOTE_DIR")"
rsync -az --delete \
  -e "ssh -F $SSH_CONFIG" \
  --exclude '.git/' --exclude '.dev/' --exclude '.wt/' --exclude 'bin/' --exclude 'dist/' \
  --exclude 'web/node_modules/' --exclude 'web/dist/' --exclude '.devdata/' \
  --exclude 'internal/agent/snell/bundled/bin/' \
  "$ROOT/" "$REMOTE:$REMOTE_DIR/"
echo "synced -> $REMOTE:$REMOTE_DIR"
