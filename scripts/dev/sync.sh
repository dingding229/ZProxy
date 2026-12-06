#!/usr/bin/env bash
# 把本地源码同步到测试服务器（本地为准，删除远程多余文件；构建产物与依赖目录除外）。
source "$(dirname "$0")/env.sh"
"${SSH[@]}" "mkdir -p $(printf %q "$REMOTE_DIR")"
rsync -az --delete \
  -e "ssh -F $SSH_CONFIG" \
  --exclude '.git/' --exclude '.dev/' --exclude 'bin/' --exclude 'dist/' \
  --exclude 'web/node_modules/' --exclude 'web/dist/' --exclude '.devdata/' \
  "$ROOT/" "$REMOTE:$REMOTE_DIR/"
# web/dist 由远程前端构建生成；保证存在占位文件，go:embed 才能编译。
remote "mkdir -p web/dist && touch web/dist/.keep"
echo "synced -> $REMOTE:$REMOTE_DIR"
