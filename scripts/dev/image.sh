#!/usr/bin/env bash
# 在测试服务器构建 ZProxy 单镜像（nginx + 前端 + zproxy-master）。
# 使用独立 .devdata/build.lock 串行，构建期间不占槽位锁。
#   scripts/dev/image.sh [tag] [version]
# 默认镜像名为 zproxy:dev。
source "$(dirname "$0")/env.sh"
TAG="${1:-dev}"
VERSION="${2:-$TAG}"
IMAGE="zproxy:${TAG}"

"$(dirname "$0")/sync.sh" >/dev/null
remote "mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") \
  docker build --build-arg VERSION=$(printf %q "$VERSION") \
  -t $(printf %q "$IMAGE") \
  -f deploy/docker/Dockerfile ."
remote "docker image inspect $(printf %q "$IMAGE") --format 'image={{index .RepoTags 0}} size={{.Size}}'"
