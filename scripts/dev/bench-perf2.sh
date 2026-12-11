#!/usr/bin/env bash
# PERF2 Agent 空载占用与路由/跟踪器性能对比脚本（测试服务器容器内执行）。
# 用法：scripts/dev/bench-perf2.sh [label]
# 环境变量：
#   PERF2_RUNS=3   每组重复次数（默认 3，取中位数）
set -euo pipefail
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"
acquire_env_lock

LABEL="${1:-before}"
RUNS="${PERF2_RUNS:-3}"

SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.14.8"
ADMIN_PASS="zproxy-perf2-pass-2026"
PNET="zproxy-perf2-net${SLOT_SUFFIX}"
PMST="zproxy-perf2-master${SLOT_SUFFIX}"
PAGT="zproxy-perf2-agent${SLOT_SUFFIX}"
PSNK="zproxy-perf2-sink${SLOT_SUFFIX}"
PSB="zproxy-perf2-singbox${SLOT_SUFFIX}"
PLDG="zproxy-perf2-loadgen${SLOT_SUFFIX}"
WORK="$DEVDATA/perf2/$LABEL"
PBIN="$DEVDATA/perf2/bin"

cleanup() {
  remote "docker rm -f $PLDG $PSB $PSNK $PAGT $PMST >/dev/null 2>&1 || true; docker network rm $PNET >/dev/null 2>&1 || true"
}
trap cleanup EXIT

echo "[perf2] Syncing source to $REMOTE_DIR (slot=$ZPROXY_SLOT, label=$LABEL, runs=$RUNS)..."
"$(dirname "$0")/sync.sh" >/dev/null

echo "[perf2] Building pprof-enabled master, agent, and perf2-loadgen..."
remote "mkdir -p $WORK $PBIN $LOCK_ROOT && flock -w 600 $LOCK_ROOT/build.lock \
  docker run --rm --name zproxy-perf2-build${SLOT_SUFFIX} \
    -v $REMOTE_DIR:/src -w /src \
    -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
    -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 \
    $GO_IMAGE sh -ec '
      go build -trimpath -tags pprof -o $PBIN/zproxy-master ./cmd/master
      go build -trimpath -tags pprof -o $PBIN/zproxy-agent ./cmd/agent
      go build -trimpath -tags perf2tool -o $PBIN/perf2-loadgen ./scripts/dev/perf2-loadgen
    '"

remote "REMOTE_DIR=$(printf %q "$REMOTE_DIR") \
  WORK=$(printf %q "$WORK") \
  PBIN=$(printf %q "$PBIN") \
  PNET=$(printf %q "$PNET") \
  PMST=$(printf %q "$PMST") \
  PAGT=$(printf %q "$PAGT") \
  PSNK=$(printf %q "$PSNK") \
  PSB=$(printf %q "$PSB") \
  PLDG=$(printf %q "$PLDG") \
  GO_IMAGE=$(printf %q "$GO_IMAGE") \
  SINGBOX_IMAGE=$(printf %q "$SINGBOX_IMAGE") \
  ADMIN_PASS=$(printf %q "$ADMIN_PASS") \
  RUNS=$(printf %q "$RUNS") \
  python3 scripts/dev/perf2-bench.py"

echo "[perf2] Results summary ($LABEL):"
remote "cat $WORK/results.json"
