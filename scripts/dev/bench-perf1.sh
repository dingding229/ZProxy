#!/usr/bin/env bash
# PERF1 性能基线与回归对比脚本（测试服务器容器内执行）。
# 用法：scripts/dev/bench-perf1.sh [label]
# 环境变量：
#   PERF1_RUNS=3            每组重复次数（默认 3，取中位数）
#   PERF1_COOLDOWN_SEC=300  断开所有连接后观察 RSS 回落的秒数（默认 300 = 5 分钟）
#   PERF1_SKIP_AGENT=0      设为 1 可跳过 Agent 组
#   PERF1_SKIP_MASTER=0     设为 1 可跳过 Master 组
ZPROXY_SLOT_AWARE=1
source "$(dirname "$0")/env.sh"
acquire_env_lock

LABEL="${1:-baseline}"
RUNS="${PERF1_RUNS:-3}"
COOLDOWN_SEC="${PERF1_COOLDOWN_SEC:-300}"
SKIP_AGENT="${PERF1_SKIP_AGENT:-0}"
SKIP_MASTER="${PERF1_SKIP_MASTER:-0}"

SINGBOX_IMAGE="ghcr.io/sagernet/sing-box:v1.14.8"
ADMIN_PASS="zproxy-perf1-pass-2026"
PNET="zproxy-perf1-net${SLOT_SUFFIX}"
PMST="zproxy-perf1-master${SLOT_SUFFIX}"
PAGT="zproxy-perf1-agent${SLOT_SUFFIX}"
PSNK="zproxy-perf1-sink${SLOT_SUFFIX}"
PSB="zproxy-perf1-singbox${SLOT_SUFFIX}"
PLDG="zproxy-perf1-loadgen${SLOT_SUFFIX}"
WORK="$DEVDATA/perf1/$LABEL"
PBIN="$DEVDATA/perf1/bin"

cleanup() {
  remote "docker rm -f $PLDG $PSB $PSNK $PAGT $PMST >/dev/null 2>&1 || true; docker network rm $PNET >/dev/null 2>&1 || true"
}
trap cleanup EXIT

echo "[perf1] Syncing source to $REMOTE_DIR (slot=$ZPROXY_SLOT, label=$LABEL, runs=$RUNS, cooldown=${COOLDOWN_SEC}s)..."
"$(dirname "$0")/sync.sh" >/dev/null

echo "[perf1] Building pprof-enabled master, agent, and perf1-loadgen..."
remote "mkdir -p $WORK $PBIN $LOCK_ROOT && flock -w 600 $LOCK_ROOT/build.lock \
  docker run --rm --name zproxy-perf1-build${SLOT_SUFFIX} \
    -v $REMOTE_DIR:/src -w /src \
    -v zproxy-gomod:/go/pkg/mod -v zproxy-gocache:/root/.cache/go-build \
    -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 \
    $GO_IMAGE sh -ec '
      go build -trimpath -tags pprof -o $PBIN/zproxy-master ./cmd/master
      go build -trimpath -tags pprof -o $PBIN/zproxy-agent ./cmd/agent
      go build -trimpath -tags perf1tool -o $PBIN/perf1-loadgen ./scripts/dev/perf1-loadgen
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
  COOLDOWN_SEC=$(printf %q "$COOLDOWN_SEC") \
  SKIP_AGENT=$(printf %q "$SKIP_AGENT") \
  SKIP_MASTER=$(printf %q "$SKIP_MASTER") \
  python3 scripts/dev/perf1-bench.py"

echo "[perf1] Results summary:"
remote "cat $WORK/results.json"
