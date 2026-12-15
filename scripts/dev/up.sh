#!/usr/bin/env bash
# 在测试服务器启动开发联调环境（deploy/dev/compose.yml），支持多槽位（ZPROXY_SLOT=0|1|2）。
#   scripts/dev/up.sh [service...]
source "$(dirname "$0")/env.sh"
"$(dirname "$0")/sync.sh" >/dev/null

# 将 zproxy-devN-master 等带槽位容器名归一化为 compose.yml 中的服务名 zproxy-dev-master
NORM_SERVICES=()
PROFILES=""
NEED_AGENT_IMG=0
if [ "$#" -eq 0 ]; then
  NEED_AGENT_IMG=1
else
  for arg in "$@"; do
    svc="$(printf '%s' "$arg" | sed -E 's/^zproxy-dev[0-9]+-/zproxy-dev-/')"
    NORM_SERVICES+=("$svc")
    case "$svc" in
      zproxy-dev-agent) NEED_AGENT_IMG=1 ;;
      zproxy-dev-agent2) NEED_AGENT_IMG=1; PROFILES="$PROFILES --profile relay" ;;
      zproxy-dev-slow-upstream) PROFILES="$PROFILES --profile test" ;;
    esac
  done
fi
SERVICES="$(quote_args "${NORM_SERVICES[@]}")"

# 若需要 agent 镜像且本地尚无，使用全局 $LOCK_ROOT/build.lock 串行构建（所有槽位共用 zproxy-dev-agent:local）。
BUILD_STEP=""
if [ "$NEED_AGENT_IMG" = "1" ]; then
  BUILD_STEP="mkdir -p $(printf %q "$LOCK_ROOT") && flock -w 600 $(printf %q "$LOCK_ROOT/build.lock") sh -c 'docker image inspect zproxy-dev-agent:local >/dev/null 2>&1 || docker compose -f deploy/dev/compose.yml build zproxy-dev-agent' && "
fi

remote "mkdir -p $(printf %q "$DEVDATA/master") $(printf %q "$DEVDATA/agent") $(printf %q "$DEVDATA/agent-data") $(printf %q "$DEVDATA/agent2") $(printf %q "$DEVDATA/agent2-data") $(printf %q "$DEVDATA/ipgeo") && \
  ${BUILD_STEP} \
  DEV_NET=$(printf %q "$DEV_NET") \
  DEV_MASTER=$(printf %q "$DEV_MASTER") \
  DEV_WEB=$(printf %q "$DEV_WEB") \
  DEV_AGENT=$(printf %q "$DEV_AGENT") \
  DEV_AGENT2=$(printf %q "$DEV_AGENT2") \
  DEV_SLOW_UPSTREAM=$(printf %q "$DEV_SLOW_UPSTREAM") \
  DEVDATA_COMPOSE=$(printf %q "$DEVDATA_COMPOSE") \
  ZPROXY_BIN_DIR=$(printf %q "$ZPROXY_BIN_DIR") \
  ZPROXY_BIN_DIR_COMPOSE=$(printf %q "$ZPROXY_BIN_DIR_COMPOSE") \
  MASTER_PORT=$(printf %q "$MASTER_PORT") \
  WEB_PORT=$(printf %q "$WEB_PORT") \
  AGENT_PORT_BASE=$(printf %q "$AGENT_PORT_BASE") \
  AGENT_PORT_END=$(printf %q "$AGENT_PORT_END") \
  ZPROXY_ONLINE_USER_TIMEOUT_SEC=$(printf %q "${ZPROXY_ONLINE_USER_TIMEOUT_SEC:-}") \
  ZPROXY_TRAFFIC_INTERVAL_SEC=$(printf %q "${ZPROXY_TRAFFIC_INTERVAL_SEC:-}") \
  ZPROXY_ACME_ALLOW_CHALLTESTSRV=$(printf %q "${ZPROXY_ACME_ALLOW_CHALLTESTSRV:-}") \
  ZPROXY_ACME_CA_CERT=$(printf %q "${ZPROXY_ACME_CA_CERT:-}") \
  ZPROXY_AGENT_RELEASE_SOURCE=$(printf %q "${ZPROXY_AGENT_RELEASE_SOURCE:-}") \
  ZPROXY_MASTER_UPDATE_API=$(printf %q "${ZPROXY_MASTER_UPDATE_API:-}") \
  ZPROXY_ALERT_CHECK_INTERVAL_SEC=$(printf %q "${ZPROXY_ALERT_CHECK_INTERVAL_SEC:-}") \
  ZPROXY_ALERT_NODE_OFFLINE_SEC=$(printf %q "${ZPROXY_ALERT_NODE_OFFLINE_SEC:-}") \
  ZPROXY_ENABLE_LOG1_TEST_HOOK=$(printf %q "${ZPROXY_ENABLE_LOG1_TEST_HOOK:-}") \
  ZPROXY_WATCHDOG_CHECK_MS=$(printf %q "${ZPROXY_WATCHDOG_CHECK_MS:-}") \
  ZPROXY_WATCHDOG_INJECT_STALL_MS=$(printf %q "${ZPROXY_WATCHDOG_INJECT_STALL_MS:-}") \
  ZPROXY_AGENT_TEST_ERROR=$(printf %q "${ZPROXY_AGENT_TEST_ERROR:-}") \
  ZPROXY_ONLINE_IP_REPORT_SEC=$(printf %q "${ZPROXY_ONLINE_IP_REPORT_SEC:-}") \
  ZPROXY_MASTER_BIN=$(printf %q "${ZPROXY_MASTER_BIN:-}") \
  docker compose -p $(printf %q "$DEV_PROJECT") $PROFILES -f deploy/dev/compose.yml up -d --no-build $SERVICES"
