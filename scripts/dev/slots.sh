#!/usr/bin/env bash
# 列出测试服务器所有开发槽位（0..2）的锁状态、持有者、已运行时长与运行中容器。
source "$(dirname "$0")/env.sh"
"${SSH[@]}" "sh -s -- $(printf %q "$LOCK_ROOT")" <<'EOF'
lock_root="$1"
now="$(date +%s)"
printf "%-6s %-8s %-12s %-42s %s\n" "SLOT" "STATE" "ELAPSED" "OWNER" "CONTAINERS"
for s in 0 1 2; do
  if [ "$s" = "0" ]; then
    lp="$lock_root/env.lock"
    op="$lock_root/env.owner"
    proj="zproxy-dev"
  else
    lp="$lock_root/slot${s}/env.lock"
    op="$lock_root/slot${s}/env.owner"
    proj="zproxy-dev${s}"
  fi
  mkdir -p "$(dirname "$lp")"
  state="FREE"
  elapsed="-"
  owner="-"
  if ! flock -n "$lp" true 2>/dev/null; then
    state="BUSY"
    raw="$(cat "$op" 2>/dev/null || true)"
    if [ -n "$raw" ]; then
      owner="$(printf '%s' "$raw" | awk '{print $1}')"
      ts="$(printf '%s' "$raw" | awk '{print $2}')"
      case "$ts" in
        ''|*[!0-9]*) ts="$(stat -c %Y "$op" 2>/dev/null || echo '')" ;;
      esac
      case "$ts" in
        ''|*[!0-9]*) elapsed="?" ;;
        *)
          dt=$(( now - ts ))
          if [ "$dt" -lt 0 ]; then dt=0; fi
          elapsed="$(( dt / 60 ))m$(( dt % 60 ))s"
          ;;
      esac
    else
      owner="unknown"
    fi
  fi
  ctrs="$(docker ps --filter "label=com.docker.compose.project=${proj}" --format '{{.Names}}' | paste -sd ',' -)"
  [ -n "$ctrs" ] || ctrs="-"
  printf "%-6s %-8s %-12s %-42s %s\n" "$s" "$state" "$elapsed" "$owner" "$ctrs"
done
EOF
