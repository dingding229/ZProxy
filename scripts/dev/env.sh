# 开发环境变量（被其他脚本 source）。本地禁止编译/构建/测试，一律在测试服务器的容器里执行。
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SSH_CONFIG="${ZPROXY_SSH_CONFIG:-$ROOT/.dev/ssh_config}"
REMOTE="${ZPROXY_REMOTE:-zproxy-test}"
REMOTE_DIR="${ZPROXY_REMOTE_DIR:-/root/docker/ZProxy}"
GO_IMAGE="${ZPROXY_GO_IMAGE:-golang:1.26-bookworm}"
NODE_IMAGE="${ZPROXY_NODE_IMAGE:-node:22-bookworm}"
SSH=(ssh -F "$SSH_CONFIG" "$REMOTE")

# 在远程项目目录执行一条 shell 命令。
remote() { "${SSH[@]}" "cd $(printf %q "$REMOTE_DIR") && $*"; }

# 把参数逐个转义成一条安全的 shell 命令行。
quote_args() { local out="" a; for a in "$@"; do out+=" $(printf %q "$a")"; done; printf '%s' "${out# }"; }

# ---------- 测试环境互斥锁 ----------
# 多个执行者会话共用同一套 zproxy-dev 测试环境。任何会重建或重启 zproxy-dev 容器的操作
# （e2e-*.sh、up.sh、down.sh，以及经 envlock.sh 包装的命令）都要先拿到服务器上的锁。
# 锁由一条常驻 SSH 连接持有：本脚本进程退出（包括被中断、崩溃）后 SSH 的 stdin 关闭，
# 远端 flock 随之释放，不会留下死锁。嵌套调用（e2e 脚本里再调 up.sh）通过环境变量复用同一把锁。
acquire_env_lock() {
  if [[ -n "${ZPROXY_ENV_LOCK_HELD:-}" ]]; then return 0; fi
  local dir fifo_in fifo_out line owner
  dir="$(mktemp -d)"; fifo_in="$dir/in"; fifo_out="$dir/out"
  mkfifo "$fifo_in" "$fifo_out"
  owner="$(basename "$0")-pid$$-$(date '+%Y%m%dT%H%M%S')"
  # 锁文件放在 .devdata/（rsync 不会删除它）。
  "${SSH[@]}" "cd $(printf %q "$REMOTE_DIR") && mkdir -p .devdata && \
    if ! flock -n .devdata/env.lock true; then echo WAITING; cat .devdata/env.owner 2>/dev/null || true; fi; \
    exec flock -w 10800 .devdata/env.lock sh -c 'echo $owner > .devdata/env.owner; echo LOCKED; cat >/dev/null'" \
    <"$fifo_in" >"$fifo_out" &
  exec 9>"$fifo_in"
  exec 8<"$fifo_out"
  rm -rf "$dir"
  while IFS= read -r line <&8; do
    case "$line" in
      LOCKED) export ZPROXY_ENV_LOCK_HELD=1; echo "[envlock] 已获得测试环境锁（${owner}）" >&2; return 0 ;;
      WAITING) echo "[envlock] 测试环境正被其他会话使用，排队等待…" >&2 ;;
      *) echo "[envlock] 当前持有者：$line" >&2 ;;
    esac
  done
  echo "[envlock] 获取测试环境锁失败（等待超过 3 小时或 SSH 断开）" >&2
  exit 1
}

case "$(basename "$0")" in
  e2e-*.sh|up.sh|down.sh) acquire_env_lock ;;
esac
