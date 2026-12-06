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
