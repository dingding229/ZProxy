# 开发环境变量（被其他脚本 source）。本地禁止编译/构建/测试，一律在测试服务器的容器里执行。
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WT_NAME=""
if [[ "$ROOT" == */.wt/* ]]; then
  WT_MAIN_ROOT="${ROOT%/.wt/*}"
  WT_NAME="${ROOT#*/.wt/}"
  WT_NAME="${WT_NAME%%/*}"
  if [[ -z "${ZPROXY_SSH_CONFIG:-}" && ! -f "$ROOT/.dev/ssh_config" && -f "$WT_MAIN_ROOT/.dev/ssh_config" ]]; then
    SSH_CONFIG="$WT_MAIN_ROOT/.dev/ssh_config"
  else
    SSH_CONFIG="${ZPROXY_SSH_CONFIG:-$ROOT/.dev/ssh_config}"
  fi
  REMOTE_DIR="${ZPROXY_REMOTE_DIR:-/root/docker/ZProxy/.wt/$WT_NAME}"
else
  SSH_CONFIG="${ZPROXY_SSH_CONFIG:-$ROOT/.dev/ssh_config}"
  REMOTE_DIR="${ZPROXY_REMOTE_DIR:-/root/docker/ZProxy}"
fi
REMOTE="${ZPROXY_REMOTE:-zproxy-test}"
LOCK_ROOT="${ZPROXY_LOCK_ROOT:-/root/docker/ZProxy/.devdata}"
export LOCK_ROOT
GO_IMAGE="${ZPROXY_GO_IMAGE:-golang:1.26-bookworm}"
NODE_IMAGE="${ZPROXY_NODE_IMAGE:-node:22-bookworm}"
SSH=(ssh -F "$SSH_CONFIG" "$REMOTE")

# 在远程项目目录执行一条 shell 命令。
remote() { "${SSH[@]}" "cd $(printf %q "$REMOTE_DIR") && $*"; }

# 把参数逐个转义成一条安全的 shell 命令行。
quote_args() { local out="" a; for a in "$@"; do out+=" $(printf %q "$a")"; done; printf '%s' "${out# }"; }

# 从主控容器标准输出日志（docker logs）提取一次性注册 KEY，并调用 POST /api/auth/setup 完成管理员注册。
# 用法：setup_admin_from_logs <container_name> <base_url> <password> [username] [cookie_file]
# 若管理员已完成初始化（GET /api/auth/setup 返回 404），幂等返回 0。
setup_admin_from_logs() {
  local container="$1"
  local base_url="$2"
  local password="$3"
  local username="${4:-admin}"
  local cookie_file="${5:-}"
  local key="" i code
  for i in $(seq 1 30); do
    key="$(remote "docker logs $(printf %q "$container") 2>&1 | sed -nE 's/.*\"setup_key\":\"([A-Z2-7-]+)\".*/\1/p; s/.*setup_key=([A-Z2-7-]+).*/\1/p' | tail -n 1" || true)"
    if [ -n "$key" ]; then
      break
    fi
    code="$(remote "curl -sS $(printf %q "${base_url}/api/auth/setup")" || true)"
    if printf '%s' "$code" | grep -q '"needs_setup":false'; then
      return 0
    fi
    sleep 0.5
  done
  if [ -z "$key" ]; then
    echo "setup_admin_from_logs: failed to extract setup_key from container $container" >&2
    remote "docker logs --tail 40 $(printf %q "$container") 2>&1" >&2 || true
    return 1
  fi
  local cookie_arg=""
  if [ -n "$cookie_file" ]; then
    cookie_arg="-c $(printf %q "$cookie_file")"
  fi
  local payload
  payload="$(printf '{"setup_key":"%s","username":"%s","password":"%s"}' "$key" "$username" "$password")"
  code="$(remote "curl -sS -o /dev/null -w '%{http_code}' $cookie_arg -H 'Content-Type: application/json' -d $(printf %q "$payload") $(printf %q "${base_url}/api/auth/setup")")"
  if [ "$code" != "200" ]; then
    echo "setup_admin_from_logs: POST ${base_url}/api/auth/setup returned HTTP $code" >&2
    return 1
  fi
  return 0
}

# 与 setup_admin_from_logs 相同，但通过已在同网络内的 python3 容器（exec_container）访问无宿主机端口映射的主控。
# 用法：setup_admin_from_logs_via_exec <master_container> <exec_container> <base_url> <password> [username]
setup_admin_from_logs_via_exec() {
  local container="$1"
  local exec_container="$2"
  local base_url="$3"
  local password="$4"
  local username="${5:-admin}"
  local key="" i
  for i in $(seq 1 30); do
    key="$(remote "docker logs $(printf %q "$container") 2>&1 | sed -nE 's/.*\"setup_key\":\"([A-Z2-7-]+)\".*/\1/p; s/.*setup_key=([A-Z2-7-]+).*/\1/p' | tail -n 1" || true)"
    if [ -n "$key" ]; then
      break
    fi
    sleep 0.5
  done
  if [ -z "$key" ]; then
    echo "setup_admin_from_logs_via_exec: failed to extract setup_key from container $container" >&2
    remote "docker logs --tail 40 $(printf %q "$container") 2>&1" >&2 || true
    return 1
  fi
  local py_code
  py_code="import json, urllib.request; req = urllib.request.Request('${base_url}/api/auth/setup', data=json.dumps(dict(setup_key='${key}', username='${username}', password='${password}')).encode(), method='POST', headers=dict([('Content-Type', 'application/json')])); resp = urllib.request.urlopen(req, timeout=15); assert resp.status == 200, resp.status"
  remote "docker exec $(printf %q "$exec_container") python3 -c $(printf %q "$py_code")"
}

# 校验 REALITY 回落证书：只要求 TLS 握手成功、证书链校验通过且 subject 匹配，
# 不要求 HTTP 响应体下载完成（Akamai 等 CDN 对 curl 偶发卡住响应体导致 exit 28）。
# 用法：verify_reality_fallback_cert <tester_container> <dest_host> <port> <target_ip> [subject_regex]
verify_reality_fallback_cert() {
  local tester_name="$1"
  local dest_host="$2"
  local port="$3"
  local target_ip="$4"
  local subject_re="${5:-subject:.*microsoft}"
  local fb_out
  fb_out="$(remote "docker run --rm --name $tester_name --network $DEV_NET $GO_IMAGE \
    curl -v -sS --max-time 15 --resolve $dest_host:$port:$target_ip -o /dev/null https://$dest_host:$port/ 2>&1 || true")"
  if ! printf '%s' "$fb_out" | grep -qi "SSL certificate verify ok"; then
    echo "fallback TLS verify to $dest_host:$port failed" >&2
    printf '%s\n' "$fb_out" | tail -n 20 >&2
    return 1
  fi
  if ! printf '%s' "$fb_out" | grep -qi "$subject_re"; then
    echo "fallback certificate subject did not match /$subject_re/" >&2
    printf '%s\n' "$fb_out" | tail -n 20 >&2
    return 1
  fi
  return 0
}

# ---------- 多槽位参数 ----------
# 槽位 0 与历史环境完全一致（zproxy-dev-* / 18080 / .devdata）；
# 槽位 N (1..2) 使用 zproxy-devN-* / 端口 +N*1000 / .devdata/slotN。
set_slot_vars() {
  local s="${1:-0}"
  export ZPROXY_SLOT="$s"
  if [[ "$s" == "0" ]]; then
    export SLOT_SUFFIX=""
    export DEV_PROJECT="zproxy-dev"
    export DEV_NET="zproxy-dev"
    export DEV_MASTER="zproxy-dev-master"
    export DEV_WEB="zproxy-dev-web"
    export DEV_AGENT="zproxy-dev-agent"
    export DEV_AGENT2="zproxy-dev-agent2"
    export DEV_SLOW_UPSTREAM="zproxy-dev-slow-upstream"
    export DEVDATA=".devdata"
    export DEVDATA_COMPOSE="../../.devdata"
    export ZPROXY_BIN_DIR="bin"
    export ZPROXY_BIN_DIR_COMPOSE="../../bin"
    export MASTER_PORT=18080
    export WEB_PORT=18081
    export AGENT_PORT_BASE=18100
    export AGENT_PORT_END=18109
  else
    export SLOT_SUFFIX="-s${s}"
    export DEV_PROJECT="zproxy-dev${s}"
    export DEV_NET="zproxy-dev${s}"
    export DEV_MASTER="zproxy-dev${s}-master"
    export DEV_WEB="zproxy-dev${s}-web"
    export DEV_AGENT="zproxy-dev${s}-agent"
    export DEV_AGENT2="zproxy-dev${s}-agent2"
    export DEV_SLOW_UPSTREAM="zproxy-dev${s}-slow-upstream"
    export DEVDATA=".devdata/slot${s}"
    export DEVDATA_COMPOSE="../../.devdata/slot${s}"
    export ZPROXY_BIN_DIR="${DEVDATA}/bin"
    export ZPROXY_BIN_DIR_COMPOSE="${DEVDATA_COMPOSE}/bin"
    export MASTER_PORT=$((18080 + s * 1000))
    export WEB_PORT=$((18081 + s * 1000))
    export AGENT_PORT_BASE=$((18100 + s * 1000))
    export AGENT_PORT_END=$((18109 + s * 1000))
  fi
  export BASE_URL="http://127.0.0.1:${MASTER_PORT}"
}

# 捕获调用方是否显式指定了 ZPROXY_SLOT（在 set_slot_vars 赋默认值 0 之前）。
if [[ -z "${ZPROXY_ENV_LOCK_HELD:-}" && -n "${ZPROXY_SLOT:-}" ]]; then
  ZPROXY_SLOT_EXPLICIT="$ZPROXY_SLOT"
fi

# 默认先按当前 ZPROXY_SLOT（未设置则为 0）初始化变量，便于非加锁脚本使用。
set_slot_vars "${ZPROXY_SLOT:-0}"

# ---------- 测试环境多槽位锁池 ----------
# 多个执行者会话共用 3 个 zproxy-dev 槽位（0、1、2）。
# - 已改造脚本在 source env.sh 前设置 ZPROXY_SLOT_AWARE=1，自动按 1 -> 2 -> 0 顺序抢占空闲槽位；
# - 未改造脚本默认只使用槽位 0（.devdata/env.lock），与旧锁协议完全兼容；
# - 显式传入 ZPROXY_SLOT=N 时仅等待/占用指定槽位 N。
# 锁由常驻 SSH 连接上的 fd 3 持有：本脚本进程退出（含被 kill -9）后 SSH stdin 关闭，
# 远端 cat 退出、fd 3 关闭，内核立即释放 flock，不会留下死锁。
acquire_env_lock() {
  if [[ -n "${ZPROXY_ENV_LOCK_HELD:-}" ]]; then
    set_slot_vars "${ZPROXY_SLOT:-0}"
    return 0
  fi

  local candidates
  if [[ -n "${ZPROXY_SLOT_EXPLICIT:-}" ]]; then
    candidates="$ZPROXY_SLOT_EXPLICIT"
  elif [[ "${ZPROXY_SLOT_AWARE:-0}" == "1" ]]; then
    candidates="1 2 0"
  else
    candidates="0"
  fi

  local dir fifo_in fifo_out line owner
  dir="$(mktemp -d)"; fifo_in="$dir/in"; fifo_out="$dir/out"
  mkfifo "$fifo_in" "$fifo_out"
  owner="${WT_NAME:+${WT_NAME}:}$(basename "$0")-pid$$-$(date '+%Y%m%dT%H%M%S')"

  local remote_script
  remote_script='
lock_root="$1"
owner="$2"
shift 2
candidates="$*"
mkdir -p "$lock_root" "$lock_root/slot1" "$lock_root/slot2"

lock_path() {
  if [ "$1" = "0" ]; then echo "$lock_root/env.lock"; else echo "$lock_root/slot$1/env.lock"; fi
}
owner_path() {
  if [ "$1" = "0" ]; then echo "$lock_root/env.owner"; else echo "$lock_root/slot$1/env.owner"; fi
}

waited=0
deadline=$(( $(date +%s) + 10800 ))
while :; do
  for s in $candidates; do
    lp="$(lock_path "$s")"
    op="$(owner_path "$s")"
    exec 3>>"$lp"
    if flock -n 3; then
      printf "%s %s\n" "$owner" "$(date +%s)" > "$op"
      echo "LOCKED $s"
      exec cat >/dev/null
    fi
    exec 3>&-
  done
  if [ "$waited" -eq 0 ]; then
    echo "WAITING"
    for s in $candidates; do
      op="$(owner_path "$s")"
      cur="$(cat "$op" 2>/dev/null || echo unknown)"
      echo "OWNER slot=$s $cur"
    done
    waited=1
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "TIMEOUT"
    exit 1
  fi
  sleep 1
done
'
  "${SSH[@]}" "sh -c $(printf %q "$remote_script") _ $(printf %q "$LOCK_ROOT") $(printf %q "$owner") $candidates" <"$fifo_in" >"$fifo_out" &

  exec 9>"$fifo_in"
  exec 8<"$fifo_out"
  rm -rf "$dir"
  # 用轻量看门狗子进程代持 fd 9，主进程立即关闭 fd 9 避免被子命令继承；
  # 主进程退出或被 kill -9 后 0.5s 内看门狗退出、关闭管道，远端 flock 立即释放。
  local holder_pid="$$"
  (
    exec 8<&-
    while kill -0 "$holder_pid" 2>/dev/null; do
      sleep 0.5
    done
    exec 9>&-
  ) >/dev/null 2>&1 &
  exec 9>&-
  while IFS= read -r line <&8; do
    case "$line" in
      LOCKED\ *)
        local got_slot="${line#LOCKED }"
        exec 8<&-
        set_slot_vars "$got_slot"
        export ZPROXY_ENV_LOCK_HELD=1
        echo "[envlock] 已获得测试环境槽位 ${got_slot}（${owner}，master=127.0.0.1:${MASTER_PORT}，bin=${ZPROXY_BIN_DIR}）" >&2
        return 0
        ;;
      WAITING)
        echo "[envlock] 候选槽位（${candidates}）均被占用，排队等待…" >&2
        ;;
      OWNER\ *)
        echo "[envlock] 当前持有者：${line#OWNER }" >&2
        ;;
      TIMEOUT)
        echo "[envlock] 获取测试环境锁超时（超过 3 小时）" >&2
        exit 1
        ;;
    esac
  done
  echo "[envlock] 获取测试环境锁失败（SSH 断开）" >&2
  exit 1
}

# bind_all_sub_nodes_plan <base_url> <cookie_file> <plan_name> <user_id> [user_id...]
# 获取当前全部订阅节点并创建不限量套餐绑定给指定用户（用于替换已删除的 all_users / inbound_users 授权）。
bind_all_sub_nodes_plan() {
  local base_url="$1"
  local cookie_file="$2"
  local plan_name="$3"
  shift 3
  local sn_json sn_ids plan_json plan_id
  sn_json="$(remote "curl -fsS -b $cookie_file $base_url/api/sub-nodes")"
  sn_ids="$(printf '%s' "$sn_json" | python3 -c 'import json,sys; print(json.dumps([x["id"] for x in json.load(sys.stdin).get("sub_nodes", [])]))')"
  plan_json="$(remote "curl -fsS -b $cookie_file -H 'Content-Type: application/json' \
    -d '{\"name\":\"$plan_name\",\"quota_bytes\":0,\"period_kind\":\"none\",\"count_mode\":\"both\",\"multiplier\":1.0,\"duration_days\":0,\"sub_node_ids\":$sn_ids}' \
    $base_url/api/plans")"
  plan_id="$(printf '%s' "$plan_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
  for uid in "$@"; do
    remote "curl -fsS -b $cookie_file -H 'Content-Type: application/json' \
      -d '{\"plan_id\":$plan_id}' $base_url/api/users/$uid/plans >/dev/null"
  done
  echo "$plan_id"
}

# 记录调用方是否显式指定了 ZPROXY_SLOT（在 set_slot_vars 覆盖默认 0 之前判断需借助外部变量）。
# 为避免 set_slot_vars 提前把 ZPROXY_SLOT 设为 0，下面在脚本顶部就捕获它。
case "$(basename "$0")" in
  e2e-*.sh|up.sh|down.sh) acquire_env_lock ;;
esac
