#!/bin/sh
set -eu

ZPROXY_BASE_PATH="${ZPROXY_BASE_PATH:-/}"
ZPROXY_HTTP_PORT="${ZPROXY_HTTP_PORT:-8080}"
ZPROXY_MAX_UPLOAD="${ZPROXY_MAX_UPLOAD:-600m}"
MASTER_UPSTREAM="${ZPROXY_MASTER_UPSTREAM:-127.0.0.1:8081}"
RUN_DIR="/run/zproxy"
WEB_DIR="/usr/share/zproxy/web"
TEMPLATE="/etc/zproxy/nginx.conf.template"

# 规范化 base_path：
# "/" -> BASE_PREFIX=""，BASE_HREF="/"
# "/zp" 或 "/zp/" -> BASE_PREFIX="/zp"，BASE_HREF="/zp/"
clean_bp="$(printf '%s' "$ZPROXY_BASE_PATH" | sed -e 's#^/*##' -e 's#/*$##')"
if [ -z "$clean_bp" ]; then
    BASE_PREFIX=""
    BASE_HREF="/"
else
    BASE_PREFIX="/${clean_bp}"
    BASE_HREF="/${clean_bp}/"
fi

# 准备可写运行目录（支持只读根文件系统，/run/zproxy 可挂 tmpfs）
mkdir -p \
    "$RUN_DIR/client_body" \
    "$RUN_DIR/proxy" \
    "$RUN_DIR/fastcgi" \
    "$RUN_DIR/uwsgi" \
    "$RUN_DIR/scgi"

# 渲染 index.html 中的 %ZP_BASE%
if [ -f "$WEB_DIR/index.html" ]; then
    sed "s|%ZP_BASE%|${BASE_HREF}|g" "$WEB_DIR/index.html" > "$RUN_DIR/index.html"
fi

# 按是否配置了非根 base_path 生成 SPA 路由块
if [ -z "$BASE_PREFIX" ]; then
    SPA_ROUTES_BLOCK="        location / {
            root /usr/share/zproxy/web;
            try_files \$uri @spa;
        }"
else
    SPA_ROUTES_BLOCK="        location = ${BASE_PREFIX} {
            return 301 ${BASE_PREFIX}/;
        }

        location ^~ ${BASE_PREFIX}/ {
            alias /usr/share/zproxy/web/;
            error_page 404 =200 @spa;
        }

        location / {
            return 404;
        }"
fi

export ZPROXY_HTTP_PORT ZPROXY_MAX_UPLOAD MASTER_UPSTREAM BASE_PREFIX SPA_ROUTES_BLOCK
envsubst '${ZPROXY_HTTP_PORT} ${ZPROXY_MAX_UPLOAD} ${MASTER_UPSTREAM} ${BASE_PREFIX} ${SPA_ROUTES_BLOCK}' \
    < "$TEMPLATE" > "$RUN_DIR/nginx.conf"

# 仅运行 nginx 模式（供 deploy/dev/compose.yml 的 zproxy-dev-web 使用）
if [ "${ZPROXY_NGINX_ONLY:-0}" = "1" ]; then
    exec nginx -c "$RUN_DIR/nginx.conf" -g "daemon off;"
fi

# 准备主控配置文件：已存在则保持原文件不改写（由主控读取环境变量覆盖对应项）；
# 不存在则生成默认配置（优先写 /etc/zproxy/config.yaml，若只读则落到 /run/zproxy/config.yaml）。
CFG_PATH="/etc/zproxy/config.yaml"
if [ ! -f "$CFG_PATH" ]; then
    DEFAULT_CFG="$(cat <<'EOF'
listen: 127.0.0.1:8081
base_path: /
data_dir: /var/lib/zproxy
trusted_proxies:
  - 127.0.0.1/32
  - ::1/128
log:
  level: info
EOF
)"
    if ( : > "$CFG_PATH" ) 2>/dev/null; then
        printf '%s\n' "$DEFAULT_CFG" > "$CFG_PATH"
        chmod 644 "$CFG_PATH" || true
    else
        CFG_PATH="$RUN_DIR/config.yaml"
        printf '%s\n' "$DEFAULT_CFG" > "$CFG_PATH"
        chmod 644 "$CFG_PATH"
    fi
fi

# 确保数据目录对 zproxy (uid 10001) 可写
if [ -d /var/lib/zproxy ]; then
    chown -R 10001:10001 /var/lib/zproxy 2>/dev/null || true
fi

# 强制主控在单镜像内监听 127.0.0.1:8081（由 nginx 对外提供 ZPROXY_HTTP_PORT）
export ZPROXY_LISTEN="${ZPROXY_LISTEN:-127.0.0.1:8081}"
export ZPROXY_BASE_PATH="$BASE_HREF"

MASTER_PID=""
NGINX_PID=""
SHUTTING_DOWN=0

shutdown_all() {
    SHUTTING_DOWN=1
    if [ -n "$NGINX_PID" ] && kill -0 "$NGINX_PID" 2>/dev/null; then
        kill -TERM "$NGINX_PID" 2>/dev/null || true
    fi
    if [ -n "$MASTER_PID" ] && kill -0 "$MASTER_PID" 2>/dev/null; then
        kill -TERM "$MASTER_PID" 2>/dev/null || true
    fi
    if [ -n "$NGINX_PID" ]; then
        wait "$NGINX_PID" 2>/dev/null || true
    fi
    if [ -n "$MASTER_PID" ]; then
        wait "$MASTER_PID" 2>/dev/null || true
    fi
    exit 0
}

trap shutdown_all TERM INT QUIT

su-exec 10001:10001 /usr/local/bin/zproxy-master -c "$CFG_PATH" &
MASTER_PID=$!

nginx -c "$RUN_DIR/nginx.conf" -g "daemon off;" &
NGINX_PID=$!

# 监控两个进程：任一退出即终止另一个并以非 0 状态退出
while kill -0 "$MASTER_PID" 2>/dev/null && kill -0 "$NGINX_PID" 2>/dev/null; do
    sleep 1 &
    wait $! 2>/dev/null || true
done

if [ "$SHUTTING_DOWN" -eq 1 ]; then
    exit 0
fi

if kill -0 "$NGINX_PID" 2>/dev/null; then
    echo "zproxy-entrypoint: zproxy-master exited unexpectedly, stopping nginx" >&2
    kill -TERM "$NGINX_PID" 2>/dev/null || true
    wait "$NGINX_PID" 2>/dev/null || true
fi
if kill -0 "$MASTER_PID" 2>/dev/null; then
    echo "zproxy-entrypoint: nginx exited unexpectedly, stopping zproxy-master" >&2
    kill -TERM "$MASTER_PID" 2>/dev/null || true
    wait "$MASTER_PID" 2>/dev/null || true
fi

exit 1
