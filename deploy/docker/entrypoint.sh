#!/bin/sh
set -eu

ZPROXY_BASE_PATH="${ZPROXY_BASE_PATH:-/}"
ZPROXY_HTTP_PORT="${ZPROXY_HTTP_PORT:-8080}"
ZPROXY_MAX_UPLOAD="${ZPROXY_MAX_UPLOAD:-600m}"
MASTER_UPSTREAM="${ZPROXY_MASTER_UPSTREAM:-127.0.0.1:8081}"
RUN_DIR="/run/zproxy"
WEB_DIR="/usr/share/zproxy/web"
TEMPLATE="/etc/zproxy/nginx.conf.template"

# 校验环境变量，防止非法字符破坏 nginx.conf 语法或注入错误页 HTML
case "$ZPROXY_HTTP_PORT" in
    ''|*[!0-9]*)
        echo "错误：ZPROXY_HTTP_PORT 必须为 1-65535 的整数，当前值: $ZPROXY_HTTP_PORT" >&2
        exit 1
        ;;
esac
if [ "$ZPROXY_HTTP_PORT" -lt 1 ] || [ "$ZPROXY_HTTP_PORT" -gt 65535 ]; then
    echo "错误：ZPROXY_HTTP_PORT 超出范围 (1-65535)，当前值: $ZPROXY_HTTP_PORT" >&2
    exit 1
fi

if ! printf '%s' "$ZPROXY_MAX_UPLOAD" | grep -Eq '^[0-9]+[kKmMgG]?$'; then
    echo "错误：ZPROXY_MAX_UPLOAD 格式非法（示例 600m），当前值: $ZPROXY_MAX_UPLOAD" >&2
    exit 1
fi

if ! printf '%s' "$MASTER_UPSTREAM" | grep -Eq '^([A-Za-z0-9._-]+|\[[0-9a-fA-F:]+\]):[0-9]+$'; then
    echo "错误：ZPROXY_MASTER_UPSTREAM 格式非法（示例 127.0.0.1:8081），当前值: $MASTER_UPSTREAM" >&2
    exit 1
fi

# 规范化并校验 base_path：
# "/" -> BASE_PREFIX=""，BASE_HREF="/"
# "/zp" 或 "/zp/" -> BASE_PREFIX="/zp"，BASE_HREF="/zp/"
if printf '%s' "$ZPROXY_BASE_PATH" | grep -Eq '[^A-Za-z0-9._/-]' || printf '/%s/' "$ZPROXY_BASE_PATH" | grep -Fq '/..'; then
    echo "错误：ZPROXY_BASE_PATH 包含非法字符或路径穿越（仅允许字母、数字、.、_、-、/），当前值: $ZPROXY_BASE_PATH" >&2
    exit 1
fi
clean_bp="$(printf '%s' "$ZPROXY_BASE_PATH" | sed -e 's#^/*##' -e 's#/*$##')"
if [ -z "$clean_bp" ]; then
    BASE_PREFIX=""
    BASE_PREFIX_REGEX=""
    BASE_HREF="/"
else
    BASE_PREFIX="/${clean_bp}"
    BASE_PREFIX_REGEX="$(printf '%s' "$BASE_PREFIX" | sed 's/\./\\./g')"
    BASE_HREF="/${clean_bp}/"
fi

# 准备可写运行目录（支持只读根文件系统，/run/zproxy 可挂 tmpfs）
mkdir -p \
    "$RUN_DIR/client_body" \
    "$RUN_DIR/proxy" \
    "$RUN_DIR/fastcgi" \
    "$RUN_DIR/uwsgi" \
    "$RUN_DIR/scgi"

# 生成 nginx 自身错误页（中文监控大屏伪装 404 风格，样式内联，不暴露 ZProxy/nginx）
cat <<EOF > "$RUN_DIR/__zproxy_err.html"
<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>404 · 页面不存在</title>
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%230e131b'/%3E%3Cpath d='M4 17h5l3-8 5 14 3-6h8' fill='none' stroke='%2338bdf8' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
  <style>
    :root { --bg:#080b10; --grid:rgba(56,189,248,.06); --card:#0e131b; --border:#1d2735; --text:#e2e8f0; --muted:#8b9bb4; --accent:#38bdf8; }
    @media (prefers-color-scheme: light) {
      :root { --bg:#f1f4f8; --grid:rgba(2,132,199,.07); --card:#ffffff; --border:#d8e1ec; --text:#0f172a; --muted:#52627a; --accent:#0284c7; }
    }
    * { box-sizing:border-box; margin:0; padding:0; }
    body { min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px; background:var(--bg); background-image:radial-gradient(var(--grid) 1px, transparent 1px); background-size:24px 24px; color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei","Noto Sans CJK SC",sans-serif; }
    .card { width:100%; max-width:420px; padding:36px 28px; text-align:center; background:var(--card); border:1px solid var(--border); border-radius:12px; }
    .mark { width:40px; height:40px; margin:0 auto 16px; border-radius:10px; display:flex; align-items:center; justify-content:center; border:1px solid var(--border); color:var(--accent); }
    .code { font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; font-variant-numeric:tabular-nums; font-size:52px; font-weight:700; line-height:1.1; letter-spacing:2px; }
    .msg { margin:12px 0 24px; font-size:14px; color:var(--muted); }
    .link { display:inline-block; padding:8px 16px; border:1px solid var(--border); border-radius:8px; color:var(--accent); text-decoration:none; font-size:13px; }
    .link:hover { border-color:var(--accent); }
  </style>
</head>
<body>
  <main class="card">
    <div class="mark" aria-hidden="true">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12h4l3-7 4 14 3-7h6"/></svg>
    </div>
    <div class="code">404</div>
    <p class="msg">页面不存在或无法访问</p>
    <a class="link" href="${BASE_HREF}">← 返回首页</a>
  </main>
</body>
</html>
EOF

# 按是否配置了非根 base_path 生成主控动态分发路由块
if [ -z "$BASE_PREFIX" ]; then
    SPA_ROUTES_BLOCK="        location @master_fallback {
            internal;
            proxy_pass http://${MASTER_UPSTREAM};
            proxy_http_version 1.1;
            proxy_set_header Host \$http_host;
            proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto \$proxy_x_forwarded_proto;
            proxy_set_header X-Forwarded-Host \$http_host;
        }

        location / {
            proxy_pass http://${MASTER_UPSTREAM};
            proxy_http_version 1.1;
            proxy_set_header Host \$http_host;
            proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto \$proxy_x_forwarded_proto;
            proxy_set_header X-Forwarded-Host \$http_host;
        }"
else
    SPA_ROUTES_BLOCK="        location @master_fallback {
            internal;
            rewrite ^${BASE_PREFIX_REGEX}(/.*)$ \$1 break;
            proxy_pass http://${MASTER_UPSTREAM};
            proxy_http_version 1.1;
            proxy_set_header Host \$http_host;
            proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto \$proxy_x_forwarded_proto;
            proxy_set_header X-Forwarded-Host \$http_host;
        }

        location = ${BASE_PREFIX} {
            return 301 ${BASE_PREFIX}/;
        }

        location ${BASE_PREFIX}/ {
            rewrite ^${BASE_PREFIX_REGEX}(/.*)$ \$1 break;
            proxy_pass http://${MASTER_UPSTREAM};
            proxy_http_version 1.1;
            proxy_set_header Host \$http_host;
            proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto \$proxy_x_forwarded_proto;
            proxy_set_header X-Forwarded-Host \$http_host;
        }

        location / {
            return 404;
        }"
fi

export ZPROXY_HTTP_PORT ZPROXY_MAX_UPLOAD MASTER_UPSTREAM BASE_PREFIX BASE_PREFIX_REGEX SPA_ROUTES_BLOCK
envsubst '${ZPROXY_HTTP_PORT} ${ZPROXY_MAX_UPLOAD} ${MASTER_UPSTREAM} ${BASE_PREFIX} ${BASE_PREFIX_REGEX} ${SPA_ROUTES_BLOCK}' \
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

# 确保数据目录对 zproxy (uid 10001) 可写（I-09：不静默吞掉权限错误）
if [ -d /var/lib/zproxy ]; then
    if ! chown -R 10001:10001 /var/lib/zproxy; then
        echo "zproxy-entrypoint: WARNING: chown -R 10001:10001 /var/lib/zproxy failed; checking writability for uid 10001" >&2
    fi
    if ! su-exec 10001:10001 test -w /var/lib/zproxy; then
        echo "zproxy-entrypoint: ERROR: /var/lib/zproxy is not writable by uid 10001 (zproxy); check volume permissions or mount options" >&2
        exit 1
    fi
fi

# 强制主控在单镜像内监听 127.0.0.1:8081（由 nginx 对外提供 ZPROXY_HTTP_PORT）
export ZPROXY_LISTEN="${ZPROXY_LISTEN:-127.0.0.1:8081}"
export ZPROXY_BASE_PATH="$BASE_HREF"
export ZPROXY_WEB_DIR="${ZPROXY_WEB_DIR:-$WEB_DIR}"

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
