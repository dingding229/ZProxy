# ZProxy 外层反向代理配置说明

ZProxy 单镜像默认只监听 `127.0.0.1:8080`（内置 nginx + 前端 + 主控），TLS 终止由用户外层的 Nginx 或 Caddy 完成。

## 三种部署场景

1. **面板与订阅同域名**：直接将 `/` 反代至 `127.0.0.1:8080`（默认 `ZPROXY_BASE_PATH=/`）。
2. **订阅独立域名**：只放行 `/sub/` 路径，其余路径返回 `404`，避免通过订阅域名暴露管理面板与 `/api/`；并在主控配置 `sub_url`（或系统设置里填写订阅地址）。
3. **子路径部署（如 `/zp/`）**：
   - ZProxy 容器设置 `ZPROXY_BASE_PATH=/zp/`；
   - 外层反代将 `/zp/` **原样透传**给 `127.0.0.1:8080`（不要在外层去掉 `/zp/`），由镜像内 nginx 统一渲染 `<base href="/zp/">` 并在转发给主控时剥离前缀。

## 关键配置项

- **WebSocket 与 SSE 日志流**：
  - Nginx 需配置 `proxy_http_version 1.1`、`Upgrade` / `Connection`、`proxy_read_timeout 3600s` 以及 `proxy_buffering off`（保证 `/api/agent/ws` 长连接与 `/api/nodes/{id}/logs` SSE 实时推送不被缓冲）。
  - Caddy v2 原生支持 WebSocket，配合 `flush_interval -1` 保证 SSE 实时输出。
- **上传大小限制**：
  - 备份恢复接口允许上传最高 512 MiB 文件；外层反代需设置 `client_max_body_size 600m`（Nginx）或 `request_body { max_size 600MB }`（Caddy），并开启 `proxy_request_buffering off`。
- **`trusted_proxies` 与真实客户端 IP**：
  - 主控始终信任 `127.0.0.1/32` 和 `::1/128`（镜像内 nginx）。
  - 若外层 Nginx / Caddy 与 ZProxy 容器位于同一 Docker 网络或独立宿主机，请把外层反代的 IP/CIDR 配置到 `ZPROXY_TRUSTED_PROXIES`（如 `ZPROXY_TRUSTED_PROXIES=172.16.0.0/12`），否则主控将忽略外层传入的 `X-Forwarded-For` 以防伪造。
- **订阅令牌日志脱敏**：
  - Nginx 示例通过 `map $request_uri` 将 `/sub/<token>` 替换为 `/sub/***` 后再写入访问日志，避免订阅令牌落盘。

## XHTTP 上下行分离反代（`xhttp-split-nginx.conf`）

用于 VLESS + XHTTP 上下行分离（`#12`）：将经 CDN / 外部 HTTPS 进入的上行 `POST` 流量通过 HTTP/2（h2c）转发到节点本机的明文 XHTTP 入站（如 `127.0.0.1:18301`），与同节点 443 REALITY 入站回落过来的下行 `GET` 流量汇聚到同一 XHTTP Listener。

关键注意点：
1. 必须使用 `grpc_pass grpc://127.0.0.1:<port>;`（强制 HTTP/2 h2c 回源），不要用 HTTP/1.1 `proxy_pass`，否则流式 POST 易被缓冲截断。
2. `grpc_pass` 末尾**不得**带路径或斜杠，确保 `/<path>/<sessionId>/<seq>` 原样透传给 Xray `splithttp`。
3. 关闭请求体大小限制（`client_max_body_size 0`），并调大 `grpc_read_timeout` / `grpc_send_timeout`；若使用 Cloudflare 等 CDN，建议 `mode` 设为 `packet-up` 或 `auto`。
