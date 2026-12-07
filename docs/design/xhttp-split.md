# #12 VLESS XHTTP 上下行分离设计说明（已落地，含 X2c PROXY protocol v2）

> 关联任务单：`docs/tasks/X2-xhttp-enc-split.md` §3
> 参考调研：`docs/design/client-matrix.md` §4

---

## 1. 服务端拓扑（两路汇聚至同一 XHTTP Listener）

Xray-core 的 XHTTP 会话表（`transport/internet/splithttp/hub.go` 的 `sessions`）属于**单个 XHTTP Listener 实例内部**，不同 XHTTP 入站之间无法共享 `sessionId`。因此上下行分离必须让两路流量汇聚到**同一个 VLESS + XHTTP + `security=none` 入站**（监听回环地址 `127.0.0.1:<xhttp_port>`）：

```text
上行 (POST): Client ──TLS──▶ CDN ──TLS──▶ 用户 Nginx (HTTP/2 回源 grpc_pass / h2c) ──┐
                                                                                    ▼
                                                            [同一 VLESS + XHTTP(none) 入站]
                                                            listen: 127.0.0.1:<xhttp_port>
                                                            path: /xhttp  (mode: packet-up / stream-up / auto)
                                                                                    ▲
下行 (GET):  Client ──────REALITY──────▶ 同节点 443 REALITY 入站 (VLESS TCP+REALITY) ─┘
                                         经 fallbacks (alpn="h2", path="/xhttp") 回落至 127.0.0.1:<xhttp_port>
```

**为什么这样可行**：
- 客户端发起连接时，上行（`POST /xhttp/<sessionId>[/<seq>]`）发往 CDN 域名，经 Nginx `grpc_pass`（h2c）进入 `127.0.0.1:<xhttp_port>`；
- 客户端同时把下行（`GET /xhttp/<sessionId>`）发往 `downloadSettings` 指定的同节点 443 REALITY 端口；
- 443 端口上的 REALITY 入站收到非 VLESS 二进制头（而是 HTTP/2 明文流，ALPN=`h2`，路径前缀 `/xhttp`）时，走 Xray VLESS `fallbacks` 转发至 `127.0.0.1:<xhttp_port>`；
- `127.0.0.1:<xhttp_port>` 的 `splithttp/hub.go` 按 `sessionId` 把来自 Nginx 的上行 `POST` 与来自 REALITY 回落的下行 `GET` 拼成一条完整双向流，再经 ZProxy `Dispatcher` 交给 `Router` / `Tracker` / `Stats` 统计与转发。
- **验证计划（批准后实现阶段）**：在 `e2e-x2.sh` 中增加 `#12` 实测用例：客户端上行发往 `zproxy-x2-nginx:18443`（CDN 模拟），`downloadSettings` 下行发往同节点 `zproxy-dev-agent:18320`（REALITY 入口，回落指向 `127.0.0.1:18321` 明文 XHTTP），验证 5 MB 往返连通且流量完整归属到 XHTTP 入站。

---

## 2. 回落建模与 `internal/wire` 字段草案

### 2.1 选择：在 `VLESSSettings` 中新增 `Fallbacks`

Xray-core 的 VLESS 入站原生支持 `fallbacks`（`vlessinbound.Config.Fallbacks`），且 REALITY 入站在完成 REALITY 握手后，对非合法 VLESS 载荷会直接交给 VLESS `fallbacks` 分发（按 `name` / `alpn` / `path` 匹配）。因此直接在 `wire.VLESSSettings` 增加可选字段 `Fallbacks` 最贴合 Xray 原生能力，不引入新协议类型。

### 2.2 `wire.go` 契约草案

```go
// FallbackRule 描述 VLESS 入站的一条回落规则（当前主要用于 #12 XHTTP 上下行分离）。
type FallbackRule struct {
    Name string `json:"name,omitempty"` // 可选 SNI 匹配，空表示任意
    ALPN string `json:"alpn,omitempty"` // 可选 ALPN 匹配（"" | "h2" | "http/1.1"），空表示任意
    Path string `json:"path,omitempty"` // 可选路径前缀，必须以 "/" 开头或为空
    Dest string `json:"dest"`           // 目标地址，仅允许回环 "127.0.0.1:<port>" 或 "[::1]:<port>"
    Xver int    `json:"xver,omitempty"` // PROXY protocol 版本：0 关闭，1/2 为 v1/v2（#12 默认自动填 2）
}

// 在 wire.VLESSSettings 中追加：
type VLESSSettings struct {
    Flow       string            `json:"flow"`
    Decryption string            `json:"decryption"`
    UDP        bool              `json:"udp"`
    Transport  TransportSettings `json:"transport"`
    Security   SecuritySettings  `json:"security"`
    Fallbacks  []FallbackRule    `json:"fallbacks,omitempty"` // 仅允许 tcp + tls/reality 且 decryption=="none"
}
```

### 2.3 主控校验规则
1. `fallbacks` 仅允许用于 `protocol == "vless"`、`transport.type == "tcp"`、`security.type in {"tls", "reality"}` 且 `decryption == "none"`（Xray 源码已禁止 `decryption != "none"` 与 `fallbacks` 共存）。
2. `dest` **仅允许回环地址**（`127.0.0.1:<port>` 或 `[::1]:<port>`，端口 1–65535），防止管理员误配造成内网 SSRF 或开放转发。
3. `path` 若非空必须以 `/` 开头；`alpn` 仅允许 `""` / `"h2"` / `"http/1.1"`；`xver` 仅允许 `0 | 1 | 2`；单入站最多 16 条规则。
4. **接收端 PROXY protocol 信任边界（X2c）**：
   - 绑定 `#12` 时，主控自动在下行 REALITY 入站补上默认回落 `{alpn: "", path: "", dest: "127.0.0.1:<xhttp_port>", xver: 2}`，并在 `configbuild` 下发时自动为对应 XHTTP 入站的 `transport.extra` 注入 `acceptProxyProtocol: true`（不污染数据库与 M7 订阅；老 X2b 数据亦在下发时自动补齐 `xver=2` 与 `acceptProxyProtocol: true`）；
   - Agent 侧通过 `finalmask.Tcpmask` 在 XHTTP 监听层封装受控 PROXY protocol 连接：
     - **仅信任来自回环地址（`127.0.0.1` / `::1`）的 PROXY v1/v2 头**，将真实客户端地址透传为 `RemoteAddr`（在线 IP、访问日志来源 IP 与真实客户端一致）；
     - **不带 PROXY 头的回环连接直接兼容透传**（`proxyproto.USE` 策略，兼容升级过渡期与本机非 PROXY 反代）；
     - **非回环来源（外部直连）若携带 PROXY v1/v2 签名，直接拒绝并关闭连接**（`ErrExternalProxyProtocolRejected`），防止来源 IP 伪造；非回环的普通 HTTP/2 连接（如独立容器 Nginx `grpc_pass`）不受影响。

---

## 3. 主控与订阅建模（`download_settings` 与 `cdn_host`）

### 3.1 存储位置：新增独立轻量表 `inbound_xhttp_splits`（迁移 `00017_xhttp_splits.sql`）

不把关联 ID 塞进 `inbounds.settings_json`（因为 `settings_json` 会原样下发给 Agent，而 `download_settings` / `cdn_host` 纯属**订阅侧元数据**，Agent 完全不需要知道），也不在 `inbounds` 表加只服务单一组合的稀疏列。建议独立建表：

```sql
-- 00017_xhttp_splits.sql
CREATE TABLE inbound_xhttp_splits (
    inbound_id           INTEGER PRIMARY KEY REFERENCES inbounds(id) ON DELETE CASCADE,
    download_inbound_id  INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE RESTRICT,
    cdn_host             TEXT    NOT NULL, -- 上行 CDN 域名（客户端连接地址与 Host/SNI）
    cdn_port             INTEGER NOT NULL DEFAULT 443,
    download_host        TEXT    NOT NULL DEFAULT '', -- 可选覆盖下行地址，空则取节点 address
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL
);
```

### 3.2 一致性保障
1. **创建/更新校验**：
   - `inbound_id` 必须是 `vless` + `xhttp` + `security=none`；
   - `download_inbound_id` 必须在**同一节点**上，且为 `vless` + `tcp` + `reality`（并建议检查其 `fallbacks` 中包含指向 `127.0.0.1:<xhttp_port>` 的条目，缺失时给出 warning 或由前端一键补全）；
2. **引用的 REALITY 入站修改了参数**（如换了端口、`short_ids`、`server_names`、`private_key`）：
   - 因为订阅生成器在生成订阅时**实时联表读取 `download_inbound_id` 对应的 REALITY 入站最新配置**，无需拷贝冗余字段，修改后订阅自动生效，永远不会漂移。
3. **引用的 REALITY 入站被删除或停用**：
   - 外键 `ON DELETE RESTRICT` 阻止误删仍在被 `#12` 引用的 REALITY 入站（API 返回 `409 in_use` 并提示引用它的 XHTTP 入站 tag，需先解除绑定或删除 XHTTP 入站）；
   - 若 REALITY 入站被停用（`enabled=0`），订阅侧在渲染 `#12` 时跳过 `downloadSettings`（降级或过滤，不输出不可用节点），并在入站详情返回 `warnings` 提示「关联的下行 REALITY 入站已停用」。
4. **API 形态**：在入站详情/创建/编辑接口可选附带 `xhttp_split: { download_inbound_id, cdn_host, cdn_port, download_host }`（仅当入站为 `vless + xhttp + none` 时接受），不破坏现有 API 兼容。

---

## 4. Nginx 反代配置示例（交给 M8 放入 `scripts/proxy/`）

```nginx
# /etc/nginx/conf.d/zproxy-xhttp.conf
# 用于将 CDN / 外部 HTTPS 上行流量通过 HTTP/2 (h2c) 转发至本机明文 XHTTP 入站（127.0.0.1:18301）。
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;

    server_name cdn.example.com;

    ssl_certificate     /etc/nginx/certs/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    # XHTTP 必须关闭请求体大小限制，并维持长连接超时（grpc_pass 默认流式转发）
    client_max_body_size 0;
    grpc_read_timeout    315s;
    grpc_send_timeout    5m;

    # 路径与 ZProxy XHTTP 入站的 transport.path 一致；必须完整透传 URI（勿加尾斜杠改写路径）
    location /xhttp {
        grpc_pass grpc://127.0.0.1:18301;
        grpc_set_header Host $host;
        grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    # 其他路径返回正常站点或 404
    location / {
        return 404;
    }
}
```

> 关键注意点：
> 1. 必须使用 `grpc_pass grpc://127.0.0.1:<port>;`（强制 HTTP/2 h2c 回源），不要用 HTTP/1.1 `proxy_pass`，否则流式 POST 易被缓冲截断。
> 2. `grpc_pass` 末尾**不得**带路径/斜杠，确保 `/<path>/<sessionId>/<seq>` 原样透传给 Xray `splithttp`。
> 3. 若使用 Cloudflare 等免费 CDN，推荐客户端/服务端 `mode` 设为 `packet-up` 或 `auto`。
