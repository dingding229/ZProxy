# 任务单 E2：出站与分流

执行会话：T7。先读：
- `docs/design/extensions.md` §3；
- `docs/design/e2-outbound-spike.md`（你自己的 spike）；
- `internal/wire/wire.go` 末尾「出站与分流」一节。契约已由 Claude 写好，**不要再改**；觉得不够用，在报告里提具体建议。

## 0. 已经定下的决策（和 spike 草案不同的地方以这里为准）
- **契约**：
  - 出站 settings 用 `json.RawMessage` 加分类型结构体，和入站一致；
  - `node` 出站的客户端安全层用新的 `ClientSecurity`，传输层复用 `TransportSettings`；
  - WireGuard 的 `Reserved` 是 `[]int`，不是 `[]byte`（避免 JSON 里变成 base64）；
  - `Hello.Capabilities` 新增 `routing.v1`。主控只向声明了该能力的 Agent 下发 `Outbounds` / `Routing` / `GeoData`；不支持的节点，在界面和接口里报 `agent_upgrade_required`，**不能静默忽略分流**。
- **`core.Outbound` 接口不变**：
  - UDP 仍用 `ListenPacket`；
  - VLESS 出站一律启用 XUDP；
  - Router 按「会话 × 出站」维护 PacketConn，同一 UDP 会话发往不同目标时，可以分流到不同出站。
- **Xray 出站**：整个 Agent 共用一个最小 Instance（`proxyman/outbound` + `app/policy`），用 `AddHandler` / `RemoveHandler` 热更新：
  - `policy` 的 `DownlinkOnly` / `UplinkOnly` 设为 5 秒，`ConnIdle` 设为 300 秒；
  - WireGuard 密钥在构造前严格校验（32 字节标准 base64）后转成 hex。非法配置返回错误，**绝不能触发 panic**，为此专门写一个测试。
- **匹配引擎**：
  - 域名用 Xray 的 `NewMphMatcherGroup`，传入前先拷贝切片；
  - CIDR 用自研排序区间二分；
  - 端口、tag、user、network 用 map 或区间。
- **geo 数据**：
  - 用 `protowire` 流式扫描，只解析规则里引用到的分类；
  - 内存峰值目标：用到 `cn` + `private` 两个分类时，加载 geoip 的过程中 RSS 增量 < 30 MB；
  - 默认数据源：geosite 用 v2fly `dlc.dat`（MIT），geoip 用 Loyalsoldier `geoip.dat`；
  - 主控设置里可以切换预设（v2fly / Loyalsoldier）或填自定义 URL；
  - **数据由主控在运行时下载**，不打进镜像；
  - 默认不自动更新，设置项打开后每周一次。
- **嗅探**：
  - 直接调用 Xray 的 `SniffTLS` / `SniffHTTP` / `SniffQUIC`，以及 `bittorrent` 嗅探；
  - **不要**用 `dispatcher.NewSniffer`；
  - 只在需要时嗅探（`SniffingSpec` 注释里写的条件）；
  - 嗅探完首包要回放，并保留 splice。
- **`BlockPrivateIP`** 继续只对 direct 出站生效。另外提供一个「屏蔽私有地址」规则模板，用 `ip_cidr` 实现，不依赖 geoip。
- **WARP**：同时支持「自动注册」和「手动导入」两种方式。
  - 自动注册由主控调用 Cloudflare 接口，`v0a` 版本号放在设置项里，有默认值；
  - 每个节点注册各自的账户，不要多个节点共用一个；
  - 私钥和 token 用 `secret.key` 派生的子密钥加密，purpose 为 `zproxy-wg-key-v1`；
  - 接入 E3 的密钥不匹配钩子：解不开的出站标记为 `needs_reentry`。

## 0.1 修订（2026-12-07，审 UI 原型后）
- WARP 新增「每节点自动注册」模式：出站全局可用（`node_id` 为空），`warp_accounts` 按 (outbound_id, node_id) 唯一，节点用到时自动异步注册；注册完成前，该节点跳过引用它的规则。
- 绑定了节点的出站，被别的节点上的路由方案引用时：在那个节点上跳过这条规则（不再返回 400），`GET /api/route-sets/{id}` 返回 `warnings`。
- 新增 `GET /api/outbounds/{id}/nodes`：按节点列出这个出站的状态。

## 1. Agent（`internal/agent`、`internal/core/router`、`internal/core/outbound/*`）
- **出站管理器**（`internal/core/outbound/manager` 或类似位置）：
  - 按 `ConfigApply.Outbounds` 增删改出站，没变化的出站不重建；
  - 已有连接继续使用旧出站，直到连接结束；
  - 被删除的出站，等它的连接全部结束后再关闭。
- **出站实现**：
  - 额外的 direct 出站：`send_through`、`domain_strategy`；
  - socks5、http：自己用标准库实现，不走 Xray；
  - node（vless / trojan / vmess / shadowsocks / ss2022）、wireguard：走共享的 Xray Instance。
- **Router**：
  - 对每条 TCP 连接和 UDP 会话，按 `RoutingSpec` 选出站；
  - 记录命中次数（`RuleHit`），以及按出站统计的流量（`OutboundTraffic`），随 `TrafficReport` 持久化，按 Seq 重发；
  - 命中 block 时：TCP 直接关闭；UDP 丢包；
  - 出站拨号失败时**不回退到 direct**，避免泄露真实出口。
- **`domain_strategy=ip_if_non_match`**：
  - 用 `OutboundSpec.DNS` 解析（为空用系统 DNS）；
  - 带 60 秒 TTL 缓存；
  - 解析失败时按「没命中」处理。
- **geo 数据**：
  - 收到新的 `GeoDataSpec` 后，先下载 `/dl/geodata/...`，校验 sha256；
  - 下载完成后，路由匹配器原子切换到新数据；
  - 下载期间：已有数据就继续用；还没有数据时，引用 geo 的规则一律视为不命中，`ConfigResult` 里报 warning。
- **出站状态**：
  - 每 60 秒对最近被引用的非内置出站做一次 TCP 握手级检查（node 出站要完成协议握手），结果放进 `Heartbeat.Outbounds`；
  - 实现 `outbound.test`。
- **能力声明**：Hello 里加上 `wire.CapRouting`。
- **清理 spike**：删除 `internal/core/outbound/spike/` 和 `scripts/dev/spike-e2-*.sh`，然后 `go mod tidy`，确认 go.mod 里只剩实际用到的依赖。

## 2. 主控
- **表**（新迁移，编号用当时下一个空闲编号）：
  - **`outbounds`**：
    - 基本字段：`id`、`name`、`type`、`settings_json`（敏感字段加密存储）；
    - `node_id`：可空。空表示全局可用；WireGuard 必须绑定节点；
    - node 类型额外存 `target_inbound_id`、`via_user_id`：用哪个用户的凭据链过去，流量记到该用户名下。界面上提示「建议专门建一个用户用于链式出站」；
    - `needs_reentry`、`created_at`、`updated_at`。
  - **`route_sets`**：`id`、`name`、`default_outbound`（`direct` / `block` / 出站 id）、`domain_strategy`、`sniffing_json`。
  - **`route_rules`**：`id`、`route_set_id`、`position`、`enabled`、`outbound`（同上）、`conditions_json`（对应 `RoutingRule` 的条件字段）、`remark`、`hit_count`、`last_hit_at`。
  - **`nodes.route_set_id`**：可空，空表示不分流。
  - **WARP 账户** `warp_accounts`：`outbound_id`、`device_id`、`token_enc`、`license`、`created_at`。
  - **`geodata`**：`kind`、`sha256`、`size`、`source_url`、`fetched_at`。文件放在 `<data_dir>/geodata/`。
- **configbuild**：
  - 把节点的路由方案展开成 `RoutingSpec`；出站 tag 一律用 `out-<id>`；
  - node 出站展开时，用目标入站的参数加 `via_user` 的凭据。目标入站在当前节点上，或者形成环，都返回 400 `outbound_loop`；
  - 规则引用的出站在该节点上不可用（绑定的是别的节点），也返回 400；
  - 出站、规则、路由方案、目标入站（包括端口、协议、REALITY 参数）、via 用户凭据、geo 数据，只要有变化，就在同一个事务里递增受影响节点的 revision。
- **API**（都需要登录，写审计，敏感字段不返回）：
  - 出站：`GET/POST /api/outbounds`、`GET/PUT/DELETE /api/outbounds/{id}`；
  - `POST /api/outbounds/{id}/test` `{node_id}`：转成 `outbound.test` 发给节点；
  - WARP：`POST /api/outbounds/warp/register` `{node_id, name}`；`POST /api/outbounds/warp/import` `{node_id, name, wireguard 参数}`；
  - 路由方案：`GET/POST /api/route-sets`、`GET/PUT/DELETE /api/route-sets/{id}`，规则整批提交（带顺序）；
  - `POST /api/route-sets/{id}/templates/{name}`：追加模板规则，模板有：
    - `block_bt`：protocols=bittorrent → block；
    - `block_private`：ip_cidr 私有段 → block；
    - `block_cn`：geosite cn + geoip cn → block；
    - `streaming_warp` `{outbound_id}`：geosite netflix / disney / openai 等 → 指定出站；
  - `PUT /api/nodes/{id}` 支持 `route_set_id`；节点没有 `routing.v1` 能力时返回 409 `agent_upgrade_required`；
  - `GET /api/geodata`、`POST /api/geodata/update`，设置项 `geodata.geosite_source`、`geodata.geoip_source`、`geodata.auto_update`；
  - `GET /api/geodata/categories?kind=geosite`：分类名列表，给前端做自动补全；
  - `GET /dl/geodata/<kind>-<sha256>.dat`：不需要登录（数据公开），只提供已登记的哈希。
- **删除限制**：
  - 删除被规则引用的出站，返回 409 `outbound_in_use`，并列出引用它的规则；
  - 删除被节点使用的路由方案，返回 409 `route_set_in_use`。
- **状态数据**：
  - 出站状态（心跳）只放内存，不入库；
  - 规则命中次数累加进 `route_rules.hit_count`；
  - 出站流量按天入库（新表 `outbound_traffic_daily`）。

## 3. 测试
- **单元测试**（`-race`）：
  - 匹配器的每类条件，以及 AND / OR 组合；
  - `ip_if_non_match`；
  - 嗅探后回放首包，数据不丢；
  - geo 流式按需解析：用自己构造的小 .dat 文件，并验证没被引用的分类没有被解析；
  - WireGuard 非法密钥返回错误、不 panic；
  - 出站热更新不中断已有连接；
  - 命中统计和出站流量持久化后重发；
  - configbuild：环检测、能力检查、revision 联动；
  - WARP 注册：用 httptest 模拟 Cloudflare；
  - 加密存储往返。
- **`scripts/dev/e2e-e2.sh`**（测试环境有锁，容器名 `zproxy-e2-*`）：
  1. 节点 A 入站 → 规则 `domain_suffix=example.test` → node 出站（VLESS + REALITY）→ 节点 B（agent2）的入站 → 目标 HTTP 服务。验证经过了 B（看 B 上 via_user 的流量增加，或者看目标服务记录的来源 IP）；
  2. socks5 出站：起一个 `zproxy-e2-socks` 容器作为上游；TCP 和 UDP（DNS）都要通；
  3. WireGuard 出站：用本地的 wireguard 服务端容器代替 WARP（参考 spike 脚本），TCP 和 UDP 都要通；
  4. block：`block_bt` 和 `block_private` 生效。BT 用一段 BitTorrent 握手报文模拟；
  5. geoip / geosite：用自己构造的小 .dat 文件，经 `/dl/geodata` 下发，规则 `geosite:test` 生效；
  6. 嗅探：客户端以 IP 为目标、带 SNI 发起 TLS 连接，按域名规则正确分流；
  7. 出站热更新：在长下载进行中修改另一个出站，下载不中断；
  8. `outbound.test` 返回出口 IP；
  9. 吞吐：经 VLESS + REALITY 出站的单连接吞吐写进报告；Agent 加载规则前后的 RSS 也写进报告。
- 直接受影响、需要跑的：e2e-e2、e2e-x1（Xray 入站走新 Router）、e2e-h1（Hysteria2 走新 Router）、e2e-m2（自研协议走新 Router）。

## 4. 交付
按 AGENTS.md §4 格式交付。另外附上：
- Agent 二进制体积变化（amd64 / arm64）；
- 给前端的字段说明（交给 T2：出站列表与表单、WARP 注册 / 导入、路由方案编辑器（规则拖拽排序、模板、命中数）、节点选择路由方案、geo 数据设置）；
- 迁移内容；
- 对契约的建议（如有）。
