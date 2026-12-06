# 任务单 M4b：VLESS XUDP + 前端所需的后端接口

前置：M4 已验收。本任务只动后端（`internal/`、`cmd/`、`migrations/`、`scripts/dev/`），**不要改 `web/`**；T1、T2 正在做前端阶段 B。
允许修改契约文件 `internal/wire/wire.go`，**仅限**本任务单明确列出的新增字段，且只能新增、不能改名或删除已有字段。

## 1. VLESS cmd=3（XUDP）

M4 验收发现 mihomo v1.19.2 的 VLESS UDP 强制走 XUDP（cmd=3），目前我们直接断开，mihomo 用户的 UDP 不可用。

- 在 `internal/core/proto/vless` 实现 XUDP 服务端：帧编解码（长度、SessionID、Status New/Keep/End/KeepAlive、Option、网络类型、目标地址、GlobalID、数据），参照 Xray 的 Mux.Cool / XUDP 文档。
- 只支持 XUDP 的 UDP 子连接；Mux.Cool 里的 **TCP 子连接**本阶段仍不支持，收到时关闭该子连接并打 debug 日志（不影响同一条连接上的其他 UDP 会话）。
- 每个 XUDP 会话交给 `router.HandlePacket`，流量归属到连接认证出的用户，进 tracker；主连接被 tracker 断开时，所有子会话一起结束。
- 单元测试：多会话并发、End 后清理、非法帧不 panic（加 `FuzzXUDPFrame`，至少 30 秒）、-race 通过。
- e2e：`scripts/dev/e2e-m4.sh` 中 mihomo 补上 UDP DNS 查询和统计验证（默认配置，不再需要绕开）；sing-box 和 Xray 额外各加一组开启 xudp / packet_encoding=xudp 的 UDP 验证。

## 2. 前端需要的接口（DESIGN.md 范围内，前端已用占位卡片标出）

所有新 SQL 放 `internal/master/store`，表结构变更写 `migrations/sqlite/00002_*.sql`。每个接口都要有 server 层单元测试；JSON 字段名用 snake_case，和现有接口风格一致。

### 2.1 用户在线状态和最近活跃时间
- 主控处理 `traffic.report` 时使用已有的 `Online []OnlineUser` 字段：在内存里按 (node, user) 维护在线连接数和 IP 列表，节点离线或 90 秒没有新报告时清除（并发结构，要有 -race 单测）。
- `users` 新增 `last_active_at`（unix 秒，可为 0），有流量或在线时更新（批量写，不要每条报告逐行 UPDATE）。
- `GET /api/users` 每项增加 `online`（bool）、`online_conns`（int）、`last_active_at`；`GET /api/users/{id}` 增加 `online_nodes: [{node_id, conns, ips}]`。
- `GET /api/conns?user_id=&node_id=`：主控并发向所有在线节点发 `conn.list` 并汇总（每项带 node_id），单个节点超时（3 秒）不影响其他节点，响应里用 `partial_nodes` 列出未返回的节点。用户详情页的「当前在线连接」和实时连接页都会用它。

### 2.2 流量按入站 / 节点拆分
- `GET /api/stats/traffic` 新增参数 `inbound_id` 和 `group_by=user|node|inbound`（不传时行为不变）。group_by 时返回每组的时间序列（`[{key, label, points:[{t, up, down}]}]`），按总量降序，最多 20 组，其余合并为「其他」。数据来自 `traffic_hourly` / `traffic_daily`（已有 inbound_id 列）。

### 2.3 跨节点入站列表
- `GET /api/inbounds`：返回所有节点的入站（含 node_id、node_name，不含私钥），支持 `?node_id=&protocol=` 筛选。

### 2.4 节点速率时间序列
- 主控在内存里为每个节点保留最近 60 分钟的心跳样本（环形缓冲，按心跳间隔采样），`GET /api/nodes/{id}/metrics?minutes=60` 返回 `[{t, cpu_pct, mem_used, net_rx_bps, net_tx_bps, proxy_conns}]`。主控重启后清空即可，不落库。

### 2.5 设置和登录会话
- `GET /api/settings`、`PUT /api/settings`：键为 `panel_url`、`sub_url`、`trusted_proxies`（CIDR 列表）、`timezone`（IANA 名称，用 `time.LoadLocation` 校验）。PUT 只接受这几个键，严格校验，写审计日志。`trusted_proxies` 生效方式：与启动配置合并后用于取客户端 IP（若现有代码里取 IP 的逻辑不便热更新，可以只在重启后生效，但要在响应里返回 `restart_required: true`）。
- `GET /api/auth/sessions`：列出当前管理员的登录会话（id 用会话哈希的前 8 位、创建时间、过期时间、IP、User-Agent、是否当前会话）。需要的列写进 00002 迁移。
- `DELETE /api/auth/sessions/{id}`：注销指定会话（不能注销当前会话，返回 400）；`POST /api/auth/sessions/revoke-others`：注销其他所有会话。

### 2.6 手动重新下发配置
- `POST /api/nodes/{id}/resync`：对该节点重新发送完整 `config.apply`（复用 applyChange 的逻辑），节点离线返回 409 `node_offline`，写审计日志。

## 3. 不在本任务内
Agent 实时日志 WS、系统日志接口、访问日志（M8）；订阅服务（M7）；Vision（另立任务）。

## 4. 验证
- `scripts/dev/go.sh vet ./...`、`CGO_ENABLED=1 scripts/dev/go.sh test -race ./...` 通过；fuzz 30 秒无崩溃。
- e2e-m1 到 e2e-m4 全部 PASS（e2e-m4 含上述 XUDP 新增验证）。
- 写 `scripts/dev/e2e-m4b.sh`：用 curl 覆盖 2.1–2.6 的每个接口（含在线状态在客户端连接期间为 true、断开 90 秒后为 false 这一项，可以把超时做成可配置以缩短测试时间）。

## 5. 交付
按 AGENTS.md §4 格式交付，另附：每个新接口的请求和响应示例（脱敏）、00002 迁移内容、wire.go 的改动（如果有）。
