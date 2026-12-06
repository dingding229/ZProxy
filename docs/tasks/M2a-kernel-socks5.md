# 任务单 M2a：内核框架 + Socks5 + 用户/入站 API + 流量统计（后端）

> 先读 `AGENTS.md`、`docs/DESIGN.md` §3–§6、`internal/core/core.go`（内核契约）、`internal/wire/wire.go`。
> 本任务只做后端和 Agent，前端在 M2b。除 Socks5 外的协议都不在本任务范围内。

## 0. M1b 返工：首次心跳的指标失真

**现象**：Agent 启动后的第一次心跳显示 CPU 66.7%（实际负载 0.4/4 核），上行 219 KiB/s，而网卡累计只有 1.22 KiB。

**原因**：`sysinfo.NewSampler()` 创建时记录基线，连接后几毫秒内就发出第一次心跳。采样窗口只有几毫秒，算出来的 CPU% 和速率都没有意义。

**要求**：
- `Sampler.Sample` 在距离上次基线不足 1 秒时，不计算 CPU% 和速率，也不更新基线，直接沿用上一次的有效值（刚启动时为 0）。
- 补单元测试：两次采样间隔 10 毫秒时速率为 0，间隔足够时正常计算。需要的话给 `Sampler` 注入时钟和读数函数。

## 1. 主控：用户与入站 API

### 1.1 用户（`store/users.go`、`server/users.go`）

1. `POST /api/users` `{"name","note"}`：自动生成全部凭据：
   - `sub_token`：32 字节，base64url 编码
   - `uuid`：UUID v4
   - `ss_key`：32 字节随机数，base64 编码
   - `anytls_pass`：24 位随机字母数字
   - `socks_user`：`u` 加 8 位随机小写字母数字，保证唯一
   - `socks_pass`：24 位随机
   - `snell_psk`：32 位随机字母数字
2. `GET /api/users`（附带今日和本月的流量合计）、`GET/PUT/DELETE /api/users/{id}`（`PUT` 可以修改 `name`、`note`、`enabled`）。
3. `POST /api/users/{id}/reset-credentials`：重新生成除 `sub_token` 以外的全部凭据。`POST /api/users/{id}/reset-sub-token`：只重新生成 `sub_token`。
4. 凭据会出现在 `GET /api/users/{id}` 的响应里（这是管理员面板，需要展示），但**不得写入日志**。

### 1.2 入站（`store/inbounds.go`、`server/inbounds.go`）

1. `GET/POST /api/nodes/{id}/inbounds`、`PUT/DELETE /api/inbounds/{id}`。
   字段：`tag`、`protocol`、`listen`、`port`、`settings`、`access_log`、`all_users`、`user_ids`（`all_users=false` 时生效）、`enabled`、`sort`。
2. 校验：
   - `protocol` 在本任务只允许 `socks5`，其他协议返回 400，错误码 `protocol_not_supported`；
   - `settings` 按 `wire.Socks5Settings` 严格解析，出现未知字段即报错；
   - `port` 范围 1–65535，并且在同一节点内唯一（启用和停用的入站都算），冲突时返回 409；
   - `tag` 在同一节点内唯一，只允许 `[a-z0-9-]{1,32}`。
3. `POST /api/inbounds/reality-keypair` 留到 M4 实现，目前保持 501。

### 1.3 下发

- 入站有任何变更：该节点 `revision` 加 1，然后调用 `hub.NotifyConfigChanged`。
- 用户的增删、启停、凭据变更：所有受影响节点的 `revision` 加 1 并通知。受影响的节点是指：有 `all_users=1` 的入站，或者该用户在 `inbound_users` 里。
- 这类变更封装成一个函数，例如 `server.applyChange(ctx, nodeIDs...)`，不要在每个接口里重复写。
- 以上所有操作都要写审计日志，日志里不得出现凭据。

## 2. Agent：内核

在 `internal/core/` 下实现，必须遵守 `core.go` 的契约。

1. `core/stats`：按 (用户 ID, 入站 tag) 用原子变量累计上下行字节数。提供 `Snapshot()`，返回自上次快照以来的增量，并清零计数器。要求无锁热路径，或者使用分片锁。
2. `core/tracker`：连接登记表，每条连接记录 ID、用户、入站、网络类型、来源、目标、开始时间，以及实时上下行。提供：
   - `List(userID)`
   - `Kill(ids...)`
   - `KillUser(userID)`
   - `KillUsersNotIn(inboundTag, allowedIDs)`：用户被删除或停用后，断开他们的现存连接
   - `Count()`、`Online()`：每个用户的连接数和来源 IP，供流量上报使用
3. `core/outbound/direct`：
   - 带 DNS 缓存（TTL 60 秒，上限 4096 条）；
   - `DisableIPv6` 时只解析 A 记录；
   - `BlockPrivateIP` 时拒绝回环、内网、链路本地、CGNAT、组播地址，**域名解析后也要再检查一次**（防 DNS rebinding）；
   - 拨号超时 10 秒。
4. `core/router`：实现 `core.Handler`。
   - TCP：经出站拨号后双向转发，连接两端都用计数包装。一个方向结束后半关闭（`CloseWrite`）；空闲超过 5 分钟断开。
   - UDP：按目标维护会话，空闲 60 秒回收。
   - 每条连接都要登记到 tracker，计数写入 stats。
   - Linux 上两端都是 `*net.TCPConn` 时，用 `io.Copy` 走内核的 splice 零拷贝；计数在拷贝结束后按实际字节数一次性累加，长连接要定期（比如每 64 KiB）上报，不能只在结束时才计。可以先用带计数的 `io.CopyBuffer`（`sync.Pool` 复用 32 KiB 缓冲区）实现，并在报告里说明。
5. `core/proto/socks5`：在 `init()` 里 `core.Register(wire.ProtoSocks5, ...)`。
   - 只接受 RFC 1928 的用户名/密码认证（RFC 1929），拒绝无认证方式。用户表通过 `atomic.Pointer[map[string]user]` 保存，`UpdateUsers` 整表替换。
   - 支持 CONNECT，以及 `settings.udp=true` 时的 UDP ASSOCIATE。UDP 的中继地址使用与客户端相连的本地 IP；中继只接受来自该客户端 IP 的包；TCP 控制连接断开时，UDP 会话也要释放。
   - 握手超时 10 秒；认证失败时记一条 debug 日志（不记密码）后断开。
   - 在 `proto/all` 里加上导入。

## 3. Agent：配置管理（`internal/agent/manager`）

1. 收到 `config.apply` 后与当前状态比较：
   - 新增的入站 → 构造并启动；
   - 删除的入站 → 关闭；
   - 只有 `Users` 变化 → 调用 `UpdateUsers`，再 `KillUsersNotIn`；
   - 其他字段变化 → 先关闭旧的，再启动新的。端口没变的情况下要处理端口占用，可以短暂重试。
2. 某个入站失败不能影响其他入站；`config.result` 逐个列出失败的入站。
3. 已应用的配置写入 `DataDir/applied.json`。Agent 重启后先按这份配置把入站拉起来（主控暂时连不上时，代理服务也不中断），连上主控后以主控下发的为准。
4. 心跳的 `proxy_conns` 取 `tracker.Count()`。

## 4. 流量上报与入库

1. Agent 每 `traffic_interval_sec` 执行一次：
   - 调 `stats.Snapshot()`，和磁盘上未确认的增量合并，`seq` 加 1，**先写入 `PendingTrafficPath()`（写临时文件再 rename，保证原子性），再发送**；
   - 收到对应 `seq` 的 ack 后删除 pending 文件；
   - 断线重连后先重发 pending；
   - 没有任何增量时也要发送，内容只有 `online`，`items` 为空，这样主控能更新在线用户。
2. 主控收到 `traffic.report` 后：
   - `seq <= nodes.last_traffic_seq` 时直接 ack，不入库（去重）；
   - 否则在**同一个事务里**：把入站 tag 映射为 `inbound_id`（找不到的记一条 warn 日志后跳过）；按上报的 `time` 对齐到整点，累加进 `traffic_hourly`；按 `settings.timezone`（默认 `Asia/Shanghai`）对齐到当天零点，累加进 `traffic_daily`；更新 `last_traffic_seq`。提交后再 ack。
   - `online` 存在 Hub 内存里，用于后续的在线用户展示。
3. 每天清理 30 天前的 `traffic_hourly`。

## 5. 主控：统计与连接 API

1. `GET /api/stats/overview`：今日、本月的总流量，各节点今日流量，各用户今日和本月流量，当前在线用户数。
2. `GET /api/stats/traffic?user_id=&node_id=&from=&to=&granularity=hour|day`：返回时间序列。`from`/`to` 是 unix 秒，最长跨度：小时粒度 31 天，天粒度 366 天。
3. `GET /api/nodes/{id}/conns`（通过 `hub.Request` 发 `conn.list`，超时 5 秒）、`POST /api/nodes/{id}/conns/kill`（`conn.kill`）。

## 6. 测试

1. 单元测试，全部要求 `-race` 通过：
   - stats：并发累加与快照的总量守恒
   - tracker
   - direct 出站对内网地址的拦截，包括域名解析后的检查
   - socks5：认证成功/失败、CONNECT 到本地 echo 服务、UDP ASSOCIATE 往返、`UpdateUsers` 之后旧用户无法登录
   - router 计数的准确性：传输 1 MiB 后计数与实际字节一致
   - manager 的差异计算
   - pending 文件的持久化与重发
   - 主控流量入库：重复 `seq` 去重、小时和天的累加
2. `deploy/dev/compose.yml`：给 agent 发布端口 `127.0.0.1:18100-18109:18100-18109`。
3. `scripts/dev/e2e-m2.sh`：可以重复运行，开始前先清理环境，结束时输出 PASS 或 FAIL。依次：
   1. 起 master 和 agent，登录，建节点，起 agent，等到在线；
   2. 建用户 A 和 B，建 socks5 入站（端口 18100，`all_users=true`）；
   3. 等 `applied_rev == revision`；
   4. 在服务器上执行 `curl --socks5-hostname <A 的账号>@127.0.0.1:18100 -o /dev/null https://speed.cloudflare.com/__down?bytes=5000000`，确认成功；用错误密码时必须失败；
   5. 等一个流量周期以上，确认 `GET /api/stats/overview` 中用户 A 今日下行 ≥ 5,000,000 字节，用户 B 为 0；
   6. 停用用户 A，确认 A 已无法连接，B 仍然可以；
   7. 重启 agent 容器，确认重启前未确认的流量没有丢失，也没有重复计算：在一个流量周期内下载后立即重启，再比较总量；
   8. 发起一个长连接，比如带 `--limit-rate` 的慢速下载，调用 `conns` 接口能看到它，调用 `kill` 后 curl 中断。

## 验收标准（Claude 会逐条核对）

- `scripts/dev/go.sh vet ./...`、`CGO_ENABLED=1 scripts/dev/go.sh test -race ./...` 全部通过
- `scripts/dev/e2e-m1.sh` 和 `scripts/dev/e2e-m2.sh` 都输出 PASS
- 流量误差：e2e 第 5 步中统计值与实际下载量之比在 1.0–1.05 之间（协议开销与 TLS 握手导致略大于实际下载量，属于正常）
- 没有修改契约文件；新增 Go 依赖为零（只用标准库和已批准的依赖）
- 结束时按 `AGENTS.md` §4 的格式交付报告
