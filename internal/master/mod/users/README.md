# users：用户、端口、批量操作与门户

## 职责

负责用户及协议凭据、SOCKS 凭据、用户端口分配、批量操作和幂等记录，以及门户登录、两步验证、会话、概览和在线设备。套餐计算与变更、访问规则、在线 IP 统计、订阅渲染、外部来源和订阅排序仍由各原领域负责。

## 数据表

- 独占写入：`users`（用户、协议凭据与门户配置）、`user_sessions`（门户会话）、`user_ports`（范围入站的用户端口）、`user_recovery_codes`（恢复码摘要及消费状态）、`user_batch_requests`（请求指纹、状态及响应）。
- `inbounds`、`nodes`、`forwards`：`AffectedNodeIDsForUserTx` 按授权定位落地和中转；SOCKS 凭据更新及端口同步在原事务内查入站协议、范围、授权与节点关系。`ListUserPortsByInbound` 关联 `user_plans`、`plan_sub_nodes`、`sub_nodes` 限定实际授权用户。访问规则 SQL 条件由 `TxHooks` 提供。
- `settings`：门户会话创建、触碰、清理检查实例标识，时区通过 `platform/db` 读取。`Reader` 通过 server 获取 `plans`、`user_plans`、`traffic_daily` 等流量表、`user_sub_order`、订阅风险、受出站影响的节点和入站协议。仅返回操作所需的数据，不接管这些表。
- `TxHooks`：用户删除在删除主记录后清理 `access_rules`，订阅令牌重置后清理 `sub_fetch_ips`；节点与中转版本更新在原事务内执行。失败沿用调用方错误上下文并回滚。套餐批量写入仍由原 store 的套餐事务处理。
- 迁移：`migrations/sqlite/00001_init.sql`，沿用全局 goose 顺序。

## 对外接口

- `Repository` 对 `User`、`UserSession`、`UserPort`、`UserBatchRequest` 及 `InboundSocksAccount` 提供原有查询与修改方法。`UserColumns`、`ScanUser` 供尚未迁移的入站及订阅读取使用。用户字段写入包括在线 IP 限制、外部订阅许可及合并偏好，统计与来源管理不迁移。沿用 `db.ErrNotFound`、`db.ErrConflict`、`ErrSocksUserConflict`、`ErrPortRangeExhausted`、`ErrBatchIdempotencyCapacity`。
- `InboundPortRange` 解析协议配置。`SyncInboundUserPortsTx`、`SyncInboundUserPortsWithDiffTx`、`SyncAllRangeInboundsTx` 接受现有 `*sql.Tx` 与授权、节点版本钩子，由入站、节点、转发、外部入口和套餐事务调用；不独立提交。`ReconcileAllRangeInboundUserPorts` 返回回收、分配与受影响节点。`ClearCandidateSessions` 用恢复方的候选数据库清除门户会话。
- `NewBatchManager` 管理串行执行、幂等缓存及恢复屏障；`BeginMaintenance`、`EndMaintenance`、`Reset` 由 server 在恢复时调用。`HandleBatchUsers` 校验请求指纹与代次，调用 `PlanActions` 完成套餐动作；`Plan`、`UserPlan`、`CreateUserPlanRequest`、`UserPlanSummary` 是转换投影，不包含套餐 SQL。`HTTP.DeleteUserCore` 共用单删和批量删除顺序。
- `NewPortalManager` 接收数据目录和 bcrypt 成本。`Reset` 清空恢复前的内存态。`HTTP.WithPortalAuth` 在校验会话、用户、版本及实例后才向 `PortalAuthHandler` 传递用户和会话，亦供外部来源、排序和客户端错误上报使用。门户 Cookie 为 `zproxy_portal_session`，原路径、Expires、HttpOnly、SameSite=Lax 及 Secure 判断不变。
- `Transport` 提供在线快照、通知和连接中止；`UserOnlineNode`、`OnlineSummary`、`VisitorIP`、`TrafficPoint`、`TrafficPair`、`SubTarget` 是接口投影。沿用 `wire.TypeConnKill`，未更改 Agent 协议。

`HTTP.Register` 和 `RegisterPortal` 由 server 挂载。用户管理、入站账号及用户门户配置要求管理员会话；门户仅配置与登录/二次验证入口无需门户会话。`POST /api/users/{id}/subscription/reset` 由原订阅泄露路由复用 `HandleResetUserSubToken`。

- `GET /api/inbounds/{id}/socks-accounts`
- `GET, POST /api/users`
- `POST /api/users/batch`
- `GET, PUT, DELETE /api/users/{id}`
- `PUT /api/users/{id}/socks-credentials`
- `POST /api/users/{id}/reset-credentials`
- `POST /api/users/{id}/reset-sub-token`
- `PUT /api/users/{id}/portal`
- `GET /api/portal/config`
- `POST /api/portal/auth/login`
- `POST /api/portal/auth/login/totp`
- `POST /api/portal/auth/logout`
- `GET /api/portal/me`
- `PUT /api/portal/password`
- `GET /api/portal/sessions`
- `DELETE /api/portal/sessions/{id}`
- `POST /api/portal/sessions/revoke-others`
- `POST /api/portal/totp/setup`
- `POST /api/portal/totp/confirm`
- `POST /api/portal/totp/disable`
- `GET /api/portal/overview`
- `GET /api/portal/subscription`
- `POST /api/portal/subscription/reset`
- `GET /api/portal/online-devices`

## 依赖

`server/users_module.go` 注入 `Reader`、`PlanActions`、`Transport`、订阅预览、来源过滤、审计、恢复屏障和配置通知。`store.UsersRepository` 提供数据库与事务钩子。通过 `mod/auth/api.go` 的 `Service`、`SessionFromContext`、`AuthDBGenFromContext`、`ReleaseBeforeWrite`、`IsJSONContentType`、`NewRateLimiter`、令牌、密钥、TOTP 和恢复码函数复用认证逻辑，使用 `ops.HTTPHooks` 处理通用请求。共享依赖为 `platform/db`、`wire`、`config`、`ipgeo`。

## 验证

从仓库根目录使用测试服务器脚本。需要独立测试容器、网络、空闲端口及脚本准备的 Demo 数据，无额外手工步骤。

```sh
scripts/dev/go.sh test -count=1 ./internal/master/mod/users/... ./internal/master/server/ ./internal/master/store/
CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./internal/master/mod/users/...
scripts/dev/regress.sh sockscred1 v9g ub1 sp1 extsub1 extentry1 subn1 subl1 ui
```

重点场景：

- `sockscred1`：SOCKS 凭据和入站账号。
- `v9g`：门户认证及会话。
- `ub1`：批量用户及幂等。
- `sp1`：门户路径与状态页隔离。
- `extsub1`：门户外部来源。
- `extentry1`：外部入口与用户授权。
- `subn1`：订阅节点和套餐授权。
- `subl1`：订阅泄露与重置。
- `ui`：用户密码、套餐和门户交互。

其他直接使用用户或门户接口建立测试数据、读取或变更用户的脚本（并非都专项断言本模块）：

`a1`、`als1`、`bkr1`、`dcy1`、`e2`、`e4`、`f1b`、`f2`、`f3`、`h1`、`ib1`、`ipl1`、`iplc1`、`lowmem1`、`m2`、`m3`、`m4`、`m4b`、`m5`、`m6`、`m7`、`m8`、`nf1`、`nf2`、`nf3`、`nftmiss1`、`owrt1`、`pg3`、`pk1`、`rl2`、`rs1`、`sec1`、`sna1`、`snc1`、`snsniff1`、`sq1`、`t1`、`td1`、`topo1`、`topoui1`、`v9b`、`v9c`、`v9e`、`v9h`、`x1`、`x2`。
