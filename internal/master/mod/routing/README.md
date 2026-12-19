# routing：出站、分流、WARP 与地理数据

## 职责
维护出站和路由集、WARP 注册与凭据、GeoSite/GeoIP 文件和出站探测。节点能力的写入、出站流量日汇总、配置组装及下发仍由原领域负责。

## 数据表
- 独占写入：`outbounds`（出站定义）、`route_sets`（路由集）、`route_rules`（有序规则和命中数）、`warp_accounts`（节点绑定及注册状态）、`geodata`（地理数据文件元信息）。
- 跨域读取：`ListNodeIDsByRouteSet`、`ListNodeIDsWithRouting` 和 `ListNodeIDsAffectedBy*` 通过 `nodes.route_set_id`、`inbounds` 目标关系查找需重发配置的节点。`DeleteRouteSet` 在事务中读取节点引用。`Reader` 由 store 实现，`RoutingNode`、`RoutingNodes` 提供名称和能力，`RoutingInboundNode`、`CheckRoutingUser` 校验入站归属及用户存在性。地理数据设置沿用共享 settings。
- 迁移：`migrations/sqlite/00001_init.sql`，沿用全局 goose 顺序。

## 对外接口
- `Repository` 提供 `Outbound`、`RouteSet`、`RouteRule`、`WarpAccount`、`GeoDataRecord` 的读写；`CreateOutboundWithWarpAccount` 原子创建出站和账户。路由集变更与 `HistoryChange` 通过 `RecordHistory` 共用事务。缺失、重名和引用冲突沿用 `db.ErrNotFound`、`db.ErrConflict`、`OutboundInUseError`、`RouteSetInUseError`。
- `AddRuleHitsTx(ctx, tx, ruleID, count, reportTime)` 由流量摄取传入原事务，追加规则命中数并设置上报时间，不自行提交或回滚。`NodeHasCapability`、`ParseOutboundTagID` 供配置组装与节点筛选使用。
- `NewCryptoManager`、`MaskOutboundSettings` 处理加密配置和脱敏，`NormalizeDomainStrategy` 及兼容入口校验解析策略。`HTTP.ValidateOutboundPayload`、`HTTP.MergePreservedSecrets` 供管理端与历史恢复共用。`NewWarpManager` 注入 `WarpClient` 和就绪回调；`NewGeoService` 接收数据目录与更新回调，`ResolveSourceURL` 解析来源，重复更新返回 `ErrGeoUpdateBusy`。
- 管理端通过 `HTTP.Hub.Request` 发送 `wire.TypeOutboundTest` 并解码 `OutboundTestResp`；`NodeStatus` 提供心跳快照。`GET /dl/geodata/{filename}` 是公开下载，仅接受已登记的文件及哈希。

`HTTP.Register` 由 server 在原管理端中间件下注册以下管理员接口：

- `GET, POST /api/outbounds`
- `GET, PUT, DELETE /api/outbounds/{id}`
- `GET /api/outbounds/{id}/nodes`
- `POST /api/outbounds/{id}/test`
- `POST /api/outbounds/warp/register`
- `POST /api/outbounds/warp/import`
- `GET, POST /api/route-sets`
- `GET, PUT, DELETE /api/route-sets/{id}`
- `POST /api/route-sets/{id}/templates/{name}`
- `GET /api/geodata`
- `PUT /api/geodata/settings`
- `POST /api/geodata/update`
- `GET /api/geodata/categories`

## 依赖
`server` 注入 `ops.HTTPHooks`、URL 校验、原错误值、配置变更通知和 Hub 查询；旧包构造器传入 `ops.SecretCodec`。共享层使用 `platform/db`、`core/router`、`wire`、`safehttp`、`runtimeutil`、`safego` 和 `logx`。

## 验证

从仓库根目录通过测试服务器脚本执行：

```sh
scripts/dev/go.sh test -count=1 ./internal/master/mod/routing/... ./internal/master/server/ ./internal/master/store/
CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./internal/master/mod/routing/...
scripts/dev/regress.sh e2 ui
```

需要测试服务器容器环境及空闲测试端口；使用脚本准备的隔离网络和测试数据，无额外手工步骤。

- `e2`：出站探测、分流与地理数据。
- `ui`：管理端界面回归。
