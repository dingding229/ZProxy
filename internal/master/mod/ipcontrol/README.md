# ipcontrol：IP 名单、封禁与候选

## 职责
负责名单获取和编译、名单文件、封禁及到期调度、自动封禁和观察候选、来源保护与节点推送。来源索引组装、订阅封禁写入、在线会话及端口守卫仍由原领域负责。

## 数据表
- 独占写入：`ip_lists`（名单及拉取状态）、`ip_list_nodes`（名单目标）、`ip_blocks`（封禁及有效期）、`ip_block_nodes`（封禁目标）、`ip_block_candidates`（观察候选）、`known_client_ips`（已知用户来源）。
- 跨域只读：`FindKnownUsersForPrefix`、`ListKnownClientIPsSince`、`ListKnownUsersByIPSince` 联查 `users` 补齐名称。`Reader` 投影 `nodes`、`ext_entries`、`users` 和 `sub_ip_bans`，分别通过 `IPNode`/`IPNodes`、`IPExternal`、`IPUserNames`、`IPSubBans` 供推送和查询使用。`Sources` 由 server 根据相同节点快照组装，保留中转与外部入口保护。版本水位通过 `platform/db.SetMaxIntSetting` 只增不减，`settings` 不归本模块独占。
- 迁移：`migrations/sqlite/00001_init.sql`，沿用全局 goose 顺序。

## 对外接口
- `Repository` 接收 `IPBlockFilter`、`IPBlockPatch`、`IPListPatch` 等参数，管理 `IPBlock`、`IPList`、`IPBlockCandidate`、`KnownClientIPRecord`；冲突和缺失沿用 `db.ErrConflict`、`db.ErrNotFound`。`HistoryChange` 由 `RecordHistory` 在原事务写入历史。节点删除在级联清理后调用 `DisableOrphansTx(ctx, tx, id, now)` 停用失去目标的限定规则，出错由调用方回滚。
- `NewBlockManager` 管理到期监视、命中统计和 `IPBlockSettings`。`DefaultIPBlockSettings`、`ValidateIPBlockSettings`、`NormalizeIPBlockPrefix`、`NormalizeWhitelistPrefix` 处理设置和前缀。`BuildAllowList`、`BuildProtectedPrefixes`、`FindProtectedConflict` 供创建、恢复和下发共用。
- `NewListManager` 管理刷新队列、文件清理与下发。`DefaultFetcher`、`ValidateFetchURL`、`RedactURL` 负责来源；`ParseTextList`、`BuildFromRanges`、`FormatCIDRText`、`CompileFromPrefixes`、`ParseCompiledList` 处理区间和正文。`NewFileStore`、`IsValidSHA256` 管理按哈希寻址的文件。`ListAppliesToNode` 判断目标。`OnDatabaseRestored` 重建缺失内容，`PendingPush` 返回独立快照。
- `Transport` 负责节点发送和在线来源查询。两个管理器经 `InitRevision` 初始化，`SchedulePushAll`/`SchedulePushNodes` 合并推送，`HandleReport` 处理回报，`Stop` 停止后台任务。对应 `wire.IPBlockApply`、`IPBlockReport`、`IPListApply`、`IPListReport`。`GET /api/agent/ip-lists/{sha256}` 由 server 注入节点认证并检查名单分配关系。

`HTTP.Register` 由 server 在原管理端中间件下注册以下管理员接口：

- `GET, POST /api/ip-blocks`
- `PATCH, DELETE /api/ip-blocks/{id}`
- `POST /api/ip-blocks/batch-delete`
- `GET, PUT /api/ip-blocks/settings`
- `GET, DELETE /api/ip-blocks/candidates`
- `DELETE /api/ip-blocks/candidates/{id}`
- `GET, POST /api/ip-lists`
- `POST /api/ip-lists/preview`
- `GET /api/ip-lists/countries`
- `GET /api/ip-lists/asns`
- `GET /api/ip-lists/nodes`
- `PATCH, DELETE /api/ip-lists/{id}`
- `POST /api/ip-lists/{id}/refresh`
- `GET, DELETE /api/kicked-ips`
- `GET /api/ip-blocks/lookup`

## 依赖
`server` 注入 `ops.HTTPHooks`、节点认证、状态页伪装、来源查询和 `Transport`；自动封禁经 `ops.Emit` 上报 `EventIPBlockAutoBan`。共享层使用 `platform/db`、`config`、`ipgeo`、`wire`、`safehttp`、`logx`、`runtimeutil` 和 `watchdog`。

## 验证

从仓库根目录通过测试服务器脚本执行：

```sh
scripts/dev/go.sh test -count=1 ./internal/master/mod/ipcontrol/... ./internal/master/server/ ./internal/master/store/
CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./internal/master/mod/ipcontrol/...
scripts/dev/regress.sh iplc1 ipl1 ipl2 ib1 pg3 lowmem1 sp1 nftmiss1 owrt1 ui
```

需要测试服务器容器环境及空闲测试端口；使用脚本准备的隔离网络和测试数据，无额外手工步骤。

- `iplc1`：出口 IP 与保护名单。
- `ipl1`：主控和 Agent 名单同步。
- `ipl2`：模拟主控下发及下载。
- `ib1`：来源封禁。
- `pg3`：与端口守卫共存。
- `lowmem1`：小内存下万条 CIDR 编译下发。
- `sp1`：未认证下载伪装。
- `nftmiss1`：缺少 nft 后恢复。
- `owrt1`：OpenWrt 安装与 Agent 联通。
- `ui`：管理端界面回归。
