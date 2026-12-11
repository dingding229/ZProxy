# AUDIT1：全方位审查后的可靠性修复

工作目录 `.wt/w7`（分支 audit-fix）。不改 `internal/wire/`、`core.go`、`registry.go`、`00001_init.sql`，不提交 commit。
每一项先写能复现问题的测试（修复前必须失败），再修。不做无关重构。

## H2 套餐状态落库后通知丢失、与管理员操作互相覆盖
`internal/master/plans/service.go evaluateLocked`：状态先落库，之后 PlanNodeIDs / BumpNodesRevision / UserHasActiveInboundOnNode 任一失败（或进程重启），下一轮 oldStatus==status，永不补发 → 到期用户继续可用。
- 先算出受影响节点，再把「状态更新 + 节点 revision+1 + 事件」放进同一个事务（store 新增方法）；任何一步失败整条回滚，下一轮自然重试。EvaluateAll 与 EvaluateUsers 都一样。
- UserHasActiveInboundOnNode 查询失败时按「需要断开」处理不合适（会误断），改为记进内存待重试集合，下一轮再判。
- UpdateUserPlanStateFlags 改为条件更新（带上读取时的 status、expires_at、last_period_start 与额度相关字段或 updated_at 版本；同秒更新不能漏判，必要时用整套字段比较），被管理员改过则跳过本条、下轮重算。重点测：评估读完列表后，管理员停用/续期/加流量，评估写回不得覆盖。
- EvaluateUsers 已由 hotfix18 改过锁与 ctx（分支 hotfix18，在 `.wt/w2`）。请先把同样的改动带过来再继续。

## H3 配置下发：乱序与自愈
`internal/master/hub/hub_state.go NotifyConfigChanged`、hub.go ServeWS 初始下发：
- 同一节点的「读库构建 + 入队」必须串行（按节点的锁，连接时的首次下发也走它），避免两个并发通知旧配置后到。同一节点排队多个通知时合并成一次，不堆积协程。锁不得在持 h.mu 时获取，不得互锁。
- 自愈：周期（30 秒）检查在线节点，最近心跳 revision 与数据库 nodes.revision 不一致且超过 30 秒未下发过时重新下发；构建失败、连接时构建失败、发送失败都能由它恢复。连续失败按 30s→5min 退避并只在首次和每 10 次打警告。节点应用失败但 revision 已一致时不重发（Agent 失败时也会更新 revision，确认这一点）。恢复旧备份后数据库 revision 变小也算不一致，要补发。
- 注意 nodes.revision 是否所有变更都会 +1：列出只通知不 +1 的路径写进报告。

## H4 节点断网后长时间收不到新配置（Agent 无存活检测）
`internal/agent/client/session.go`：Agent 只读不 ping、读无超时。网络静默中断（NAT 失效、主控换 IP）时，心跳写进内核缓冲即算成功，要等 TCP 重传耗尽（约 15 分钟）才会重连。
- Agent 每 20 秒 `conn.Ping`，10 秒无回应即断开重连；测试用「接受连接后不再读写」的假主控复现，60 秒内必须重连（测试可注入短间隔）。
- `handleConfigApply` 在读循环里同步执行，应用慢时收不到 pong：配置应用改到独立的串行协程（顺序不变，多份排队只需应用最新一份），读循环不被阻塞。注意升级就绪逻辑、ACK 顺序与会话结束时的行为不变。

## H5 升级状态文件损坏会让 Agent 永远起不来
systemd 的 `ExecStartPre ... -check-rollback` 失败就不启动；`upgrade.LoadState` 遇到空文件/坏 JSON、或 `.prev` 不存在时返回错误 → 退出码 1 → 无限重启失败。
- `-check-rollback` 任何错误只打印到 stderr，退出码 0；坏的状态文件改名为 `.corrupt.<时间>`。
- `saveState`、`applied.json`、流量 pending 写入补 fsync（文件与目录）。

## H6 UDP 转发读错误空转
`internal/agent/forward/udp.go readUDPLoop`、其他 UDP 入站读循环：持续性错误时 `continue` 会占满 CPU。加短退避（5ms 起、上限 1s）。

## H7 HTTP 响应错误
前端没有错误边界：页面渲染出错就整页白屏。后台与门户、状态页各加错误边界（本项由 LOG1 实现，这里不做）。

## M1 套餐范围的访问规则不重推
`BuildAccessRulesApply` 把套餐展开成用户，但分配/续期/到期/停用/删除套餐、增删用户后不重推，新用户不受规则约束，直到节点重连。
- 用户套餐归属或状态变化后触发一次防抖（约 1 秒）的访问规则重推；只在存在「按套餐生效」的启用规则时推。删除的是最后一条规则时也要推空集。
- access_rules.go 吞掉的 Scan 错误与缺失的 rows.Err 全部补上：出错时不得下发残缺规则，保持节点现状并记日志。

## M2 删除用户等操作忽略「受影响节点」查询错误
`handleDeleteUser` 及同类 `affected, _ :=`：查询失败应返回 500 且不执行删除。全仓搜同类（AffectedNodeIDs*、PlanNodeIDs、ListNodeIDsAffected*）逐个处理。

## M3 异步池满丢任务
`hub.spawnAsync` 满时丢弃。agent.online（访问规则/IP 屏蔽/IP 名单推送）、traffic.applied（套餐判定）不能丢：
- agent.online 改为每会话独立受控协程（受 h.wg 与会话 ctx 管理），不占共享池；
- traffic.applied 由每分钟巡检兜底，可以丢，保持现状即可。
不得阻塞会话读循环。

## M4 告警重复轰炸
用户流量 80%/100%、节点额度、证书到期会每个冷却期（30 分钟 / 每小时）重复发到群里，重启又重来。
- 用户流量、节点额度：同一周期同一阈值只发一次（DedupKey 已含周期与阈值）；同次跨过多个阈值只发最高的那个。
- 证书到期：同一证书同一「剩余天数档」只发一次，档位 14/7/3/1/0（阈值天数用规则配置值作为首档）。
- 即将到期、已到期：同一 DedupKey 只发一次。
- 去重以 alert_deliveries 表为准（已有记录且 status=sent 才算发过），重启不重发；发送失败的允许下个冷却期再试。给 dedup_key 查询补索引（新迁移，编号接在现有最大号后）。清理任务若会删 alert_deliveries，保留期不得短于 45 天，确认并写明。
- 其余类型（离线、探测失败、登录失败、证书续期失败等）保持现有冷却。

## M5 证书自动续期
- CheckRenewals 单张证书加 5 分钟超时；启动 2 分钟后先检查一次，再按 12 小时周期。
- 签发成功但保存失败（EncryptKey / UpdateCertificateMaterialAndBumpNodes）也要 RecordCertificateRenewFailure，走退避，避免反复签发撞 CA 限额。

## M6 崩溃隔离
全仓没有 recover。
- 主控：hub.spawnAsync、Agent 会话 handleMessage、各周期任务（套餐/额度/告警/证书/备份/清理/更新检查/IP 库）的单次执行加 recover：记录错误与堆栈，任务继续下一轮。不得吞掉启动期错误。
- Agent：每条代理连接/UDP 会话的处理协程、主控消息处理加 recover，单连接异常只断该连接并记日志（不打印密码、令牌、UUID）。注意 recover 后必须照常释放连接、计数、限额占用（defer 顺序），加测试验证无泄漏。
- 新增一个小公共函数，不要到处复制。

## M7 恢复备份用请求 ctx
`RestoreFromReader/RestoreFromFile`：开始替换数据库后改用 `context.WithoutCancel`，保证清会话与上层刷新一定执行；替换前仍允许取消。

## L1 漏检 rows.Err
`SyncPlanToUserPlans`（plans.go）、`UpdateRouteSet`（routing_sets.go，出错会把命中数清零）等，全仓补齐。

## 验证
`CGO_ENABLED=1 scripts/dev/go.sh test -race ./...`、`scripts/dev/go.sh vet ./...`；e2e：pk1、ar、al 相关脚本（在 scripts/dev/regress.sh 里查到对应名字）。另有会话在用测试机，远程目录由脚本按工作树隔离，不要动别人的容器。

完成后按 `## 完成情况` 格式报告，逐条对应 H2–L1，附复现测试名。
