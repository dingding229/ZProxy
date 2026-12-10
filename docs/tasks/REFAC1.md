# REFAC1：逻辑与代码结构优化（行为不变的重构）

## 背景
v0.0.13～v0.0.14 和 AUDIT2 累计加入大量功能与修复，多处文件超过 800 行（Go）/ 600 行（TS），逻辑重复、模式不一致。
本批只做**行为不变**的结构优化，为后续 STATUSPAGE1 等功能打基础。

## 总原则
1. **行为不变**：对外 API（路径、请求/响应 JSON、错误码）、数据库结构、订阅输出、wire 协议、UI 外观与交互都不能变。
   唯一例外是下文明确列出的「新增批量接口」。
2. **先有测试再动**：要拆的函数如果没有覆盖它的单元测试，先补测试（对拆分前代码跑通），拆完再跑一遍。
3. **拆分方式**：Go 同包内按职责拆文件（`routing_rules.go`、`routing_sets.go` 之类），优先「移动代码 + 小函数抽取」，不改函数签名；
   超长函数（>120 行）按步骤抽成私有小函数。前端按「页面容器 + 子组件 + hooks」拆，子组件放到对应的 `components/<领域>/` 或页面同级目录。
4. **合并重复**：同一逻辑出现 ≥3 处的抽成公共函数/组件；2 处的看情况。
5. **删除死代码**：确认无引用（含测试、前端、脚本）后删除；被测试引用但生产无用的，连测试一起删并在报告列出。
6. **一致性**：Go handler 统一使用已有的 decode/validate/writeError 辅助（没有就抽一个），`context` 一律来自请求，时间用 `store.Now()`；
   前端统一用 `requestJSON` + zod、`copyText`、`EmptyState`/`Skeleton`、`Switch`、`ConfirmDialog`。
7. 每个文件拆完后目标：Go ≤ 600 行、TS ≤ 450 行（`internal/wire/wire.go` 契约文件除外，不拆）。
8. 不改契约文件；不新增迁移；不提交 git。

## 分线
| 线 | 会话 | 工作树/分支 | 范围 |
|---|---|---|---|
| R1 | 16dddf21 | `.wt/w3` / refac-r1 | `internal/master/server/**`（routing.go、portal.go、config_history_handlers.go、plans.go、forwards.go、nodes.go、inbounds.go 等）、`internal/master/alerts`、`internal/master/certs`、`internal/master/backup`；新增批量接口（见下） |
| R2 | 49ee7edc | `.wt/w4` / refac-r2 | `internal/master/store/**`（traffic_dimensions、routing、relay、relay_chain、node_quota、user_plans、forwards、inbounds）、`internal/master/hub/hub.go` |
| R3 | d10d84e7 | `.wt/w1` / refac-r3 | `internal/agent/**`（snell/manager.go、client/client.go、manager/manager.go）、`cmd/agent` |
| R4 | f5aa722b | `.wt/w2` / refac-r4 | `internal/core/**`（router/router.go、outbound/xout/xout.go 等，不含 core.go/registry.go）、`internal/release` |
| R5 | 2e2234b3 | `.wt/w5` / refac-r5 | `web/src/pages/**`、`web/src/api/**`、`web/src/lib/**`（TrafficPage、SettingsPage、UserDetailPage、ForwardDetailPage、PortalPage、InboundDetailPage、ForwardsPage、DashboardPage、api/nodes.ts） |
| R6 | 318abb29 | `.wt/w6` / refac-r6 | `web/src/components/**`（ForwardFormDialog、RouteSetsTab、AddRelayDialog、UserAccessLogTab、OutboundFormDialog、AlertsSection、UserSubscriptionCard、AccountSecuritySection、BackupSection、ProbeSettingsSection、UserPlansCard、InboundFormDialog、NodeLogsPanel、NodeInboundsTab） |

## 遗留跨线项（本批一并收尾）
- **WEB-08 批量指标**：R1 新增 `GET /api/nodes/metrics?ids=1,2,3`（一次返回多个节点的最新 sparkline 数据，结构与单节点接口一致，放进以节点 ID 为键的对象），R5 让仪表盘改用它。
- **WEB-10 用户汇总**：R1 在 `GET /api/users/{id}` 补 `today_up/today_down/month_up/month_down`（与列表接口同口径，新增字段，不改已有字段），R5 让 UserDetailPage 去掉对 `useUsers()` 的依赖。
  R1 先完成这两个接口并在报告写明结构；R5 先做其余拆分，最后接入（如 R1 未合并，R5 可按约定结构写好并在报告说明）。
- **WEB-19 二维码**：R6 新建 `components/ui/qr-code.tsx` 并替换 components 内 2 处；R5 替换 `PortalPage.tsx` 中的 1 处。
- **UI-16**：R5 把 pages 中 `@/components/InboundFormDialog` 导入改为 `@/components/inbounds/InboundFormDialog`；R6 删除桥接文件 `web/src/components/InboundFormDialog.tsx`。
- **WEB-18 剩余**：R5 把 `UserDetailPage.tsx`、`PortalPage.tsx` 的复制逻辑改用 `lib/clipboard.ts` 的 `copyText`/`useCopyFeedback`。
- **偶发失败测试**：R3 修复 `internal/agent/snell` 的 `TestSnellDetachAdoptAndNormalCloseCleanup` 偶发失败（合并后全量 `-race` 跑出 `expected mgr2 to adopt pid 754, got 755`，单独 `-count=8` 全过）。查清是测试时序问题还是 AUDIT2-L1 孤儿 PID 清理（`cleanupOrphanPIDsAll`）的真实竞态，按结论修复，并用 `-race -count=30` 验证。
- **MASTER-34 剩余死代码**：R1 复核 `redactSubPath`、`DisableLongLink` 等，确认无用则删除（前端仍读写的字段保留）。

## 验收（每条线）
- Go：`scripts/dev/go.sh build ./...`、`vet ./...`、`CGO_ENABLED=1 scripts/dev/go.sh test -race ./...` 全过；只对改动文件 gofmt。
- 前端：`scripts/dev/web.sh run build`、`run lint` 通过；R5/R6 用隔离镜像跑 `regress.sh ui`（`scripts/dev/image.sh dev-rN e2e-ui` + `UI_SMOKE_IMAGE=zproxy:dev-rN`）。
- 相关 e2e 至少 3 个（R1/R2 选涉及用户、流量、转发、路由的；R3/R4 选涉及 snell、路由、出站、升级的）。
- 报告（AGENTS.md 第 4 节格式）额外给出：拆分前后行数对照表、删掉的死代码清单、抽出的公共函数/组件清单、补的测试清单。
