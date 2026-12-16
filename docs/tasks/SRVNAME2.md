# SRVNAME2：「节点」→「服务器」收尾

上一轮（docs/tasks/SRVNAME.md）因并行修改而排除的文件现已合并，本轮改完。判断规则、工作区约束、禁止事项与 SRVNAME.md 完全相同，仍在 `/Volumes/SSD/项目/ZProxy/.wt/w68`（分支 srvname，已更新到最新集成代码）里做，禁止 git commit。
另一个会话（w70）正在改 `internal/agent/`、`internal/master/install/`、`internal/master/server/{nodes,nodes_ops,stats,user_access,access_stats,diagnostics}.go`、`web/src/pages/DashboardPage.tsx`、`web/src/pages/NodeDetailPage.tsx`，本轮不要碰。

## 范围
1. `web/src/components/inbounds/InboundFormDialog.tsx`、`inbounds/protocol/`、`inbounds/transport/`、`inbounds/security/`：所属节点、选择节点、检测节点、节点公网地址、节点上的静态目录等指机器的都改。
   「留空自动生成（含国旗、节点名与协议）」里的节点名指机器名，改为「服务器名」。
2. 「节点域名」改为「服务器域名」：同步改 `TlsSecuritySection.tsx`、`adapters.ts`（第 97 行用 `msg.includes('节点域名')` 匹配后端文案）、`internal/master/server/inbound_cert_ref.go`、`internal/master/store/tls_domain.go` 及测试，前后端必须同时改。补一个测试，保证后端实际文案能被前端映射到对应字段。
3. `web/src/components/users/` 的 `UserSubscriptionCard.tsx`、`UserSubPreviewTab.tsx`、`UserNodeLinksTab.tsx`：这里的「节点」指订阅线路，保持不变。只检查有没有指机器的用法，例如「请检查节点/入站启用状态」改为「请检查服务器/入站启用状态」。
4. `internal/master/subscription/`、`internal/master/server/subscriptions.go`：面板上显示的提示同样处理。订阅输出内容（节点名、分组名、Clash 的「外部节点」等）一个字节都不能变。
5. 合并进来的新代码也要查：`web/src/pages/dashboard/DashboardInsightsRow.tsx`、`web/src/lib/dashboard.ts`。
6. 清空 `web/tests/srvname.test.mjs` 的 `EXEMPT_PREFIXES` 并删掉豁免逻辑；禁用词补充：选择节点、检测节点、节点域名、节点离线、本节点、节点公网地址。确有合法用法的单独列出并注明原因。

## 验收（在 w68 下，报告贴关键输出）
- `scripts/dev/go.sh vet ./...`；`CGO_ENABLED=1 scripts/dev/go.sh test -race ./internal/master/...`（订阅金样本测试必须不改动即通过）
- `scripts/dev/web.sh run lint`、`run build`、前端 node 测试
- `scripts/dev/image.sh w68 e2e-ui`，再 `UI_SMOKE_IMAGE=zproxy:w68 scripts/dev/regress.sh ui`，日志须有 SUMMARY。任何断言只能改文案，不能放宽

CHANGELOG 沿用已有那条，不新增。按 AGENTS.md 第 4 节报告，附上全仓剩余「节点」的分类清单和拿不准的条目。
