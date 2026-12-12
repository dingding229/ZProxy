# FR5-F 交付报告（R5-20、R5-21 与 FA-F `NodeOverviewTab`）

- **工作区**：`/Volumes/SSD/项目/ZProxy/.wt/w10`（基线 `int19` `a036323`，未提交 git）
- **覆盖条目**：`CODEX-V1-AUDIT-R5.md` 的 **R5-20**、**R5-21**，以及 **FA-F** 复核中指出的 `web/src/components/nodes/NodeOverviewTab.tsx:154` 缺能力字段误报「支持严格模式」问题。

## 完成情况
- [x] **R5-20（`scripts/dev/e2e-f2.sh` & `scripts/dev/e2e-t1.sh`）**：
  - `e2e-f2.sh` Case 4g（N09 断电观察窗）：移除本地宿主机时钟 `date +%s` 与 `CONFIRM_SEC - 2.0` 放宽，改为在 `$C_AGENT_POWEROFF` 容器内通过 `/proc/stat`（`btime`）+ `/proc/<agent_pid>/stat`（`starttime`）读取新 `zproxy-agent` 进程的精确内核启动时间戳 `AGENT_START_TS`，在同宿主机同内核时钟的 `$C_TESTER` 中严格校验 `elapsed = time.time() - AGENT_START_TS >= CONFIRM_SEC`。
  - `e2e-f2.sh` Case 4h（N10/N26 回滚 ACK 闭合）：除检查 `outbox.json` 消失外，同时校验 `state.json.pending_delivery is None`、对应 `upgrade_id` 的 `state.json.acked_delivery_key` 存在且含 `rolled_back`；随后执行 `docker restart $C_AGENT_RBCRASH` 触发真实重连，验证重连后 `phase` 仍为 `rolled_back`、`pending_delivery` 与 `outbox.json` 均不再重现、`acked_delivery_key` 不变。
  - `e2e-t1.sh` 4.5 节：保留活跃流全程 1s 连续 HTTP 状态转换记录与异常掉零失败断言，并明确注释该联调不能替代帧级单测（`internal/master/hub/r3_n12_n13_n22_test.go` 的 `TestN13_OnlineSnapshotExplicitAndLegacyCompat` 与 `internal/agent/client/traffic_v1_internal_test.go`），同时已通过 `-race` 复验帧级单测。
- [x] **R5-21（`CHANGELOG.md`、`docs/DESIGN.md`、`docs/DEPLOY.md` 口径对齐）**：
  - **排空时限**：统一修正为每个恢复维护屏障（在途 HTTP 读/写请求、批量任务等）各自设置 **30 秒**排空上限（顺序进入，非全流程单次总 30 秒），任一屏障超时即取消维护并恢复正常服务。
  - **体积模型**：明确 `~28 MiB 磁盘 / ~40 MiB 内存` 是典型未溢写稳态估算（2,000 活跃用户 × 7 天 = 168 批），大规模按批溢写或全段读回/导出会产生额外瞬时内存峰值。
  - **降级行为与拒绝条件**：移除 `DESIGN.md` 含糊的「尽力汇总导出」措辞，在 `CHANGELOG.md`、`DESIGN.md`、`DEPLOY.md` 统一写明禁止带未排空积压直接降级、`--export-legacy-pending` 超旧版单批无损上限会拒绝导出。
  - **迁移编号截止**：更新至当前仓库实际最终编号 **`00057`**（补充 `00056`、`00057` 说明），并显式保留 **`00058`（D 组预留占位）** 与 **`00059`（J 组预留占位）**。
  - **嗅探与跨代 UDP 描述收窄**：`DESIGN.md:86` 明确严格模式下域名规则嗅探优先于服务端先发端口启发式且受有界超时约束；`DESIGN.md:87` 移除「任何情况下不把数据报归给错误用户/关联」绝对表述，改为准确描述单代进程内的隔离与防护规则，并明确跨代 FD 交接仅覆盖共享主 UDP 端口、独占回退端口按进程代次独立绑定与排空回收。
- [x] **FA-F & 补充通知（`web/src/components/nodes/NodeOverviewTab.tsx`）**：
  - 抽取纯函数 `formatAccessControlCapability(capable?: boolean | null)` 至 `web/src/components/nodes/nodeAccessControl.ts`：`true` → `'支持严格模式'`、`false` → `'不支持严格模式'`、`undefined`/`null` → `'未知'`，消除缺能力字段时误显示「支持严格模式」的问题。
  - 将 `NodeOverviewTab.tsx` 访问控制状态文案由「已确认 rev / 未确认最新配置」统一改为「已下发 rev / 未下发最新配置」（反映仅基于主配置版本号，不代表独立访问策略已在内核生效，对齐 R5-15）。
  - 在 `web/tests/fr5_f.test.mjs` 新增修复前必败、修复后通过的 3 条单测（覆盖 `formatAccessControlCapability`、`已下发 rev` 文案、R5-20 脚本断言、R5-21 文档口径）。
- [x] **补充通知（`CHANGELOG.md` `[0.0.19]` & `docs/DEPLOY.md`「已知限制」小节）**：
  - 在 `CHANGELOG.md` `[0.0.19]` 与 `docs/DEPLOY.md` 4.7 节新增「已知限制」，逐条说明触发条件与发现方式，完整涵盖 R5-02、R5-05、R5-06、R5-09、R5-10、R5-12、R5-13、R5-15、R5-17、R5-19 及「用量清零仅清已入账余额」共 11 项。

## 修改的文件
- `scripts/dev/e2e-f2.sh`：Case 4g 改用同内核时钟 `AGENT_START_TS` 严格校验满窗；Case 4h 增加 `state.json.pending_delivery` 消失、`acked_delivery_key` 核验与重启重连不重投验证（R5-20）。
- `scripts/dev/e2e-t1.sh`：4.5 节显式标注保留并依赖帧级 `OnlineSnapshot` 单测（R5-20）。
- `CHANGELOG.md`、`docs/DESIGN.md`、`docs/DEPLOY.md`：对齐分屏障 30s 排空、稳态体积模型说明、降级拒绝条件、迁移范围 `00057`（含 `00058` D / `00059` J 占位）以及嗅探与跨代 UDP 收窄描述（R5-21）。
- `web/src/components/nodes/nodeAccessControl.ts`、`web/src/components/nodes/NodeOverviewTab.tsx`：缺能力字段返回「未知」（FA-F）。
- `web/tests/fr5_f.test.mjs`：新增 FA-F / R5-20 / R5-21 单元测试。

## 验证
- `bash -n scripts/dev/e2e-f2.sh && bash -n scripts/dev/e2e-t1.sh`：`bash -n OK`。
- `bash scripts/dev/web.sh run lint`：通过（ESLint 0 错误 0 警告）。
- `bash scripts/dev/web.sh run build`：通过（`tsc -b && vite build`，2163 modules，18.32s）。
- 测试服务器 Node 容器执行 `node --test tests/*.test.mjs`：通过（`tests 8 / pass 8 / fail 0`，含 `fr5_f.test.mjs` 3 条）。
- `bash scripts/dev/go.sh vet ./...`：通过（0 错误）。
- `CGO_ENABLED=1 bash scripts/dev/go.sh test -race -run "TestN13_OnlineSnapshotExplicitAndLegacyCompat|TestOnline" ./internal/master/hub ./internal/agent/client`：通过（`ok zproxy/internal/master/hub 6.215s`）。

## 偏离与问题
- **迁移占位标注**：当前 `int19`（`a036323`）最新迁移为 `00057_agent_upgrades_binding.sql`；`CHANGELOG.md` 与 `docs/DESIGN.md` 已按任务单要求标注 `00058`（D 组待定）与 `00059`（J 组待定）占位，待 D/J 合入后替换为具体表名与说明即可。
- **未改动 Go/wire 契约及迁移**：未新增任何迁移或修改契约文件；全量 E2E 回归按任务单要求留待合并后统一执行。
