# v1.0.0 发布前终审报告（D：流量计费全链路 + 前端与门户）

- **审查基线**：`.wt/w13`（已合并至 `int19` `e4be791`）
- **审查方式**：只读逐文件源码细读 + 测试服务器 `go vet` / `-race` 单测 + `tsc -b && vite build` 验证（未改任何产品代码，未提交 git）
- **参考文档**：`docs/tasks/TRAFFIC-V1.md`、`docs/tasks/REVIEW-v1-traffic.md`
- **严重度统计**：**阻断 0 项 | 高 2 项 | 中 6 项 | 低 7 项**（合计 15 项）
  - 流量计费全链路：0 阻断 / **2 高** / 1 中 / 2 低
  - 前端与用户门户（`web/**`）：0 阻断 / 0 高 / **5 中** / 5 低

---

## 一、问题总览

| 编号 | 严重度 | 领域 | 位置 | 一句话摘要 |
|---|---|---|---|---|
| **T-01** | **高** | 流量计费（崩溃一致性） | `internal/agent/traffic/reporter.go:1287-1292`、`spool.go:232-298` | checkpoint 压缩落盘与 `os.Remove(wal)` 之间崩溃导致旧 WAL 重放，被 `ensureSeqMonotonicLocked` 重赋新 `Seq` 造成**双倍计费** |
| **T-02** | **高** | 流量计费（崩溃/I/O 恢复） | `internal/agent/traffic/reporter.go:687-768` | `adoptHandoffsLocked` 在 `persistCheckpointLocked()` 失败时未回滚内存队列且未删源文件，后续每 30s 重复接管分配新 `Seq` 造成 **N 倍计费** |
| **T-03** | **中** | 流量/在线 IP（空载唤醒） | `internal/agent/client/session.go:830-844,881-891`、`internal/master/hub/v9b_online_ip.go:526-539` | 空载节点跳过 `online_ip.report` 未回执 `PolicyRevision`，存在任意在线 IP 策略时主控每 15s 反复向所有空载节点重发策略 |
| **T-04** | **低** | 流量计费（CPU/内存） | `internal/agent/traffic/split.go:560-570` | `aggregateBatchGroup` 循环内反复调用 `mergeWireItemsNoDrop`/`aggregate*NoDrop`，离线整桶压缩呈 `O(N²)` map 分配与排序 |
| **T-05** | **低** | 流量计费（NACK 退避） | `internal/agent/client/session.go:804-806`、`handlers.go:343-350` | `startTrafficSender` 30s ticker 的 `sendPending(true)` 会绕过 `handleTrafficNack` 尚未到期的退避定时器提前重发 |
| **W-01** | **中** | 前端认证（TOTP 缓存） | `web/src/api/auth.ts:12-33,144-176` | `useLoginTOTP` 将剥离了 `totp_enabled` 的 `res.user` 写入 `authKeys.me` 且未 `invalidateQueries`，60s 内改密表单缺少验证码框、安全页误报未开启 |
| **W-02** | **中** | 前端设置（首页伪装） | `web/src/components/settings/StatusPageSection.tsx:170-180,368,613` | 启用首页伪装的提示条与二次确认弹窗展示已保存旧值 `savedPortalPath` 而非当前输入的 `normPortalPath`，易误导管理员记错隐藏后的门户路径 |
| **W-03** | **中** | 前端性能（流量访问统计） | `web/src/pages/TrafficPage.tsx:178-191` | 渲染期直接调用 `resolveDateRangeTimestamps(dateRange)` 未 memoize，受 `useNodes()` 轮询重渲染导致秒级 query key 抖动与反复闪烁/重查 |
| **W-04** | **中** | 前端表单（REALITY 探测） | `web/src/components/inbounds/security/RealityProbeDialog.tsx:71-77` | `useEffect` 依赖轮询刷新的 `nodes` 引用且无初始化守卫，弹窗打开期间每 10s（升级中 3s）静默冲掉用户选择的节点与手动输入的候选域名 |
| **W-05** | **中** | 前端状态（批量断连） | `web/src/pages/ConnectionsPage.tsx:205-232` | 跨节点批量断开使用 `Promise.all`，部分节点失败时跳过清理选中集与列表刷新，导致已断开连接在界面残留 |
| **W-06** | **低** | 前端表单（访问规则） | `web/src/pages/AccessRulesPage.tsx:98,273-274,398` | 测试匹配正则将纯十六进制域名（如 `abc.de`、`cafe.be`）误判为 IP；规则列表缺少加载态/错误态，报错时误显示为空 |
| **W-07** | **低** | 前端交互（批量升级） | `web/src/pages/NodesPage.tsx:170-182,310-322` | 多选操作栏「批量升级 (N)」缺少二次确认弹窗，误点即立即下发多节点重启/升降级 |
| **W-08** | **低** | 状态页轮询退避 | `web/src/status/main.ts:691-695` | 退避数组第 3 档硬编码 `30000ms`，当 `poll_interval_sec > 15` 时第 2 次失败反而反向缩短轮询间隔 |
| **W-09** | **低** | 前端登录/下载细节 | `web/src/pages/LoginPage.tsx:82-112`、`PortalLoginPage.tsx:76-93`、`AccountSecurityParts.tsx:66-84` | TOTP 粘贴自动提交缺并发防重入保护；恢复码 `.txt` 下载同步 `URL.revokeObjectURL` 在 Safari 可能失败 |
| **W-10** | **低** | 前端竞态（DNS 验证） | `web/src/components/certificates/DNSCredentialsSection.tsx:134-150` | 连续验证不同 DNS 凭据时无请求序号守卫，先返回的旧响应会覆盖新弹窗结果并提前清除加载态 |

---

## 二、`TRAFFIC-V1.md` 与 `REVIEW-v1-traffic.md` 修复核实清单

| 条目 | 设计/复审要求 | 核实结论 | 依据 |
|---|---|---|---|
| **R-01** | `NackResplit` 拆分后对 `rest`（`batches[1:]`）重排严格递增 `Seq` | **已修到位** | `internal/agent/traffic/reporter.go:1199-1214`，`subs` 与 `rest` 均依次调用 `nextSeqLocked` 并推进 `lastSeq` |
| **R-02** | `HasPending()==true` 时心跳暂不附带 `NetRxTotal/NetTxTotal` | **已修到位** | `internal/agent/client/session.go:696-699`，队列非空时心跳置零累计网卡计数，待补报清空后接管 |
| **R-03** | 超 `maxQueuedBatches` 时按整小时/整天/全尾部全量聚合再 `splitBatch` | **已修到位**（见低危性能建议 T-04） | `internal/agent/traffic/split.go:545-659`，整桶全量去重后再 `splitBatch` 并 `ensureSeqMonotonicLocked(1, now)` |
| **R-04** | 运行期接管旧版 `traffic-pending.json` 复用 `adoptLegacyPendingLocked` 保留原 `st.Seq` | **已修到位** | `internal/agent/traffic/reporter.go:748-755` 复用 `adoptLegacyPendingLocked` |
| **R-05** | 接管文件时保持 `Seq` 单调且绝不插到在途 `batches[0]` 之前 | **已修到位** | `internal/agent/traffic/reporter.go:532-555`，`headSent` 为 true 时仅追加尾部并 `ensureSeqMonotonicLocked(1, now)` |
| **R-06** | 降级兼容：同步更新 `traffic-last-seq` + `ExportLegacyForDowngrade()` | **已修到位** | `internal/agent/traffic/reporter.go:229-231,893-946,1023-1025,1298-1300` |
| **R-07** | 不可再拆分批次 NACK 走指数退避，超上限隔离至 `rejected-*.json` 并记 Error | **已修到位**（见低危边界 T-05） | `internal/agent/traffic/reporter.go:1173-1197,1223-1244`、`internal/agent/client/handlers.go:337-350` |
| **R-08** | `recordNodeNetCounterSnapshotsTx` 合并进 `IngestTrafficReportFullWithNet` 单事务 | **已修到位** | `internal/master/store/traffic.go:455-460`、`internal/master/hub/session_dispatch.go:414-423` |
| **R-09** | 增量 WAL 追加 + 120 ops / 4 MiB checkpoint 压缩降写放大 | **基本到位，引入崩溃重放缺陷 T-01** | `internal/agent/traffic/spool.go:196-298`、`reporter.go:1246-1304`（缺 epoch 绑定导致崩溃后重复重放） |
| **R-10** | 旧套餐硬删除后，早于新套餐 `starts_at - 5m` 的历史补报跳过扣费 | **已修到位** | `internal/master/store/user_plans_usage.go:917-921` |
| **H13 持久化** | `00052` 8 天持久化授权窗口 + 仅在 `ConfigResult OK` 时摘要防放大落库 + 每日清理 + `error_logs`/计数器 | **已审，无问题** | `migrations/sqlite/00052_node_report_scopes.sql`、`store/node_report_scopes.go`、`hub/report_scope.go`、`cmd/master/main.go:671-676` |

---

## 三、流量计费全链路缺陷详情

### T-01 [高] Checkpoint 压缩落盘与删除 `.wal` 之间崩溃导致旧 WAL 重放并**双倍计费**
- **位置**：`internal/agent/traffic/reporter.go:1287-1292`、`internal/agent/traffic/spool.go:232-298`、`internal/agent/traffic/reporter.go:343-354`
- **触发条件**：
  1. `active-<gen>.json` 已有 checkpoint；之后采样写入 WAL `active-<gen>.wal`：`{"op":"add","last_seq":101,"batches":[{"seq":101, ...}]}`（尚未 ACK）。
  2. 触发 `persistCheckpointLocked()`（如达到 120 ops / 4 MiB、或发生 `prune`/`coalesce`）：
     - `writeSpoolFileAtomic(active-<gen>.json, sf)` 成功将 `[B(seq=101)]` 写入并 `fsync` 到 `active-<gen>.json`；
     - 在紧接着的 `_ = os.Remove(r.ActiveWALPath())` 完成前（或目录未 `fsync` 前）进程收到 `SIGKILL` / 宿主机断电。
  3. 新 Agent 启动执行 `loadInitialLocked` → `readSpoolWithWAL(active-<gen>.json)`：
     - 先从 `active-<gen>.json` 读入 `sf.Batches = [B(seq=101)]`；
     - 再读取残留的 `active-<gen>.wal`，对 `op:"add"` 无条件执行 `sf.Batches = append(sf.Batches, entry.Batches...)`，得到 `[B(seq=101), B(seq=101)]`；
     - 随后 `adoptSpoolFileLocked` 调用 `ensureSeqMonotonicLocked(0, now)`：发现 `batches[1].Seq (101) <= batches[0].Seq (101)`，给重复的 `batches[1]` 分配**新序号 `seq=102`**！
- **后果**：
  - `B` 以 `seq=101` 与 `seq=102` 被连续上报主控，主控无法去重，**100% 导致该批次流量被双倍计费**（若 WAL 中有 K 个未 ACK 批次，则这 K 个批次全部双倍计费）。
- **复现单测**：见附录 A1 `TestFinal_T01_CheckpointCrashBeforeWALRemoveDoubleBills`。
- **修复建议**：
  - 在 `spoolFile` 与 `walEntry` 中增加单调递增的 `Epoch uint64`（或 `CheckpointSeq uint64`）：每次 `persistCheckpointLocked()` 递增 `Epoch` 并写入 checkpoint，后续 `persistWALAppendLocked` 携带该 `Epoch`；`readSpoolWithWAL` 重放时忽略 `entry.Epoch != sf.Epoch`（兼容旧无 Epoch WAL 时则按 `Seq` 去重且忽略 `entry.LastSeq <= sf.LastSeq` 且已存在于 checkpoint 的 `add`）。同时在 `os.Remove(wal)` 后可对父目录做一次 `fsync` 缩短窗口。

### T-02 [高] `adoptHandoffsLocked` 落盘失败未回滚内存队列，重试导致 **N 倍重复计费**
- **位置**：`internal/agent/traffic/reporter.go:687-768`（调用方 `Pending` L776、`CollectAndSaveAllWithNet` L831、`Ack` L1115）
- **触发条件**：
  1. 平滑升级排空结束后磁盘上存在 `handoff-parent-drain.json`（`Unsent: true`，含 100 MiB 尾流量），或存在死父 `active-*.json` / 旧版 `traffic-pending.json`。
  2. `adoptHandoffsLocked()` 读入该文件，在第 697 / 743 / 751 行调用 `r.adoptSpoolFileLocked(sf, ...)`，**直接修改了内存中的 `r.batches` 与 `r.lastSeq`**（对 `Unsent: true` 已分配新 `Seq = 2001`）。
  3. 第 758 行 `r.persistCheckpointLocked()` 因临时 I/O 错误（如磁盘瞬时写满 `ENOSPC`）返回错误，函数直接 `return adoptedFiles, err`：
     - **未删除** `handoff-parent-drain.json`（符合“未落盘不删源文件”原则）；
     - **但未回滚** `r.batches`、`r.lastSeq`、`r.headSent`、`r.headNackCount`！
  4. 下一个 30s 周期（或 `Pending()` 被再次调用时），`adoptHandoffsLocked()` 再次扫到同一个 `handoff-parent-drain.json`，再次将其追加进 `r.batches` 并分配新 `Seq = 2002`。
- **后果**：
  - 每次失败重试都在内存中复制一份完全相同的流量并赋予新 `Seq`；一旦磁盘恢复（或内存队列已通过 WS 发送），同一份排空流量会被主控入账 **2 次乃至 N 次**。
- **复现单测**：见附录 A2 `TestFinal_T02_AdoptHandoffPersistFailureDuplicatesBatches`。
- **修复建议**：
  - 在 `adoptHandoffsLocked()` 修改内存状态前快照 `(origBatches, origLastSeq, origHeadSent, origHeadNackCount)`（深拷贝切片头），若 `persistCheckpointLocked()` 返回错误则完整回滚这四个字段后再返回错误。

### T-03 [中] 空载节点跳过 `online_ip.report` 导致 M09 `PolicyRevision` 无法确认，主控每 15s 持续重发策略
- **位置**：`internal/agent/client/session.go:830-844, 881-891`、`internal/master/hub/v9b_online_ip.go:526-539`
- **触发条件**：
  1. 集群中任意用户触发过在线 IP 限制或踢出，主控 `onlineIP.policyRev` 变为 `>= 1`（即使后续规则清空，`policyRev` 依然 `> 0`）。
  2. 集群中存在空载在线节点 B（当前无活跃连接，`len(ipRep.Users) == 0`）。
  3. 主控将 `OnlineIPPolicy{Revision: R}` 下发给节点 B，节点 B 应用后 `onlineIPPolicyRev = R`。
  4. 节点 B 的 `startTrafficSender`（L832）与 `startOnlineIPWorker`（L882）仅在 `len(ipRep.Users) > 0 || lastOnlineIPNonEmpty` 时才发送 `online_ip.report`，因此**永远不会回传 `PolicyRevision: R`**。
- **后果**：
  - 主控 `nodeAckedRev[B]` 永久停留在 `0 < R`，每 15 秒一次的 `reconcileOnlineIPPolicies` 会反复向所有空载节点重发 `online_ip.policy`，抵消前期空载唤醒优化并产生持续无效 WS 帧。
- **修复建议**：
  - 在 `startTrafficSender` 和 `startOnlineIPWorker` 中维护 `lastSentPolicyRev int64`，将发送条件改为 `len(ipRep.Users) > 0 || lastOnlineIPNonEmpty || (ipRep.PolicyRevision > 0 && ipRep.PolicyRevision != lastSentPolicyRev)`，发送成功后更新 `lastSentPolicyRev = ipRep.PolicyRevision`。

### T-04 [低] `aggregateBatchGroup` 在循环中反复全量合并与排序（`O(N²)`）
- **位置**：`internal/agent/traffic/split.go:560-570`
- **触发条件**：节点离线积累超过 `maxQueuedBatches=512` 批触发整小时桶压缩（单小时 120 批 × 2,000 用户）。
- **后果**：每循环一次调用 `mergeWireItemsNoDrop(items, b.Items)` 均新建 map 并全量 `sort.Slice`，120 批累计分配/排序约 24 万条记录，增加离线压缩瞬时 CPU 与 GC 分配。
- **修复建议**：在 `aggregateBatchGroup` 内复用单个聚合 map（对 `Items`/`Forwards`/`Outbounds`/`RuleHits` 一次遍历累加、循环结束后统一排序一次），降为 `O(N)`。

### T-05 [低] `startTrafficSender` 30s ticker 触发 `sendPending(true)` 可提前绕过 NACK 退避
- **位置**：`internal/agent/client/session.go:804-806`、`internal/agent/client/handlers.go:343-350`
- **触发条件**：不可拆分批次收到 NACK 进入退避（如 2s/4s/8s），恰逢 30s `ticker.C` 到期。
- **后果**：`sendPending(true)` 忽略 `trafficInFlightSeq` 直接重发，使本次实际退避短于预期（因最多 3 次即隔离，影响有界）。
- **修复建议**：在 `Client` 记录 `trafficNackUntil atomic.Int64`（unix 纳秒），`sendPending` 检查 `time.Now().UnixNano() < c.trafficNackUntil.Load()` 时跳过本次重发。

---

## 四、前端与用户门户（`web/**`）缺陷详情

### W-01 [中] 管理员 TOTP 登录后 60 秒内 `totp_enabled` 丢失，导致改密失败且安全页误报未开启
- **位置**：`web/src/api/auth.ts:12-33, 144-176`
- **触发条件**：开启了 2FA 的管理员通过密码 + TOTP 登录后，60 秒内打开「修改密码」弹窗/设置页或「账户安全」卡片。
- **原因与后果**：`loginTotpResponseSchema` 仅声明了 `user: { id, username }`，Zod 默认剥离 `totp_enabled` / `recovery_codes_left`；`useLoginTOTP` 的 `onSuccess` 直接 `qc.setQueryData(authKeys.me, res.user)` 且未 `invalidateQueries(authKeys.me)`，叠加 `useMe` 的 `staleTime: 60_000` 与 `refetchOnWindowFocus: false`，导致 60 秒内 `me.totp_enabled` 为 `undefined`：改密表单隐藏 TOTP 输入框导致提交必然报错，安全卡片误提示“尚未开启两步验证”。
- **修复建议**：在 `useLogin` 与 `useLoginTOTP` 的 `onSuccess` 中，保留 `qc.setQueryData(authKeys.me, res.user)` 避免跳转闪烁，同时追加 `void qc.invalidateQueries({ queryKey: authKeys.me })` 立即拉取完整 `/api/auth/me`。

### W-02 [中] 启用首页伪装时，提示横幅与二次确认弹窗展示了旧的已保存 `portal_path`
- **位置**：`web/src/components/settings/StatusPageSection.tsx:170-180, 368, 613`
- **触发条件**：管理员首次开启「首页伪装」（此前 `portal_path` 为空）并在表单填入 `/my-portal`，或修改 `portal_path` 为新路径后点击「保存」。
- **原因与后果**：`previewPortalURL` 基于服务端旧值 `savedPortalPath` 而非当前表单值 `normPortalPath` 计算，导致表单提示条（L368）仍提示“请先填写下方门户路径”，二次确认弹窗（L613）显示 `用户门户路径（）`（空）或旧路径，极易导致管理员记错隐藏后的门户入口。
- **修复建议**：保留 `savedPortalURL`（基于 `savedPortalPath`）仅用于底部已生效跳转外链（L571）；新增 `draftPortalURL`（基于 `normPortalPath`）用于提示条（L368）与启用前确认弹窗（L613）。

### W-03 [中] `TrafficPage` 访问统计页签未 memoize 日期范围时间戳导致查询键每 ~15 秒抖动
- **位置**：`web/src/pages/TrafficPage.tsx:178-191`
- **触发条件**：切换到「流量明细 → 访问统计（`access_stats`）」，日期范围为默认「本月」或「近 30 天」。
- **原因与后果**：渲染函数内每次直接调用 `resolveDateRangeTimestamps(dateRange)`，其内部生成秒级 `Math.floor(now.getTime() / 1000)`；`TrafficPage` 订阅了轮询的 `useNodes()`，每次轮询触发重渲染都会生成新秒级 `to`/`from`，使 `useAccessStats` 不断命中全新 Query key，界面反复闪烁 Skeleton 并向主控发起冗余多节点聚合请求。
- **修复建议**：用 `useMemo(() => resolveDateRangeTimestamps(dateRange), [dateRange])` 固定时间窗口（或按分钟取整并在主动刷新时更新）。

### W-04 [中] `RealityProbeDialog` 依赖轮询刷新的 `nodes` 引用导致每 10 秒冲掉用户输入
- **位置**：`web/src/components/inbounds/security/RealityProbeDialog.tsx:71-77`
- **触发条件**：在 VLESS / AnyTLS REALITY 入站表单打开「检测」弹窗，切换检测节点或在「手动输入候选」中输入自定义域名，停留超过 10 秒（有节点升级时 3 秒）。
- **原因与后果**：`useNodes()` 轮询每次返回新数组引用，该 `useEffect` 将 `nodes` 列为依赖且无初始化 ref 守卫，定时重置 `selectedNodeId`、`manualText`、`errorMsg`；且关闭/重开未清空上次 `results`。
- **修复建议**：参照 `OutboundTestDialog.tsx:34-58` 使用 `initRef` 守卫（仅在打开瞬间初始化，`!open` 时复位并清空 `results`）。

### W-05 [中] `ConnectionsPage` 跨节点批量断开使用 `Promise.all`，部分失败时前端状态失真
- **位置**：`web/src/pages/ConnectionsPage.tsx:205-232`
- **触发条件**：勾选跨 2 台及以上节点的连接执行「批量断开」，其中某节点成功、另一节点离线/超时失败。
- **原因与后果**：`Promise.all` 遇首个 reject 即跳过 `setSelected` 清理与 `qc.invalidateQueries(connKeys.all)`，已实际断开的连接在列表与选中集中残留，弹窗也未提示部分成功。
- **修复建议**：改为 `Promise.allSettled`，移除成功节点对应选中项并始终刷新 `connKeys.all` 与审计日志，对部分失败给出明确汇总提示。

### W-06 [低] `AccessRulesPage` 纯十六进制域名误判为 IP，且列表缺少加载态/错误态
- **位置**：`web/src/pages/AccessRulesPage.tsx:98, 273-274, 398`
- **触发条件**：在「测试匹配」输入 `abc.de`、`cafe.be` 等仅含 `[0-9a-fA-F.]` 的合法域名；或 `/api/access-rules` 请求失败。
- **原因与后果**：正则 `/^[\da-fA-F:.]+$/` 将合法域名误当 IP 发送 `{ host: '', ip: 'abc.de' }` 导致域名规则无法命中；列表未判断 `isLoading`/`isError`，报错时误展示“暂无规则”。
- **修复建议**：拆分严格的 IPv4（4 段 `0-255`）与 IPv6（含 `:`）校验；列表补齐 `Skeleton` 与带重试的 `ErrorState`。

### W-07 [低] `NodesPage` 多选栏「批量升级」缺少二次确认
- **位置**：`web/src/pages/NodesPage.tsx:170-182, 310-322`
- **触发条件**：勾选多节点后误触顶部操作栏「批量升级 (N)」按钮（紧邻「取消选择」）。
- **后果**：无确认弹窗即刻向多台节点下发升级/降级重启。
- **修复建议**：增加 `ConfirmDialog` 展示目标版本、选中节点数与离线节点数后再执行。

### W-08 [低] 状态页轮询失败退避在 `poll_interval_sec > 15` 时反向缩短
- **位置**：`web/src/status/main.ts:691-695`
- **触发条件**：服务端配置 `poll_interval_sec > 15`（如 30s/60s）且连续失败 2 次。
- **后果**：硬编码第 3 档 `30000` 小于第 2 档 `basePollMs * 2`，失败时反而更频繁请求。
- **修复建议**：第 3 档改为 `Math.max(30000, basePollMs * 4)`。

### W-09 [低] TOTP 粘贴自动提交缺并发防重入；恢复码下载同步 `revokeObjectURL`
- **位置**：`web/src/pages/LoginPage.tsx:82-112`、`web/src/pages/portal/PortalLoginPage.tsx:76-93`、`web/src/components/settings/AccountSecurityParts.tsx:66-84`
- **触发条件**：粘贴 6 位码后快速按回车可能并发提交两次 TOTP 校验；Safari 下载恢复码 `.txt` 可能因同步回收 Blob URL 失败。
- **修复建议**：`submitTotpCode` 开头加 `isPending`/ref 防重入；`URL.revokeObjectURL` 改为 `setTimeout(..., 1000)`。

### W-10 [低] `DNSCredentialsSection` 凭据验证存在并发响应竞态
- **位置**：`web/src/components/certificates/DNSCredentialsSection.tsx:134-150`
- **触发条件**：验证凭据 A 未返回前关闭弹窗立即验证凭据 B，A 先返回覆盖 B 的结果并提前清除加载态。
- **修复建议**：增加递增 `verifySeqRef` 仅接受最新序号响应。

---

## 五、全量覆盖清单（已审无问题模块）

### 1. 流量计费全链路（Go + SQLite 迁移）
- `migrations/sqlite/00050_traffic_v1.sql`：**已审，无问题**（仅追加带 `DEFAULT 0` 的 `unapportioned` 列，向下兼容 `0.0.18` 主控）。
- `migrations/sqlite/00052_node_report_scopes.sql`：**已审，无问题**（复合主键覆盖按 `node_id` 查询，`last_issued_at` 独立索引支撑每日清理，仅 `node_id` 级联删除不误删已删用户的 8 天尾流量授权）。
- `internal/master/store/traffic.go`：**已审，无问题**（`IngestTrafficReportFullWithNet` 单事务提交代理流量、峰值、套餐扣费、转发、网卡快照、连接日志、出站/规则命中与 `last_traffic_seq`，含 `MaxSingleTrafficDelta` 防溢出与 `int64(seq) <= lastSeq` 幂等去重）。
- `internal/master/store/user_plans_usage.go`：**已审，无问题**（批量分块 `IN` 查询消除 N+1；`planEffectiveAt` 精确归属换套餐/续期/跨月历史周期；R-10 硬删除旧套餐保护到位；不改变已删除用户计费语义）。
- `internal/master/store/node_quota.go` & `node_quota_report.go`：**已审，无问题**（`recordNodeNetCounterSnapshotsTx` 按时间序单调分摊并正确置 `unapportioned=1`；`EvaluateNodeQuota` 按周期边界逐段归档、校准值仅计入首个旧周期、迭代上限 1200 防死循环）。
- `internal/master/store/node_report_scopes.go` & `internal/master/hub/report_scope.go`：**已审，无问题**（8 天保留窗口、仅 `ConfigResult OK` 落库与摘要防写入放大、未命中重载零误杀、越权丢弃计数器 + `error_logs` 指纹聚合）。
- `internal/master/store/traffic_query.go`、`traffic_dimensions*.go`、`routing_nodes.go`：**已审，无问题**（聚合查询显式列名、除零保护与单事务路由统计写入均正常）。
- `internal/master/hub/session_dispatch.go`（流量上报处理 L300-453）：**已审，无问题**（超 4096 拒收并按 `hasTrafficV2` 发 `traffic.nack`/`error`，三段式 `classifyReportTime` 准确，先 H13 过滤再入账再发 ACK）。
- `internal/agent/client/client.go`：**已审，无问题**（进程级采集与 WS 解耦，`defer` 顺序保证先停采集协程再 `flushPendingTraffic`；空载跳过无变化网卡快照）。
- `internal/agent/traffic/spool.go` / `split.go` / `reporter.go`：除上述 **T-01、T-02、T-04** 外，`flock` 判活、R-01~R-08/R-10 均已核实到位。
- `internal/agent/client/session.go` / `handlers.go`：除上述 **T-03、T-05** 外，重连立即补发、单在途窗口、X01/X02 写失败重连与增量放回均正常。

### 2. 前端与用户门户（`web/**`，共 288 文件）
- **安全基线全面通过**：全量 288 文件中**无 XSS**（无不安全 `dangerouslySetInnerHTML`，状态页 `innerHTML` 全部经 `esc()` 转义，`QRCodeSvg` 纯 React SVG 渲染，外链经 `safeHttpHref` 限制 `http:/https:`）、**无 CSRF 缺口**（统一 `credentials: 'include'` + JSON/自定义头）、**无本地令牌泄露**（`localStorage` 仅存主题/侧栏折叠）、**无开放重定向**、`admin_path` 与 `portal_path` 隔离清晰、SSE/`ResizeObserver`/全局监听器均有完整卸载清理。
- **已审，无问题目录/模块**：
  - 构建与入口：`web/package.json`、`vite.config.ts`、`index.html`、`status.html`、`public/*`、`src/main.tsx`、`src/router.tsx`
  - 状态页：`web/src/status/poller.ts`（`main.ts` 仅 W-08）
  - API 与类型：`web/src/api/**`（除 `auth.ts` W-01 外其余 30+ 文件与 18 个类型文件均无问题）
  - 工具库：`web/src/lib/**`（全部 19 文件均无问题）
  - 用户门户：`web/src/pages/portal/**`（除 `PortalLoginPage.tsx` W-09 外其余 7 文件均无问题）
  - 管理端页面：`web/src/pages/**` 中除 `TrafficPage`、`ConnectionsPage`、`AccessRulesPage`、`NodesPage`、`LoginPage` 外的 38 个页面文件均无问题
  - 组件库与测试：`web/src/components/**`（`ui/`、`charts/`、`traffic/`、`common/`、`access/`、`history/`、`plans/`、`forwards/`、`ipblocks/`、`logs/`、`nodes/`、`routing/`、`users/`、顶层组件，除 `RealityProbeDialog`、`StatusPageSection`、`DNSCredentialsSection`、`AccountSecurityParts` 外全部无问题）及 `web/tests/l04_l05.test.mjs`。

---

## 六、测试服务器验证记录
- `./scripts/dev/go.sh vet ./internal/agent/traffic/... ./internal/agent/client/... ./internal/master/hub/... ./internal/master/store/...`：PASS（0 警告）
- `CGO_ENABLED=1 ./scripts/dev/go.sh test -race -count=1 ./internal/agent/traffic/... ./internal/agent/client/...`：PASS（`traffic 1.87s`、`client 2.79s`）
- `CGO_ENABLED=1 ./scripts/dev/go.sh test -race -count=1 -run 'Test.*Traffic|Test.*Quota|Test.*Plan|TestCodexAudit' ./internal/master/hub ./internal/master/store`：PASS（`hub 6.56s`、`store 9.41s`）
- `./scripts/dev/web.sh run build`（`tsc -b && vite build`）：PASS（2161 modules，10.46s，0 错误）

---

## 附录：关键缺陷复现测试草案

### A1. 复现 T-01（Checkpoint 落盘后、WAL 删除前崩溃导致双倍计费）
```go
func TestFinal_T01_CheckpointCrashBeforeWALRemoveDoubleBills(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_750_000_000, 0)

	// 1. 正常写入第 1 批（生成 checkpoint），再写入第 2 批（追加到 .wal）
	r1, err := NewReporter(pendingPath, WithNow(func() time.Time { return now }), WithGenID("gen-1"))
	if err != nil {
		t.Fatalf("new r1: %v", err)
	}
	if _, err := r1.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "s5", Up: 100}}, nil); err != nil {
		t.Fatalf("collect 1: %v", err)
	}
	if _, err := r1.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "s5", Up: 200}}, nil); err != nil {
		t.Fatalf("collect 2: %v", err)
	}
	// 备份尚未删除的 .wal，模拟 checkpoint 落盘后、os.Remove(wal) 前发生 SIGKILL
	walBytes, err := os.ReadFile(r1.ActiveWALPath())
	if err != nil {
		t.Fatalf("read wal: %v", err)
	}
	r1.mu.Lock()
	if err := r1.persistCheckpointLocked(); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	r1.mu.Unlock()
	if err := os.WriteFile(r1.ActiveWALPath(), walBytes, 0o600); err != nil {
		t.Fatalf("restore stale wal: %v", err)
	}
	_ = r1.Close()

	// 2. 新 Agent 启动接管 active-gen-1.json + 残留 active-gen-1.wal
	r2, err := NewReporter(pendingPath, WithNow(func() time.Time { return now.Add(time.Minute) }), WithGenID("gen-2"))
	if err != nil {
		t.Fatalf("new r2: %v", err)
	}
	defer r2.Close()

	// 期望总计 300 字节（2 批）；旧代码会重放 WAL 得到 500 字节（3 批，200 字节双倍计费）
	var totalUp uint64
	for {
		rep, ok := r2.Pending(nil)
		if !ok {
			break
		}
		for _, it := range rep.Items {
			totalUp += it.Up
		}
		_ = r2.Ack(rep.Seq)
	}
	if totalUp != 300 {
		t.Fatalf("expected totalUp=300 without double billing, got %d", totalUp)
	}
}
```

### A2. 复现 T-02（`adoptHandoffsLocked` 落盘失败后重试导致 N 倍计费）
```go
func TestFinal_T02_AdoptHandoffPersistFailureDuplicatesBatches(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_750_000_000, 0)

	r, err := NewReporter(pendingPath, WithNow(func() time.Time { return now }), WithGenID("child"))
	if err != nil {
		t.Fatalf("new r: %v", err)
	}
	defer r.Close()

	// 写入父进程 drain handoff（Unsent=true, Up=500）
	handoffPath := filepath.Join(r.SpoolDir(), "handoff-parent-drain.json")
	if err := writeSpoolFileAtomic(handoffPath, spoolFile{
		Version: spoolSchemaVersion,
		GenID:   "parent",
		Unsent:  true,
		Batches: []trafficBatch{{Time: now.Unix(), Items: []wire.TrafficItem{{UserID: 1, InboundTag: "s5", Up: 500}}}},
	}); err != nil {
		t.Fatalf("write handoff: %v", err)
	}

	// 将 spoolDir 设为只读（0500）模拟瞬时落盘失败
	if err := os.Chmod(r.SpoolDir(), 0o500); err != nil {
		t.Fatalf("chmod ro: %v", err)
	}
	_, _ = r.AdoptHandoffs() // 第 1 次失败（已把 500 追加进内存 r.batches）
	_, _ = r.AdoptHandoffs() // 第 2 次失败（再次把 500 追加进内存 r.batches）

	// 恢复可写并完成接管
	_ = os.Chmod(r.SpoolDir(), 0o700)
	if _, err := r.AdoptHandoffs(); err != nil {
		t.Fatalf("adopt after recovery: %v", err)
	}
	// 期望仅 1 批（500 字节）；旧代码会产生 3 批（1500 字节，3 倍计费）
	if r.QueueLen() != 1 {
		t.Fatalf("expected 1 batch after failed+recovered adopt, got %d", r.QueueLen())
	}
}
```
