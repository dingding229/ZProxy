# ZProxy `int19` 交叉复审报告（REVIEW-v1-cross1）

- **复审基线**：`int19` @ `33cea0e`（覆盖 `808f389..int19` 中由其他会话合入的改动：E 的 `1617bb8` 缓存一致性修复、D 的 `812479d` 空载唤醒优化、F 的 `44411c8` 杂项修复）。
- **范围说明**：经核对 `git diff 808f389..int19`，E 的套餐/批量校验与 `user_batch_idempotency`（`ValidateUserPlanFields`、`SaturatingAddSignedInt64`、未来 `starts_at` 拒绝）尚未合入 `33cea0e`，本次复审覆盖已合入 `int19` 的全部 E/D/F 改动。
- **方法**：只读源码交叉审查（并发与竞态、缓存失效、错误处理、跨进程一致性、升级兼容、资源泄漏、正则边界），未修改任何产品代码。

---

## 一、总体结论

本次复审共发现 **10 项问题**（**3 High / 5 Medium / 2 Low**）：

- **最需优先修复（High）**：
  1. **X01**：Agent 合并 `online_ip.report` 到 `startTrafficWorker` 后，发 `online_ip.report` 失败直接 `return` 退出整个流量协程且未触发重连，导致连接看似在线但**流量计费与在线 IP 上报永久停止**。
  2. **X02**：Agent 合并 `log.report` / `ip_block.report` / `ip_list.report` 到 `startAuxReportWorker` 后，任一路写失败直接 `return` 退出且未触发重连，导致三路监控/防护上报永久静默死亡。
  3. **X03**：Nginx 日志脱敏 `map $uri` 使用贪婪 `(?<pre>.*/)`，遇到 `/sub/<REAL_TOKEN>/sub/x` 或 `/sub/<REAL_TOKEN>/s/1` 时会**把真实订阅令牌明文写入访问日志**；且无路径前缀锚定，会误脱敏自定义后台路径 `/s/...`、`/sub/...` 及含 `/s/`、`/sub/` 段的正常静态资源/接口路径。
- **升级兼容评估（旧 Agent ↔ 新主控 / 新 Agent ↔ 旧主控）**：
  - **旧 Agent 连新主控**：旧 Agent 仍照常每 15s 发 `heartbeat`、每 30s 发（含空包）`traffic.report`、每 20s 发 WS Ping；新主控的在线判定与看板依赖 `heartbeat` 和 `traffic.report`，**完全兼容，不影响在线判定与看板**。新主控 `writeLoop` 跳过冗余 WS Ping 时，上行断连由 `lastRecvAt` 超时触发 Ping 检出，下行单向黑洞由旧 Agent 的 20s Ping 兜底。
  - **新 Agent 连新/旧主控**：正常有流量/在线用户时无问题，但**快速闪断重连**时（X07）因主控 `registerSession` 替换旧会话未清理 `h.onlineUsers[nodeID]`，新 Agent 跳过空 `TrafficReport`，会导致已下线用户在看板残留最长 `onlineUserTimeout`（默认 90s）。

---

## 二、问题清单

### High（高严重度）

| 编号 | 来源 | 文件:行号 | 问题描述与后果 | 修复建议 |
|---|---|---|---|---|
| **X01** | D | `internal/agent/client/session.go:744-750` | **`online_ip.report` 写失败直接杀死流量上报协程，且不断开 WS。** 合并前 `startOnlineIPWorker` 是独立协程；合并进 `startTrafficWorker` 后，第 744 行 `writeMsg(sessCtx, wire.TypeOnlineIPReport, ...)` 失败直接 `return`，既未调用 `sessCancel()` 也未调用 `closeAbort()`。WS 心跳继续正常发送、主控仍显示节点在线，但该节点的**全部流量采集与计费上报永久停止**直到下次断线重连。 | 写 `online_ip.report` 失败时与 `traffic.report` 保持一致：记录 Warn 日志并调用 `sessCancel()` + `closeAbort()` 触发重连（或仅记录日志并继续下一轮，不得无重连地 `return` 退出流量协程）。 |
| **X02** | D | `internal/agent/client/logreport_worker.go:63-69, 83-98` | **`startAuxReportWorker` 任一路写失败导致三路（日志/IP 屏蔽/IP 名单）全部永久停止且不重连。** 合并后初始 `ip_list.report`、周期 `ip_block.report` 或 `ip_list.report` 任意一次 `writeMsg` 失败（如临时 10s 写超时）直接 `return` 退出协程且不 `sessCancel()`，仅打 Debug 日志吞掉错误。该会话剩余生命周期内错误日志、IP 屏蔽拦截、IP 名单状态全部停止上报，且已 `CollectIPBlockReport` 消费出的增量丢失。 | 写失败且 `sessCtx.Err() == nil` 时应记录 Warn 并调用 `sessCancel()`/`closeAbort()` 触发重连（或按路容错继续循环，不退出整个 worker），同时避免写失败直接静默吞错。 |
| **X03** | F | `deploy/docker/nginx.conf.template:26-29`；`scripts/proxy/nginx.conf:21-24` | **Nginx `map $uri` 贪婪匹配导致订阅令牌明文泄露，且误脱敏正常路径。** 正则 `~^(?<pre>.*/)?(?<seg>sub\|s)/+[^/]+(?<post>.*)$` 存在两个缺陷：<br>1. **贪婪绕过（泄露令牌）**：`(?<pre>.*/)` 是贪婪匹配，请求 `/sub/<REAL_TOKEN>/sub/a` 或 `/sub/<REAL_TOKEN>/s/1` 时，`$pre` 吞掉 `/sub/<REAL_TOKEN>/`，仅脱敏末尾段，输出 `/sub/<REAL_TOKEN>/sub/***`，**真实订阅令牌原样进日志**。<br>2. **误脱敏正常路径**：无前导边界限制，若管理员设 `admin_path=/s` 或 `/sub`（或外层反代含 `/assets/s/icon.svg`、`/docs/sub/guide`），会误改写为 `/s/***/...` 或 `/assets/s/***`。 | 1. 将 `(?<pre>.*/)?` 改为非贪婪 `(?<pre>.*?/)?`（或针对容器内置 Nginx 精确锚定 `${BASE_PREFIX}/+(?<seg>sub\|s)/+[^/]+`）；<br>2. 仅匹配主控真实订阅前缀，或对 `/sub/` 后的多段与重复斜杠统一收口，防止后续 `/s/` 抢占匹配。 |

### Medium（中严重度）

| 编号 | 来源 | 文件:行号 | 问题描述与后果 | 修复建议 |
|---|---|---|---|---|
| **X04** | E | `internal/master/auth/auth.go:422-445` | **`ReadAuthEpoch` 错误被静默吞掉，故障期间仍放行可能已被 CLI 撤销的会话。** 缓存命中且达到 2s `authEpochCheckInterval` 时，第 424 行 `if epoch, eerr := s.store.ReadAuthEpoch(ctx); eerr == nil` 忽略了 `eerr != nil`，继续走第 442 行 `if cacheValid { return ce.admin, hash, nil }`。当数据库短时 `SQLITE_BUSY` 或不可用时，已被 `reset-admin`/`reset-totp` 撤销的会话仍被当成有效放行，且 `lastEpochCheck` 未更新导致每次请求重复打库。 | `eerr != nil` 时不得静默放行缓存：应视为未通过跨进程校验（回退到直查库 `GetSessionWithAdmin`，或直接返回 `fmt.Errorf("auth: read auth_epoch: %w", eerr)` 拒绝本次请求）。 |
| **X05** | E | `internal/master/auth/auth.go:447-492` | **冷启动首次 `Authenticate` 与外部 CLI 撤销存在 30s 回填竞态。** 进程冷启动（`authEpochInit == false`）时，第 447 行先执行 `GetSessionWithAdmin` 读出旧会话，随后第 461 行才执行首次 `ReadAuthEpoch`。若外部 CLI 在这两行之间执行 `reset-admin`（删会话 + 递增 `auth_epoch`），第 464 行会把**递增后的新 `auth_epoch`** 存为基线 `lastAuthEpoch`，紧接着第 485 行将已撤销会话写入 `sessionCache`。此后 30s 内 `ReadAuthEpoch` 与基线一致，CLI 撤销完全失效。 | 在 `GetSessionWithAdmin` **之前**读取并记录本次查询对应的 `auth_epoch`（若未初始化则先初始化基线），回填缓存前复核 `auth_epoch` 与 `sessionCacheGen` 均未变化。 |
| **X06** | E | `internal/master/store/store.go:265-276`；`internal/master/store/traffic.go:125-152` | **`InvalidateTimezoneCache` 与 `LoadTimezone` 仍存在永久回填旧时区竞态。** `InvalidateTimezoneCache` 先在 `tzMu` 下递增 `tzGen` 并解锁，再调用 `InvalidateSettingsCache()`。夹在两者之间的并发 `LoadTimezone` 会取得新 `tzGen`，接着调 `GetSetting("timezone")` 命中尚未清空的 `settingsCache`（旧时区），并将旧 `*time.Location` 以新 `tzGen` **永久写回**无 TTL 的 `tzLoc`（`settingsCache` 的 2s TTL 无法自愈已写入 `tzLoc` 的旧值）。 | 在 `InvalidateTimezoneCache` 中**先**调用 `s.InvalidateSettingsCache()` 再递增 `s.tzGen`（或使 `tzLoc` 与 `settingsCache` 共享同一代次/锁），确保拿到新 `tzGen` 的读路径不可能命中旧 `settingsCache`。 |
| **X07** | D | `internal/agent/client/session.go:691-752`；`internal/master/hub/hub.go:655-687` | **空载跳过空 `TrafficReport` 叠加 `registerSession` 替换会话，导致幽灵在线用户残留及在线 IP 间隔漂移。**<br>1. **幽灵在线用户**：`registerSession` 替换旧会话 `old` 时未清理 `h.onlineUsers[nodeID]`，`old` 退出时 `unregisterSession` 见 `h.sessions[nodeID] != old` 也跳过清理。新 Agent 重连后 `lastHadOnline=false` 且空载跳过空 `TrafficReport`，旧会话遗留的在线用户会在看板残留长达 `onlineUserTimeout`（90s）。<br>2. **间隔耦合**：未设 `ZPROXY_ONLINE_IP_REPORT_SEC` 时在线 IP 上报被合并进 `startTrafficWorker`，主控调整 `ZPROXY_TRAFFIC_INTERVAL_SEC`（如 120s）会静默拉长在线 IP 策略检测延迟。 | 1. 在 `Hub.registerSession` 替换 `old != nil` 时同步清理 `delete(h.onlineUsers, sess.nodeID)`（或让 Agent 新会话首个 tick 固定发送一次基线空 `TrafficReport`/`OnlineIPReport`）；<br>2. 仅当 `trInterval == defaultOnlineIPReportInterval` 时才将在线 IP 合并进流量 ticker，否则保持独立定时。 |
| **X08** | F | `deploy/docker/nginx.conf.template:31-34`；`scripts/proxy/nginx.conf:26-29` | **Nginx `Referer` 脱敏正则未剥离 `userinfo@`。** `~^(?<origin>https?://[^/?#]+)` 遇到带认证信息的 Referer（如 `https://admin:secret@panel.example.com/sub/tok`）时，会将 `admin:secret@` 完整写入 `$redacted_referer` 日志字段。 | 改为先剥离可选的 `[^/?#@]+@`：`~^(?<scheme>https?://)(?:[^/?#@]+@)?(?<host>[^/?#]+)` 输出 `${scheme}${host}`。 |

### Low（低严重度）

| 编号 | 来源 | 文件:行号 | 问题描述与后果 | 修复建议 |
|---|---|---|---|---|
| **X09** | F | `internal/master/backup/remote_s3.go:186-257` | **S3 `ListObjectsV2` 未设 `delimiter="/"` 且未检测重复 `NextContinuationToken`。**<br>1. 共享前缀下若存在大量无关子目录对象，服务端会把所有子目录对象分页返回再由 Go 层丢弃，极易在备份很少时撞上 50 页上限触发 `ErrRemoteListIncomplete` 并停摆保留清理。<br>2. 若异常/兼容 S3 实现返回 `IsTruncated=true` 且 `NextContinuationToken == contToken`，循环会重复请求 50 次同一页并把同一批文件重复追加 50 份。 | 1. 请求参数增加 `q.Set("delimiter", "/")` 跳过子目录内容；<br>2. 检查 `parsed.NextContinuationToken == contToken` 时立即设 `incomplete = true` 并 `break`。 |
| **X10** | D/E/F | `internal/master/hub/session.go:190-195`；`internal/master/server/ip_block_manager.go:254-381`；`internal/master/server/login_audit_throttle.go:118-131` | **三处边界细节瑕疵：**<br>1. 主控 `writeLoop` 仅凭 `lastRecvAt < pingInterval` 跳过 WS Ping，在**主控→Agent 单向黑洞**（Agent 上行心跳仍能到达）时主控无法独立发现连接半死，只能依赖 Agent 侧 30s Ping 兜底。<br>2. `ip_block_manager.runExpiryWatcher` 中 `errBackoff` 仅在 `ListRecentlyExpiredIPBlocks` 后清零（`NextIPBlockExpiry` 恢复正常后若在等待期被 `watchWake` 唤醒后又报错，会直接沿用旧 60s 退避）；`ResetState` 未重置运行中协程的 `lastCheck`。<br>3. `login_audit_throttle.go:126-129` 存在冗余死分支 `if now.Sub(e.lastSeen) < t.window { break }; break`；尾部存在未满 `staleTTL` 但 `suppressed > 0` 的旧条目时会立即中止预算清理，堵住其前方的可回收条目，直至满容量被淘汰并丢失该尾部未上报的 `suppressed` 计数。 | 1. 保留现有行为即可，或定期（如每 2~3 个周期）强制发一次 Ping；<br>2. `NextIPBlockExpiry` 成功即重置 `errBackoff = 0`；<br>3. 清理 `login_audit_throttle.go:126-128` 死分支，预算扫描时遇不可删条目可继续向前检查 `e.prev`（上限仍为 `budget`）。 |

---

## 三、已核查无问题的点

- **`internal/master/server/login_audit_throttle.go` 侵入式双向链表指针操作**：`pushFrontLocked`、`moveToFrontLocked`、`removeEntryLocked` 对 `head`/`tail`/单节点/双节点边界处理正确，无悬空指针或泄漏。
- **`internal/master/errlog/collector.go` 按需刷盘**：空缓冲阻塞在 `notifyCh`（零空载唤醒），`Close()`/`ctx.Done()` 退出前都会 `flushSafe(context.Background())` 落盘，不会丢尾批日志；`Pause()` 期间缓冲保留并在恢复后刷盘。
- **`internal/core/xray/conn.go` 定时器竞争修复**：短超时分支先 `stopIdleTimer()` 且 `SetReadDeadline` 重置 `readTimedOut`，消除了双路径误 Interrupt 风险。
- **`internal/master/auth/auth.go` `Logout` 顺序与 `sessionCacheGen`**：`Logout` 改为先删库再 `InvalidateSession`，且所有 `Invalidate*` 递增 `sessionCacheGen`，阻止了旧查询并发回填已撤销会话。
- **`internal/master/store/user_batch.go` & `user_plans_usage.go` 在线 IP 限额失效**：`RenewUserPlan`、`BatchRenewUserPlans`、`BatchChangeUserPlan`、`UpdateUserPlanStateFlags`、CAS 状态更新均已调用 `InvalidateOnlineIPLimitsCache()`。

---

## 四、附录：可复现关键缺陷的失败测试（仅供参考，未提交）

### 附录 A：复现 X03 / X08（Nginx 正则贪婪泄露订阅令牌 & Referer userinfo 泄露）

```go
// 放在 internal/master/server/m34_nginx_reqlog_test.go 中运行即失败：
func TestCross1_X03_X08_NginxRedactionBypass(t *testing.T) {
	// 与 deploy/docker/nginx.conf.template:27 完全一致的正则语义（Go RE2 支持命名捕获）
	reURI := regexp.MustCompile(`^(?P<pre>.*/)?(?P<seg>sub|s)/+[^/]+(?P<post>.*)$`)
	applyURI := func(u string) string {
		if m := reURI.FindStringSubmatchIndex(u); m != nil {
			return string(reURI.ExpandString(nil, "${pre}${seg}/***${post}", u, m))
		}
		return u
	}

	// X03-1: 贪婪匹配导致真实令牌泄露
	got := applyURI("/sub/SECRET_TOKEN_12345/sub/extra")
	if strings.Contains(got, "SECRET_TOKEN_12345") {
		t.Fatalf("X03 reproduced: subscription token leaked in redacted URI: %q", got)
	}

	// X03-2: 自定义 admin_path=/s 被误脱敏
	gotAdmin := applyURI("/s/api/nodes")
	if gotAdmin != "/s/api/nodes" {
		t.Fatalf("X03 reproduced: normal /s/api/nodes mis-redacted as %q", gotAdmin)
	}

	// X08: Referer 中的 userinfo 泄露
	reRef := regexp.MustCompile(`^(?P<origin>https?://[^/?#]+)`)
	ref := "https://admin:topsecret@panel.example.com/sub/tok"
	gotRef := "-"
	if m := reRef.FindStringSubmatchIndex(ref); m != nil {
		gotRef = string(reRef.ExpandString(nil, "${origin}", ref, m))
	}
	if strings.Contains(gotRef, "topsecret") {
		t.Fatalf("X08 reproduced: referer userinfo leaked: %q", gotRef)
	}
}
```

### 附录 B：复现 X04（`ReadAuthEpoch` 报错时静默放行已被撤销的缓存会话）

```go
// 放在 internal/master/auth/review_perf3_test.go 中运行即失败：
func TestCross1_X04_ReadAuthEpochErrorMustNotAllowStaleCache(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "x04.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Unix(1_700_000_000, 0)
	cfg := config.Default()
	cfg.DataDir = dir
	svc := NewService(st, &cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithNow(func() time.Time { return now }),
		WithBcryptCost(bcrypt.MinCost),
	)
	hash, _ := bcrypt.GenerateFromPassword([]byte("pass123456"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatal(err)
	}
	_, tok, err := svc.Login(ctx, "admin", "pass123456", "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	// 预热缓存并初始化 authEpoch 基线
	if _, _, err := svc.Authenticate(ctx, tok); err != nil {
		t.Fatal(err)
	}

	// 模拟数据库不可用（此时 ReadAuthEpoch 返回错误）
	st.MarkUnavailable(store.ErrRestoreUnavailable)
	now = now.Add(3 * time.Second) // 超过 authEpochCheckInterval (2s)

	if _, _, err := svc.Authenticate(ctx, tok); err == nil {
		t.Fatalf("X04 reproduced: Authenticate silently allowed cached session when ReadAuthEpoch failed")
	}
}
```

### 附录 C：复现 X07（`registerSession` 替换旧会话未清 `onlineUsers`，叠加新 Agent 跳过空包导致幽灵在线）

```go
// 放在 internal/master/hub/hub_test.go 中运行即失败：
func TestCross1_X07_RegisterSessionReplacesOldKeepsStaleOnlineUsers(t *testing.T) {
	h := newTestHub(t) // 或使用现有 hub 测试构造器
	nodeID := int64(1)
	s1 := newSession(h, nodeID, "n1", "127.0.0.1", "", "", nil, h.now())
	s1.lastHB.Store(h.now().UnixNano())
	h.registerSession(s1)
	h.setOnlineUsers(nodeID, []wire.OnlineUser{{UserID: 42, Conns: 1, IPs: []string{"1.2.3.4"}}})

	// 新会话在旧会话 unregister 之前抢先注册（闪断重连）
	s2 := newSession(h, nodeID, "n1", "127.0.0.1", "", "", nil, h.now())
	s2.lastHB.Store(h.now().UnixNano())
	h.registerSession(s2)
	h.unregisterSession(s1) // h.sessions[nodeID] != s1，跳过 delete(h.onlineUsers, nodeID)

	// 新 Agent 空载跳过空 TrafficReport，此时用户 42 仍错误地显示在线
	if sum := h.OnlineUsersSummary(); sum[42].Online {
		t.Fatalf("X07 reproduced: stale online user 42 remained after session replacement")
	}
}
```
