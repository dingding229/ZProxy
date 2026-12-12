package hub

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/logx"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/errlog"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	maxNodePendingScopes         = 8
	maxDropDetailSampleItems     = 16
	reportScopeDropComponent     = "hub.report_scope"
	scopeForceRefreshMinInterval = 5 * time.Second
	scopeNegCacheTTL             = 15 * time.Second
	scopeNegCacheMaxEntries      = 1024
	scopeGrantClockSkewSec       = 300 // 5 分钟时钟漂移容差（与 reportTimeFutureMax 对齐）
	scopeRevokeGraceSec          = 300 // 撤销后存量连接排空与时钟漂移容差（5 分钟），与 8 天历史查询保留窗口分离（R4-H07）
	scopeFailureBackoffBase      = 2 * time.Second
	scopeFailureBackoffMax       = 15 * time.Second

	// R5-18：授权不可判定原因码（严格区分历史起点未知与暂时读库/构建失败）。
	scopeReasonNone           = ""
	scopeReasonHistoryUnknown = "history_unknown"
	scopeReasonBuildFailed    = "scope_build_failed"
	scopeReasonDBReadFailed   = "scope_db_read_failed"
	scopeReasonBackoff        = "scope_fail_backoff"
	scopeReasonNoStore        = "scope_no_store"
)

type scopeLoadOutcome struct {
	latestOK      bool
	persistedOK   bool
	refreshFailed bool
	reasonCode    string
	errDetail     string
}

// scopeInterval 表示一条授权在节点上的生效起止区间（N12 / R4-H07）。
//   - grantedAt > 0：明确的初次授权时刻；
//   - grantedAt < 0：从 00052 迁移继承的历史授权，ABS(grantedAt) 为已知最近下发时刻（原始起点未知）；
//   - revokedAt == 0：当前仍有效，不随最后一次下发自然过期；
//   - revokedAt > 0：撤销时刻，仅允许「采样时刻 <= revokedAt + scopeRevokeGraceSec」且「报告到达时刻 <= revokedAt + retentionSec」。
type scopeInterval struct {
	grantedAt int64
	revokedAt int64
}

// evaluate 严格分离「采样时实际获准」与「报告到达时可查询历史」（R4-H07 / R5-04）：
//   - 明确在区间内且未超出查询保留期 -> scopeAllowed；
//   - 来自 00052 迁移且采样早于已知下发时刻（原始起点未知，重查无法产生新证据） -> scopeNeedsReconciliation（持久化待对账后推进队列）；
//   - 明确在授权前、撤销宽限后或超出保留期 -> scopeDenied。
func (iv scopeInterval) evaluate(sampleAt, nowUnix, retentionSec int64) scopeVerdict {
	if iv.revokedAt > 0 {
		if nowUnix > iv.revokedAt+retentionSec {
			return scopeDenied
		}
		if sampleAt > iv.revokedAt+scopeRevokeGraceSec {
			return scopeDenied
		}
	}
	if iv.grantedAt < 0 {
		knownIssuedAt := -iv.grantedAt
		if knownIssuedAt > 1 && sampleAt+scopeGrantClockSkewSec >= knownIssuedAt {
			return scopeAllowed
		}
		return scopeNeedsReconciliation
	}
	if iv.grantedAt > 0 && sampleAt+scopeGrantClockSkewSec < iv.grantedAt {
		return scopeDenied
	}
	return scopeAllowed
}

// scopeVerdict 表示单条上报记录的授权校验结论（R2-04 / R5-04）。
type scopeVerdict int

const (
	scopeAllowed             scopeVerdict = iota // 明确在授权范围内
	scopeDenied                                  // 明确越权（授权数据源完整加载且均未命中）
	scopeIndeterminate                           // 瞬时不可判定（授权数据源未完整加载或查询失败），不得提交也不得 ACK
	scopeNeedsReconciliation                     // 永久缺历史授权证据（00052 迁移旧行起点未知），需持久化待对账后推进队列
)

// UnauthorizedReportDropStats 统计主控因 H13 节点归属校验丢弃的越权上报条目与字节数。
type UnauthorizedReportDropStats struct {
	TrafficItems   uint64 `json:"traffic_items"`
	TrafficUpBytes uint64 `json:"traffic_up_bytes"`
	TrafficDnBytes uint64 `json:"traffic_down_bytes"`
	OnlineUsers    uint64 `json:"online_users"`
	OnlineIPUsers  uint64 `json:"online_ip_users"`
	RuleHits       uint64 `json:"rule_hits"`
}

// nodeIssuedScope 表示主控下发给某节点的单版配置授权集合（H13）。
type nodeIssuedScope struct {
	revision int64
	issuedAt time.Time
	digest   [32]byte
	inbounds map[string]map[int64]struct{} // inboundTag -> authorized userIDs
	users    map[int64]struct{}            // union of authorized userIDs
	ruleIDs  map[int64]struct{}            // routing rule IDs in node's route set
}

type nodeScopeEntry struct {
	// pending 保存已下发但尚未收到 ConfigResult OK 的配置版本，按 revision 索引（有界）。
	pending map[int64]nodeIssuedScope
	// latest 为最新一次下发（或从当前 DB 懒加载）的当前授权范围。
	latest    *nodeIssuedScope
	hasLatest bool

	// persistedLoaded 标记是否已从数据库加载过该节点的持久化授权区间（N12）。
	persistedLoaded bool
	persistedUsers  map[string]map[int64][]scopeInterval // inboundTag -> userID -> intervals
	persistedByUser map[int64][]scopeInterval            // userID -> intervals across inbounds
	persistedRules  map[int64][]scopeInterval            // ruleID -> intervals

	// 写入放大防护：记录上次成功落库的范围摘要，集合未变时不重复写库（N12：生效区间永不自然过期）。
	lastPersistedDigest [32]byte
	hasPersistedDigest  bool
	lastPersistedAt     time.Time

	// R2-28 + N22：单节点刷新合并锁、成功限频时间戳、按 revision 的短期负缓存、以及独立失败退避。
	refreshMu        sync.Mutex
	lastRefreshAt    time.Time
	failStreak       int
	failBackoffUntil time.Time
	lastFailReason   string
	lastFailErr      string
	negCacheRev      int64
	negCache         map[string]time.Time
	refreshCount     atomic.Int64
}

type nodeScopeHistory struct {
	mu     sync.RWMutex
	byNode map[int64]*nodeScopeEntry

	indeterminateRL *logx.RateLimiter

	droppedTrafficItems   atomic.Uint64
	droppedTrafficUpBytes atomic.Uint64
	droppedTrafficDnBytes atomic.Uint64
	droppedOnlineUsers    atomic.Uint64
	droppedOnlineIPUsers  atomic.Uint64
	droppedRuleHits       atomic.Uint64
}

func newNodeScopeHistory() *nodeScopeHistory {
	return &nodeScopeHistory{
		byNode:          make(map[int64]*nodeScopeEntry),
		indeterminateRL: logx.NewRateLimiter(time.Minute, 512),
	}
}

func buildScopeFromConfig(cfg wire.ConfigApply, now time.Time) nodeIssuedScope {
	sc := nodeIssuedScope{
		revision: cfg.Revision,
		issuedAt: now,
		inbounds: make(map[string]map[int64]struct{}, len(cfg.Inbounds)),
		users:    make(map[int64]struct{}),
		ruleIDs:  make(map[int64]struct{}),
	}
	for _, inb := range cfg.Inbounds {
		if inb.Tag == "" {
			continue
		}
		um := make(map[int64]struct{}, len(inb.Users))
		for _, u := range inb.Users {
			if u.ID > 0 {
				um[u.ID] = struct{}{}
				sc.users[u.ID] = struct{}{}
			}
		}
		sc.inbounds[inb.Tag] = um
	}
	if cfg.Routing != nil {
		for _, r := range cfg.Routing.Rules {
			if r.ID > 0 {
				sc.ruleIDs[r.ID] = struct{}{}
			}
		}
	}
	sc.digest = computeScopeDigest(&sc)
	return sc
}

func computeScopeDigest(sc *nodeIssuedScope) [32]byte {
	h := sha256.New()
	tags := make([]string, 0, len(sc.inbounds))
	for tag := range sc.inbounds {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	var buf [8]byte
	for _, tag := range tags {
		_, _ = h.Write([]byte("I:"))
		_, _ = h.Write([]byte(tag))
		_, _ = h.Write([]byte{0})
		um := sc.inbounds[tag]
		uids := make([]int64, 0, len(um))
		for uid := range um {
			uids = append(uids, uid)
		}
		sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
		for _, uid := range uids {
			binary.LittleEndian.PutUint64(buf[:], uint64(uid))
			_, _ = h.Write(buf[:])
		}
	}
	rids := make([]int64, 0, len(sc.ruleIDs))
	for rid := range sc.ruleIDs {
		rids = append(rids, rid)
	}
	sort.Slice(rids, func(i, j int) bool { return rids[i] < rids[j] })
	_, _ = h.Write([]byte("R:"))
	for _, rid := range rids {
		binary.LittleEndian.PutUint64(buf[:], uint64(rid))
		_, _ = h.Write(buf[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (s *nodeScopeHistory) getOrCreateLocked(nodeID int64) *nodeScopeEntry {
	ent := s.byNode[nodeID]
	if ent == nil {
		ent = &nodeScopeEntry{
			pending:         make(map[int64]nodeIssuedScope),
			persistedUsers:  make(map[string]map[int64][]scopeInterval),
			persistedByUser: make(map[int64][]scopeInterval),
			persistedRules:  make(map[int64][]scopeInterval),
			negCache:        make(map[string]time.Time),
		}
		s.byNode[nodeID] = ent
	}
	return ent
}

// recordPending 在主控下发 ConfigApply 时记录待确认版本并更新内存最新授权范围。
func (s *nodeScopeHistory) recordPending(nodeID int64, cfg wire.ConfigApply, now time.Time) {
	if s == nil || nodeID <= 0 {
		return
	}
	sc := buildScopeFromConfig(cfg, now)
	s.mu.Lock()
	defer s.mu.Unlock()
	ent := s.getOrCreateLocked(nodeID)
	ent.pending[cfg.Revision] = sc
	if len(ent.pending) > maxNodePendingScopes {
		// 仅保留最新的 maxNodePendingScopes 个版本
		revs := make([]int64, 0, len(ent.pending))
		for rev := range ent.pending {
			revs = append(revs, rev)
		}
		sort.Slice(revs, func(i, j int) bool { return revs[i] < revs[j] })
		for i := 0; i < len(revs)-maxNodePendingScopes; i++ {
			delete(ent.pending, revs[i])
		}
	}
	cp := sc
	ent.latest = &cp
	ent.hasLatest = true
	clear(ent.negCache)
	ent.negCacheRev = cfg.Revision
}

func (s *nodeScopeHistory) deleteNode(nodeID int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.byNode, nodeID)
	s.mu.Unlock()
}

func (s *nodeScopeHistory) resetAll() {
	if s == nil {
		return
	}
	s.mu.Lock()
	clear(s.byNode)
	s.mu.Unlock()
}

func (h *Hub) recordNodeIssuedScope(nodeID int64, cfg wire.ConfigApply) {
	if h.reportScopes == nil {
		return
	}
	h.reportScopes.recordPending(nodeID, cfg, h.now())
}

// confirmNodeAppliedScope 在 Agent 上报 ConfigResult(OK=true) 后将该已应用版本的授权集合持久化到数据库（H13 + M20）。
// 仅在集合摘要发生变化或距上次持久化已超过 24 小时时写库，避免无关配置变更造成写入放大。
func (h *Hub) confirmNodeAppliedScope(ctx context.Context, nodeID int64, rev int64) {
	if h.reportScopes == nil || h.store == nil || nodeID <= 0 {
		return
	}
	now := h.now()
	nowUnix := now.Unix()

	h.reportScopes.mu.Lock()
	ent := h.reportScopes.getOrCreateLocked(nodeID)
	sc, ok := ent.pending[rev]
	if ok {
		// 清理 <= rev 的旧 pending 记录，保持内存紧凑
		for r := range ent.pending {
			if r <= rev {
				delete(ent.pending, r)
			}
		}
	}
	skipDB := ok && ent.hasPersistedDigest && ent.lastPersistedDigest == sc.digest
	h.reportScopes.mu.Unlock()

	if !ok {
		// 主控刚重启、pending 中没有该版本时，用当前 DB 配置构建一次；
		// R2-04：仅当重建出来的 revision 与 Agent 确认的 rev 完全一致时才可作为该版本快照持久化，
		// 避免把已变更的新 DB 配置误写入旧版本授权历史。
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		built, err := configbuild.BuildForNodeDetailed(qctx, h.store, nodeID, h.certResolver, h.outboundDecryptor)
		cancel()
		if err != nil {
			return
		}
		if built.Config.Revision != rev {
			h.log.Warn("skip persisting node issued scope on revision mismatch",
				"node_id", nodeID, "acked_rev", rev, "db_rev", built.Config.Revision)
			return
		}
		sc = buildScopeFromConfig(built.Config, now)
		h.reportScopes.mu.Lock()
		ent = h.reportScopes.getOrCreateLocked(nodeID)
		skipDB = ent.hasPersistedDigest && ent.lastPersistedDigest == sc.digest
		h.reportScopes.mu.Unlock()
	}

	if skipDB {
		return
	}

	users := make([]store.NodeIssuedUserScope, 0, len(sc.users))
	for tag, um := range sc.inbounds {
		for uid := range um {
			users = append(users, store.NodeIssuedUserScope{
				InboundTag: tag,
				UserID:     uid,
				Revision:   rev,
				GrantedAt:  nowUnix,
			})
		}
	}
	rules := make([]store.NodeIssuedRuleScope, 0, len(sc.ruleIDs))
	for rid := range sc.ruleIDs {
		rules = append(rules, store.NodeIssuedRuleScope{
			RuleID:    rid,
			Revision:  rev,
			GrantedAt: nowUnix,
		})
	}

	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err := h.store.SyncNodeIssuedScopes(wctx, nodeID, rev, users, rules, nowUnix)
	cancel()
	if err != nil {
		h.log.Warn("persist node issued scopes failed", "node_id", nodeID, "rev", rev, "err", err)
		return
	}

	h.reportScopes.mu.Lock()
	ent = h.reportScopes.getOrCreateLocked(nodeID)
	ent.lastPersistedDigest = sc.digest
	ent.hasPersistedDigest = true
	ent.lastPersistedAt = now
	cp := sc
	ent.latest = &cp
	ent.hasLatest = true
	clear(ent.negCache)
	ent.negCacheRev = sc.revision
	syncPersistedIntervalsLocked(ent, sc, nowUnix)
	h.reportScopes.mu.Unlock()
}

func syncPersistedIntervalsLocked(ent *nodeScopeEntry, sc nodeIssuedScope, appliedAt int64) {
	// 1. 关闭已从当前配置移除的用户开放区间，为新增用户开启新区间，保留仍在配置中的开放区间
	for tag, um := range ent.persistedUsers {
		curUsers := sc.inbounds[tag]
		for uid, ivs := range um {
			_, stillActive := curUsers[uid]
			if !stillActive {
				for i := range ivs {
					if ivs[i].revokedAt == 0 {
						ivs[i].revokedAt = appliedAt
					}
				}
				um[uid] = ivs
			}
		}
	}
	for tag, curUsers := range sc.inbounds {
		um := ent.persistedUsers[tag]
		if um == nil {
			um = make(map[int64][]scopeInterval)
			ent.persistedUsers[tag] = um
		}
		for uid := range curUsers {
			hasOpen := false
			for _, iv := range um[uid] {
				if iv.revokedAt == 0 {
					hasOpen = true
					break
				}
			}
			if !hasOpen {
				um[uid] = append(um[uid], scopeInterval{grantedAt: appliedAt, revokedAt: 0})
			}
		}
	}
	// 重建 persistedByUser 聚合索引
	clear(ent.persistedByUser)
	for _, um := range ent.persistedUsers {
		for uid, ivs := range um {
			ent.persistedByUser[uid] = append(ent.persistedByUser[uid], ivs...)
		}
	}

	// 2. 同步路由规则区间
	for rid, ivs := range ent.persistedRules {
		if _, stillActive := sc.ruleIDs[rid]; !stillActive {
			for i := range ivs {
				if ivs[i].revokedAt == 0 {
					ivs[i].revokedAt = appliedAt
				}
			}
			ent.persistedRules[rid] = ivs
		}
	}
	for rid := range sc.ruleIDs {
		hasOpen := false
		for _, iv := range ent.persistedRules[rid] {
			if iv.revokedAt == 0 {
				hasOpen = true
				break
			}
		}
		if !hasOpen {
			ent.persistedRules[rid] = append(ent.persistedRules[rid], scopeInterval{grantedAt: appliedAt, revokedAt: 0})
		}
	}
}

func mergePersistedIntoEntryLocked(ent *nodeScopeEntry, users []store.NodeIssuedUserScope, rules []store.NodeIssuedRuleScope) {
	for _, u := range users {
		um := ent.persistedUsers[u.InboundTag]
		if um == nil {
			um = make(map[int64][]scopeInterval)
			ent.persistedUsers[u.InboundTag] = um
		}
		granted := u.GrantedAt
		if granted <= 0 {
			granted = u.LastIssuedAt
		}
		iv := scopeInterval{grantedAt: granted, revokedAt: u.RevokedAt}
		um[u.UserID] = append(um[u.UserID], iv)
		ent.persistedByUser[u.UserID] = append(ent.persistedByUser[u.UserID], iv)
	}
	for _, r := range rules {
		granted := r.GrantedAt
		if granted <= 0 {
			granted = r.LastIssuedAt
		}
		iv := scopeInterval{grantedAt: granted, revokedAt: r.RevokedAt}
		ent.persistedRules[r.RuleID] = append(ent.persistedRules[r.RuleID], iv)
	}
}

// ensureNodeScopeLoaded 确保某节点的当前配置与持久化授权区间已加载到内存。
// R2-04：返回 (latestOK, persistedOK, refreshFailed)，调用方必须区分完整加载与加载失败（暂不可判定）。
// R2-28：同一节点通过 ent.refreshMu 合并并发刷新，并对 forceRefresh 做短窗口限频。
// N22：后端持续失败时启用独立失败退避并共享错误结果，退避期间不重复打库，且调用方保持不入账、不 ACK。
func (h *Hub) ensureNodeScopeLoaded(ctx context.Context, nodeID int64, forceRefresh bool, minRevokedAt int64) (latestOK, persistedOK, refreshFailed bool) {
	out := h.ensureNodeScopeLoadedDetailed(ctx, nodeID, forceRefresh, minRevokedAt)
	return out.latestOK, out.persistedOK, out.refreshFailed
}

// ensureNodeScopeLoadedDetailed 与 ensureNodeScopeLoaded 语义一致，额外保留构建或查库失败的底层原因码与脱敏错误摘要（R5-18）。
func (h *Hub) ensureNodeScopeLoadedDetailed(ctx context.Context, nodeID int64, forceRefresh bool, minRevokedAt int64) scopeLoadOutcome {
	if h.reportScopes == nil || nodeID <= 0 {
		return scopeLoadOutcome{refreshFailed: true, reasonCode: scopeReasonNoStore}
	}
	now := h.now()
	if minRevokedAt <= 0 {
		minRevokedAt = now.Add(-store.NodeScopeRetentionWindow).Unix()
	}

	h.reportScopes.mu.RLock()
	ent := h.reportScopes.byNode[nodeID]
	if !forceRefresh && ent != nil && ent.hasLatest && (h.store == nil || ent.persistedLoaded) {
		h.reportScopes.mu.RUnlock()
		return scopeLoadOutcome{latestOK: true, persistedOK: true}
	}
	// N22：处于独立失败退避窗口内时直接共享失败结果，避免排队并发请求逐次重建/查库。
	if ent != nil && !ent.failBackoffUntil.IsZero() && now.Before(ent.failBackoffUntil) {
		out := scopeLoadOutcome{
			latestOK:      ent.hasLatest,
			persistedOK:   ent.persistedLoaded,
			refreshFailed: true,
			reasonCode:    scopeReasonBackoff,
			errDetail:     ent.lastFailErr,
		}
		if out.errDetail == "" && ent.lastFailReason != "" {
			out.errDetail = ent.lastFailReason
		}
		h.reportScopes.mu.RUnlock()
		return out
	}
	h.reportScopes.mu.RUnlock()

	if h.store == nil {
		h.reportScopes.mu.RLock()
		ent = h.reportScopes.byNode[nodeID]
		ok := ent != nil && ent.hasLatest
		h.reportScopes.mu.RUnlock()
		rc := scopeReasonNone
		if !ok {
			rc = scopeReasonNoStore
		}
		return scopeLoadOutcome{latestOK: ok, persistedOK: ok, refreshFailed: !ok, reasonCode: rc}
	}

	h.reportScopes.mu.Lock()
	ent = h.reportScopes.getOrCreateLocked(nodeID)
	h.reportScopes.mu.Unlock()

	// R2-28：单节点串行合并并发刷新，避免多个并发报告同时触发重算和查库。
	ent.refreshMu.Lock()
	defer ent.refreshMu.Unlock()

	h.reportScopes.mu.RLock()
	hasLatest := ent.hasLatest
	persistedLoaded := ent.persistedLoaded
	lastRefresh := ent.lastRefreshAt
	backoffUntil := ent.failBackoffUntil
	prevFailReason := ent.lastFailReason
	prevFailErr := ent.lastFailErr
	h.reportScopes.mu.RUnlock()

	if !forceRefresh && hasLatest && persistedLoaded {
		return scopeLoadOutcome{latestOK: true, persistedOK: true}
	}
	if forceRefresh && hasLatest && persistedLoaded && !lastRefresh.IsZero() && now.Sub(lastRefresh) < scopeForceRefreshMinInterval {
		return scopeLoadOutcome{latestOK: true, persistedOK: true}
	}
	// N22：获锁后复核退避窗口，排队等待的并发请求直接复用前序协程刚记录的失败退避结果。
	if !backoffUntil.IsZero() && now.Before(backoffUntil) {
		detail := prevFailErr
		if detail == "" {
			detail = prevFailReason
		}
		return scopeLoadOutcome{
			latestOK:      hasLatest,
			persistedOK:   persistedLoaded,
			refreshFailed: true,
			reasonCode:    scopeReasonBackoff,
			errDetail:     detail,
		}
	}

	needLatest := forceRefresh || !hasLatest
	needPersisted := forceRefresh || !persistedLoaded
	ent.refreshCount.Add(1)

	var builtScope *nodeIssuedScope
	var buildErr error
	if needLatest {
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		built, err := configbuild.BuildForNodeDetailed(qctx, h.store, nodeID, h.certResolver, h.outboundDecryptor)
		cancel()
		if err == nil {
			sc := buildScopeFromConfig(built.Config, now)
			builtScope = &sc
		} else {
			buildErr = err
		}
	}

	var dbUsers []store.NodeIssuedUserScope
	var dbRules []store.NodeIssuedRuleScope
	var dbLoaded bool
	var dbErr error
	if needPersisted {
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		u, r, err := h.store.ListNodeIssuedScopes(qctx, nodeID, minRevokedAt)
		cancel()
		if err == nil {
			dbUsers = u
			dbRules = r
			dbLoaded = true
		} else {
			dbErr = err
		}
	}

	h.reportScopes.mu.Lock()
	if builtScope != nil && (forceRefresh || !ent.hasLatest) {
		if ent.latest == nil || ent.latest.revision != builtScope.revision {
			clear(ent.negCache)
			ent.negCacheRev = builtScope.revision
		}
		ent.latest = builtScope
		ent.hasLatest = true
	}
	if dbLoaded {
		if forceRefresh {
			clear(ent.persistedUsers)
			clear(ent.persistedByUser)
			clear(ent.persistedRules)
		}
		mergePersistedIntoEntryLocked(ent, dbUsers, dbRules)
		ent.persistedLoaded = true
	}
	out := scopeLoadOutcome{
		latestOK:    ent.hasLatest,
		persistedOK: ent.persistedLoaded,
	}
	allOK := (!needLatest || builtScope != nil) && (!needPersisted || dbLoaded)
	if allOK {
		ent.lastRefreshAt = h.now()
		ent.failStreak = 0
		ent.failBackoffUntil = time.Time{}
		ent.lastFailReason = ""
		ent.lastFailErr = ""
		out.refreshFailed = false
	} else {
		ent.failStreak++
		shift := ent.failStreak - 1
		if shift > 3 {
			shift = 3
		}
		backoff := scopeFailureBackoffBase << shift
		if backoff > scopeFailureBackoffMax {
			backoff = scopeFailureBackoffMax
		}
		ent.failBackoffUntil = h.now().Add(backoff)
		out.refreshFailed = true
		switch {
		case dbErr != nil:
			out.reasonCode = scopeReasonDBReadFailed
			out.errDetail = logx.SanitizeError("", dbErr.Error(), 256)
		case buildErr != nil:
			out.reasonCode = scopeReasonBuildFailed
			out.errDetail = logx.SanitizeError("", buildErr.Error(), 256)
		default:
			out.reasonCode = scopeReasonDBReadFailed
		}
		ent.lastFailReason = out.reasonCode
		ent.lastFailErr = out.errDetail
	}
	h.reportScopes.mu.Unlock()
	return out
}

func (s *nodeScopeHistory) isNegCached(nodeID int64, key string, now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ent := s.byNode[nodeID]
	if ent == nil || !ent.hasLatest || ent.latest == nil || ent.latest.revision <= 0 {
		return false
	}
	if ent.negCacheRev != ent.latest.revision {
		return false
	}
	exp, ok := ent.negCache[key]
	return ok && now.Before(exp)
}

func (s *nodeScopeHistory) putNegCache(nodeID int64, key string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent := s.byNode[nodeID]
	if ent == nil || !ent.hasLatest || ent.latest == nil || ent.latest.revision <= 0 {
		return
	}
	if ent.negCacheRev != ent.latest.revision {
		clear(ent.negCache)
		ent.negCacheRev = ent.latest.revision
	}
	if len(ent.negCache) >= scopeNegCacheMaxEntries {
		for k, exp := range ent.negCache {
			if !now.Before(exp) {
				delete(ent.negCache, k)
			}
		}
		if len(ent.negCache) >= scopeNegCacheMaxEntries {
			clear(ent.negCache)
		}
	}
	ent.negCache[key] = now.Add(scopeNegCacheTTL)
}

func (s *nodeScopeHistory) checkInboundUser(nodeID int64, tag string, userID int64, sampleAt, nowUnix, retentionSec int64, hasStore bool) scopeVerdict {
	if tag == "" || userID <= 0 {
		return scopeDenied
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ent := s.byNode[nodeID]
	if ent == nil {
		return scopeIndeterminate
	}
	// 1. N12 / R4-H07 / R5-04：优先按持久化生效起止区间核对采样时刻与到达保留期。
	hasPersistedRecord := false
	hasNeedsReconciliation := false
	if um, ok := ent.persistedUsers[tag]; ok {
		if ivs := um[userID]; len(ivs) > 0 {
			hasPersistedRecord = true
			for _, iv := range ivs {
				switch iv.evaluate(sampleAt, nowUnix, retentionSec) {
				case scopeAllowed:
					return scopeAllowed
				case scopeNeedsReconciliation:
					hasNeedsReconciliation = true
				}
			}
		}
	}
	// 2. 待确认（pending）版本：刚下发尚未收到 ConfigResult OK，允许采样时刻 >= 下发时刻（含时钟漂移容差）。
	for _, sc := range ent.pending {
		if um, ok := sc.inbounds[tag]; ok {
			if _, ok := um[userID]; ok {
				if sampleAt+scopeGrantClockSkewSec >= sc.issuedAt.Unix() {
					return scopeAllowed
				}
			}
		}
	}
	if !ent.hasLatest || (hasStore && !ent.persistedLoaded) {
		return scopeIndeterminate
	}
	if hasNeedsReconciliation {
		return scopeNeedsReconciliation
	}
	// 3. 若该 (tag, userID) 尚无持久化区间记录（例如节点首次连接尚未确认），回退核对当前最新配置。
	if !hasPersistedRecord && ent.hasLatest && ent.latest != nil {
		if um, ok := ent.latest.inbounds[tag]; ok {
			if _, ok := um[userID]; ok {
				return scopeAllowed
			}
		}
	}
	return scopeDenied
}

// checkCurrentUser 仅核对当前最新配置与待确认版本（不含历史持久化集合），用于实时在线态校验（R2-04）。
func (s *nodeScopeHistory) checkCurrentUser(nodeID int64, userID int64) scopeVerdict {
	if userID <= 0 {
		return scopeDenied
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ent := s.byNode[nodeID]
	if ent == nil || !ent.hasLatest {
		return scopeIndeterminate
	}
	if ent.latest != nil {
		if _, ok := ent.latest.users[userID]; ok {
			return scopeAllowed
		}
	}
	for _, sc := range ent.pending {
		if _, ok := sc.users[userID]; ok {
			return scopeAllowed
		}
	}
	return scopeDenied
}

func (s *nodeScopeHistory) checkHistoricalUser(nodeID int64, userID int64, sampleAt, nowUnix, retentionSec int64, hasStore bool) scopeVerdict {
	if userID <= 0 {
		return scopeDenied
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ent := s.byNode[nodeID]
	if ent == nil {
		return scopeIndeterminate
	}
	hasPersistedRecord := false
	hasNeedsReconciliation := false
	if ivs := ent.persistedByUser[userID]; len(ivs) > 0 {
		hasPersistedRecord = true
		for _, iv := range ivs {
			switch iv.evaluate(sampleAt, nowUnix, retentionSec) {
			case scopeAllowed:
				return scopeAllowed
			case scopeNeedsReconciliation:
				hasNeedsReconciliation = true
			}
		}
	}
	for _, sc := range ent.pending {
		if _, ok := sc.users[userID]; ok {
			if sampleAt+scopeGrantClockSkewSec >= sc.issuedAt.Unix() {
				return scopeAllowed
			}
		}
	}
	if !ent.hasLatest || (hasStore && !ent.persistedLoaded) {
		return scopeIndeterminate
	}
	if hasNeedsReconciliation {
		return scopeNeedsReconciliation
	}
	if !hasPersistedRecord && ent.hasLatest && ent.latest != nil {
		if _, ok := ent.latest.users[userID]; ok {
			return scopeAllowed
		}
	}
	return scopeDenied
}

func (s *nodeScopeHistory) checkRuleID(nodeID int64, ruleID int64, sampleAt, nowUnix, retentionSec int64, hasStore bool) scopeVerdict {
	if ruleID <= 0 {
		return scopeDenied
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ent := s.byNode[nodeID]
	if ent == nil {
		return scopeIndeterminate
	}
	hasPersistedRecord := false
	hasNeedsReconciliation := false
	if ivs := ent.persistedRules[ruleID]; len(ivs) > 0 {
		hasPersistedRecord = true
		for _, iv := range ivs {
			switch iv.evaluate(sampleAt, nowUnix, retentionSec) {
			case scopeAllowed:
				return scopeAllowed
			case scopeNeedsReconciliation:
				hasNeedsReconciliation = true
			}
		}
	}
	for _, sc := range ent.pending {
		if _, ok := sc.ruleIDs[ruleID]; ok {
			if sampleAt+scopeGrantClockSkewSec >= sc.issuedAt.Unix() {
				return scopeAllowed
			}
		}
	}
	if !ent.hasLatest || (hasStore && !ent.persistedLoaded) {
		return scopeIndeterminate
	}
	if hasNeedsReconciliation {
		return scopeNeedsReconciliation
	}
	if !hasPersistedRecord && ent.hasLatest && ent.latest != nil {
		if _, ok := ent.latest.ruleIDs[ruleID]; ok {
			return scopeAllowed
		}
	}
	return scopeDenied
}

// UnauthorizedReportDropStats 返回自进程启动以来因 H13 归属校验丢弃的越权上报统计。
func (h *Hub) UnauthorizedReportDropStats() UnauthorizedReportDropStats {
	if h == nil || h.reportScopes == nil {
		return UnauthorizedReportDropStats{}
	}
	return UnauthorizedReportDropStats{
		TrafficItems:   h.reportScopes.droppedTrafficItems.Load(),
		TrafficUpBytes: h.reportScopes.droppedTrafficUpBytes.Load(),
		TrafficDnBytes: h.reportScopes.droppedTrafficDnBytes.Load(),
		OnlineUsers:    h.reportScopes.droppedOnlineUsers.Load(),
		OnlineIPUsers:  h.reportScopes.droppedOnlineIPUsers.Load(),
		RuleHits:       h.reportScopes.droppedRuleHits.Load(),
	}
}

func (h *Hub) recordUnauthorizedDrop(ctx context.Context, nodeID int64, kind string, droppedCount int64, upBytes, downBytes uint64, detail map[string]any) {
	if droppedCount <= 0 {
		return
	}
	nowUnix := h.now().Unix()
	msg := fmt.Sprintf("dropped %d unauthorized %s from node %d", droppedCount, kind, nodeID)
	h.log.WarnContext(errlog.WithSkipCollector(ctx), msg,
		"component", reportScopeDropComponent,
		"node_id", nodeID,
		"kind", kind,
		"dropped", droppedCount,
		"up_bytes", upBytes,
		"down_bytes", downBytes,
	)
	if h.store == nil {
		return
	}
	detail["node_id"] = nodeID
	detail["kind"] = kind
	detail["dropped"] = droppedCount
	if upBytes > 0 || downBytes > 0 {
		detail["up_bytes"] = upBytes
		detail["down_bytes"] = downBytes
	}
	detailBytes, _ := json.Marshal(detail)
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	_, err := h.store.UpsertErrorLogs(wctx, []store.ErrorLogUpsert{
		{
			Source:      store.ErrorSourceMaster,
			NodeID:      nodeID,
			Level:       "warn",
			Component:   reportScopeDropComponent,
			Message:     msg,
			Fingerprint: fmt.Sprintf("hub:report_scope_drop:node=%d:kind=%s", nodeID, kind),
			Count:       droppedCount,
			FirstAt:     nowUnix,
			LastAt:      nowUnix,
			Detail:      string(detailBytes),
		},
	})
	cancel()
	if err != nil {
		h.log.WarnContext(errlog.WithSkipCollector(ctx), "record unauthorized report drop to error_logs failed",
			"node_id", nodeID, "kind", kind, "err", err)
	}
}

// filterTrafficReportForNode 兼容旧调用签名，委托给 filterTrafficReportForNodeWithReconciliationsDetailed。
func (h *Hub) filterTrafficReportForNode(ctx context.Context, nodeID int64, rep *wire.TrafficReport) bool {
	_, ok, _, _ := h.filterTrafficReportForNodeWithReconciliationsDetailed(ctx, nodeID, rep, false)
	return ok
}

// filterTrafficReportForNodeWithReconciliations 兼容调用签名，返回待对账列表与是否允许推进队列。
func (h *Hub) filterTrafficReportForNodeWithReconciliations(ctx context.Context, nodeID int64, rep *wire.TrafficReport, skipPlanCharge bool) ([]store.TrafficScopeReconciliation, bool) {
	recs, ok, _, _ := h.filterTrafficReportForNodeWithReconciliationsDetailed(ctx, nodeID, rep, skipPlanCharge)
	return recs, ok
}

// filterTrafficReportForNodeDetailed 与 filterTrafficReportForNodeWithReconciliationsDetailed 语义一致，
// 返回 (ok, reasonCode, errDetail)：
//   - 瞬时依赖失败（scope_db_read_failed / scope_build_failed / scope_fail_backoff）返回 ok=false；
//   - 永久缺历史授权证据（history_unknown）已拆出待对账并允许队列推进，返回 ok=true、reasonCode=history_unknown（R5-04 + R5-18）。
func (h *Hub) filterTrafficReportForNodeDetailed(ctx context.Context, nodeID int64, rep *wire.TrafficReport) (bool, string, string) {
	_, ok, rc, detail := h.filterTrafficReportForNodeWithReconciliationsDetailed(ctx, nodeID, rep, false)
	return ok, rc, detail
}

// filterTrafficReportForNodeWithReconciliationsDetailed 按该节点当前与持久化授权生效区间过滤流量、在线用户与路由命中（H13 + R2-04 + R2-28 + N12 + N22 + R5-04 + R5-18）。
//   - 瞬时不可判定（数据库读失败、构建失败或处于失败退避期）返回 (nil, false, reasonCode, errDetail)，调用方不得提交也不得发 ACK；
//   - 永久缺历史授权证据（00052 迁移旧行起点未知）拆出至 reconciliations 返回 (recs, true, scopeReasonHistoryUnknown, "")，由调用方在同一事务落盘待对账记录后推进队列。
func (h *Hub) filterTrafficReportForNodeWithReconciliationsDetailed(ctx context.Context, nodeID int64, rep *wire.TrafficReport, skipPlanCharge bool) ([]store.TrafficScopeReconciliation, bool, string, string) {
	if rep == nil || h.reportScopes == nil {
		return nil, true, scopeReasonNone, ""
	}
	now := h.now()
	masterNow := now.Unix()
	// N12：按采样时刻核对历史授权生效区间（缺失或超前时以 masterNow 兜底）。
	sampleAt := rep.Time
	if sampleAt <= 0 || sampleAt > masterNow+int64(reportTimeFutureMax.Seconds()) {
		sampleAt = masterNow
	}
	retentionSec := int64(store.NodeScopeRetentionWindow.Seconds())
	queryMinRevokedAt := masterNow - retentionSec
	if sampleMin := sampleAt - retentionSec; sampleMin < queryMinRevokedAt {
		queryMinRevokedAt = sampleMin
	}

	hasStore := h.store != nil
	initOut := h.ensureNodeScopeLoadedDetailed(ctx, nodeID, false, queryMinRevokedAt)
	if (!initOut.latestOK && !initOut.persistedOK) || (initOut.refreshFailed && (!initOut.latestOK || (hasStore && !initOut.persistedOK))) {
		rc := initOut.reasonCode
		if rc == "" {
			rc = scopeReasonDBReadFailed
		}
		return nil, false, rc, initOut.errDetail
	}

	refreshed := false
	var refreshOut scopeLoadOutcome
	ensureFresh := func() bool {
		if !refreshed {
			refreshed = true
			refreshOut = h.ensureNodeScopeLoadedDetailed(ctx, nodeID, true, queryMinRevokedAt)
		}
		return !refreshOut.refreshFailed
	}

	// 先完整评估全部维度：任一条目最终仍为 scopeIndeterminate（瞬时依赖失败）时立即返回 false（不修改 rep、不提交、不 ACK）；
	// 永久缺证据（scopeNeedsReconciliation）则归集到 reconciliations，随后随同一事务落盘，绝不堵死队列也不直接丢弃。
	var keptItems []wire.TrafficItem
	var droppedItems int64
	var droppedUp, droppedDn uint64
	var itemSamples []map[string]any
	var reconciliations []store.TrafficScopeReconciliation
	var quarantinedItems int64
	if len(rep.Items) > 0 {
		keptItems = make([]wire.TrafficItem, 0, len(rep.Items))
		for _, it := range rep.Items {
			v := h.reportScopes.checkInboundUser(nodeID, it.InboundTag, it.UserID, sampleAt, masterNow, retentionSec, hasStore)
			if v != scopeAllowed {
				negKey := fmt.Sprintf("iu:%s:%d", it.InboundTag, it.UserID)
				if v == scopeIndeterminate || v == scopeNeedsReconciliation || !h.reportScopes.isNegCached(nodeID, negKey, now) {
					if !ensureFresh() {
						return nil, false, refreshOut.reasonCode, refreshOut.errDetail
					}
					v = h.reportScopes.checkInboundUser(nodeID, it.InboundTag, it.UserID, sampleAt, masterNow, retentionSec, hasStore)
				}
				if v == scopeDenied {
					h.reportScopes.putNegCache(nodeID, negKey, now)
				}
			}
			switch v {
			case scopeAllowed:
				keptItems = append(keptItems, it)
			case scopeIndeterminate:
				rc := refreshOut.reasonCode
				if rc == "" {
					rc = scopeReasonDBReadFailed
				}
				return nil, false, rc, refreshOut.errDetail
			case scopeNeedsReconciliation:
				quarantinedItems++
				if it.Up > 0 || it.Down > 0 || it.PeakUpBps > 0 || it.PeakDownBps > 0 {
					reconciliations = append(reconciliations, store.TrafficScopeReconciliation{
						NodeID:         nodeID,
						Seq:            rep.Seq,
						Kind:           store.ReconciliationKindTrafficItem,
						SampleAt:       sampleAt,
						InboundTag:     it.InboundTag,
						UserID:         it.UserID,
						UpBytes:        it.Up,
						DownBytes:      it.Down,
						PeakUpBps:      it.PeakUpBps,
						PeakDownBps:    it.PeakDownBps,
						Reason:         store.ReconciliationReasonLegacyUnknownGrantStart,
						Status:         store.ReconciliationStatusPending,
						SkipPlanCharge: skipPlanCharge,
						CreatedAt:      masterNow,
					})
				}
			case scopeDenied:
				droppedItems++
				droppedUp += it.Up
				droppedDn += it.Down
				if len(itemSamples) < maxDropDetailSampleItems {
					itemSamples = append(itemSamples, map[string]any{
						"user_id":     it.UserID,
						"inbound_tag": it.InboundTag,
						"up":          it.Up,
						"down":        it.Down,
					})
				}
			}
		}
	}

	// R2-04：实时在线态只接受当前授权（latest + pending），不再放行已移除用户的历史授权。
	var keptOnline []wire.OnlineUser
	var droppedOnline int64
	var droppedOnlineUsers []int64
	if len(rep.Online) > 0 {
		keptOnline = make([]wire.OnlineUser, 0, len(rep.Online))
		for _, u := range rep.Online {
			v := h.reportScopes.checkCurrentUser(nodeID, u.UserID)
			if v != scopeAllowed {
				negKey := fmt.Sprintf("cu:%d", u.UserID)
				if v == scopeIndeterminate || !h.reportScopes.isNegCached(nodeID, negKey, now) {
					if !ensureFresh() {
						return nil, false, refreshOut.reasonCode, refreshOut.errDetail
					}
					v = h.reportScopes.checkCurrentUser(nodeID, u.UserID)
				}
				if v == scopeDenied {
					h.reportScopes.putNegCache(nodeID, negKey, now)
				}
			}
			switch v {
			case scopeAllowed:
				keptOnline = append(keptOnline, u)
			case scopeIndeterminate:
				rc := refreshOut.reasonCode
				if rc == "" {
					rc = scopeReasonDBReadFailed
				}
				return nil, false, rc, refreshOut.errDetail
			case scopeDenied:
				droppedOnline++
				if len(droppedOnlineUsers) < maxDropDetailSampleItems {
					droppedOnlineUsers = append(droppedOnlineUsers, u.UserID)
				}
			}
		}
	}

	var keptRules []wire.RuleHit
	var droppedRules int64
	var droppedRuleIDs []int64
	var quarantinedRules int64
	if len(rep.RuleHits) > 0 {
		keptRules = make([]wire.RuleHit, 0, len(rep.RuleHits))
		for _, rh := range rep.RuleHits {
			v := h.reportScopes.checkRuleID(nodeID, rh.RuleID, sampleAt, masterNow, retentionSec, hasStore)
			if v != scopeAllowed {
				negKey := fmt.Sprintf("r:%d", rh.RuleID)
				if v == scopeIndeterminate || v == scopeNeedsReconciliation || !h.reportScopes.isNegCached(nodeID, negKey, now) {
					if !ensureFresh() {
						return nil, false, refreshOut.reasonCode, refreshOut.errDetail
					}
					v = h.reportScopes.checkRuleID(nodeID, rh.RuleID, sampleAt, masterNow, retentionSec, hasStore)
				}
				if v == scopeDenied {
					h.reportScopes.putNegCache(nodeID, negKey, now)
				}
			}
			switch v {
			case scopeAllowed:
				keptRules = append(keptRules, rh)
			case scopeIndeterminate:
				rc := refreshOut.reasonCode
				if rc == "" {
					rc = scopeReasonDBReadFailed
				}
				return nil, false, rc, refreshOut.errDetail
			case scopeNeedsReconciliation:
				quarantinedRules++
				if rh.Count > 0 && rh.RuleID > 0 {
					reconciliations = append(reconciliations, store.TrafficScopeReconciliation{
						NodeID:    nodeID,
						Seq:       rep.Seq,
						Kind:      store.ReconciliationKindRuleHit,
						SampleAt:  sampleAt,
						RuleID:    rh.RuleID,
						Hits:      rh.Count,
						Reason:    store.ReconciliationReasonLegacyUnknownGrantStart,
						Status:    store.ReconciliationStatusPending,
						CreatedAt: masterNow,
					})
				}
			case scopeDenied:
				droppedRules++
				if len(droppedRuleIDs) < maxDropDetailSampleItems {
					droppedRuleIDs = append(droppedRuleIDs, rh.RuleID)
				}
			}
		}
	}

	if droppedItems > 0 || quarantinedItems > 0 {
		rep.Items = keptItems
	}
	if droppedItems > 0 {
		h.reportScopes.droppedTrafficItems.Add(uint64(droppedItems))
		h.reportScopes.droppedTrafficUpBytes.Add(droppedUp)
		h.reportScopes.droppedTrafficDnBytes.Add(droppedDn)
		h.recordUnauthorizedDrop(ctx, nodeID, "traffic_items", droppedItems, droppedUp, droppedDn, map[string]any{
			"samples": itemSamples,
		})
	}
	if droppedOnline > 0 {
		rep.Online = keptOnline
		h.reportScopes.droppedOnlineUsers.Add(uint64(droppedOnline))
		h.recordUnauthorizedDrop(ctx, nodeID, "online_users", droppedOnline, 0, 0, map[string]any{
			"user_ids": droppedOnlineUsers,
		})
	}
	if droppedRules > 0 || quarantinedRules > 0 {
		rep.RuleHits = keptRules
	}
	if droppedRules > 0 {
		h.reportScopes.droppedRuleHits.Add(uint64(droppedRules))
		h.recordUnauthorizedDrop(ctx, nodeID, "routing_rule_hits", droppedRules, 0, 0, map[string]any{
			"rule_ids": droppedRuleIDs,
		})
	}
	if quarantinedItems > 0 || quarantinedRules > 0 {
		return reconciliations, true, scopeReasonHistoryUnknown, ""
	}
	return nil, true, scopeReasonNone, ""
}

// filterOnlineIPReportForNode 过滤节点实时在线 IP 上报中不属于该节点当前授权用户的记录（R2-04 + N22）。
// 返回 false 表示授权状态暂不可判定，调用方应跳过本次处理。
func (h *Hub) filterOnlineIPReportForNode(ctx context.Context, nodeID int64, rep *wire.OnlineIPReport) bool {
	if rep == nil || len(rep.Users) == 0 || h.reportScopes == nil {
		return true
	}
	now := h.now()
	latestOK, _, initFailed := h.ensureNodeScopeLoaded(ctx, nodeID, false, 0)
	if !latestOK || initFailed {
		return false
	}
	refreshed := false
	refreshFailed := false
	kept := make([]wire.OnlineIPUserReport, 0, len(rep.Users))
	var dropped int64
	var droppedUsers []int64
	for _, u := range rep.Users {
		v := h.reportScopes.checkCurrentUser(nodeID, u.UserID)
		if v != scopeAllowed {
			negKey := fmt.Sprintf("cu:%d", u.UserID)
			if !refreshed && (v == scopeIndeterminate || !h.reportScopes.isNegCached(nodeID, negKey, now)) {
				refreshed = true
				_, _, refreshFailed = h.ensureNodeScopeLoaded(ctx, nodeID, true, 0)
				if refreshFailed {
					return false
				}
				v = h.reportScopes.checkCurrentUser(nodeID, u.UserID)
			}
			if v == scopeDenied {
				h.reportScopes.putNegCache(nodeID, negKey, now)
			}
		}
		switch v {
		case scopeAllowed:
			kept = append(kept, u)
		case scopeIndeterminate:
			return false
		case scopeDenied:
			dropped++
			if len(droppedUsers) < maxDropDetailSampleItems {
				droppedUsers = append(droppedUsers, u.UserID)
			}
		}
	}
	if dropped > 0 {
		rep.Users = kept
		h.reportScopes.droppedOnlineIPUsers.Add(uint64(dropped))
		h.recordUnauthorizedDrop(ctx, nodeID, "online_ip_users", dropped, 0, 0, map[string]any{
			"user_ids": droppedUsers,
		})
	}
	return true
}

// filterAccessRuleHitsForNode 过滤访问规则命中上报中不属于该节点授权用户的条目（H13 + R2-04 + N12 + N22）。
// 返回 false 表示授权状态暂不可判定，调用方应跳过本次处理。
func (h *Hub) filterAccessRuleHitsForNode(ctx context.Context, nodeID int64, rep *wire.AccessRuleHits) bool {
	if rep == nil || len(rep.Hits) == 0 || h.reportScopes == nil {
		return true
	}
	now := h.now()
	masterNow := now.Unix()
	retentionSec := int64(store.NodeScopeRetentionWindow.Seconds())
	minRevokedAt := masterNow - retentionSec
	hasStore := h.store != nil
	latestOK, persistedOK, initFailed := h.ensureNodeScopeLoaded(ctx, nodeID, false, minRevokedAt)
	if (!latestOK && !persistedOK) || (initFailed && (!latestOK || (hasStore && !persistedOK))) {
		return false
	}
	refreshed := false
	refreshFailed := false
	kept := make([]wire.AccessRuleHit, 0, len(rep.Hits))
	var dropped int64
	var droppedUsers []int64
	for _, it := range rep.Hits {
		if it.UserID <= 0 {
			kept = append(kept, it)
			continue
		}
		v := h.reportScopes.checkHistoricalUser(nodeID, it.UserID, masterNow, masterNow, retentionSec, hasStore)
		if v != scopeAllowed {
			negKey := fmt.Sprintf("hu:%d", it.UserID)
			if !refreshed && (v == scopeIndeterminate || !h.reportScopes.isNegCached(nodeID, negKey, now)) {
				refreshed = true
				_, _, refreshFailed = h.ensureNodeScopeLoaded(ctx, nodeID, true, minRevokedAt)
				if refreshFailed {
					return false
				}
				v = h.reportScopes.checkHistoricalUser(nodeID, it.UserID, masterNow, masterNow, retentionSec, hasStore)
			}
			if v == scopeDenied {
				h.reportScopes.putNegCache(nodeID, negKey, now)
			}
		}
		switch v {
		case scopeAllowed:
			kept = append(kept, it)
		case scopeIndeterminate:
			return false
		case scopeDenied:
			dropped++
			if len(droppedUsers) < maxDropDetailSampleItems {
				droppedUsers = append(droppedUsers, it.UserID)
			}
		}
	}
	if dropped > 0 {
		rep.Hits = kept
		h.reportScopes.droppedRuleHits.Add(uint64(dropped))
		h.recordUnauthorizedDrop(ctx, nodeID, "access_rule_hits", dropped, 0, 0, map[string]any{
			"user_ids": droppedUsers,
		})
	}
	return true
}
