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

	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/errlog"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	maxNodePendingScopes      = 8
	nodeScopePersistRefresh   = 24 * time.Hour
	maxDropDetailSampleItems  = 16
	reportScopeDropComponent  = "hub.report_scope"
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

	// persistedLoaded 标记是否已从数据库加载过该节点 8 天内的持久化授权历史。
	persistedLoaded bool
	persistedUsers  map[string]map[int64]int64 // inboundTag -> userID -> last_issued_at
	persistedByUser map[int64]int64            // userID -> max last_issued_at across inbounds
	persistedRules  map[int64]int64            // ruleID -> last_issued_at

	// 写入放大防护：记录上次成功落库的范围摘要与时间，集合未变且 24h 内不重复写库。
	lastPersistedDigest [32]byte
	hasPersistedDigest  bool
	lastPersistedAt     time.Time
}

type nodeScopeHistory struct {
	mu     sync.RWMutex
	byNode map[int64]*nodeScopeEntry

	droppedTrafficItems   atomic.Uint64
	droppedTrafficUpBytes atomic.Uint64
	droppedTrafficDnBytes atomic.Uint64
	droppedOnlineUsers    atomic.Uint64
	droppedOnlineIPUsers  atomic.Uint64
	droppedRuleHits       atomic.Uint64
}

func newNodeScopeHistory() *nodeScopeHistory {
	return &nodeScopeHistory{
		byNode: make(map[int64]*nodeScopeEntry),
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
			persistedUsers:  make(map[string]map[int64]int64),
			persistedByUser: make(map[int64]int64),
			persistedRules:  make(map[int64]int64),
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
	skipDB := ok && ent.hasPersistedDigest && ent.lastPersistedDigest == sc.digest &&
		!ent.lastPersistedAt.IsZero() && now.Sub(ent.lastPersistedAt) < nodeScopePersistRefresh
	h.reportScopes.mu.Unlock()

	if !ok {
		// 主控刚重启、pending 中没有该版本时，用当前 DB 配置构建一次
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		built, err := configbuild.BuildForNodeDetailed(qctx, h.store, nodeID, h.certResolver, h.outboundDecryptor)
		cancel()
		if err != nil {
			return
		}
		sc = buildScopeFromConfig(built.Config, now)
		h.reportScopes.mu.Lock()
		ent = h.reportScopes.getOrCreateLocked(nodeID)
		skipDB = ent.hasPersistedDigest && ent.lastPersistedDigest == sc.digest &&
			!ent.lastPersistedAt.IsZero() && now.Sub(ent.lastPersistedAt) < nodeScopePersistRefresh
		h.reportScopes.mu.Unlock()
	}

	if skipDB {
		return
	}

	users := make([]store.NodeIssuedUserScope, 0, len(sc.users))
	for tag, um := range sc.inbounds {
		for uid := range um {
			users = append(users, store.NodeIssuedUserScope{
				InboundTag:   tag,
				UserID:       uid,
				LastIssuedAt: nowUnix,
			})
		}
	}
	rules := make([]store.NodeIssuedRuleScope, 0, len(sc.ruleIDs))
	for rid := range sc.ruleIDs {
		rules = append(rules, store.NodeIssuedRuleScope{
			RuleID:       rid,
			LastIssuedAt: nowUnix,
		})
	}

	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err := h.store.UpsertNodeIssuedScopes(wctx, nodeID, users, rules, nowUnix)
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
	mergePersistedIntoEntryLocked(ent, users, rules)
	h.reportScopes.mu.Unlock()
}

func mergePersistedIntoEntryLocked(ent *nodeScopeEntry, users []store.NodeIssuedUserScope, rules []store.NodeIssuedRuleScope) {
	for _, u := range users {
		um := ent.persistedUsers[u.InboundTag]
		if um == nil {
			um = make(map[int64]int64)
			ent.persistedUsers[u.InboundTag] = um
		}
		if u.LastIssuedAt > um[u.UserID] {
			um[u.UserID] = u.LastIssuedAt
		}
		if u.LastIssuedAt > ent.persistedByUser[u.UserID] {
			ent.persistedByUser[u.UserID] = u.LastIssuedAt
		}
	}
	for _, r := range rules {
		if r.LastIssuedAt > ent.persistedRules[r.RuleID] {
			ent.persistedRules[r.RuleID] = r.LastIssuedAt
		}
	}
}

// ensureNodeScopeLoaded 确保某节点的当前配置与 8 天持久化授权历史已加载到内存。
// forceRefresh=true 时强制从数据库重算最新配置与历史（仅在未命中缓存将要丢弃前调用，热路径零额外查询）。
func (h *Hub) ensureNodeScopeLoaded(ctx context.Context, nodeID int64, forceRefresh bool) bool {
	if h.reportScopes == nil || nodeID <= 0 {
		return false
	}
	now := h.now()
	minIssuedAt := now.Add(-store.NodeScopeRetentionWindow).Unix()

	h.reportScopes.mu.RLock()
	ent := h.reportScopes.byNode[nodeID]
	needLatest := forceRefresh || ent == nil || !ent.hasLatest
	needPersisted := forceRefresh || ent == nil || !ent.persistedLoaded
	h.reportScopes.mu.RUnlock()

	if !needLatest && !needPersisted {
		return true
	}
	if h.store == nil {
		return ent != nil && ent.hasLatest
	}

	var builtScope *nodeIssuedScope
	if needLatest {
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		built, err := configbuild.BuildForNodeDetailed(qctx, h.store, nodeID, h.certResolver, h.outboundDecryptor)
		cancel()
		if err == nil {
			sc := buildScopeFromConfig(built.Config, now)
			builtScope = &sc
		}
	}

	var dbUsers []store.NodeIssuedUserScope
	var dbRules []store.NodeIssuedRuleScope
	var dbLoaded bool
	if needPersisted {
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		u, r, err := h.store.ListNodeIssuedScopes(qctx, nodeID, minIssuedAt)
		cancel()
		if err == nil {
			dbUsers = u
			dbRules = r
			dbLoaded = true
		}
	}

	h.reportScopes.mu.Lock()
	ent = h.reportScopes.getOrCreateLocked(nodeID)
	if builtScope != nil && (forceRefresh || !ent.hasLatest) {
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
	ok := ent.hasLatest || ent.persistedLoaded
	h.reportScopes.mu.Unlock()
	return ok
}

func (s *nodeScopeHistory) allowsInboundUser(nodeID int64, tag string, userID int64, minIssuedAt int64) bool {
	if tag == "" || userID <= 0 {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ent := s.byNode[nodeID]
	if ent == nil {
		return false
	}
	if ent.hasLatest && ent.latest != nil {
		if um, ok := ent.latest.inbounds[tag]; ok {
			if _, ok := um[userID]; ok {
				return true
			}
		}
	}
	for _, sc := range ent.pending {
		if um, ok := sc.inbounds[tag]; ok {
			if _, ok := um[userID]; ok {
				return true
			}
		}
	}
	if um, ok := ent.persistedUsers[tag]; ok {
		if ts, ok := um[userID]; ok && ts >= minIssuedAt {
			return true
		}
	}
	return false
}

func (s *nodeScopeHistory) allowsUser(nodeID int64, userID int64, minIssuedAt int64) bool {
	if userID <= 0 {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ent := s.byNode[nodeID]
	if ent == nil {
		return false
	}
	if ent.hasLatest && ent.latest != nil {
		if _, ok := ent.latest.users[userID]; ok {
			return true
		}
	}
	for _, sc := range ent.pending {
		if _, ok := sc.users[userID]; ok {
			return true
		}
	}
	if ts, ok := ent.persistedByUser[userID]; ok && ts >= minIssuedAt {
		return true
	}
	return false
}

func (s *nodeScopeHistory) allowsRuleID(nodeID int64, ruleID int64, minIssuedAt int64) bool {
	if ruleID <= 0 {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ent := s.byNode[nodeID]
	if ent == nil {
		return false
	}
	if ent.hasLatest && ent.latest != nil {
		if _, ok := ent.latest.ruleIDs[ruleID]; ok {
			return true
		}
	}
	for _, sc := range ent.pending {
		if _, ok := sc.ruleIDs[ruleID]; ok {
			return true
		}
	}
	if ts, ok := ent.persistedRules[ruleID]; ok && ts >= minIssuedAt {
		return true
	}
	return false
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

// filterTrafficReportForNode 按该节点当前与 8 天持久化授权历史过滤流量、在线用户与路由命中（H13）。
func (h *Hub) filterTrafficReportForNode(ctx context.Context, nodeID int64, rep *wire.TrafficReport) {
	if rep == nil || h.reportScopes == nil {
		return
	}
	if !h.ensureNodeScopeLoaded(ctx, nodeID, false) {
		return
	}
	minIssuedAt := h.now().Add(-store.NodeScopeRetentionWindow).Unix()
	refreshed := false
	ensureFresh := func() {
		if !refreshed {
			refreshed = true
			h.ensureNodeScopeLoaded(ctx, nodeID, true)
		}
	}

	if len(rep.Items) > 0 {
		kept := rep.Items[:0]
		var dropped int64
		var droppedUp, droppedDn uint64
		var samples []map[string]any
		for _, it := range rep.Items {
			allowed := h.reportScopes.allowsInboundUser(nodeID, it.InboundTag, it.UserID, minIssuedAt)
			if !allowed {
				ensureFresh()
				allowed = h.reportScopes.allowsInboundUser(nodeID, it.InboundTag, it.UserID, minIssuedAt)
			}
			if allowed {
				kept = append(kept, it)
			} else {
				dropped++
				droppedUp += it.Up
				droppedDn += it.Down
				if len(samples) < maxDropDetailSampleItems {
					samples = append(samples, map[string]any{
						"user_id":     it.UserID,
						"inbound_tag": it.InboundTag,
						"up":          it.Up,
						"down":        it.Down,
					})
				}
			}
		}
		if dropped > 0 {
			rep.Items = kept
			h.reportScopes.droppedTrafficItems.Add(uint64(dropped))
			h.reportScopes.droppedTrafficUpBytes.Add(droppedUp)
			h.reportScopes.droppedTrafficDnBytes.Add(droppedDn)
			h.recordUnauthorizedDrop(ctx, nodeID, "traffic_items", dropped, droppedUp, droppedDn, map[string]any{
				"samples": samples,
			})
		}
	}

	if len(rep.Online) > 0 {
		kept := rep.Online[:0]
		var dropped int64
		var droppedUsers []int64
		for _, u := range rep.Online {
			allowed := h.reportScopes.allowsUser(nodeID, u.UserID, minIssuedAt)
			if !allowed {
				ensureFresh()
				allowed = h.reportScopes.allowsUser(nodeID, u.UserID, minIssuedAt)
			}
			if allowed {
				kept = append(kept, u)
			} else {
				dropped++
				if len(droppedUsers) < maxDropDetailSampleItems {
					droppedUsers = append(droppedUsers, u.UserID)
				}
			}
		}
		if dropped > 0 {
			rep.Online = kept
			h.reportScopes.droppedOnlineUsers.Add(uint64(dropped))
			h.recordUnauthorizedDrop(ctx, nodeID, "online_users", dropped, 0, 0, map[string]any{
				"user_ids": droppedUsers,
			})
		}
	}

	if len(rep.RuleHits) > 0 {
		kept := rep.RuleHits[:0]
		var dropped int64
		var droppedRules []int64
		for _, rh := range rep.RuleHits {
			allowed := h.reportScopes.allowsRuleID(nodeID, rh.RuleID, minIssuedAt)
			if !allowed {
				ensureFresh()
				allowed = h.reportScopes.allowsRuleID(nodeID, rh.RuleID, minIssuedAt)
			}
			if allowed {
				kept = append(kept, rh)
			} else {
				dropped++
				if len(droppedRules) < maxDropDetailSampleItems {
					droppedRules = append(droppedRules, rh.RuleID)
				}
			}
		}
		if dropped > 0 {
			rep.RuleHits = kept
			h.reportScopes.droppedRuleHits.Add(uint64(dropped))
			h.recordUnauthorizedDrop(ctx, nodeID, "routing_rule_hits", dropped, 0, 0, map[string]any{
				"rule_ids": droppedRules,
			})
		}
	}
}

// filterOnlineIPReportForNode 过滤节点上报中不属于该节点当前或 8 天授权历史的在线 IP 记录（H13）。
func (h *Hub) filterOnlineIPReportForNode(ctx context.Context, nodeID int64, rep *wire.OnlineIPReport) {
	if rep == nil || len(rep.Users) == 0 || h.reportScopes == nil {
		return
	}
	if !h.ensureNodeScopeLoaded(ctx, nodeID, false) {
		return
	}
	minIssuedAt := h.now().Add(-store.NodeScopeRetentionWindow).Unix()
	refreshed := false
	kept := rep.Users[:0]
	var dropped int64
	var droppedUsers []int64
	for _, u := range rep.Users {
		allowed := h.reportScopes.allowsUser(nodeID, u.UserID, minIssuedAt)
		if !allowed && !refreshed {
			refreshed = true
			h.ensureNodeScopeLoaded(ctx, nodeID, true)
			allowed = h.reportScopes.allowsUser(nodeID, u.UserID, minIssuedAt)
		}
		if allowed {
			kept = append(kept, u)
		} else {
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
}

// filterAccessRuleHitsForNode 过滤访问规则命中上报中不属于该节点授权用户的条目（H13）。
func (h *Hub) filterAccessRuleHitsForNode(ctx context.Context, nodeID int64, rep *wire.AccessRuleHits) {
	if rep == nil || len(rep.Hits) == 0 || h.reportScopes == nil {
		return
	}
	if !h.ensureNodeScopeLoaded(ctx, nodeID, false) {
		return
	}
	minIssuedAt := h.now().Add(-store.NodeScopeRetentionWindow).Unix()
	refreshed := false
	kept := rep.Hits[:0]
	var dropped int64
	var droppedUsers []int64
	for _, it := range rep.Hits {
		if it.UserID <= 0 {
			kept = append(kept, it)
			continue
		}
		allowed := h.reportScopes.allowsUser(nodeID, it.UserID, minIssuedAt)
		if !allowed && !refreshed {
			refreshed = true
			h.ensureNodeScopeLoaded(ctx, nodeID, true)
			allowed = h.reportScopes.allowsUser(nodeID, it.UserID, minIssuedAt)
		}
		if allowed {
			kept = append(kept, it)
		} else {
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
}
