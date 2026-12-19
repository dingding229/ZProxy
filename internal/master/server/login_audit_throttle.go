package server

import (
	"context"
	"sync"
	"time"

	"zproxy/internal/master/store"
)

const (
	loginAuditThrottleWindow  = 5 * time.Minute
	loginAuditThrottleStale   = 30 * time.Minute
	loginAuditThrottleMaxKeys = 4096
	loginAuditPruneBudget     = 8
	loginAuditMaxActorRunes   = 64
	loginAuditMaxUARunes      = 256
)

type loginAuditThrottleEntry struct {
	key         string
	lastEmitted time.Time
	lastSeen    time.Time
	suppressed  int
	prev        *loginAuditThrottleEntry
	next        *loginAuditThrottleEntry
}

// loginAuditThrottler 对登录 429（rate_limited / account_locked）审计按「动作+IP+原因」限频去重：
// 同一键在 window（默认 5 分钟）内最多写 1 条审计，期间被合并的次数在下次写入时通过 suppressed 带出。
// 内部使用哈希表 + 侵入式双向链表（按 lastSeen 降序，head 最新、tail 最旧），
// 命中已有键走 O(1) 快路径，新增键时按固定预算从链表尾部摊还清理，不在锁内全表扫描（L02）。
type loginAuditThrottler struct {
	mu       sync.Mutex
	window   time.Duration
	staleTTL time.Duration
	maxKeys  int
	entries  map[string]*loginAuditThrottleEntry
	head     *loginAuditThrottleEntry
	tail     *loginAuditThrottleEntry
}

func newLoginAuditThrottler(window time.Duration, maxKeys int) *loginAuditThrottler {
	if window <= 0 {
		window = loginAuditThrottleWindow
	}
	if maxKeys <= 0 {
		maxKeys = loginAuditThrottleMaxKeys
	}
	stale := loginAuditThrottleStale
	if stale < 2*window {
		stale = 2 * window
	}
	return &loginAuditThrottler{
		window:   window,
		staleTTL: stale,
		maxKeys:  maxKeys,
		entries:  make(map[string]*loginAuditThrottleEntry),
	}
}

// Allow 判断本次 429 是否应写入审计日志。
// 若返回 emit=true，则 suppressed 表示自上次写入以来被合并的次数（首次为 0）。
func (t *loginAuditThrottler) Allow(key string, now time.Time) (emit bool, suppressed int) {
	if t == nil {
		return true, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.entries == nil {
		t.entries = make(map[string]*loginAuditThrottleEntry)
	}

	// L02 快路径：命中已有键直接 O(1) 更新并移至链表头，不触发清理或全表扫描。
	if e, ok := t.entries[key]; ok {
		e.lastSeen = now
		t.moveToFrontLocked(e)
		if now.Sub(e.lastEmitted) < t.window {
			e.suppressed++
			return false, 0
		}
		sup := e.suppressed
		e.lastEmitted = now
		e.suppressed = 0
		return true, sup
	}

	// 未命中：按固定预算从链表尾部（最久未见）摊还清理过期条目，避免锁内全表扫描。
	t.pruneTailBudgetLocked(now, loginAuditPruneBudget)

	if len(t.entries) >= t.maxKeys && t.tail != nil {
		t.removeEntryLocked(t.tail)
	}

	e := &loginAuditThrottleEntry{
		key:         key,
		lastEmitted: now,
		lastSeen:    now,
	}
	t.entries[key] = e
	t.pushFrontLocked(e)
	return true, 0
}

// Reset 清空去重状态（数据库恢复后调用）。
func (t *loginAuditThrottler) Reset() {
	if t == nil {
		return
	}
	t.mu.Lock()
	clear(t.entries)
	t.head = nil
	t.tail = nil
	t.mu.Unlock()
}

func (t *loginAuditThrottler) pruneTailBudgetLocked(now time.Time, budget int) {
	cur := t.tail
	for scanned := 0; scanned < budget && cur != nil; scanned++ {
		prev := cur.prev
		if now.Sub(cur.lastSeen) >= t.staleTTL || (cur.suppressed == 0 && now.Sub(cur.lastEmitted) >= t.window) {
			t.removeEntryLocked(cur)
			cur = prev
			continue
		}
		// 链表按 lastSeen 有序（tail 最旧、head 最新）；若当前节点距今不足 window，
		// 更靠近 head 的节点必然也不足 window，可以提前结束。
		if now.Sub(cur.lastSeen) < t.window {
			break
		}
		// 当前节点虽已过 window 但仍有 suppressed 未上报且未到 staleTTL，跳过它继续向前检查（最多 budget 步）。
		cur = prev
	}
}

func (t *loginAuditThrottler) pushFrontLocked(e *loginAuditThrottleEntry) {
	e.prev = nil
	e.next = t.head
	if t.head != nil {
		t.head.prev = e
	} else {
		t.tail = e
	}
	t.head = e
}

func (t *loginAuditThrottler) moveToFrontLocked(e *loginAuditThrottleEntry) {
	if t.head == e {
		return
	}
	if e.prev != nil {
		e.prev.next = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		t.tail = e.prev
	}
	t.pushFrontLocked(e)
}

func (t *loginAuditThrottler) removeEntryLocked(e *loginAuditThrottleEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		t.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		t.tail = e.prev
	}
	e.prev = nil
	e.next = nil
	delete(t.entries, e.key)
}

func truncateAuditRunes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	n := 0
	for i := range s {
		if n == max {
			return s[:i]
		}
		n++
	}
	return s
}

func (s *Server) auditLogin429(ctx context.Context, actorPrefix, username, action, reason, ua, ip string) {
	now := time.Unix(store.Now(), 0)
	key := action + "|" + ip + "|" + reason
	emit, suppressed := s.loginAudit.Allow(key, now)
	if !emit {
		return
	}
	detail := map[string]any{"reason": reason}
	if suppressed > 0 {
		detail["suppressed"] = suppressed
	}
	s.auditLoginFailure(ctx, actorPrefix, username, action, ua, ip, detail)
}

func (s *Server) auditLoginFailure(ctx context.Context, actorPrefix, username, action, ua, ip string, detail map[string]any) {
	safeUser := truncateAuditRunes(username, loginAuditMaxActorRunes)
	detail["user_agent"] = truncateAuditRunes(ua, loginAuditMaxUARunes)
	s.audit(ctx, actorPrefix+safeUser, action, safeUser, detail, ip)
}
