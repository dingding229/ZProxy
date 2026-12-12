package client

import (
	"context"
	"log/slog"
	"sync"

	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
)

const defaultPolicyEventQueueLimit = 4096

// policySnapshotKind 表示具备全量覆盖语义的策略类别：
// 同类别在 worker 繁忙期间按 latest-wins 合并，仅保留最新一份待执行。
type policySnapshotKind int

const (
	policySnapshotAccessRules policySnapshotKind = iota
	policySnapshotOnlineIPPolicy
	policySnapshotIPBlock
	policySnapshotIPList
	policySnapshotPortGuard
	policySnapshotCount
)

// hasMonotonicRev 返回该策略类别的主控侧 Revision 是否在单会话内严格单调不降：
//   - OnlineIPPolicy / IPBlock / IPList：主控侧由单调计数器或毫秒单调持久化水位生成，按代次比较可阻止旧快照覆盖新快照。
//   - AccessRules：主控 store/access_rules.go 使用规则集 MAX(updated_at)，删除最新规则、删光规则（rev=0）、
//     套餐用户变化或仅改 access_control_mode 都会令 rev 下降或不变，不得按代次丢弃，保持 latest-wins。
//   - PortGuard：主控 port_guard_manager.go 在同会话收到 PortGuardStateOff 时会重发 ConfirmedRevision，
//     当存在未确认的新变更（Revision > ConfirmedRevision）时合法回退到更小版本号，不得按代次丢弃，保持 latest-wins。
func (k policySnapshotKind) hasMonotonicRev() bool {
	switch k {
	case policySnapshotOnlineIPPolicy, policySnapshotIPBlock, policySnapshotIPList:
		return true
	default:
		return false
	}
}

type policySnapshotSlot struct {
	rev int64
	fn  func()
}

// policyQueue 是会话级策略任务调度器（FA-A-M05 / R5-14）：
//   - 全量快照类按类别合并，永不阻塞 WS 读循环；对具备单调代次保证的类别（hasMonotonicRev）额外校验单调代次，
//     旧代次不得覆盖已入队或已执行的更高代次快照；非单调类别保持按入队顺序 latest-wins；
//   - 增量/事件类（如 KickUserIP）按 FIFO 顺序入队不丢；超过硬上限时不再继续积压，
//     记录 Error 日志并触发 onOverflow（断开当前会话让主控重连全量重同步）。
type policyQueue struct {
	log        *slog.Logger
	maxEvents  int
	onOverflow func()

	mu            sync.Mutex
	snapshots     [policySnapshotCount]policySnapshotSlot
	maxSnapRev    [policySnapshotCount]int64
	snapshotOrder []policySnapshotKind
	events        []func()
	eventHead     int
	preferEvent   bool
	overflowed    bool

	wakeCh chan struct{}
}

func newPolicyQueue(log *slog.Logger, maxEvents int, onOverflow func()) *policyQueue {
	if maxEvents <= 0 {
		maxEvents = defaultPolicyEventQueueLimit
	}
	return &policyQueue{
		log:        log,
		maxEvents:  maxEvents,
		onOverflow: onOverflow,
		wakeCh:     make(chan struct{}, 1),
	}
}

func (q *policyQueue) notify() {
	select {
	case q.wakeCh <- struct{}{}:
	default:
	}
}

// EnqueueSnapshot 入队无版本号全量快照类策略任务（兼容旧主控/测试，rev=0）。
func (q *policyQueue) EnqueueSnapshot(kind policySnapshotKind, fn func()) {
	q.EnqueueSnapshotWithRev(kind, 0, fn)
}

// EnqueueSnapshotWithRev 按策略类别入队全量快照任务（R5-14）：
// 对具备单调代次保证的类别（kind.hasMonotonicRev()），若已见过更高正代次
// （rev < maxSnapRev[kind]，或已存在正代次时收到 rev<=0），拒绝覆盖并返回 false；
// 非单调类别不做代次比较，始终按入队顺序 latest-wins 覆盖。永不阻塞。
func (q *policyQueue) EnqueueSnapshotWithRev(kind policySnapshotKind, rev int64, fn func()) bool {
	if q == nil || fn == nil || kind < 0 || kind >= policySnapshotCount {
		return false
	}
	q.mu.Lock()
	if kind.hasMonotonicRev() {
		maxRev := q.maxSnapRev[kind]
		if maxRev > 0 && (rev <= 0 || rev < maxRev) {
			q.mu.Unlock()
			if q.log != nil {
				q.log.Debug("policy queue ignoring stale snapshot",
					"kind", kind, "rev", rev, "max_rev", maxRev)
			}
			return false
		}
		if rev > maxRev {
			q.maxSnapRev[kind] = rev
		}
	}
	if q.snapshots[kind].fn == nil {
		q.snapshotOrder = append(q.snapshotOrder, kind)
	}
	q.snapshots[kind] = policySnapshotSlot{rev: rev, fn: fn}
	q.mu.Unlock()
	q.notify()
	return true
}

// EnqueueEvent 入队增量/事件类策略任务：FIFO 有序不丢；若达到硬上限则记录 Error 并触发重同步回调。
func (q *policyQueue) EnqueueEvent(fn func()) bool {
	if q == nil || fn == nil {
		return true
	}
	q.mu.Lock()
	queued := len(q.events) - q.eventHead
	if queued >= q.maxEvents {
		first := !q.overflowed
		q.overflowed = true
		cb := q.onOverflow
		q.mu.Unlock()
		if first {
			if q.log != nil {
				q.log.Error("policy event queue overflow, triggering session resync",
					"limit", q.maxEvents, "queued", queued)
			}
			if cb != nil {
				cb()
			}
		}
		return false
	}
	q.events = append(q.events, fn)
	q.mu.Unlock()
	q.notify()
	return true
}

func (q *policyQueue) popNext() (func(), bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	hasSnap := len(q.snapshotOrder) > 0
	hasEvent := q.eventHead < len(q.events)
	if !hasSnap && !hasEvent {
		return nil, false
	}

	// 快照与事件同时存在时交替消费，避免高频快照饿死事件队列或反之。
	takeEvent := hasEvent && (!hasSnap || q.preferEvent)
	q.preferEvent = !takeEvent

	if takeEvent {
		fn := q.events[q.eventHead]
		q.events[q.eventHead] = nil
		q.eventHead++
		if q.eventHead == len(q.events) {
			q.events = q.events[:0]
			q.eventHead = 0
		} else if q.eventHead >= 256 && q.eventHead*2 >= len(q.events) {
			n := copy(q.events, q.events[q.eventHead:])
			clear(q.events[n:])
			q.events = q.events[:n]
			q.eventHead = 0
		}
		return fn, true
	}

	kind := q.snapshotOrder[0]
	copy(q.snapshotOrder, q.snapshotOrder[1:])
	q.snapshotOrder = q.snapshotOrder[:len(q.snapshotOrder)-1]
	slot := q.snapshots[kind]
	q.snapshots[kind] = policySnapshotSlot{}
	return slot.fn, true
}

func (q *policyQueue) run(sessCtx context.Context) {
	for {
		select {
		case <-sessCtx.Done():
			return
		case <-q.wakeCh:
		}
		for {
			if sessCtx.Err() != nil {
				return
			}
			fn, ok := q.popNext()
			if !ok {
				break
			}
			safego.Run(q.log, "agent.policy_worker", func() {
				done := watchdog.Begin("agent_policy_apply")
				defer done(nil)
				fn()
			})
		}
	}
}
