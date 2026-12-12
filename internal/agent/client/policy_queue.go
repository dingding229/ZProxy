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

// policyQueue 是会话级策略任务调度器（FA-A-M05）：
//   - 全量快照类按类别合并（latest-wins），永不阻塞 WS 读循环、永不丢失每类最新状态；
//   - 增量/事件类（如 KickUserIP）按 FIFO 顺序入队不丢；超过硬上限时不再继续积压，
//     记录 Error 日志并触发 onOverflow（断开当前会话让主控重连全量重同步），保证最终一致。
type policyQueue struct {
	log        *slog.Logger
	maxEvents  int
	onOverflow func()

	mu            sync.Mutex
	snapshots     [policySnapshotCount]func()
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

// EnqueueSnapshot 入队全量快照类策略任务：同类已有待执行任务时直接替换为最新一份，永不阻塞。
func (q *policyQueue) EnqueueSnapshot(kind policySnapshotKind, fn func()) {
	if q == nil || fn == nil || kind < 0 || kind >= policySnapshotCount {
		return
	}
	q.mu.Lock()
	if q.snapshots[kind] == nil {
		q.snapshotOrder = append(q.snapshotOrder, kind)
	}
	q.snapshots[kind] = fn
	q.mu.Unlock()
	q.notify()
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
	fn := q.snapshots[kind]
	q.snapshots[kind] = nil
	return fn, true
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
