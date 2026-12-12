package router

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/core"
)

const (
	// 令牌桶默认突发窗口为速率的 1/4（250ms），上限 4 MiB，
	// 兼顾短突发平滑性与 10s 级限速精度（1 MB/s 传 10 MB 约 9.75s）。
	bucketBurstFraction = 0.25
	bucketMaxBurst      = 4 * 1024 * 1024
)

var waitTimerPool = sync.Pool{
	New: func() any {
		t := time.NewTimer(time.Hour)
		t.Stop()
		return t
	},
}

func acquireWaitTimer(d time.Duration) *time.Timer {
	t := waitTimerPool.Get().(*time.Timer)
	t.Reset(d)
	return t
}

func releaseWaitTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	waitTimerPool.Put(t)
}

// LimitKey 标识一个 (用户, 入站) 限速与并发配额作用域。
type LimitKey struct {
	UserID     int64
	InboundTag string
}

// Bucket 是并发安全的令牌桶，支持热更新速率（含 0 ↔ 非 0 切换）而不中断已有连接。
// 速率为 0 时 WaitN 仅做一次原子读即返回，几乎零开销。
type Bucket struct {
	rate atomic.Uint64 // byte/s；0 表示不限速

	mu       sync.Mutex
	tokens   float64
	last     time.Time
	lastRate uint64
	notify   chan struct{}
}

// NewBucket 构造初始速率为 rateBps（byte/s，0 表示不限）的令牌桶。
func NewBucket(rateBps uint64) *Bucket {
	b := &Bucket{}
	b.rate.Store(rateBps)
	return b
}

// Rate 返回当前速率（byte/s，0 表示不限）。
func (b *Bucket) Rate() uint64 {
	if b == nil {
		return 0
	}
	return b.rate.Load()
}

func (b *Bucket) wakeLocked() {
	if b.notify != nil {
		close(b.notify)
		b.notify = nil
	}
}

func (b *Bucket) refillLocked(now time.Time, rate uint64) float64 {
	burst := bucketBurst(rate)
	if b.last.IsZero() {
		b.tokens = burst
		b.last = now
		b.lastRate = rate
		return burst
	}
	prevRate := b.lastRate
	if prevRate == 0 {
		prevRate = rate
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * float64(prevRate)
	}
	if b.tokens > burst {
		b.tokens = burst
	}
	b.last = now
	b.lastRate = rate
	return burst
}

// SetRate 热更新令牌桶速率；若调高或取消限速，会立即唤醒正在等待的协程重新核算等待时间（M29）。
func (b *Bucket) SetRate(rateBps uint64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	old := b.rate.Swap(rateBps)
	// 先按旧速率结清截止到当前时刻的令牌，避免新速率倒推历史时间段。
	if old != rateBps && !b.last.IsZero() && old > 0 {
		now := time.Now()
		if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
			b.tokens += elapsed * float64(old)
		}
		if rateBps > 0 {
			if burst := bucketBurst(rateBps); b.tokens > burst {
				b.tokens = burst
			}
		}
		b.last = now
		b.lastRate = rateBps
	}
	// L07 / M29：仅在提速或取消限速时唤醒等待者重新核算配额，降速时避免无意义惊群唤醒。
	if old != rateBps && (rateBps == 0 || rateBps > old) {
		b.wakeLocked()
	}
	b.mu.Unlock()
}

// WaitN 消耗 n 字节配额；按 burst 分片预约与消费，保证：
//   - 大请求（n > burst）在同伴取消或提速唤醒时不会因钳位到 burst 而丢失已等配额（防永久饥饿，C-01）；
//   - 取消时仅退还当前未消费的分片预约并唤醒同伴（M29）；
//   - 速率热更新只触发重算，绝不直接批准全部等待者（M29）。
func (b *Bucket) WaitN(ctx context.Context, n int) error {
	if b == nil || n <= 0 || b.rate.Load() == 0 {
		return nil
	}

	remaining := float64(n)
	var reserved float64

	for remaining > 0 {
		b.mu.Lock()
		rate := b.rate.Load()
		now := time.Now()
		if rate == 0 {
			if reserved > 0 {
				b.tokens = 0
				b.last = now
				b.lastRate = 0
			}
			b.mu.Unlock()
			return nil
		}

		burst := b.refillLocked(now, rate)
		if reserved > 0 {
			// 退还上一轮未消费的分片预约（reserved <= 旧 burst），再按最新速率重新分片核算。
			b.tokens += reserved
			if b.tokens > burst {
				b.tokens = burst
			}
			reserved = 0
		}

		chunk := remaining
		if chunk > burst {
			chunk = burst
		}
		b.tokens -= chunk
		if b.tokens >= 0 {
			remaining -= chunk
			b.mu.Unlock()
			continue
		}

		reserved = chunk
		waitSec := (-b.tokens) / float64(rate)
		waitDur := time.Duration(waitSec * float64(time.Second))
		if waitDur <= 0 {
			remaining -= chunk
			reserved = 0
			b.mu.Unlock()
			continue
		}

		if b.notify == nil {
			b.notify = make(chan struct{})
		}
		notifyCh := b.notify
		b.mu.Unlock()

		timer := acquireWaitTimer(waitDur)
		select {
		case <-ctx.Done():
			releaseWaitTimer(timer)
			// 取消时仅退还当前未消费的 chunk 预约并唤醒同伴重新核算。
			b.mu.Lock()
			if curRate := b.rate.Load(); curRate > 0 {
				curBurst := b.refillLocked(time.Now(), curRate)
				b.tokens += reserved
				if b.tokens > curBurst {
					b.tokens = curBurst
				}
				b.wakeLocked()
			}
			b.mu.Unlock()
			return ctx.Err()
		case <-timer.C:
			releaseWaitTimer(timer)
			remaining -= reserved
			reserved = 0
		case <-notifyCh:
			releaseWaitTimer(timer)
			// 速率变化或同伴取消退还了配额：回到循环顶部退还 reserved 并按最新速率重算。
			continue
		}
	}
	return nil
}

func bucketBurst(rate uint64) float64 {
	burst := float64(rate) * bucketBurstFraction
	if burst > bucketMaxBurst {
		burst = bucketMaxBurst
	}
	if burst < 1 {
		burst = 1
	}
	return burst
}

// limitEntry 保存单个 (userID, inboundTag) 的上下行令牌桶与并发上限。
type limitEntry struct {
	up       Bucket
	down     Bucket
	maxConns atomic.Int64
}

// LimitTable 维护所有 (userID, inboundTag) 的限速与并发配额，支持并发读和原地热更新。
type LimitTable struct {
	entries sync.Map // LimitKey -> *limitEntry
}

func newLimitTable() *LimitTable {
	return &LimitTable{}
}

func (t *LimitTable) getOrCreate(key LimitKey) *limitEntry {
	if v, ok := t.entries.Load(key); ok {
		return v.(*limitEntry)
	}
	e := &limitEntry{}
	actual, _ := t.entries.LoadOrStore(key, e)
	return actual.(*limitEntry)
}

// ApplyInbound 原地更新指定入站下所有用户的限速与并发上限，不替换已有桶实例以保证热更新不中断连接；
// 不在 users 中的旧用户条目会被清零并移除。
func (t *LimitTable) ApplyInbound(inboundTag string, users []core.User) {
	if t == nil || inboundTag == "" {
		return
	}
	active := make(map[int64]struct{}, len(users))
	for _, u := range users {
		if u.ID <= 0 {
			continue
		}
		active[u.ID] = struct{}{}
		e := t.getOrCreate(LimitKey{UserID: u.ID, InboundTag: inboundTag})
		e.up.SetRate(u.RateUpBps)
		e.down.SetRate(u.RateDownBps)
		e.maxConns.Store(int64(u.MaxConns))
	}

	t.entries.Range(func(k, v any) bool {
		key := k.(LimitKey)
		if key.InboundTag != inboundTag {
			return true
		}
		if _, ok := active[key.UserID]; !ok {
			e := v.(*limitEntry)
			e.up.SetRate(0)
			e.down.SetRate(0)
			e.maxConns.Store(0)
			t.entries.Delete(key)
		}
		return true
	})
}

// RemoveInbound 清理已删除入站的所有限速条目。
func (t *LimitTable) RemoveInbound(inboundTag string) {
	if t == nil || inboundTag == "" {
		return
	}
	t.entries.Range(func(k, v any) bool {
		key := k.(LimitKey)
		if key.InboundTag == inboundTag {
			e := v.(*limitEntry)
			e.up.SetRate(0)
			e.down.SetRate(0)
			e.maxConns.Store(0)
			t.entries.Delete(key)
		}
		return true
	})
}
