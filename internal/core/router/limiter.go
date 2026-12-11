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

// SetRate 热更新令牌桶速率；若调高或取消限速，会立即唤醒正在等待的协程。
func (b *Bucket) SetRate(rateBps uint64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	old := b.rate.Swap(rateBps)
	if old != rateBps && b.notify != nil {
		close(b.notify)
		b.notify = nil
	}
	b.mu.Unlock()
}

// WaitN 消耗 n 字节配额；若当前令牌不足则按速率平滑等待，支持 ctx 取消和热更新唤醒。
func (b *Bucket) WaitN(ctx context.Context, n int) error {
	if b == nil || n <= 0 || b.rate.Load() == 0 {
		return nil
	}

	b.mu.Lock()
	rate := b.rate.Load()
	if rate == 0 {
		b.mu.Unlock()
		return nil
	}

	now := time.Now()
	burst := bucketBurst(rate)
	if b.last.IsZero() {
		b.tokens = burst
		b.last = now
		b.lastRate = rate
	} else {
		prevRate := b.lastRate
		if prevRate == 0 {
			prevRate = rate
		}
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * float64(prevRate)
			if b.tokens > burst {
				b.tokens = burst
			}
		} else if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
		b.lastRate = rate
	}

	b.tokens -= float64(n)
	if b.tokens >= 0 {
		b.mu.Unlock()
		return nil
	}

	waitSec := (-b.tokens) / float64(rate)
	waitDur := time.Duration(waitSec * float64(time.Second))
	if waitDur <= 0 {
		b.mu.Unlock()
		return nil
	}

	if b.notify == nil {
		b.notify = make(chan struct{})
	}
	notifyCh := b.notify
	b.mu.Unlock()

	timer := acquireWaitTimer(waitDur)
	defer releaseWaitTimer(timer)

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	case <-notifyCh:
		// 速率发生热更新，立即返回让后续数据按新速率计算
		return nil
	}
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
		key := LimitKey{UserID: u.ID, InboundTag: inboundTag}
		if u.RateUpBps == 0 && u.RateDownBps == 0 && u.MaxConns == 0 {
			// 未限速用户不创建 limitEntry，若之前有限速条目则原地清零并移除（零内存、零热路径开销）
			if v, ok := t.entries.Load(key); ok {
				e := v.(*limitEntry)
				e.up.SetRate(0)
				e.down.SetRate(0)
				e.maxConns.Store(0)
				t.entries.Delete(key)
			}
			continue
		}
		active[u.ID] = struct{}{}
		e := t.getOrCreate(key)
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
