// Package stats 按 (UserID, InboundTag) 累计代理上下行字节数，并按 1 秒采样周期记录区间峰值速率。
package stats

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

type Key struct {
	UserID     int64
	InboundTag string
}

type Item struct {
	UserID      int64
	InboundTag  string
	Up          uint64
	Down        uint64
	PeakUpBps   uint64
	PeakDownBps uint64
}

type counter struct {
	up        atomic.Uint64
	down      atomic.Uint64
	secUp     atomic.Uint64
	secDown   atomic.Uint64
	peakUp    atomic.Uint64
	peakDown  atomic.Uint64
	idleTicks atomic.Uint32
	deleted   atomic.Bool
}

// Stats 提供无锁热路径的流量计数、1 秒峰值速率采样与原子快照。
type Stats struct {
	counters sync.Map // Key -> *counter
	wakeCh   chan struct{}
	active   atomic.Bool
}

func New() *Stats {
	return &Stats{
		wakeCh: make(chan struct{}, 1),
	}
}

// Counter 是单个 (UserID, InboundTag) 的预解析计数句柄，供连接热路径避免每次做 sync.Map 查找。
type Counter struct {
	stats *Stats
	key   Key
	c     atomic.Pointer[counter]
}

// GetCounter 返回 (userID, inboundTag) 对应的计数句柄，连接建立时获取一次即可复用。
func (s *Stats) GetCounter(userID int64, inboundTag string) *Counter {
	if s == nil {
		return nil
	}
	key := Key{UserID: userID, InboundTag: inboundTag}
	h := &Counter{
		stats: s,
		key:   key,
	}
	h.c.Store(s.getOrCreate(key))
	return h
}

func (h *Counter) AddUp(n uint64) {
	if h == nil || n == 0 {
		return
	}
	c := h.c.Load()
	if c != nil && !c.deleted.Load() {
		c.up.Add(n)
		c.secUp.Add(n)
		if !c.deleted.Load() {
			h.stats.notifyActive()
			return
		}
		// CORE-09：条目并发被闲置回收，迁移残余计数并刷新句柄指针恢复零查表热路径。
		c.secUp.Swap(0)
		rem := c.up.Swap(0)
		fresh := h.stats.getOrCreate(h.key)
		h.c.Store(fresh)
		if rem > 0 {
			h.stats.AddUp(h.key.UserID, h.key.InboundTag, rem)
		}
		return
	}
	fresh := h.stats.getOrCreate(h.key)
	h.c.Store(fresh)
	h.stats.AddUp(h.key.UserID, h.key.InboundTag, n)
}

func (h *Counter) AddDown(n uint64) {
	if h == nil || n == 0 {
		return
	}
	c := h.c.Load()
	if c != nil && !c.deleted.Load() {
		c.down.Add(n)
		c.secDown.Add(n)
		if !c.deleted.Load() {
			h.stats.notifyActive()
			return
		}
		// CORE-09：条目并发被闲置回收，迁移残余计数并刷新句柄指针恢复零查表热路径。
		c.secDown.Swap(0)
		rem := c.down.Swap(0)
		fresh := h.stats.getOrCreate(h.key)
		h.c.Store(fresh)
		if rem > 0 {
			h.stats.AddDown(h.key.UserID, h.key.InboundTag, rem)
		}
		return
	}
	fresh := h.stats.getOrCreate(h.key)
	h.c.Store(fresh)
	h.stats.AddDown(h.key.UserID, h.key.InboundTag, n)
}

func (s *Stats) notifyActive() {
	if s.active.Load() {
		return
	}
	if s.active.CompareAndSwap(false, true) && s.wakeCh != nil {
		select {
		case s.wakeCh <- struct{}{}:
		default:
		}
	}
}

func (s *Stats) getOrCreate(key Key) *counter {
	for {
		if v, ok := s.counters.Load(key); ok {
			c := v.(*counter)
			if !c.deleted.Load() {
				return c
			}
			s.counters.CompareAndDelete(key, c)
		}
		c := &counter{}
		actual, loaded := s.counters.LoadOrStore(key, c)
		if !loaded {
			return c
		}
		ac := actual.(*counter)
		if !ac.deleted.Load() {
			return ac
		}
		s.counters.CompareAndDelete(key, ac)
	}
}

func (s *Stats) AddUp(userID int64, inboundTag string, n uint64) {
	if n == 0 {
		return
	}
	key := Key{UserID: userID, InboundTag: inboundTag}
	for {
		c := s.getOrCreate(key)
		c.up.Add(n)
		c.secUp.Add(n)
		if !c.deleted.Load() {
			s.notifyActive()
			return
		}
		// 临界窗口内 c 刚被 Snapshot 回收：若 Snapshot 已将其 Swap 走则 rem==0 直接返回；
		// 否则由本协程原子取回残留增量并重试写入新计数器，保证零丢流量、零重复计数。
		if rem := c.up.Swap(0); rem > 0 {
			n = rem
			continue
		}
		return
	}
}

func (s *Stats) AddDown(userID int64, inboundTag string, n uint64) {
	if n == 0 {
		return
	}
	key := Key{UserID: userID, InboundTag: inboundTag}
	for {
		c := s.getOrCreate(key)
		c.down.Add(n)
		c.secDown.Add(n)
		if !c.deleted.Load() {
			s.notifyActive()
			return
		}
		if rem := c.down.Swap(0); rem > 0 {
			n = rem
			continue
		}
		return
	}
}

// StartPeakSampler 启动事件驱动的 1 秒峰值采样协程：
// 无流量时完全休眠（零空载唤醒），有流量写入后自动按 1 秒采样，连续 2 秒无新流量则停止 ticker 回到休眠。
func (s *Stats) StartPeakSampler(ctx context.Context) {
	if s.wakeCh == nil {
		s.wakeCh = make(chan struct{}, 1)
	}
	go func() {
		for {
			// 空载休眠：等待首次流量写入或退出
			if !s.active.Load() {
				select {
				case <-ctx.Done():
					return
				case <-s.wakeCh:
				}
			}

			ticker := time.NewTicker(time.Second)
			idleRounds := 0
			for {
				select {
				case <-ctx.Done():
					ticker.Stop()
					return
				case <-ticker.C:
					if s.sampleOnceHasTraffic() {
						idleRounds = 0
					} else {
						idleRounds++
						if idleRounds >= 2 {
							ticker.Stop()
							s.active.Store(false)
							// 再次检查临界窗口内是否有新写入
							if s.hasPendingSecTraffic() {
								s.active.Store(true)
								ticker = time.NewTicker(time.Second)
								idleRounds = 0
								continue
							}
							goto sleep
						}
					}
				}
			}
		sleep:
		}
	}()
}

// SampleOnce 执行一次 1 秒窗口采样：原子取出各条目过去 1 秒的上下行字节数并更新区间峰值。
func (s *Stats) SampleOnce() {
	_ = s.sampleOnceHasTraffic()
}

func (s *Stats) sampleOnceHasTraffic() bool {
	hasTraffic := false
	s.counters.Range(func(_, v any) bool {
		c := v.(*counter)
		if du := c.secUp.Swap(0); du > 0 {
			hasTraffic = true
			atomicMax(&c.peakUp, du)
		}
		if dd := c.secDown.Swap(0); dd > 0 {
			hasTraffic = true
			atomicMax(&c.peakDown, dd)
		}
		return true
	})
	return hasTraffic
}

func (s *Stats) hasPendingSecTraffic() bool {
	pending := false
	s.counters.Range(func(_, v any) bool {
		c := v.(*counter)
		if c.secUp.Load() > 0 || c.secDown.Load() > 0 {
			pending = true
			return false
		}
		return true
	})
	return pending
}

// Snapshot 返回自上次快照以来的增量与区间 1 秒峰值速率，并原子清零计数器。
func (s *Stats) Snapshot() []Item {
	var out []Item
	s.counters.Range(func(k, v any) bool {
		key := k.(Key)
		c := v.(*counter)
		up := c.up.Swap(0)
		down := c.down.Swap(0)
		peakUp := c.peakUp.Swap(0)
		peakDown := c.peakDown.Swap(0)
		if up == 0 && down == 0 {
			if c.secUp.Load() == 0 && c.secDown.Load() == 0 {
				if c.idleTicks.Add(1) >= 2 {
					c.deleted.Store(true)
					s.counters.CompareAndDelete(key, c)
					// 回收临界窗口内若仍有并发写入，重新补记到新计数器，避免丢流量。
					if remUp := c.up.Swap(0); remUp > 0 {
						s.AddUp(key.UserID, key.InboundTag, remUp)
					}
					if remDown := c.down.Swap(0); remDown > 0 {
						s.AddDown(key.UserID, key.InboundTag, remDown)
					}
				}
			}
			return true
		}
		c.idleTicks.Store(0)
		if up > 0 {
			if cur := c.secUp.Load(); cur > peakUp {
				peakUp = cur
			}
		} else {
			peakUp = 0
		}
		if down > 0 {
			if cur := c.secDown.Load(); cur > peakDown {
				peakDown = cur
			}
		} else {
			peakDown = 0
		}
		out = append(out, Item{
			UserID:      key.UserID,
			InboundTag:  key.InboundTag,
			Up:          up,
			Down:        down,
			PeakUpBps:   peakUp,
			PeakDownBps: peakDown,
		})
		return true
	})
	return out
}

func atomicMax(dst *atomic.Uint64, val uint64) {
	for {
		old := dst.Load()
		if val <= old {
			return
		}
		if dst.CompareAndSwap(old, val) {
			return
		}
	}
}
