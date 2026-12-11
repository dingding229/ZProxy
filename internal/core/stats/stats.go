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
}

func New() *Stats {
	return &Stats{}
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
			return
		}
		if rem := c.down.Swap(0); rem > 0 {
			n = rem
			continue
		}
		return
	}
}

// StartPeakSampler 启动后台 1 秒采样协程，周期性把各 (UserID, InboundTag) 的 1 秒字节增量
// 更新到区间峰值（PeakUpBps / PeakDownBps），热路径零锁竞争。ctx 取消时退出。
func (s *Stats) StartPeakSampler(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.SampleOnce()
			}
		}
	}()
}

// SampleOnce 执行一次 1 秒窗口采样：原子取出各条目过去 1 秒的上下行字节数并更新区间峰值。
func (s *Stats) SampleOnce() {
	s.counters.Range(func(_, v any) bool {
		c := v.(*counter)
		if du := c.secUp.Swap(0); du > 0 {
			atomicMax(&c.peakUp, du)
		}
		if dd := c.secDown.Swap(0); dd > 0 {
			atomicMax(&c.peakDown, dd)
		}
		return true
	})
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
