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
	up       atomic.Uint64
	down     atomic.Uint64
	secUp    atomic.Uint64
	secDown  atomic.Uint64
	peakUp   atomic.Uint64
	peakDown atomic.Uint64
}

// Stats 提供无锁热路径的流量计数、1 秒峰值速率采样与原子快照。
type Stats struct {
	counters sync.Map // Key -> *counter
}

func New() *Stats {
	return &Stats{}
}

func (s *Stats) getOrCreate(key Key) *counter {
	if v, ok := s.counters.Load(key); ok {
		return v.(*counter)
	}
	c := &counter{}
	actual, _ := s.counters.LoadOrStore(key, c)
	return actual.(*counter)
}

func (s *Stats) AddUp(userID int64, inboundTag string, n uint64) {
	if n == 0 {
		return
	}
	c := s.getOrCreate(Key{UserID: userID, InboundTag: inboundTag})
	c.up.Add(n)
	c.secUp.Add(n)
}

func (s *Stats) AddDown(userID int64, inboundTag string, n uint64) {
	if n == 0 {
		return
	}
	c := s.getOrCreate(Key{UserID: userID, InboundTag: inboundTag})
	c.down.Add(n)
	c.secDown.Add(n)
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
			return true
		}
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
