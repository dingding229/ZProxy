// Package stats 按 (UserID, InboundTag) 累计代理上下行字节数。
package stats

import (
	"sync"
	"sync/atomic"
)

type Key struct {
	UserID     int64
	InboundTag string
}

type Item struct {
	UserID     int64
	InboundTag string
	Up         uint64
	Down       uint64
}

type counter struct {
	up   atomic.Uint64
	down atomic.Uint64
}

// Stats 提供无锁热路径的流量计数与原子快照。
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
	s.getOrCreate(Key{UserID: userID, InboundTag: inboundTag}).up.Add(n)
}

func (s *Stats) AddDown(userID int64, inboundTag string, n uint64) {
	if n == 0 {
		return
	}
	s.getOrCreate(Key{UserID: userID, InboundTag: inboundTag}).down.Add(n)
}

// Snapshot 返回自上次快照以来的增量并原子清零计数器。
func (s *Stats) Snapshot() []Item {
	var out []Item
	s.counters.Range(func(k, v any) bool {
		key := k.(Key)
		c := v.(*counter)
		up := c.up.Swap(0)
		down := c.down.Swap(0)
		if up > 0 || down > 0 {
			out = append(out, Item{
				UserID:     key.UserID,
				InboundTag: key.InboundTag,
				Up:         up,
				Down:       down,
			})
		}
		return true
	})
	return out
}
