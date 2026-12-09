// Package tracker 维护活跃代理连接的登记表，支持查询、强断与在线用户汇总。
package tracker

import (
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/core"
)

type Info struct {
	ID          string
	UserID      int64
	InboundTag  string
	Network     string
	Source      string
	Destination string
	DestIP      string
	Start       int64
	Up          uint64
	Down        uint64
}

type OnlineUser struct {
	UserID int64
	Conns  int
	IPs    []string
}

type Entry struct {
	ID          string
	UserID      int64
	InboundTag  string
	Network     string
	Source      string
	SourceIP    string
	Destination string
	DestIP      string
	Start       int64

	up        atomic.Uint64
	down      atomic.Uint64
	closeFn   func() error
	closeOnce sync.Once
}

func (e *Entry) AddUp(n uint64)   { e.up.Add(n) }
func (e *Entry) AddDown(n uint64) { e.down.Add(n) }

func (e *Entry) Close() {
	e.closeOnce.Do(func() {
		if e.closeFn != nil {
			_ = e.closeFn()
		}
	})
}

type Tracker struct {
	seq     atomic.Uint64
	mu      sync.RWMutex
	conns   map[string]*Entry
	onClose func(Info)
}

func New() *Tracker {
	return &Tracker{
		conns: make(map[string]*Entry),
	}
}

// SetOnClose 注册连接关闭时的回调（用于连接级访问日志）。
func (t *Tracker) SetOnClose(fn func(Info)) {
	t.mu.Lock()
	t.onClose = fn
	t.mu.Unlock()
}

func (t *Tracker) Register(meta core.Metadata, closeFn func() error) *Entry {
	id := fmt.Sprintf("c-%d", t.seq.Add(1))
	var srcIP string
	var srcStr string
	if meta.Source.IsValid() {
		srcIP = meta.Source.Addr().Unmap().String()
		srcStr = meta.Source.String()
	}
	e := &Entry{
		ID:          id,
		UserID:      meta.UserID,
		InboundTag:  meta.Inbound,
		Network:     meta.Network,
		Source:      srcStr,
		SourceIP:    srcIP,
		Destination: meta.Destination.String(),
		Start:       time.Now().Unix(),
		closeFn:     closeFn,
	}
	t.mu.Lock()
	t.conns[id] = e
	t.mu.Unlock()
	return e
}

func (t *Tracker) Unregister(id string) {
	t.mu.Lock()
	e := t.conns[id]
	delete(t.conns, id)
	fn := t.onClose
	t.mu.Unlock()

	if e != nil && fn != nil {
		fn(Info{
			ID:          e.ID,
			UserID:      e.UserID,
			InboundTag:  e.InboundTag,
			Network:     e.Network,
			Source:      e.Source,
			Destination: e.Destination,
			DestIP:      e.DestIP,
			Start:       e.Start,
			Up:          e.up.Load(),
			Down:        e.down.Load(),
		})
	}
}

// List 列出活跃连接；userID 为 0 时返回全部。
func (t *Tracker) List(userID int64) []Info {
	t.mu.RLock()
	out := make([]Info, 0, len(t.conns))
	for _, e := range t.conns {
		if userID != 0 && e.UserID != userID {
			continue
		}
		out = append(out, Info{
			ID:          e.ID,
			UserID:      e.UserID,
			InboundTag:  e.InboundTag,
			Network:     e.Network,
			Source:      e.Source,
			Destination: e.Destination,
			DestIP:      e.DestIP,
			Start:       e.Start,
			Up:          e.up.Load(),
			Down:        e.down.Load(),
		})
	}
	t.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (t *Tracker) Kill(ids ...string) int {
	var targets []*Entry
	t.mu.RLock()
	for _, id := range ids {
		if e, ok := t.conns[id]; ok {
			targets = append(targets, e)
		}
	}
	t.mu.RUnlock()
	for _, e := range targets {
		e.Close()
	}
	return len(targets)
}

func (t *Tracker) KillUser(userID int64) int {
	var targets []*Entry
	t.mu.RLock()
	for _, e := range t.conns {
		if e.UserID == userID {
			targets = append(targets, e)
		}
	}
	t.mu.RUnlock()
	for _, e := range targets {
		e.Close()
	}
	return len(targets)
}

// KillUsersNotIn 断开指定入站上不在 allowedIDs 中的所有现存连接。
func (t *Tracker) KillUsersNotIn(inboundTag string, allowedIDs map[int64]bool) int {
	var targets []*Entry
	t.mu.RLock()
	for _, e := range t.conns {
		if e.InboundTag == inboundTag && !allowedIDs[e.UserID] {
			targets = append(targets, e)
		}
	}
	t.mu.RUnlock()
	for _, e := range targets {
		e.Close()
	}
	return len(targets)
}

func (t *Tracker) Count() int {
	t.mu.RLock()
	n := len(t.conns)
	t.mu.RUnlock()
	return n
}

// Online 汇总每个活跃用户的连接数与去重后的来源 IP 列表。
func (t *Tracker) Online() []OnlineUser {
	type agg struct {
		conns int
		ips   map[string]struct{}
	}
	byUser := make(map[int64]*agg)
	t.mu.RLock()
	for _, e := range t.conns {
		if e.UserID <= 0 {
			continue
		}
		a := byUser[e.UserID]
		if a == nil {
			a = &agg{ips: make(map[string]struct{})}
			byUser[e.UserID] = a
		}
		a.conns++
		if e.SourceIP != "" {
			a.ips[e.SourceIP] = struct{}{}
		}
	}
	t.mu.RUnlock()

	out := make([]OnlineUser, 0, len(byUser))
	for uid, a := range byUser {
		ips := make([]string, 0, len(a.ips))
		for ip := range a.ips {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		out = append(out, OnlineUser{
			UserID: uid,
			Conns:  a.conns,
			IPs:    ips,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out
}
