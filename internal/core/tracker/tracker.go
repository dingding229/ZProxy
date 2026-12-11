// Package tracker 维护活跃代理连接的登记表，支持查询、强断与在线用户汇总。
package tracker

import (
	"fmt"
	"net/netip"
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
	RuleID      int64
	Action      string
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
	RuleID      int64
	Action      string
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
	seq       atomic.Uint64
	mu        sync.RWMutex
	conns     map[string]*Entry
	recentIPs map[int64]map[string]struct{} // 上次上报以来见过的新建连接来源 IP（捕获短连接）
	onClose   func(Info)
	ipPolicy  *IPPolicyTable
}

func New() *Tracker {
	return &Tracker{
		conns:     make(map[string]*Entry),
		recentIPs: make(map[int64]map[string]struct{}),
		ipPolicy:  NewIPPolicyTable(),
	}
}

// IPPolicy 返回内核连接接入的在线 IP 策略表（V9B）。
func (t *Tracker) IPPolicy() *IPPolicyTable { return t.ipPolicy }

// AllowSourceIP 判断指定用户来自 sourceIP 的新连接是否允许接入（V9B，fail-open）。
func (t *Tracker) AllowSourceIP(userID int64, sourceIP string) bool {
	if t == nil || t.ipPolicy == nil {
		return true
	}
	return t.ipPolicy.Allow(userID, sourceIP)
}

// KillByUserIP 断开指定用户来自某来源 IP 的全部活跃连接（V9B 手动踢出）。
func (t *Tracker) KillByUserIP(userID int64, ip string) int {
	norm := normalizePolicyIP(ip)
	if userID <= 0 || norm == "" {
		return 0
	}
	t.mu.RLock()
	var targets []*Entry
	for _, e := range t.conns {
		if e.UserID == userID && normalizePolicyIP(e.SourceIP) == norm {
			targets = append(targets, e)
		}
	}
	t.mu.RUnlock()
	for _, e := range targets {
		e.Close()
	}
	return len(targets)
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
	if meta.UserID > 0 && srcIP != "" {
		set := t.recentIPs[meta.UserID]
		if set == nil {
			set = make(map[string]struct{})
			t.recentIPs[meta.UserID] = set
		}
		set[srcIP] = struct{}{}
	}
	t.mu.Unlock()
	return e
}

// UpdateMeta 在持锁下安全更新活跃连接的元信息（DestIP、访问规则命中、嗅探后的目标域名），
// 避免与并发的 Tracker.List / Unregister 产生数据竞态。
func (t *Tracker) UpdateMeta(id, destIP string, ruleID int64, action, destination string) {
	t.mu.Lock()
	if e, ok := t.conns[id]; ok {
		if destIP != "" {
			e.DestIP = destIP
		}
		if ruleID != 0 {
			e.RuleID = ruleID
		}
		if action != "" {
			e.Action = action
		}
		if destination != "" {
			e.Destination = destination
		}
	}
	t.mu.Unlock()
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
			RuleID:      e.RuleID,
			Action:      e.Action,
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
			RuleID:      e.RuleID,
			Action:      e.Action,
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

// KillByIP 断开所有来源 IP 命中 match 的活跃连接（涵盖所有代理入站与端口转发 TCP/UDP 会话）。
func (t *Tracker) KillByIP(match func(netip.Addr) bool) int {
	if match == nil {
		return 0
	}
	var targets []*Entry
	t.mu.RLock()
	for _, e := range t.conns {
		if e.SourceIP == "" {
			continue
		}
		if addr, err := netip.ParseAddr(e.SourceIP); err == nil && match(addr.Unmap()) {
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

// DrainRecentUserIPs 返回并清空自上次上报以来新建连接见过的「用户 -> 来源 IP 列表」，
// 用于确保在 30 秒上报周期内已关闭的短连接来源 IP 也能被 V9B 在线 IP 统计捕获。
func (t *Tracker) DrainRecentUserIPs() map[int64][]string {
	t.mu.Lock()
	if len(t.recentIPs) == 0 {
		t.mu.Unlock()
		return nil
	}
	snap := t.recentIPs
	t.recentIPs = make(map[int64]map[string]struct{})
	t.mu.Unlock()

	out := make(map[int64][]string, len(snap))
	for uid, set := range snap {
		ips := make([]string, 0, len(set))
		for ip := range set {
			ips = append(ips, ip)
		}
		out[uid] = ips
	}
	return out
}
