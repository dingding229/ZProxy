// Package tracker 维护活跃代理连接的登记表，支持查询、强断与在线用户汇总。
package tracker

import (
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/core"
)

const (
	maxRecentIPUsers    = 10000
	maxRecentIPsPerUser = 1024
)

type Info struct {
	UpstreamLocal string
	ID            string
	UserID        int64
	InboundTag    string
	Network       string
	Source        string
	Destination   string
	DestIP        string
	RuleID        int64
	Action        string
	Start         int64
	Up            uint64
	Down          uint64
}

type OnlineUser struct {
	UserID int64
	Conns  int
	IPs    []string
}

type Entry struct {
	live       func(*Info)
	ID         string
	UserID     int64
	InboundTag string
	Network    string
	DestIP     string
	RuleID     int64
	Action     string
	Start      int64

	// 原始地址按值保存，仅在 List / onClose 真正需要字符串时惰性格式化，避免建连热路径字符串分配。
	sourceAddrPort netip.AddrPort
	sourceIP       netip.Addr
	dest           core.Destination
	destOverride   string

	up        atomic.Uint64
	down      atomic.Uint64
	pending   bool // 拨号阶段占位：可被 Kill，但不计入 Online/Count/List/recentIPs，也不触发 onClose 访问日志
	closeFn   func() error
	closeOnce sync.Once
}

func (e *Entry) sourceString() string {
	if !e.sourceAddrPort.IsValid() {
		return ""
	}
	return e.sourceAddrPort.String()
}

func (e *Entry) destString() string {
	if e.destOverride != "" {
		return e.destOverride
	}
	return e.dest.String()
}

func (e *Entry) snapshotInfo() Info {
	return Info{
		ID:          e.ID,
		UserID:      e.UserID,
		InboundTag:  e.InboundTag,
		Network:     e.Network,
		Source:      e.sourceString(),
		Destination: e.destString(),
		DestIP:      e.DestIP,
		Start:       e.Start,
		Up:          e.up.Load(),
		Down:        e.down.Load(),
		RuleID:      e.RuleID,
		Action:      e.Action,
	}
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
	recentIPs map[int64]map[netip.Addr]struct{} // 上次上报以来见过的新建连接来源 IP（捕获短连接，有上限）
	onClose   func(Info)
	ipPolicy  *IPPolicyTable
}

func New() *Tracker {
	return &Tracker{
		conns:     make(map[string]*Entry),
		recentIPs: make(map[int64]map[netip.Addr]struct{}),
		ipPolicy:  NewIPPolicyTable(),
	}
}

func (t *Tracker) recordRecentIPLocked(userID int64, ip netip.Addr) {
	if userID <= 0 || !ip.IsValid() {
		return
	}
	set := t.recentIPs[userID]
	if set == nil {
		if len(t.recentIPs) >= maxRecentIPUsers {
			return
		}
		set = make(map[netip.Addr]struct{}, 4)
		t.recentIPs[userID] = set
	}
	if len(set) >= maxRecentIPsPerUser {
		return
	}
	set[ip] = struct{}{}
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

var killCloseTimeout = 2 * time.Second

// closeEntries 并发执行全部连接关闭，且总等待时间有上限，防止单个卡死连接拖住其余连接或调用方。
func closeEntries(targets []*Entry) {
	if len(targets) == 0 {
		return
	}
	var wg sync.WaitGroup
	wg.Add(len(targets))
	for _, e := range targets {
		go func(ent *Entry) {
			defer wg.Done()
			ent.Close()
		}(e)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(killCloseTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// KillByUserIP 断开指定用户来自某来源 IP 的全部活跃连接（V9B 手动踢出）。
func (t *Tracker) KillByUserIP(userID int64, ip string) int {
	norm := normalizePolicyIP(ip)
	if userID <= 0 || norm == "" {
		return 0
	}
	targetAddr, err := netip.ParseAddr(norm)
	if err != nil {
		return 0
	}
	targetAddr = targetAddr.Unmap()
	t.mu.RLock()
	var targets []*Entry
	for _, e := range t.conns {
		if e.UserID == userID && e.sourceIP.IsValid() && e.sourceIP == targetAddr {
			targets = append(targets, e)
		}
	}
	t.mu.RUnlock()
	closeEntries(targets)
	return len(targets)
}

// SetOnClose 注册连接关闭时的回调（用于连接级访问日志）。
func (t *Tracker) SetOnClose(fn func(Info)) {
	t.mu.Lock()
	t.onClose = fn
	t.mu.Unlock()
}

func (t *Tracker) Register(meta core.Metadata, closeFn func() error) *Entry {
	return t.register(meta, closeFn, false, nil)
}

// RegisterPending 在拨号前登记占位连接：可被 Kill* 命中以取消拨号并关闭入站连接，
// 在调用 Activate 之前不计入在线统计、连接列表或访问日志。
func (t *Tracker) RegisterPending(meta core.Metadata, closeFn func() error) *Entry {
	return t.register(meta, closeFn, true, nil)
}

// RegisterForward publishes socket metadata atomically with the connection.
// live only updates List snapshots, never counters or the onClose record.
func (t *Tracker) RegisterForward(meta core.Metadata, live func(*Info), closeFn func() error) *Entry {
	return t.register(meta, closeFn, false, live)
}

func (t *Tracker) register(meta core.Metadata, closeFn func() error, pending bool, live func(*Info)) *Entry {
	id := "c-" + strconv.FormatUint(t.seq.Add(1), 10)
	var srcIP netip.Addr
	if meta.Source.IsValid() {
		srcIP = meta.Source.Addr().Unmap()
	}
	e := &Entry{
		ID:             id,
		UserID:         meta.UserID,
		InboundTag:     meta.Inbound,
		Network:        meta.Network,
		sourceAddrPort: meta.Source,
		sourceIP:       srcIP,
		dest:           meta.Destination,
		Start:          time.Now().Unix(),
		pending:        pending,
		live:           live,
		closeFn:        closeFn,
	}
	t.mu.Lock()
	t.conns[id] = e
	if !pending {
		t.recordRecentIPLocked(meta.UserID, srcIP)
	}
	t.mu.Unlock()
	return e
}

// Activate 将拨号占位连接转为正式活跃连接，并同步更新元信息与 recentIPs。
func (t *Tracker) Activate(id, destIP string, ruleID int64, action, destination string) {
	t.mu.Lock()
	if e, ok := t.conns[id]; ok {
		e.pending = false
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
			e.destOverride = destination
		}
		t.recordRecentIPLocked(e.UserID, e.sourceIP)
	}
	t.mu.Unlock()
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
			e.destOverride = destination
		}
	}
	t.mu.Unlock()
}

func (t *Tracker) Unregister(id string) {
	t.mu.Lock()
	e := t.conns[id]
	delete(t.conns, id)
	wasPending := e != nil && e.pending
	fn := t.onClose
	var info Info
	if e != nil && !wasPending && fn != nil {
		info = e.snapshotInfo()
	}
	t.mu.Unlock()

	if e != nil && !wasPending && fn != nil {
		fn(info)
	}
}

// List 列出活跃连接；userID 为 0 时返回全部。
func (t *Tracker) List(userID int64) []Info {
	rows, _ := t.ListTimed(userID)
	return rows
}

type ListTiming struct {
	Snapshot, Router, Forward, TCPInfo, Sort time.Duration
	Forwards                                 int
}

func (t *Tracker) ListTimed(userID int64) ([]Info, ListTiming) {
	started := time.Now()
	t.mu.RLock()
	initCap := len(t.conns)
	if userID != 0 && initCap > 64 {
		initCap = 64
	}
	out := make([]Info, 0, initCap)
	type sample struct {
		index int
		read  func(*Info)
	}
	var samples []sample
	var forwardSnapshot time.Duration
	for _, e := range t.conns {
		if e.pending {
			continue
		}
		if userID != 0 && e.UserID != userID {
			continue
		}
		if e.live != nil {
			before := time.Now()
			samples = append(samples, sample{len(out), e.live})
			out = append(out, e.snapshotInfo())
			forwardSnapshot += time.Since(before)
			continue
		}
		out = append(out, e.snapshotInfo())
	}
	t.mu.RUnlock()
	// Never hold the tracker lock across socket syscalls.
	timing := ListTiming{Snapshot: time.Since(started), Forwards: len(samples)}
	started = time.Now()
	for _, sample := range samples {
		row := &out[sample.index]
		if row.Network == "tcp" {
			before := time.Now()
			sample.read(row)
			timing.TCPInfo += time.Since(before)
		} else {
			sample.read(row)
		}
	}
	timing.Router = timing.Snapshot - forwardSnapshot
	timing.Forward = forwardSnapshot + time.Since(started)
	started = time.Now()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		return out[i].ID < out[j].ID
	})
	timing.Sort = time.Since(started)
	return out, timing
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
	closeEntries(targets)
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
	closeEntries(targets)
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
	closeEntries(targets)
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
		if e.sourceIP.IsValid() && match(e.sourceIP) {
			targets = append(targets, e)
		}
	}
	t.mu.RUnlock()
	closeEntries(targets)
	return len(targets)
}

func (t *Tracker) Count() int {
	t.mu.RLock()
	n := 0
	for _, e := range t.conns {
		if !e.pending {
			n++
		}
	}
	t.mu.RUnlock()
	return n
}

// Online 汇总每个活跃用户的连接数与去重后的来源 IP 列表。
func (t *Tracker) Online() []OnlineUser {
	type agg struct {
		conns int
		ips   map[netip.Addr]struct{}
	}
	byUser := make(map[int64]*agg)
	t.mu.RLock()
	for _, e := range t.conns {
		if e.pending || e.UserID <= 0 {
			continue
		}
		a := byUser[e.UserID]
		if a == nil {
			a = &agg{ips: make(map[netip.Addr]struct{})}
			byUser[e.UserID] = a
		}
		a.conns++
		if e.sourceIP.IsValid() {
			a.ips[e.sourceIP] = struct{}{}
		}
	}
	t.mu.RUnlock()

	out := make([]OnlineUser, 0, len(byUser))
	for uid, a := range byUser {
		ips := make([]string, 0, len(a.ips))
		for ip := range a.ips {
			ips = append(ips, ip.String())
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
	t.recentIPs = make(map[int64]map[netip.Addr]struct{})
	t.mu.Unlock()

	out := make(map[int64][]string, len(snap))
	for uid, set := range snap {
		ips := make([]string, 0, len(set))
		for ip := range set {
			ips = append(ips, ip.String())
		}
		out[uid] = ips
	}
	return out
}
