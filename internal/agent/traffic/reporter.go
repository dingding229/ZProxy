// Package traffic 管理 Agent 流量增量的磁盘持久化、合并、重发与确认清理。
package traffic

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/core/stats"
	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

const (
	maxPendingConnEvents = 1000
	maxBufferedItems     = 10000
	maxBufferedForwards  = 5000
	maxBufferedOutbounds = 1000
	maxBufferedRuleHits  = 5000
)

type pendingState struct {
	Seq               uint64                 `json:"seq"`
	Time              int64                  `json:"time"`
	Items             []wire.TrafficItem     `json:"items"`
	Forwards          []wire.ForwardTraffic  `json:"forwards,omitempty"`
	ConnEvents        []wire.ConnEvent       `json:"conn_events,omitempty"`
	ConnEventsDropped uint64                 `json:"conn_events_dropped,omitempty"`
	Outbounds         []wire.OutboundTraffic `json:"outbounds,omitempty"`
	RuleHits          []wire.RuleHit         `json:"rule_hits,omitempty"`
	// Buffered 保存前一个在途批次（inFlight）尚未收到 ACK 时新产生的增量，
	// 保持 inFlight 的 Seq 与载荷不变，避免主控重复入库同一批流量。
	Buffered *pendingState `json:"buffered,omitempty"`
}

func (p *pendingState) hasData() bool {
	return p != nil && (len(p.Items) > 0 || len(p.Forwards) > 0 || len(p.ConnEvents) > 0 ||
		p.ConnEventsDropped > 0 || len(p.Outbounds) > 0 || len(p.RuleHits) > 0)
}

type Reporter struct {
	path string
	now  func() time.Time

	mu       sync.Mutex
	pending  *pendingState // 当前在途批次（Seq 不可变，直至收到对应 Ack）
	buffered *pendingState // 等待当前在途批次确认后提升的新增量
	lastSeq  uint64
}

func NewReporter(pendingPath string) (*Reporter, error) {
	return NewReporterWithNow(pendingPath, time.Now)
}

func NewReporterWithNow(pendingPath string, now func() time.Time) (*Reporter, error) {
	if now == nil {
		now = time.Now
	}
	r := &Reporter{
		path: pendingPath,
		now:  now,
	}
	if err := r.load(); err != nil {
		return nil, err
	}
	return r, nil
}

// HasPending 返回当前是否存在尚未被主控 ACK 的在途或排队流量批次。
func (r *Reporter) HasPending() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	has := r.pending != nil || r.buffered != nil
	r.mu.Unlock()
	return has
}

func (r *Reporter) lastSeqPath() string {
	if r.path == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(r.path), "traffic-last-seq")
}

func (r *Reporter) loadLastSeq() {
	p := r.lastSeqPath()
	if p == "" {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	if v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err == nil && v > r.lastSeq {
		r.lastSeq = v
	}
}

func (r *Reporter) persistLastSeqLocked() {
	p := r.lastSeqPath()
	if p == "" || r.lastSeq == 0 {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	_ = safego.WriteFileAtomicSync(p, []byte(strconv.FormatUint(r.lastSeq, 10)+"\n"), 0o600)
}

func (r *Reporter) load() error {
	if r.path == "" {
		return nil
	}
	r.loadLastSeq()
	b, err := os.ReadFile(r.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("traffic: read pending: %w", err)
	}
	var p pendingState
	if err := json.Unmarshal(b, &p); err != nil {
		return fmt.Errorf("traffic: parse pending: %w", err)
	}
	if p.Buffered != nil && p.Buffered.hasData() {
		buf := p.Buffered
		buf.Buffered = nil
		r.buffered = buf
	}
	p.Buffered = nil
	if p.hasData() {
		r.pending = &p
		if p.Seq > r.lastSeq {
			r.lastSeq = p.Seq
		}
	} else if r.buffered != nil {
		// 若仅剩 buffered，直接提升为在途批次
		seq := r.nextSeqLocked(r.now())
		r.buffered.Seq = seq
		r.pending = r.buffered
		r.buffered = nil
		r.lastSeq = seq
	}
	return nil
}

// Pending 返回尚未收到 ack 的磁盘持久化上报（断线重连后立即重发）。
func (r *Reporter) Pending(online []wire.OnlineUser) (wire.TrafficReport, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.pending.hasData() {
		return wire.TrafficReport{}, false
	}
	return wire.TrafficReport{
		Seq:               r.pending.Seq,
		Time:              r.pending.Time,
		Items:             append([]wire.TrafficItem(nil), r.pending.Items...),
		Online:            online,
		Forwards:          append([]wire.ForwardTraffic(nil), r.pending.Forwards...),
		ConnEvents:        append([]wire.ConnEvent(nil), r.pending.ConnEvents...),
		ConnEventsDropped: r.pending.ConnEventsDropped,
		Outbounds:         append([]wire.OutboundTraffic(nil), r.pending.Outbounds...),
		RuleHits:          append([]wire.RuleHit(nil), r.pending.RuleHits...),
	}, true
}

// CollectAndSave 合并本次快照与未确认增量，递增 seq 并原子写入磁盘，返回待发送的 TrafficReport。
// 若无任何流量增量，不写磁盘，仅返回携带 online 的心跳式上报（Seq=0）。
func (r *Reporter) CollectAndSave(snap []stats.Item, online []wire.OnlineUser) (wire.TrafficReport, error) {
	return r.CollectAndSaveFull(snap, nil, nil, 0, online)
}

// CollectAndSaveFull 同时合并代理流量、转发流量和转发连接事件，原子持久化到磁盘。
func (r *Reporter) CollectAndSaveFull(
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	online []wire.OnlineUser,
) (wire.TrafficReport, error) {
	return r.CollectAndSaveAll(snap, forwards, connEvents, dropped, nil, nil, online)
}

// CollectAndSaveAll 同时合并代理流量、转发流量/连接事件、出站流量和规则命中统计，原子持久化到磁盘。
func (r *Reporter) CollectAndSaveAll(
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	online []wire.OnlineUser,
) (wire.TrafficReport, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	state, err := r.mergeAndSaveLocked(now, snap, forwards, connEvents, dropped, outbounds, ruleHits)
	if state == nil {
		if err != nil {
			return wire.TrafficReport{}, err
		}
		return wire.TrafficReport{
			Seq:    0,
			Time:   now.Unix(),
			Items:  nil,
			Online: online,
		}, nil
	}
	return wire.TrafficReport{
		Seq:               state.Seq,
		Time:              state.Time,
		Items:             append([]wire.TrafficItem(nil), state.Items...),
		Online:            online,
		Forwards:          append([]wire.ForwardTraffic(nil), state.Forwards...),
		ConnEvents:        append([]wire.ConnEvent(nil), state.ConnEvents...),
		ConnEventsDropped: state.ConnEventsDropped,
		Outbounds:         append([]wire.OutboundTraffic(nil), state.Outbounds...),
		RuleHits:          append([]wire.RuleHit(nil), state.RuleHits...),
	}, err
}

// FlushToDisk 在 Agent 优雅退出前把尚未上报的增量合并写入磁盘，防止重启丢流量。
func (r *Reporter) FlushToDisk(snap []stats.Item) error {
	return r.FlushToDiskFull(snap, nil, nil, 0)
}

// FlushToDiskFull 在 Agent 优雅退出前把代理与转发增量合并写入磁盘。
func (r *Reporter) FlushToDiskFull(
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
) error {
	return r.FlushToDiskAll(snap, forwards, connEvents, dropped, nil, nil)
}

// FlushToDiskAll 在 Agent 优雅退出前把全部增量（含出站流量与规则命中）合并写入磁盘。
func (r *Reporter) FlushToDiskAll(
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
) error {
	if len(snap) == 0 && len(forwards) == 0 && len(connEvents) == 0 &&
		dropped == 0 && len(outbounds) == 0 && len(ruleHits) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	_, err := r.mergeAndSaveLocked(r.now(), snap, forwards, connEvents, dropped, outbounds, ruleHits)
	return err
}

func mergeIntoState(
	base *pendingState,
	now time.Time,
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
) *pendingState {
	var (
		existingItems   []wire.TrafficItem
		existingFwds    []wire.ForwardTraffic
		existingEvents  []wire.ConnEvent
		existingDropped uint64
		existingOuts    []wire.OutboundTraffic
		existingHits    []wire.RuleHit
	)
	if base != nil {
		existingItems = base.Items
		existingFwds = base.Forwards
		existingEvents = base.ConnEvents
		existingDropped = base.ConnEventsDropped
		existingOuts = base.Outbounds
		existingHits = base.RuleHits
	}
	mergedItems := mergeItems(existingItems, snap)
	mergedFwds := mergeForwardTraffic(existingFwds, forwards)
	mergedEvents, mergedDropped := mergeConnEvents(existingEvents, connEvents, existingDropped+dropped)
	mergedOuts := mergeOutboundTraffic(existingOuts, outbounds)
	mergedHits := mergeRuleHits(existingHits, ruleHits)

	if len(mergedItems) == 0 && len(mergedFwds) == 0 && len(mergedEvents) == 0 &&
		mergedDropped == 0 && len(mergedOuts) == 0 && len(mergedHits) == 0 {
		return nil
	}
	return &pendingState{
		Time:              now.Unix(),
		Items:             mergedItems,
		Forwards:          mergedFwds,
		ConnEvents:        mergedEvents,
		ConnEventsDropped: mergedDropped,
		Outbounds:         mergedOuts,
		RuleHits:          mergedHits,
	}
}

func (r *Reporter) persistLocked() error {
	r.persistLastSeqLocked()
	if !r.pending.hasData() && !r.buffered.hasData() {
		if r.path == "" {
			return nil
		}
		if err := os.Remove(r.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("traffic: remove pending: %w", err)
		}
		return nil
	}
	var toWrite pendingState
	if r.pending != nil {
		toWrite = *r.pending
	}
	toWrite.Buffered = r.buffered
	return r.writeAtomicLocked(&toWrite)
}

func (r *Reporter) mergeAndSaveLocked(
	now time.Time,
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
) (*pendingState, error) {
	// 若当前已有未确认在途批次（r.pending），保持其 Seq 与载荷不可变，
	// 新增量合入 r.buffered 并一起持久化，防止主控已入库旧 Seq 时因重发新 Seq 导致重复计费。
	// 落盘失败（如磁盘满）时不回滚内存中的 r.buffered（源计数器已被 Snapshot 清零），
	// 通过有界上限防内存无限增长，待磁盘恢复或 Ack 后继续上报。
	if r.pending.hasData() {
		hasNew := len(snap) > 0 || len(forwards) > 0 || len(connEvents) > 0 ||
			dropped > 0 || len(outbounds) > 0 || len(ruleHits) > 0
		if hasNew {
			r.buffered = mergeIntoState(r.buffered, now, snap, forwards, connEvents, dropped, outbounds, ruleHits)
			if err := r.persistLocked(); err != nil {
				return r.pending, err
			}
		}
		return r.pending, nil
	}

	state := mergeIntoState(r.buffered, now, snap, forwards, connEvents, dropped, outbounds, ruleHits)
	if state == nil {
		return nil, nil
	}
	seq := r.nextSeqLocked(now)
	state.Seq = seq
	r.pending = state
	r.buffered = nil
	r.lastSeq = seq
	if err := r.persistLocked(); err != nil {
		// 落盘失败时保留内存中的 r.pending（Seq 已固定），避免已清零快照永久丢失。
		return state, err
	}
	return state, nil
}

// Ack 收到对应 seq 的确认后清除当前在途批次；若存在 buffered 增量则立即提升为下一在途批次并持久化，否则删除 pending 文件。
func (r *Reporter) Ack(seq uint64) error {
	if seq == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending == nil || r.pending.Seq != seq {
		return nil
	}
	r.pending = nil
	if r.buffered.hasData() {
		nextSeq := r.nextSeqLocked(r.now())
		r.buffered.Seq = nextSeq
		r.pending = r.buffered
		r.buffered = nil
		r.lastSeq = nextSeq
	}
	return r.persistLocked()
}

func (r *Reporter) nextSeqLocked(now time.Time) uint64 {
	// 用 unix 毫秒作下界确保重启后 seq 依然严格单调递增，不会被主控误判为重复。
	ms := uint64(now.UnixMilli())
	if ms > r.lastSeq {
		return ms
	}
	return r.lastSeq + 1
}

func (r *Reporter) writeAtomicLocked(state *pendingState) error {
	if r.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return fmt.Errorf("traffic: mkdir pending dir: %w", err)
	}
	b, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("traffic: marshal pending: %w", err)
	}
	if err := safego.WriteFileAtomicSync(r.path, b, 0o600); err != nil {
		return fmt.Errorf("traffic: save pending: %w", err)
	}
	return nil
}

func mergeItems(existing []wire.TrafficItem, snap []stats.Item) []wire.TrafficItem {
	type key struct {
		uid int64
		tag string
	}
	agg := make(map[key]*wire.TrafficItem, len(existing)+len(snap))
	for _, it := range existing {
		k := key{uid: it.UserID, tag: it.InboundTag}
		cur := agg[k]
		if cur == nil {
			cp := it
			agg[k] = &cp
		} else {
			cur.Up += it.Up
			cur.Down += it.Down
			if it.PeakUpBps > cur.PeakUpBps {
				cur.PeakUpBps = it.PeakUpBps
			}
			if it.PeakDownBps > cur.PeakDownBps {
				cur.PeakDownBps = it.PeakDownBps
			}
		}
	}
	for _, it := range snap {
		if it.Up == 0 && it.Down == 0 {
			continue
		}
		k := key{uid: it.UserID, tag: it.InboundTag}
		cur := agg[k]
		if cur == nil {
			if len(agg) >= maxBufferedItems {
				continue
			}
			agg[k] = &wire.TrafficItem{
				UserID:      it.UserID,
				InboundTag:  it.InboundTag,
				Up:          it.Up,
				Down:        it.Down,
				PeakUpBps:   it.PeakUpBps,
				PeakDownBps: it.PeakDownBps,
			}
		} else {
			cur.Up += it.Up
			cur.Down += it.Down
			if it.PeakUpBps > cur.PeakUpBps {
				cur.PeakUpBps = it.PeakUpBps
			}
			if it.PeakDownBps > cur.PeakDownBps {
				cur.PeakDownBps = it.PeakDownBps
			}
		}
	}
	if len(agg) == 0 {
		return nil
	}
	out := make([]wire.TrafficItem, 0, len(agg))
	for _, v := range agg {
		if v.Up > 0 || v.Down > 0 {
			out = append(out, *v)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UserID != out[j].UserID {
			return out[i].UserID < out[j].UserID
		}
		return out[i].InboundTag < out[j].InboundTag
	})
	return out
}

func mergeForwardTraffic(existing, incoming []wire.ForwardTraffic) []wire.ForwardTraffic {
	agg := make(map[int64]*wire.ForwardTraffic, len(existing)+len(incoming))
	for _, list := range [][]wire.ForwardTraffic{existing, incoming} {
		for _, it := range list {
			if it.Up == 0 && it.Down == 0 {
				continue
			}
			cur := agg[it.ForwardID]
			if cur == nil {
				if len(agg) >= maxBufferedForwards {
					continue
				}
				cp := it
				agg[it.ForwardID] = &cp
			} else {
				cur.Up += it.Up
				cur.Down += it.Down
			}
		}
	}
	if len(agg) == 0 {
		return nil
	}
	out := make([]wire.ForwardTraffic, 0, len(agg))
	for _, v := range agg {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ForwardID < out[j].ForwardID })
	return out
}

func mergeConnEvents(existing, incoming []wire.ConnEvent, dropped uint64) ([]wire.ConnEvent, uint64) {
	total := len(existing) + len(incoming)
	if total == 0 {
		return nil, dropped
	}
	if total <= maxPendingConnEvents {
		out := make([]wire.ConnEvent, 0, total)
		out = append(out, existing...)
		out = append(out, incoming...)
		return out, dropped
	}
	out := make([]wire.ConnEvent, 0, maxPendingConnEvents)
	for _, ev := range existing {
		if len(out) >= maxPendingConnEvents {
			dropped++
			continue
		}
		out = append(out, ev)
	}
	for _, ev := range incoming {
		if len(out) >= maxPendingConnEvents {
			dropped++
			continue
		}
		out = append(out, ev)
	}
	return out, dropped
}

func mergeOutboundTraffic(existing, incoming []wire.OutboundTraffic) []wire.OutboundTraffic {
	agg := make(map[string]*wire.OutboundTraffic, len(existing)+len(incoming))
	for _, list := range [][]wire.OutboundTraffic{existing, incoming} {
		for _, it := range list {
			if it.Tag == "" || (it.Up == 0 && it.Down == 0) {
				continue
			}
			cur := agg[it.Tag]
			if cur == nil {
				if len(agg) >= maxBufferedOutbounds {
					continue
				}
				cp := it
				agg[it.Tag] = &cp
			} else {
				cur.Up += it.Up
				cur.Down += it.Down
			}
		}
	}
	if len(agg) == 0 {
		return nil
	}
	out := make([]wire.OutboundTraffic, 0, len(agg))
	for _, v := range agg {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tag < out[j].Tag })
	return out
}

func mergeRuleHits(existing, incoming []wire.RuleHit) []wire.RuleHit {
	agg := make(map[int64]uint64, len(existing)+len(incoming))
	for _, list := range [][]wire.RuleHit{existing, incoming} {
		for _, it := range list {
			if it.Count == 0 {
				continue
			}
			if _, exists := agg[it.RuleID]; !exists && len(agg) >= maxBufferedRuleHits {
				continue
			}
			agg[it.RuleID] += it.Count
		}
	}
	if len(agg) == 0 {
		return nil
	}
	out := make([]wire.RuleHit, 0, len(agg))
	for rid, cnt := range agg {
		out = append(out, wire.RuleHit{RuleID: rid, Count: cnt})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RuleID < out[j].RuleID })
	return out
}
