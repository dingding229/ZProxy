// Package traffic 管理 Agent 流量增量的磁盘持久化、合并、重发与确认清理。
package traffic

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

const maxPendingConnEvents = 1000

type pendingState struct {
	Seq               uint64                 `json:"seq"`
	Time              int64                  `json:"time"`
	Items             []wire.TrafficItem     `json:"items"`
	Forwards          []wire.ForwardTraffic  `json:"forwards,omitempty"`
	ConnEvents        []wire.ConnEvent       `json:"conn_events,omitempty"`
	ConnEventsDropped uint64                 `json:"conn_events_dropped,omitempty"`
	Outbounds         []wire.OutboundTraffic `json:"outbounds,omitempty"`
	RuleHits          []wire.RuleHit         `json:"rule_hits,omitempty"`
}

func (p *pendingState) hasData() bool {
	return p != nil && (len(p.Items) > 0 || len(p.Forwards) > 0 || len(p.ConnEvents) > 0 ||
		p.ConnEventsDropped > 0 || len(p.Outbounds) > 0 || len(p.RuleHits) > 0)
}

type Reporter struct {
	path string
	now  func() time.Time

	mu      sync.Mutex
	pending *pendingState
	lastSeq uint64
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

func (r *Reporter) load() error {
	if r.path == "" {
		return nil
	}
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
	if p.hasData() {
		r.pending = &p
		if p.Seq > r.lastSeq {
			r.lastSeq = p.Seq
		}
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
	var (
		existingItems   []wire.TrafficItem
		existingFwds    []wire.ForwardTraffic
		existingEvents  []wire.ConnEvent
		existingDropped uint64
		existingOuts    []wire.OutboundTraffic
		existingHits    []wire.RuleHit
	)
	if r.pending != nil {
		existingItems = r.pending.Items
		existingFwds = r.pending.Forwards
		existingEvents = r.pending.ConnEvents
		existingDropped = r.pending.ConnEventsDropped
		existingOuts = r.pending.Outbounds
		existingHits = r.pending.RuleHits
	}
	mergedItems := mergeItems(existingItems, snap)
	mergedFwds := mergeForwardTraffic(existingFwds, forwards)
	mergedEvents, mergedDropped := mergeConnEvents(existingEvents, connEvents, existingDropped+dropped)
	mergedOuts := mergeOutboundTraffic(existingOuts, outbounds)
	mergedHits := mergeRuleHits(existingHits, ruleHits)

	if len(mergedItems) == 0 && len(mergedFwds) == 0 && len(mergedEvents) == 0 &&
		mergedDropped == 0 && len(mergedOuts) == 0 && len(mergedHits) == 0 {
		return wire.TrafficReport{
			Seq:    0,
			Time:   now.Unix(),
			Items:  nil,
			Online: online,
		}, nil
	}

	seq := r.nextSeqLocked(now)
	state := &pendingState{
		Seq:               seq,
		Time:              now.Unix(),
		Items:             mergedItems,
		Forwards:          mergedFwds,
		ConnEvents:        mergedEvents,
		ConnEventsDropped: mergedDropped,
		Outbounds:         mergedOuts,
		RuleHits:          mergedHits,
	}
	if err := r.writeAtomicLocked(state); err != nil {
		return wire.TrafficReport{}, err
	}
	r.pending = state
	r.lastSeq = seq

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
	}, nil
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

	now := r.now()
	var (
		existingItems   []wire.TrafficItem
		existingFwds    []wire.ForwardTraffic
		existingEvents  []wire.ConnEvent
		existingDropped uint64
		existingOuts    []wire.OutboundTraffic
		existingHits    []wire.RuleHit
	)
	if r.pending != nil {
		existingItems = r.pending.Items
		existingFwds = r.pending.Forwards
		existingEvents = r.pending.ConnEvents
		existingDropped = r.pending.ConnEventsDropped
		existingOuts = r.pending.Outbounds
		existingHits = r.pending.RuleHits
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
	seq := r.nextSeqLocked(now)
	state := &pendingState{
		Seq:               seq,
		Time:              now.Unix(),
		Items:             mergedItems,
		Forwards:          mergedFwds,
		ConnEvents:        mergedEvents,
		ConnEventsDropped: mergedDropped,
		Outbounds:         mergedOuts,
		RuleHits:          mergedHits,
	}
	if err := r.writeAtomicLocked(state); err != nil {
		return err
	}
	r.pending = state
	r.lastSeq = seq
	return nil
}

// Ack 收到对应 seq 的确认后清除未确认状态并删除 pending 文件。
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
	if r.path == "" {
		return nil
	}
	if err := os.Remove(r.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("traffic: remove pending: %w", err)
	}
	return nil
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
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("traffic: write pending tmp: %w", err)
	}
	if err := os.Rename(tmp, r.path); err != nil {
		return fmt.Errorf("traffic: rename pending: %w", err)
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
