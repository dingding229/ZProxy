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

type pendingState struct {
	Seq   uint64             `json:"seq"`
	Time  int64              `json:"time"`
	Items []wire.TrafficItem `json:"items"`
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
	if len(p.Items) > 0 {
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
	if r.pending == nil || len(r.pending.Items) == 0 {
		return wire.TrafficReport{}, false
	}
	items := append([]wire.TrafficItem(nil), r.pending.Items...)
	return wire.TrafficReport{
		Seq:    r.pending.Seq,
		Time:   r.pending.Time,
		Items:  items,
		Online: online,
	}, true
}

// CollectAndSave 合并本次快照与未确认增量，递增 seq 并原子写入磁盘，返回待发送的 TrafficReport。
// 若无任何流量增量，不写磁盘，仅返回携带 online 的心跳式上报（Seq=0）。
func (r *Reporter) CollectAndSave(snap []stats.Item, online []wire.OnlineUser) (wire.TrafficReport, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	var existing []wire.TrafficItem
	if r.pending != nil {
		existing = r.pending.Items
	}
	merged := mergeItems(existing, snap)
	if len(merged) == 0 {
		return wire.TrafficReport{
			Seq:    0,
			Time:   now.Unix(),
			Items:  nil,
			Online: online,
		}, nil
	}

	seq := r.nextSeqLocked(now)
	state := &pendingState{
		Seq:   seq,
		Time:  now.Unix(),
		Items: merged,
	}
	if err := r.writeAtomicLocked(state); err != nil {
		return wire.TrafficReport{}, err
	}
	r.pending = state
	r.lastSeq = seq

	return wire.TrafficReport{
		Seq:    state.Seq,
		Time:   state.Time,
		Items:  append([]wire.TrafficItem(nil), state.Items...),
		Online: online,
	}, nil
}

// FlushToDisk 在 Agent 优雅退出前把尚未上报的增量合并写入磁盘，防止重启丢流量。
func (r *Reporter) FlushToDisk(snap []stats.Item) error {
	if len(snap) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	var existing []wire.TrafficItem
	if r.pending != nil {
		existing = r.pending.Items
	}
	merged := mergeItems(existing, snap)
	if len(merged) == 0 {
		return nil
	}
	seq := r.nextSeqLocked(now)
	state := &pendingState{
		Seq:   seq,
		Time:  now.Unix(),
		Items: merged,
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
	if err := os.MkdirAll(filepath.Dir(r.path), 0o750); err != nil {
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
				UserID:     it.UserID,
				InboundTag: it.InboundTag,
				Up:         it.Up,
				Down:       it.Down,
			}
		} else {
			cur.Up += it.Up
			cur.Down += it.Down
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
