package traffic

import (
	"encoding/json"
	"sort"
	"time"

	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

const (
	DefaultMaxBatchItems      = 2048
	DefaultMaxBatchForwards   = 2048
	DefaultMaxBatchOutbounds  = 2048
	DefaultMaxBatchRuleHits   = 2048
	DefaultMaxBatchConnEvents = 1000
	DefaultMaxBatchBytes      = 512 * 1024 // 512 KiB，远低于 1 MiB WS 帧上限
	MaxEnvelopeBudgetBytes    = 960 * 1024 // R2-09：完整 wire.Envelope 编码硬上限（严格 < 1 MiB WS maxMessageSize）
	DefaultMaxQueuedBatches   = 512
	DefaultMaxNetSnapshots    = 512 // N05：7 天 168 小时 + 复位边界点留足余量
)

// BatchLimits 控制单个 TrafficReport 批次的条数与 JSON 编码字节数上限（H05 / H04）。
type BatchLimits struct {
	MaxItems        int
	MaxForwards     int
	MaxOutbounds    int
	MaxRuleHits     int
	MaxConnEvents   int
	MaxNetSnapshots int
	MaxBytes        int
}

func DefaultBatchLimits() BatchLimits {
	return BatchLimits{
		MaxItems:        DefaultMaxBatchItems,
		MaxForwards:     DefaultMaxBatchForwards,
		MaxOutbounds:    DefaultMaxBatchOutbounds,
		MaxRuleHits:     DefaultMaxBatchRuleHits,
		MaxConnEvents:   DefaultMaxBatchConnEvents,
		MaxNetSnapshots: DefaultMaxNetSnapshots,
		MaxBytes:        DefaultMaxBatchBytes,
	}
}

func (l BatchLimits) normalized() BatchLimits {
	d := DefaultBatchLimits()
	if l.MaxItems <= 0 {
		l.MaxItems = d.MaxItems
	}
	if l.MaxForwards <= 0 {
		l.MaxForwards = d.MaxForwards
	}
	if l.MaxOutbounds <= 0 {
		l.MaxOutbounds = d.MaxOutbounds
	}
	if l.MaxRuleHits <= 0 {
		l.MaxRuleHits = d.MaxRuleHits
	}
	if l.MaxConnEvents <= 0 {
		l.MaxConnEvents = d.MaxConnEvents
	}
	if l.MaxNetSnapshots <= 0 {
		l.MaxNetSnapshots = d.MaxNetSnapshots
	}
	if l.MaxBytes <= 0 {
		l.MaxBytes = d.MaxBytes
	} else if l.MaxBytes > MaxEnvelopeBudgetBytes {
		l.MaxBytes = MaxEnvelopeBudgetBytes
	}
	return l
}

// aggregateItemsNoDrop 合并同 (UserID, InboundTag) 的流量，绝不静默丢弃新键（H05）。
func aggregateItemsNoDrop(existing []wire.TrafficItem, snap []stats.Item) []wire.TrafficItem {
	type key struct {
		uid int64
		tag string
	}
	agg := make(map[key]*wire.TrafficItem, len(existing)+len(snap))
	for _, it := range existing {
		if it.Up == 0 && it.Down == 0 && it.PeakUpBps == 0 && it.PeakDownBps == 0 {
			continue
		}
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
		if it.Up == 0 && it.Down == 0 && it.PeakUpBps == 0 && it.PeakDownBps == 0 {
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
		if v.Up > 0 || v.Down > 0 || v.PeakUpBps > 0 || v.PeakDownBps > 0 {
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

func aggregateForwardsNoDrop(existing, incoming []wire.ForwardTraffic) []wire.ForwardTraffic {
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

func aggregateOutboundsNoDrop(existing, incoming []wire.OutboundTraffic) []wire.OutboundTraffic {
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

func aggregateRuleHitsNoDrop(existing, incoming []wire.RuleHit) []wire.RuleHit {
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

func mergeConnEventsBounded(existing, incoming []wire.ConnEvent, dropped uint64, limit int) ([]wire.ConnEvent, uint64) {
	if limit <= 0 {
		limit = DefaultMaxBatchConnEvents
	}
	total := len(existing) + len(incoming)
	if total == 0 {
		return nil, dropped
	}
	if total <= limit {
		out := make([]wire.ConnEvent, 0, total)
		out = append(out, existing...)
		out = append(out, incoming...)
		return out, dropped
	}
	out := make([]wire.ConnEvent, 0, limit)
	for _, ev := range existing {
		if len(out) >= limit {
			dropped++
			continue
		}
		out = append(out, ev)
	}
	for _, ev := range incoming {
		if len(out) >= limit {
			dropped++
			continue
		}
		out = append(out, ev)
	}
	return out, dropped
}

// compactNetSnapshotsPreservingResets 按 UTC 小时压缩网卡累计快照，同时严格保留：
//   - 整组首点与末点（避免组首紧邻前驱/主控基线发生网卡复位或初次建基线时被后续点覆盖，H04）；
//   - 每个 UTC 小时的首点与末点（保证跨日单步时长与 unapportioned 判定与逐点一致）；
//   - 每次计数器复位的 (复位前峰值, 复位后谷值) 边界对（N05 / M16）；
//   - 合法双零样本（RxTotal==0 && TxTotal==0，用于初次零基线与复位归零，H04）；
//   - 绝不裁剪超额点数，超出单批上限时交由 splitBatch 按顺序分批发送（H04）。
func compactNetSnapshotsPreservingResets(all []wire.NetCounterSnapshot) []wire.NetCounterSnapshot {
	if len(all) == 0 {
		return nil
	}
	filtered := make([]wire.NetCounterSnapshot, 0, len(all))
	for _, s := range all {
		if s.Time > 0 {
			filtered = append(filtered, s)
		}
	}
	if len(filtered) == 0 {
		return nil
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].Time < filtered[j].Time })

	out := make([]wire.NetCounterSnapshot, 0, len(filtered))
	out = append(out, filtered[0])
	for _, curr := range filtered[1:] {
		last := out[len(out)-1]
		if curr == last {
			continue
		}
		isReset := curr.RxTotal < last.RxTotal || curr.TxTotal < last.TxTotal
		if isReset {
			// 保留 last（复位前峰值）并追加 curr（复位后谷值）
			out = append(out, curr)
			continue
		}
		if curr.Time/3600 != last.Time/3600 {
			// 跨 UTC 小时边界：保留上一小时末点并开启新小时首点
			out = append(out, curr)
			continue
		}
		// 同 UTC 小时内单调递增：仅当 last 不是整组首点、不是该小时首点、也不是复位谷值时才可被 curr 覆盖。
		lastIsProtected := len(out) == 1 ||
			out[len(out)-2].Time/3600 != last.Time/3600 ||
			last.RxTotal < out[len(out)-2].RxTotal ||
			last.TxTotal < out[len(out)-2].TxTotal
		if lastIsProtected {
			out = append(out, curr)
		} else {
			out[len(out)-1] = curr
		}
	}
	return out
}

// mergeNetSnapshots 按 UTC 小时合并网卡累计快照并保留所有计数器复位边界点（N05 / M16）。
func mergeNetSnapshots(existing, incoming []wire.NetCounterSnapshot) []wire.NetCounterSnapshot {
	if len(existing) == 0 && len(incoming) == 0 {
		return nil
	}
	all := make([]wire.NetCounterSnapshot, 0, len(existing)+len(incoming))
	all = append(all, existing...)
	all = append(all, incoming...)
	return compactNetSnapshotsPreservingResets(all)
}

// encodedBatchSize 按最终发送的完整 wire.Envelope JSON 字节数精确计算批次体积（R2-09）。
func encodedBatchSize(b *trafficBatch) int {
	raw, err := json.Marshal(b.toWireReport(nil))
	if err != nil {
		return 0
	}
	env, err := json.Marshal(wire.Envelope{
		Type: wire.TypeTrafficReport,
		Data: raw,
	})
	if err != nil {
		return len(raw) + 128
	}
	return len(env)
}

func batchWithinLimits(b *trafficBatch, lim BatchLimits) bool {
	if len(b.Items) > lim.MaxItems ||
		len(b.Forwards) > lim.MaxForwards ||
		len(b.Outbounds) > lim.MaxOutbounds ||
		len(b.RuleHits) > lim.MaxRuleHits ||
		len(b.ConnEvents) > lim.MaxConnEvents ||
		len(b.NetSnapshots) > lim.MaxNetSnapshots {
		return false
	}
	if lim.MaxBytes > 0 && encodedBatchSize(b) > lim.MaxBytes {
		return false
	}
	return true
}

func batchEntryCount(b *trafficBatch) int {
	return len(b.Items) + len(b.Forwards) + len(b.Outbounds) + len(b.RuleHits) + len(b.ConnEvents) + len(b.NetSnapshots)
}

// splitBatch 按条数上限与 JSON 编码字节数上限把单个批次拆成若干合法子批（H05）。
// 所有子批保留原始 Time，调用方负责为每子批分配独立递增的 Seq。
func splitBatch(src trafficBatch, lim BatchLimits) []trafficBatch {
	lim = lim.normalized()
	if !src.hasData() {
		return nil
	}
	if batchWithinLimits(&src, lim) {
		return []trafficBatch{src}
	}

	var out []trafficBatch
	// 先按条数上限切分，再对每个仍超字节上限的片段做递归二分
	items := src.Items
	fwds := src.Forwards
	evs := src.ConnEvents
	dropped := src.ConnEventsDropped
	outs := src.Outbounds
	hits := src.RuleHits
	nets := src.NetSnapshots

	for len(items) > 0 || len(fwds) > 0 || len(evs) > 0 || dropped > 0 || len(outs) > 0 || len(hits) > 0 || len(nets) > 0 {
		chunk := trafficBatch{Time: src.Time}
		if len(items) > 0 {
			n := min(len(items), lim.MaxItems)
			chunk.Items = append([]wire.TrafficItem(nil), items[:n]...)
			items = items[n:]
		}
		if len(fwds) > 0 {
			n := min(len(fwds), lim.MaxForwards)
			chunk.Forwards = append([]wire.ForwardTraffic(nil), fwds[:n]...)
			fwds = fwds[n:]
		}
		if len(evs) > 0 {
			n := min(len(evs), lim.MaxConnEvents)
			chunk.ConnEvents = append([]wire.ConnEvent(nil), evs[:n]...)
			evs = evs[n:]
		}
		if dropped > 0 {
			chunk.ConnEventsDropped = dropped
			dropped = 0
		}
		if len(outs) > 0 {
			n := min(len(outs), lim.MaxOutbounds)
			chunk.Outbounds = append([]wire.OutboundTraffic(nil), outs[:n]...)
			outs = outs[n:]
		}
		if len(hits) > 0 {
			n := min(len(hits), lim.MaxRuleHits)
			chunk.RuleHits = append([]wire.RuleHit(nil), hits[:n]...)
			hits = hits[n:]
		}
		if len(nets) > 0 {
			n := min(len(nets), lim.MaxNetSnapshots)
			chunk.NetSnapshots = append([]wire.NetCounterSnapshot(nil), nets[:n]...)
			nets = nets[n:]
		}
		out = append(out, splitByBytes(chunk, lim)...)
	}
	return out
}

func splitByBytes(b trafficBatch, lim BatchLimits) []trafficBatch {
	if lim.MaxBytes <= 0 || encodedBatchSize(&b) <= lim.MaxBytes || batchEntryCount(&b) <= 1 {
		return []trafficBatch{b}
	}
	// 将总条目数最多的一维对半拆分；若存在多维且各维为 1，则按维度拆开
	left, right, ok := halveBatch(b)
	if !ok {
		return []trafficBatch{b}
	}
	var out []trafficBatch
	out = append(out, splitByBytes(left, lim)...)
	out = append(out, splitByBytes(right, lim)...)
	return out
}

func halveBatch(b trafficBatch) (trafficBatch, trafficBatch, bool) {
	// 找到元素数最多的维度；若最大值 > 1 则拆该维度，否则按不同维度拆开
	lens := [6]int{len(b.Items), len(b.Forwards), len(b.Outbounds), len(b.RuleHits), len(b.ConnEvents), len(b.NetSnapshots)}
	maxIdx, maxLen := 0, 0
	nonEmptyDims := 0
	for i, n := range lens {
		if n > 0 {
			nonEmptyDims++
		}
		if n > maxLen {
			maxLen = n
			maxIdx = i
		}
	}
	if maxLen > 1 {
		mid := maxLen / 2
		left := b.clone()
		right := trafficBatch{Time: b.Time}
		switch maxIdx {
		case 0:
			left.Items = append([]wire.TrafficItem(nil), b.Items[:mid]...)
			right.Items = append([]wire.TrafficItem(nil), b.Items[mid:]...)
		case 1:
			left.Forwards = append([]wire.ForwardTraffic(nil), b.Forwards[:mid]...)
			right.Forwards = append([]wire.ForwardTraffic(nil), b.Forwards[mid:]...)
		case 2:
			left.Outbounds = append([]wire.OutboundTraffic(nil), b.Outbounds[:mid]...)
			right.Outbounds = append([]wire.OutboundTraffic(nil), b.Outbounds[mid:]...)
		case 3:
			left.RuleHits = append([]wire.RuleHit(nil), b.RuleHits[:mid]...)
			right.RuleHits = append([]wire.RuleHit(nil), b.RuleHits[mid:]...)
		case 4:
			left.ConnEvents = append([]wire.ConnEvent(nil), b.ConnEvents[:mid]...)
			right.ConnEvents = append([]wire.ConnEvent(nil), b.ConnEvents[mid:]...)
		case 5:
			left.NetSnapshots = append([]wire.NetCounterSnapshot(nil), b.NetSnapshots[:mid]...)
			right.NetSnapshots = append([]wire.NetCounterSnapshot(nil), b.NetSnapshots[mid:]...)
		}
		return left, right, true
	}
	if nonEmptyDims > 1 {
		left := trafficBatch{Time: b.Time, ConnEventsDropped: b.ConnEventsDropped}
		right := trafficBatch{Time: b.Time}
		placedLeft := false
		if len(b.Items) > 0 {
			left.Items = append([]wire.TrafficItem(nil), b.Items...)
			placedLeft = true
		}
		if len(b.Forwards) > 0 {
			if !placedLeft {
				left.Forwards = append([]wire.ForwardTraffic(nil), b.Forwards...)
				placedLeft = true
			} else {
				right.Forwards = append([]wire.ForwardTraffic(nil), b.Forwards...)
			}
		}
		if len(b.Outbounds) > 0 {
			if !placedLeft {
				left.Outbounds = append([]wire.OutboundTraffic(nil), b.Outbounds...)
				placedLeft = true
			} else {
				right.Outbounds = append([]wire.OutboundTraffic(nil), b.Outbounds...)
			}
		}
		if len(b.RuleHits) > 0 {
			if !placedLeft {
				left.RuleHits = append([]wire.RuleHit(nil), b.RuleHits...)
				placedLeft = true
			} else {
				right.RuleHits = append([]wire.RuleHit(nil), b.RuleHits...)
			}
		}
		if len(b.ConnEvents) > 0 {
			if !placedLeft {
				left.ConnEvents = append([]wire.ConnEvent(nil), b.ConnEvents...)
				placedLeft = true
			} else {
				right.ConnEvents = append([]wire.ConnEvent(nil), b.ConnEvents...)
			}
		}
		if len(b.NetSnapshots) > 0 {
			if !placedLeft {
				left.NetSnapshots = append([]wire.NetCounterSnapshot(nil), b.NetSnapshots...)
			} else {
				right.NetSnapshots = append([]wire.NetCounterSnapshot(nil), b.NetSnapshots...)
			}
		}
		return left, right, left.hasData() && right.hasData()
	}
	return trafficBatch{}, trafficBatch{}, false
}

// mergeTwoBatches 合并两个未发送批次，保留较早的时间桶（或同一桶时间），且校验不超限。
func mergeTwoBatches(a, b trafficBatch, lim BatchLimits) (trafficBatch, bool) {
	lim = lim.normalized()
	mergedTime := a.Time
	if mergedTime <= 0 || (b.Time > 0 && b.Time < mergedTime) {
		mergedTime = b.Time
	}
	mergedSeq := a.Seq
	if b.Seq > mergedSeq {
		mergedSeq = b.Seq
	}
	ev, dropped := mergeConnEventsBounded(a.ConnEvents, b.ConnEvents, a.ConnEventsDropped+b.ConnEventsDropped, lim.MaxConnEvents)
	m := trafficBatch{
		Seq:               mergedSeq,
		Time:              mergedTime,
		Items:             mergeWireItemsNoDrop(a.Items, b.Items),
		Forwards:          aggregateForwardsNoDrop(a.Forwards, b.Forwards),
		ConnEvents:        ev,
		ConnEventsDropped: dropped,
		Outbounds:         aggregateOutboundsNoDrop(a.Outbounds, b.Outbounds),
		RuleHits:          aggregateRuleHitsNoDrop(a.RuleHits, b.RuleHits),
		NetSnapshots:      mergeNetSnapshots(a.NetSnapshots, b.NetSnapshots),
	}
	if !batchWithinLimits(&m, lim) {
		return trafficBatch{}, false
	}
	return m, true
}

func mergeWireItemsNoDrop(a, b []wire.TrafficItem) []wire.TrafficItem {
	if len(a) == 0 {
		return append([]wire.TrafficItem(nil), b...)
	}
	if len(b) == 0 {
		return append([]wire.TrafficItem(nil), a...)
	}
	type key struct {
		uid int64
		tag string
	}
	agg := make(map[key]*wire.TrafficItem, len(a)+len(b))
	for _, list := range [][]wire.TrafficItem{a, b} {
		for _, it := range list {
			if it.Up == 0 && it.Down == 0 && it.PeakUpBps == 0 && it.PeakDownBps == 0 {
				continue
			}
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
	}
	out := make([]wire.TrafficItem, 0, len(agg))
	for _, v := range agg {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UserID != out[j].UserID {
			return out[i].UserID < out[j].UserID
		}
		return out[i].InboundTag < out[j].InboundTag
	})
	return out
}

// aggregateBatchGroup 将一组同一时间桶内的批次以 O(N) 单次遍历全量去重聚合，
// 并按各实体（用户+入站 / 转发 / 出站 / 规则命中）自身首次出现时间分拆输出批次，再交给 splitBatch 按条数与字节数切分（R-03 / T-04 / R5-04）。
// R5-04：绝不将小时中途才获授权的新用户/转发/出站/规则样本拉回同小时更早其他用户的采样时刻，避免主控按批次时间戳做授权校验时误拒合法流量。
func aggregateBatchGroup(group []trafficBatch, lim BatchLimits) []trafficBatch {
	if len(group) <= 1 {
		return append([]trafficBatch(nil), group...)
	}
	lim = lim.normalized()
	type itemKey struct {
		uid int64
		tag string
	}
	type timedItem struct {
		val       wire.TrafficItem
		firstTime int64
	}
	type timedFwd struct {
		val       wire.ForwardTraffic
		firstTime int64
	}
	type timedOut struct {
		val       wire.OutboundTraffic
		firstTime int64
	}
	type timedHit struct {
		count     uint64
		firstTime int64
	}
	itemAgg := make(map[itemKey]*timedItem)
	fwdAgg := make(map[int64]*timedFwd)
	outAgg := make(map[string]*timedOut)
	hitAgg := make(map[int64]*timedHit)
	var allNets []wire.NetCounterSnapshot
	var (
		earliestTime int64
		evs          []wire.ConnEvent
		dropped      uint64
	)
	updateFirst := func(cur, t int64) int64 {
		if t > 0 && (cur == 0 || t < cur) {
			return t
		}
		return cur
	}
	for _, b := range group {
		earliestTime = updateFirst(earliestTime, b.Time)
		for _, it := range b.Items {
			if it.Up == 0 && it.Down == 0 && it.PeakUpBps == 0 && it.PeakDownBps == 0 {
				continue
			}
			k := itemKey{uid: it.UserID, tag: it.InboundTag}
			if cur := itemAgg[k]; cur == nil {
				itemAgg[k] = &timedItem{val: it, firstTime: b.Time}
			} else {
				cur.firstTime = updateFirst(cur.firstTime, b.Time)
				cur.val.Up += it.Up
				cur.val.Down += it.Down
				if it.PeakUpBps > cur.val.PeakUpBps {
					cur.val.PeakUpBps = it.PeakUpBps
				}
				if it.PeakDownBps > cur.val.PeakDownBps {
					cur.val.PeakDownBps = it.PeakDownBps
				}
			}
		}
		for _, ft := range b.Forwards {
			if ft.Up == 0 && ft.Down == 0 {
				continue
			}
			if cur := fwdAgg[ft.ForwardID]; cur == nil {
				fwdAgg[ft.ForwardID] = &timedFwd{val: ft, firstTime: b.Time}
			} else {
				cur.firstTime = updateFirst(cur.firstTime, b.Time)
				cur.val.Up += ft.Up
				cur.val.Down += ft.Down
			}
		}
		dropped += b.ConnEventsDropped
		for _, ev := range b.ConnEvents {
			if len(evs) < lim.MaxConnEvents {
				evs = append(evs, ev)
			} else {
				dropped++
			}
		}
		for _, ob := range b.Outbounds {
			if ob.Tag == "" || (ob.Up == 0 && ob.Down == 0) {
				continue
			}
			if cur := outAgg[ob.Tag]; cur == nil {
				outAgg[ob.Tag] = &timedOut{val: ob, firstTime: b.Time}
			} else {
				cur.firstTime = updateFirst(cur.firstTime, b.Time)
				cur.val.Up += ob.Up
				cur.val.Down += ob.Down
			}
		}
		for _, rh := range b.RuleHits {
			if rh.Count == 0 {
				continue
			}
			if cur := hitAgg[rh.RuleID]; cur == nil {
				hitAgg[rh.RuleID] = &timedHit{count: rh.Count, firstTime: b.Time}
			} else {
				cur.firstTime = updateFirst(cur.firstTime, b.Time)
				cur.count += rh.Count
			}
		}
		if len(b.NetSnapshots) > 0 {
			allNets = append(allNets, b.NetSnapshots...)
		}
	}

	subByTime := make(map[int64]*trafficBatch)
	getSub := func(t int64) *trafficBatch {
		if t == 0 {
			t = earliestTime
		}
		if sb := subByTime[t]; sb != nil {
			return sb
		}
		sb := &trafficBatch{Time: t}
		subByTime[t] = sb
		return sb
	}
	for _, v := range itemAgg {
		sb := getSub(v.firstTime)
		sb.Items = append(sb.Items, v.val)
	}
	for _, v := range fwdAgg {
		sb := getSub(v.firstTime)
		sb.Forwards = append(sb.Forwards, v.val)
	}
	for _, v := range outAgg {
		sb := getSub(v.firstTime)
		sb.Outbounds = append(sb.Outbounds, v.val)
	}
	for rid, v := range hitAgg {
		sb := getSub(v.firstTime)
		sb.RuleHits = append(sb.RuleHits, wire.RuleHit{RuleID: rid, Count: v.count})
	}
	nets := compactNetSnapshotsPreservingResets(allNets)
	if len(evs) > 0 || dropped > 0 || len(nets) > 0 {
		sb := getSub(earliestTime)
		sb.ConnEvents = evs
		sb.ConnEventsDropped = dropped
		sb.NetSnapshots = nets
	}

	times := make([]int64, 0, len(subByTime))
	for t := range subByTime {
		times = append(times, t)
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })

	out := make([]trafficBatch, 0, len(times))
	for _, t := range times {
		sb := subByTime[t]
		if len(sb.Items) > 1 {
			sort.Slice(sb.Items, func(i, j int) bool {
				if sb.Items[i].UserID != sb.Items[j].UserID {
					return sb.Items[i].UserID < sb.Items[j].UserID
				}
				return sb.Items[i].InboundTag < sb.Items[j].InboundTag
			})
		}
		if len(sb.Forwards) > 1 {
			sort.Slice(sb.Forwards, func(i, j int) bool { return sb.Forwards[i].ForwardID < sb.Forwards[j].ForwardID })
		}
		if len(sb.Outbounds) > 1 {
			sort.Slice(sb.Outbounds, func(i, j int) bool { return sb.Outbounds[i].Tag < sb.Outbounds[j].Tag })
		}
		if len(sb.RuleHits) > 1 {
			sort.Slice(sb.RuleHits, func(i, j int) bool { return sb.RuleHits[i].RuleID < sb.RuleHits[j].RuleID })
		}
		out = append(out, splitBatch(*sb, lim)...)
	}
	return out
}

// coalesceTailBatches 在不触碰队头在途批次（batches[0]）的前提下，
// 当队列超过 maxBatches 时按「整小时时间桶 → 整天时间桶 → 全尾部」全量聚合再重切分，
// 确保即使活跃条目 > MaxItems 也能将队列压回有界上限，绝不丢弃计费字节（R-03 / H06 / M15）。
// 返回值 changed 表示尾部发生了合并（调用方须重排尾部 Seq 并执行 checkpoint 压缩）。
func coalesceTailBatches(batches []trafficBatch, maxBatches int, lim BatchLimits) ([]trafficBatch, bool) {
	if maxBatches < 2 || len(batches) <= maxBatches {
		return batches, false
	}
	lim = lim.normalized()
	head := batches[0]
	tail := append([]trafficBatch(nil), batches[1:]...)
	targetTail := maxBatches - 1
	changed := false

	// R2-03：仅允许合并同一 UTC 小时时间桶（t / 3600）内的样本，绝不跨小时/跨天/全尾部合并，
	// 确保主控按时间桶差分计费时在线逐批与离线压缩结果严格一致。
	bucketFns := []func(int64) int64{
		func(t int64) int64 { return t / 3600 }, // 同 UTC 小时整桶聚合
	}

	for _, bucketKey := range bucketFns {
		if len(tail) <= targetTail {
			break
		}
		// 按桶键分组（保持桶的首次出现时间顺序）
		type bucketGroup struct {
			key   int64
			items []trafficBatch
		}
		idxByKey := make(map[int64]int)
		groups := make([]bucketGroup, 0, len(tail))
		for _, b := range tail {
			k := bucketKey(b.Time)
			if idx, ok := idxByKey[k]; ok {
				groups[idx].items = append(groups[idx].items, b)
			} else {
				idxByKey[k] = len(groups)
				groups = append(groups, bucketGroup{key: k, items: []trafficBatch{b}})
			}
		}

		// 从最老的桶开始整桶聚合，直到总长度 <= targetTail
		curLen := len(tail)
		for i := range groups {
			if curLen <= targetTail {
				break
			}
			if len(groups[i].items) <= 1 {
				continue
			}
			before := len(groups[i].items)
			compacted := aggregateBatchGroup(groups[i].items, lim)
			if len(compacted) < before {
				groups[i].items = compacted
				curLen -= before - len(compacted)
				changed = true
			}
		}

		if changed {
			rebuilt := make([]trafficBatch, 0, curLen)
			for _, g := range groups {
				rebuilt = append(rebuilt, g.items...)
			}
			tail = rebuilt
		}
	}

	if !changed {
		return batches, false
	}
	out := make([]trafficBatch, 0, 1+len(tail))
	out = append(out, head)
	out = append(out, tail...)
	return out, true
}

func buildInputBatch(
	now time.Time,
	snap []stats.Item,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	dropped uint64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	netSnaps []wire.NetCounterSnapshot,
	lim BatchLimits,
) trafficBatch {
	evs, drp := mergeConnEventsBounded(nil, connEvents, dropped, lim.MaxConnEvents)
	return trafficBatch{
		Time:              now.Unix(),
		Items:             aggregateItemsNoDrop(nil, snap),
		Forwards:          aggregateForwardsNoDrop(nil, forwards),
		ConnEvents:        evs,
		ConnEventsDropped: drp,
		Outbounds:         aggregateOutboundsNoDrop(nil, outbounds),
		RuleHits:          aggregateRuleHitsNoDrop(nil, ruleHits),
		NetSnapshots:      mergeNetSnapshots(nil, netSnaps),
	}
}
