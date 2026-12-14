package hub

import (
	"encoding/json"
	"errors"
	"sync"
	"time"

	"zproxy/internal/wire"
)

const (
	logSubBufSize               = 64
	logRingMaxLines             = 1000
	defaultTailLines            = 200
	resubscribeTailLines        = 20
	maxLogSubsPerStream         = 16
	maxLogSubsTotal             = 64
	defaultLegacyHistoryWindow  = 150 * time.Millisecond
	defaultHistorySafetyTimeout = 2 * time.Second
)

// ErrTooManyLogSubscribers 表示实时日志订阅数达到上限。
var ErrTooManyLogSubscribers = errors.New("hub: too many log subscribers")

type logStreamKey struct {
	nodeID int64
	source string
}

// LogEvent 是广播给 SSE 订阅者的日志事件，包含预编码好的 JSON 负载（多观看者只编码一次）。
type LogEvent struct {
	Chunk wire.LogsChunk
	JSON  []byte
}

type logSub struct {
	ch           chan LogEvent
	wantLines    int  // FIX107-B N08：每个订阅者独立请求的历史行数
	needInitHist bool // 首次历史回放前为 true，收到首批历史块时按 wantLines 截取尾段
}

type logStream struct {
	subs                 map[uint64]*logSub
	ring                 []string
	gen                  uint64      // R5-16：单调递增订阅世代，防止旧退订 Follow=false 覆盖新首订阅 Follow=true
	initHistPending      bool        // FIX-LOGHIST：是否正在累积初始多块历史回放
	histTimer            *time.Timer // FIX-LOGHIST：旧 Agent 无 history_done 时的兜底完成计时器（受 b.mu 保护）
	awaitingResubOverlap bool        // FIX107-B N09：会话接管重派发后的首个回放块做后缀-前缀去重，避免重复回放已看日志
}

type logStreamCtrl struct {
	mu sync.Mutex // R5-16：按 (nodeID, source) 串行化 Follow=true / Follow=false 发送
}

// LogBroker 在主控侧对同一 (nodeID, source) 的多个 SSE 观看者复用一路 Agent logs.tail 推送；
// 最后一个观看者断开时自动向 Agent 发送 Follow=false。
type LogBroker struct {
	sendTail func(nodeID int64, req wire.LogsTail) error

	legacyHistoryWindow  time.Duration
	historySafetyTimeout time.Duration

	mu        sync.Mutex
	nextID    uint64
	streamGen uint64
	streams   map[logStreamKey]*logStream

	ctrlMu sync.Mutex
	ctrls  map[logStreamKey]*logStreamCtrl
}

// NewLogBroker 创建日志广播器。
func NewLogBroker(sendTail func(nodeID int64, req wire.LogsTail) error) *LogBroker {
	return &LogBroker{
		sendTail:             sendTail,
		legacyHistoryWindow:  defaultLegacyHistoryWindow,
		historySafetyTimeout: defaultHistorySafetyTimeout,
		streams:              make(map[logStreamKey]*logStream),
		ctrls:                make(map[logStreamKey]*logStreamCtrl),
	}
}

func (b *LogBroker) legacyHistoryWindowOrDefault() time.Duration {
	if b.legacyHistoryWindow > 0 {
		return b.legacyHistoryWindow
	}
	return defaultLegacyHistoryWindow
}

func (b *LogBroker) historySafetyTimeoutOrDefault() time.Duration {
	if b.historySafetyTimeout > 0 {
		return b.historySafetyTimeout
	}
	return defaultHistorySafetyTimeout
}

func stopHistTimerLocked(st *logStream) {
	if st.histTimer != nil {
		st.histTimer.Stop()
		st.histTimer = nil
	}
}

func (b *LogBroker) armHistTimerLocked(key logStreamKey, st *logStream, delay time.Duration) {
	stopHistTimerLocked(st)
	gen := st.gen
	st.histTimer = time.AfterFunc(delay, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		cur, ok := b.streams[key]
		if !ok || cur != st || cur.gen != gen || !cur.initHistPending {
			return
		}
		b.flushInitHistoryLocked(cur, key.source)
	})
}

func (b *LogBroker) flushInitHistoryLocked(st *logStream, source string) {
	stopHistTimerLocked(st)
	st.initHistPending = false
	if len(st.ring) == 0 {
		for _, sub := range st.subs {
			sub.needInitHist = false
		}
		return
	}
	var fullEv LogEvent
	var fullEncoded bool
	var slicedCache map[int]LogEvent
	for _, sub := range st.subs {
		if !sub.needInitHist {
			continue
		}
		sub.needInitHist = false
		var ev LogEvent
		if len(st.ring) > sub.wantLines {
			if slicedCache == nil {
				slicedCache = make(map[int]LogEvent)
			}
			if cached, hit := slicedCache[sub.wantLines]; hit {
				ev = cached
			} else {
				tail := append([]string(nil), st.ring[len(st.ring)-sub.wantLines:]...)
				cp := wire.LogsChunk{Source: source, Lines: tail}
				raw, _ := json.Marshal(cp)
				ev = LogEvent{Chunk: cp, JSON: raw}
				slicedCache[sub.wantLines] = ev
			}
		} else {
			if !fullEncoded {
				linesCopy := append([]string(nil), st.ring...)
				cp := wire.LogsChunk{Source: source, Lines: linesCopy}
				raw, _ := json.Marshal(cp)
				fullEv = LogEvent{Chunk: cp, JSON: raw}
				fullEncoded = true
			}
			ev = fullEv
		}
		select {
		case sub.ch <- ev:
		default:
		}
	}
}

func (b *LogBroker) streamCtrl(key logStreamKey) *logStreamCtrl {
	b.ctrlMu.Lock()
	defer b.ctrlMu.Unlock()
	if b.ctrls == nil {
		b.ctrls = make(map[logStreamKey]*logStreamCtrl)
	}
	c, ok := b.ctrls[key]
	if !ok {
		c = &logStreamCtrl{}
		b.ctrls[key] = c
	}
	return c
}

// SubscribeEvents 订阅指定节点与日志源的实时日志事件（附带预编码 JSON，供 SSE 零重复序列化）。
func (b *LogBroker) SubscribeEvents(nodeID int64, source string, lines int) (<-chan LogEvent, func(), error) {
	if lines <= 0 {
		lines = defaultTailLines
	}
	if lines > logRingMaxLines {
		lines = logRingMaxLines
	}

	key := logStreamKey{nodeID: nodeID, source: source}
	ch := make(chan LogEvent, logSubBufSize)

	b.mu.Lock()
	totalSubs := 0
	for _, s := range b.streams {
		totalSubs += len(s.subs)
	}
	if totalSubs >= maxLogSubsTotal {
		b.mu.Unlock()
		return nil, nil, ErrTooManyLogSubscribers
	}
	st, exists := b.streams[key]
	if exists && len(st.subs) >= maxLogSubsPerStream {
		b.mu.Unlock()
		return nil, nil, ErrTooManyLogSubscribers
	}
	if !exists {
		b.streamGen++
		st = &logStream{
			subs:            make(map[uint64]*logSub),
			gen:             b.streamGen,
			initHistPending: true,
		}
		b.streams[key] = st
	}
	b.nextID++
	subID := b.nextID
	streamGen := st.gen

	needInitHist := st.initHistPending
	if exists && !st.initHistPending && len(st.ring) > 0 {
		start := 0
		if len(st.ring) > lines {
			start = len(st.ring) - lines
		}
		replay := append([]string(nil), st.ring[start:]...)
		chunk := wire.LogsChunk{Source: source, Lines: replay}
		raw, _ := json.Marshal(chunk)
		// 在把 ch 注册到 st.subs 之前先写入缓冲的回放日志，避免与 NodeDisconnected 并发关闭 ch 导致 send on closed channel panic。
		ch <- LogEvent{Chunk: chunk, JSON: raw}
		needInitHist = false
	}
	st.subs[subID] = &logSub{
		ch:           ch,
		wantLines:    lines,
		needInitHist: needInitHist,
	}
	isFirst := !exists
	b.mu.Unlock()

	if isFirst && b.sendTail != nil {
		ctrl := b.streamCtrl(key)
		ctrl.mu.Lock()
		// R5-16：获取串行锁后核对世代，避免流已被断开/替换后发送过期的 Follow=true。
		b.mu.Lock()
		cur, stillActive := b.streams[key]
		sameGen := stillActive && cur == st && cur.gen == streamGen
		b.mu.Unlock()
		if !sameGen {
			ctrl.mu.Unlock()
			return nil, nil, errors.New("hub: log stream closed before start")
		}
		// B18：首次订阅统一向 Agent 预取最大历史窗口（logRingMaxLines），
		// 确保后续以更大 lines 加入的订阅者也能从 ring 拿到其请求的完整历史行数。
		err := b.sendTail(nodeID, wire.LogsTail{
			Source: source,
			Lines:  logRingMaxLines,
			Follow: true,
		})
		if err != nil {
			b.mu.Lock()
			if cur, ok := b.streams[key]; ok && cur == st && cur.gen == streamGen {
				stopHistTimerLocked(cur)
				delete(b.streams, key)
				for id, peer := range cur.subs {
					delete(cur.subs, id)
					if id != subID {
						close(peer.ch)
					}
				}
			}
			b.mu.Unlock()
			ctrl.mu.Unlock()
			return nil, nil, err
		}
		ctrl.mu.Unlock()
	}

	var unsubOnce sync.Once
	unsub := func() {
		unsubOnce.Do(func() {
			sendStop := false
			var stopGen uint64
			b.mu.Lock()
			if cur, ok := b.streams[key]; ok && cur == st && cur.gen == streamGen {
				if sub, ok := cur.subs[subID]; ok {
					delete(cur.subs, subID)
					close(sub.ch)
				}
				if len(cur.subs) == 0 {
					stopHistTimerLocked(cur)
					delete(b.streams, key)
					sendStop = true
					stopGen = cur.gen
				}
			}
			b.mu.Unlock()

			if sendStop && b.sendTail != nil {
				ctrl := b.streamCtrl(key)
				ctrl.mu.Lock()
				// R5-16：发送 Follow=false 前复核是否有更新世代的订阅已启动，防止旧 stop 后到覆盖新 Follow=true。
				b.mu.Lock()
				cur, hasNewer := b.streams[key]
				superseded := hasNewer && cur.gen > stopGen
				b.mu.Unlock()
				if !superseded {
					_ = b.sendTail(nodeID, wire.LogsTail{
						Source: source,
						Follow: false,
					})
				}
				ctrl.mu.Unlock()
			}
		})
	}
	return ch, unsub, nil
}

// dedupOverlapLines 去除会话接管重派发回放块头部与现有 ring 尾部重叠的日志行（FIX107-B N09）。
func dedupOverlapLines(ring, incoming []string) []string {
	if len(ring) == 0 || len(incoming) == 0 {
		return incoming
	}
	maxOverlap := len(incoming)
	if len(ring) < maxOverlap {
		maxOverlap = len(ring)
	}
	for k := maxOverlap; k > 0; k-- {
		match := true
		ringStart := len(ring) - k
		for i := 0; i < k; i++ {
			if ring[ringStart+i] != incoming[i] {
				match = false
				break
			}
		}
		if match {
			return incoming[k:]
		}
	}
	return incoming
}

// Publish 将 Agent 推送的 LogsChunk 广播给当前所有订阅者。
// 首次预取的大窗口历史按多块完整累积进 ring，待 history_done（或旧 Agent 短超时/满窗兜底）后，
// 再按每个订阅者自己请求的 wantLines 尾段回放（FIX-LOGHIST / N08 / B18）；
// 会话接管重派发后的回放块先与 ring 尾部去重，避免重复回放已看过的日志（FIX107-B N09）。
func (b *LogBroker) Publish(nodeID int64, chunk wire.LogsChunk) {
	if len(chunk.Lines) == 0 && !chunk.HistoryDone {
		return
	}
	key := logStreamKey{nodeID: nodeID, source: chunk.Source}

	b.mu.Lock()
	st, ok := b.streams[key]
	if !ok || len(st.subs) == 0 {
		b.mu.Unlock()
		return
	}

	if st.initHistPending {
		if len(chunk.Lines) > 0 {
			st.ring = append(st.ring, chunk.Lines...)
			if len(st.ring) > logRingMaxLines {
				trimmed := make([]string, logRingMaxLines)
				copy(trimmed, st.ring[len(st.ring)-logRingMaxLines:])
				st.ring = trimmed
			}
		}
		switch {
		case chunk.HistoryDone:
			b.flushInitHistoryLocked(st, chunk.Source)
		case chunk.History:
			b.armHistTimerLocked(key, st, b.historySafetyTimeoutOrDefault())
		default:
			if len(st.ring) >= logRingMaxLines {
				b.flushInitHistoryLocked(st, chunk.Source)
			} else {
				b.armHistTimerLocked(key, st, b.legacyHistoryWindowOrDefault())
			}
		}
		b.mu.Unlock()
		return
	}

	if len(chunk.Lines) == 0 {
		if chunk.HistoryDone {
			st.awaitingResubOverlap = false
		}
		b.mu.Unlock()
		return
	}

	incoming := chunk.Lines
	if st.awaitingResubOverlap {
		if !chunk.History || chunk.HistoryDone {
			st.awaitingResubOverlap = false
		}
		incoming = dedupOverlapLines(st.ring, incoming)
		if len(incoming) == 0 {
			b.mu.Unlock()
			return
		}
	}
	st.ring = append(st.ring, incoming...)
	if len(st.ring) > logRingMaxLines {
		trimmed := make([]string, logRingMaxLines)
		copy(trimmed, st.ring[len(st.ring)-logRingMaxLines:])
		st.ring = trimmed
	}

	linesCopy := append([]string(nil), incoming...)
	cp := wire.LogsChunk{Source: chunk.Source, Lines: linesCopy}
	raw, _ := json.Marshal(cp)
	ev := LogEvent{Chunk: cp, JSON: raw}
	for _, sub := range st.subs {
		select {
		case sub.ch <- ev:
		default:
		}
	}
	b.mu.Unlock()
}

// ResubscribeNode 在新 Agent 会话替换旧会话（如平滑升级）时，把该节点所有活跃日志订阅重新派发给新会话（B07 / FIX107-B N09）。
// 重派发失败时立即关闭对应流通知前端重连；成功时标记去重边界，避免向存量观察者重复回放已看过的日志。
func (b *LogBroker) ResubscribeNode(nodeID int64) {
	if b.sendTail == nil {
		return
	}
	type activeTarget struct {
		key logStreamKey
		st  *logStream
		gen uint64
	}
	b.mu.Lock()
	var targets []activeTarget
	for key, st := range b.streams {
		if key.nodeID != nodeID || len(st.subs) == 0 {
			continue
		}
		targets = append(targets, activeTarget{key: key, st: st, gen: st.gen})
	}
	b.mu.Unlock()

	for _, item := range targets {
		ctrl := b.streamCtrl(item.key)
		ctrl.mu.Lock()
		b.mu.Lock()
		cur, ok := b.streams[item.key]
		stillActive := ok && cur == item.st && cur.gen == item.gen && len(cur.subs) > 0
		tailLines := resubscribeTailLines
		if stillActive && cur.initHistPending {
			tailLines = logRingMaxLines
		}
		b.mu.Unlock()
		if stillActive {
			err := b.sendTail(nodeID, wire.LogsTail{
				Source: item.key.source,
				Lines:  tailLines,
				Follow: true,
			})
			b.mu.Lock()
			if cur2, ok2 := b.streams[item.key]; ok2 && cur2 == item.st && cur2.gen == item.gen {
				if err != nil {
					stopHistTimerLocked(cur2)
					delete(b.streams, item.key)
					for subID, sub := range cur2.subs {
						delete(cur2.subs, subID)
						close(sub.ch)
					}
				} else if !cur2.initHistPending {
					cur2.awaitingResubOverlap = true
				}
			}
			b.mu.Unlock()
		}
		ctrl.mu.Unlock()
	}
}

// NodeDisconnected 在 Agent 断开连接时关闭该节点所有活跃日志订阅。
func (b *LogBroker) NodeDisconnected(nodeID int64) {
	b.mu.Lock()
	for key, st := range b.streams {
		if key.nodeID != nodeID {
			continue
		}
		stopHistTimerLocked(st)
		for subID, sub := range st.subs {
			delete(st.subs, subID)
			close(sub.ch)
		}
		delete(b.streams, key)
	}
	b.mu.Unlock()
}

// CloseAll 关闭所有节点的全部活跃日志订阅（用于 Hub 关闭或数据库恢复后重置）。
func (b *LogBroker) CloseAll() {
	b.mu.Lock()
	for key, st := range b.streams {
		stopHistTimerLocked(st)
		for subID, sub := range st.subs {
			delete(st.subs, subID)
			close(sub.ch)
		}
		delete(b.streams, key)
	}
	b.mu.Unlock()
}

// SubscribeLogEvents 订阅指定节点的预编码日志事件流（SSE 零重复 JSON 序列化）。
func (h *Hub) SubscribeLogEvents(nodeID int64, source string, lines int) (<-chan LogEvent, func(), error) {
	return h.logBroker.SubscribeEvents(nodeID, source, lines)
}
