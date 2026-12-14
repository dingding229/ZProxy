package hub

import (
	"encoding/json"
	"errors"
	"sync"

	"zproxy/internal/wire"
)

const (
	logSubBufSize        = 64
	logRingMaxLines      = 1000
	defaultTailLines     = 200
	resubscribeTailLines = 20
	maxLogSubsPerStream  = 16
	maxLogSubsTotal      = 64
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

type logStream struct {
	subs map[uint64]chan LogEvent
	ring []string
	gen  uint64 // R5-16：单调递增订阅世代，防止旧退订 Follow=false 覆盖新首订阅 Follow=true
}

type logStreamCtrl struct {
	mu sync.Mutex // R5-16：按 (nodeID, source) 串行化 Follow=true / Follow=false 发送
}

// LogBroker 在主控侧对同一 (nodeID, source) 的多个 SSE 观看者复用一路 Agent logs.tail 推送；
// 最后一个观看者断开时自动向 Agent 发送 Follow=false。
type LogBroker struct {
	sendTail func(nodeID int64, req wire.LogsTail) error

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
		sendTail: sendTail,
		streams:  make(map[logStreamKey]*logStream),
		ctrls:    make(map[logStreamKey]*logStreamCtrl),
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
			subs: make(map[uint64]chan LogEvent),
			gen:  b.streamGen,
		}
		b.streams[key] = st
	}
	b.nextID++
	subID := b.nextID
	streamGen := st.gen

	if exists && len(st.ring) > 0 {
		start := 0
		if len(st.ring) > lines {
			start = len(st.ring) - lines
		}
		replay := append([]string(nil), st.ring[start:]...)
		chunk := wire.LogsChunk{Source: source, Lines: replay}
		raw, _ := json.Marshal(chunk)
		// 在把 ch 注册到 st.subs 之前先写入缓冲的回放日志，避免与 NodeDisconnected 并发关闭 ch 导致 send on closed channel panic。
		ch <- LogEvent{Chunk: chunk, JSON: raw}
	}
	st.subs[subID] = ch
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
				delete(b.streams, key)
				for id, peerCh := range cur.subs {
					delete(cur.subs, id)
					if id != subID {
						close(peerCh)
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
				if c, ok := cur.subs[subID]; ok {
					delete(cur.subs, subID)
					close(c)
				}
				if len(cur.subs) == 0 {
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

// Publish 将 Agent 推送的 LogsChunk 广播给当前所有订阅者。
func (b *LogBroker) Publish(nodeID int64, chunk wire.LogsChunk) {
	if len(chunk.Lines) == 0 {
		return
	}
	key := logStreamKey{nodeID: nodeID, source: chunk.Source}

	b.mu.Lock()
	st, ok := b.streams[key]
	if !ok || len(st.subs) == 0 {
		b.mu.Unlock()
		return
	}
	st.ring = append(st.ring, chunk.Lines...)
	if len(st.ring) > logRingMaxLines {
		trimmed := make([]string, logRingMaxLines)
		copy(trimmed, st.ring[len(st.ring)-logRingMaxLines:])
		st.ring = trimmed
	}
	linesCopy := append([]string(nil), chunk.Lines...)
	cp := wire.LogsChunk{Source: chunk.Source, Lines: linesCopy}
	raw, _ := json.Marshal(cp)
	ev := LogEvent{Chunk: cp, JSON: raw}
	for _, ch := range st.subs {
		select {
		case ch <- ev:
		default:
		}
	}
	b.mu.Unlock()
}

// ResubscribeNode 在新 Agent 会话替换旧会话（如平滑升级）时，把该节点所有活跃日志订阅重新派发给新会话（B07）。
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
		b.mu.Unlock()
		if stillActive {
			_ = b.sendTail(nodeID, wire.LogsTail{
				Source: item.key.source,
				Lines:  resubscribeTailLines,
				Follow: true,
			})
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
		for subID, ch := range st.subs {
			delete(st.subs, subID)
			close(ch)
		}
		delete(b.streams, key)
	}
	b.mu.Unlock()
}

// CloseAll 关闭所有节点的全部活跃日志订阅（用于 Hub 关闭或数据库恢复后重置）。
func (b *LogBroker) CloseAll() {
	b.mu.Lock()
	for key, st := range b.streams {
		for subID, ch := range st.subs {
			delete(st.subs, subID)
			close(ch)
		}
		delete(b.streams, key)
	}
	b.mu.Unlock()
}

// SubscribeLogEvents 订阅指定节点的预编码日志事件流（SSE 零重复 JSON 序列化）。
func (h *Hub) SubscribeLogEvents(nodeID int64, source string, lines int) (<-chan LogEvent, func(), error) {
	return h.logBroker.SubscribeEvents(nodeID, source, lines)
}
