package hub

import (
	"encoding/json"
	"sync"

	"zproxy/internal/wire"
)

const (
	logSubBufSize    = 64
	logRingMaxLines  = 1000
	defaultTailLines = 200
)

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
}

// LogBroker 在主控侧对同一 (nodeID, source) 的多个 SSE 观看者复用一路 Agent logs.tail 推送；
// 最后一个观看者断开时自动向 Agent 发送 Follow=false。
type LogBroker struct {
	sendTail func(nodeID int64, req wire.LogsTail) error

	mu      sync.Mutex
	nextID  uint64
	streams map[logStreamKey]*logStream
}

// NewLogBroker 创建日志广播器。
func NewLogBroker(sendTail func(nodeID int64, req wire.LogsTail) error) *LogBroker {
	return &LogBroker{
		sendTail: sendTail,
		streams:  make(map[logStreamKey]*logStream),
	}
}

// Subscribe 订阅指定节点与日志源的实时日志。返回接收 channel 与取消订阅函数。
func (b *LogBroker) Subscribe(nodeID int64, source string, lines int) (<-chan wire.LogsChunk, func(), error) {
	evCh, unsub, err := b.SubscribeEvents(nodeID, source, lines)
	if err != nil {
		return nil, nil, err
	}
	out := make(chan wire.LogsChunk, logSubBufSize)
	go func() {
		defer close(out)
		for ev := range evCh {
			out <- ev.Chunk
		}
	}()
	return out, unsub, nil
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
	st, exists := b.streams[key]
	if !exists {
		st = &logStream{subs: make(map[uint64]chan LogEvent)}
		b.streams[key] = st
	}
	b.nextID++
	subID := b.nextID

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
		if err := b.sendTail(nodeID, wire.LogsTail{
			Source: source,
			Lines:  lines,
			Follow: true,
		}); err != nil {
			b.mu.Lock()
			if cur, ok := b.streams[key]; ok {
				if _, stillThere := cur.subs[subID]; stillThere {
					delete(cur.subs, subID)
				}
				if len(cur.subs) == 0 {
					delete(b.streams, key)
				}
			}
			b.mu.Unlock()
			return nil, nil, err
		}
	}

	var unsubOnce sync.Once
	unsub := func() {
		unsubOnce.Do(func() {
			sendStop := false
			b.mu.Lock()
			if cur, ok := b.streams[key]; ok {
				if c, ok := cur.subs[subID]; ok {
					delete(cur.subs, subID)
					close(c)
				}
				if len(cur.subs) == 0 {
					delete(b.streams, key)
					sendStop = true
				}
			}
			b.mu.Unlock()

			if sendStop && b.sendTail != nil {
				_ = b.sendTail(nodeID, wire.LogsTail{
					Source: source,
					Follow: false,
				})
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

// SubscribeLogs 订阅指定节点的实时日志流（SSE 接口使用）。
func (h *Hub) SubscribeLogs(nodeID int64, source string, lines int) (<-chan wire.LogsChunk, func(), error) {
	return h.logBroker.Subscribe(nodeID, source, lines)
}

// SubscribeLogEvents 订阅指定节点的预编码日志事件流（SSE 零重复 JSON 序列化）。
func (h *Hub) SubscribeLogEvents(nodeID int64, source string, lines int) (<-chan LogEvent, func(), error) {
	return h.logBroker.SubscribeEvents(nodeID, source, lines)
}
