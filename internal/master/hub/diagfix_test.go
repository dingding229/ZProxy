package hub

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/wire"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *lockedBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func TestDiagfixA1_LateRPCResponseLoggedDebugNotWarn(t *testing.T) {
	var logBuf lockedBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	h := &Hub{
		log: logger,
		now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		},
		baseCtx:       context.Background(),
		sendQueueSize: 16,
		sessions:      make(map[int64]*session),
		states:        make(map[int64]*nodeState),
		onlineUsers:   make(map[int64]nodeOnlineEntry),
		nodeAuthGen:   make(map[int64]uint64),
	}
	sess := newSession(h, 2, "Tencent GZ", "1.2.3.4", "", "", nil, now)
	h.sessions[2] = sess

	// 1. 发起短超时 Request，超时后 reqID 应进入 expiredPending
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := h.Request(ctx, 2, wire.TypeConnList, wire.ConnList{UserID: 1})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	// 取出已发送的请求 ID
	var sentRaw []byte
	select {
	case sentRaw = <-sess.sendCh:
	default:
		t.Fatalf("expected conn.list frame in sendCh")
	}
	sentEnv, err := wire.Decode(sentRaw)
	if err != nil || sentEnv.ID == "" {
		t.Fatalf("decode sent env: %v id=%q", err, sentEnv.ID)
	}

	// 2. 推进时钟 250ms 后，迟到响应到达 -> 命中 consumeExpiredPending，应记录 DEBUG 且无 WARN
	nowMu.Lock()
	now = now.Add(250 * time.Millisecond)
	nowMu.Unlock()

	lateEnv := wire.Envelope{Type: wire.TypeConnListResp, ID: sentEnv.ID}
	if sess.deliverPending(lateEnv) {
		t.Fatalf("expired request should not be delivered to pending")
	}
	lateDur, ok := sess.consumeExpiredPending(lateEnv)
	if !ok {
		t.Fatalf("expected consumeExpiredPending to match %q", sentEnv.ID)
	}
	if lateDur != 250*time.Millisecond {
		t.Fatalf("lateDur = %v, want 250ms", lateDur)
	}

	// 3. 即使 expiredPending 已淘汰，所有 .resp 后缀响应在 handleMessage default 分支也只记 DEBUG，不报 WARN/unknown
	logBuf.Reset()
	sess.handleMessage(wire.Envelope{Type: wire.TypeConnListResp, ID: "r-evicted-99"})
	out := logBuf.String()
	if strings.Contains(out, "level=WARN") || strings.Contains(out, "ignoring unknown") {
		t.Fatalf("late .resp should not log WARN/unknown, got: %s", out)
	}
	if !strings.Contains(out, "late rpc response dropped") {
		t.Fatalf("expected debug log 'late rpc response dropped', got: %s", out)
	}

	// 4. 真正未知的消息类型仍然报 WARN
	logBuf.Reset()
	sess.handleMessage(wire.Envelope{Type: wire.Type("totally.unknown.msg")})
	out = logBuf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "ignoring unknown agent message type") {
		t.Fatalf("truly unknown message type should still log WARN, got: %s", out)
	}
}

func TestDiagfixB1_MasterWSDisconnectClassification(t *testing.T) {
	var logBuf lockedBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	h := &Hub{
		log: logger,
		now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		},
		baseCtx:       context.Background(),
		sendQueueSize: 16,
		sessions:      make(map[int64]*session),
		states:        make(map[int64]*nodeState),
		onlineUsers:   make(map[int64]nodeOnlineEntry),
		nodeAuthGen:   make(map[int64]uint64),
	}

	// 1. 优雅关闭（StatusGoingAway）记 INFO 且不计入频繁断线
	s0 := newSession(h, 10, "node-a", "1.2.3.4", "", "", nil, now)
	h.logWSDisconnect(s0, "read", websocket.CloseError{Code: websocket.StatusGoingAway, Reason: "agent shutting down"})
	if strings.Contains(logBuf.String(), "level=WARN") {
		t.Fatalf("graceful close must not log WARN: %s", logBuf.String())
	}

	// 2. 1 小时内前 6 次瞬断记 INFO，且同一会话的 read+write 双报错只计数一次
	logBuf.Reset()
	for i := 0; i < 6; i++ {
		nowMu.Lock()
		now = now.Add(time.Minute)
		nowMu.Unlock()
		s := newSession(h, 10, "node-a", "1.2.3.4", "", "", nil, now)
		h.logWSDisconnect(s, "read", errors.New("EOF"))
		h.logWSDisconnect(s, "write", errors.New("broken pipe"))
	}
	if strings.Contains(logBuf.String(), "level=WARN") {
		t.Fatalf("first 6 transient disconnects within 1h must be INFO only, got: %s", logBuf.String())
	}

	// 3. 第 7 次瞬断达到阈值（>6），升级为 WARN 并包含重连次数与最近原因
	logBuf.Reset()
	nowMu.Lock()
	now = now.Add(time.Minute)
	nowMu.Unlock()
	s7 := newSession(h, 10, "node-a", "1.2.3.4", "", "", nil, now)
	h.logWSDisconnect(s7, "read", errors.New("connection reset by peer"))
	out := logBuf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "过去 1 小时重连 7 次") || !strings.Contains(out, "connection reset by peer") {
		t.Fatalf("7th disconnect within 1h should escalate to WARN with count and reason, got: %s", out)
	}
}

func TestFix107_B16_SustainedOfflineEscalatesAndCancelsOnReconnect(t *testing.T) {
	var logBuf lockedBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	h := &Hub{
		log:              logger,
		now:              func() time.Time { return now },
		baseCtx:          context.Background(),
		sendQueueSize:    16,
		offlineWarnDelay: 60 * time.Millisecond,
		sessions:         make(map[int64]*session),
		states:           make(map[int64]*nodeState),
		onlineUsers:      make(map[int64]nodeOnlineEntry),
		nodeAuthGen:      make(map[int64]uint64),
	}

	// 1. 单次非优雅断线后持续离线超过阈值 -> 延迟复核触发 WARN
	s1 := newSession(h, 20, "node-offline", "1.2.3.4", "", "", nil, now)
	h.logWSDisconnect(s1, "read", errors.New("EOF"))
	if strings.Contains(logBuf.String(), "level=WARN") {
		t.Fatalf("immediate single disconnect should be INFO, got: %s", logBuf.String())
	}
	time.Sleep(110 * time.Millisecond)
	out := logBuf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "agent offline for") || !strings.Contains(out, "EOF") {
		t.Fatalf("sustained offline after single disconnect must escalate to WARN, got: %s", out)
	}

	// 2. 单次非优雅断线后在阈值内重连 -> 取消定时器，不触发 WARN
	logBuf.Reset()
	s2 := newSession(h, 21, "node-quick-reconnect", "1.2.3.5", "", "", nil, now)
	h.logWSDisconnect(s2, "read", errors.New("connection reset by peer"))
	time.Sleep(15 * time.Millisecond)
	s2New := newSession(h, 21, "node-quick-reconnect", "1.2.3.5", "", "", nil, now)
	if !h.registerSession(s2New) {
		t.Fatalf("registerSession failed")
	}
	time.Sleep(110 * time.Millisecond)
	if strings.Contains(logBuf.String(), "level=WARN") {
		t.Fatalf("reconnected node must cancel offline warn timer, got: %s", logBuf.String())
	}
}
