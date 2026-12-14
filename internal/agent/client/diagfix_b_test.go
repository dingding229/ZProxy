package client

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestDiagfixB1_AgentWSDisconnectTracker(t *testing.T) {
	// 1. 优雅关闭识别
	if !isGracefulWSClose(websocket.CloseError{Code: websocket.StatusGoingAway, Reason: "master shutting down"}) {
		t.Fatalf("StatusGoingAway should be treated as graceful close")
	}
	if !isGracefulWSClose(errors.New(`received close frame: status = StatusGoingAway and reason = "master shutting down"`)) {
		t.Fatalf("master shutting down text should be treated as graceful close")
	}
	if isGracefulWSClose(errors.New("failed to get reader: failed to read frame header: EOF")) {
		t.Fatalf("EOF should not be treated as graceful close")
	}

	// 2. 短断重连（< 60s 且 1 小时内 <= 6 次）-> info（warn=false）
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	tr := newWSDisconnectTracker(60*time.Second, time.Hour, 6, func() time.Time { return now })

	for i := 1; i <= 6; i++ {
		warn, _, cnt := tr.RecordDisconnect(errors.New("EOF"))
		if warn {
			t.Fatalf("disconnect #%d within grace window should not warn", i)
		}
		if cnt != i {
			t.Fatalf("disconnect #%d count = %d, want %d", i, cnt, i)
		}
		// 5 秒后重连成功
		now = now.Add(5 * time.Second)
		tr.MarkConnected()
		now = now.Add(2 * time.Minute)
	}

	// 3. 第 7 次在 1 小时内触发频繁重连 WARN
	warn, msg, cnt := tr.RecordDisconnect(errors.New("connection reset by peer"))
	if !warn {
		t.Fatalf("7th disconnect within 1h should warn")
	}
	if cnt != 7 || !strings.Contains(msg, "过去 1 小时重连 7 次") {
		t.Fatalf("unexpected warn msg=%q cnt=%d", msg, cnt)
	}

	// 4. 超过 1 小时窗口后重置，再测持续离线超过 60s 触发 WARN
	now = now.Add(65 * time.Minute)
	tr.MarkConnected()
	warn, _, cnt = tr.RecordDisconnect(errors.New("dial timeout"))
	if warn || cnt != 1 {
		t.Fatalf("first disconnect after 1h reset: warn=%v cnt=%d, want false/1", warn, cnt)
	}
	now = now.Add(65 * time.Second)
	warn, msg, _ = tr.RecordDisconnect(errors.New("dial timeout"))
	if !warn || !strings.Contains(msg, "master connection lost for") {
		t.Fatalf("sustained offline > 60s should warn, got warn=%v msg=%q", warn, msg)
	}
}
