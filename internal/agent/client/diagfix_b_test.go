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

	// 2. 短断重连（< 60s 且 1 小时内 <= 6 次）-> info（warn=false），恢复时 MarkConnected 返回 recovered=true
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	tr := newWSDisconnectTracker(60*time.Second, time.Hour, 6, func() time.Time { return now })

	for i := 1; i <= 6; i++ {
		warn, _, cnt, retries := tr.RecordDisconnect(true, errors.New("EOF"))
		if warn {
			t.Fatalf("disconnect #%d within grace window should not warn", i)
		}
		if cnt != i || retries != 0 {
			t.Fatalf("disconnect #%d count=%d retries=%d, want %d/0", i, cnt, retries, i)
		}
		// 5 秒后重连成功
		now = now.Add(5 * time.Second)
		recovered, offDur, gotRetries := tr.MarkConnected()
		if !recovered || offDur != 5*time.Second || gotRetries != 0 {
			t.Fatalf("MarkConnected #%d: recovered=%v offDur=%v retries=%d", i, recovered, offDur, gotRetries)
		}
		now = now.Add(2 * time.Minute)
	}

	// 3. 第 7 次成功会话断开触发频繁重连 WARN，且 5 分钟内受限频不重复刷屏
	warn, msg, cnt, _ := tr.RecordDisconnect(true, errors.New("connection reset by peer"))
	if !warn {
		t.Fatalf("7th disconnect within 1h should warn")
	}
	if cnt != 7 || !strings.Contains(msg, "过去 1 小时重连 7 次") {
		t.Fatalf("unexpected warn msg=%q cnt=%d", msg, cnt)
	}
	now = now.Add(10 * time.Second)
	tr.MarkConnected()
	now = now.Add(10 * time.Second)
	warnAgain, _, cnt8, _ := tr.RecordDisconnect(true, errors.New("EOF"))
	if warnAgain || cnt8 != 8 {
		t.Fatalf("8th disconnect within 5m cooldown should be rate-limited: warn=%v cnt=%d", warnAgain, cnt8)
	}

	// 4. FIX107-B17：离线期间连续拨号失败（wasConnected=false）不虚增 sessionDisconnects，
	// 持续离线超过 60s 仅告警一次（5 分钟限频），恢复连接后返回累计拨号次数。
	now = now.Add(65 * time.Minute)
	tr.MarkConnected()
	warn, _, cnt, retries := tr.RecordDisconnect(true, errors.New("EOF"))
	if warn || cnt != 1 || retries != 0 {
		t.Fatalf("first disconnect after 1h reset: warn=%v cnt=%d retries=%d", warn, cnt, retries)
	}
	// 连续 10 次离线拨号失败（10s 间隔），cnt 应保持 1，仅在跨过 60s 时告警 1 次
	warnCount := 0
	for i := 1; i <= 10; i++ {
		now = now.Add(10 * time.Second)
		w, m, c, r := tr.RecordDisconnect(false, errors.New("dial tcp: connection refused"))
		if c != 1 {
			t.Fatalf("dial retry #%d polluted session disconnect count: got %d, want 1", i, c)
		}
		if r != i {
			t.Fatalf("dial retry #%d retries = %d, want %d", i, r, i)
		}
		if w {
			warnCount++
			if !strings.Contains(m, "master connection lost for") {
				t.Fatalf("unexpected sustained offline warn msg: %q", m)
			}
		}
	}
	if warnCount != 1 {
		t.Fatalf("sustained offline over 100s with 10 dial retries should warn exactly once (5m cooldown), got %d", warnCount)
	}
	recovered, offDur, gotRetries := tr.MarkConnected()
	if !recovered || offDur != 100*time.Second || gotRetries != 10 {
		t.Fatalf("MarkConnected after outage: recovered=%v offDur=%v retries=%d, want true/100s/10", recovered, offDur, gotRetries)
	}
}
