package client

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// isGracefulWSClose 判断是否为对端正常关闭或主控/Agent 主动优雅停机（DIAGFIX-B1）。
func isGracefulWSClose(err error) bool {
	if err == nil {
		return true
	}
	switch websocket.CloseStatus(err) {
	case websocket.StatusNormalClosure, websocket.StatusGoingAway:
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "master shutting down") ||
		strings.Contains(msg, "agent shutting down") ||
		strings.Contains(msg, "statusnormalclosure") ||
		strings.Contains(msg, "statusgoingaway") ||
		strings.Contains(msg, "going away")
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// wsDisconnectTracker 跟踪 Agent 与主控之间非优雅断线的持续时长与 1 小时滑动频次（DIAGFIX-B1）。
// 单次短断（在 graceWindow 内恢复）记 info，不进运行问题；
// 持续离线超过 graceWindow 或 frequentWindow 内重连超过 frequentMaxCount 次时升级为 warn。
type wsDisconnectTracker struct {
	mu              sync.Mutex
	graceWindow     time.Duration
	frequentWindow  time.Duration
	frequentMax     int
	nowFn           func() time.Time
	disconnects     []time.Time
	disconnectedAt  time.Time
	lastOfflineWarn time.Time
}

func newWSDisconnectTracker(graceWindow, frequentWindow time.Duration, frequentMax int, nowFn func() time.Time) *wsDisconnectTracker {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &wsDisconnectTracker{
		graceWindow:    graceWindow,
		frequentWindow: frequentWindow,
		frequentMax:    frequentMax,
		nowFn:          nowFn,
	}
}

// MarkConnected 在一次会话成功握手后重置持续离线计时。
func (t *wsDisconnectTracker) MarkConnected() {
	t.mu.Lock()
	t.disconnectedAt = time.Time{}
	t.lastOfflineWarn = time.Time{}
	t.mu.Unlock()
}

// RecordDisconnect 记录一次非优雅断线并返回是否应升级为 Warn、汇总消息及 1 小时内重连次数。
func (t *wsDisconnectTracker) RecordDisconnect(err error) (warn bool, msg string, count1h int) {
	now := t.nowFn()
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.disconnectedAt.IsZero() {
		t.disconnectedAt = now
	}

	cutoff := now.Add(-t.frequentWindow)
	pruned := t.disconnects[:0]
	for _, ts := range t.disconnects {
		if !ts.Before(cutoff) {
			pruned = append(pruned, ts)
		}
	}
	t.disconnects = append(pruned, now)
	count1h = len(t.disconnects)

	offlineDur := now.Sub(t.disconnectedAt)
	if t.frequentMax > 0 && count1h > t.frequentMax {
		return true, fmt.Sprintf("master connection unstable: 过去 1 小时重连 %d 次", count1h), count1h
	}
	if t.graceWindow > 0 && offlineDur >= t.graceWindow {
		if t.lastOfflineWarn.IsZero() || now.Sub(t.lastOfflineWarn) >= 5*time.Minute {
			t.lastOfflineWarn = now
			return true, fmt.Sprintf("master connection lost for %ds (过去 1 小时重连 %d 次)", int(offlineDur.Seconds()), count1h), count1h
		}
	}
	return false, "", count1h
}
