package client

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const defaultReconnectWarnCooldown = 5 * time.Minute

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

// wsDisconnectTracker 跟踪 Agent 与主控之间非优雅断线的持续时长、成功会话断开频次与离线拨号重试次数（DIAGFIX-B1 / FIX107-B17）。
// - 成功建立过的会话断开计入 1 小时滑动窗口（sessionDisconnects），离线期间的连续拨号失败单独计入 dialRetries，不虚增重连次数；
// - 持续离线（>= graceWindow）与频繁断线（> frequentMax）均独立按 warnCooldown（5 分钟）限频，避免持续离线期间反复刷屏；
// - 恢复连接时 MarkConnected 返回恢复标志与离线时长，供上层输出一次 Info 恢复日志。
type wsDisconnectTracker struct {
	mu                 sync.Mutex
	graceWindow        time.Duration
	frequentWindow     time.Duration
	frequentMax        int
	warnCooldown       time.Duration
	nowFn              func() time.Time
	sessionDisconnects []time.Time
	dialRetries        int
	disconnectedAt     time.Time
	lastOfflineWarn    time.Time
	lastFrequentWarn   time.Time
}

func newWSDisconnectTracker(graceWindow, frequentWindow time.Duration, frequentMax int, nowFn func() time.Time) *wsDisconnectTracker {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &wsDisconnectTracker{
		graceWindow:    graceWindow,
		frequentWindow: frequentWindow,
		frequentMax:    frequentMax,
		warnCooldown:   defaultReconnectWarnCooldown,
		nowFn:          nowFn,
	}
}

// MarkConnected 在一次会话成功握手后重置持续离线状态；若此前处于离线，返回 recovered=true 及离线时长与拨号重试次数。
func (t *wsDisconnectTracker) MarkConnected() (recovered bool, offlineDur time.Duration, dialRetries int) {
	now := t.nowFn()
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.disconnectedAt.IsZero() {
		recovered = true
		offlineDur = now.Sub(t.disconnectedAt)
		if offlineDur < 0 {
			offlineDur = 0
		}
		dialRetries = t.dialRetries
	}
	t.disconnectedAt = time.Time{}
	t.lastOfflineWarn = time.Time{}
	t.dialRetries = 0
	return recovered, offlineDur, dialRetries
}

// RecordDisconnect 记录一次非优雅断线或离线拨号失败。
// wasConnected=true 表示先前已成功建立会话后断开（计入 1 小时断开频次）；
// wasConnected=false 表示离线期间的拨号/握手重试（只累计 dialRetries，不污染会话断开次数）。
func (t *wsDisconnectTracker) RecordDisconnect(wasConnected bool, err error) (warn bool, msg string, count1h int, dialRetries int) {
	now := t.nowFn()
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.disconnectedAt.IsZero() {
		t.disconnectedAt = now
	}

	cutoff := now.Add(-t.frequentWindow)
	pruned := t.sessionDisconnects[:0]
	for _, ts := range t.sessionDisconnects {
		if !ts.Before(cutoff) {
			pruned = append(pruned, ts)
		}
	}
	if wasConnected {
		pruned = append(pruned, now)
		t.dialRetries = 0
	} else {
		t.dialRetries++
	}
	t.sessionDisconnects = pruned
	count1h = len(t.sessionDisconnects)
	dialRetries = t.dialRetries

	cooldown := t.warnCooldown
	if cooldown <= 0 {
		cooldown = defaultReconnectWarnCooldown
	}

	if wasConnected && t.frequentMax > 0 && count1h > t.frequentMax {
		if t.lastFrequentWarn.IsZero() || now.Sub(t.lastFrequentWarn) >= cooldown {
			t.lastFrequentWarn = now
			return true, fmt.Sprintf("master connection unstable: 过去 1 小时重连 %d 次", count1h), count1h, dialRetries
		}
	}

	offlineDur := now.Sub(t.disconnectedAt)
	if t.graceWindow > 0 && offlineDur >= t.graceWindow {
		if t.lastOfflineWarn.IsZero() || now.Sub(t.lastOfflineWarn) >= cooldown {
			t.lastOfflineWarn = now
			return true, fmt.Sprintf("master connection lost for %ds (过去 1 小时重连 %d 次，拨号重试 %d 次)", int(offlineDur.Seconds()), count1h, dialRetries), count1h, dialRetries
		}
	}
	return false, "", count1h, dialRetries
}
