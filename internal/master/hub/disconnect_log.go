package hub

import (
	"fmt"
	"strings"
	"time"

	"github.com/coder/websocket"
)

const (
	wsDisconnectFrequentWindow   = 1 * time.Hour
	wsDisconnectFrequentMaxCount = 6
	defaultOfflineWarnDelay      = 60 * time.Second
)

// cancelOfflineTimerLocked 取消已挂起的持续离线延迟复核定时器并推进代次（调用方须持 h.mu 锁）。
func cancelOfflineTimerLocked(st *nodeState) {
	if st == nil {
		return
	}
	st.disconnectGen++
	if st.offlineTimer != nil {
		st.offlineTimer.Stop()
		st.offlineTimer = nil
	}
}

// isGracefulAgentClose 判断 Agent WS 断线是否为主控或 Agent 主动优雅关闭（DIAGFIX-B1）。
func isGracefulAgentClose(err error) bool {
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

// logWSDisconnect 对主控侧 Agent WS 断线进行分级日志记录（DIAGFIX-B1 / FIX107-B16）：
//   - 优雅关闭（StatusGoingAway / StatusNormalClosure / master or agent shutting down）记 info；
//   - 单次/偶发瞬断（1 小时内 <= 6 次）先记 info，同时绑定会话代次启动 60s 延迟复核定时器：
//     若 60s 内重连或主控关闭则取消；若仍持续离线则升级为 warn 进入运行问题；
//   - 1 小时内频繁断线（> 6 次）立即记 warn 并进入运行问题，携带重连次数与最近原因。
func (h *Hub) logWSDisconnect(s *session, phase string, err error) {
	if s == nil {
		return
	}
	if isGracefulAgentClose(err) {
		h.log.Info("agent ws closed gracefully",
			"node_id", s.nodeID,
			"node", s.nodeName,
			"phase", phase,
			"err", err,
		)
		return
	}

	firstForSession := s.disconnectLogged.CompareAndSwap(false, true)
	now := h.now()
	cutoff := now.Add(-wsDisconnectFrequentWindow)
	delay := h.offlineWarnDelay
	if delay <= 0 {
		delay = defaultOfflineWarnDelay
	}
	reason := err.Error()

	h.mu.Lock()
	st := h.states[s.nodeID]
	if st == nil {
		st = &nodeState{}
		h.states[s.nodeID] = st
	}
	pruned := st.disconnectTimes[:0]
	for _, ts := range st.disconnectTimes {
		if !ts.Before(cutoff) {
			pruned = append(pruned, ts)
		}
	}
	if firstForSession {
		pruned = append(pruned, now)
	}
	st.disconnectTimes = pruned
	count1h := len(st.disconnectTimes)

	// 单次非优雅断线（未立刻触发频繁重连 Warn）时，绑定代次挂起持续离线复核定时器。
	if firstForSession && count1h <= wsDisconnectFrequentMaxCount && !h.closed {
		cancelOfflineTimerLocked(st)
		gen := st.disconnectGen
		nid, nname := s.nodeID, s.nodeName
		st.offlineTimer = time.AfterFunc(delay, func() {
			h.checkSustainedOffline(nid, nname, gen, delay, reason)
		})
	}
	h.mu.Unlock()

	if firstForSession && count1h > wsDisconnectFrequentMaxCount {
		h.log.Warn(fmt.Sprintf("agent connection unstable: 过去 1 小时重连 %d 次", count1h),
			"node_id", s.nodeID,
			"node", s.nodeName,
			"phase", phase,
			"reconnect_count_1h", count1h,
			"last_reason", reason,
		)
		return
	}
	h.log.Info("agent ws disconnected",
		"node_id", s.nodeID,
		"node", s.nodeName,
		"phase", phase,
		"reconnect_count_1h", count1h,
		"err", err,
	)
}

func (h *Hub) checkSustainedOffline(nodeID int64, nodeName string, expectedGen uint64, delay time.Duration, lastReason string) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	st := h.states[nodeID]
	if st == nil || st.disconnectGen != expectedGen {
		h.mu.Unlock()
		return
	}
	st.offlineTimer = nil
	// 若已重新建立新会话，说明已恢复在线，无需告警。
	if h.sessions[nodeID] != nil {
		h.mu.Unlock()
		return
	}
	count1h := len(st.disconnectTimes)
	h.mu.Unlock()

	h.log.Warn(fmt.Sprintf("agent offline for %ds after disconnect", int(delay.Seconds())),
		"node_id", nodeID,
		"node", nodeName,
		"offline_sec", int(delay.Seconds()),
		"reconnect_count_1h", count1h,
		"last_reason", lastReason,
	)
}
