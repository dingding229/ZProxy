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
)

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

// logWSDisconnect 对主控侧 Agent WS 断线进行分级日志记录（DIAGFIX-B1）：
// - 优雅关闭（StatusGoingAway / StatusNormalClosure / master or agent shutting down）记 info；
// - 单次/偶发瞬断（1 小时内 <= 6 次）记 info，避免进入运行问题库；
// - 1 小时内频繁断线（> 6 次）记 warn 并进入运行问题，携带重连次数与最近原因。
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
	h.mu.Unlock()

	if firstForSession && count1h > wsDisconnectFrequentMaxCount {
		h.log.Warn(fmt.Sprintf("agent connection unstable: 过去 1 小时重连 %d 次", count1h),
			"node_id", s.nodeID,
			"node", s.nodeName,
			"phase", phase,
			"reconnect_count_1h", count1h,
			"last_reason", err.Error(),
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
