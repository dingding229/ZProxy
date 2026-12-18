package hub

import (
	"context"
	"zproxy/internal/wire"
)

// SetOnLogReport 注册 Agent 上报聚合 Warn/Error 日志后的回调（LOG1）。
func (h *Hub) SetOnLogReport(fn func(ctx context.Context, nodeID int64, nodeName, agentVersion string, rep wire.LogReport)) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.onLogReport = fn
	h.mu.Unlock()
}

func (s *session) handleLogReport(env wire.Envelope) {
	rep, err := wire.DecodeData[wire.LogReport](env)
	if err != nil {
		s.hub.log.Warn("decode log.report failed", "node_id", s.nodeID, "err", err)
		return
	}
	if len(rep.Items) > 200 {
		rep.Items = rep.Items[:200]
	}
	s.hub.mu.RLock()
	cb := s.hub.onLogReport
	s.hub.mu.RUnlock()
	if cb != nil {
		sctx, nid, nname := s.ctx, s.nodeID, s.nodeName
		s.hub.spawnAsync("log.report", func() {
			cb(sctx, nid, nname, s.agentVersion, rep)
		})
	}
}
