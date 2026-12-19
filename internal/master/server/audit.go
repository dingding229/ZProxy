package server

import (
	"context"
)

func (s *Server) audit(ctx context.Context, actor, action, target string, detail any, ip string) {
	if err := s.store.CreateAuditLog(ctx, actor, action, target, detail, ip); err != nil {
		s.log.Warn("write audit log failed", "action", action, "err", err)
	}
}
