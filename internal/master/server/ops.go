package server

import (
	"context"
	"net/http"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/mod/ops"
	"zproxy/internal/master/store"
)

func (s *Server) newOpsHTTP() *ops.HTTP {
	return ops.NewHTTP(s.store.OpsRepository(), s.alerts, s.log, s.httpHooks())
}
func (s *Server) httpHooks() ops.HTTPHooks {
	return ops.HTTPHooks{
		Session: func(ctx context.Context) (string, string, bool) {
			admin, hash, ok := auth.SessionFromContext(ctx)
			return admin.Username, hash, ok
		},
		ClientIP: clientIPString, RequestID: RequestID,
		DecodeJSON: decodeJSON, DecodeOptionalJSON: decodeOptionalJSON,
		WriteJSON: writeJSON, WriteError: writeError, ServerError: s.serverError,
		Cursor: parseCursorPagination, MaxOffset: maxQueryOffset, MaxKeyword: maxKeywordLen,
		Audit: s.audit, RecordAudit: s.recordAudit,
		Collector: func() *ops.Collector { return s.errCollector },
		Now:       func() int64 { return store.Now() },
	}
}

func (s *Server) registerOpsRoutes(mux *http.ServeMux) {
	s.opsHTTP.Register(mux)
	// 门户的权限检查和用户解析仍由原中间件完成，ops 只接收已认证的用户 ID。
	mux.HandleFunc("POST /api/portal/client-errors", s.withPortalAuth(func(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
		s.opsHTTP.HandlePortalClientError(w, r, user.ID)
	}))
}
