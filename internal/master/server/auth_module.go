package server

import (
	"context"
	"net/http"

	"zproxy/internal/master/mod/auth"
	"zproxy/internal/master/store"
)

func (s *Server) adminHTTP() *auth.HTTP {
	h := &auth.HTTP{
		HTTPHooks: s.httpHooks(), Store: s.store.AuthRepository(), Auth: s.auth, Config: s.cfg, Alerts: s.alerts,
		SensitiveLimiter: s.sensitiveLimiter, LoginAudit: s.loginAudit, Path: &s.adminPath,
		PortalPath: s.PortalPath, StatusPageEnabled: s.StatusPageEnabled, Fake404: s.writeFake404,
		MatchPathPrefix: matchPathPrefix, AgentIPListPathPrefix: AgentIPListPathPrefix, PortalSessionCookieName: PortalSessionCookieName,
		PreReadBoundedBody: s.preReadBoundedBody, SetRequestAdminName: setRequestAdminName,
		AfterAuth: func() {
			if s.afterAuthHook != nil {
				s.afterAuthHook()
			}
		},
		WithHistory: func(ctx context.Context, actor, ip string) context.Context {
			return store.WithHistoryMeta(ctx, store.HistoryMeta{Actor: actor, IP: ip})
		},
	}
	if s.writeBarrier != nil {
		h.Acquire = s.writeBarrier.AcquireCategory
	}
	return h
}

const SettingAdminPathKey = auth.SettingAdminPathKey

func ValidateAdminPath(raw string) (string, error)  { return auth.ValidateAdminPath(raw) }
func JoinBaseAndAdminPath(base, path string) string { return auth.JoinBaseAndAdminPath(base, path) }
func (s *Server) initAdminPath(ctx context.Context) { s.adminHTTP().InitAdminPath(ctx) }
func (s *Server) AdminPath() string                 { return (&auth.HTTP{Path: &s.adminPath}).AdminPath() }
func (s *Server) SetAdminPath(p string)             { s.adminHTTP().SetAdminPath(p) }
func (s *Server) withAdminPath(next http.Handler) http.Handler {
	return s.adminHTTP().WithAdminPath(next)
}

func (s *Server) withAPIGuard(next http.Handler) http.Handler {
	return s.adminHTTP().WithAPIGuard(next)
}

func (s *Server) allowSensitiveOp(token, ip string) bool {
	return s.adminHTTP().AllowSensitiveOp(token, ip)
}

func authDBInstanceIDFromContext(ctx context.Context) (string, bool) {
	return auth.AuthDBInstanceIDFromContext(ctx)
}

func authDBGenFromContext(ctx context.Context) (uint64, bool) { return auth.AuthDBGenFromContext(ctx) }
func isMultipartContentType(v string) bool                    { return auth.IsMultipartContentType(v) }
