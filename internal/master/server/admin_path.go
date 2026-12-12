package server

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"zproxy/internal/wire"
)

const SettingAdminPathKey = "admin_path"

var adminPathRe = regexp.MustCompile(`^/[A-Za-z0-9_-]{4,64}$`)

var reservedAdminPaths = map[string]struct{}{
	"/api":         {},
	"/sub":         {},
	"/dl":          {},
	"/ws":          {},
	"/assets":      {},
	"/healthz":     {},
	"/portal":      {},
	"/login":       {},
	"/status.json": {},
}

// ValidateAdminPath 校验后台路径（V9H）：允许 "/" 或 "/[A-Za-z0-9_-]{4,64}"，拒绝保留路径。
func ValidateAdminPath(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" || v == "/" {
		return "/", nil
	}
	v = strings.TrimRight(v, "/")
	if !adminPathRe.MatchString(v) {
		return "", fmt.Errorf("admin_path must be \"/\" or \"/[A-Za-z0-9_-]{4,64}\"")
	}
	if _, reserved := reservedAdminPaths[strings.ToLower(v)]; reserved {
		return "", fmt.Errorf("admin_path %q is reserved", v)
	}
	return v, nil
}

// JoinBaseAndAdminPath 合并外部反代前缀 base_path 与后台路径 admin_path，返回规范路径（以 / 开头，非根不带尾斜杠）。
func JoinBaseAndAdminPath(basePath, adminPath string) string {
	bp := strings.TrimSpace(basePath)
	bp = strings.Trim(bp, "/")
	ap := strings.TrimSpace(adminPath)
	ap = strings.Trim(ap, "/")
	switch {
	case bp == "" && ap == "":
		return "/"
	case bp == "":
		return "/" + ap
	case ap == "":
		return "/" + bp
	default:
		return "/" + bp + "/" + ap
	}
}

func (s *Server) initAdminPath(ctx context.Context) {
	ap := "/"
	if s.store != nil {
		if raw, err := s.store.GetSetting(ctx, SettingAdminPathKey); err == nil && raw != "" {
			if valid, verr := ValidateAdminPath(raw); verr == nil {
				ap = valid
			}
		}
	}
	s.SetAdminPath(ap)
}

// AdminPath 返回当前生效的后台路径（"/" 或 "/xxx"）。
func (s *Server) AdminPath() string {
	if v, ok := s.adminPath.Load().(string); ok && v != "" {
		return v
	}
	return "/"
}

// SetAdminPath 原子更新后台路径并同步调整管理员会话 Cookie Path。
func (s *Server) SetAdminPath(ap string) {
	if ap == "" {
		ap = "/"
	}
	s.adminPath.Store(ap)
	if s.auth != nil && s.cfg != nil {
		s.auth.SetCookiePath(JoinBaseAndAdminPath(s.cfg.BasePath, ap))
	}
}

// isAdminPathExempt 判断请求路径是否不受 admin_path 影响（订阅、Agent、健康检查、状态页）。
func isAdminPathExempt(p string) bool {
	if p == "/healthz" || p == wire.AgentWSPath || p == "/status.json" || p == "/ws" {
		return true
	}
	if strings.HasPrefix(p, AgentIPListPathPrefix) {
		return true
	}
	if strings.HasPrefix(p, "/sub/") || strings.HasPrefix(p, "/dl/") {
		return true
	}
	return false
}

// hasDotSegment 检查 URL 路径是否包含 "." 或 ".." 段，防止路径穿越绕过前缀匹配或触发 ServeMux 重定向泄露路径。
func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// withAdminPath 在设置非根 admin_path 或启用状态页时，将管理 API 限定在 <admin_path>/api/... 下，
// 并将 <portal_path>/api/portal/... 改写为 /api/portal/...；
// 直接访问根路径管理 API 或未授权路径返回 404（启用状态页时返回伪装 404 HTML），不重定向也不泄露后台存在。
func (s *Server) withAdminPath(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		spEnabled := s.StatusPageEnabled()
		if hasDotSegment(p) {
			if spEnabled {
				s.writeFake404(w, r)
				return
			}
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}

		ap := s.AdminPath()
		pp := s.PortalPath()

		if isAdminPathExempt(p) {
			next.ServeHTTP(w, r)
			return
		}

		if pp != "/" && strings.HasPrefix(p, pp+"/api/portal/") {
			r2 := r.Clone(r.Context())
			r2.URL.Path = strings.TrimPrefix(p, pp)
			if r2.URL.RawPath != "" && strings.HasPrefix(r2.URL.RawPath, pp+"/api/portal/") {
				r2.URL.RawPath = strings.TrimPrefix(r2.URL.RawPath, pp)
			}
			next.ServeHTTP(w, r2)
			return
		}

		// SEC-02：仅在未开启状态页且 portal_path 为根路径（"/"）时放行根路径 /api/portal/*；
		// 自定义 portal_path 或开启状态页时，禁止直接访问根路径 /api/portal/*，避免泄露隐藏 portal_path 与绕过状态页伪装。
		if strings.HasPrefix(p, "/api/portal/") || p == "/api/portal" {
			if !spEnabled && pp == "/" {
				next.ServeHTTP(w, r)
				return
			}
			if spEnabled {
				s.writeFake404(w, r)
				return
			}
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}

		if ap != "/" && strings.HasPrefix(p, ap+"/api/") {
			stripped := strings.TrimPrefix(p, ap)
			// FA-B-L01：admin_path 与 portal_path 不同时，禁止经管理路径转发访问门户 API，保持路径隔离。
			if ap != pp && (stripped == "/api/portal" || strings.HasPrefix(stripped, "/api/portal/")) {
				if spEnabled {
					s.writeFake404(w, r)
					return
				}
				writeError(w, http.StatusNotFound, "not_found", "not found")
				return
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = stripped
			if r2.URL.RawPath != "" && strings.HasPrefix(r2.URL.RawPath, ap+"/api/") {
				r2.URL.RawPath = strings.TrimPrefix(r2.URL.RawPath, ap)
			}
			next.ServeHTTP(w, r2)
			return
		}

		if spEnabled {
			// 状态页模式下，除根页面与 admin_path / portal_path 的非 API 路由外，其余一律返回伪装 404。
			if pp != "/" && strings.HasPrefix(p, pp+"/api/") {
				s.writeFake404(w, r)
				return
			}
			if p == "/" || p == "/index.html" || matchPathPrefix(p, ap) || matchPathPrefix(p, pp) {
				next.ServeHTTP(w, r)
				return
			}
			s.writeFake404(w, r)
			return
		}

		if ap == "/" {
			next.ServeHTTP(w, r)
			return
		}

		// 非状态页模式下设置了非根 admin_path：根路径管理 API 返回标准 404；非 API 路径交由 fallback 处理（SPA 或 404）。
		if strings.HasPrefix(p, "/api/") || p == "/api" {
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		next.ServeHTTP(w, r)
	})
}
