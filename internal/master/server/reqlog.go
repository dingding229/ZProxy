package server

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"zproxy/internal/master/errlog"
)

var sensitiveQueryKeys = map[string]bool{
	"token":           true,
	"sub_token":       true,
	"access_token":    true,
	"password":        true,
	"passwd":          true,
	"secret":          true,
	"key":             true,
	"api_key":         true,
	"auth":            true,
	"psk":             true,
	"x-amz-signature": true,
	"signature":       true,
	"sig":             true,
}

// RedactPath 对请求路径及查询参数中的敏感令牌进行脱敏（供主控请求日志与 M7 订阅共用）。
func RedactPath(raw string) string {
	return redactPath(raw)
}

func redactPath(raw string) string {
	if raw == "" {
		return ""
	}
	pathPart := raw
	queryPart := ""
	hasQuery := false
	if idx := strings.IndexByte(raw, '?'); idx >= 0 {
		pathPart = raw[:idx]
		queryPart = raw[idx+1:]
		hasQuery = true
	}

	pathPart = redactSubPath(pathPart)
	if !hasQuery {
		return pathPart
	}
	return pathPart + "?" + redactQuery(queryPart)
}

func redactSubPath(p string) string {
	segs := strings.Split(p, "/")
	for i := 0; i < len(segs)-1; i++ {
		if segs[i] == "sub" || segs[i] == "s" {
			// SEC-13：跳过重复斜杠（如 /sub//<token>），脱敏其后首个非空段
			for j := i + 1; j < len(segs); j++ {
				if segs[j] != "" {
					segs[j] = "***"
					i = j
					break
				}
			}
		}
	}
	return strings.Join(segs, "/")
}

func redactQuery(q string) string {
	if q == "" {
		return ""
	}
	parts := strings.Split(q, "&")
	for i, part := range parts {
		if part == "" {
			continue
		}
		k, v, hasEq := strings.Cut(part, "=")
		decodedKey, err := url.QueryUnescape(k)
		if err != nil {
			decodedKey = k
		}
		if sensitiveQueryKeys[strings.ToLower(strings.TrimSpace(decodedKey))] {
			if hasEq && v != "" {
				parts[i] = k + "=***"
			}
		}
	}
	return strings.Join(parts, "&")
}

type statusRecorder struct {
	http.ResponseWriter
	status   int
	hijacked bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	// Flush 会隐式发送 200 响应头，提前置位避免流式响应 panic 时重复写头
	if r.status == 0 {
		r.status = http.StatusOK
	}
	_ = http.NewResponseController(r.ResponseWriter).Flush()
}

func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := r.ResponseWriter.(http.Hijacker); ok {
		conn, rw, err := h.Hijack()
		if err == nil {
			r.hijacked = true
		}
		return conn, rw, err
	}
	return nil, nil, errors.New("hijacker not supported")
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

const (
	defaultSlowRequestThreshold = 3 * time.Second
	nodeRPCSlowRequestThreshold = 12 * time.Second
)

type slowRouteRule struct {
	exact  string
	prefix string
	suffix string
}

// nodeRPCSlowRouteRules 列出需要向节点扇出 Hub.Request 的接口（已去除自定义 admin_path 前缀），
// 这类接口本就需要等待跨地域节点响应，慢请求阈值提高至 nodeRPCSlowRequestThreshold（12s），避免把正常等待记成运行问题。
var nodeRPCSlowRouteRules = []slowRouteRule{
	{exact: "/api/conns"},
	{exact: "/api/access-stats"},
	{prefix: "/api/nodes/", suffix: "/conns"},
	{prefix: "/api/nodes/", suffix: "/diag"},
	{prefix: "/api/nodes/", suffix: "/port-guard/scan"},
	{prefix: "/api/nodes/", suffix: "/probe/reality"},
	{prefix: "/api/users/", suffix: "/access"},
	{prefix: "/api/outbounds/", suffix: "/test"},
}

func normalizeRequestLogPathWithPrefix(rawPath, adminPath string) string {
	if adminPath != "" && adminPath != "/" {
		if rawPath == adminPath {
			return "/"
		}
		if strings.HasPrefix(rawPath, adminPath+"/") {
			return rawPath[len(adminPath):]
		}
	}
	return rawPath
}

func (s *Server) normalizeRequestLogPath(rawPath string) string {
	if s == nil {
		return rawPath
	}
	return normalizeRequestLogPathWithPrefix(rawPath, s.AdminPath())
}

// redactRequestLogPathWithPrefixes 使用进入请求前快照的管理路径与门户路径前缀将 URI 脱敏为固定占位符（/<admin>、/<portal>），
// 避免修改路径的请求在业务层发布新路径后，日志反而落出旧前缀（FIX107-B S01）。
func redactRequestLogPathWithPrefixes(rawURI, adminPath, portalPath string) string {
	if rawURI == "" {
		return ""
	}
	pathPart := rawURI
	queryPart := ""
	hasQuery := false
	if idx := strings.IndexByte(rawURI, '?'); idx >= 0 {
		pathPart = rawURI[:idx]
		queryPart = rawURI[idx+1:]
		hasQuery = true
	}
	switch {
	case adminPath != "" && adminPath != "/" && (pathPart == adminPath || strings.HasPrefix(pathPart, adminPath+"/")):
		pathPart = "/<admin>" + pathPart[len(adminPath):]
	case portalPath != "" && portalPath != "/" && portalPath != adminPath && (pathPart == portalPath || strings.HasPrefix(pathPart, portalPath+"/")):
		pathPart = "/<portal>" + pathPart[len(portalPath):]
	}
	pathPart = redactSubPath(pathPart)
	if !hasQuery {
		return pathPart
	}
	return pathPart + "?" + redactQuery(queryPart)
}

func (s *Server) redactRequestLogPath(rawURI string) string {
	if s == nil {
		return redactRequestLogPathWithPrefixes(rawURI, "", "")
	}
	return redactRequestLogPathWithPrefixes(rawURI, s.AdminPath(), s.PortalPath())
}

// requestRedactedPath 优先读取 withRequestLog 在进入 Handler 前快照的脱敏路径，供 error/panic 日志复用。
func (s *Server) requestRedactedPath(r *http.Request) string {
	if r == nil {
		return ""
	}
	if v, ok := r.Context().Value(ctxRedactedPath).(string); ok && v != "" {
		return v
	}
	return s.redactRequestLogPath(r.URL.RequestURI())
}

func isNodeRPCRoute(normPath string) bool {
	for _, rule := range nodeRPCSlowRouteRules {
		if rule.exact != "" {
			if normPath == rule.exact {
				return true
			}
			continue
		}
		if strings.HasPrefix(normPath, rule.prefix) && strings.HasSuffix(normPath, rule.suffix) {
			return true
		}
	}
	return false
}

func slowRequestPolicy(normPath string) (threshold time.Duration, skipSlow bool) {
	if isStreamingOrDownloadPath(normPath) {
		return 0, true
	}
	if isNodeRPCRoute(normPath) {
		return nodeRPCSlowRequestThreshold, false
	}
	return defaultSlowRequestThreshold, false
}

func isStreamingOrDownloadPath(path string) bool {
	if path == "/api/agent/ws" || strings.HasPrefix(path, "/dl/") || strings.HasPrefix(path, AgentIPListPathPrefix) {
		return true
	}
	if strings.HasSuffix(path, "/logs/stream") ||
		(strings.HasPrefix(path, "/api/nodes/") && strings.HasSuffix(path, "/logs")) ||
		strings.HasSuffix(path, "/download") ||
		strings.HasSuffix(path, "/diagnostics.zip") ||
		strings.HasSuffix(path, "/export.csv") {
		return true
	}
	return false
}

func isSubFetchPath(path string) bool {
	return strings.HasPrefix(path, "/sub/") || strings.HasPrefix(path, "/s/")
}

// withRequestLog 为每个请求注入 12 位短编号 X-Request-Id 并按状态码与耗时分层记录请求日志：
// - 5xx → Error（若已由 serverError/withRecover 记录则不重复入问题库）
// - 499（客户端中途断开）→ Debug
// - 耗时超过该路由慢请求阈值（普通接口 3s，节点 RPC 扇出接口 12s，流式/WS/下载跳过）→ Warn
// - 4xx → Info
// - 成功且未超慢阈值的 GET（/sub/ 拉取除外）→ Debug
// - 写操作与 /sub/ 拉取 → Info
func (s *Server) withRequestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nowFn := time.Now
		if s.reqLogNow != nil {
			nowFn = s.reqLogNow
		}
		start := nowFn()
		reqID := generateRequestID()
		w.Header().Set("X-Request-Id", reqID)
		errLogged := new(atomic.Bool)
		// FIX107-B S01：在进入业务 Handler 之前快照当前管理/门户路径并完成路径脱敏，
		// 防止修改 admin_path/portal_path 的请求在完成前发布新前缀导致本条请求日志泄露旧前缀。
		snapAdminPath := s.AdminPath()
		snapPortalPath := s.PortalPath()
		redacted := redactRequestLogPathWithPrefixes(r.URL.RequestURI(), snapAdminPath, snapPortalPath)
		normPath := normalizeRequestLogPathWithPrefix(r.URL.Path, snapAdminPath)

		ctx := context.WithValue(r.Context(), ctxRequestID, reqID)
		ctx = context.WithValue(ctx, ctxErrLogged, errLogged)
		ctx = context.WithValue(ctx, ctxRedactedPath, redacted)
		r = r.WithContext(ctx)

		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		dur := nowFn().Sub(start)
		durMs := float64(dur.Microseconds()) / 1000.0
		slowThreshold, skipSlow := slowRequestPolicy(normPath)

		attrs := []any{
			"request_id", reqID,
			"method", r.Method,
			"path", redacted,
			"status", status,
			"duration_ms", durMs,
			"ip", clientIPString(r),
		}

		switch {
		case status >= 500:
			if errLogged.Load() {
				// 仍写入 master.log，但不重复写入 error_logs 问题库
				s.log.ErrorContext(errlog.WithSkipCollector(r.Context()), "http request", attrs...)
			} else {
				s.log.Error("http request", attrs...)
			}
		case status == StatusClientClosedRequest:
			s.log.Debug("http request", attrs...)
		case !skipSlow && dur > slowThreshold:
			s.log.Warn("http slow request", attrs...)
		case status >= 400:
			s.log.Info("http request", attrs...)
		case r.Method == http.MethodGet && !isSubFetchPath(normPath):
			s.log.Debug("http request", attrs...)
		default:
			s.log.Info("http request", attrs...)
		}
	})
}
