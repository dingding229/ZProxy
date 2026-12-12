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
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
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
// - 耗时 >3s（流式/WS/下载除外）→ Warn
// - 4xx → Info
// - 成功且 <3s 的 GET（/sub/ 拉取除外）→ Debug
// - 写操作与 /sub/ 拉取 → Info
func (s *Server) withRequestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := generateRequestID()
		w.Header().Set("X-Request-Id", reqID)
		errLogged := new(atomic.Bool)
		ctx := context.WithValue(r.Context(), ctxRequestID, reqID)
		ctx = context.WithValue(ctx, ctxErrLogged, errLogged)
		r = r.WithContext(ctx)

		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		dur := time.Since(start)
		durMs := float64(dur.Microseconds()) / 1000.0
		redacted := redactPath(r.URL.RequestURI())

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
		case dur > 3*time.Second && !isStreamingOrDownloadPath(r.URL.Path):
			s.log.Warn("http slow request", attrs...)
		case status >= 400:
			s.log.Info("http request", attrs...)
		case r.Method == http.MethodGet && !isSubFetchPath(r.URL.Path):
			s.log.Debug("http request", attrs...)
		default:
			s.log.Info("http request", attrs...)
		}
	})
}
