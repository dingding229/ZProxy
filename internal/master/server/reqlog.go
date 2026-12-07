package server

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var sensitiveQueryKeys = map[string]bool{
	"token":        true,
	"sub_token":    true,
	"access_token": true,
	"password":     true,
	"passwd":       true,
	"secret":       true,
	"key":          true,
	"api_key":      true,
	"auth":         true,
	"psk":          true,
}

// RedactPath 对请求路径及查询参数中的敏感令牌进行脱敏（供主控请求日志与 M7 订阅共用）。
//
// 规则：
//   - /sub/<token>（含任意子路径前缀如 /zp/sub/<token>）脱敏为 /sub/***；
//   - 查询参数中常见的令牌/密码键（token、sub_token、password、secret、key 等）值脱敏为 ***。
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
		if (segs[i] == "sub" || segs[i] == "s") && segs[i+1] != "" {
			segs[i+1] = "***"
			i++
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
	status int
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
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := r.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("hijacker not supported")
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// withRequestLog 记录主控 HTTP 请求日志（方法、脱敏路径、状态码、耗时、客户端 IP）。
func (s *Server) withRequestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		durMs := float64(time.Since(start).Microseconds()) / 1000.0
		redacted := redactPath(r.URL.RequestURI())
		if r.URL.Path == "/healthz" {
			s.log.Debug("http request",
				"method", r.Method,
				"path", redacted,
				"status", status,
				"duration_ms", durMs,
				"ip", clientIPString(r),
			)
			return
		}
		s.log.Info("http request",
			"method", r.Method,
			"path", redacted,
			"status", status,
			"duration_ms", durMs,
			"ip", clientIPString(r),
		)
	})
}
