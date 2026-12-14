package server

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/extsub"
)

const (
	// defaultMaxBodyBytes 是普通写接口的默认请求体上限（1 MiB）。
	defaultMaxBodyBytes int64 = 1 << 20
	// extSourceMaxBodyCapBytes 是外部来源写接口请求体上限的硬顶（16 MiB，C10）。
	extSourceMaxBodyCapBytes int64 = 16 << 20

	// maxTrafficBytes 是套餐额度、追加流量、节点额度与校准偏移的单次/累计上限（1 EiB）。
	// 1<<60 远小于 math.MaxInt64 (8 EiB - 1)，可避免 quota_bytes + extra_bytes 发生 int64 溢出。
	maxTrafficBytes int64 = 1 << 60

	// maxAccessQuerySpanSec 是访问统计与访问记录查询的最大时间跨度（90 天，与访问日志最大保留天数一致）。
	maxAccessQuerySpanSec int64 = 90 * 86400

	// maxQueryOffset / maxQueryPage 限制深分页上限，避免 SQLite 大表 OFFSET 顺序扫描耗尽连接池。
	maxQueryOffset = 50000
	maxQueryPage   = 500

	// maxKeywordLen 限制模糊搜索关键字最大长度（字节）。
	maxKeywordLen = 128

	// diagMaxConcurrent 诊断包全局最大并发数（1）。
	diagMaxConcurrent = 1
	// exportMaxConcurrent 导出/日志下载/备份下载共享最大并发数。
	exportMaxConcurrent = 3

	// SSE 实时日志连接数上限（全局 / 每 IP）。
	sseMaxTotal = 64
	sseMaxPerIP = 8
	// sseWriteTimeout SSE 单次写出超时，防止慢客户端永久阻塞写协程。
	sseWriteTimeout = 15 * time.Second
	// downloadWriteTimeout 大文件流式下载单次写超时。
	downloadWriteTimeout = 30 * time.Second
)

// maxExpiryUnix 是套餐续期/到期时间的绝对上限（2100-12-31 23:59:59 UTC）。
var maxExpiryUnix = time.Date(2100, 12, 31, 23, 59, 59, 0, time.UTC).Unix()

// withBodyLimit 为所有非 multipart 备份恢复的写请求强制设置 http.MaxBytesReader(w, r.Body, 1 MiB)。
// 超限时由 net/http 标记关闭连接，并返回统一的 413 Payload Too Large。
func (s *Server) withBodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			next.ServeHTTP(w, r)
			return
		}
		// multipart 备份恢复由 handleRestoreMultipart 自行施加 512 MiB+1 MiB 上限并流式落盘
		if r.Method == http.MethodPost && r.URL.Path == "/api/backups/restore" && isMultipartContentType(r.Header.Get("Content-Type")) {
			next.ServeHTTP(w, r)
			return
		}
		limit := s.requestBodyLimit(r)
		if r.ContentLength > limit {
			w.Header().Set("Connection", "close")
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
			return
		}
		tracker := &maxBytesBodyTracker{
			rc: http.MaxBytesReader(w, r.Body, limit),
		}
		r.Body = tracker
		mw := &maxBytesResponseWriter{
			ResponseWriter: w,
			tracker:        tracker,
		}
		next.ServeHTTP(mw, r)
	})
}

// requestBodyLimit 返回当前请求的请求体字节上限。
// C10: 门户外部来源的创建/更新/预览接口使用 clamp(adminMaxBytes*1.5, 1MiB, 16MiB) 以容纳 JSON 转义与元数据开销。
func (s *Server) requestBodyLimit(r *http.Request) int64 {
	if isPortalExtSourceBodyRoute(r.Method, r.URL.Path) {
		extMax := int64(extsub.DefaultLimits().MaxBytes)
		if s.extSub != nil {
			_, lim := s.extSub.LoadSettings(r.Context())
			if lim.MaxBytes > 0 {
				extMax = int64(lim.MaxBytes)
			}
		}
		limit := extMax + extMax/2
		if limit < defaultMaxBodyBytes {
			limit = defaultMaxBodyBytes
		}
		if limit > extSourceMaxBodyCapBytes {
			limit = extSourceMaxBodyCapBytes
		}
		return limit
	}
	return defaultMaxBodyBytes
}

func isPortalExtSourceBodyRoute(method, path string) bool {
	if method == http.MethodPost && (path == "/api/portal/ext-sources" || path == "/api/portal/ext-sources/preview") {
		return true
	}
	if method == http.MethodPut && strings.HasPrefix(path, "/api/portal/ext-sources/") {
		rest := strings.TrimPrefix(path, "/api/portal/ext-sources/")
		return rest != "" && !strings.Contains(rest, "/")
	}
	return false
}

type maxBytesBodyTracker struct {
	rc       io.ReadCloser
	exceeded bool
}

func (t *maxBytesBodyTracker) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			t.exceeded = true
		}
	}
	return n, err
}

func (t *maxBytesBodyTracker) Close() error {
	return t.rc.Close()
}

type maxBytesResponseWriter struct {
	http.ResponseWriter
	tracker     *maxBytesBodyTracker
	intercepted bool
	wroteHeader bool
}

func (w *maxBytesResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *maxBytesResponseWriter) Flush() {
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *maxBytesResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	if w.tracker.exceeded && code == http.StatusBadRequest {
		w.intercepted = true
		w.Header().Set("Connection", "close")
		writeError(w.ResponseWriter, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *maxBytesResponseWriter) Write(p []byte) (int, error) {
	if w.intercepted {
		return len(p), nil
	}
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// sseConnLimiter 限制 SSE 实时日志的全局连接总数与单 IP 连接数。
type sseConnLimiter struct {
	mu       sync.Mutex
	maxTotal int
	maxPerIP int
	total    int
	perIP    map[string]int
}

func newSSEConnLimiter(maxTotal, maxPerIP int) *sseConnLimiter {
	return &sseConnLimiter{
		maxTotal: maxTotal,
		maxPerIP: maxPerIP,
		perIP:    make(map[string]int),
	}
}

func (l *sseConnLimiter) Acquire(ip string) (func(), bool) {
	if l == nil {
		return func() {}, true
	}
	l.mu.Lock()
	if l.total >= l.maxTotal || (ip != "" && l.perIP[ip] >= l.maxPerIP) {
		l.mu.Unlock()
		return nil, false
	}
	l.total++
	if ip != "" {
		l.perIP[ip]++
	}
	l.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.total--
			if l.total < 0 {
				l.total = 0
			}
			if ip != "" {
				if c := l.perIP[ip] - 1; c <= 0 {
					delete(l.perIP, ip)
				} else {
					l.perIP[ip] = c
				}
			}
			l.mu.Unlock()
		})
	}, true
}

// acquireSem 非阻塞占用容量信号量；未初始化时视为不限制。
func acquireSem(sem chan struct{}) (func(), bool) {
	if sem == nil {
		return func() {}, true
	}
	select {
	case sem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-sem })
		}, true
	default:
		return nil, false
	}
}

// deadlineWriter 在每次 Write 前通过 ResponseController 刷新写超时，防止慢客户端长期阻塞。
type deadlineWriter struct {
	w       http.ResponseWriter
	rc      *http.ResponseController
	timeout time.Duration
}

func newDeadlineWriter(w http.ResponseWriter, timeout time.Duration) *deadlineWriter {
	return &deadlineWriter{
		w:       w,
		rc:      http.NewResponseController(w),
		timeout: timeout,
	}
}

func (dw *deadlineWriter) Write(p []byte) (int, error) {
	if dw.timeout > 0 {
		_ = dw.rc.SetWriteDeadline(time.Now().Add(dw.timeout))
	}
	return dw.w.Write(p)
}
