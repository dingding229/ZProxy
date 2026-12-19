package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	defaultMaintenanceDrainTimeout = 30 * time.Second
	defaultWriteBodyReadTimeout    = 15 * time.Second
)

// ErrRestoreDrainTimeout 表示数据库恢复维护排空在途操作超时，已取消维护并恢复正常服务（N18）。
var ErrRestoreDrainTimeout = errors.New("server: timed out draining in-flight operations before restore")

// restoreWriteBarrier 在数据库恢复前停止接收新的写请求与登录签发，并在独立截止时间内排空在途操作（R2-06/N18）。
type restoreWriteBarrier struct {
	mu           sync.Mutex
	maintaining  bool
	inFlight     int
	inFlightCats map[string]int
	drained      chan struct{}
	drainTimeout time.Duration
	log          *slog.Logger
}

func newRestoreWriteBarrier(log *slog.Logger) *restoreWriteBarrier {
	return &restoreWriteBarrier{
		inFlightCats: make(map[string]int),
		drainTimeout: defaultMaintenanceDrainTimeout,
		log:          log,
	}
}

func (b *restoreWriteBarrier) AcquireCategory(category string) (func(), bool) {
	if b == nil {
		return func() {}, true
	}
	if category == "" {
		category = "write"
	}
	b.mu.Lock()
	if b.maintaining {
		b.mu.Unlock()
		return nil, false
	}
	b.inFlight++
	if b.inFlightCats == nil {
		b.inFlightCats = make(map[string]int)
	}
	b.inFlightCats[category]++
	b.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			b.inFlight--
			if b.inFlightCats[category] <= 1 {
				delete(b.inFlightCats, category)
			} else {
				b.inFlightCats[category]--
			}
			if b.inFlight == 0 && b.drained != nil {
				close(b.drained)
				b.drained = nil
			}
			b.mu.Unlock()
		})
	}, true
}

func (b *restoreWriteBarrier) BeginMaintenance(ctx context.Context) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	b.maintaining = true
	if b.inFlight == 0 {
		b.mu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	b.drained = ch
	timeout := b.drainTimeout
	b.mu.Unlock()

	if timeout <= 0 {
		timeout = defaultMaintenanceDrainTimeout
	}
	drainCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	select {
	case <-ch:
		return nil
	case <-drainCtx.Done():
		b.mu.Lock()
		b.maintaining = false
		if b.drained == ch {
			b.drained = nil
		}
		remaining := make([]string, 0, len(b.inFlightCats))
		for cat, cnt := range b.inFlightCats {
			remaining = append(remaining, fmt.Sprintf("%s=%d", cat, cnt))
		}
		total := b.inFlight
		log := b.log
		b.mu.Unlock()

		sort.Strings(remaining)
		if log != nil {
			log.Warn("restore maintenance drain timed out; cancelled maintenance and resumed service",
				"timeout", timeout,
				"remaining_total", total,
				"remaining_categories", remaining,
				"err", drainCtx.Err(),
			)
		}
		if errors.Is(drainCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return fmt.Errorf("%w (remaining: %s)", ErrRestoreDrainTimeout, strings.Join(remaining, ", "))
		}
		return drainCtx.Err()
	}
}

func (b *restoreWriteBarrier) EndMaintenance() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.maintaining = false
	b.drained = nil
	b.mu.Unlock()
}

// restoreBgJobTracker 跟踪由 HTTP 请求派生的有状态后台作业（如批量升级，N07）：
// 恢复前取消旧代次 context 并带独立超时排空在途作业，防止旧代后台任务继续写新库或向节点下发命令。
type restoreBgJobTracker struct {
	mu           sync.Mutex
	baseCtx      context.Context
	genCtx       context.Context
	genCancel    context.CancelFunc
	maintaining  bool
	inFlight     int
	inFlightCats map[string]int
	drained      chan struct{}
	drainTimeout time.Duration
	log          *slog.Logger
}

func newRestoreBgJobTracker(baseCtx context.Context, log *slog.Logger) *restoreBgJobTracker {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	genCtx, genCancel := context.WithCancel(baseCtx)
	return &restoreBgJobTracker{
		baseCtx:      baseCtx,
		genCtx:       genCtx,
		genCancel:    genCancel,
		inFlightCats: make(map[string]int),
		drainTimeout: defaultMaintenanceDrainTimeout,
		log:          log,
	}
}

func (t *restoreBgJobTracker) TryStart(category string) (context.Context, func(), bool) {
	if t == nil {
		return context.Background(), func() {}, true
	}
	if category == "" {
		category = "bg_job"
	}
	t.mu.Lock()
	if t.maintaining {
		t.mu.Unlock()
		return nil, nil, false
	}
	ctx := t.genCtx
	t.inFlight++
	t.inFlightCats[category]++
	t.mu.Unlock()

	var once sync.Once
	done := func() {
		once.Do(func() {
			t.mu.Lock()
			t.inFlight--
			if t.inFlightCats[category] <= 1 {
				delete(t.inFlightCats, category)
			} else {
				t.inFlightCats[category]--
			}
			if t.inFlight == 0 && t.drained != nil {
				close(t.drained)
				t.drained = nil
			}
			t.mu.Unlock()
		})
	}
	return ctx, done, true
}

func (t *restoreBgJobTracker) BeginMaintenance(ctx context.Context) error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	t.maintaining = true
	cancelOld := t.genCancel
	if t.inFlight == 0 {
		t.mu.Unlock()
		if cancelOld != nil {
			cancelOld()
		}
		return nil
	}
	ch := make(chan struct{})
	t.drained = ch
	timeout := t.drainTimeout
	t.mu.Unlock()

	if cancelOld != nil {
		cancelOld()
	}
	if timeout <= 0 {
		timeout = defaultMaintenanceDrainTimeout
	}
	drainCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	select {
	case <-ch:
		return nil
	case <-drainCtx.Done():
		t.mu.Lock()
		t.maintaining = false
		if t.drained == ch {
			t.drained = nil
		}
		t.genCtx, t.genCancel = context.WithCancel(t.baseCtx)
		remaining := make([]string, 0, len(t.inFlightCats))
		for cat, cnt := range t.inFlightCats {
			remaining = append(remaining, fmt.Sprintf("%s=%d", cat, cnt))
		}
		total := t.inFlight
		log := t.log
		t.mu.Unlock()

		sort.Strings(remaining)
		if log != nil {
			log.Warn("restore background job drain timed out; cancelled maintenance and resumed service",
				"timeout", timeout,
				"remaining_total", total,
				"remaining_categories", remaining,
				"err", drainCtx.Err(),
			)
		}
		if errors.Is(drainCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return fmt.Errorf("%w (remaining bg jobs: %s)", ErrRestoreDrainTimeout, strings.Join(remaining, ", "))
		}
		return drainCtx.Err()
	}
}

func (t *restoreBgJobTracker) EndMaintenance() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.maintaining = false
	t.drained = nil
	t.genCtx, t.genCancel = context.WithCancel(t.baseCtx)
	t.mu.Unlock()
}

type (
	authDBGenCtxKey        struct{}
	authDBInstanceIDCtxKey struct{}
)

func withAuthDBGen(ctx context.Context, gen uint64) context.Context {
	return context.WithValue(ctx, authDBGenCtxKey{}, gen)
}

func authDBGenFromContext(ctx context.Context) (uint64, bool) {
	v, ok := ctx.Value(authDBGenCtxKey{}).(uint64)
	return v, ok
}

func withAuthDBInstanceID(ctx context.Context, instID string) context.Context {
	return context.WithValue(ctx, authDBInstanceIDCtxKey{}, instID)
}

func authDBInstanceIDFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(authDBInstanceIDCtxKey{}).(string)
	return v, ok && v != ""
}

func isRestoreEndpoint(method, path string) bool {
	return method == http.MethodPost && (path == "/api/backups/restore" || path == "/api/backups/remote/restore")
}

// preReadBoundedBody 在进入恢复写屏障之前先按上限与读超时读取普通写请求体（N18），
// 避免慢速客户端在网络读阶段长期占用写屏障票据阻塞恢复排空。
func (s *Server) preReadBoundedBody(w http.ResponseWriter, r *http.Request) bool {
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	limit := s.requestBodyLimit(r)
	if r.ContentLength > limit {
		w.Header().Set("Connection", "close")
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
		return false
	}
	timeout := s.writeBodyReadTimeout
	if timeout <= 0 {
		timeout = defaultWriteBodyReadTimeout
	}
	rc := http.NewResponseController(w)
	deadlineSet := rc.SetReadDeadline(time.Now().Add(timeout)) == nil
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	_ = r.Body.Close()
	if deadlineSet {
		_ = rc.SetReadDeadline(time.Time{})
	}
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			writeError(w, http.StatusRequestTimeout, "request_timeout", "request body read timed out")
			return false
		}
		writeError(w, http.StatusBadRequest, "bad_request", "failed to read request body")
		return false
	}
	if int64(len(raw)) > limit {
		w.Header().Set("Connection", "close")
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	return true
}

func writeBarrierCategory(path string) string {
	switch {
	case path == "/api/auth/login" || path == "/api/auth/login/totp" || path == "/api/auth/setup":
		return "admin_login"
	case path == "/api/portal/auth/login" || path == "/api/portal/auth/login/totp":
		return "portal_login"
	case strings.HasPrefix(path, "/api/portal/"):
		return "portal_write"
	case path == "/api/users/batch":
		return "batch_users"
	default:
		return "admin_write"
	}
}

// releaseBeforeWriteRW 在响应头或响应体写入客户端前释放短期读代次票（H08），
// 确保鉴权至所有数据库读取与派生写入都在同一实例代次下完成，同时不持票等待慢客户端收完响应。
type releaseBeforeWriteRW struct {
	http.ResponseWriter
	release func()
}

func (w *releaseBeforeWriteRW) WriteHeader(code int) {
	if w.release != nil {
		w.release()
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *releaseBeforeWriteRW) Write(b []byte) (int, error) {
	if w.release != nil {
		w.release()
	}
	return w.ResponseWriter.Write(b)
}

func (w *releaseBeforeWriteRW) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Flush 在刷新流式响应前先释放短期读代次票，并通过 ResponseController 向下转发 Flush（R5-16）。
func (w *releaseBeforeWriteRW) Flush() {
	if w.release != nil {
		w.release()
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// withAPIGuard 负责 /api/* 的会话认证、数据库恢复写屏障与防 CSRF 的 Content-Type 检查。
func (s *Server) withAPIGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if hasDotSegment(p) {
			if s.StatusPageEnabled() {
				s.writeFake404(w, r)
				return
			}
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		if !strings.HasPrefix(p, "/api/") || p == wire.AgentWSPath || strings.HasPrefix(p, AgentIPListPathPrefix) {
			next.ServeHTTP(w, r)
			return
		}

		isMutating := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete

		if strings.HasPrefix(p, "/api/portal/") {
			if isMutating {
				if !s.preReadBoundedBody(w, r) {
					return
				}
				if s.writeBarrier != nil {
					release, ok := s.writeBarrier.AcquireCategory(writeBarrierCategory(p))
					if !ok {
						writeError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
						return
					}
					defer release()
				}
			}
			next.ServeHTTP(w, r)
			return
		}

		hasPortalCookie := false
		if pc, perr := r.Cookie(PortalSessionCookieName); perr == nil && pc.Value != "" {
			hasPortalCookie = true
		}

		if p == "/api/auth/login" || p == "/api/auth/login/totp" || p == "/api/auth/setup" {
			if p == "/api/auth/setup" && hasPortalCookie {
				writeError(w, http.StatusNotFound, "not_found", "not found")
				return
			}
			if isMutating && !isJSONContentType(r.Header.Get("Content-Type")) {
				writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
				return
			}
			if isMutating {
				if !s.preReadBoundedBody(w, r) {
					return
				}
				if s.writeBarrier != nil {
					release, ok := s.writeBarrier.AcquireCategory(writeBarrierCategory(p))
					if !ok {
						writeError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
						return
					}
					defer release()
				}
			}
			next.ServeHTTP(w, r)
			return
		}

		cookie, err := r.Cookie(auth.SessionCookieName)
		if err != nil || cookie.Value == "" {
			if hasPortalCookie {
				// 用户门户会话访问任意管理接口（含 /api/users/{id}/access*）一律返回 404，不暴露管理接口存在
				writeError(w, http.StatusNotFound, "not_found", "not found")
				return
			}
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}

		authDBGen := s.store.RestoreGeneration()
		authDBInstanceID := s.store.CurrentDBInstanceID()
		admin, tokenHash, err := s.auth.Authenticate(r.Context(), cookie.Value)
		if err != nil {
			if errors.Is(err, auth.ErrUnauthorized) {
				if hasPortalCookie {
					writeError(w, http.StatusNotFound, "not_found", "not found")
					return
				}
				writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
				return
			}
			s.serverError(w, r, "withAPIGuard", err)
			return
		}

		isMultipartRestore := r.Method == http.MethodPost && p == "/api/backups/restore" && isMultipartContentType(r.Header.Get("Content-Type"))
		if isMultipartRestore {
			if r.Header.Get("X-ZProxy-Request") != "1" {
				writeError(w, http.StatusForbidden, "csrf_required", "missing X-ZProxy-Request header")
				return
			}
		} else if isMutating && !isJSONContentType(r.Header.Get("Content-Type")) {
			writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
			return
		}

		if s.afterAuthHook != nil {
			s.afterAuthHook()
		}

		// R2-06/N18/H08：
		// - 非恢复类写请求：先有界读取请求体，再获取写屏障，若代次变化则重新鉴权；
		// - 非恢复类只读请求（GET/HEAD）：获取短期读代次票（在写入响应前自动释放），防止鉴权与数据读取跨库。
		if isMutating && !isRestoreEndpoint(r.Method, p) {
			if !s.preReadBoundedBody(w, r) {
				return
			}
			if s.writeBarrier != nil {
				release, ok := s.writeBarrier.AcquireCategory(writeBarrierCategory(p))
				if !ok {
					writeError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
					return
				}
				defer release()

				if curGen := s.store.RestoreGeneration(); curGen != authDBGen {
					authDBGen = curGen
					authDBInstanceID = s.store.CurrentDBInstanceID()
					admin, tokenHash, err = s.auth.Authenticate(r.Context(), cookie.Value)
					if err != nil {
						if errors.Is(err, auth.ErrUnauthorized) {
							if hasPortalCookie {
								writeError(w, http.StatusNotFound, "not_found", "not found")
								return
							}
							writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
							return
						}
						s.serverError(w, r, "withAPIGuard", err)
						return
					}
				}
			}
		} else if !isMutating && !isRestoreEndpoint(r.Method, p) && s.writeBarrier != nil {
			release, ok := s.writeBarrier.AcquireCategory("admin_get")
			if !ok {
				writeError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
				return
			}
			defer release()

			if curGen := s.store.RestoreGeneration(); curGen != authDBGen {
				authDBGen = curGen
				authDBInstanceID = s.store.CurrentDBInstanceID()
				admin, tokenHash, err = s.auth.Authenticate(r.Context(), cookie.Value)
				if err != nil {
					if errors.Is(err, auth.ErrUnauthorized) {
						if hasPortalCookie {
							writeError(w, http.StatusNotFound, "not_found", "not found")
							return
						}
						writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
						return
					}
					s.serverError(w, r, "withAPIGuard", err)
					return
				}
			}
			w = &releaseBeforeWriteRW{ResponseWriter: w, release: release}
		}

		setRequestAdminName(r, admin.Username)
		ctx := auth.WithSession(r.Context(), admin, tokenHash)
		ctx = withAuthDBGen(ctx, authDBGen)
		ctx = withAuthDBInstanceID(ctx, authDBInstanceID)
		ctx = store.WithHistoryMeta(ctx, store.HistoryMeta{
			Actor: admin.Username,
			IP:    clientIPString(r),
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func isMultipartContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "multipart/form-data")
}

func (s *Server) handleGetSetupStatus(w http.ResponseWriter, r *http.Request) {
	needs, err := s.auth.NeedsSetup(r.Context())
	if err != nil {
		s.serverError(w, r, "handleGetSetupStatus", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"needs_setup": needs})
}

func (s *Server) handleSetupAdmin(w http.ResponseWriter, r *http.Request) {
	// 先校验是否处于待注册状态：已有管理员时直接返回 404，不解析或泄露任何状态。
	needs, err := s.auth.NeedsSetup(r.Context())
	if err != nil {
		s.serverError(w, r, "handleSetupAdmin", err)
		return
	}
	if !needs {
		writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}

	var req struct {
		SetupKey string `json:"setup_key"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.SetupKey = strings.TrimSpace(req.SetupKey)
	if len(req.Username) > auth.MaxAdminUsernameBytes {
		writeError(w, http.StatusUnauthorized, "invalid_setup_key", "invalid setup key")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.SetupKey == "" || req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "setup_key, username and password are required")
		return
	}

	ip := clientIPString(r)
	ua := r.UserAgent()
	admin, token, err := s.auth.SetupAdmin(r.Context(), req.SetupKey, req.Username, req.Password, ip, ua)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrSetupNotAvailable):
			writeError(w, http.StatusNotFound, "not_found", "not found")
		case errors.Is(err, auth.ErrRateLimited):
			s.auditLogin429(r.Context(), "", req.Username, "auth.setup_failed", "rate_limited", ua, ip)
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many failed attempts, please try again later")
		case errors.Is(err, auth.ErrInvalidSetupKey):
			s.auditLoginFailure(r.Context(), "", req.Username, "auth.setup_failed", ua, ip, map[string]any{"reason": "invalid_setup_key"})
			writeError(w, http.StatusUnauthorized, "invalid_setup_key", "invalid setup key")
		case errors.Is(err, auth.ErrInvalidUsername):
			writeError(w, http.StatusBadRequest, "invalid_username", "username must be 2-32 characters starting with a letter or digit (letters, digits, _, ., -)")
		case errors.Is(err, auth.ErrWeakPassword):
			writeError(w, http.StatusBadRequest, "weak_password", "password must be at least 8 characters")
		case errors.Is(err, auth.ErrPasswordTooLong):
			writeError(w, http.StatusBadRequest, "password_too_long", "password must not exceed 72 bytes")
		default:
			s.serverError(w, r, "handleSetupAdmin", err)
		}
		return
	}

	s.auth.SetSessionCookie(w, r, token)
	s.audit(r.Context(), admin.Username, "auth.admin_setup", admin.Username, map[string]any{"user_agent": ua}, ip)
	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":       admin.ID,
			"username": admin.Username,
		},
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.Username) > auth.MaxAdminUsernameBytes {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "username and password are required")
		return
	}

	ip := clientIPString(r)
	ua := r.UserAgent()
	res, err := s.auth.LoginStep1(r.Context(), req.Username, req.Password, ip, ua)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAccountLocked):
			s.auditLogin429(r.Context(), "", req.Username, "auth.login_failed", "account_locked", ua, ip)
			if s.alerts != nil {
				s.alerts.RecordAdminLoginFailure(r.Context(), req.Username, ip, "account_locked")
			}
			writeError(w, http.StatusTooManyRequests, "account_locked", "account temporarily locked due to too many failed login attempts")
		case errors.Is(err, auth.ErrRateLimited):
			s.auditLogin429(r.Context(), "", req.Username, "auth.login_failed", "rate_limited", ua, ip)
			if s.alerts != nil {
				s.alerts.RecordAdminLoginFailure(r.Context(), req.Username, ip, "rate_limited")
			}
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many failed login attempts, please try again later")
		case errors.Is(err, auth.ErrInvalidCredentials):
			s.auditLoginFailure(r.Context(), "", req.Username, "auth.login_failed", ua, ip, map[string]any{"reason": "invalid_credentials"})
			if s.alerts != nil {
				s.alerts.RecordAdminLoginFailure(r.Context(), req.Username, ip, "invalid_credentials")
			}
			writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		default:
			s.serverError(w, r, "handleLogin", err)
		}
		return
	}

	if res.TOTPRequired {
		writeJSON(w, http.StatusOK, map[string]any{
			"totp_required": true,
			"challenge":     res.Challenge,
		})
		return
	}

	s.auth.SetSessionCookie(w, r, res.Token)
	if s.alerts != nil {
		s.alerts.CheckAndEmitAdminLoginNewIP(r.Context(), res.Admin.Username, ip, ua)
	}
	s.audit(r.Context(), res.Admin.Username, "auth.login", res.Admin.Username, map[string]any{"user_agent": ua}, ip)
	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":       res.Admin.ID,
			"username": res.Admin.Username,
		},
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	admin, tokenHash, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	if err := s.auth.Logout(r.Context(), tokenHash); err != nil {
		s.serverError(w, r, "handleLogout", err)
		return
	}
	s.auth.ClearSessionCookie(w, r)
	s.audit(r.Context(), admin.Username, "auth.logout", admin.Username, nil, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	admin, _, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	recoveryLeft := 0
	if admin.TOTPEnabled {
		var err error
		recoveryLeft, err = s.store.CountUnusedRecoveryCodes(r.Context(), admin.ID)
		if err != nil {
			s.serverError(w, r, "handleMe", err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                  admin.ID,
		"username":            admin.Username,
		"totp_enabled":        admin.TOTPEnabled,
		"recovery_codes_left": recoveryLeft,
	})
}

func (s *Server) allowSensitiveOp(tokenHash, ip string) bool {
	if s.sensitiveLimiter == nil {
		return true
	}
	key := tokenHash + "|" + ip
	return s.sensitiveLimiter.AllowAndRecord(key)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	admin, tokenHash, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	if !s.allowSensitiveOp(tokenHash, clientIPString(r)) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
		Code        string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.OldPassword == "" || req.NewPassword == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "old_password and new_password are required")
		return
	}
	if len([]rune(req.NewPassword)) < 8 {
		writeError(w, http.StatusBadRequest, "weak_password", "new password must be at least 8 characters")
		return
	}
	if len(req.NewPassword) > 72 {
		writeError(w, http.StatusBadRequest, "password_too_long", "new password must not exceed 72 bytes")
		return
	}

	if err := s.auth.ChangePasswordWithTOTP(r.Context(), admin.ID, tokenHash, req.OldPassword, req.NewPassword, req.Code); err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidPassword):
			writeError(w, http.StatusBadRequest, "invalid_password", "old password is incorrect")
			return
		case errors.Is(err, auth.ErrInvalidTOTP):
			writeError(w, http.StatusBadRequest, "invalid_totp", "invalid totp or recovery code")
			return
		default:
			s.serverError(w, r, "handleChangePassword", err)
			return
		}
	}
	s.audit(r.Context(), admin.Username, "auth.password_change", admin.Username, nil, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type sessionDTO struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	Current   bool   `json:"current"`
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	admin, currentHash, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	sessions, err := s.store.ListSessionsByAdmin(r.Context(), admin.ID, store.Now())
	if err != nil {
		s.serverError(w, r, "handleListSessions", err)
		return
	}
	out := make([]sessionDTO, 0, len(sessions))
	for _, sess := range sessions {
		id := sess.TokenHash
		if len(id) > 8 {
			id = id[:8]
		}
		out = append(out, sessionDTO{
			ID:        id,
			CreatedAt: sess.CreatedAt,
			ExpiresAt: sess.ExpiresAt,
			IP:        sess.IP,
			UserAgent: sess.UserAgent,
			Current:   sess.TokenHash == currentHash,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	admin, currentHash, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if len(id) != 8 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid session id")
		return
	}
	if _, err := hex.DecodeString(id); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid session id")
		return
	}
	if len(currentHash) >= 8 && strings.EqualFold(currentHash[:8], id) {
		writeError(w, http.StatusBadRequest, "cannot_revoke_current", "cannot revoke current session")
		return
	}
	deleted, err := s.store.DeleteSessionByPrefix(r.Context(), admin.ID, id)
	if err != nil {
		s.serverError(w, r, "handleRevokeSession", err)
		return
	}
	if !deleted {
		writeError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	s.auth.InvalidateSessionPrefix(admin.ID, id)
	s.audit(r.Context(), admin.Username, "auth.session_revoke", id, nil, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	admin, currentHash, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	if err := s.store.DeleteOtherSessions(r.Context(), admin.ID, currentHash); err != nil {
		s.serverError(w, r, "handleRevokeOtherSessions", err)
		return
	}
	s.auth.InvalidateOtherAdminSessions(admin.ID, currentHash)
	s.audit(r.Context(), admin.Username, "auth.sessions_revoke_others", admin.Username, nil, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	body := r.Body
	if _, ok := body.(*maxBytesBodyTracker); !ok {
		body = http.MaxBytesReader(nil, body, defaultMaxBodyBytes)
	}
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// decodeOptionalJSON 解析可选的 JSON 请求体（支持 Content-Length 未知的 chunked 传输；空请求体视作未传参数）。
func decodeOptionalJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	defer r.Body.Close()
	body := r.Body
	if _, ok := body.(*maxBytesBodyTracker); !ok {
		body = http.MaxBytesReader(nil, body, defaultMaxBodyBytes)
	}
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}
