package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"
	"sync/atomic"

	"zproxy/internal/logx"
	"zproxy/internal/master/auth"
)

const (
	ctxRequestID ctxKey = 100
	ctxErrLogged ctxKey = 101
	ctxAdminSlot ctxKey = 102
)

// StatusClientClosedRequest 表示客户端中途断开连接（非服务端故障，不计 5xx、不入问题库）。
const StatusClientClosedRequest = 499

// RequestID 返回当前请求的 12 位短编号；若尚未注入则返回空串。
func RequestID(r *http.Request) string {
	if r == nil {
		return ""
	}
	id, _ := r.Context().Value(ctxRequestID).(string)
	return id
}

func markRequestErrorLogged(r *http.Request) {
	if r == nil {
		return
	}
	if flag, ok := r.Context().Value(ctxErrLogged).(*atomic.Bool); ok && flag != nil {
		flag.Store(true)
	}
}

func isRequestErrorLogged(r *http.Request) bool {
	if r == nil {
		return false
	}
	if flag, ok := r.Context().Value(ctxErrLogged).(*atomic.Bool); ok && flag != nil {
		return flag.Load()
	}
	return false
}

func generateRequestID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "000000000000"
	}
	return hex.EncodeToString(b[:])
}

func setRequestAdminName(r *http.Request, name string) {
	if r == nil || name == "" {
		return
	}
	if slot, ok := r.Context().Value(ctxAdminSlot).(*atomic.Pointer[string]); ok && slot != nil {
		n := name
		slot.Store(&n)
	}
}

func adminNameFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if admin, _, ok := auth.SessionFromContext(r.Context()); ok {
		return admin.Username
	}
	if slot, ok := r.Context().Value(ctxAdminSlot).(*atomic.Pointer[string]); ok && slot != nil {
		if p := slot.Load(); p != nil {
			return *p
		}
	}
	return ""
}

// isClientDisconnect 判断错误是否由客户端中途主动断开（context.Canceled 或 SQLite interrupt）引起。
func isClientDisconnect(r *http.Request, err error) bool {
	if r == nil || !errors.Is(r.Context().Err(), context.Canceled) {
		return false
	}
	if err == nil {
		return true
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "context canceled") ||
		strings.Contains(msg, "sqlite_interrupt") ||
		strings.Contains(msg, "interrupted")
}

// serverError 是所有 500 内部错误的统一出口：结构化记录 Error 日志（含 op、request_id、管理员与 err），
// 并返回包含 request_id 的标准 500 JSON 响应。
// 若为客户端中途断开导致的取消/中断，则按 499 + Debug 处理，不进入问题库也不告警。
func (s *Server) serverError(w http.ResponseWriter, r *http.Request, op string, err error, attrs ...any) {
	s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "internal server error", op, err, attrs...)
}

// serverErrorWithCode 允许自定义 HTTP 状态码（500/502）、错误码与对外消息，同时记录结构化 Error 日志。
func (s *Server) serverErrorWithCode(w http.ResponseWriter, r *http.Request, status int, errCode, msg, op string, err error, attrs ...any) {
	if isClientDisconnect(r, err) {
		if s.log != nil {
			s.log.Debug("client disconnected before response",
				"op", op,
				"request_id", RequestID(r),
				"method", r.Method,
				"path", redactPath(r.URL.RequestURI()),
				"err", err,
			)
		}
		if rec, ok := w.(*statusRecorder); ok {
			if !rec.hijacked && rec.status == 0 {
				rec.status = StatusClientClosedRequest
			}
		} else {
			w.WriteHeader(StatusClientClosedRequest)
		}
		return
	}

	markRequestErrorLogged(r)
	if s.log != nil {
		args := make([]any, 0, 10+len(attrs))
		if op != "" {
			args = append(args, "op", op)
		}
		if reqID := RequestID(r); reqID != "" {
			args = append(args, "request_id", reqID)
		}
		if admin := adminNameFromRequest(r); admin != "" {
			args = append(args, "admin", admin)
		}
		if r != nil {
			args = append(args, "method", r.Method, "path", redactPath(r.URL.RequestURI()))
		}
		if err != nil {
			args = append(args, "err", err)
		}
		args = append(args, attrs...)
		s.log.Error("http server error", args...)
	}
	writeError(w, status, errCode, logx.SanitizeError("", msg, 512))
}

// withRecover 捕获处理器 panic，记录 Error 级堆栈并返回标准 500。
// 流式/WebSocket 已写头或已劫持连接不再重复写响应；http.ErrAbortHandler 原样抛出。
func (s *Server) withRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var adminSlot atomic.Pointer[string]
		r = r.WithContext(context.WithValue(r.Context(), ctxAdminSlot, &adminSlot))
		defer func() {
			rv := recover()
			if rv == nil {
				return
			}
			if rv == http.ErrAbortHandler {
				panic(rv)
			}
			markRequestErrorLogged(r)
			stack := string(debug.Stack())
			if s.log != nil {
				s.log.Error("http handler panic recovered",
					"op", "http.panic",
					"request_id", RequestID(r),
					"admin", adminNameFromRequest(r),
					"method", r.Method,
					"path", redactPath(r.URL.RequestURI()),
					"panic", fmt.Sprint(rv),
					"stack", stack,
				)
			}
			if rec, ok := w.(*statusRecorder); ok {
				if rec.hijacked || rec.status != 0 {
					return
				}
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		}()
		next.ServeHTTP(w, r)
	})
}
