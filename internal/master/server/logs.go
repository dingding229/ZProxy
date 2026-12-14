package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

func (s *Server) registerLogRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/nodes/{id}/logs", s.handleNodeLogsSSE)
}

// responseSupportsFlush 沿 Unwrap 链检查最底层 ResponseWriter 是否支持流式 Flush（R5-16）。
func responseSupportsFlush(w http.ResponseWriter) bool {
	type rwUnwrapper interface {
		Unwrap() http.ResponseWriter
	}
	type flushErrorer interface {
		FlushError() error
	}
	cur := w
	for cur != nil {
		u, ok := cur.(rwUnwrapper)
		if !ok {
			break
		}
		next := u.Unwrap()
		if next == nil || next == cur {
			break
		}
		cur = next
	}
	if cur == nil {
		return false
	}
	if _, ok := cur.(http.Flusher); ok {
		return true
	}
	if _, ok := cur.(flushErrorer); ok {
		return true
	}
	return false
}

func (s *Server) handleNodeLogsSSE(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())

	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}

	source := strings.TrimSpace(r.URL.Query().Get("source"))
	if source == "" {
		source = "agent"
	}
	if source != "agent" && source != "access" {
		writeError(w, http.StatusBadRequest, "bad_request", "source must be agent or access")
		return
	}

	lines := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("lines")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid lines parameter")
			return
		}
		if v > 1000 {
			v = 1000
		}
		lines = v
	}

	node, err := s.store.GetNode(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleNodeLogsSSE", err, "node_id", id)
		return
	}

	if !responseSupportsFlush(w) {
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "streaming unsupported", "handleNodeLogsSSE", errors.New("response writer does not implement http.Flusher"), "node_id", id)
		return
	}

	releaseSSE, ok := s.sseLimiter.Acquire(clientIPString(r))
	if !ok {
		writeError(w, http.StatusTooManyRequests, "sse_limit_exceeded", "too many concurrent log streams")
		return
	}
	defer releaseSSE()

	ch, unsub, err := s.hub.SubscribeLogEvents(id, source, lines)
	if err != nil {
		if errors.Is(err, hub.ErrNodeOffline) {
			writeError(w, http.StatusConflict, "node_offline", "node is offline")
			return
		}
		if errors.Is(err, hub.ErrTooManyLogSubscribers) {
			writeError(w, http.StatusTooManyRequests, "sse_limit_exceeded", "too many concurrent log streams")
			return
		}
		s.serverError(w, r, "handleNodeLogsSSE", err, "node_id", id)
		return
	}
	defer unsub()

	s.audit(r.Context(), admin.Username, "node.logs_view", node.Name, map[string]any{
		"node_id": id,
		"source":  source,
		"lines":   lines,
	}, clientIPString(r))

	rc := http.NewResponseController(w)
	writeSSE := func(format string, args ...any) error {
		_ = rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout))
		if _, err := fmt.Fprintf(w, format, args...); err != nil {
			return err
		}
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		return nil
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if err := writeSSE(": connected\n\n"); err != nil {
		return
	}

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	// FIX107-T05：周期性复核管理员会话有效性（注销、改密、撤销或自然过期后及时终止存量 SSE 日志流）。
	authCheckInterval := s.sseAuthCheckInterval
	if authCheckInterval <= 0 {
		authCheckInterval = 30 * time.Second
	}
	var sessionToken string
	if c, cerr := r.Cookie(auth.SessionCookieName); cerr == nil && c != nil {
		sessionToken = c.Value
	}
	var authCheckCh <-chan time.Time
	if s.auth != nil && sessionToken != "" {
		authTicker := time.NewTicker(authCheckInterval)
		defer authTicker.Stop()
		authCheckCh = authTicker.C
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case <-authCheckCh:
			if _, _, aerr := s.auth.Authenticate(r.Context(), sessionToken); aerr != nil {
				_ = writeSSE("event: close\ndata: {\"reason\":\"session_expired\"}\n\n")
				return
			}
		case <-keepalive.C:
			if err := writeSSE(": keepalive\n\n"); err != nil {
				return
			}
		case ev, ok := <-ch:
			if !ok {
				_ = writeSSE("event: close\ndata: {\"reason\":\"node_disconnected\"}\n\n")
				return
			}
			payload := ev.JSON
			if len(payload) == 0 {
				var err error
				payload, err = json.Marshal(ev.Chunk)
				if err != nil {
					continue
				}
			}
			if err := writeSSE("data: %s\n\n", payload); err != nil {
				return
			}
		}
	}
}
