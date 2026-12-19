package ops

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/buildinfo"
	"zproxy/internal/logx"
	"zproxy/internal/platform/db"
)

const (
	maxClientErrorBodyBytes = 8192
	clientErrorRateMax      = 10
	clientErrorRateWindow   = time.Minute
)

// ---------- 问题库 ----------

func (s *HTTP) HandleListErrorLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 50
	if raw := q.Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	offset := 0
	if raw := q.Get("offset"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 || v > s.MaxOffset {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "offset must be between 0 and 50000")
			return
		}
		offset = v
	}
	searchQ := strings.TrimSpace(q.Get("q"))
	if len(searchQ) > s.MaxKeyword {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "query keyword too long (max 128 bytes)")
		return
	}
	var nodeID int64
	if raw := q.Get("node_id"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			nodeID = v
		}
	}
	// 先触发一次轻量刷盘，确保刚刚发生的错误立即可查
	if collector := s.Collector(); collector != nil {
		_ = collector.FlushNow(r.Context())
	}

	filter := ErrorLogFilter{
		Source:   q.Get("source"),
		Level:    q.Get("level"),
		NodeID:   nodeID,
		Resolved: q.Get("resolved"),
		Query:    searchQ,
		Limit:    limit,
		Offset:   offset,
	}
	items, total, err := s.store.ListErrorLogs(r.Context(), filter)
	if err != nil {
		s.ServerError(w, r, "handleListErrorLogs", err)
		return
	}
	curVer := strings.TrimSpace(buildinfo.Version)
	for i := range items {
		if items[i].Source == ErrorSourceAgent && items[i].AgentVersion != "" && items[i].CurrentAgentVersion != "" && items[i].AgentVersion != items[i].CurrentAgentVersion {
			items[i].OccurredInOldVersion = items[i].AgentVersion
		}
		if items[i].Source == ErrorSourceMaster {
			if items[i].MasterVersion == "" {
				// FIX107-B12：迁移前历史记录无 master_version，标记为升级前记录而非伪造版本号。
				items[i].OccurredInOldVersion = "pre_upgrade"
			} else if curVer != "" && items[i].MasterVersion != curVer {
				items[i].OccurredInOldVersion = items[i].MasterVersion
			}
		}
	}
	unresolved, uerr := s.store.CountUnresolvedErrors(r.Context())
	if uerr != nil {
		s.log.Warn("count unresolved error logs failed", "request_id", s.RequestID(r), "err", uerr)
	}
	unresolvedWarnings, werr := s.store.CountUnresolvedWarnings(r.Context())
	if werr != nil {
		s.log.Warn("count unresolved warning logs failed", "request_id", s.RequestID(r), "err", werr)
	}
	filteredUnresolved, ferr := s.store.CountUnresolvedErrorLogs(r.Context(), filter)
	countErr := false
	if ferr != nil {
		countErr = true
		s.log.Warn("count filtered unresolved error logs failed", "request_id", s.RequestID(r), "err", ferr)
	}
	resp := map[string]any{
		"items":               items,
		"total":               total,
		"unresolved_errors":   unresolved,
		"unresolved_warnings": unresolvedWarnings,
	}
	if countErr {
		resp["count_error"] = true
	} else {
		resp["filtered_unresolved"] = filteredUnresolved
	}
	s.WriteJSON(w, http.StatusOK, resp)
}

func (s *HTTP) handleErrorLogsSummary(w http.ResponseWriter, r *http.Request) {
	unresolved, err := s.store.CountUnresolvedErrors(r.Context())
	if err != nil {
		s.ServerError(w, r, "handleErrorLogsSummary", err)
		return
	}
	unresolvedWarnings, werr := s.store.CountUnresolvedWarnings(r.Context())
	if werr != nil {
		s.log.Warn("count unresolved warning logs failed", "request_id", s.RequestID(r), "err", werr)
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"unresolved_errors":   unresolved,
		"unresolved_warnings": unresolvedWarnings,
	})
}

func (s *HTTP) handleResolveErrorLog(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.WriteError(w, http.StatusBadRequest, "invalid_id", "invalid error log id")
		return
	}
	var req struct {
		Resolved *bool `json:"resolved"`
	}
	if err := s.DecodeOptionalJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	resolved := true
	if req.Resolved != nil {
		resolved = *req.Resolved
	}
	if err := s.store.ResolveErrorLog(r.Context(), id, resolved); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "error log not found")
			return
		}
		s.ServerError(w, r, "handleResolveErrorLog", err)
		return
	}
	s.RecordAudit(r, "system.error_log_resolve", strconv.FormatInt(id, 10), map[string]any{
		"id":       id,
		"resolved": resolved,
	})
	s.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "resolved": resolved})
}

func (s *HTTP) handleResolveAllErrorLogs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source string `json:"source"`
		Level  string `json:"level"`
		NodeID int64  `json:"node_id"`
		Query  string `json:"q"`
	}
	if err := s.DecodeOptionalJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	n, err := s.store.ResolveAllErrorLogs(r.Context(), ErrorLogFilter{
		Source: req.Source,
		Level:  req.Level,
		NodeID: req.NodeID,
		Query:  req.Query,
	})
	if err != nil {
		s.ServerError(w, r, "handleResolveAllErrorLogs", err)
		return
	}
	s.RecordAudit(r, "system.error_log_resolve_all", "error_logs", map[string]any{
		"source":         strings.TrimSpace(req.Source),
		"level":          strings.TrimSpace(req.Level),
		"q":              strings.TrimSpace(req.Query),
		"resolved_count": n,
	})
	s.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "resolved_count": n})
}

// ---------- 前端错误上报 ----------

type clientErrorLimiter struct {
	mu      sync.Mutex
	buckets map[string][]int64
}

func newClientErrorLimiter() *clientErrorLimiter {
	return &clientErrorLimiter{buckets: make(map[string][]int64)}
}

func (l *clientErrorLimiter) Allow(key string) bool {
	if l == nil {
		return true
	}
	now := time.Now().Unix()
	cutoff := now - int64(clientErrorRateWindow/time.Second)
	l.mu.Lock()
	defer l.mu.Unlock()
	ts := l.buckets[key]
	kept := ts[:0]
	for _, t := range ts {
		if t >= cutoff {
			kept = append(kept, t)
		}
	}
	if len(kept) >= clientErrorRateMax {
		l.buckets[key] = kept
		return false
	}
	kept = append(kept, now)
	l.buckets[key] = kept
	if len(l.buckets) > 1024 {
		for k, v := range l.buckets {
			if len(v) == 0 || v[len(v)-1] < cutoff {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) >= 4096 {
			if _, exists := l.buckets[key]; !exists {
				return false
			}
		}
	}
	return true
}

type clientErrorReq struct {
	Level     string `json:"level"`
	Component string `json:"component"`
	Message   string `json:"message"`
	Stack     string `json:"stack"`
	URL       string `json:"url"`
	RequestID string `json:"request_id"`
}

func (s *HTTP) handleAdminClientError(w http.ResponseWriter, r *http.Request) {
	_, tokenHash, ok := s.Session(r.Context())
	if !ok {
		s.WriteError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	s.ingestClientError(w, r, "admin:"+tokenHash, "web")
}

func (s *HTTP) HandlePortalClientError(w http.ResponseWriter, r *http.Request, userID int64) {
	s.ingestClientError(w, r, fmt.Sprintf("portal:%d", userID), "portal")
}

func (s *HTTP) ingestClientError(w http.ResponseWriter, r *http.Request, sessionKey, defaultComp string) {
	if !s.clientErrLimiter.Allow(sessionKey) {
		s.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many client error reports")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxClientErrorBodyBytes+1))
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "failed to read body")
		return
	}
	if len(raw) > maxClientErrorBodyBytes {
		s.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "payload exceeds 8KB")
		return
	}
	var req clientErrorReq
	if err := json.Unmarshal(raw, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	msg := logx.TruncateUTF8(logx.RedactString(strings.TrimSpace(req.Message)), 512)
	if msg == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "message is required")
		return
	}
	comp := strings.TrimSpace(req.Component)
	if comp == "" {
		comp = defaultComp
	}
	lvl := strings.ToLower(strings.TrimSpace(req.Level))
	if lvl != "warn" {
		lvl = "error"
	}

	detailParts := make([]string, 0, 3)
	if u := logx.RedactString(strings.TrimSpace(req.URL)); u != "" {
		detailParts = append(detailParts, "url: "+u)
	}
	if ua := strings.TrimSpace(r.Header.Get("User-Agent")); ua != "" {
		detailParts = append(detailParts, "ua: "+logx.TruncateUTF8(ua, 200))
	}
	if st := logx.RedactString(strings.TrimSpace(req.Stack)); st != "" {
		detailParts = append(detailParts, st)
	}
	detail := logx.TruncateUTF8(strings.Join(detailParts, "\n"), ErrorLogMaxDetailSize)

	reqID := strings.TrimSpace(req.RequestID)
	if reqID == "" {
		reqID = s.RequestID(r)
	}
	now := s.Now()
	entry := Entry{
		Source:        ErrorSourceWeb,
		NodeID:        0,
		Level:         lvl,
		Component:     comp,
		Message:       msg,
		Count:         1,
		FirstAt:       now,
		LastAt:        now,
		LastRequestID: reqID,
		Detail:        detail,
	}
	if collector := s.Collector(); collector != nil {
		collector.Record(entry)
	} else if s.store != nil {
		fp := logx.Fingerprint(entry.Source, 0, entry.Component, entry.Message)
		_, _ = s.store.UpsertErrorLogs(r.Context(), []ErrorLogUpsert{{
			Source:        entry.Source,
			Level:         entry.Level,
			Component:     entry.Component,
			Message:       entry.Message,
			Fingerprint:   fp,
			Count:         1,
			FirstAt:       now,
			LastAt:        now,
			LastRequestID: reqID,
			Detail:        detail,
		}})
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "request_id": reqID})
}
