package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/buildinfo"
	"zproxy/internal/logx"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/errlog"
	"zproxy/internal/master/store"
	"zproxy/internal/watchdog"
)

const (
	maxClientErrorBodyBytes = 8192
	clientErrorRateMax      = 10
	clientErrorRateWindow   = time.Minute
	masterLogReadMaxBytes   = 4 << 20 // 4 MiB tail read window
	masterLogMaxLines       = 1000
	defaultDebugDurationMin = 30
)

// WithErrorCollector 注入问题库收集器（LOG1）。
func WithErrorCollector(c *errlog.Collector) Option {
	return func(s *Server) {
		if c != nil {
			s.errCollector = c
		}
	}
}

// WithWatchdog 注入主控后台任务看门狗（LOG1）。
func WithWatchdog(w *watchdog.Registry) Option {
	return func(s *Server) {
		if w != nil {
			s.watchdog = w
		}
	}
}

// WithLogLevelVar 注入动态日志级别控制器（LOG1-G）。
func WithLogLevelVar(lv *slog.LevelVar) Option {
	return func(s *Server) {
		if lv != nil {
			s.logLevel = lv
			s.baseLogLevel = lv.Level()
		}
	}
}

func (s *Server) registerSystemLogRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/system/error-logs", s.handleListErrorLogs)
	mux.HandleFunc("GET /api/system/error-logs/summary", s.handleErrorLogsSummary)
	mux.HandleFunc("POST /api/system/error-logs/{id}/resolve", s.handleResolveErrorLog)
	mux.HandleFunc("POST /api/system/error-logs/resolve-all", s.handleResolveAllErrorLogs)
	mux.HandleFunc("GET /api/system/logs", s.handleGetMasterLogs)
	mux.HandleFunc("GET /api/system/tasks", s.handleListWatchdogTasks)
	mux.HandleFunc("GET /api/system/log-level", s.handleGetLogLevel)
	mux.HandleFunc("PUT /api/system/log-level", s.handleSetLogLevel)
	mux.HandleFunc("GET /api/system/diagnostics.zip", s.handleDiagnosticsZip)
	mux.HandleFunc("POST /api/client-errors", s.handleAdminClientError)
	mux.HandleFunc("POST /api/portal/client-errors", s.withPortalAuth(s.handlePortalClientError))

	// 仅在设置了 E2E 测试环境变量时暴露 500 注入测试接口，生产默认关闭
	if os.Getenv("ZPROXY_ENABLE_LOG1_TEST_HOOK") == "1" {
		mux.HandleFunc("POST /api/system/test-500", func(w http.ResponseWriter, r *http.Request) {
			s.serverError(w, r, "test.inject_500", errors.New("injected log1 test failure"))
		})
	}
}

// ---------- 问题库 ----------

func (s *Server) handleListErrorLogs(w http.ResponseWriter, r *http.Request) {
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
		if err != nil || v < 0 || v > maxQueryOffset {
			writeError(w, http.StatusBadRequest, "bad_request", "offset must be between 0 and 50000")
			return
		}
		offset = v
	}
	searchQ := strings.TrimSpace(q.Get("q"))
	if len(searchQ) > maxKeywordLen {
		writeError(w, http.StatusBadRequest, "bad_request", "query keyword too long (max 128 bytes)")
		return
	}
	var nodeID int64
	if raw := q.Get("node_id"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			nodeID = v
		}
	}
	// 先触发一次轻量刷盘，确保刚刚发生的错误立即可查
	if s.errCollector != nil {
		_ = s.errCollector.FlushNow(r.Context())
	}

	filter := store.ErrorLogFilter{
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
		s.serverError(w, r, "handleListErrorLogs", err)
		return
	}
	curVer := strings.TrimSpace(buildinfo.Version)
	for i := range items {
		if items[i].Source == store.ErrorSourceAgent && items[i].AgentVersion != "" && items[i].CurrentAgentVersion != "" && items[i].AgentVersion != items[i].CurrentAgentVersion {
			items[i].OccurredInOldVersion = items[i].AgentVersion
		}
		if items[i].Source == store.ErrorSourceMaster {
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
		s.log.Warn("count unresolved error logs failed", "request_id", RequestID(r), "err", uerr)
	}
	unresolvedWarnings, werr := s.store.CountUnresolvedWarnings(r.Context())
	if werr != nil {
		s.log.Warn("count unresolved warning logs failed", "request_id", RequestID(r), "err", werr)
	}
	filteredUnresolved, ferr := s.store.CountUnresolvedErrorLogs(r.Context(), filter)
	countErr := false
	if ferr != nil {
		countErr = true
		s.log.Warn("count filtered unresolved error logs failed", "request_id", RequestID(r), "err", ferr)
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
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleErrorLogsSummary(w http.ResponseWriter, r *http.Request) {
	unresolved, err := s.store.CountUnresolvedErrors(r.Context())
	if err != nil {
		s.serverError(w, r, "handleErrorLogsSummary", err)
		return
	}
	unresolvedWarnings, werr := s.store.CountUnresolvedWarnings(r.Context())
	if werr != nil {
		s.log.Warn("count unresolved warning logs failed", "request_id", RequestID(r), "err", werr)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"unresolved_errors":   unresolved,
		"unresolved_warnings": unresolvedWarnings,
	})
}

func (s *Server) handleResolveErrorLog(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid error log id")
		return
	}
	var req struct {
		Resolved *bool `json:"resolved"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	resolved := true
	if req.Resolved != nil {
		resolved = *req.Resolved
	}
	if err := s.store.ResolveErrorLog(r.Context(), id, resolved); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "error log not found")
			return
		}
		s.serverError(w, r, "handleResolveErrorLog", err)
		return
	}
	s.recordAudit(r, "system.error_log_resolve", strconv.FormatInt(id, 10), map[string]any{
		"id":       id,
		"resolved": resolved,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "resolved": resolved})
}

func (s *Server) handleResolveAllErrorLogs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source string `json:"source"`
		Level  string `json:"level"`
		NodeID int64  `json:"node_id"`
		Query  string `json:"q"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	n, err := s.store.ResolveAllErrorLogs(r.Context(), store.ErrorLogFilter{
		Source: req.Source,
		Level:  req.Level,
		NodeID: req.NodeID,
		Query:  req.Query,
	})
	if err != nil {
		s.serverError(w, r, "handleResolveAllErrorLogs", err)
		return
	}
	s.recordAudit(r, "system.error_log_resolve_all", "error_logs", map[string]any{
		"source":         strings.TrimSpace(req.Source),
		"level":          strings.TrimSpace(req.Level),
		"q":              strings.TrimSpace(req.Query),
		"resolved_count": n,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "resolved_count": n})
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

func (s *Server) handleAdminClientError(w http.ResponseWriter, r *http.Request) {
	_, tokenHash, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	s.ingestClientError(w, r, "admin:"+tokenHash, "web")
}

func (s *Server) handlePortalClientError(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	s.ingestClientError(w, r, fmt.Sprintf("portal:%d", user.ID), "portal")
}

func (s *Server) ingestClientError(w http.ResponseWriter, r *http.Request, sessionKey, defaultComp string) {
	if !s.clientErrLimiter.Allow(sessionKey) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many client error reports")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxClientErrorBodyBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "failed to read body")
		return
	}
	if len(raw) > maxClientErrorBodyBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "payload exceeds 8KB")
		return
	}
	var req clientErrorReq
	if err := json.Unmarshal(raw, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	msg := logx.TruncateUTF8(logx.RedactString(strings.TrimSpace(req.Message)), 512)
	if msg == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "message is required")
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
	detail := logx.TruncateUTF8(strings.Join(detailParts, "\n"), store.ErrorLogMaxDetailSize)

	reqID := strings.TrimSpace(req.RequestID)
	if reqID == "" {
		reqID = RequestID(r)
	}
	now := store.Now()
	entry := errlog.Entry{
		Source:        store.ErrorSourceWeb,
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
	if s.errCollector != nil {
		s.errCollector.Record(entry)
	} else if s.store != nil {
		fp := logx.Fingerprint(entry.Source, 0, entry.Component, entry.Message)
		_, _ = s.store.UpsertErrorLogs(r.Context(), []store.ErrorLogUpsert{{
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
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "request_id": reqID})
}

// ---------- 主控日志读取 ----------

type masterLogLine struct {
	Time      string         `json:"time,omitempty"`
	Level     string         `json:"level,omitempty"`
	Msg       string         `json:"msg,omitempty"`
	RequestID string         `json:"request_id,omitempty"`
	Fields    map[string]any `json:"fields,omitempty"`
}

func (s *Server) masterLogFilePath() string {
	if s.cfg == nil {
		return ""
	}
	if p := strings.TrimSpace(s.cfg.Log.File); p != "" {
		return p
	}
	if strings.TrimSpace(s.cfg.DataDir) != "" {
		return filepath.Join(s.cfg.DataDir, "logs", "master.log")
	}
	return ""
}

func (s *Server) handleGetMasterLogs(w http.ResponseWriter, r *http.Request) {
	path := s.masterLogFilePath()
	if path == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"items": []masterLogLine{},
			"total": 0,
		})
		return
	}
	q := r.URL.Query()
	levelFilter := strings.ToLower(strings.TrimSpace(q.Get("level")))
	keyword := strings.ToLower(strings.TrimSpace(q.Get("q")))
	reqIDFilter := strings.TrimSpace(q.Get("request_id"))
	limit := 200
	if raw := q.Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	if limit > masterLogMaxLines {
		limit = masterLogMaxLines
	}

	rawLines, fileSize, err := readTailLines(path, masterLogReadMaxBytes, 5000)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusOK, map[string]any{
				"items":     []masterLogLine{},
				"total":     0,
				"file_size": 0,
			})
			return
		}
		s.serverError(w, r, "handleGetMasterLogs", err)
		return
	}

	isDownload := q.Get("download") == "1"
	if len(keyword) > maxKeywordLen || len(reqIDFilter) > maxKeywordLen {
		writeError(w, http.StatusBadRequest, "bad_request", "query keyword too long (max 128 bytes)")
		return
	}
	if isDownload {
		release, ok := acquireSem(s.exportSem)
		if !ok {
			writeError(w, http.StatusTooManyRequests, "export_busy", "too many concurrent exports or downloads, please try again later")
			return
		}
		defer release()
	}
	levelToken := ""
	if levelFilter != "" && levelFilter != "all" {
		levelToken = `"level":"` + levelFilter + `"`
	}

	// 从尾部往前扫描：先对原始行做字符串预过滤再 JSON 解析，凑满 limit 条立即停止。
	if isDownload {
		rawMatched := make([]string, 0, min(len(rawLines), limit))
		for i := len(rawLines) - 1; i >= 0 && len(rawMatched) < limit; i-- {
			line := rawLines[i]
			if strings.TrimSpace(line) == "" {
				continue
			}
			if !matchRawLogLine(line, levelToken, reqIDFilter, keyword) {
				continue
			}
			rawMatched = append(rawMatched, line)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="master.log"`)
		w.WriteHeader(http.StatusOK)
		for i := len(rawMatched) - 1; i >= 0; i-- {
			_, _ = io.WriteString(w, logx.RedactString(rawMatched[i])+"\n")
		}
		return
	}

	matched := make([]masterLogLine, 0, min(len(rawLines), limit))
	for i := len(rawLines) - 1; i >= 0 && len(matched) < limit; i-- {
		line := rawLines[i]
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !matchRawLogLine(line, levelToken, reqIDFilter, keyword) {
			continue
		}
		parsed := parseMasterLogLine(line)
		if levelFilter != "" && levelFilter != "all" && !strings.EqualFold(parsed.Level, levelFilter) {
			continue
		}
		matched = append(matched, parsed)
	}

	// 翻转为时间正序（旧→新）
	for i, j := 0, len(matched)-1; i < j; i, j = i+1, j-1 {
		matched[i], matched[j] = matched[j], matched[i]
	}

	lvlStr, expAt := s.currentLogLevelState()
	writeJSON(w, http.StatusOK, map[string]any{
		"items":            matched,
		"total":            len(matched),
		"file_size":        fileSize,
		"log_level":        lvlStr,
		"debug_expires_at": expAt,
	})
}

func matchRawLogLine(line, levelToken, reqIDFilter, keywordLower string) bool {
	if reqIDFilter != "" && !strings.Contains(line, reqIDFilter) {
		return false
	}
	if levelToken != "" && !strings.Contains(strings.ToLower(line), levelToken) {
		return false
	}
	if keywordLower != "" && !strings.Contains(strings.ToLower(line), keywordLower) {
		return false
	}
	return true
}

func parseMasterLogLine(line string) masterLogLine {
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		return masterLogLine{Msg: line}
	}
	var out masterLogLine
	if v, ok := m["time"].(string); ok {
		out.Time = v
		delete(m, "time")
	}
	if v, ok := m["level"].(string); ok {
		out.Level = strings.ToLower(v)
		delete(m, "level")
	}
	if v, ok := m["msg"].(string); ok {
		out.Msg = v
		delete(m, "msg")
	}
	if v, ok := m["request_id"].(string); ok {
		out.RequestID = v
	}
	if len(m) > 0 {
		out.Fields = m
	}
	return out
}

func readTailLines(path string, maxBytes int64, maxLines int) ([]string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	size := fi.Size()
	start := int64(0)
	if size > maxBytes {
		start = size - maxBytes
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, size, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, size, err
	}
	// 如果从文件中间截断，丢弃第一行不完整的片段
	if start > 0 {
		if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
			data = data[idx+1:]
		}
	}
	// FA-B-L18：直接按 \n 切分已读入内存的数据，避免 bufio.Scanner 遇 >512 KiB 单行时截断后续全部最新日志。
	rawLines := bytes.Split(data, []byte{'\n'})
	lines := make([]string, 0, len(rawLines))
	for i, rawLine := range rawLines {
		if i == len(rawLines)-1 && len(rawLine) == 0 {
			continue
		}
		if len(rawLine) > 0 && rawLine[len(rawLine)-1] == '\r' {
			rawLine = rawLine[:len(rawLine)-1]
		}
		lines = append(lines, string(rawLine))
	}
	if maxLines > 0 && len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines, size, nil
}

// ---------- 后台任务状态 ----------

func (s *Server) handleListWatchdogTasks(w http.ResponseWriter, _ *http.Request) {
	wd := s.watchdog
	if wd == nil {
		wd = watchdog.Default()
	}
	var items []watchdog.TaskStatus
	if wd != nil {
		items = wd.Snapshot()
	}
	if items == nil {
		items = []watchdog.TaskStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// ---------- 临时调试日志级别（G） ----------

func (s *Server) stopDebugResetTimer() {
	s.logLevelMu.Lock()
	s.debugTimerGen++
	if s.debugResetTimer != nil {
		s.debugResetTimer.Stop()
		s.debugResetTimer = nil
	}
	s.debugExpiresAt = 0
	s.logLevelMu.Unlock()
}

func (s *Server) currentLogLevelState() (string, int64) {
	s.logLevelMu.Lock()
	defer s.logLevelMu.Unlock()
	lvl := "info"
	if s.logLevel != nil {
		switch {
		case s.logLevel.Level() <= slog.LevelDebug:
			lvl = "debug"
		case s.logLevel.Level() >= slog.LevelError:
			lvl = "error"
		case s.logLevel.Level() >= slog.LevelWarn:
			lvl = "warn"
		}
	}
	return lvl, s.debugExpiresAt
}

func (s *Server) handleGetLogLevel(w http.ResponseWriter, _ *http.Request) {
	lvl, expAt := s.currentLogLevelState()
	writeJSON(w, http.StatusOK, map[string]any{
		"level":      lvl,
		"expires_at": expAt,
	})
}

func (s *Server) handleSetLogLevel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Level           string `json:"level"`
		DurationMinutes int    `json:"duration_minutes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	lvl := strings.ToLower(strings.TrimSpace(req.Level))
	if lvl != "info" && lvl != "debug" {
		writeError(w, http.StatusBadRequest, "invalid_level", "level must be info or debug")
		return
	}
	durMin := req.DurationMinutes
	if durMin <= 0 {
		durMin = defaultDebugDurationMin
	}
	if durMin > 120 {
		durMin = 120
	}

	s.logLevelMu.Lock()
	s.debugTimerGen++
	gen := s.debugTimerGen
	if s.debugResetTimer != nil {
		s.debugResetTimer.Stop()
		s.debugResetTimer = nil
	}
	if s.logLevel == nil {
		s.logLevel = new(slog.LevelVar)
	}
	if lvl == "debug" {
		s.logLevel.Set(slog.LevelDebug)
		dur := time.Duration(durMin) * time.Minute
		expAt := time.Now().Add(dur).Unix()
		s.debugExpiresAt = expAt
		s.debugResetTimer = time.AfterFunc(dur, func() {
			s.logLevelMu.Lock()
			if s.debugTimerGen != gen {
				s.logLevelMu.Unlock()
				return
			}
			if s.logLevel != nil {
				s.logLevel.Set(s.baseLogLevel)
			}
			s.debugExpiresAt = 0
			s.debugResetTimer = nil
			s.logLevelMu.Unlock()
			if s.log != nil {
				s.log.Info("debug log level expired; reverted to configured level", "level", s.baseLogLevel.String())
			}
		})
	} else {
		s.logLevel.Set(s.baseLogLevel)
		s.debugExpiresAt = 0
	}
	expAt := s.debugExpiresAt
	s.logLevelMu.Unlock()

	s.recordAudit(r, "system.log_level", "system", map[string]any{
		"level":      lvl,
		"expires_at": expAt,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"level":      lvl,
		"expires_at": expAt,
	})
}

func (s *Server) recordAudit(r *http.Request, action, target string, detail map[string]any) {
	if s.store == nil {
		return
	}
	actor := adminNameFromRequest(r)
	if actor == "" {
		actor = "admin"
	}
	if err := s.store.CreateAuditLog(context.WithoutCancel(r.Context()), actor, action, target, detail, clientIPString(r)); err != nil {
		s.log.Warn("write audit log failed", "action", action, "target", target, "request_id", RequestID(r), "err", err)
	}
}
