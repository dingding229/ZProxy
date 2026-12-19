package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/logx"
	"zproxy/internal/master/errlog"
	"zproxy/internal/watchdog"
)

const (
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
	mux.HandleFunc("GET /api/system/logs", s.handleGetMasterLogs)
	mux.HandleFunc("GET /api/system/tasks", s.handleListWatchdogTasks)
	mux.HandleFunc("GET /api/system/log-level", s.handleGetLogLevel)
	mux.HandleFunc("PUT /api/system/log-level", s.handleSetLogLevel)
	mux.HandleFunc("GET /api/system/diagnostics.zip", s.handleDiagnosticsZip)

	// 仅在设置了 E2E 测试环境变量时暴露 500 注入测试接口，生产默认关闭
	if os.Getenv("ZPROXY_ENABLE_LOG1_TEST_HOOK") == "1" {
		mux.HandleFunc("POST /api/system/test-500", func(w http.ResponseWriter, r *http.Request) {
			s.serverError(w, r, "test.inject_500", errors.New("injected log1 test failure"))
		})
	}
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
