package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	ErrorSourceMaster = "master"
	ErrorSourceAgent  = "agent"
	ErrorSourceWeb    = "web"

	ErrorLogRetentionDays          = 30
	ErrorLogMaxRows                = 5000
	ErrorLogMaxDetailSize          = 8192
	SettingErrorLogAutoResolveDays = "error_logs_auto_resolve_days"
	DefaultErrorLogAutoResolveDays = 7
)

// ErrorLog 表示问题库中的一条聚合错误/警告记录。
type ErrorLog struct {
	ID                   int64  `json:"id"`
	Source               string `json:"source"`
	NodeID               int64  `json:"node_id"`
	NodeName             string `json:"node_name,omitempty"`
	Level                string `json:"level"`
	Component            string `json:"component"`
	Message              string `json:"message"`
	Fingerprint          string `json:"fingerprint"`
	Count                int64  `json:"count"`
	FirstAt              int64  `json:"first_at"`
	LastAt               int64  `json:"last_at"`
	LastRequestID        string `json:"last_request_id"`
	Detail               string `json:"detail"`
	ResolvedAt           int64  `json:"resolved_at"`
	MasterVersion        string `json:"master_version,omitempty"`
	AgentVersion         string `json:"agent_version,omitempty"`
	CurrentAgentVersion  string `json:"-"`
	ResolutionReason     string `json:"resolution_reason,omitempty"`
	OccurredInOldVersion string `json:"occurred_in_old_version,omitempty"`
}

// ErrorLogUpsert 是批量写入/聚合问题库的输入项。
type ErrorLogUpsert struct {
	Source        string
	NodeID        int64
	Level         string
	Component     string
	Message       string
	Fingerprint   string
	Count         int64
	FirstAt       int64
	LastAt        int64
	LastRequestID string
	Detail        string
	MasterVersion string
	AgentVersion  string
}

// ErrorLogUpsertResult 返回写入后的聚合状态，供告警判定使用。
type ErrorLogUpsertResult struct {
	ID          int64
	Fingerprint string
	IsNew       bool
	Count       int64
}

// ErrorLogFilter 是查询问题库的筛选条件。
type ErrorLogFilter struct {
	Source   string // "" | master | agent | web
	Level    string // "" | warn | error
	NodeID   int64  // 0 表示不限
	Resolved string // "" | all | unresolved | resolved
	Query    string // 关键字（匹配 message / component / last_request_id）
	Limit    int
	Offset   int
}

// UpsertErrorLogs 在单个事务中批量写入或按 fingerprint 聚合错误记录。
// 已解决的问题再次出现会自动重置 resolved_at = 0。
func (s *Store) UpsertErrorLogs(ctx context.Context, items []ErrorLogUpsert) ([]ErrorLogUpsertResult, error) {
	if len(items) == 0 {
		return nil, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("error_logs: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	results := make([]ErrorLogUpsertResult, 0, len(items))
	for _, it := range items {
		cnt := it.Count
		if cnt <= 0 {
			cnt = 1
		}
		now := Now()
		firstAt := it.FirstAt
		if firstAt <= 0 {
			firstAt = now
		}
		lastAt := it.LastAt
		if lastAt <= 0 {
			lastAt = firstAt
		}
		lvl := strings.ToLower(strings.TrimSpace(it.Level))
		if lvl != "error" {
			lvl = "warn"
		}
		src := strings.ToLower(strings.TrimSpace(it.Source))
		if src != ErrorSourceAgent && src != ErrorSourceWeb {
			src = ErrorSourceMaster
		}

		var existingID int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM error_logs WHERE fingerprint = ?`, it.Fingerprint).Scan(&existingID)
		isNew := errors.Is(err, sql.ErrNoRows)
		if err != nil && !isNew {
			return nil, fmt.Errorf("error_logs: lookup fingerprint: %w", err)
		}

		masterVer := strings.TrimSpace(it.MasterVersion)
		if src != ErrorSourceMaster {
			masterVer = ""
		}

		var id, totalCount int64
		err = tx.QueryRowContext(ctx, `
INSERT INTO error_logs (
	source, node_id, level, component, message, fingerprint,
	count, first_at, last_at, last_request_id, detail, resolved_at, master_version, agent_version
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
ON CONFLICT(fingerprint) DO UPDATE SET
	count = error_logs.count + excluded.count,
	last_at = CASE WHEN excluded.last_at > error_logs.last_at THEN excluded.last_at ELSE error_logs.last_at END,
	last_request_id = CASE WHEN excluded.last_request_id != '' THEN excluded.last_request_id ELSE error_logs.last_request_id END,
	detail = CASE WHEN excluded.detail != '' THEN excluded.detail ELSE error_logs.detail END,
	level = CASE WHEN excluded.level = 'error' THEN 'error' ELSE error_logs.level END,
	message = CASE WHEN excluded.message != '' THEN excluded.message ELSE error_logs.message END,
	master_version = CASE WHEN excluded.master_version != '' THEN excluded.master_version ELSE error_logs.master_version END,
	agent_version = CASE WHEN excluded.last_at >= error_logs.last_at THEN excluded.agent_version ELSE error_logs.agent_version END,
 old_version_since = 0, resolution_reason = '', resolved_at = 0
RETURNING id, count`,
			src, it.NodeID, lvl, it.Component, it.Message, it.Fingerprint,
			cnt, firstAt, lastAt, it.LastRequestID, it.Detail, masterVer, strings.TrimSpace(it.AgentVersion),
		).Scan(&id, &totalCount)
		if err != nil {
			return nil, fmt.Errorf("error_logs: upsert %s: %w", it.Fingerprint, err)
		}
		results = append(results, ErrorLogUpsertResult{
			ID:          id,
			Fingerprint: it.Fingerprint,
			IsNew:       isNew,
			Count:       totalCount,
		})
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("error_logs: commit: %w", err)
	}
	return results, nil
}

func buildErrorLogWhere(f ErrorLogFilter, prefix string) (string, []any) {
	var conds []string
	var args []any

	if src := strings.TrimSpace(f.Source); src != "" && src != "all" {
		conds = append(conds, prefix+"source = ?")
		args = append(args, src)
	}
	if lvl := strings.TrimSpace(f.Level); lvl != "" && lvl != "all" {
		conds = append(conds, prefix+"level = ?")
		args = append(args, lvl)
	}
	if f.NodeID > 0 {
		conds = append(conds, prefix+"node_id = ?")
		args = append(args, f.NodeID)
	}
	switch strings.ToLower(strings.TrimSpace(f.Resolved)) {
	case "unresolved":
		conds = append(conds, prefix+"resolved_at = 0")
	case "resolved":
		conds = append(conds, prefix+"resolved_at > 0")
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		conds = append(conds, "("+prefix+"message LIKE ? OR "+prefix+"component LIKE ? OR "+prefix+"last_request_id LIKE ? OR "+prefix+"detail LIKE ?)")
		args = append(args, like, like, like, like)
	}

	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// ListErrorLogs 按筛选条件分页列出问题库记录。
func (s *Store) ListErrorLogs(ctx context.Context, f ErrorLogFilter) ([]ErrorLog, int, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	if f.Offset < 0 {
		f.Offset = 0
	}

	where, args := buildErrorLogWhere(f, "e.")

	var total int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM error_logs e`+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("error_logs: count: %w", err)
	}

	query := `
SELECT e.id, e.source, e.node_id, COALESCE(n.name, ''), e.level, e.component,
       e.message, e.fingerprint, e.count, e.first_at, e.last_at,
       e.last_request_id, e.detail, e.resolved_at, e.master_version, e.agent_version, COALESCE(n.agent_version, ''), e.resolution_reason
FROM error_logs e
LEFT JOIN nodes n ON n.id = e.node_id` + where + `
ORDER BY e.last_at DESC, e.id DESC
LIMIT ? OFFSET ?`
	queryArgs := append(append([]any(nil), args...), f.Limit, f.Offset)

	rows, err := s.DB.QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("error_logs: list: %w", err)
	}
	defer rows.Close()

	out := make([]ErrorLog, 0)
	for rows.Next() {
		var e ErrorLog
		if err := rows.Scan(
			&e.ID, &e.Source, &e.NodeID, &e.NodeName, &e.Level, &e.Component,
			&e.Message, &e.Fingerprint, &e.Count, &e.FirstAt, &e.LastAt,
			&e.LastRequestID, &e.Detail, &e.ResolvedAt, &e.MasterVersion, &e.AgentVersion, &e.CurrentAgentVersion, &e.ResolutionReason,
		); err != nil {
			return nil, 0, fmt.Errorf("error_logs: scan: %w", err)
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// GetErrorLog 读取单条问题详情。
func (s *Store) GetErrorLog(ctx context.Context, id int64) (ErrorLog, error) {
	var e ErrorLog
	err := s.DB.QueryRowContext(ctx, `
SELECT e.id, e.source, e.node_id, COALESCE(n.name, ''), e.level, e.component,
       e.message, e.fingerprint, e.count, e.first_at, e.last_at,
       e.last_request_id, e.detail, e.resolved_at, e.master_version, e.agent_version, COALESCE(n.agent_version, ''), e.resolution_reason
FROM error_logs e
LEFT JOIN nodes n ON n.id = e.node_id
WHERE e.id = ?`, id).Scan(
		&e.ID, &e.Source, &e.NodeID, &e.NodeName, &e.Level, &e.Component,
		&e.Message, &e.Fingerprint, &e.Count, &e.FirstAt, &e.LastAt,
		&e.LastRequestID, &e.Detail, &e.ResolvedAt, &e.MasterVersion, &e.AgentVersion, &e.CurrentAgentVersion, &e.ResolutionReason,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrorLog{}, ErrNotFound
	}
	if err != nil {
		return ErrorLog{}, fmt.Errorf("error_logs: get %d: %w", id, err)
	}
	return e, nil
}

// ResolveErrorLog 标记问题为已解决或重新打开。
func (s *Store) ResolveErrorLog(ctx context.Context, id int64, resolved bool) error {
	var ts int64
	if resolved {
		ts = Now()
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE error_logs SET resolved_at = ?, old_version_since = 0, resolution_reason = '' WHERE id = ?`, ts, id)
	if err != nil {
		return fmt.Errorf("error_logs: resolve %d: %w", id, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ResolveAllErrorLogs 将符合筛选条件的未解决问题全部标记为已解决（与 ListErrorLogs 共用 WHERE 语义）。
func (s *Store) ResolveAllErrorLogs(ctx context.Context, f ErrorLogFilter) (int64, error) {
	now := Now()
	f.Resolved = "unresolved"
	where, whereArgs := buildErrorLogWhere(f, "")
	args := make([]any, 0, len(whereArgs)+1)
	args = append(args, now)
	args = append(args, whereArgs...)

	res, err := s.DB.ExecContext(ctx, `UPDATE error_logs SET resolved_at = ?, resolution_reason = ''`+where, args...)
	if err != nil {
		return 0, fmt.Errorf("error_logs: resolve all: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// CountUnresolvedErrorLogs 返回符合筛选条件的未解决问题总数（与 ResolveAllErrorLogs 共用 WHERE 语义，FIX107-B11）。
func (s *Store) CountUnresolvedErrorLogs(ctx context.Context, f ErrorLogFilter) (int, error) {
	f.Resolved = "unresolved"
	where, args := buildErrorLogWhere(f, "")
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM error_logs`+where, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("error_logs: count filtered unresolved: %w", err)
	}
	return n, nil
}

// CountUnresolvedErrors 返回未解决的 error 级问题数（用于侧栏红点徽章）。
func (s *Store) CountUnresolvedErrors(ctx context.Context) (int, error) {
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM error_logs WHERE level = 'error' AND resolved_at = 0`).Scan(&n); err != nil {
		return 0, fmt.Errorf("error_logs: count unresolved: %w", err)
	}
	return n, nil
}

// CountUnresolvedWarnings 返回未解决的 warn 级问题数（用于日志中心区分错误与警告数量）。
func (s *Store) CountUnresolvedWarnings(ctx context.Context) (int, error) {
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM error_logs WHERE level = 'warn' AND resolved_at = 0`).Scan(&n); err != nil {
		return 0, fmt.Errorf("error_logs: count unresolved warnings: %w", err)
	}
	return n, nil
}

// LoadErrorLogAutoResolveDays 读取「N 天未再出现自动标记为已解决」天数（默认 7，0 表示关闭，上限不超过保留天数 ErrorLogRetentionDays）。
func (s *Store) LoadErrorLogAutoResolveDays(ctx context.Context) int {
	raw, err := s.GetSetting(ctx, SettingErrorLogAutoResolveDays)
	if err != nil || strings.TrimSpace(raw) == "" {
		return DefaultErrorLogAutoResolveDays
	}
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v < 0 {
		return DefaultErrorLogAutoResolveDays
	}
	if v > ErrorLogRetentionDays {
		return ErrorLogRetentionDays
	}
	return v
}

// AutoResolveOldVersionErrors only resolves quiet issues from a superseded
// version. Missing historical Agent versions cannot be inferred from a node.
func (s *Store) AutoResolveOldVersionErrors(ctx context.Context, master string) (int64, error) {
	return s.resolveVersionIssuesAt(ctx, master, Now())
}

func (s *Store) resolveVersionIssuesAt(ctx context.Context, master string, now int64) (int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("version resolution transaction: %w", err)
	}
	defer tx.Rollback()
	// Start the grace period at the first observed mismatch, not at the last
	// event before an upgrade. Persist it across restarts and clear on rollback.
	const old = `((source='master' AND ?<>'' AND master_version<>?) OR
 (source='agent' AND agent_version<>'' AND EXISTS (
 SELECT 1 FROM nodes n WHERE n.id=error_logs.node_id AND n.agent_version<>'' AND n.agent_version<>error_logs.agent_version)))`
	if _, err = tx.ExecContext(ctx, `UPDATE error_logs SET old_version_since=CASE WHEN old_version_since=0 THEN ? ELSE 0 END
 WHERE resolved_at=0 AND (old_version_since=0) = `+old, now, master, master); err != nil {
		return 0, fmt.Errorf("mark old version issues: %w", err)
	}
	cutoff := now - 86400
	res, err := tx.ExecContext(ctx, `UPDATE error_logs SET resolved_at=?, resolution_reason='old_version_24h'
 WHERE resolved_at=0 AND old_version_since>0 AND old_version_since<=? AND last_at<=?`, now, cutoff, cutoff)
	if err != nil {
		return 0, fmt.Errorf("auto resolve previous version issues: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count resolved issues: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit resolved issues: %w", err)
	}
	return n, nil
}

// AutoResolveStaleErrorLogs 将最近出现时间早于 cutoff 的未解决问题自动标记为已解决（DIAGFIX-D）。
func (s *Store) AutoResolveStaleErrorLogs(ctx context.Context, cutoff int64) (int64, error) {
	if cutoff <= 0 {
		return 0, nil
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE error_logs SET resolved_at = ?, resolution_reason = 'stale' WHERE resolved_at = 0 AND last_at < ?`, Now(), cutoff)
	if err != nil {
		return 0, fmt.Errorf("error_logs: auto resolve stale: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// CleanupErrorLogs 清理超过保留期（cutoff 之前）或超出上限（maxRows）的旧问题记录。
func (s *Store) CleanupErrorLogs(ctx context.Context, cutoff int64, maxRows int) (int64, error) {
	var totalDeleted int64
	if cutoff > 0 {
		res, err := s.DB.ExecContext(ctx, `DELETE FROM error_logs WHERE last_at < ?`, cutoff)
		if err != nil {
			return 0, fmt.Errorf("error_logs: cleanup cutoff: %w", err)
		}
		if n, err := res.RowsAffected(); err == nil {
			totalDeleted += n
		}
	}
	if maxRows > 0 {
		res, err := s.DB.ExecContext(ctx, `
DELETE FROM error_logs
WHERE id NOT IN (
	SELECT id FROM error_logs ORDER BY last_at DESC, id DESC LIMIT ?
)`, maxRows)
		if err != nil {
			return totalDeleted, fmt.Errorf("error_logs: cleanup maxRows: %w", err)
		}
		if n, err := res.RowsAffected(); err == nil {
			totalDeleted += n
		}
	}
	return totalDeleted, nil
}

// SQLiteDiagnostics 返回 SQLite quick_check 结果、迁移版本与各表行数（供诊断包使用）。
func (s *Store) SQLiteDiagnostics(ctx context.Context) (string, int64, map[string]int64, error) {
	db := s.DB
	var qc string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&qc); err != nil {
		qc = "error: " + err.Error()
	}

	var migVer int64
	_ = db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied = 1`).Scan(&migVer)

	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return qc, migVer, nil, fmt.Errorf("diagnostics: list tables: %w", err)
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			names = append(names, name)
		}
	}
	rows.Close()

	counts := make(map[string]int64, len(names))
	for _, name := range names {
		// 表名来自 sqlite_master，仍做双引号转义防注入
		quoted := `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
		var cnt int64
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+quoted).Scan(&cnt); err == nil {
			counts[name] = cnt
		}
	}
	return qc, migVer, counts, nil
}

// GetAllSettings 读取 settings 表全部键值对（供诊断包脱敏导出使用）。
func (s *Store) GetAllSettings(ctx context.Context) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT key, value FROM settings ORDER BY key`)
	if err != nil {
		return nil, fmt.Errorf("settings: list all: %w", err)
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("settings: scan: %w", err)
		}
		out[k] = v
	}
	return out, rows.Err()
}
