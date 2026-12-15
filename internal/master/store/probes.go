package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"zproxy/internal/wire"
)

const (
	ProbeKindNode   = "node"
	ProbeKindCustom = "custom"

	SettingProbeIntervalSec = "probe_interval_sec"
	SettingProbeCount       = "probe_count"

	DefaultProbeIntervalSec = 60
	DefaultProbeCount       = 5
	MinProbeIntervalSec     = 30
	MaxProbeIntervalSec     = 3600
	MinProbeCount           = 1
	MaxProbeCount           = 10
	MaxProbeTargets         = 64

	ProbeAggregateThresholdSec = 2 * 86400 // 超过 2 天按 1 小时聚合
)

type ProbeTarget struct {
	ID        int64
	Name      string
	Kind      string // node | custom
	NodeID    *int64
	Addr      string
	Enabled   bool
	CreatedAt int64
}

type ProbeSettings struct {
	IntervalSec int `json:"interval_sec"`
	Count       int `json:"count"`
}

type ProbeResultRow struct {
	NodeID   int64   `json:"node_id"`
	TargetID int64   `json:"target_id"`
	TS       int64   `json:"ts"`
	Sent     int     `json:"sent"`
	Lost     int     `json:"lost"`
	LossPct  float64 `json:"loss_pct"`
	MinMs    float64 `json:"min_ms"`
	AvgMs    float64 `json:"avg_ms"`
	MaxMs    float64 `json:"max_ms"`
	JitterMs float64 `json:"jitter_ms"`
	Error    string  `json:"error,omitempty"`
}

type ProbeMatrixCell struct {
	NodeID   int64   `json:"node_id"`
	TargetID int64   `json:"target_id"`
	Sent     int     `json:"sent"`
	Lost     int     `json:"lost"`
	LossPct  float64 `json:"loss_pct"`
	MinMs    float64 `json:"min_ms"`
	AvgMs    float64 `json:"avg_ms"`
	MaxMs    float64 `json:"max_ms"`
	JitterMs float64 `json:"jitter_ms"`
	LastTS   int64   `json:"last_ts"`
	Error    string  `json:"error,omitempty"`
}

const probeTargetColumns = `id, name, kind, node_id, addr, enabled, created_at`

func scanProbeTarget(scan func(dest ...any) error) (ProbeTarget, error) {
	var t ProbeTarget
	var nodeID sql.NullInt64
	var enabled int
	if err := scan(&t.ID, &t.Name, &t.Kind, &nodeID, &t.Addr, &enabled, &t.CreatedAt); err != nil {
		return ProbeTarget{}, err
	}
	if nodeID.Valid {
		v := nodeID.Int64
		t.NodeID = &v
	}
	t.Enabled = enabled != 0
	return t, nil
}

type ProbeBatchItem struct {
	Name string
	Addr string
}

// ProbeBatchError 表示批量添加探测目标时的业务校验/冲突错误。
type ProbeBatchError struct {
	Code    string // duplicate_in_request | duplicate_existing | limit_exceeded
	Index   int    // 1-based 出错行序号
	DupOf   int    // 1-based 重复来源行序号（仅 duplicate_in_request）
	Addr    string
	Current int
	Adding  int
}

func (e *ProbeBatchError) Error() string {
	switch e.Code {
	case "duplicate_in_request":
		return fmt.Sprintf("第 %d 行目标地址与第 %d 行重复（%s）", e.Index, e.DupOf, e.Addr)
	case "duplicate_existing":
		return fmt.Sprintf("第 %d 行目标地址已存在（%s）", e.Index, e.Addr)
	case "limit_exceeded":
		return fmt.Sprintf("启用的探测目标总数不能超过 %d 个（当前已启用 %d 个，本次新增 %d 个）", MaxProbeTargets, e.Current, e.Adding)
	default:
		return fmt.Sprintf("probe batch error: %s", e.Code)
	}
}

func parseProbeIPLiteral(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if s == "" || strings.Contains(s, "%") {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func isValidProbeHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if strings.ContainsAny(host, ":/\\?#% \t\r\n") {
		return false
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	labels := strings.Split(host, ".")
	allDigits := true
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			isDigit := c >= '0' && c <= '9'
			if !isAlpha && !isDigit && c != '-' {
				return false
			}
			if !isDigit {
				allDigits = false
			}
		}
	}
	// 纯数字标签（如 999.999.999.999 或 1.2.3）不是合法域名，应按 IPv4 校验失败。
	if allDigits {
		return false
	}
	return true
}

// CanonicalProbeAddr 校验并规范化 host:port（域名转小写，IPv6 按 RFC 5952 规范化，端口 1–65535）。
func CanonicalProbeAddr(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", errors.New("目标地址格式须为 host:port（IPv6 请使用 [IPv6]:port）")
	}
	if host == "" || host != strings.TrimSpace(host) {
		return "", errors.New("目标地址不能为空且不能包含空格")
	}
	if portStr == "" || strings.ContainsAny(portStr, "+- \t\r\n") {
		return "", errors.New("端口须为 1–65535 之间的整数")
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", errors.New("端口须为 1–65535 之间的整数")
	}
	if ip, ok := parseProbeIPLiteral(host); ok {
		return net.JoinHostPort(ip.String(), strconv.Itoa(p)), nil
	}
	if !isValidProbeHostname(host) {
		return "", errors.New("目标地址不是有效的域名或 IP 地址")
	}
	return net.JoinHostPort(strings.ToLower(host), strconv.Itoa(p)), nil
}

// IsProbeTargetSelf 判断探测目标是否指向该节点自身（下发与矩阵展示共用同一口径）。
// - kind=node：target.NodeID == node.ID
// - kind=custom：仅当目标地址为 IP 字面量且等于节点配置地址或上报 IPv4/IPv6 时返回 true；域名不解析，照常探测。
func IsProbeTargetSelf(node Node, target ProbeTarget) bool {
	if target.Kind == ProbeKindNode {
		return target.NodeID != nil && *target.NodeID == node.ID
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(target.Addr))
	if err != nil {
		return false
	}
	targetIP, ok := parseProbeIPLiteral(host)
	if !ok {
		return false
	}
	for _, cand := range []string{node.Address, node.ReportedIPv4, node.ReportedIPv6} {
		if nodeIP, ok := parseProbeIPLiteral(cand); ok && nodeIP == targetIP {
			return true
		}
	}
	return false
}

// CreateProbeTargetsBatch 在单个写事务内批量创建自定义探测目标：
// 校验请求内重复、与已有目标重复以及启用数量上限；任一失败则整体回滚。
func (s *Store) CreateProbeTargetsBatch(ctx context.Context, items []ProbeBatchItem, enabled bool) ([]ProbeTarget, error) {
	if len(items) == 0 || len(items) > MaxProbeTargets {
		return nil, fmt.Errorf("store: batch size must be 1-%d", MaxProbeTargets)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin batch create probe targets: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT addr, enabled FROM probe_targets`)
	if err != nil {
		return nil, fmt.Errorf("store: query existing probe targets: %w", err)
	}
	existingAddrs := make(map[string]bool)
	enabledCount := 0
	for rows.Next() {
		var addr string
		var en int
		if err := rows.Scan(&addr, &en); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: scan existing probe target: %w", err)
		}
		if canon, cerr := CanonicalProbeAddr(addr); cerr == nil {
			existingAddrs[canon] = true
		} else {
			existingAddrs[strings.ToLower(strings.TrimSpace(addr))] = true
		}
		if en != 0 {
			enabledCount++
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("store: iterate existing probe targets: %w", err)
	}
	rows.Close()

	seenInReq := make(map[string]int, len(items))
	canonItems := make([]ProbeBatchItem, len(items))
	for i, item := range items {
		canon, cerr := CanonicalProbeAddr(item.Addr)
		if cerr != nil {
			return nil, fmt.Errorf("第 %d 行：%w", i+1, cerr)
		}
		if prevIdx, dup := seenInReq[canon]; dup {
			return nil, &ProbeBatchError{
				Code:  "duplicate_in_request",
				Index: i + 1,
				DupOf: prevIdx,
				Addr:  canon,
			}
		}
		seenInReq[canon] = i + 1
		if existingAddrs[canon] {
			return nil, &ProbeBatchError{
				Code:  "duplicate_existing",
				Index: i + 1,
				Addr:  canon,
			}
		}
		canonItems[i] = ProbeBatchItem{
			Name: item.Name,
			Addr: canon,
		}
	}

	if enabled && enabledCount+len(canonItems) > MaxProbeTargets {
		return nil, &ProbeBatchError{
			Code:    "limit_exceeded",
			Current: enabledCount,
			Adding:  len(canonItems),
		}
	}

	now := Now()
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO probe_targets (name, kind, node_id, addr, enabled, created_at) VALUES (?, ?, NULL, ?, ?, ?)`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: prepare batch insert probe targets: %w", err)
	}
	defer stmt.Close()

	created := make([]ProbeTarget, 0, len(canonItems))
	for _, item := range canonItems {
		res, err := stmt.ExecContext(ctx, item.Name, ProbeKindCustom, item.Addr, boolToInt(enabled), now)
		if err != nil {
			return nil, fmt.Errorf("store: batch insert probe target %q: %w", item.Name, err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return nil, fmt.Errorf("store: batch insert probe target last insert id: %w", err)
		}
		created = append(created, ProbeTarget{
			ID:        id,
			Name:      item.Name,
			Kind:      ProbeKindCustom,
			Addr:      item.Addr,
			Enabled:   enabled,
			CreatedAt: now,
		})
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit batch create probe targets: %w", err)
	}
	return created, nil
}

func (s *Store) CreateProbeTarget(ctx context.Context, name, kind string, nodeID *int64, addr string, enabled bool) (ProbeTarget, error) {
	now := Now()
	var nid any
	if nodeID != nil {
		nid = *nodeID
	}
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO probe_targets (name, kind, node_id, addr, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		name, kind, nid, addr, boolToInt(enabled), now,
	)
	if err != nil {
		return ProbeTarget{}, fmt.Errorf("store: create probe target %q: %w", name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return ProbeTarget{}, fmt.Errorf("store: create probe target last insert id: %w", err)
	}
	return s.GetProbeTarget(ctx, id)
}

func (s *Store) GetProbeTarget(ctx context.Context, id int64) (ProbeTarget, error) {
	t, err := scanProbeTarget(s.DB.QueryRowContext(ctx, `SELECT `+probeTargetColumns+` FROM probe_targets WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return ProbeTarget{}, ErrNotFound
	}
	if err != nil {
		return ProbeTarget{}, fmt.Errorf("store: get probe target %d: %w", id, err)
	}
	return t, nil
}

func (s *Store) ListProbeTargets(ctx context.Context) ([]ProbeTarget, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+probeTargetColumns+` FROM probe_targets ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list probe targets: %w", err)
	}
	defer rows.Close()
	var out []ProbeTarget
	for rows.Next() {
		t, err := scanProbeTarget(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan probe target: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list probe targets rows: %w", err)
	}
	return out, nil
}

func (s *Store) ListEnabledProbeTargets(ctx context.Context) ([]ProbeTarget, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+probeTargetColumns+` FROM probe_targets WHERE enabled = 1 ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list enabled probe targets: %w", err)
	}
	defer rows.Close()
	var out []ProbeTarget
	for rows.Next() {
		t, err := scanProbeTarget(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan enabled probe target: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list enabled probe targets rows: %w", err)
	}
	return out, nil
}

func (s *Store) UpdateProbeTarget(ctx context.Context, id int64, name, kind string, nodeID *int64, addr string, enabled bool) (ProbeTarget, error) {
	var nid any
	if nodeID != nil {
		nid = *nodeID
	}
	res, err := s.DB.ExecContext(ctx,
		`UPDATE probe_targets SET name = ?, kind = ?, node_id = ?, addr = ?, enabled = ? WHERE id = ?`,
		name, kind, nid, addr, boolToInt(enabled), id,
	)
	if err != nil {
		return ProbeTarget{}, fmt.Errorf("store: update probe target %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return ProbeTarget{}, fmt.Errorf("store: update probe target rows affected: %w", err)
	}
	if n == 0 {
		return ProbeTarget{}, ErrNotFound
	}
	return s.GetProbeTarget(ctx, id)
}

func (s *Store) DeleteProbeTarget(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM probe_targets WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete probe target %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete probe target rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetProbeSettings 读取周期探测全局设置（存于 settings 表），缺省返回默认值。
func (s *Store) GetProbeSettings(ctx context.Context) (ProbeSettings, error) {
	cfg := ProbeSettings{
		IntervalSec: DefaultProbeIntervalSec,
		Count:       DefaultProbeCount,
	}
	if raw, err := s.GetSetting(ctx, SettingProbeIntervalSec); err != nil {
		return cfg, fmt.Errorf("store: get probe_interval_sec: %w", err)
	} else if raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= MinProbeIntervalSec && v <= MaxProbeIntervalSec {
			cfg.IntervalSec = v
		}
	}
	if raw, err := s.GetSetting(ctx, SettingProbeCount); err != nil {
		return cfg, fmt.Errorf("store: get probe_count: %w", err)
	} else if raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= MinProbeCount && v <= MaxProbeCount {
			cfg.Count = v
		}
	}
	return cfg, nil
}

// SaveProbeSettings 保存周期探测全局设置。
func (s *Store) SaveProbeSettings(ctx context.Context, cfg ProbeSettings) error {
	if err := s.SetSetting(ctx, SettingProbeIntervalSec, strconv.Itoa(cfg.IntervalSec)); err != nil {
		return fmt.Errorf("store: save probe_interval_sec: %w", err)
	}
	if err := s.SetSetting(ctx, SettingProbeCount, strconv.Itoa(cfg.Count)); err != nil {
		return fmt.Errorf("store: save probe_count: %w", err)
	}
	return nil
}

// InsertProbeResults 批量写入一条 probe.report 中的结果；已删除的目标自动忽略，避免外键冲突。
func (s *Store) InsertProbeResults(ctx context.Context, nodeID int64, ts int64, results []wire.ProbeResult) error {
	if len(results) == 0 {
		return nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin insert probe results: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO probe_results (node_id, target_id, ts, sent, lost, min_ms, avg_ms, max_ms, jitter_ms, error)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
		WHERE EXISTS (SELECT 1 FROM probe_targets WHERE id = ?)
		ON CONFLICT(node_id, target_id, ts) DO UPDATE SET
			sent = excluded.sent,
			lost = excluded.lost,
			min_ms = excluded.min_ms,
			avg_ms = excluded.avg_ms,
			max_ms = excluded.max_ms,
			jitter_ms = excluded.jitter_ms,
			error = excluded.error
	`)
	if err != nil {
		return fmt.Errorf("store: prepare insert probe results: %w", err)
	}
	defer stmt.Close()

	for _, r := range results {
		if r.TargetID <= 0 || r.Sent <= 0 {
			continue
		}
		if _, err := stmt.ExecContext(ctx,
			nodeID, r.TargetID, ts, r.Sent, r.Lost,
			r.MinMs, r.AvgMs, r.MaxMs, r.JitterMs, r.Error,
			r.TargetID,
		); err != nil {
			return fmt.Errorf("store: insert probe result node=%d target=%d: %w", nodeID, r.TargetID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit insert probe results: %w", err)
	}
	return nil
}

// QueryNodeProbes 查询指定节点在 [from, to] 区间内的探测序列。
// 当 to - from > 2 天时按 1 小时桶聚合（avg/jitter 取平均，min 取最小，max 取最大，sent/lost 求和）。
// targetID <= 0 表示返回该节点所有目标的记录。
func (s *Store) QueryNodeProbes(ctx context.Context, nodeID, targetID, from, to int64) (rowsOut []ProbeResultRow, aggregated bool, err error) {
	aggregated = (to - from) > ProbeAggregateThresholdSec
	var (
		query string
		args  []any
	)
	if aggregated {
		query = `
			SELECT
				target_id,
				(ts / 3600) * 3600 AS bucket_ts,
				SUM(sent) AS sent,
				SUM(lost) AS lost,
				COALESCE(MIN(CASE WHEN sent > lost THEN min_ms END), 0) AS min_ms,
				COALESCE(AVG(CASE WHEN sent > lost THEN avg_ms END), 0) AS avg_ms,
				COALESCE(MAX(CASE WHEN sent > lost THEN max_ms END), 0) AS max_ms,
				COALESCE(AVG(CASE WHEN sent > lost THEN jitter_ms END), 0) AS jitter_ms
			FROM probe_results
			WHERE node_id = ? AND ts >= ? AND ts <= ?`
		args = []any{nodeID, from, to}
		if targetID > 0 {
			query += ` AND target_id = ?`
			args = append(args, targetID)
		}
		query += ` GROUP BY target_id, bucket_ts ORDER BY bucket_ts ASC, target_id ASC`
	} else {
		query = `
			SELECT target_id, ts, sent, lost, min_ms, avg_ms, max_ms, jitter_ms, error
			FROM probe_results
			WHERE node_id = ? AND ts >= ? AND ts <= ?`
		args = []any{nodeID, from, to}
		if targetID > 0 {
			query += ` AND target_id = ?`
			args = append(args, targetID)
		}
		query += ` ORDER BY ts ASC, target_id ASC`
	}

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, aggregated, fmt.Errorf("store: query node probes: %w", err)
	}
	defer rows.Close()

	out := make([]ProbeResultRow, 0)
	for rows.Next() {
		var r ProbeResultRow
		r.NodeID = nodeID
		if aggregated {
			if err := rows.Scan(&r.TargetID, &r.TS, &r.Sent, &r.Lost, &r.MinMs, &r.AvgMs, &r.MaxMs, &r.JitterMs); err != nil {
				return nil, aggregated, fmt.Errorf("store: scan aggregated probe row: %w", err)
			}
		} else {
			if err := rows.Scan(&r.TargetID, &r.TS, &r.Sent, &r.Lost, &r.MinMs, &r.AvgMs, &r.MaxMs, &r.JitterMs, &r.Error); err != nil {
				return nil, aggregated, fmt.Errorf("store: scan probe row: %w", err)
			}
		}
		r.MinMs = round2(r.MinMs)
		r.AvgMs = round2(r.AvgMs)
		r.MaxMs = round2(r.MaxMs)
		r.JitterMs = round2(r.JitterMs)
		if r.Sent > 0 {
			r.LossPct = round2(float64(r.Lost) * 100 / float64(r.Sent))
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, aggregated, fmt.Errorf("store: query node probes rows: %w", err)
	}
	return out, aggregated, nil
}

// QueryProbeMatrix 返回自 since 以来每个 (node_id, target_id) 的汇总统计（单条 SQL 消除全丢包 N+1，FA-D M11）。
func (s *Store) QueryProbeMatrix(ctx context.Context, since int64) ([]ProbeMatrixCell, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT
			pr.node_id,
			pr.target_id,
			SUM(pr.sent) AS sent,
			SUM(pr.lost) AS lost,
			COALESCE(MIN(CASE WHEN pr.sent > pr.lost THEN pr.min_ms END), 0) AS min_ms,
			COALESCE(AVG(CASE WHEN pr.sent > pr.lost THEN pr.avg_ms END), 0) AS avg_ms,
			COALESCE(MAX(CASE WHEN pr.sent > pr.lost THEN pr.max_ms END), 0) AS max_ms,
			COALESCE(AVG(CASE WHEN pr.sent > pr.lost THEN pr.jitter_ms END), 0) AS jitter_ms,
			MAX(pr.ts) AS last_ts,
			CASE WHEN SUM(pr.sent) = SUM(pr.lost) AND MAX(pr.ts) > 0
			     THEN COALESCE((
			       SELECT e.error
			         FROM probe_results e
			        WHERE e.node_id = pr.node_id AND e.target_id = pr.target_id AND e.ts >= ?
			        ORDER BY e.ts DESC
			        LIMIT 1
			     ), '')
			     ELSE ''
			END AS err_msg
		FROM probe_results pr
		WHERE pr.ts >= ?
		GROUP BY pr.node_id, pr.target_id
		ORDER BY pr.node_id ASC, pr.target_id ASC
	`, since, since)
	if err != nil {
		return nil, fmt.Errorf("store: query probe matrix: %w", err)
	}
	defer rows.Close()

	out := make([]ProbeMatrixCell, 0)
	for rows.Next() {
		var c ProbeMatrixCell
		if err := rows.Scan(
			&c.NodeID, &c.TargetID, &c.Sent, &c.Lost,
			&c.MinMs, &c.AvgMs, &c.MaxMs, &c.JitterMs,
			&c.LastTS, &c.Error,
		); err != nil {
			return nil, fmt.Errorf("store: scan probe matrix: %w", err)
		}
		c.MinMs = round2(c.MinMs)
		c.AvgMs = round2(c.AvgMs)
		c.MaxMs = round2(c.MaxMs)
		c.JitterMs = round2(c.JitterMs)
		if c.Sent > 0 {
			c.LossPct = round2(float64(c.Lost) * 100 / float64(c.Sent))
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: query probe matrix rows: %w", err)
	}
	return out, nil
}

// CleanupOldProbeResults 分批删除 ts < cutoff 的历史探测记录（30 天保留）。
func (s *Store) CleanupOldProbeResults(ctx context.Context, cutoff int64) (int64, error) {
	n, err := s.deleteBatched(ctx, "probe_results", "ts < ?", cutoff)
	if err != nil {
		return n, fmt.Errorf("store: cleanup probe_results: %w", err)
	}
	return n, nil
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
