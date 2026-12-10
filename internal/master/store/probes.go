package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strconv"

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

// QueryProbeMatrix 返回自 since 以来每个 (node_id, target_id) 的汇总统计。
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
			MAX(pr.ts) AS last_ts
		FROM probe_results pr
		WHERE pr.ts >= ?
		GROUP BY pr.node_id, pr.target_id
		ORDER BY pr.node_id ASC, pr.target_id ASC
	`, since)
	if err != nil {
		return nil, fmt.Errorf("store: query probe matrix: %w", err)
	}
	defer rows.Close()

	out := make([]ProbeMatrixCell, 0)
	var failedIdx []int
	for rows.Next() {
		var c ProbeMatrixCell
		if err := rows.Scan(
			&c.NodeID, &c.TargetID, &c.Sent, &c.Lost,
			&c.MinMs, &c.AvgMs, &c.MaxMs, &c.JitterMs,
			&c.LastTS,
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
		// 仅当窗口内全部样本失败时才需查询最后一条错误，避免对正常单元格执行相关子查询
		if c.Sent == c.Lost && c.LastTS > 0 {
			failedIdx = append(failedIdx, len(out))
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: query probe matrix rows: %w", err)
	}
	for _, idx := range failedIdx {
		c := &out[idx]
		var errMsg string
		if err := s.DB.QueryRowContext(ctx,
			`SELECT error FROM probe_results WHERE node_id = ? AND target_id = ? AND ts = ?`,
			c.NodeID, c.TargetID, c.LastTS,
		).Scan(&errMsg); err == nil {
			c.Error = errMsg
		}
	}
	return out, nil
}

// CleanupOldProbeResults 删除 ts < cutoff 的历史探测记录（30 天保留）。
func (s *Store) CleanupOldProbeResults(ctx context.Context, cutoff int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM probe_results WHERE ts < ?`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup probe_results: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: cleanup probe_results rows affected: %w", err)
	}
	return n, nil
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
