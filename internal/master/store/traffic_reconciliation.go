package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"zproxy/internal/wire"
)

var ErrInvalidInput = errors.New("store: invalid input")

const (
	ReconciliationKindTrafficItem = "traffic_item"
	ReconciliationKindRuleHit     = "rule_hit"

	ReconciliationStatusPending  = "pending"
	ReconciliationStatusApproved = "approved"
	ReconciliationStatusRejected = "rejected"

	ReconciliationReasonLegacyUnknownGrantStart = "legacy_unknown_grant_start"
)

// TrafficScopeReconciliation 表示因历史授权起点缺失而无法自动判定的待对账记录（R5-04）。
// 主控将其持久化后允许 Agent 队列推进，由管理员通过受控 API 审批补记或拒绝，并全程审计。
type TrafficScopeReconciliation struct {
	ID             int64  `json:"id"`
	NodeID         int64  `json:"node_id"`
	Seq            uint64 `json:"seq"`
	Kind           string `json:"kind"`
	SampleAt       int64  `json:"sample_at"`
	InboundTag     string `json:"inbound_tag,omitempty"`
	UserID         int64  `json:"user_id,omitempty"`
	RuleID         int64  `json:"rule_id,omitempty"`
	UpBytes        uint64 `json:"up_bytes,omitempty"`
	DownBytes      uint64 `json:"down_bytes,omitempty"`
	PeakUpBps      uint64 `json:"peak_up_bps,omitempty"`
	PeakDownBps    uint64 `json:"peak_down_bps,omitempty"`
	Hits           uint64 `json:"hits,omitempty"`
	Reason         string `json:"reason"`
	Status         string `json:"status"`
	SkipPlanCharge bool   `json:"skip_plan_charge"`
	CreatedAt      int64  `json:"created_at"`
	ResolvedAt     int64  `json:"resolved_at,omitempty"`
	ResolvedBy     string `json:"resolved_by,omitempty"`
	ResolutionNote string `json:"resolution_note,omitempty"`
}

// TrafficScopeReconciliationFilter 定义待对账记录的查询过滤条件。
type TrafficScopeReconciliationFilter struct {
	Status string // "", "all", "pending", "approved", "rejected"
	NodeID int64
	UserID int64
	Kind   string
	Limit  int
	Offset int
}

func insertTrafficScopeReconciliationsTx(ctx context.Context, tx *sql.Tx, items []TrafficScopeReconciliation, now int64) error {
	if len(items) == 0 {
		return nil
	}
	if now <= 0 {
		now = Now()
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO traffic_scope_reconciliations (
			node_id, seq, kind, sample_at, inbound_tag, user_id, rule_id,
			up_bytes, down_bytes, peak_up_bps, peak_down_bps, hits,
			reason, status, skip_plan_charge, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("store: prepare insert traffic_scope_reconciliations: %w", err)
	}
	defer stmt.Close()

	for _, it := range items {
		status := it.Status
		if status == "" {
			status = ReconciliationStatusPending
		}
		createdAt := it.CreatedAt
		if createdAt <= 0 {
			createdAt = now
		}
		skip := 0
		if it.SkipPlanCharge {
			skip = 1
		}
		if _, err := stmt.ExecContext(ctx,
			it.NodeID, int64(it.Seq), it.Kind, it.SampleAt, it.InboundTag, it.UserID, it.RuleID,
			int64(it.UpBytes), int64(it.DownBytes), int64(it.PeakUpBps), int64(it.PeakDownBps), int64(it.Hits),
			it.Reason, status, skip, createdAt,
		); err != nil {
			return fmt.Errorf("store: insert traffic_scope_reconciliation node=%d kind=%s: %w", it.NodeID, it.Kind, err)
		}
	}
	return nil
}

// InsertTrafficScopeReconciliations 独立事务写入待对账记录（供旧版 seq=0 路径使用）。
func (s *Store) InsertTrafficScopeReconciliations(ctx context.Context, items []TrafficScopeReconciliation) error {
	if len(items) == 0 {
		return nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin insert traffic_scope_reconciliations: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := insertTrafficScopeReconciliationsTx(ctx, tx, items, Now()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit insert traffic_scope_reconciliations: %w", err)
	}
	return nil
}

func scanTrafficScopeReconciliation(scan func(dest ...any) error) (TrafficScopeReconciliation, error) {
	var r TrafficScopeReconciliation
	var seq, up, down, peakUp, peakDown, hits int64
	var skip int
	if err := scan(
		&r.ID, &r.NodeID, &seq, &r.Kind, &r.SampleAt, &r.InboundTag, &r.UserID, &r.RuleID,
		&up, &down, &peakUp, &peakDown, &hits,
		&r.Reason, &r.Status, &skip, &r.CreatedAt, &r.ResolvedAt, &r.ResolvedBy, &r.ResolutionNote,
	); err != nil {
		return TrafficScopeReconciliation{}, err
	}
	if seq > 0 {
		r.Seq = uint64(seq)
	}
	if up > 0 {
		r.UpBytes = uint64(up)
	}
	if down > 0 {
		r.DownBytes = uint64(down)
	}
	if peakUp > 0 {
		r.PeakUpBps = uint64(peakUp)
	}
	if peakDown > 0 {
		r.PeakDownBps = uint64(peakDown)
	}
	if hits > 0 {
		r.Hits = uint64(hits)
	}
	r.SkipPlanCharge = skip != 0
	return r, nil
}

const reconciliationSelectCols = `
	id, node_id, seq, kind, sample_at, inbound_tag, user_id, rule_id,
	up_bytes, down_bytes, peak_up_bps, peak_down_bps, hits,
	reason, status, skip_plan_charge, created_at, resolved_at, resolved_by, resolution_note`

// ListTrafficScopeReconciliations 分页检索待对账 / 已处置记录。
func (s *Store) ListTrafficScopeReconciliations(ctx context.Context, f TrafficScopeReconciliationFilter) ([]TrafficScopeReconciliation, int, error) {
	var conds []string
	var args []any
	if f.Status != "" && f.Status != "all" {
		conds = append(conds, "status = ?")
		args = append(args, f.Status)
	}
	if f.NodeID > 0 {
		conds = append(conds, "node_id = ?")
		args = append(args, f.NodeID)
	}
	if f.UserID > 0 {
		conds = append(conds, "user_id = ?")
		args = append(args, f.UserID)
	}
	if f.Kind != "" {
		conds = append(conds, "kind = ?")
		args = append(args, f.Kind)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic_scope_reconciliations`+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count traffic_scope_reconciliations: %w", err)
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 50
	} else if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	qArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := s.DB.QueryContext(ctx,
		`SELECT`+reconciliationSelectCols+` FROM traffic_scope_reconciliations`+where+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
		qArgs...,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("store: list traffic_scope_reconciliations: %w", err)
	}
	defer rows.Close()

	out := make([]TrafficScopeReconciliation, 0)
	for rows.Next() {
		r, err := scanTrafficScopeReconciliation(rows.Scan)
		if err != nil {
			return nil, 0, fmt.Errorf("store: scan traffic_scope_reconciliation: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("store: iterate traffic_scope_reconciliations: %w", err)
	}
	return out, total, nil
}

// GetTrafficScopeReconciliation 读取单条待对账记录。
func (s *Store) GetTrafficScopeReconciliation(ctx context.Context, id int64) (TrafficScopeReconciliation, error) {
	row := s.DB.QueryRowContext(ctx, `SELECT`+reconciliationSelectCols+` FROM traffic_scope_reconciliations WHERE id = ?`, id)
	r, err := scanTrafficScopeReconciliation(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TrafficScopeReconciliation{}, ErrNotFound
		}
		return TrafficScopeReconciliation{}, fmt.Errorf("store: get traffic_scope_reconciliation %d: %w", id, err)
	}
	return r, nil
}

// ApproveTrafficScopeReconciliation 在单事务内受控补记一条待对账记录（R5-04）。
// 状态严格从 pending -> approved 单向跃迁，防止并发重复入账。
func (s *Store) ApproveTrafficScopeReconciliation(
	ctx context.Context,
	id int64,
	actor, note string,
	skipPlanChargeOverride *bool,
	loc *time.Location,
) (TrafficScopeReconciliation, error) {
	loc = defaultLocation(loc)
	now := Now()

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return TrafficScopeReconciliation{}, fmt.Errorf("store: begin approve reconciliation %d: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRowContext(ctx, `SELECT`+reconciliationSelectCols+` FROM traffic_scope_reconciliations WHERE id = ?`, id)
	rec, err := scanTrafficScopeReconciliation(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TrafficScopeReconciliation{}, ErrNotFound
		}
		return TrafficScopeReconciliation{}, fmt.Errorf("store: read reconciliation %d: %w", id, err)
	}
	if rec.Status != ReconciliationStatusPending {
		return TrafficScopeReconciliation{}, ErrConflict
	}

	skipPlanCharge := rec.SkipPlanCharge
	if skipPlanChargeOverride != nil {
		skipPlanCharge = *skipPlanChargeOverride
	}
	skipInt := 0
	if skipPlanCharge {
		skipInt = 1
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE traffic_scope_reconciliations
		   SET status = ?, skip_plan_charge = ?, resolved_at = ?, resolved_by = ?, resolution_note = ?
		 WHERE id = ? AND status = ?`,
		ReconciliationStatusApproved, skipInt, now, actor, note, id, ReconciliationStatusPending,
	)
	if err != nil {
		return TrafficScopeReconciliation{}, fmt.Errorf("store: mark reconciliation %d approved: %w", id, err)
	}
	if n, rerr := res.RowsAffected(); rerr != nil || n == 0 {
		return TrafficScopeReconciliation{}, ErrConflict
	}

	switch rec.Kind {
	case ReconciliationKindTrafficItem:
		if rec.UpBytes > MaxSingleTrafficDelta || rec.DownBytes > MaxSingleTrafficDelta {
			return TrafficScopeReconciliation{}, fmt.Errorf("store: reconciliation %d exceeds max single delta", id)
		}
		var inbID int64
		if err := tx.QueryRowContext(ctx,
			`SELECT id FROM inbounds WHERE node_id = ? AND tag = ?`, rec.NodeID, rec.InboundTag,
		).Scan(&inbID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return TrafficScopeReconciliation{}, fmt.Errorf("%w: inbound %q not found on node %d", ErrInvalidInput, rec.InboundTag, rec.NodeID)
			}
			return TrafficScopeReconciliation{}, fmt.Errorf("store: lookup inbound for reconciliation %d: %w", id, err)
		}
		hourStart := HourStartUnix(rec.SampleAt)
		dayStart := DayStartUnix(rec.SampleAt, loc)
		if rec.UpBytes > 0 || rec.DownBytes > 0 {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO traffic_hourly (user_id, inbound_id, hour, up, down)
				 VALUES (?, ?, ?, ?, ?)
				 ON CONFLICT(user_id, inbound_id, hour) DO UPDATE SET
				   up = up + excluded.up,
				   down = down + excluded.down`,
				rec.UserID, inbID, hourStart, int64(rec.UpBytes), int64(rec.DownBytes),
			); err != nil {
				return TrafficScopeReconciliation{}, fmt.Errorf("store: approve upsert traffic_hourly: %w", err)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO traffic_daily (user_id, inbound_id, day, up, down)
				 VALUES (?, ?, ?, ?, ?)
				 ON CONFLICT(user_id, inbound_id, day) DO UPDATE SET
				   up = up + excluded.up,
				   down = down + excluded.down`,
				rec.UserID, inbID, dayStart, int64(rec.UpBytes), int64(rec.DownBytes),
			); err != nil {
				return TrafficScopeReconciliation{}, fmt.Errorf("store: approve upsert traffic_daily: %w", err)
			}
			var lastNetAt int64
			if err := tx.QueryRowContext(ctx, `SELECT last_net_at FROM nodes WHERE id = ?`, rec.NodeID).Scan(&lastNetAt); err == nil && lastNetAt == 0 {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO node_traffic_daily (node_id, day, rx, tx)
					 VALUES (?, ?, ?, ?)
					 ON CONFLICT(node_id, day) DO UPDATE SET
					   rx = rx + excluded.rx,
					   tx = tx + excluded.tx`,
					rec.NodeID, dayStart, int64(rec.UpBytes), int64(rec.DownBytes),
				); err != nil {
					return TrafficScopeReconciliation{}, fmt.Errorf("store: approve upsert node_traffic_daily: %w", err)
				}
			}
		}
		if rec.PeakUpBps > 0 || rec.PeakDownBps > 0 {
			peakUp := rec.PeakUpBps
			if peakUp > MaxSingleTrafficDelta {
				peakUp = MaxSingleTrafficDelta
			}
			peakDown := rec.PeakDownBps
			if peakDown > MaxSingleTrafficDelta {
				peakDown = MaxSingleTrafficDelta
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO traffic_peak_hourly (user_id, inbound_id, hour, peak_up, peak_down)
				 VALUES (?, ?, ?, ?, ?)
				 ON CONFLICT(user_id, inbound_id, hour) DO UPDATE SET
				   peak_up   = MAX(peak_up, excluded.peak_up),
				   peak_down = MAX(peak_down, excluded.peak_down)`,
				rec.UserID, inbID, hourStart, int64(peakUp), int64(peakDown),
			); err != nil {
				return TrafficScopeReconciliation{}, fmt.Errorf("store: approve upsert traffic_peak_hourly: %w", err)
			}
		}
		if !skipPlanCharge && (rec.UpBytes > 0 || rec.DownBytes > 0) {
			items := []wire.TrafficItem{{
				UserID:      rec.UserID,
				InboundTag:  rec.InboundTag,
				Up:          rec.UpBytes,
				Down:        rec.DownBytes,
				PeakUpBps:   rec.PeakUpBps,
				PeakDownBps: rec.PeakDownBps,
			}}
			tagToID := map[string]int64{rec.InboundTag: inbID}
			if err := s.chargeTrafficItemsTx(ctx, tx, rec.NodeID, rec.SampleAt, tagToID, items, loc); err != nil {
				return TrafficScopeReconciliation{}, err
			}
		}

	case ReconciliationKindRuleHit:
		if rec.Hits > 0 && rec.RuleID > 0 {
			hits := []wire.RuleHit{{RuleID: rec.RuleID, Count: rec.Hits}}
			if err := s.ingestRoutingStatsTx(ctx, tx, rec.NodeID, rec.SampleAt, nil, hits, loc); err != nil {
				return TrafficScopeReconciliation{}, err
			}
		}

	default:
		return TrafficScopeReconciliation{}, fmt.Errorf("%w: unsupported reconciliation kind %q", ErrInvalidInput, rec.Kind)
	}

	if err := tx.Commit(); err != nil {
		return TrafficScopeReconciliation{}, fmt.Errorf("store: commit approve reconciliation %d: %w", id, err)
	}
	rec.Status = ReconciliationStatusApproved
	rec.ResolvedAt = now
	rec.ResolvedBy = actor
	rec.ResolutionNote = note
	rec.SkipPlanCharge = skipPlanCharge
	return rec, nil
}

// RejectTrafficScopeReconciliation 将待对账记录标记为已拒绝，不再入账（R5-04）。
func (s *Store) RejectTrafficScopeReconciliation(ctx context.Context, id int64, actor, note string) (TrafficScopeReconciliation, error) {
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return TrafficScopeReconciliation{}, fmt.Errorf("store: begin reject reconciliation %d: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRowContext(ctx, `SELECT`+reconciliationSelectCols+` FROM traffic_scope_reconciliations WHERE id = ?`, id)
	rec, err := scanTrafficScopeReconciliation(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TrafficScopeReconciliation{}, ErrNotFound
		}
		return TrafficScopeReconciliation{}, fmt.Errorf("store: read reconciliation %d: %w", id, err)
	}
	if rec.Status != ReconciliationStatusPending {
		return TrafficScopeReconciliation{}, ErrConflict
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE traffic_scope_reconciliations
		   SET status = ?, resolved_at = ?, resolved_by = ?, resolution_note = ?
		 WHERE id = ? AND status = ?`,
		ReconciliationStatusRejected, now, actor, note, id, ReconciliationStatusPending,
	)
	if err != nil {
		return TrafficScopeReconciliation{}, fmt.Errorf("store: mark reconciliation %d rejected: %w", id, err)
	}
	if n, rerr := res.RowsAffected(); rerr != nil || n == 0 {
		return TrafficScopeReconciliation{}, ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return TrafficScopeReconciliation{}, fmt.Errorf("store: commit reject reconciliation %d: %w", id, err)
	}
	rec.Status = ReconciliationStatusRejected
	rec.ResolvedAt = now
	rec.ResolvedBy = actor
	rec.ResolutionNote = note
	return rec, nil
}
