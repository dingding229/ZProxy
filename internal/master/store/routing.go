package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/wire"
)

// ---------- Outbounds ----------

type Outbound struct {
	ID              int64
	Name            string
	Type            string // direct | socks5 | http | node | wireguard
	NodeID          *int64
	TargetInboundID *int64
	ViaUserID       *int64
	SettingsJSON    string // 敏感字段已加密
	NeedsReentry    bool
	CreatedAt       int64
	UpdatedAt       int64
}

func (o Outbound) Tag() string {
	return fmt.Sprintf("out-%d", o.ID)
}

const outboundColumns = `id, name, type, node_id, target_inbound_id, via_user_id, settings_json, needs_reentry, created_at, updated_at`

func scanOutbound(scan func(dest ...any) error) (Outbound, error) {
	var o Outbound
	var nodeID, targetInbID, viaUserID sql.NullInt64
	var needs int
	if err := scan(&o.ID, &o.Name, &o.Type, &nodeID, &targetInbID, &viaUserID, &o.SettingsJSON, &needs, &o.CreatedAt, &o.UpdatedAt); err != nil {
		return Outbound{}, err
	}
	if nodeID.Valid {
		v := nodeID.Int64
		o.NodeID = &v
	}
	if targetInbID.Valid {
		v := targetInbID.Int64
		o.TargetInboundID = &v
	}
	if viaUserID.Valid {
		v := viaUserID.Int64
		o.ViaUserID = &v
	}
	o.NeedsReentry = needs != 0
	if o.SettingsJSON == "" {
		o.SettingsJSON = "{}"
	}
	return o, nil
}

func (s *Store) CreateOutbound(ctx context.Context, o Outbound) (Outbound, error) {
	now := Now()
	if o.SettingsJSON == "" {
		o.SettingsJSON = "{}"
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Outbound{}, fmt.Errorf("store: begin create outbound: %w", err)
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO outbounds (name, type, node_id, target_inbound_id, via_user_id, settings_json, needs_reentry, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		o.Name, o.Type, nullInt64Ptr(o.NodeID), nullInt64Ptr(o.TargetInboundID), nullInt64Ptr(o.ViaUserID),
		o.SettingsJSON, boolToInt(o.NeedsReentry), now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Outbound{}, fmt.Errorf("store: create outbound %q: %w", o.Name, ErrConflict)
		}
		return Outbound{}, fmt.Errorf("store: create outbound %q: %w", o.Name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Outbound{}, err
	}
	created, err := getOutboundTx(ctx, tx, id)
	if err != nil {
		return Outbound{}, err
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "outbound",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: created.Name,
		Action:     HistoryActionCreate,
		After:      makeOutboundSnapshot(created),
	}); herr != nil {
		return Outbound{}, herr
	}
	if err := tx.Commit(); err != nil {
		return Outbound{}, fmt.Errorf("store: commit create outbound: %w", err)
	}
	return created, nil
}

func getOutboundTx(ctx context.Context, tx *sql.Tx, id int64) (Outbound, error) {
	o, err := scanOutbound(tx.QueryRowContext(ctx, `SELECT `+outboundColumns+` FROM outbounds WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Outbound{}, ErrNotFound
	}
	if err != nil {
		return Outbound{}, fmt.Errorf("store: get outbound %d: %w", id, err)
	}
	return o, nil
}

func (s *Store) GetOutbound(ctx context.Context, id int64) (Outbound, error) {
	o, err := scanOutbound(s.DB.QueryRowContext(ctx, `SELECT `+outboundColumns+` FROM outbounds WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Outbound{}, ErrNotFound
	}
	if err != nil {
		return Outbound{}, fmt.Errorf("store: get outbound %d: %w", id, err)
	}
	return o, nil
}

func (s *Store) ListOutbounds(ctx context.Context) ([]Outbound, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+outboundColumns+` FROM outbounds ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list outbounds: %w", err)
	}
	defer rows.Close()
	var out []Outbound
	for rows.Next() {
		o, err := scanOutbound(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan outbound: %w", err)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) UpdateOutbound(ctx context.Context, o Outbound) (Outbound, error) {
	now := Now()
	if o.SettingsJSON == "" {
		o.SettingsJSON = "{}"
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Outbound{}, fmt.Errorf("store: begin update outbound: %w", err)
	}
	defer tx.Rollback()

	oldOb, err := getOutboundTx(ctx, tx, o.ID)
	if err != nil {
		return Outbound{}, err
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE outbounds
		SET name = ?, type = ?, node_id = ?, target_inbound_id = ?, via_user_id = ?, settings_json = ?, needs_reentry = ?, updated_at = ?
		WHERE id = ?`,
		o.Name, o.Type, nullInt64Ptr(o.NodeID), nullInt64Ptr(o.TargetInboundID), nullInt64Ptr(o.ViaUserID),
		o.SettingsJSON, boolToInt(o.NeedsReentry), now, o.ID,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Outbound{}, fmt.Errorf("store: update outbound %d: %w", o.ID, ErrConflict)
		}
		return Outbound{}, fmt.Errorf("store: update outbound %d: %w", o.ID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Outbound{}, err
	}
	if n == 0 {
		return Outbound{}, ErrNotFound
	}
	updated, err := getOutboundTx(ctx, tx, o.ID)
	if err != nil {
		return Outbound{}, err
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "outbound",
		ObjectID:   strconv.FormatInt(o.ID, 10),
		ObjectName: updated.Name,
		Action:     HistoryActionUpdate,
		Before:     makeOutboundSnapshot(oldOb),
		After:      makeOutboundSnapshot(updated),
	}); herr != nil {
		return Outbound{}, herr
	}
	if err := tx.Commit(); err != nil {
		return Outbound{}, fmt.Errorf("store: commit update outbound: %w", err)
	}
	return updated, nil
}

func (s *Store) MarkOutboundNeedsReentry(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE outbounds SET needs_reentry = 1, updated_at = ? WHERE id = ?`, Now(), id)
	return err
}

func (s *Store) DeleteOutbound(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin delete outbound %d: %w", id, err)
	}
	defer tx.Rollback()

	oldOb, err := getOutboundTx(ctx, tx, id)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM outbounds WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete outbound %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "outbound",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: oldOb.Name,
		Action:     HistoryActionDelete,
		Before:     makeOutboundSnapshot(oldOb),
	}); herr != nil {
		return herr
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit delete outbound %d: %w", id, err)
	}
	return nil
}

// ---------- WARP Accounts ----------

const (
	WarpStatusPending = "pending"
	WarpStatusReady   = "ready"
	WarpStatusFailed  = "failed"
)

type WarpAccount struct {
	OutboundID  int64
	NodeID      int64
	Status      string // pending | ready | failed
	Error       string
	DeviceID    string
	TokenEnc    string
	License     string
	SettingsEnc string
	CreatedAt   int64
	UpdatedAt   int64
}

func (s *Store) UpsertWarpAccount(ctx context.Context, acc WarpAccount) error {
	now := Now()
	if acc.CreatedAt == 0 {
		acc.CreatedAt = now
	}
	if acc.UpdatedAt == 0 {
		acc.UpdatedAt = now
	}
	if acc.Status == "" {
		acc.Status = WarpStatusReady
	}
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO warp_accounts (outbound_id, node_id, status, error, device_id, token_enc, license, settings_enc, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(outbound_id, node_id) DO UPDATE SET
			status = excluded.status,
			error = excluded.error,
			device_id = CASE WHEN excluded.device_id != '' THEN excluded.device_id ELSE warp_accounts.device_id END,
			token_enc = CASE WHEN excluded.token_enc != '' THEN excluded.token_enc ELSE warp_accounts.token_enc END,
			license = CASE WHEN excluded.license != '' THEN excluded.license ELSE warp_accounts.license END,
			settings_enc = CASE WHEN excluded.settings_enc != '' THEN excluded.settings_enc ELSE warp_accounts.settings_enc END,
			updated_at = excluded.updated_at`,
		acc.OutboundID, acc.NodeID, acc.Status, acc.Error, acc.DeviceID, acc.TokenEnc, acc.License, acc.SettingsEnc, acc.CreatedAt, acc.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("store: upsert warp account (%d,%d): %w", acc.OutboundID, acc.NodeID, err)
	}
	return nil
}

func (s *Store) GetWarpAccount(ctx context.Context, outboundID, nodeID int64) (WarpAccount, error) {
	var a WarpAccount
	err := s.DB.QueryRowContext(ctx, `
		SELECT outbound_id, node_id, status, error, device_id, token_enc, license, settings_enc, created_at, updated_at
		FROM warp_accounts WHERE outbound_id = ? AND node_id = ?`,
		outboundID, nodeID,
	).Scan(&a.OutboundID, &a.NodeID, &a.Status, &a.Error, &a.DeviceID, &a.TokenEnc, &a.License, &a.SettingsEnc, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return WarpAccount{}, ErrNotFound
	}
	if err != nil {
		return WarpAccount{}, fmt.Errorf("store: get warp account (%d,%d): %w", outboundID, nodeID, err)
	}
	return a, nil
}

func (s *Store) ListWarpAccountsByOutbound(ctx context.Context, outboundID int64) ([]WarpAccount, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT outbound_id, node_id, status, error, device_id, token_enc, license, settings_enc, created_at, updated_at
		FROM warp_accounts WHERE outbound_id = ? ORDER BY node_id ASC`, outboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WarpAccount
	for rows.Next() {
		var a WarpAccount
		if err := rows.Scan(&a.OutboundID, &a.NodeID, &a.Status, &a.Error, &a.DeviceID, &a.TokenEnc, &a.License, &a.SettingsEnc, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ListWarpAccountsByNode(ctx context.Context, nodeID int64) ([]WarpAccount, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT outbound_id, node_id, status, error, device_id, token_enc, license, settings_enc, created_at, updated_at
		FROM warp_accounts WHERE node_id = ? ORDER BY outbound_id ASC`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WarpAccount
	for rows.Next() {
		var a WarpAccount
		if err := rows.Scan(&a.OutboundID, &a.NodeID, &a.Status, &a.Error, &a.DeviceID, &a.TokenEnc, &a.License, &a.SettingsEnc, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListAllWarpAccounts 一次性加载全部节点的 WARP 账户并按 node_id 分组。
func (s *Store) ListAllWarpAccounts(ctx context.Context) (map[int64][]WarpAccount, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT outbound_id, node_id, status, error, device_id, token_enc, license, settings_enc, created_at, updated_at
		FROM warp_accounts ORDER BY node_id ASC, outbound_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list all warp_accounts: %w", err)
	}
	defer rows.Close()
	out := make(map[int64][]WarpAccount)
	for rows.Next() {
		var a WarpAccount
		if err := rows.Scan(&a.OutboundID, &a.NodeID, &a.Status, &a.Error, &a.DeviceID, &a.TokenEnc, &a.License, &a.SettingsEnc, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, fmt.Errorf("store: scan warp_account: %w", err)
		}
		out[a.NodeID] = append(out[a.NodeID], a)
	}
	return out, rows.Err()
}

type RouteSet struct {
	ID              int64
	Name            string
	DefaultOutbound string // "direct" | "block" | "out-<id>"
	DomainStrategy  string // "" | "ip_if_non_match"
	SniffingJSON    string
	CreatedAt       int64
	UpdatedAt       int64
}

type RouteRule struct {
	ID             int64
	RouteSetID     int64
	Position       int
	Enabled        bool
	Outbound       string // "direct" | "block" | "out-<id>"
	ConditionsJSON string
	Remark         string
	HitCount       int64
	LastHitAt      int64
}

type OutboundRef struct {
	RouteSetID   int64  `json:"route_set_id"`
	RouteSetName string `json:"route_set_name"`
	RuleID       int64  `json:"rule_id,omitempty"` // 0 表示被设为 default_outbound
	Remark       string `json:"remark,omitempty"`
}

func (s *Store) CreateRouteSet(ctx context.Context, rs RouteSet, rules []RouteRule) (RouteSet, []RouteRule, error) {
	now := Now()
	if rs.DefaultOutbound == "" {
		rs.DefaultOutbound = wire.OutboundTagDirect
	}
	if rs.SniffingJSON == "" {
		rs.SniffingJSON = "{}"
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return RouteSet{}, nil, fmt.Errorf("store: begin create route_set: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO route_sets (name, default_outbound, domain_strategy, sniffing_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		rs.Name, rs.DefaultOutbound, rs.DomainStrategy, rs.SniffingJSON, now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return RouteSet{}, nil, fmt.Errorf("store: create route_set %q: %w", rs.Name, ErrConflict)
		}
		return RouteSet{}, nil, fmt.Errorf("store: create route_set %q: %w", rs.Name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return RouteSet{}, nil, err
	}
	if err := insertRouteRulesTx(ctx, tx, id, rules); err != nil {
		return RouteSet{}, nil, err
	}
	if createdRS, createdRules, lerr := loadRouteSetWithRulesTx(ctx, tx, id); lerr == nil {
		if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "route_set",
			ObjectID:   strconv.FormatInt(id, 10),
			ObjectName: createdRS.Name,
			Action:     HistoryActionCreate,
			After:      makeRouteSetSnapshot(createdRS, createdRules),
		}); herr != nil {
			return RouteSet{}, nil, herr
		}
	}
	if err := tx.Commit(); err != nil {
		return RouteSet{}, nil, err
	}
	got, err := s.GetRouteSet(ctx, id)
	if err != nil {
		return RouteSet{}, nil, err
	}
	gotRules, err := s.ListRouteRules(ctx, id)
	return got, gotRules, err
}

func insertRouteRulesTx(ctx context.Context, tx *sql.Tx, routeSetID int64, rules []RouteRule) error {
	for i, r := range rules {
		cond := r.ConditionsJSON
		if cond == "" {
			cond = "{}"
		}
		pos := i + 1
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO route_rules (route_set_id, position, enabled, outbound, conditions_json, remark, hit_count, last_hit_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			routeSetID, pos, boolToInt(r.Enabled), r.Outbound, cond, r.Remark, r.HitCount, r.LastHitAt,
		); err != nil {
			return fmt.Errorf("store: insert route_rule %d: %w", i, err)
		}
	}
	return nil
}

func (s *Store) GetRouteSet(ctx context.Context, id int64) (RouteSet, error) {
	var rs RouteSet
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, name, default_outbound, domain_strategy, sniffing_json, created_at, updated_at FROM route_sets WHERE id = ?`,
		id,
	).Scan(&rs.ID, &rs.Name, &rs.DefaultOutbound, &rs.DomainStrategy, &rs.SniffingJSON, &rs.CreatedAt, &rs.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RouteSet{}, ErrNotFound
	}
	if err != nil {
		return RouteSet{}, fmt.Errorf("store: get route_set %d: %w", id, err)
	}
	return rs, nil
}

func (s *Store) ListRouteSets(ctx context.Context) ([]RouteSet, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, name, default_outbound, domain_strategy, sniffing_json, created_at, updated_at FROM route_sets ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list route_sets: %w", err)
	}
	defer rows.Close()
	var out []RouteSet
	for rows.Next() {
		var rs RouteSet
		if err := rows.Scan(&rs.ID, &rs.Name, &rs.DefaultOutbound, &rs.DomainStrategy, &rs.SniffingJSON, &rs.CreatedAt, &rs.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, rs)
	}
	return out, rows.Err()
}

func (s *Store) ListRouteRules(ctx context.Context, routeSetID int64) ([]RouteRule, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, route_set_id, position, enabled, outbound, conditions_json, remark, hit_count, last_hit_at
		 FROM route_rules WHERE route_set_id = ? ORDER BY position ASC, id ASC`,
		routeSetID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list route_rules %d: %w", routeSetID, err)
	}
	defer rows.Close()
	var out []RouteRule
	for rows.Next() {
		var r RouteRule
		var enabled int
		if err := rows.Scan(&r.ID, &r.RouteSetID, &r.Position, &enabled, &r.Outbound, &r.ConditionsJSON, &r.Remark, &r.HitCount, &r.LastHitAt); err != nil {
			return nil, err
		}
		r.Enabled = enabled != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListAllRouteRulesGrouped 一次性加载所有分流方案的规则并按 route_set_id 分组。
func (s *Store) ListAllRouteRulesGrouped(ctx context.Context) (map[int64][]RouteRule, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, route_set_id, position, enabled, outbound, conditions_json, remark, hit_count, last_hit_at
		 FROM route_rules ORDER BY route_set_id ASC, position ASC, id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list all route_rules: %w", err)
	}
	defer rows.Close()
	out := make(map[int64][]RouteRule)
	for rows.Next() {
		var r RouteRule
		var enabled int
		if err := rows.Scan(&r.ID, &r.RouteSetID, &r.Position, &enabled, &r.Outbound, &r.ConditionsJSON, &r.Remark, &r.HitCount, &r.LastHitAt); err != nil {
			return nil, fmt.Errorf("store: scan route_rule: %w", err)
		}
		r.Enabled = enabled != 0
		out[r.RouteSetID] = append(out[r.RouteSetID], r)
	}
	return out, rows.Err()
}
func (s *Store) UpdateRouteSet(ctx context.Context, rs RouteSet, rules []RouteRule) (RouteSet, []RouteRule, error) {
	now := Now()
	if rs.DefaultOutbound == "" {
		rs.DefaultOutbound = wire.OutboundTagDirect
	}
	if rs.SniffingJSON == "" {
		rs.SniffingJSON = "{}"
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return RouteSet{}, nil, fmt.Errorf("store: begin update route_set: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	oldRS, oldRules, err := loadRouteSetWithRulesTx(ctx, tx, rs.ID)
	if err != nil {
		return RouteSet{}, nil, err
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE route_sets SET name = ?, default_outbound = ?, domain_strategy = ?, sniffing_json = ?, updated_at = ?
		WHERE id = ?`,
		rs.Name, rs.DefaultOutbound, rs.DomainStrategy, rs.SniffingJSON, now, rs.ID,
	)
	if err != nil {
		if isUniqueErr(err) {
			return RouteSet{}, nil, fmt.Errorf("store: update route_set %d: %w", rs.ID, ErrConflict)
		}
		return RouteSet{}, nil, fmt.Errorf("store: update route_set %d: %w", rs.ID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return RouteSet{}, nil, err
	}
	if n == 0 {
		return RouteSet{}, nil, ErrNotFound
	}

	if rules != nil {
		// 读取已有规则的命中计数，保留同 ID 规则的统计
		oldHits := make(map[int64][2]int64)
		hrows, err := tx.QueryContext(ctx, `SELECT id, hit_count, last_hit_at FROM route_rules WHERE route_set_id = ?`, rs.ID)
		if err == nil {
			for hrows.Next() {
				var rid, hc, lha int64
				if hrows.Scan(&rid, &hc, &lha) == nil {
					oldHits[rid] = [2]int64{hc, lha}
				}
			}
			_ = hrows.Close()
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM route_rules WHERE route_set_id = ?`, rs.ID); err != nil {
			return RouteSet{}, nil, err
		}
		for i, r := range rules {
			cond := r.ConditionsJSON
			if cond == "" {
				cond = "{}"
			}
			hc, lha := r.HitCount, r.LastHitAt
			if r.ID > 0 {
				if prev, ok := oldHits[r.ID]; ok {
					hc, lha = prev[0], prev[1]
				}
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO route_rules (route_set_id, position, enabled, outbound, conditions_json, remark, hit_count, last_hit_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				rs.ID, i+1, boolToInt(r.Enabled), r.Outbound, cond, r.Remark, hc, lha,
			); err != nil {
				return RouteSet{}, nil, err
			}
		}
	}

	if newRS, newRules, lerr := loadRouteSetWithRulesTx(ctx, tx, rs.ID); lerr == nil {
		if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "route_set",
			ObjectID:   strconv.FormatInt(rs.ID, 10),
			ObjectName: newRS.Name,
			Action:     HistoryActionUpdate,
			Before:     makeRouteSetSnapshot(oldRS, oldRules),
			After:      makeRouteSetSnapshot(newRS, newRules),
		}); herr != nil {
			return RouteSet{}, nil, herr
		}
	}

	if err := tx.Commit(); err != nil {
		return RouteSet{}, nil, err
	}
	got, err := s.GetRouteSet(ctx, rs.ID)
	if err != nil {
		return RouteSet{}, nil, err
	}
	gotRules, err := s.ListRouteRules(ctx, rs.ID)
	return got, gotRules, err
}

func (s *Store) AppendRouteRules(ctx context.Context, routeSetID int64, rules []RouteRule) ([]RouteRule, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	oldRS, oldRules, err := loadRouteSetWithRulesTx(ctx, tx, routeSetID)
	if err != nil {
		return nil, err
	}

	var maxPos int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(position), 0) FROM route_rules WHERE route_set_id = ?`, routeSetID).Scan(&maxPos); err != nil {
		return nil, err
	}
	for i, r := range rules {
		cond := r.ConditionsJSON
		if cond == "" {
			cond = "{}"
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO route_rules (route_set_id, position, enabled, outbound, conditions_json, remark, hit_count, last_hit_at)
			VALUES (?, ?, ?, ?, ?, ?, 0, 0)`,
			routeSetID, maxPos+i+1, boolToInt(r.Enabled), r.Outbound, cond, r.Remark,
		); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE route_sets SET updated_at = ? WHERE id = ?`, Now(), routeSetID); err != nil {
		return nil, err
	}
	if newRS, newRules, lerr := loadRouteSetWithRulesTx(ctx, tx, routeSetID); lerr == nil {
		if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "route_set",
			ObjectID:   strconv.FormatInt(routeSetID, 10),
			ObjectName: newRS.Name,
			Action:     HistoryActionUpdate,
			Before:     makeRouteSetSnapshot(oldRS, oldRules),
			After:      makeRouteSetSnapshot(newRS, newRules),
		}); herr != nil {
			return nil, herr
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.ListRouteRules(ctx, routeSetID)
}

func (s *Store) DeleteRouteSet(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin delete route_set %d: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()

	oldRS, oldRules, err := loadRouteSetWithRulesTx(ctx, tx, id)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM route_sets WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete route_set %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "route_set",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: oldRS.Name,
		Action:     HistoryActionDelete,
		Before:     makeRouteSetSnapshot(oldRS, oldRules),
	}); herr != nil {
		return herr
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit delete route_set %d: %w", id, err)
	}
	return nil
}

func loadRouteSetWithRulesTx(ctx context.Context, tx *sql.Tx, id int64) (RouteSet, []RouteRule, error) {
	var rs RouteSet
	err := tx.QueryRowContext(ctx,
		`SELECT id, name, default_outbound, domain_strategy, sniffing_json, created_at, updated_at FROM route_sets WHERE id = ?`,
		id,
	).Scan(&rs.ID, &rs.Name, &rs.DefaultOutbound, &rs.DomainStrategy, &rs.SniffingJSON, &rs.CreatedAt, &rs.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RouteSet{}, nil, ErrNotFound
	}
	if err != nil {
		return RouteSet{}, nil, fmt.Errorf("store: get route_set %d: %w", id, err)
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT id, route_set_id, position, enabled, outbound, conditions_json, remark, hit_count, last_hit_at
		 FROM route_rules WHERE route_set_id = ? ORDER BY position ASC, id ASC`,
		id,
	)
	if err != nil {
		return RouteSet{}, nil, fmt.Errorf("store: list route_rules %d: %w", id, err)
	}
	defer rows.Close()
	var rules []RouteRule
	for rows.Next() {
		var r RouteRule
		var enabled int
		if err := rows.Scan(&r.ID, &r.RouteSetID, &r.Position, &enabled, &r.Outbound, &r.ConditionsJSON, &r.Remark, &r.HitCount, &r.LastHitAt); err != nil {
			return RouteSet{}, nil, err
		}
		r.Enabled = enabled != 0
		rules = append(rules, r)
	}
	return rs, rules, rows.Err()
}

// FindOutboundReferences 返回所有引用指定 outboundTag（形如 "out-<id>"）的路由方案与规则。
func (s *Store) FindOutboundReferences(ctx context.Context, outboundTag string) ([]OutboundRef, error) {
	var refs []OutboundRef
	// 1. 作为 default_outbound
	r1, err := s.DB.QueryContext(ctx, `SELECT id, name FROM route_sets WHERE default_outbound = ? ORDER BY id ASC`, outboundTag)
	if err != nil {
		return nil, err
	}
	for r1.Next() {
		var ref OutboundRef
		if err := r1.Scan(&ref.RouteSetID, &ref.RouteSetName); err != nil {
			_ = r1.Close()
			return nil, err
		}
		ref.Remark = "default_outbound"
		refs = append(refs, ref)
	}
	_ = r1.Close()

	// 2. 作为规则目标
	r2, err := s.DB.QueryContext(ctx, `
		SELECT rr.route_set_id, rs.name, rr.id, rr.remark
		FROM route_rules rr
		JOIN route_sets rs ON rs.id = rr.route_set_id
		WHERE rr.outbound = ?
		ORDER BY rr.route_set_id ASC, rr.position ASC`, outboundTag)
	if err != nil {
		return nil, err
	}
	defer r2.Close()
	for r2.Next() {
		var ref OutboundRef
		if err := r2.Scan(&ref.RouteSetID, &ref.RouteSetName, &ref.RuleID, &ref.Remark); err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	return refs, r2.Err()
}

func (s *Store) ListNodeIDsByRouteSet(ctx context.Context, routeSetID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM nodes WHERE route_set_id = ? ORDER BY id ASC`, routeSetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) ListNodeIDsAffectedByOutbound(ctx context.Context, outboundID int64) ([]int64, error) {
	tag := fmt.Sprintf("out-%d", outboundID)
	rows, err := s.DB.QueryContext(ctx, `
		SELECT DISTINCT n.id
		FROM nodes n
		JOIN route_sets rs ON rs.id = n.route_set_id
		LEFT JOIN route_rules rr ON rr.route_set_id = rs.id
		WHERE rs.default_outbound = ? OR rr.outbound = ?
		ORDER BY n.id ASC`, tag, tag)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) ListNodeIDsWithRouting(ctx context.Context) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM nodes WHERE route_set_id IS NOT NULL ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) ListNodeIDsAffectedByInbound(ctx context.Context, inboundID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM outbounds WHERE type = 'node' AND target_inbound_id = ?`, inboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var obIDs []int64
	for rows.Next() {
		var oid int64
		if err := rows.Scan(&oid); err != nil {
			return nil, err
		}
		obIDs = append(obIDs, oid)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return s.listNodeIDsAffectedByOutbounds(ctx, obIDs)
}

func (s *Store) ListNodeIDsAffectedByTargetNode(ctx context.Context, targetNodeID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT o.id
		FROM outbounds o
		JOIN inbounds i ON i.id = o.target_inbound_id
		WHERE o.type = 'node' AND i.node_id = ?`, targetNodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var obIDs []int64
	for rows.Next() {
		var oid int64
		if err := rows.Scan(&oid); err != nil {
			return nil, err
		}
		obIDs = append(obIDs, oid)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return s.listNodeIDsAffectedByOutbounds(ctx, obIDs)
}

func (s *Store) ListNodeIDsAffectedByUserOutbound(ctx context.Context, userID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM outbounds WHERE type = 'node' AND via_user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var obIDs []int64
	for rows.Next() {
		var oid int64
		if err := rows.Scan(&oid); err != nil {
			return nil, err
		}
		obIDs = append(obIDs, oid)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return s.listNodeIDsAffectedByOutbounds(ctx, obIDs)
}

func (s *Store) listNodeIDsAffectedByOutbounds(ctx context.Context, obIDs []int64) ([]int64, error) {
	seen := make(map[int64]bool)
	var out []int64
	for _, oid := range obIDs {
		nids, err := s.ListNodeIDsAffectedByOutbound(ctx, oid)
		if err != nil {
			return nil, err
		}
		for _, nid := range nids {
			if !seen[nid] {
				seen[nid] = true
				out = append(out, nid)
			}
		}
	}
	return out, nil
}

func (s *Store) UpdateNodeRouteSet(ctx context.Context, nodeID int64, routeSetID *int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin update node route_set_id: %w", err)
	}
	defer tx.Rollback()

	oldNode, err := getNodeTx(ctx, tx, nodeID)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE nodes SET route_set_id = ?, updated_at = ? WHERE id = ?`,
		nullInt64Ptr(routeSetID), Now(), nodeID,
	)
	if err != nil {
		return fmt.Errorf("store: update node route_set_id: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if newNode, nerr := getNodeTx(ctx, tx, nodeID); nerr == nil {
		if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "node",
			ObjectID:   strconv.FormatInt(nodeID, 10),
			ObjectName: newNode.Name,
			Action:     HistoryActionUpdate,
			Before:     makeNodeSnapshot(oldNode),
			After:      makeNodeSnapshot(newNode),
		}); herr != nil {
			return herr
		}
	}
	return tx.Commit()
}

func (s *Store) UpdateNodeCapabilities(ctx context.Context, nodeID int64, caps []string) error {
	if caps == nil {
		caps = []string{}
	}
	b, _ := json.Marshal(caps)
	_, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET capabilities_json = ?, updated_at = ? WHERE id = ?`,
		string(b), Now(), nodeID,
	)
	return err
}

// NodeHasCapability 判断节点最近上报的 Capabilities 是否包含指定能力。
func NodeHasCapability(capsJSON, want string) bool {
	if capsJSON == "" {
		return false
	}
	var caps []string
	if err := json.Unmarshal([]byte(capsJSON), &caps); err != nil {
		return false
	}
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}

// ---------- GeoData ----------

type GeoDataRecord struct {
	Kind      string `json:"kind"` // geosite | geoip
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	SourceURL string `json:"source_url"`
	FetchedAt int64  `json:"fetched_at"`
}

func (s *Store) UpsertGeoData(ctx context.Context, rec GeoDataRecord) error {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO geodata (kind, sha256, size, source_url, fetched_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(kind) DO UPDATE SET
			sha256 = excluded.sha256,
			size = excluded.size,
			source_url = excluded.source_url,
			fetched_at = excluded.fetched_at`,
		rec.Kind, strings.ToLower(rec.SHA256), rec.Size, rec.SourceURL, rec.FetchedAt,
	)
	if err != nil {
		return fmt.Errorf("store: upsert geodata %s: %w", rec.Kind, err)
	}
	return nil
}

func (s *Store) GetGeoData(ctx context.Context, kind string) (GeoDataRecord, error) {
	var r GeoDataRecord
	err := s.DB.QueryRowContext(ctx,
		`SELECT kind, sha256, size, source_url, fetched_at FROM geodata WHERE kind = ?`,
		kind,
	).Scan(&r.Kind, &r.SHA256, &r.Size, &r.SourceURL, &r.FetchedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return GeoDataRecord{}, ErrNotFound
	}
	if err != nil {
		return GeoDataRecord{}, fmt.Errorf("store: get geodata %s: %w", kind, err)
	}
	return r, nil
}

func (s *Store) ListGeoData(ctx context.Context) ([]GeoDataRecord, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT kind, sha256, size, source_url, fetched_at FROM geodata ORDER BY kind ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GeoDataRecord
	for rows.Next() {
		var r GeoDataRecord
		if err := rows.Scan(&r.Kind, &r.SHA256, &r.Size, &r.SourceURL, &r.FetchedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---------- Outbound Traffic Daily & Rule Hits ----------

// IngestRoutingStats 把 TrafficReport 中的出站流量与规则命中增量入库。
func (s *Store) IngestRoutingStats(
	ctx context.Context,
	nodeID int64,
	reportTime int64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	loc *time.Location,
) error {
	if len(outbounds) == 0 && len(ruleHits) == 0 {
		return nil
	}
	if loc == nil {
		loc = time.UTC
	}
	if reportTime <= 0 {
		reportTime = Now()
	}
	day := time.Unix(reportTime, 0).In(loc).Format("2006-01-02")

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin ingest routing stats: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, ob := range outbounds {
		if ob.Tag == "" || (ob.Up == 0 && ob.Down == 0) {
			continue
		}
		if ob.Up > MaxSingleTrafficDelta || ob.Down > MaxSingleTrafficDelta {
			slog.Warn("store: outbound traffic exceeds max delta, dropping",
				"node_id", nodeID, "tag", ob.Tag, "up", ob.Up, "down", ob.Down)
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO outbound_traffic_daily (node_id, outbound_tag, day, up, down)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(node_id, outbound_tag, day) DO UPDATE SET
				up = up + excluded.up,
				down = down + excluded.down`,
			nodeID, ob.Tag, day, int64(ob.Up), int64(ob.Down),
		); err != nil {
			return fmt.Errorf("store: upsert outbound_traffic_daily: %w", err)
		}
	}

	for _, h := range ruleHits {
		if h.RuleID <= 0 || h.Count == 0 {
			continue
		}
		if h.Count > MaxSingleTrafficDelta {
			slog.Warn("store: rule hit count exceeds max delta, dropping",
				"node_id", nodeID, "rule_id", h.RuleID, "count", h.Count)
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE route_rules SET hit_count = hit_count + ?, last_hit_at = ? WHERE id = ?`,
			int64(h.Count), reportTime, h.RuleID,
		); err != nil {
			return fmt.Errorf("store: update route_rule hit_count: %w", err)
		}
	}

	return tx.Commit()
}

// ParseOutboundTagID 把 "out-12" 解析为 12；非 "out-<id>" 返回 (0, false)。
func ParseOutboundTagID(tag string) (int64, bool) {
	if !strings.HasPrefix(tag, "out-") {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(tag, "out-"), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

func nullInt64Ptr(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}
