package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"zproxy/internal/wire"
)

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
	createdRS, createdRules, err := loadRouteSetWithRulesTx(ctx, tx, id)
	if err != nil {
		return RouteSet{}, nil, fmt.Errorf("store: reload created route_set %d for history: %w", id, err)
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "route_set",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: createdRS.Name,
		Action:     HistoryActionCreate,
		After:      makeRouteSetSnapshot(createdRS, createdRules),
	}); herr != nil {
		return RouteSet{}, nil, herr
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
		if err != nil {
			return RouteSet{}, nil, fmt.Errorf("store: load existing route_rules hits for set %d: %w", rs.ID, err)
		}
		for hrows.Next() {
			var rid, hc, lha int64
			if err := hrows.Scan(&rid, &hc, &lha); err != nil {
				_ = hrows.Close()
				return RouteSet{}, nil, fmt.Errorf("store: scan existing route_rules hits for set %d: %w", rs.ID, err)
			}
			oldHits[rid] = [2]int64{hc, lha}
		}
		if err := hrows.Err(); err != nil {
			_ = hrows.Close()
			return RouteSet{}, nil, fmt.Errorf("store: iterate existing route_rules hits for set %d: %w", rs.ID, err)
		}
		_ = hrows.Close()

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

	newRS, newRules, err := loadRouteSetWithRulesTx(ctx, tx, rs.ID)
	if err != nil {
		return RouteSet{}, nil, fmt.Errorf("store: reload updated route_set %d for history: %w", rs.ID, err)
	}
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
	newRS, newRules, err := loadRouteSetWithRulesTx(ctx, tx, routeSetID)
	if err != nil {
		return nil, fmt.Errorf("store: reload route_set %d after append for history: %w", routeSetID, err)
	}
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
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.ListRouteRules(ctx, routeSetID)
}

// RouteSetInUseError 表示分流规则集仍被节点引用，无法删除（L8 事务内原子校验）。
type RouteSetInUseError struct {
	NodeIDs []int64
}

func (e *RouteSetInUseError) Error() string {
	return fmt.Sprintf("store: route_set is in use by %d node(s)", len(e.NodeIDs))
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
	nrows, err := tx.QueryContext(ctx, `SELECT id FROM nodes WHERE route_set_id = ? ORDER BY id ASC`, id)
	if err != nil {
		return fmt.Errorf("store: check route_set %d nodes: %w", id, err)
	}
	var nids []int64
	for nrows.Next() {
		var nid int64
		if err := nrows.Scan(&nid); err != nil {
			_ = nrows.Close()
			return err
		}
		nids = append(nids, nid)
	}
	if err := nrows.Err(); err != nil {
		_ = nrows.Close()
		return err
	}
	_ = nrows.Close()
	if len(nids) > 0 {
		return &RouteSetInUseError{NodeIDs: nids}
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
	if err := r1.Err(); err != nil {
		_ = r1.Close()
		return nil, err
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
