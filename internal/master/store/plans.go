package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ErrHiddenSubNode 表示尝试将已隐藏的订阅节点新增绑定到套餐模板。
var ErrHiddenSubNode = errors.New("store: cannot add hidden sub_node to plan")

const (
	PeriodMonthly = "monthly"
	PeriodDays    = "days"
	PeriodNone    = "none"

	CountModeBoth = "both"
	CountModeDown = "down"
	CountModeUp   = "up"
	CountModeMax  = "max"

	PlanStatusActive    = "active"
	PlanStatusExhausted = "exhausted"
	PlanStatusExpired   = "expired"
	PlanStatusDisabled  = "disabled"
)

// Plan 表示一个套餐模板。
type Plan struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	QuotaBytes     int64   `json:"quota_bytes"`
	PeriodKind     string  `json:"period_kind"`
	PeriodDays     int     `json:"period_days"`
	ResetDay       int     `json:"reset_day"`
	CountMode      string  `json:"count_mode"`
	Multiplier     float64 `json:"multiplier"`
	RateMbps       float64 `json:"rate_mbps"`
	MaxConns       int     `json:"max_conns"`
	MaxOnlineIPs   int     `json:"max_online_ips"`
	OnlineIPAction string  `json:"online_ip_action"`
	DurationDays   int     `json:"duration_days"`
	Sort           int     `json:"sort"`
	Note           string  `json:"note"`
	SubNodeIDs     []int64 `json:"sub_node_ids"`
	UserCount      int     `json:"user_count"`
	CreatedAt      int64   `json:"created_at"`
	UpdatedAt      int64   `json:"updated_at"`
}

func scanPlan(row interface{ Scan(...any) error }) (Plan, error) {
	var p Plan
	err := row.Scan(
		&p.ID, &p.Name, &p.QuotaBytes, &p.PeriodKind, &p.PeriodDays,
		&p.ResetDay, &p.CountMode, &p.Multiplier, &p.RateMbps, &p.MaxConns,
		&p.MaxOnlineIPs, &p.OnlineIPAction,
		&p.DurationDays, &p.Sort, &p.Note, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return Plan{}, err
	}
	if p.OnlineIPAction == "" {
		p.OnlineIPAction = "alert"
	}
	p.SubNodeIDs = []int64{}
	return p, nil
}

func (s *Store) loadPlanSubNodesTx(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, planID int64) ([]int64, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT psn.sub_node_id
		FROM plan_sub_nodes psn
		JOIN sub_nodes sn ON sn.id = psn.sub_node_id
		WHERE psn.plan_id = ?
		ORDER BY sn.sort ASC, sn.id ASC`, planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// checkNewSubNodesVisibleTx 校验本次新增绑定到套餐的订阅节点均为可见状态；原本已绑定的隐藏节点不受影响。
func checkNewSubNodesVisibleTx(ctx context.Context, tx *sql.Tx, existingIDs, nextIDs []int64) error {
	if len(nextIDs) == 0 {
		return nil
	}
	existing := make(map[int64]struct{}, len(existingIDs))
	for _, id := range existingIDs {
		existing[id] = struct{}{}
	}
	var added []int64
	for _, id := range nextIDs {
		if _, ok := existing[id]; !ok {
			added = append(added, id)
		}
	}
	if len(added) == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT id FROM sub_nodes WHERE id IN (`+sqlPlaceholders(len(added))+`) AND visible = 0 ORDER BY sort ASC, id ASC`,
		int64Args(added)...,
	)
	if err != nil {
		return fmt.Errorf("store: check sub_nodes visibility: %w", err)
	}
	defer rows.Close()
	var hiddenIDs []string
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return fmt.Errorf("store: scan hidden sub_node id: %w", err)
		}
		hiddenIDs = append(hiddenIDs, strconv.FormatInt(id, 10))
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(hiddenIDs) > 0 {
		return fmt.Errorf("%w: ids=[%s]", ErrHiddenSubNode, strings.Join(hiddenIDs, ","))
	}
	return nil
}

func (s *Store) derivePlanInboundIDsTx(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, planID int64) ([]int64, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT DISTINCT sn.inbound_id
		FROM plan_sub_nodes psn
		JOIN sub_nodes sn ON sn.id = psn.sub_node_id
		WHERE psn.plan_id = ?
		ORDER BY sn.inbound_id ASC`, planID)
	if err != nil {
		return nil, fmt.Errorf("store: derive plan %d inbound ids: %w", planID, err)
	}
	defer rows.Close()
	out := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) ListPlans(ctx context.Context) ([]Plan, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT p.id, p.name, p.quota_bytes, p.period_kind, p.period_days,
		       p.reset_day, p.count_mode, p.multiplier, p.rate_mbps, p.max_conns,
		       p.max_online_ips, p.online_ip_action,
		       p.duration_days, p.sort, p.note, p.created_at, p.updated_at,
		       (SELECT COUNT(*) FROM user_plans up WHERE up.plan_id = p.id) AS user_count
		FROM plans p
		ORDER BY p.sort ASC, p.id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list plans: %w", err)
	}
	defer rows.Close()

	var plans []Plan
	idxByID := make(map[int64]int)
	for rows.Next() {
		var p Plan
		if err := rows.Scan(
			&p.ID, &p.Name, &p.QuotaBytes, &p.PeriodKind, &p.PeriodDays,
			&p.ResetDay, &p.CountMode, &p.Multiplier, &p.RateMbps, &p.MaxConns,
			&p.MaxOnlineIPs, &p.OnlineIPAction,
			&p.DurationDays, &p.Sort, &p.Note, &p.CreatedAt, &p.UpdatedAt, &p.UserCount,
		); err != nil {
			return nil, fmt.Errorf("store: scan plan: %w", err)
		}
		if p.OnlineIPAction == "" {
			p.OnlineIPAction = "alert"
		}
		p.SubNodeIDs = []int64{}
		idxByID[p.ID] = len(plans)
		plans = append(plans, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate plans: %w", err)
	}

	if len(plans) > 0 {
		irows, err := s.DB.QueryContext(ctx, `
			SELECT psn.plan_id, psn.sub_node_id
			FROM plan_sub_nodes psn
			JOIN sub_nodes sn ON sn.id = psn.sub_node_id
			ORDER BY psn.plan_id ASC, sn.sort ASC, sn.id ASC`)
		if err != nil {
			return nil, fmt.Errorf("store: load plan_sub_nodes: %w", err)
		}
		defer irows.Close()
		for irows.Next() {
			var pid, snid int64
			if err := irows.Scan(&pid, &snid); err != nil {
				return nil, fmt.Errorf("store: scan plan_sub_node: %w", err)
			}
			if idx, ok := idxByID[pid]; ok {
				plans[idx].SubNodeIDs = append(plans[idx].SubNodeIDs, snid)
			}
		}
		if err := irows.Err(); err != nil {
			return nil, fmt.Errorf("store: iterate plan_sub_nodes: %w", err)
		}
	}
	return plans, nil
}

func (s *Store) GetPlan(ctx context.Context, id int64) (Plan, error) {
	p, err := scanPlan(s.DB.QueryRowContext(ctx, `
		SELECT id, name, quota_bytes, period_kind, period_days,
		       reset_day, count_mode, multiplier, rate_mbps, max_conns,
		       max_online_ips, online_ip_action,
		       duration_days, sort, note, created_at, updated_at
		FROM plans WHERE id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Plan{}, ErrNotFound
		}
		return Plan{}, fmt.Errorf("store: get plan %d: %w", id, err)
	}
	sns, err := s.loadPlanSubNodesTx(ctx, s.DB, id)
	if err != nil {
		return Plan{}, fmt.Errorf("store: load plan %d sub_nodes: %w", id, err)
	}
	p.SubNodeIDs = sns
	_ = s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_plans WHERE plan_id = ?`, id).Scan(&p.UserCount)
	return p, nil
}

func (s *Store) CreatePlan(ctx context.Context, p Plan) (Plan, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Plan{}, fmt.Errorf("store: begin create plan: %w", err)
	}
	defer tx.Rollback()

	now := Now()
	action := p.OnlineIPAction
	if action == "" {
		action = "alert"
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO plans (name, quota_bytes, period_kind, period_days, reset_day, count_mode, multiplier, rate_mbps, max_conns, max_online_ips, online_ip_action, duration_days, sort, note, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, p.QuotaBytes, p.PeriodKind, p.PeriodDays, p.ResetDay, p.CountMode, p.Multiplier,
		p.RateMbps, p.MaxConns, p.MaxOnlineIPs, action, p.DurationDays, p.Sort, p.Note, now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Plan{}, ErrConflict
		}
		return Plan{}, fmt.Errorf("store: insert plan: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Plan{}, fmt.Errorf("store: plan last insert id: %w", err)
	}
	cleanSNs := dedupPositiveIDs(p.SubNodeIDs)
	if err := checkNewSubNodesVisibleTx(ctx, tx, nil, cleanSNs); err != nil {
		return Plan{}, err
	}
	for _, snid := range cleanSNs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO plan_sub_nodes (plan_id, sub_node_id) VALUES (?, ?)`, id, snid); err != nil {
			return Plan{}, fmt.Errorf("store: insert plan_sub_node (%d,%d): %w", id, snid, err)
		}
	}
	cleanInbs, err := s.derivePlanInboundIDsTx(ctx, tx, id)
	if err != nil {
		return Plan{}, err
	}
	if err := recordPlanInboundsHistoryTx(ctx, tx, id, cleanInbs, 0); err != nil {
		return Plan{}, err
	}
	createdPlan, err := s.loadPlanTx(ctx, tx, id)
	if err != nil {
		return Plan{}, err
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "plan",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: createdPlan.Name,
		Action:     HistoryActionCreate,
		After:      makePlanSnapshot(createdPlan),
	}); herr != nil {
		return Plan{}, herr
	}
	if err := tx.Commit(); err != nil {
		return Plan{}, fmt.Errorf("store: commit create plan: %w", err)
	}
	s.InvalidateOnlineIPLimitsCache()
	return s.GetPlan(ctx, id)
}

func (s *Store) loadPlanTx(ctx context.Context, tx *sql.Tx, id int64) (Plan, error) {
	p, err := scanPlan(tx.QueryRowContext(ctx, `
		SELECT id, name, quota_bytes, period_kind, period_days,
		       reset_day, count_mode, multiplier, rate_mbps, max_conns,
		       max_online_ips, online_ip_action,
		       duration_days, sort, note, created_at, updated_at
		FROM plans WHERE id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Plan{}, ErrNotFound
		}
		return Plan{}, fmt.Errorf("store: get plan %d: %w", id, err)
	}
	sns, err := s.loadPlanSubNodesTx(ctx, tx, id)
	if err != nil {
		return Plan{}, err
	}
	p.SubNodeIDs = sns
	return p, nil
}

// UpdatePlan 更新套餐模板及其包含的订阅节点集合，返回受影响的节点 ID（旧+新入站所属落地及范围中转节点）。
func (s *Store) UpdatePlan(ctx context.Context, p Plan) (Plan, []int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Plan{}, nil, fmt.Errorf("store: begin update plan: %w", err)
	}
	defer tx.Rollback()

	oldPlan, err := s.loadPlanTx(ctx, tx, p.ID)
	if err != nil {
		return Plan{}, nil, err
	}

	oldNodes, err := s.planNodeIDsTx(ctx, tx, p.ID)
	if err != nil {
		return Plan{}, nil, err
	}

	now := Now()
	action := p.OnlineIPAction
	if action == "" {
		action = "alert"
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE plans
		SET name = ?, quota_bytes = ?, period_kind = ?, period_days = ?, reset_day = ?,
		    count_mode = ?, multiplier = ?, rate_mbps = ?, max_conns = ?, max_online_ips = ?, online_ip_action = ?, duration_days = ?,
		    sort = ?, note = ?, updated_at = ?
		WHERE id = ?`,
		p.Name, p.QuotaBytes, p.PeriodKind, p.PeriodDays, p.ResetDay, p.CountMode, p.Multiplier,
		p.RateMbps, p.MaxConns, p.MaxOnlineIPs, action, p.DurationDays, p.Sort, p.Note, now, p.ID,
	); err != nil {
		if isUniqueErr(err) {
			return Plan{}, nil, ErrConflict
		}
		return Plan{}, nil, fmt.Errorf("store: update plan %d: %w", p.ID, err)
	}

	cleanSNs := dedupPositiveIDs(p.SubNodeIDs)
	if err := checkNewSubNodesVisibleTx(ctx, tx, oldPlan.SubNodeIDs, cleanSNs); err != nil {
		return Plan{}, nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM plan_sub_nodes WHERE plan_id = ?`, p.ID); err != nil {
		return Plan{}, nil, fmt.Errorf("store: clear plan_sub_nodes %d: %w", p.ID, err)
	}
	for _, snid := range cleanSNs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO plan_sub_nodes (plan_id, sub_node_id) VALUES (?, ?)`, p.ID, snid); err != nil {
			return Plan{}, nil, fmt.Errorf("store: insert plan_sub_node (%d,%d): %w", p.ID, snid, err)
		}
	}
	cleanInbs, err := s.derivePlanInboundIDsTx(ctx, tx, p.ID)
	if err != nil {
		return Plan{}, nil, err
	}
	if err := recordPlanInboundsHistoryTx(ctx, tx, p.ID, cleanInbs, now); err != nil {
		return Plan{}, nil, err
	}

	newNodes, err := s.planNodeIDsTx(ctx, tx, p.ID)
	if err != nil {
		return Plan{}, nil, err
	}
	affected := mergeNodeIDs(oldNodes, newNodes)

	// 只有存在用户套餐引用此模板时，入站变更才影响节点配置与端口范围分配
	var refCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_plans WHERE plan_id = ?`, p.ID).Scan(&refCount); err != nil {
		return Plan{}, nil, fmt.Errorf("store: count user_plans for plan %d: %w", p.ID, err)
	}
	if refCount == 0 {
		affected = nil
	} else {
		if err := syncAllRangeInboundsTx(ctx, tx); err != nil {
			return Plan{}, nil, err
		}
		if _, err := bumpNodesRevisionTx(ctx, tx, affected, now); err != nil {
			return Plan{}, nil, err
		}
	}

	newPlan, err := s.loadPlanTx(ctx, tx, p.ID)
	if err != nil {
		return Plan{}, nil, err
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "plan",
		ObjectID:   strconv.FormatInt(p.ID, 10),
		ObjectName: newPlan.Name,
		Action:     HistoryActionUpdate,
		Before:     makePlanSnapshot(oldPlan),
		After:      makePlanSnapshot(newPlan),
	}); herr != nil {
		return Plan{}, nil, herr
	}

	if err := tx.Commit(); err != nil {
		return Plan{}, nil, fmt.Errorf("store: commit update plan: %w", err)
	}
	s.InvalidateOnlineIPLimitsCache()
	updated, err := s.GetPlan(ctx, p.ID)
	if err != nil {
		return Plan{}, nil, err
	}
	return updated, affected, nil
}

// DeletePlan 删除套餐模板。若 migrateToPlanID > 0，则先将该模板下的所有 user_plans 迁移至目标模板再删除；
// 否则若仍有 user_plans 引用，返回 ErrPlanInUse。
func (s *Store) DeletePlan(ctx context.Context, id, migrateToPlanID int64) ([]int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin delete plan: %w", err)
	}
	defer tx.Rollback()

	oldPlan, err := s.loadPlanTx(ctx, tx, id)
	if err != nil {
		return nil, err
	}

	var refCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_plans WHERE plan_id = ?`, id).Scan(&refCount); err != nil {
		return nil, fmt.Errorf("store: count user_plans for plan %d: %w", id, err)
	}

	var affected []int64
	if refCount > 0 {
		if migrateToPlanID <= 0 || migrateToPlanID == id {
			return nil, ErrPlanInUse
		}
		var dstExists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM plans WHERE id = ?`, migrateToPlanID).Scan(&dstExists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, fmt.Errorf("target migrate plan %d: %w", migrateToPlanID, ErrNotFound)
			}
			return nil, err
		}
		oldNodes, err := s.planNodeIDsTx(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		newNodes, err := s.planNodeIDsTx(ctx, tx, migrateToPlanID)
		if err != nil {
			return nil, err
		}
		affected = mergeNodeIDs(oldNodes, newNodes)
		migrateNow := Now()
		if _, err := tx.ExecContext(ctx, `UPDATE user_plans SET plan_id = ?, updated_at = ? WHERE plan_id = ?`, migrateToPlanID, migrateNow, id); err != nil {
			return nil, fmt.Errorf("store: migrate user_plans %d -> %d: %w", id, migrateToPlanID, err)
		}
		if err := recordUserPlanTermsHistoryForPlanTx(ctx, tx, migrateToPlanID, migrateNow); err != nil {
			return nil, err
		}
		if err := syncAllRangeInboundsTx(ctx, tx); err != nil {
			return nil, err
		}
		if _, err := bumpNodesRevisionTx(ctx, tx, affected, migrateNow); err != nil {
			return nil, err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM access_rules WHERE scope_type = 'plan' AND scope_id = ?`, id); err != nil {
		return nil, fmt.Errorf("store: delete access_rules for plan %d: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM plans WHERE id = ?`, id); err != nil {
		return nil, fmt.Errorf("store: delete plan %d: %w", id, err)
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "plan",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: oldPlan.Name,
		Action:     HistoryActionDelete,
		Before:     makePlanSnapshot(oldPlan),
	}); herr != nil {
		return nil, herr
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit delete plan: %w", err)
	}
	s.InvalidateOnlineIPLimitsCache()
	return affected, nil
}

// SyncPlanToUserPlans 将套餐模板的快照字段同步到该模板下的全部 user_plans 实例，
// 返回更新数量、受影响用户 ID 与受影响节点 ID。
func (s *Store) SyncPlanToUserPlans(ctx context.Context, planID int64) (int64, []int64, []int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("store: begin sync plan: %w", err)
	}
	defer tx.Rollback()

	p, err := scanPlan(tx.QueryRowContext(ctx, `
		SELECT id, name, quota_bytes, period_kind, period_days,
		       reset_day, count_mode, multiplier, rate_mbps, max_conns,
		       max_online_ips, online_ip_action,
		       duration_days, sort, note, created_at, updated_at
		FROM plans WHERE id = ?`, planID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil, nil, ErrNotFound
		}
		return 0, nil, nil, fmt.Errorf("store: load plan %d for sync: %w", planID, err)
	}

	syncNow := Now()
	res, err := tx.ExecContext(ctx, `
		UPDATE user_plans
		SET quota_bytes = ?, period_kind = ?, period_days = ?, reset_day = ?,
		    count_mode = ?, multiplier = ?, rate_mbps = ?, max_conns = ?, updated_at = ?
		WHERE plan_id = ?`,
		p.QuotaBytes, p.PeriodKind, p.PeriodDays, p.ResetDay,
		p.CountMode, p.Multiplier, p.RateMbps, p.MaxConns, syncNow, planID,
	)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("store: sync user_plans for plan %d: %w", planID, err)
	}
	affectedRows, _ := res.RowsAffected()
	if affectedRows > 0 {
		if err := recordUserPlanTermsHistoryForPlanTx(ctx, tx, planID, syncNow); err != nil {
			return 0, nil, nil, err
		}
	}

	var userIDs []int64
	if affectedRows > 0 {
		urows, err := tx.QueryContext(ctx, `SELECT DISTINCT user_id FROM user_plans WHERE plan_id = ?`, planID)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("store: list synced user_ids: %w", err)
		}
		for urows.Next() {
			var uid int64
			if err := urows.Scan(&uid); err != nil {
				urows.Close()
				return 0, nil, nil, err
			}
			userIDs = append(userIDs, uid)
		}
		if err := urows.Err(); err != nil {
			urows.Close()
			return 0, nil, nil, fmt.Errorf("store: iterate synced user_ids: %w", err)
		}
		urows.Close()
	}

	nodeIDs, err := s.planNodeIDsTx(ctx, tx, planID)
	if err != nil {
		return 0, nil, nil, err
	}
	if affectedRows == 0 {
		nodeIDs = nil
	} else if _, err := bumpNodesRevisionTx(ctx, tx, nodeIDs, syncNow); err != nil {
		return 0, nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return 0, nil, nil, fmt.Errorf("store: commit sync plan: %w", err)
	}
	return affectedRows, userIDs, nodeIDs, nil
}

func (s *Store) planNodeIDsTx(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, planID int64) ([]int64, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT node_id FROM (
			SELECT i.node_id AS node_id
			FROM plan_sub_nodes psn
			JOIN sub_nodes sn ON sn.id = psn.sub_node_id
			JOIN inbounds i ON i.id = sn.inbound_id
			WHERE psn.plan_id = ?
			UNION
			SELECT f.node_id AS node_id
			FROM plan_sub_nodes psn
			JOIN sub_nodes sn ON sn.id = psn.sub_node_id
			JOIN sub_nodes sn2 ON sn2.inbound_id = sn.inbound_id AND sn2.kind = 'relay'
			JOIN forwards f ON f.id = sn2.forward_id
			WHERE psn.plan_id = ? AND f.port_span > 1
		)
		ORDER BY node_id ASC`, planID, planID)
	if err != nil {
		return nil, fmt.Errorf("store: plan node ids for %d: %w", planID, err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var nid int64
		if err := rows.Scan(&nid); err != nil {
			return nil, err
		}
		out = append(out, nid)
	}
	return out, rows.Err()
}

func (s *Store) PlanNodeIDs(ctx context.Context, planID int64) ([]int64, error) {
	return s.planNodeIDsTx(ctx, s.DB, planID)
}

func mergeNodeIDs(a, b []int64) []int64 {
	seen := make(map[int64]bool, len(a)+len(b))
	out := make([]int64, 0, len(a)+len(b))
	for _, id := range a {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, id := range b {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
