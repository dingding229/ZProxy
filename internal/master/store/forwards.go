package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"zproxy/internal/wire"
)

// Forward 表示数据库中的一条端口转发/中转入口规则。
type Forward struct {
	ID             int64
	NodeID         int64
	NodeName       string
	Name           string
	Listen         string
	SendThrough    string
	Port           int
	PublicPort     int
	PortSpan       int
	Network        string
	TargetsJSON    string
	Targets        []wire.ForwardTarget
	HealthCheck    bool
	ConnLog        bool
	UDPIdleSec     int
	Enabled        bool
	Remark         string
	RelayInboundID  *int64
	RelayForwardID  *int64
	RelayTargetHost string
	CreatedAt       int64
	UpdatedAt      int64

	// 由 LEFT JOIN 填充的落地入站摘要
	RelayInboundTag      string
	RelayInboundName     string
	RelayInboundProto    string
	RelayInboundPort     int
	RelayInboundEnabled  bool
	RelayLandingNodeID   int64
	RelayLandingNodeName string
	RelayLandingEnabled  bool
}

// EffectivePublicPort 返回对外映射端口；未设置（<=0）时返回监听端口 Port。
func (f Forward) EffectivePublicPort() int {
	if f.PublicPort > 0 {
		return f.PublicPort
	}
	return f.Port
}

// PortEnd 返回该转发规则占用的结束端口（单端口规则等于 Port；端口块中转等于 Port + PortSpan - 1）。
func (f Forward) PortEnd() int {
	span := f.PortSpan
	if span < 1 {
		span = 1
	}
	return f.Port + span - 1
}

// ForwardConnLog 表示数据库中的一条转发连接日志。
type ForwardConnLog struct {
	ID          int64  `json:"id"`
	Ts          int64  `json:"ts"`
	ForwardID   int64  `json:"forward_id"`
	ForwardName string `json:"forward_name,omitempty"`
	NodeID      int64  `json:"node_id,omitempty"`
	NodeName    string `json:"node_name,omitempty"`
	Network     string `json:"network"`
	Source      string `json:"source"`
	Target      string `json:"target"`
}

// ForwardConnLogFilter 控制连接日志查询条件。
type ForwardConnLogFilter struct {
	NodeID    int64
	ForwardID int64
	IP        string
	BeforeID  int64
	Limit     int
}

func scanForwardJoined(scan func(dest ...any) error) (Forward, error) {
	var f Forward
	var healthCheck, connLog, enabled int
	var relayInbID, relayFwdID sql.NullInt64
	var inbEnabled, landingEnabled int
	if err := scan(
		&f.ID, &f.NodeID, &f.NodeName, &f.Name, &f.Listen, &f.SendThrough, &f.Port, &f.PublicPort, &f.PortSpan, &f.Network,
		&f.TargetsJSON, &healthCheck, &connLog, &f.UDPIdleSec,
		&enabled, &f.Remark, &relayInbID, &relayFwdID, &f.RelayTargetHost, &f.CreatedAt, &f.UpdatedAt,
		&f.RelayInboundTag, &f.RelayInboundName, &f.RelayInboundProto, &f.RelayInboundPort, &inbEnabled,
		&f.RelayLandingNodeID, &f.RelayLandingNodeName, &landingEnabled,
	); err != nil {
		return Forward{}, err
	}
	if f.PortSpan < 1 {
		f.PortSpan = 1
	}
	f.HealthCheck = healthCheck != 0
	f.ConnLog = connLog != 0
	f.Enabled = enabled != 0
	if relayInbID.Valid {
		v := relayInbID.Int64
		f.RelayInboundID = &v
	}
	if relayFwdID.Valid {
		v := relayFwdID.Int64
		f.RelayForwardID = &v
	}
	f.RelayInboundEnabled = inbEnabled != 0
	f.RelayLandingEnabled = landingEnabled != 0
	if f.TargetsJSON != "" {
		_ = json.Unmarshal([]byte(f.TargetsJSON), &f.Targets)
	}
	if f.Targets == nil {
		f.Targets = []wire.ForwardTarget{}
	}
	return f, nil
}

func marshalForwardTargets(f Forward) (string, error) {
	if len(f.Targets) > 0 {
		b, err := json.Marshal(f.Targets)
		if err != nil {
			return "", fmt.Errorf("store: marshal forward targets: %w", err)
		}
		return string(b), nil
	}
	if f.TargetsJSON != "" {
		return f.TargetsJSON, nil
	}
	return "[]", nil
}

func (s *Store) CreateForward(ctx context.Context, f Forward) (Forward, error) {
	targetsJSON, err := marshalForwardTargets(f)
	if err != nil {
		return Forward{}, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Forward{}, fmt.Errorf("store: begin create forward: %w", err)
	}
	defer tx.Rollback()

	if f.Port < 1 || f.Port > 65535 {
		return Forward{}, fmt.Errorf("store: port %d out of range 1-65535: %w", f.Port, ErrNoFreePort)
	}
	ports, err := nodePortUsageQuery(ctx, tx, f.NodeID)
	if err != nil {
		return Forward{}, err
	}
	if netName, conflict := ports.Conflict(f.Network, f.Port, f.Port, "forward", 0); conflict != nil {
		return Forward{}, &PortConflictError{
			NodeID:   f.NodeID,
			Start:    f.Port,
			End:      f.Port,
			Network:  netName,
			Conflict: *conflict,
		}
	}

	now := Now()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO forwards (node_id, name, listen, send_through, port, public_port, network, targets, health_check, conn_log, udp_idle_sec, enabled, remark, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.NodeID, f.Name, f.Listen, f.SendThrough, f.Port, f.PublicPort, f.Network, targetsJSON,
		boolToInt(f.HealthCheck), boolToInt(f.ConnLog), f.UDPIdleSec,
		boolToInt(f.Enabled), f.Remark, now, now,
	)
	if err != nil {
		return Forward{}, fmt.Errorf("store: create forward %q: %w", f.Name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Forward{}, fmt.Errorf("store: create forward last insert id: %w", err)
	}
	createdFwd, err := getForwardTx(ctx, tx, id)
	if err != nil {
		return Forward{}, fmt.Errorf("store: reload created forward %d for history: %w", id, err)
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "forward",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: createdFwd.Name,
		Action:     HistoryActionCreate,
		After:      makeForwardSnapshot(createdFwd),
	}); herr != nil {
		return Forward{}, herr
	}
	if err := tx.Commit(); err != nil {
		return Forward{}, fmt.Errorf("store: commit create forward: %w", err)
	}
	return s.GetForward(ctx, id)
}

func (s *Store) GetForward(ctx context.Context, id int64) (Forward, error) {
	f, err := scanForwardJoined(s.DB.QueryRowContext(ctx, forwardSelectJoined+` WHERE f.id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Forward{}, ErrNotFound
	}
	if err != nil {
		return Forward{}, fmt.Errorf("store: get forward %d: %w", id, err)
	}
	return f, nil
}

func (s *Store) ListForwardsByFilter(ctx context.Context, nodeID int64) ([]Forward, error) {
	query := forwardSelectJoined + ` WHERE 1 = 1`
	var args []any
	if nodeID > 0 {
		query += ` AND f.node_id = ?`
		args = append(args, nodeID)
	}
	query += ` ORDER BY f.id ASC`

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list forwards: %w", err)
	}
	defer rows.Close()
	out := make([]Forward, 0)
	for rows.Next() {
		f, err := scanForwardJoined(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan forward: %w", err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) ListEnabledForwardsByNode(ctx context.Context, nodeID int64) ([]Forward, error) {
	// relay 类型下发时需满足整条上游链路（所有上游转发、上游节点、落地入站、落地节点）均 enabled。
	rows, err := s.DB.QueryContext(ctx,
		forwardSelectJoined+`
		 WHERE f.node_id = ?
		   AND f.enabled = 1
		 ORDER BY f.id ASC`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list enabled forwards for node %d: %w", nodeID, err)
	}
	defer rows.Close()
	candidates := make([]Forward, 0)
	hasRelay := false
	for rows.Next() {
		f, err := scanForwardJoined(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan enabled forward: %w", err)
		}
		if f.RelayInboundID != nil || f.RelayForwardID != nil {
			hasRelay = true
		}
		candidates = append(candidates, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !hasRelay {
		return candidates, nil
	}

	chains, err := s.ResolveForwardChainsBatch(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Forward, 0, len(candidates))
	for _, f := range candidates {
		if f.RelayInboundID != nil || f.RelayForwardID != nil {
			ch, ok := chains[f.ID]
			if !ok || !ch.EffectiveEnabled {
				continue
			}
		}
		out = append(out, f)
	}
	return out, nil
}

func (s *Store) UpdateForward(ctx context.Context, f Forward) (Forward, error) {
	targetsJSON, err := marshalForwardTargets(f)
	if err != nil {
		return Forward{}, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Forward{}, fmt.Errorf("store: begin update forward: %w", err)
	}
	defer tx.Rollback()

	oldFwd, err := getForwardTx(ctx, tx, f.ID)
	if err != nil {
		return Forward{}, err
	}
	portSpan := oldFwd.PortSpan
	if portSpan < 1 {
		portSpan = 1
	}
	portEnd := f.Port + portSpan - 1
	if f.Port < 1 || portEnd > 65535 {
		return Forward{}, fmt.Errorf("store: port range %d-%d exceeds 65535: %w", f.Port, portEnd, ErrNoFreePort)
	}

	ports, err := nodePortUsageQuery(ctx, tx, oldFwd.NodeID)
	if err != nil {
		return Forward{}, err
	}
	if netName, conflict := ports.Conflict(f.Network, f.Port, portEnd, "forward", f.ID); conflict != nil {
		return Forward{}, &PortConflictError{
			NodeID:   oldFwd.NodeID,
			Start:    f.Port,
			End:      portEnd,
			Network:  netName,
			Conflict: *conflict,
		}
	}

	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE forwards
		    SET name = ?, listen = ?, send_through = ?, port = ?, public_port = ?, network = ?, targets = ?,
		        health_check = ?, conn_log = ?, udp_idle_sec = ?, enabled = ?, remark = ?, updated_at = ?
		  WHERE id = ?`,
		f.Name, f.Listen, f.SendThrough, f.Port, f.PublicPort, f.Network, targetsJSON,
		boolToInt(f.HealthCheck), boolToInt(f.ConnLog), f.UDPIdleSec,
		boolToInt(f.Enabled), f.Remark, now, f.ID,
	)
	if err != nil {
		return Forward{}, fmt.Errorf("store: update forward %d: %w", f.ID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Forward{}, fmt.Errorf("store: update forward rows affected: %w", err)
	}
	if n == 0 {
		return Forward{}, ErrNotFound
	}
	newFwd, err := getForwardTx(ctx, tx, f.ID)
	if err != nil {
		return Forward{}, fmt.Errorf("store: reload updated forward %d for history: %w", f.ID, err)
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "forward",
		ObjectID:   strconv.FormatInt(f.ID, 10),
		ObjectName: newFwd.Name,
		Action:     HistoryActionUpdate,
		Before:     makeForwardSnapshot(oldFwd),
		After:      makeForwardSnapshot(newFwd),
	}); herr != nil {
		return Forward{}, herr
	}
	if err := tx.Commit(); err != nil {
		return Forward{}, fmt.Errorf("store: commit update forward: %w", err)
	}
	return s.GetForward(ctx, f.ID)
}

func (s *Store) DeleteForward(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin delete forward %d: %w", id, err)
	}
	defer tx.Rollback()

	oldFwd, err := getForwardTx(ctx, tx, id)
	if err != nil {
		return err
	}

	// 检查是否被下游多层转发引用；若被引用返回 ForwardInUseError（409 forward_in_use）。
	refRows, err := tx.QueryContext(ctx,
		`SELECT f.id, f.name, f.node_id, n.name
		   FROM forwards f
		   JOIN nodes n ON n.id = f.node_id
		  WHERE f.relay_forward_id = ?
		  ORDER BY f.id ASC`,
		id,
	)
	if err != nil {
		return fmt.Errorf("store: check downstream forwards before delete %d: %w", id, err)
	}
	var refs []ForwardRef
	for refRows.Next() {
		var r ForwardRef
		if err := refRows.Scan(&r.ID, &r.Name, &r.NodeID, &r.NodeName); err != nil {
			refRows.Close()
			return fmt.Errorf("store: scan downstream ref: %w", err)
		}
		refs = append(refs, r)
	}
	refRows.Close()
	if err := refRows.Err(); err != nil {
		return err
	}
	if len(refs) > 0 {
		return &ForwardInUseError{ForwardID: id, Downstreams: refs}
	}

	// 记录被删除转发（含指向该转发的外部入口）的订阅节点是否被套餐引用，
	// 删除后需同步套餐入站历史、落地入站的 user_ports 并递增落地服务器 revision。
	landingInbID, _ := resolveForwardLandingInboundTx(ctx, tx, oldFwd.RelayInboundID, oldFwd.RelayForwardID)
	var affectedPlanIDs []int64
	planRows, err := tx.QueryContext(ctx,
		`SELECT DISTINCT psn.plan_id
		   FROM plan_sub_nodes psn
		   JOIN sub_nodes sn ON sn.id = psn.sub_node_id
		  WHERE sn.forward_id = ?
		     OR sn.ext_entry_id IN (SELECT id FROM ext_entries WHERE forward_id = ?)
		  ORDER BY psn.plan_id ASC`,
		id, id,
	)
	if err != nil {
		return fmt.Errorf("store: check plan_sub_nodes ref before delete forward %d: %w", id, err)
	}
	for planRows.Next() {
		var pid int64
		if err := planRows.Scan(&pid); err != nil {
			planRows.Close()
			return fmt.Errorf("store: scan affected plan id before delete forward %d: %w", id, err)
		}
		affectedPlanIDs = append(affectedPlanIDs, pid)
	}
	planRows.Close()
	if err := planRows.Err(); err != nil {
		return fmt.Errorf("store: iterate affected plan ids before delete forward %d: %w", id, err)
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM forwards WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete forward %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete forward rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	if len(affectedPlanIDs) > 0 {
		now := Now()
		for _, pid := range affectedPlanIDs {
			inbIDs, err := s.derivePlanInboundIDsTx(ctx, tx, pid)
			if err != nil {
				return err
			}
			if err := recordPlanInboundsHistoryTx(ctx, tx, pid, inbIDs, now); err != nil {
				return err
			}
		}
		if landingInbID > 0 {
			changed, err := syncInboundUserPortsWithDiffTx(ctx, tx, landingInbID)
			if err != nil {
				return err
			}
			if inb, err := getInboundTx(ctx, tx, landingInbID); err == nil {
				if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, inb.NodeID); err != nil {
					return fmt.Errorf("store: bump landing node %d revision after delete forward: %w", inb.NodeID, err)
				}
			}
			if changed {
				if _, err := bumpRangeRelayNodesForInboundsTx(ctx, tx, []int64{landingInbID}, now); err != nil {
					return err
				}
			}
		}
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "forward",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: oldFwd.Name,
		Action:     HistoryActionDelete,
		Before:     makeForwardSnapshot(oldFwd),
	}); herr != nil {
		return herr
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit delete forward %d: %w", id, err)
	}
	return nil
}

func (s *Store) CountForwardsByNode(ctx context.Context, nodeID int64) (int, error) {
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM forwards WHERE node_id = ?`, nodeID).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count forwards for node %d: %w", nodeID, err)
	}
	return n, nil
}

func (s *Store) CountForwardsByAllNodes(ctx context.Context) (map[int64]int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT node_id, COUNT(*) FROM forwards GROUP BY node_id`)
	if err != nil {
		return nil, fmt.Errorf("store: count forwards by all nodes: %w", err)
	}
	defer rows.Close()
	out := make(map[int64]int)
	for rows.Next() {
		var nid int64
		var cnt int
		if err := rows.Scan(&nid, &cnt); err != nil {
			return nil, fmt.Errorf("store: scan forward count: %w", err)
		}
		out[nid] = cnt
	}
	return out, rows.Err()
}

// ForwardTrafficTotals 返回所有转发规则今日和本月的流量合计。
