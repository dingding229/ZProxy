package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/wire"
)

// Forward 表示数据库中的一条端口转发规则（通用转发 generic 或中转入口 relay）。
type Forward struct {
	ID             int64
	NodeID         int64
	NodeName       string
	Name           string
	Listen         string
	Port           int
	PortSpan       int
	Network        string
	TargetsJSON    string
	Targets        []wire.ForwardTarget
	Balance        string
	HealthCheck    bool
	ConnLog        bool
	UDPIdleSec     int
	Enabled        bool
	Remark         string
	Kind           string
	RelayInboundID *int64
	RelayForwardID *int64
	CreatedAt      int64
	UpdatedAt      int64

	// 当 Kind == "relay" 时由 LEFT JOIN 填充的落地入站摘要
	RelayInboundTag      string
	RelayInboundName     string
	RelayInboundProto    string
	RelayInboundPort     int
	RelayInboundEnabled  bool
	RelayLandingNodeID   int64
	RelayLandingNodeName string
	RelayLandingEnabled  bool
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

// PortAllocation 描述节点上某一项配置占用的一个端口或端口区间。
type PortAllocation struct {
	Start  int    `json:"start"`
	End    int    `json:"end"`
	Kind   string `json:"kind"`   // inbound | inbound_range | inbound_hop | snell_port | forward
	Owner  string `json:"owner"`  // 人类可读归属，例如 "inbound socks-main (id=1)"、"forward web (id=2)"
	ItemID int64  `json:"item_id"`
}

// NodePorts 描述某个节点按 tcp / udp 区分的全部已占用端口与端口区间。
type NodePorts struct {
	TCP []PortAllocation
	UDP []PortAllocation
}

// PortConflictError 携带具体的冲突对象信息，并 unwrap 为 ErrPortConflict。
type PortConflictError struct {
	NodeID   int64
	Start    int
	End      int
	Network  string
	Conflict PortAllocation
}

func (e *PortConflictError) Error() string {
	portDesc := fmt.Sprintf("%d", e.Start)
	if e.End > e.Start {
		portDesc = fmt.Sprintf("%d-%d", e.Start, e.End)
	}
	return fmt.Sprintf("port %s/%s conflicts with %s", portDesc, e.Network, e.Conflict.Owner)
}

func (e *PortConflictError) Unwrap() error {
	return ErrPortConflict
}

func (a PortAllocation) matchesExclude(excludeKind string, excludeID int64) bool {
	if excludeID <= 0 || a.ItemID != excludeID {
		return false
	}
	switch excludeKind {
	case "forward":
		return a.Kind == "forward"
	case "inbound":
		return a.Kind == "inbound" || a.Kind == "inbound_range" || a.Kind == "inbound_hop" || a.Kind == "user_port" || a.Kind == "snell_port"
	default:
		return a.Kind == excludeKind
	}
}

// Conflict 检查指定 network（tcp | udp | tcp+udp）和端口区间 [start, end] 是否与当前占用冲突。
// excludeKind（"inbound" 或 "forward"）与 excludeID 用于更新时排除自身。
func (np *NodePorts) Conflict(network string, start, end int, excludeKind string, excludeID int64) (string, *PortAllocation) {
	if np == nil || start <= 0 || end < start {
		return "", nil
	}
	checkTCP := network == wire.ForwardNetTCP || network == wire.ForwardNetTCPUDP
	checkUDP := network == wire.ForwardNetUDP || network == wire.ForwardNetTCPUDP

	if checkTCP {
		for i := range np.TCP {
			a := np.TCP[i]
			if a.matchesExclude(excludeKind, excludeID) {
				continue
			}
			if start <= a.End && a.Start <= end {
				cp := a
				return "tcp", &cp
			}
		}
	}
	if checkUDP {
		for i := range np.UDP {
			a := np.UDP[i]
			if a.matchesExclude(excludeKind, excludeID) {
				continue
			}
			if start <= a.End && a.Start <= end {
				cp := a
				return "udp", &cp
			}
		}
	}
	return "", nil
}

// ConflictInbound 检查入站占用的 TCP/UDP 区间是否与节点已有占用冲突。
func (np *NodePorts) ConflictInbound(protocol string, port int, settingsJSON string, excludeInboundID int64) *PortConflictError {
	if np == nil {
		return nil
	}
	usage := inboundPortUsage(protocol, port, settingsJSON)
	for _, r := range usage.tcp {
		if netName, alloc := np.Conflict(wire.ForwardNetTCP, r.start, r.end, "inbound", excludeInboundID); alloc != nil {
			return &PortConflictError{
				Start:    r.start,
				End:      r.end,
				Network:  netName,
				Conflict: *alloc,
			}
		}
	}
	for _, r := range usage.udp {
		if netName, alloc := np.Conflict(wire.ForwardNetUDP, r.start, r.end, "inbound", excludeInboundID); alloc != nil {
			return &PortConflictError{
				Start:    r.start,
				End:      r.end,
				Network:  netName,
				Conflict: *alloc,
			}
		}
	}
	return nil
}

type queryRunner interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// NodePortUsage 返回指定节点上按 tcp / udp 区分的全部已占用端口和端口区间，
// 覆盖所有入站（含 SS2022/Snell 端口范围、Hysteria2 跳跃范围）、snell_ports 以及转发规则。
func (s *Store) NodePortUsage(ctx context.Context, nodeID int64) (*NodePorts, error) {
	return nodePortUsageQuery(ctx, s.DB, nodeID)
}

func nodePortUsageQuery(ctx context.Context, q queryRunner, nodeID int64) (*NodePorts, error) {
	out := &NodePorts{}

	// 1. 入站（含端口范围与 Hysteria2 端口跳跃范围）
	inbRows, err := q.QueryContext(ctx,
		`SELECT id, tag, protocol, port, settings_json FROM inbounds WHERE node_id = ?`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: node port usage (inbounds): %w", err)
	}
	for inbRows.Next() {
		var id int64
		var tag, proto, settingsJSON string
		var port int
		if err := inbRows.Scan(&id, &tag, &proto, &port, &settingsJSON); err != nil {
			inbRows.Close()
			return nil, fmt.Errorf("store: scan inbound port usage: %w", err)
		}
		u := inboundPortUsage(proto, port, settingsJSON)
		owner := fmt.Sprintf("inbound %s (id=%d)", tag, id)
		for _, r := range u.tcp {
			kind := "inbound"
			if r.start != r.end {
				kind = "inbound_range"
			}
			out.TCP = append(out.TCP, PortAllocation{
				Start:  r.start,
				End:    r.end,
				Kind:   kind,
				Owner:  owner,
				ItemID: id,
			})
		}
		for _, r := range u.udp {
			kind := "inbound"
			if proto == wire.ProtoHysteria2 && r.start != port {
				kind = "inbound_hop"
			} else if r.start != r.end {
				kind = "inbound_range"
			}
			out.UDP = append(out.UDP, PortAllocation{
				Start:  r.start,
				End:    r.end,
				Kind:   kind,
				Owner:  owner,
				ItemID: id,
			})
		}
	}
	if err := inbRows.Err(); err != nil {
		inbRows.Close()
		return nil, fmt.Errorf("store: iterate inbound port usage: %w", err)
	}
	inbRows.Close()

	// 2. user_ports（逐用户分配的端口，覆盖 SS2022 chacha20 与 Snell）
	spRows, err := q.QueryContext(ctx,
		`SELECT up.inbound_id, i.tag, up.port
		   FROM user_ports up
		   JOIN inbounds i ON i.id = up.inbound_id
		  WHERE i.node_id = ?`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: node port usage (user_ports): %w", err)
	}
	for spRows.Next() {
		var inbID int64
		var tag string
		var port int
		if err := spRows.Scan(&inbID, &tag, &port); err != nil {
			spRows.Close()
			return nil, fmt.Errorf("store: scan snell_port usage: %w", err)
		}
		if port <= 0 {
			continue
		}
		alloc := PortAllocation{
			Start:  port,
			End:    port,
			Kind:   "user_port",
			Owner:  fmt.Sprintf("inbound %s user_port (id=%d)", tag, inbID),
			ItemID: inbID,
		}
		out.TCP = append(out.TCP, alloc)
		out.UDP = append(out.UDP, alloc)
	}
	if err := spRows.Err(); err != nil {
		spRows.Close()
		return nil, fmt.Errorf("store: iterate snell_port usage: %w", err)
	}
	spRows.Close()

	// 3. 转发规则（含端口块中转的 [port, port+port_span-1]）
	fwdRows, err := q.QueryContext(ctx,
		`SELECT id, name, port, port_span, network FROM forwards WHERE node_id = ?`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: node port usage (forwards): %w", err)
	}
	for fwdRows.Next() {
		var id int64
		var name, network string
		var port, portSpan int
		if err := fwdRows.Scan(&id, &name, &port, &portSpan, &network); err != nil {
			fwdRows.Close()
			return nil, fmt.Errorf("store: scan forward port usage: %w", err)
		}
		if port <= 0 {
			continue
		}
		if portSpan < 1 {
			portSpan = 1
		}
		alloc := PortAllocation{
			Start:  port,
			End:    port + portSpan - 1,
			Kind:   "forward",
			Owner:  fmt.Sprintf("forward %s (id=%d)", name, id),
			ItemID: id,
		}
		if network == wire.ForwardNetTCP || network == wire.ForwardNetTCPUDP {
			out.TCP = append(out.TCP, alloc)
		}
		if network == wire.ForwardNetUDP || network == wire.ForwardNetTCPUDP {
			out.UDP = append(out.UDP, alloc)
		}
	}
	if err := fwdRows.Err(); err != nil {
		fwdRows.Close()
		return nil, fmt.Errorf("store: iterate forward port usage: %w", err)
	}
	fwdRows.Close()

	return out, nil
}

const forwardSelectJoined = `
	SELECT f.id, f.node_id, n.name, f.name, f.listen, f.port, f.port_span, f.network,
	       f.targets, f.balance, f.health_check, f.conn_log, f.udp_idle_sec,
	       f.enabled, f.remark, f.kind, f.relay_inbound_id, f.relay_forward_id, f.created_at, f.updated_at,
	       COALESCE(i.tag, ''), COALESCE(i.name, ''), COALESCE(i.protocol, ''), COALESCE(i.port, 0), COALESCE(i.enabled, 0),
	       COALESCE(i.node_id, 0), COALESCE(ln.name, ''), COALESCE(ln.enabled, 0)
	  FROM forwards f
	  JOIN nodes n ON n.id = f.node_id
	  LEFT JOIN inbounds i ON i.id = f.relay_inbound_id
	  LEFT JOIN nodes ln ON ln.id = i.node_id`

func scanForwardJoined(scan func(dest ...any) error) (Forward, error) {
	var f Forward
	var healthCheck, connLog, enabled int
	var relayInbID, relayFwdID sql.NullInt64
	var inbEnabled, landingEnabled int
	if err := scan(
		&f.ID, &f.NodeID, &f.NodeName, &f.Name, &f.Listen, &f.Port, &f.PortSpan, &f.Network,
		&f.TargetsJSON, &f.Balance, &healthCheck, &connLog, &f.UDPIdleSec,
		&enabled, &f.Remark, &f.Kind, &relayInbID, &relayFwdID, &f.CreatedAt, &f.UpdatedAt,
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
		`INSERT INTO forwards (node_id, name, listen, port, network, targets, balance, health_check, conn_log, udp_idle_sec, enabled, remark, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.NodeID, f.Name, f.Listen, f.Port, f.Network, targetsJSON, f.Balance,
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
	if createdFwd, ferr := getForwardTx(ctx, tx, id); ferr == nil {
		if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "forward",
			ObjectID:   strconv.FormatInt(id, 10),
			ObjectName: createdFwd.Name,
			Action:     HistoryActionCreate,
			After:      makeForwardSnapshot(createdFwd),
		}); herr != nil {
			return Forward{}, herr
		}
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

func (s *Store) ListForwards(ctx context.Context, nodeID int64) ([]Forward, error) {
	return s.ListForwardsByFilter(ctx, nodeID, "")
}

func (s *Store) ListForwardsByFilter(ctx context.Context, nodeID int64, kind string) ([]Forward, error) {
	query := forwardSelectJoined + ` WHERE 1 = 1`
	var args []any
	if nodeID > 0 {
		query += ` AND f.node_id = ?`
		args = append(args, nodeID)
	}
	if kind != "" {
		query += ` AND f.kind = ?`
		args = append(args, kind)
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
		if f.Kind == ForwardKindRelay {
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
		if f.Kind == ForwardKindRelay {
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

	ports, err := nodePortUsageQuery(ctx, tx, f.NodeID)
	if err != nil {
		return Forward{}, err
	}
	if netName, conflict := ports.Conflict(f.Network, f.Port, portEnd, "forward", f.ID); conflict != nil {
		return Forward{}, &PortConflictError{
			NodeID:   f.NodeID,
			Start:    f.Port,
			End:      portEnd,
			Network:  netName,
			Conflict: *conflict,
		}
	}

	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE forwards
		    SET name = ?, listen = ?, port = ?, network = ?, targets = ?, balance = ?,
		        health_check = ?, conn_log = ?, udp_idle_sec = ?, enabled = ?, remark = ?, updated_at = ?
		  WHERE id = ?`,
		f.Name, f.Listen, f.Port, f.Network, targetsJSON, f.Balance,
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
	if newFwd, ferr := getForwardTx(ctx, tx, f.ID); ferr == nil {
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
	}
	if err := tx.Commit(); err != nil {
		return Forward{}, fmt.Errorf("store: commit update forward: %w", err)
	}
	return s.GetForward(ctx, f.ID)
}

func (s *Store) SetForwardEnabled(ctx context.Context, id int64, enabled bool) (Forward, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Forward{}, fmt.Errorf("store: begin set forward enabled: %w", err)
	}
	defer tx.Rollback()

	oldFwd, err := getForwardTx(ctx, tx, id)
	if err != nil {
		return Forward{}, err
	}

	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE forwards SET enabled = ?, updated_at = ? WHERE id = ?`,
		boolToInt(enabled), now, id,
	)
	if err != nil {
		return Forward{}, fmt.Errorf("store: set forward %d enabled: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Forward{}, fmt.Errorf("store: set forward enabled rows: %w", err)
	}
	if n == 0 {
		return Forward{}, ErrNotFound
	}
	if newFwd, ferr := getForwardTx(ctx, tx, id); ferr == nil {
		if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "forward",
			ObjectID:   strconv.FormatInt(id, 10),
			ObjectName: newFwd.Name,
			Action:     HistoryActionUpdate,
			Before:     makeForwardSnapshot(oldFwd),
			After:      makeForwardSnapshot(newFwd),
		}); herr != nil {
			return Forward{}, herr
		}
	}
	if err := tx.Commit(); err != nil {
		return Forward{}, fmt.Errorf("store: commit set forward enabled: %w", err)
	}
	return s.GetForward(ctx, id)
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
func (s *Store) ForwardTrafficTotals(ctx context.Context, todayStart, monthStart int64) (map[int64]TrafficPair, map[int64]TrafficPair, error) {
	today := make(map[int64]TrafficPair)
	month := make(map[int64]TrafficPair)

	rows, err := s.DB.QueryContext(ctx,
		`SELECT forward_id,
		        COALESCE(SUM(CASE WHEN hour_ts >= ? THEN up ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN hour_ts >= ? THEN down ELSE 0 END), 0),
		        COALESCE(SUM(up), 0),
		        COALESCE(SUM(down), 0)
		   FROM forward_traffic_hourly
		  WHERE hour_ts >= ?
		  GROUP BY forward_id`,
		todayStart, todayStart, monthStart,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("store: forward traffic totals: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var fid, tUp, tDown, mUp, mDown int64
		if err := rows.Scan(&fid, &tUp, &tDown, &mUp, &mDown); err != nil {
			return nil, nil, fmt.Errorf("store: scan forward traffic total: %w", err)
		}
		today[fid] = TrafficPair{Up: tUp, Down: tDown}
		month[fid] = TrafficPair{Up: mUp, Down: mDown}
	}
	return today, month, rows.Err()
}

// QueryForwardTrafficSeries 按小时或天返回单条转发规则的流量时间序列。
func (s *Store) QueryForwardTrafficSeries(
	ctx context.Context,
	forwardID, from, to int64,
	granularity string,
	loc *time.Location,
) ([]TrafficPoint, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT hour_ts, up, down
		   FROM forward_traffic_hourly
		  WHERE forward_id = ? AND hour_ts >= ? AND hour_ts <= ?
		  ORDER BY hour_ts ASC`,
		forwardID, from, to,
	)
	if err != nil {
		return nil, fmt.Errorf("store: query forward traffic series: %w", err)
	}
	defer rows.Close()

	if granularity == "hour" {
		out := make([]TrafficPoint, 0)
		for rows.Next() {
			var p TrafficPoint
			if err := rows.Scan(&p.Time, &p.Up, &p.Down); err != nil {
				return nil, fmt.Errorf("store: scan forward traffic point: %w", err)
			}
			out = append(out, p)
		}
		return out, rows.Err()
	}

	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
	byDay := make(map[int64]*TrafficPoint)
	for rows.Next() {
		var ts, up, down int64
		if err := rows.Scan(&ts, &up, &down); err != nil {
			return nil, fmt.Errorf("store: scan forward traffic daily: %w", err)
		}
		day := DayStartUnix(ts, loc)
		cur := byDay[day]
		if cur == nil {
			byDay[day] = &TrafficPoint{Time: day, Up: up, Down: down}
		} else {
			cur.Up += up
			cur.Down += down
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]TrafficPoint, 0, len(byDay))
	for _, p := range byDay {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time < out[j].Time })
	return out, nil
}

// CleanupOldForwardHourlyTraffic 删除早于 cutoffUnix 的转发小时流量记录（90 天保留期）。
func (s *Store) CleanupOldForwardHourlyTraffic(ctx context.Context, cutoffUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM forward_traffic_hourly WHERE hour_ts < ?`, cutoffUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup forward_traffic_hourly: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: cleanup forward_traffic_hourly rows: %w", err)
	}
	return n, nil
}

// CleanupOldForwardConnLogs 删除早于 cutoffUnix 的转发连接日志。
func (s *Store) CleanupOldForwardConnLogs(ctx context.Context, cutoffUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM forward_conn_logs WHERE ts < ?`, cutoffUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup forward_conn_logs: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: cleanup forward_conn_logs rows: %w", err)
	}
	return n, nil
}

// ListForwardConnLogs 按倒序分页查询转发连接日志。
func (s *Store) ListForwardConnLogs(ctx context.Context, filter ForwardConnLogFilter) ([]ForwardConnLog, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	query := `
		SELECT l.id, l.ts, l.forward_id, f.name, f.node_id, n.name, l.network, l.source, l.target
		  FROM forward_conn_logs l
		  JOIN forwards f ON f.id = l.forward_id
		  JOIN nodes n ON n.id = f.node_id
		 WHERE 1 = 1`
	var args []any
	if filter.NodeID > 0 {
		query += ` AND f.node_id = ?`
		args = append(args, filter.NodeID)
	}
	if filter.ForwardID > 0 {
		query += ` AND l.forward_id = ?`
		args = append(args, filter.ForwardID)
	}
	if ip := strings.TrimSpace(filter.IP); ip != "" {
		// source 格式为 "ip:port" 或 "[ipv6]:port"，支持按来源 IP 匹配
		query += ` AND (l.source = ? OR l.source LIKE ? OR l.source LIKE ?)`
		args = append(args, ip, ip+":%", "["+ip+"]:%")
	}
	if filter.BeforeID > 0 {
		query += ` AND l.id < ?`
		args = append(args, filter.BeforeID)
	}
	query += ` ORDER BY l.id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list forward conn logs: %w", err)
	}
	defer rows.Close()
	out := make([]ForwardConnLog, 0)
	for rows.Next() {
		var row ForwardConnLog
		if err := rows.Scan(
			&row.ID, &row.Ts, &row.ForwardID, &row.ForwardName,
			&row.NodeID, &row.NodeName, &row.Network, &row.Source, &row.Target,
		); err != nil {
			return nil, fmt.Errorf("store: scan forward conn log: %w", err)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
