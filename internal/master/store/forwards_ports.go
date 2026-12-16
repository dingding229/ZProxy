package store

import (
	"context"
	"database/sql"
	"fmt"
	"zproxy/internal/wire"
)

// PortAllocation 描述节点上某一项配置占用的一个端口或端口区间。
type PortAllocation struct {
	Start  int    `json:"start"`
	End    int    `json:"end"`
	Kind   string `json:"kind"`  // inbound | inbound_range | inbound_hop | snell_port | forward
	Owner  string `json:"owner"` // 人类可读归属，例如 "inbound socks-main (id=1)"、"forward web (id=2)"
	ItemID int64  `json:"item_id"`
	Name   string `json:"name,omitempty"` // 面板显示名称（入站显示名 / 转发名），供用户提示使用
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

// BelongsTo 判断该占用是否属于指定对象（kind 为 "inbound" 或 "forward"），供编辑时排除自身占用。
func (a PortAllocation) BelongsTo(kind string, id int64) bool {
	return a.matchesExclude(kind, id)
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
		`SELECT id, tag, COALESCE(NULLIF(name, ''), tag), protocol, port, settings_json FROM inbounds WHERE node_id = ?`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: node port usage (inbounds): %w", err)
	}
	for inbRows.Next() {
		var id int64
		var tag, inbName, proto, settingsJSON string
		var port int
		if err := inbRows.Scan(&id, &tag, &inbName, &proto, &port, &settingsJSON); err != nil {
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
				Name:   inbName,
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
				Name:   inbName,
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
		`SELECT up.inbound_id, i.tag, COALESCE(NULLIF(i.name, ''), i.tag), up.port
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
		var tag, inbName string
		var port int
		if err := spRows.Scan(&inbID, &tag, &inbName, &port); err != nil {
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
			Name:   inbName,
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
			Name:   name,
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
	SELECT f.id, f.node_id, n.name, f.name, f.listen, f.send_through, f.port, f.public_port, f.port_span, f.network,
	       f.targets, f.health_check, f.conn_log, f.udp_idle_sec,
	       f.enabled, f.remark, f.relay_inbound_id, f.relay_forward_id, f.relay_target_host, f.created_at, f.updated_at,
	       COALESCE(i.tag, ''), COALESCE(i.name, ''), COALESCE(i.protocol, ''), COALESCE(i.port, 0), COALESCE(i.enabled, 0),
	       COALESCE(i.node_id, 0), COALESCE(ln.name, ''), COALESCE(ln.enabled, 0)
	  FROM forwards f
	  JOIN nodes n ON n.id = f.node_id
	  LEFT JOIN inbounds i ON i.id = f.relay_inbound_id
	  LEFT JOIN nodes ln ON ln.id = i.node_id`
