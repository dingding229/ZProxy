package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"zproxy/internal/wire"
)

type Inbound struct {
	ID           int64
	NodeID       int64
	NodeName     string
	Tag          string
	Name         string
	Protocol     string
	Listen       string
	Port         int
	PublicPort   int
	SettingsJSON string
	AccessLog    bool
	Enabled      bool
	Sort         int
	CreatedAt    int64
	UpdatedAt    int64
	CertID       int64
	UserPorts    []UserPort
}

// EffectivePublicPort 返回对外映射端口；未设置（<=0）时返回监听端口 Port。
func (inb Inbound) EffectivePublicPort() int {
	if inb.PublicPort > 0 {
		return inb.PublicPort
	}
	return inb.Port
}

type User struct {
	ID             int64
	Name           string
	Enabled        bool
	SubToken       string
	SubEntries     string // direct | relay | both
	UUID           string
	SSKey          string
	AnyTLSPass     string
	SocksUser      string
	SocksPass      string
	SnellPSK       string
	ShadowTLSPass  string
	Note           string
	MaxOnlineIPs   *int   // nil=继承套餐, 0=不限, >0=用户覆盖上限（V9B）
	OnlineIPAction string // ""=继承套餐 | alert | reject（V9B）
	PasswordHash      string
	LoginEnabled      bool
	TOTPSecretEnc     string
	TOTPEnabled       bool
	CredentialVersion int64
	ExtSourcesAllowed string // inherit | allow | deny
	ExtMergeEnabled   bool
	ExtMergePosition  string // before | after
	LastActiveAt      int64
	CreatedAt         int64
	UpdatedAt         int64
}

const inboundColumns = `id, node_id, tag, name, protocol, listen, port, public_port, settings_json, access_log, enabled, sort, created_at, updated_at`

const inboundWithNodeColumns = `i.id, i.node_id, n.name, i.tag, i.name, i.protocol, i.listen, i.port, i.public_port, i.settings_json, i.access_log, i.enabled, i.sort, i.created_at, i.updated_at`

func scanInbound(scan func(dest ...any) error) (Inbound, error) {
	var inb Inbound
	var accessLog, enabled int
	if err := scan(
		&inb.ID, &inb.NodeID, &inb.Tag, &inb.Name, &inb.Protocol, &inb.Listen, &inb.Port, &inb.PublicPort,
		&inb.SettingsJSON, &accessLog, &enabled, &inb.Sort, &inb.CreatedAt, &inb.UpdatedAt,
	); err != nil {
		return Inbound{}, err
	}
	inb.AccessLog = accessLog != 0
	inb.Enabled = enabled != 0
	inb.CertID = ExtractCertIDFromSettings(inb.Protocol, inb.SettingsJSON)
	return inb, nil
}

func scanInboundWithNode(scan func(dest ...any) error) (Inbound, error) {
	var inb Inbound
	var accessLog, enabled int
	if err := scan(
		&inb.ID, &inb.NodeID, &inb.NodeName, &inb.Tag, &inb.Name, &inb.Protocol, &inb.Listen, &inb.Port, &inb.PublicPort,
		&inb.SettingsJSON, &accessLog, &enabled, &inb.Sort, &inb.CreatedAt, &inb.UpdatedAt,
	); err != nil {
		return Inbound{}, err
	}
	inb.AccessLog = accessLog != 0
	inb.Enabled = enabled != 0
	inb.CertID = ExtractCertIDFromSettings(inb.Protocol, inb.SettingsJSON)
	return inb, nil
}

func (s *Store) GetInbound(ctx context.Context, id int64) (Inbound, error) {
	inb, err := scanInbound(s.DB.QueryRowContext(ctx, `SELECT `+inboundColumns+` FROM inbounds WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Inbound{}, ErrNotFound
	}
	if err != nil {
		return Inbound{}, fmt.Errorf("store: get inbound %d: %w", id, err)
	}
	ups, err := s.ListUserPortsByInbound(ctx, id)
	if err != nil {
		return Inbound{}, err
	}
	inb.UserPorts = ups
	return inb, nil
}

func (s *Store) ListInboundsByNode(ctx context.Context, nodeID int64) ([]Inbound, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+inboundColumns+` FROM inbounds WHERE node_id = ? ORDER BY sort ASC, id ASC`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list inbounds for node %d: %w", nodeID, err)
	}
	defer rows.Close()
	var out []Inbound
	for rows.Next() {
		inb, err := scanInbound(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan inbound: %w", err)
		}
		out = append(out, inb)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list inbounds rows: %w", err)
	}
	if err := s.hydrateInbounds(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListAllInbounds 跨节点列出入站（附带 node_name），支持按 node_id 和 protocol 筛选。
func (s *Store) ListAllInbounds(ctx context.Context, nodeID int64, protocol string) ([]Inbound, error) {
	query := `SELECT ` + inboundWithNodeColumns + `
	            FROM inbounds i
	            JOIN nodes n ON n.id = i.node_id
	           WHERE 1 = 1`
	var args []any
	if nodeID > 0 {
		query += ` AND i.node_id = ?`
		args = append(args, nodeID)
	}
	if protocol != "" {
		query += ` AND i.protocol = ?`
		args = append(args, protocol)
	}
	query += ` ORDER BY n.sort ASC, n.id ASC, i.sort ASC, i.id ASC`

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list all inbounds: %w", err)
	}
	defer rows.Close()
	var out []Inbound
	for rows.Next() {
		inb, err := scanInboundWithNode(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan all inbound: %w", err)
		}
		out = append(out, inb)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list all inbounds rows: %w", err)
	}
	if err := s.hydrateInbounds(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) hydrateInbounds(ctx context.Context, out []Inbound) error {
	if len(out) == 0 {
		return nil
	}
	idxByID := make(map[int64]int, len(out))
	for i := range out {
		out[i].UserPorts = make([]UserPort, 0)
		idxByID[out[i].ID] = i
	}
	const chunkSize = 500
	for start := 0; start < len(out); start += chunkSize {
		end := start + chunkSize
		if end > len(out) {
			end = len(out)
		}
		n := end - start
		placeholders := strings.TrimSuffix(strings.Repeat("?,", n), ",")
		args := make([]any, n)
		for i := 0; i < n; i++ {
			args[i] = out[start+i].ID
		}

		pRows, err := s.DB.QueryContext(ctx,
			`SELECT up.inbound_id, up.user_id, u.name, up.port
			   FROM user_ports up
			   JOIN users u ON u.id = up.user_id
			  WHERE up.inbound_id IN (`+placeholders+`)
			    AND u.enabled = 1
			    AND EXISTS (
			          SELECT 1
			            FROM user_plans upl
			            JOIN plan_sub_nodes psn ON psn.plan_id = upl.plan_id
			            JOIN sub_nodes sn ON sn.id = psn.sub_node_id
			           WHERE upl.user_id = up.user_id
			             AND upl.status = 'active'
			             AND sn.inbound_id = up.inbound_id
			        )
			  ORDER BY up.inbound_id ASC, up.port ASC`,
			args...,
		)
		if err != nil {
			return fmt.Errorf("store: batch list user_ports: %w", err)
		}
		for pRows.Next() {
			var inbID int64
			var up UserPort
			if err := pRows.Scan(&inbID, &up.UserID, &up.UserName, &up.Port); err != nil {
				pRows.Close()
				return fmt.Errorf("store: scan batch user_ports: %w", err)
			}
			if idx, ok := idxByID[inbID]; ok {
				out[idx].UserPorts = append(out[idx].UserPorts, up)
			}
		}
		if err := pRows.Err(); err != nil {
			pRows.Close()
			return fmt.Errorf("store: iterate batch user_ports: %w", err)
		}
		pRows.Close()
	}
	return nil
}

type portRange struct {
	start int
	end   int
}

type portUsage struct {
	tcp []portRange
	udp []portRange
}

func inboundPortUsage(protocol string, port int, settingsJSON string) portUsage {
	var u portUsage
	switch protocol {
	case wire.ProtoHysteria2:
		if port > 0 {
			u.udp = append(u.udp, portRange{port, port})
		}
		var hs wire.Hysteria2Settings
		if json.Unmarshal([]byte(settingsJSON), &hs) == nil && hs.PortHopStart > 0 && hs.PortHopEnd >= hs.PortHopStart {
			u.udp = append(u.udp, portRange{hs.PortHopStart, hs.PortHopEnd})
		}
	case wire.ProtoAnyTLS:
		// AnyTLS 仅占用 TCP（UDP 通过 UoT 复用 TCP）。
		if port > 0 {
			u.tcp = append(u.tcp, portRange{port, port})
		}
	case wire.ProtoSnell:
		var ss wire.SnellSettings
		if json.Unmarshal([]byte(settingsJSON), &ss) == nil && ss.PortRangeStart > 0 && ss.PortRangeEnd >= ss.PortRangeStart {
			u.tcp = append(u.tcp, portRange{ss.PortRangeStart, ss.PortRangeEnd})
			u.udp = append(u.udp, portRange{ss.PortRangeStart, ss.PortRangeEnd})
		}
	case wire.ProtoSS2022:
		var ss wire.SS2022Settings
		_ = json.Unmarshal([]byte(settingsJSON), &ss)
		if ss.PortRangeStart > 0 && ss.PortRangeEnd >= ss.PortRangeStart {
			u.tcp = append(u.tcp, portRange{ss.PortRangeStart, ss.PortRangeEnd})
			if ss.UDP {
				u.udp = append(u.udp, portRange{ss.PortRangeStart, ss.PortRangeEnd})
			}
		} else if port > 0 {
			u.tcp = append(u.tcp, portRange{port, port})
			if ss.UDP {
				u.udp = append(u.udp, portRange{port, port})
			}
		}
	case wire.ProtoSocks5:
		if port > 0 {
			u.tcp = append(u.tcp, portRange{port, port})
		}
		var ss struct {
			UDP                  bool `json:"udp"`
			UDPPort              int  `json:"udp_port"`
			UDPFallbackPortStart int  `json:"udp_fallback_port_start"`
			UDPFallbackPortEnd   int  `json:"udp_fallback_port_end"`
		}
		if json.Unmarshal([]byte(settingsJSON), &ss) == nil && ss.UDP {
			primaryUDP := port
			if ss.UDPPort > 0 {
				primaryUDP = ss.UDPPort
			}
			if primaryUDP > 0 {
				u.udp = append(u.udp, portRange{primaryUDP, primaryUDP})
			}
			if ss.UDPFallbackPortStart > 0 && ss.UDPFallbackPortEnd >= ss.UDPFallbackPortStart {
				u.udp = append(u.udp, portRange{ss.UDPFallbackPortStart, ss.UDPFallbackPortEnd})
			}
		}
	default:
		if port > 0 {
			u.tcp = append(u.tcp, portRange{port, port})
			var udpOnly struct {
				UDP bool `json:"udp"`
			}
			if json.Unmarshal([]byte(settingsJSON), &udpOnly) == nil && udpOnly.UDP {
				u.udp = append(u.udp, portRange{port, port})
			}
		}
	}
	return u
}

func checkNodePortConflictTx(ctx context.Context, tx *sql.Tx, candidate Inbound, excludeID int64) error {
	ports, err := nodePortUsageQuery(ctx, tx, candidate.NodeID)
	if err != nil {
		return fmt.Errorf("store: check inbound port: %w", err)
	}
	if ce := ports.ConflictInbound(candidate.Protocol, candidate.Port, candidate.SettingsJSON, excludeID); ce != nil {
		ce.NodeID = candidate.NodeID
		return ce
	}
	return nil
}

func (s *Store) ListEnabledInboundsByNode(ctx context.Context, nodeID int64) ([]Inbound, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+inboundColumns+`
		   FROM inbounds
		  WHERE node_id = ? AND enabled = 1
		  ORDER BY sort ASC, id ASC`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list enabled inbounds for node %d: %w", nodeID, err)
	}
	defer rows.Close()
	var out []Inbound
	for rows.Next() {
		inb, err := scanInbound(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan inbound: %w", err)
		}
		out = append(out, inb)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list enabled inbounds rows: %w", err)
	}
	return out, nil
}

func (s *Store) ListEnabledUsers(ctx context.Context) ([]User, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+userColumns+`
		   FROM users
		  WHERE enabled = 1
		  ORDER BY id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list enabled users: %w", err)
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan user: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list enabled users rows: %w", err)
	}
	return out, nil
}

// ListInboundsWithEmptyName 返回名称为空的入站列表（nodeID > 0 时限定该节点，否则查全库），按 id 升序。
func (s *Store) ListInboundsWithEmptyName(ctx context.Context, nodeID int64) ([]Inbound, error) {
	query := `SELECT ` + inboundColumns + ` FROM inbounds WHERE name = ''`
	var args []any
	if nodeID > 0 {
		query += ` AND node_id = ?`
		args = append(args, nodeID)
	}
	query += ` ORDER BY node_id ASC, id ASC`
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list inbounds with empty name: %w", err)
	}
	defer rows.Close()
	var out []Inbound
	for rows.Next() {
		inb, err := scanInbound(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan empty-name inbound: %w", err)
		}
		out = append(out, inb)
	}
	return out, rows.Err()
}

// SetInboundNameIfEmpty 幂等地为名称为空的入站写入名称；若已有名称则不覆盖并返回 false。
func (s *Store) SetInboundNameIfEmpty(ctx context.Context, id int64, name string) (bool, error) {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE inbounds SET name = ?, updated_at = ? WHERE id = ? AND name = ''`,
		name, Now(), id,
	)
	if err != nil {
		return false, fmt.Errorf("store: set inbound %d name if empty: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: set inbound name rows affected: %w", err)
	}
	return n > 0, nil
}
