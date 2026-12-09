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

type Inbound struct {
	ID           int64
	NodeID       int64
	NodeName     string
	Tag          string
	Name         string
	Protocol     string
	Listen       string
	Port         int
	SettingsJSON string
	AccessLog    bool
	AllUsers     bool
	Enabled      bool
	Sort         int
	CreatedAt    int64
	UpdatedAt    int64
	CertID       int64
	UserIDs      []int64
	UserPorts    []UserPort
}

type User struct {
	ID           int64
	Name         string
	Enabled      bool
	SubToken     string
	SubEntries   string // direct | relay | both
	UUID         string
	SSKey        string
	AnyTLSPass   string
	SocksUser    string
	SocksPass      string
	SnellPSK       string
	ShadowTLSPass  string
	Note           string
	MaxOnlineIPs   *int   // nil=继承套餐, 0=不限, >0=用户覆盖上限（V9B）
	OnlineIPAction string // ""=继承套餐 | alert | reject（V9B）
	PasswordHash   string
	LoginEnabled   bool
	TOTPSecretEnc  string
	TOTPEnabled    bool
	LastActiveAt   int64
	CreatedAt      int64
	UpdatedAt      int64
}

const inboundColumns = `id, node_id, tag, name, protocol, listen, port, settings_json, access_log, all_users, enabled, sort, created_at, updated_at`

const inboundWithNodeColumns = `i.id, i.node_id, n.name, i.tag, i.name, i.protocol, i.listen, i.port, i.settings_json, i.access_log, i.all_users, i.enabled, i.sort, i.created_at, i.updated_at`

func scanInbound(scan func(dest ...any) error) (Inbound, error) {
	var inb Inbound
	var accessLog, allUsers, enabled int
	if err := scan(
		&inb.ID, &inb.NodeID, &inb.Tag, &inb.Name, &inb.Protocol, &inb.Listen, &inb.Port,
		&inb.SettingsJSON, &accessLog, &allUsers, &enabled, &inb.Sort, &inb.CreatedAt, &inb.UpdatedAt,
	); err != nil {
		return Inbound{}, err
	}
	inb.AccessLog = accessLog != 0
	inb.AllUsers = allUsers != 0
	inb.Enabled = enabled != 0
	inb.CertID = ExtractCertIDFromSettings(inb.Protocol, inb.SettingsJSON)
	return inb, nil
}

func scanInboundWithNode(scan func(dest ...any) error) (Inbound, error) {
	var inb Inbound
	var accessLog, allUsers, enabled int
	if err := scan(
		&inb.ID, &inb.NodeID, &inb.NodeName, &inb.Tag, &inb.Name, &inb.Protocol, &inb.Listen, &inb.Port,
		&inb.SettingsJSON, &accessLog, &allUsers, &enabled, &inb.Sort, &inb.CreatedAt, &inb.UpdatedAt,
	); err != nil {
		return Inbound{}, err
	}
	inb.AccessLog = accessLog != 0
	inb.AllUsers = allUsers != 0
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
	uids, err := s.listInboundUserIDs(ctx, id)
	if err != nil {
		return Inbound{}, err
	}
	inb.UserIDs = uids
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
	for i := range out {
		uids, err := s.listInboundUserIDs(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].UserIDs = uids
		ups, err := s.ListUserPortsByInbound(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].UserPorts = ups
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
	for i := range out {
		uids, err := s.listInboundUserIDs(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].UserIDs = uids
		ups, err := s.ListUserPortsByInbound(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].UserPorts = ups
	}
	return out, nil
}

func (s *Store) listInboundUserIDs(ctx context.Context, inboundID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT user_id FROM inbound_users WHERE inbound_id = ? ORDER BY user_id ASC`,
		inboundID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list inbound %d user_ids: %w", inboundID, err)
	}
	defer rows.Close()
	out := make([]int64, 0)
	for rows.Next() {
		var uid int64
		if err := rows.Scan(&uid); err != nil {
			return nil, fmt.Errorf("store: scan inbound user_id: %w", err)
		}
		out = append(out, uid)
	}
	return out, rows.Err()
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

func rangesOverlap(a, b []portRange) bool {
	for _, ra := range a {
		for _, rb := range b {
			if ra.start <= rb.end && rb.start <= ra.end {
				return true
			}
		}
	}
	return false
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

func (s *Store) CreateInbound(ctx context.Context, inb Inbound, userIDs []int64) (Inbound, error) {
	return s.CreateInboundWithSplit(ctx, inb, userIDs, nil)
}

// CreateInboundWithSplit 在同一事务中创建入站、写入 #12 XHTTP 分离绑定（若有），
// 并在下行 REALITY 入站缺少回落规则时自动补上且递增节点 revision。
func (s *Store) CreateInboundWithSplit(ctx context.Context, inb Inbound, userIDs []int64, split *XHTTPSplit) (Inbound, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Inbound{}, fmt.Errorf("store: begin create inbound: %w", err)
	}
	defer tx.Rollback()

	if err := checkNodePortConflictTx(ctx, tx, inb, 0); err != nil {
		return Inbound{}, err
	}

	now := Now()
	certID := ExtractCertIDFromSettings(inb.Protocol, inb.SettingsJSON)
	res, err := tx.ExecContext(ctx,
		`INSERT INTO inbounds (node_id, tag, name, protocol, listen, port, settings_json, cert_id, access_log, all_users, enabled, sort, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inb.NodeID, inb.Tag, inb.Name, inb.Protocol, inb.Listen, inb.Port, inb.SettingsJSON, nullableID(certID),
		boolToInt(inb.AccessLog), boolToInt(inb.AllUsers), boolToInt(inb.Enabled), inb.Sort, now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Inbound{}, fmt.Errorf("store: create inbound %q: %w", inb.Tag, ErrConflict)
		}
		return Inbound{}, fmt.Errorf("store: create inbound %q: %w", inb.Tag, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Inbound{}, fmt.Errorf("store: create inbound last insert id: %w", err)
	}

	if !inb.AllUsers {
		if err := replaceInboundUsersTx(ctx, tx, id, userIDs); err != nil {
			return Inbound{}, err
		}
	}

	if err := syncInboundUserPortsTx(ctx, tx, id); err != nil {
		return Inbound{}, err
	}

	if split != nil {
		xhttpPath, ok := isPlaintextXHTTPInbound(inb.Protocol, inb.SettingsJSON)
		if !ok {
			return Inbound{}, fmt.Errorf("%w: xhttp_split is only allowed on vless + xhttp + security=none", ErrSplitInvalid)
		}
		if _, err := validateSplitTargetTx(ctx, tx, inb.NodeID, id, split.DownloadInboundID); err != nil {
			return Inbound{}, err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO inbound_xhttp_splits (inbound_id, download_inbound_id, cdn_host, cdn_port, download_host, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			id, split.DownloadInboundID, split.CDNHost, split.CDNPort, split.DownloadHost, now, now,
		); err != nil {
			return Inbound{}, fmt.Errorf("store: insert xhttp split: %w", err)
		}
		rule := expectedSplitFallback(inb.Listen, inb.Port, xhttpPath)
		if err := ensureFallbackRuleTx(ctx, tx, split.DownloadInboundID, rule, now); err != nil {
			return Inbound{}, err
		}
	}

	if newInb, err := loadInboundForHistoryTx(ctx, tx, id); err == nil {
		if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "inbound",
			ObjectID:   strconv.FormatInt(id, 10),
			ObjectName: inboundHistoryName(newInb),
			Action:     HistoryActionCreate,
			After:      makeInboundSnapshot(newInb),
		}); herr != nil {
			return Inbound{}, herr
		}
	}

	if err := tx.Commit(); err != nil {
		return Inbound{}, fmt.Errorf("store: commit create inbound: %w", err)
	}
	return s.GetInbound(ctx, id)
}

func (s *Store) UpdateInbound(ctx context.Context, inb Inbound, userIDs []int64) (Inbound, error) {
	updated, _, err := s.UpdateInboundWithRelays(ctx, inb, userIDs)
	return updated, err
}

// UpdateInboundWithRelays 在同一事务中更新入站、同步其所有中转入口，并返回受影响的中转节点 ID 列表。
func (s *Store) UpdateInboundWithRelays(ctx context.Context, inb Inbound, userIDs []int64) (Inbound, []int64, error) {
	return s.UpdateInboundWithRelaysAndSplit(ctx, inb, userIDs, nil)
}

// UpdateInboundWithRelaysAndSplit 在同一事务中更新入站、中转入口与 #12 XHTTP 上下行分离绑定，
// 显式检查被引用的 REALITY 入站停用/变更冲突，并自动维护下行 REALITY 入站的回落规则与 revision。
func (s *Store) UpdateInboundWithRelaysAndSplit(ctx context.Context, inb Inbound, userIDs []int64, splitOpt *XHTTPSplitUpdate) (Inbound, []int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Inbound{}, nil, fmt.Errorf("store: begin update inbound: %w", err)
	}
	defer tx.Rollback()

	oldInb, err := getInboundTx(ctx, tx, inb.ID)
	if err != nil {
		return Inbound{}, nil, err
	}
	oldInbFull, _ := loadInboundForHistoryTx(ctx, tx, inb.ID)

	// 若该入站被其他 #12 XHTTP 入站引用为下行 REALITY，禁止停用或修改为非 REALITY 目标。
	if !inb.Enabled || !isValidSplitDownloadTarget(inb.Protocol, inb.SettingsJSON) {
		if err := checkInboundNotReferencedBySplitTx(ctx, tx, inb.ID); err != nil {
			return Inbound{}, nil, err
		}
	}

	if err := checkNodePortConflictTx(ctx, tx, inb, inb.ID); err != nil {
		return Inbound{}, nil, err
	}

	now := Now()
	certID := ExtractCertIDFromSettings(inb.Protocol, inb.SettingsJSON)
	res, err := tx.ExecContext(ctx,
		`UPDATE inbounds
		    SET tag = ?, name = ?, protocol = ?, listen = ?, port = ?, settings_json = ?, cert_id = ?,
		        access_log = ?, all_users = ?, enabled = ?, sort = ?, updated_at = ?
		  WHERE id = ?`,
		inb.Tag, inb.Name, inb.Protocol, inb.Listen, inb.Port, inb.SettingsJSON, nullableID(certID),
		boolToInt(inb.AccessLog), boolToInt(inb.AllUsers), boolToInt(inb.Enabled), inb.Sort, now, inb.ID,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Inbound{}, nil, fmt.Errorf("store: update inbound %d: %w", inb.ID, ErrConflict)
		}
		return Inbound{}, nil, fmt.Errorf("store: update inbound %d: %w", inb.ID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Inbound{}, nil, fmt.Errorf("store: update inbound rows affected: %w", err)
	}
	if n == 0 {
		return Inbound{}, nil, ErrNotFound
	}

	if inb.AllUsers {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_users WHERE inbound_id = ?`, inb.ID); err != nil {
			return Inbound{}, nil, fmt.Errorf("store: clear inbound_users: %w", err)
		}
	} else {
		if err := replaceInboundUsersTx(ctx, tx, inb.ID, userIDs); err != nil {
			return Inbound{}, nil, err
		}
	}

	if err := syncInboundUserPortsTx(ctx, tx, inb.ID); err != nil {
		return Inbound{}, nil, err
	}

	landingNode, err := getNodeTx(ctx, tx, inb.NodeID)
	if err != nil {
		return Inbound{}, nil, err
	}
	affectedRelayNodes, err := syncRelaysForInboundTx(ctx, tx, inb, landingNode, now)
	if err != nil {
		return Inbound{}, nil, err
	}

	oldSplit, hadSplit, err := getXHTTPSplitTx(ctx, tx, inb.ID)
	if err != nil {
		return Inbound{}, nil, err
	}
	oldPath, _ := isPlaintextXHTTPInbound(oldInb.Protocol, oldInb.SettingsJSON)
	oldRule := expectedSplitFallback(oldInb.Listen, oldInb.Port, oldPath)

	if splitOpt != nil && splitOpt.Set {
		if splitOpt.Split == nil {
			// 显式解绑
			if hadSplit {
				if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_xhttp_splits WHERE inbound_id = ?`, inb.ID); err != nil {
					return Inbound{}, nil, fmt.Errorf("store: delete xhttp split: %w", err)
				}
				if err := removeFallbackRuleTx(ctx, tx, oldSplit.DownloadInboundID, oldRule, now); err != nil {
					return Inbound{}, nil, err
				}
			}
		} else {
			// 绑定或更新绑定
			newPath, ok := isPlaintextXHTTPInbound(inb.Protocol, inb.SettingsJSON)
			if !ok {
				return Inbound{}, nil, fmt.Errorf("%w: xhttp_split is only allowed on vless + xhttp + security=none", ErrSplitInvalid)
			}
			if _, err := validateSplitTargetTx(ctx, tx, inb.NodeID, inb.ID, splitOpt.Split.DownloadInboundID); err != nil {
				return Inbound{}, nil, err
			}
			newRule := expectedSplitFallback(inb.Listen, inb.Port, newPath)
			if hadSplit && (oldSplit.DownloadInboundID != splitOpt.Split.DownloadInboundID || oldRule != newRule) {
				if err := removeFallbackRuleTx(ctx, tx, oldSplit.DownloadInboundID, oldRule, now); err != nil {
					return Inbound{}, nil, err
				}
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO inbound_xhttp_splits (inbound_id, download_inbound_id, cdn_host, cdn_port, download_host, created_at, updated_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?)
				 ON CONFLICT(inbound_id) DO UPDATE SET
				   download_inbound_id = excluded.download_inbound_id,
				   cdn_host = excluded.cdn_host,
				   cdn_port = excluded.cdn_port,
				   download_host = excluded.download_host,
				   updated_at = excluded.updated_at`,
				inb.ID, splitOpt.Split.DownloadInboundID, splitOpt.Split.CDNHost, splitOpt.Split.CDNPort, splitOpt.Split.DownloadHost, now, now,
			); err != nil {
				return Inbound{}, nil, fmt.Errorf("store: upsert xhttp split: %w", err)
			}
			if err := ensureFallbackRuleTx(ctx, tx, splitOpt.Split.DownloadInboundID, newRule, now); err != nil {
				return Inbound{}, nil, err
			}
		}
	} else if hadSplit {
		newPath, ok := isPlaintextXHTTPInbound(inb.Protocol, inb.SettingsJSON)
		if !ok {
			return Inbound{}, nil, fmt.Errorf("%w: unbind xhttp_split before changing protocol/transport/security", ErrSplitInvalid)
		}
		newRule := expectedSplitFallback(inb.Listen, inb.Port, newPath)
		if oldRule != newRule {
			if err := removeFallbackRuleTx(ctx, tx, oldSplit.DownloadInboundID, oldRule, now); err != nil {
				return Inbound{}, nil, err
			}
			if err := ensureFallbackRuleTx(ctx, tx, oldSplit.DownloadInboundID, newRule, now); err != nil {
				return Inbound{}, nil, err
			}
		}
	}

	if newInbFull, err := loadInboundForHistoryTx(ctx, tx, inb.ID); err == nil {
		if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "inbound",
			ObjectID:   strconv.FormatInt(inb.ID, 10),
			ObjectName: inboundHistoryName(newInbFull),
			Action:     HistoryActionUpdate,
			Before:     makeInboundSnapshot(oldInbFull),
			After:      makeInboundSnapshot(newInbFull),
		}); herr != nil {
			return Inbound{}, nil, herr
		}
	}

	if err := tx.Commit(); err != nil {
		return Inbound{}, nil, fmt.Errorf("store: commit update inbound: %w", err)
	}
	updated, err := s.GetInbound(ctx, inb.ID)
	if err != nil {
		return Inbound{}, nil, err
	}
	return updated, affectedRelayNodes, nil
}

func replaceInboundUsersTx(ctx context.Context, tx *sql.Tx, inboundID int64, userIDs []int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_users WHERE inbound_id = ?`, inboundID); err != nil {
		return fmt.Errorf("store: delete inbound_users: %w", err)
	}
	seen := make(map[int64]bool, len(userIDs))
	for _, uid := range userIDs {
		if uid <= 0 || seen[uid] {
			continue
		}
		seen[uid] = true
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO inbound_users (inbound_id, user_id) VALUES (?, ?)`,
			inboundID, uid,
		); err != nil {
			return fmt.Errorf("store: insert inbound_user (%d,%d): %w", inboundID, uid, err)
		}
	}
	return nil
}

func (s *Store) DeleteInbound(ctx context.Context, id int64) error {
	_, _, err := s.DeleteInboundWithRelays(ctx, id)
	return err
}

// DeleteInboundWithRelays 在同一事务中删除入站（级联删除中转入口）并递增受影响中转节点的 revision。
func (s *Store) DeleteInboundWithRelays(ctx context.Context, id int64) ([]Forward, []int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("store: begin delete inbound %d: %w", id, err)
	}
	defer tx.Rollback()

	oldInb, err := getInboundTx(ctx, tx, id)
	if err != nil {
		return nil, nil, err
	}
	oldInbFull, _ := loadInboundForHistoryTx(ctx, tx, id)

	// 显式检查该入站是否被 #12 XHTTP 上下行分离引用（不依赖 SQLite ON DELETE RESTRICT）。
	if err := checkInboundNotReferencedBySplitTx(ctx, tx, id); err != nil {
		return nil, nil, err
	}

	oldSplit, hadSplit, err := getXHTTPSplitTx(ctx, tx, id)
	if err != nil {
		return nil, nil, err
	}

	// 收集指向该入站的全部中转入口（含多层转发整条下游链），便于删除后递增所有受影响中转节点的 revision 并返回给调用方。
	rows, err := tx.QueryContext(ctx,
		`WITH RECURSIVE chain(id) AS (
		    SELECT id FROM forwards WHERE kind = 'relay' AND relay_inbound_id = ?
		    UNION ALL
		    SELECT f.id FROM forwards f JOIN chain c ON f.relay_forward_id = c.id
		 )
		 `+forwardSelectJoined+` WHERE f.id IN (SELECT id FROM chain) ORDER BY f.id ASC`,
		id,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("store: query relays before delete inbound %d: %w", id, err)
	}
	var deletedRelays []Forward
	affectedSet := make(map[int64]bool)
	for rows.Next() {
		f, err := scanForwardJoined(rows.Scan)
		if err != nil {
			rows.Close()
			return nil, nil, err
		}
		deletedRelays = append(deletedRelays, f)
		affectedSet[f.NodeID] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM inbounds WHERE id = ?`, id)
	if err != nil {
		return nil, nil, fmt.Errorf("store: delete inbound %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, nil, fmt.Errorf("store: delete inbound rows affected: %w", err)
	}
	if n == 0 {
		return nil, nil, ErrNotFound
	}

	now := Now()
	if hadSplit {
		oldPath, _ := isPlaintextXHTTPInbound(oldInb.Protocol, oldInb.SettingsJSON)
		oldRule := expectedSplitFallback(oldInb.Listen, oldInb.Port, oldPath)
		if err := removeFallbackRuleTx(ctx, tx, oldSplit.DownloadInboundID, oldRule, now); err != nil {
			return nil, nil, err
		}
	}

	affectedNodes := sortedKeys(affectedSet)
	for _, nid := range affectedNodes {
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, nid); err != nil {
			return nil, nil, fmt.Errorf("store: bump relay node %d revision after delete inbound: %w", nid, err)
		}
	}

	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "inbound",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: inboundHistoryName(oldInbFull),
		Action:     HistoryActionDelete,
		Before:     makeInboundSnapshot(oldInbFull),
	}); herr != nil {
		return nil, nil, herr
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("store: commit delete inbound %d: %w", id, err)
	}
	return deletedRelays, affectedNodes, nil
}

func inboundHistoryName(inb Inbound) string {
	if inb.Name != "" {
		return inb.Name
	}
	return inb.Tag
}

func loadInboundForHistoryTx(ctx context.Context, tx *sql.Tx, id int64) (Inbound, error) {
	inb, err := getInboundTx(ctx, tx, id)
	if err != nil {
		return Inbound{}, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT user_id FROM inbound_users WHERE inbound_id = ? ORDER BY user_id ASC`, id)
	if err != nil {
		return inb, err
	}
	defer rows.Close()
	uids := make([]int64, 0)
	for rows.Next() {
		var uid int64
		if err := rows.Scan(&uid); err != nil {
			return inb, err
		}
		uids = append(uids, uid)
	}
	inb.UserIDs = uids
	return inb, rows.Err()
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

func (s *Store) ListInboundUserIDsByNode(ctx context.Context, nodeID int64) (map[int64]map[int64]bool, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT iu.inbound_id, iu.user_id
		   FROM inbound_users iu
		   JOIN inbounds i ON i.id = iu.inbound_id
		  WHERE i.node_id = ? AND i.enabled = 1`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list inbound users for node %d: %w", nodeID, err)
	}
	defer rows.Close()
	out := make(map[int64]map[int64]bool)
	for rows.Next() {
		var inbID, userID int64
		if err := rows.Scan(&inbID, &userID); err != nil {
			return nil, fmt.Errorf("store: scan inbound_user: %w", err)
		}
		if out[inbID] == nil {
			out[inbID] = make(map[int64]bool)
		}
		out[inbID][userID] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list inbound users rows: %w", err)
	}
	return out, nil
}

// ListSnellPortsByNode 保留为兼容别名，实际查询通用 user_ports 表。
func (s *Store) ListSnellPortsByNode(ctx context.Context, nodeID int64) (map[int64]map[int64]int, error) {
	return s.ListUserPortsByNode(ctx, nodeID)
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
