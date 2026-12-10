package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

type Node struct {
	ID             int64
	Name           string
	Address        string
	RelayAddress   string
	CountryCode    string
	TokenHash      string `json:"-"`
	TokenEnc       string `json:"-"`
	ReportedIPv4   string
	ReportedIPv6   string
	ReportedIPAt   int64
	Enabled        bool
	Revision       int64
	AppliedRev     int64
	AgentVersion   string
	SysInfoJSON    string
	LastSeenAt     int64
	LastTrafficSeq   int64
	Sort             int
	RouteSetID       *int64
	CapabilitiesJSON string
	QuotaBytes       int64
	QuotaResetDay    int
	QuotaMode        string
	QuotaCalibBytes  int64
	QuotaAction      string
	QuotaExceeded    bool
	QuotaWarned80    bool
	QuotaWarned100   bool
	QuotaPeriodStart int64
	RenewPrice       string
	RenewAt          int64
	LastNetRx        int64
	LastNetTx        int64
	LastNetAt        int64
	CreatedAt        int64
	UpdatedAt        int64
}

const nodeColumns = `id, name, address, relay_address, country_code, token_hash, token_enc, reported_ipv4, reported_ipv6, reported_ip_at, enabled, revision, applied_rev,
	agent_version, sysinfo_json, last_seen_at, last_traffic_seq, sort, route_set_id, capabilities_json,
	quota_bytes, quota_reset_day, quota_mode, quota_calib_bytes, quota_action, quota_exceeded,
	quota_warned_80, quota_warned_100, quota_period_start, renew_price, renew_at,
	last_net_rx, last_net_tx, last_net_at, created_at, updated_at`

func scanNode(scan func(dest ...any) error) (Node, error) {
	var n Node
	var enabled, qExceeded, qWarn80, qWarn100 int
	var routeSetID sql.NullInt64
	err := scan(
		&n.ID, &n.Name, &n.Address, &n.RelayAddress, &n.CountryCode, &n.TokenHash, &n.TokenEnc, &n.ReportedIPv4, &n.ReportedIPv6, &n.ReportedIPAt, &enabled, &n.Revision, &n.AppliedRev,
		&n.AgentVersion, &n.SysInfoJSON, &n.LastSeenAt, &n.LastTrafficSeq, &n.Sort, &routeSetID, &n.CapabilitiesJSON,
		&n.QuotaBytes, &n.QuotaResetDay, &n.QuotaMode, &n.QuotaCalibBytes, &n.QuotaAction, &qExceeded,
		&qWarn80, &qWarn100, &n.QuotaPeriodStart, &n.RenewPrice, &n.RenewAt,
		&n.LastNetRx, &n.LastNetTx, &n.LastNetAt, &n.CreatedAt, &n.UpdatedAt,
	)
	if err != nil {
		return Node{}, err
	}
	n.Enabled = enabled != 0
	n.QuotaExceeded = qExceeded != 0
	n.QuotaWarned80 = qWarn80 != 0
	n.QuotaWarned100 = qWarn100 != 0
	if n.QuotaResetDay < 1 || n.QuotaResetDay > 31 {
		n.QuotaResetDay = 1
	}
	if n.QuotaMode == "" {
		n.QuotaMode = QuotaModeBoth
	}
	if n.QuotaAction == "" {
		n.QuotaAction = QuotaActionNone
	}
	if routeSetID.Valid {
		v := routeSetID.Int64
		n.RouteSetID = &v
	}
	if n.CapabilitiesJSON == "" {
		n.CapabilitiesJSON = "[]"
	}
	return n, nil
}

func (s *Store) CreateNode(ctx context.Context, name, address, tokenHash string) (Node, error) {
	return s.CreateNodeWithTokenEnc(ctx, name, address, tokenHash, "")
}

func (s *Store) CreateNodeWithTokenEnc(ctx context.Context, name, address, tokenHash, tokenEnc string) (Node, error) {
	return s.CreateNodeWithRegion(ctx, name, address, "", tokenHash, tokenEnc)
}

func (s *Store) CreateNodeWithRegion(ctx context.Context, name, address, countryCode, tokenHash, tokenEnc string) (Node, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Node{}, fmt.Errorf("store: begin create node %q: %w", name, err)
	}
	defer tx.Rollback()

	now := Now()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO nodes (name, address, country_code, token_hash, token_enc, enabled, revision, applied_rev, agent_version, sysinfo_json, last_seen_at, last_traffic_seq, sort, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, 1, 0, 0, '', '{}', 0, 0, 0, ?, ?)`,
		name, address, countryCode, tokenHash, tokenEnc, now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Node{}, fmt.Errorf("store: create node %q: %w", name, ErrConflict)
		}
		return Node{}, fmt.Errorf("store: create node %q: %w", name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Node{}, fmt.Errorf("store: create node last insert id: %w", err)
	}
	created, err := getNodeTx(ctx, tx, id)
	if err != nil {
		return Node{}, err
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: created.Name,
		Action:     HistoryActionCreate,
		After:      makeNodeSnapshot(created),
	}); herr != nil {
		return Node{}, herr
	}
	if err := tx.Commit(); err != nil {
		return Node{}, fmt.Errorf("store: commit create node %q: %w", name, err)
	}
	return created, nil
}

func (s *Store) GetNode(ctx context.Context, id int64) (Node, error) {
	n, err := scanNode(s.DB.QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	if err != nil {
		return Node{}, fmt.Errorf("store: get node %d: %w", id, err)
	}
	return n, nil
}

func (s *Store) GetNodeByTokenHash(ctx context.Context, tokenHash string) (Node, error) {
	n, err := scanNode(s.DB.QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE token_hash = ?`, tokenHash).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	if err != nil {
		return Node{}, fmt.Errorf("store: get node by token: %w", err)
	}
	return n, nil
}

func (s *Store) ListNodes(ctx context.Context) ([]Node, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+nodeColumns+` FROM nodes ORDER BY sort ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list nodes: %w", err)
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		n, err := scanNode(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan node: %w", err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list nodes rows: %w", err)
	}
	return out, nil
}

func (s *Store) UpdateNode(ctx context.Context, id int64, name, address string, enabled bool, sort int) (Node, error) {
	existing, err := s.GetNode(ctx, id)
	if err != nil {
		return Node{}, err
	}
	n, _, err := s.UpdateNodeWithRelay(ctx, id, name, address, existing.RelayAddress, enabled, sort)
	return n, err
}

// InboundNameUpdate 描述节点变更后需同步更新的自动格式入站名称。
type InboundNameUpdate struct {
	InboundID int64
	NewName   string
}

// NodeInboundRenameFunc 在节点更新事务内，根据旧/新节点与当前入站列表计算需重命名的自动格式入站。
type NodeInboundRenameFunc func(oldNode, newNode Node, inbounds []Inbound) []InboundNameUpdate

func applyNodeInboundRenamesTx(ctx context.Context, tx *sql.Tx, oldNode, updatedNode Node, now int64, renameFn NodeInboundRenameFunc) (int, error) {
	if renameFn == nil {
		return 0, nil
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT `+inboundColumns+` FROM inbounds WHERE node_id = ? ORDER BY sort ASC, id ASC`,
		updatedNode.ID,
	)
	if err != nil {
		return 0, fmt.Errorf("store: list node %d inbounds for rename: %w", updatedNode.ID, err)
	}
	var inbs []Inbound
	for rows.Next() {
		ib, serr := scanInbound(rows.Scan)
		if serr != nil {
			rows.Close()
			return 0, fmt.Errorf("store: scan inbound for rename: %w", serr)
		}
		inbs = append(inbs, ib)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("store: list node %d inbounds rows: %w", updatedNode.ID, err)
	}
	rows.Close()

	updates := renameFn(oldNode, updatedNode, inbs)
	if len(updates) == 0 {
		return 0, nil
	}
	changed := 0
	for _, u := range updates {
		oldFull, err := loadInboundForHistoryTx(ctx, tx, u.InboundID)
		if err != nil {
			return 0, err
		}
		if oldFull.Name == u.NewName {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE inbounds SET name = ?, updated_at = ? WHERE id = ?`,
			u.NewName, now, u.InboundID,
		); err != nil {
			return 0, fmt.Errorf("store: update inbound %d name: %w", u.InboundID, err)
		}
		newFull, err := loadInboundForHistoryTx(ctx, tx, u.InboundID)
		if err != nil {
			return 0, err
		}
		if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "inbound",
			ObjectID:   strconv.FormatInt(u.InboundID, 10),
			ObjectName: inboundHistoryName(newFull),
			Action:     HistoryActionUpdate,
			Before:     makeInboundSnapshot(oldFull),
			After:      makeInboundSnapshot(newFull),
		}); herr != nil {
			return 0, herr
		}
		changed++
	}
	return changed, nil
}

// UpdateNodeWithRelay 在同一事务内更新节点信息（含 relay_address），并自动同步所有指向该节点入站的中转入口及递增中转节点 revision。
func (s *Store) UpdateNodeWithRelay(ctx context.Context, id int64, name, address, relayAddress string, enabled bool, sort int) (Node, []int64, error) {
	n, relays, _, err := s.updateNodeWithRelayTx(ctx, id, name, address, relayAddress, true, "", enabled, sort, nil)
	return n, relays, err
}

// UpdateNodeWithRelayAndRegion 在同一事务内更新节点信息（含 relay_address、country_code）、同步中转入口、按需更新自动格式入站名称并记录配置历史。
func (s *Store) UpdateNodeWithRelayAndRegion(ctx context.Context, id int64, name, address, relayAddress, countryCode string, enabled bool, sort int, renameFn NodeInboundRenameFunc) (Node, []int64, int, error) {
	return s.updateNodeWithRelayTx(ctx, id, name, address, relayAddress, false, countryCode, enabled, sort, renameFn)
}

func (s *Store) updateNodeWithRelayTx(ctx context.Context, id int64, name, address, relayAddress string, keepCountryCode bool, countryCode string, enabled bool, sort int, renameFn NodeInboundRenameFunc) (Node, []int64, int, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Node{}, nil, 0, fmt.Errorf("store: begin update node %d: %w", id, err)
	}
	defer tx.Rollback()

	oldNode, err := getNodeTx(ctx, tx, id)
	if err != nil {
		return Node{}, nil, 0, err
	}
	if keepCountryCode {
		countryCode = oldNode.CountryCode
	}
	beforeSnap := makeNodeSnapshot(oldNode)
	candidateSnap := beforeSnap
	candidateSnap.Name = name
	candidateSnap.Address = address
	candidateSnap.RelayAddress = relayAddress
	candidateSnap.CountryCode = countryCode
	candidateSnap.Enabled = enabled
	candidateSnap.Sort = sort
	if nodeSnapshotsEqual(beforeSnap, candidateSnap) {
		return oldNode, nil, 0, nil
	}

	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE nodes SET name = ?, address = ?, relay_address = ?, country_code = ?, enabled = ?, sort = ?, updated_at = ? WHERE id = ?`,
		name, address, relayAddress, countryCode, boolToInt(enabled), sort, now, id,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Node{}, nil, 0, fmt.Errorf("store: update node %d: %w", id, ErrConflict)
		}
		return Node{}, nil, 0, fmt.Errorf("store: update node %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Node{}, nil, 0, fmt.Errorf("store: update node rows affected: %w", err)
	}
	if n == 0 {
		return Node{}, nil, 0, ErrNotFound
	}

	updatedNode, err := getNodeTx(ctx, tx, id)
	if err != nil {
		return Node{}, nil, 0, err
	}
	affectedRelayNodes, err := syncRelaysForLandingNodeTx(ctx, tx, updatedNode, now)
	if err != nil {
		return Node{}, nil, 0, err
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: updatedNode.Name,
		Action:     HistoryActionUpdate,
		Before:     makeNodeSnapshot(oldNode),
		After:      makeNodeSnapshot(updatedNode),
	}); herr != nil {
		return Node{}, nil, 0, herr
	}
	renamedCount, err := applyNodeInboundRenamesTx(ctx, tx, oldNode, updatedNode, now, renameFn)
	if err != nil {
		return Node{}, nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return Node{}, nil, 0, fmt.Errorf("store: commit update node %d: %w", id, err)
	}
	return updatedNode, affectedRelayNodes, renamedCount, nil
}

// UpdateNodeConfigTx 在同一事务内原子更新节点的基础属性、分流方案与额度配置，并写入一条 config_history。
func (s *Store) UpdateNodeConfigTx(ctx context.Context, id int64, name, address, relayAddress string, enabled bool, sort int, routeSetID *int64, quota NodeQuotaConfig) (Node, []int64, error) {
	n, relays, _, err := s.updateNodeConfigTx(ctx, id, name, address, relayAddress, true, "", enabled, sort, routeSetID, quota, nil)
	return n, relays, err
}

// UpdateNodeConfigTxWithRegion 在同一事务内原子更新节点配置（含 country_code）并按需同步自动格式入站名称及配置历史。
func (s *Store) UpdateNodeConfigTxWithRegion(ctx context.Context, id int64, name, address, relayAddress, countryCode string, enabled bool, sort int, routeSetID *int64, quota NodeQuotaConfig, renameFn NodeInboundRenameFunc) (Node, []int64, int, error) {
	return s.updateNodeConfigTx(ctx, id, name, address, relayAddress, false, countryCode, enabled, sort, routeSetID, quota, renameFn)
}

func (s *Store) updateNodeConfigTx(ctx context.Context, id int64, name, address, relayAddress string, keepCountryCode bool, countryCode string, enabled bool, sort int, routeSetID *int64, quota NodeQuotaConfig, renameFn NodeInboundRenameFunc) (Node, []int64, int, error) {
	if quota.QuotaResetDay < 1 || quota.QuotaResetDay > 31 {
		quota.QuotaResetDay = 1
	}
	if !ValidQuotaMode(quota.QuotaMode) {
		quota.QuotaMode = QuotaModeBoth
	}
	if !ValidQuotaAction(quota.QuotaAction) {
		quota.QuotaAction = QuotaActionNone
	}
	if quota.QuotaBytes < 0 {
		quota.QuotaBytes = 0
	}
	if quota.RenewAt < 0 {
		quota.RenewAt = 0
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Node{}, nil, 0, fmt.Errorf("store: begin update node config %d: %w", id, err)
	}
	defer tx.Rollback()

	oldNode, err := getNodeTx(ctx, tx, id)
	if err != nil {
		return Node{}, nil, 0, err
	}
	if keepCountryCode {
		countryCode = oldNode.CountryCode
	}
	beforeSnap := makeNodeSnapshot(oldNode)
	candidateSnap := beforeSnap
	candidateSnap.Name = name
	candidateSnap.Address = address
	candidateSnap.RelayAddress = relayAddress
	candidateSnap.CountryCode = countryCode
	candidateSnap.Enabled = enabled
	candidateSnap.Sort = sort
	candidateSnap.RouteSetID = routeSetID
	candidateSnap.QuotaBytes = quota.QuotaBytes
	candidateSnap.QuotaResetDay = quota.QuotaResetDay
	candidateSnap.QuotaMode = quota.QuotaMode
	candidateSnap.QuotaCalibBytes = quota.QuotaCalibBytes
	candidateSnap.QuotaAction = quota.QuotaAction
	candidateSnap.RenewPrice = quota.RenewPrice
	candidateSnap.RenewAt = quota.RenewAt
	if nodeSnapshotsEqual(beforeSnap, candidateSnap) {
		return oldNode, nil, 0, nil
	}

	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE nodes
		    SET name = ?, address = ?, relay_address = ?, country_code = ?, enabled = ?, sort = ?, route_set_id = ?,
		        quota_bytes = ?, quota_reset_day = ?, quota_mode = ?, quota_calib_bytes = ?,
		        quota_action = ?, renew_price = ?, renew_at = ?, updated_at = ?
		  WHERE id = ?`,
		name, address, relayAddress, countryCode, boolToInt(enabled), sort, nullInt64Ptr(routeSetID),
		quota.QuotaBytes, quota.QuotaResetDay, quota.QuotaMode, quota.QuotaCalibBytes,
		quota.QuotaAction, quota.RenewPrice, quota.RenewAt, now, id,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Node{}, nil, 0, fmt.Errorf("store: update node config %d: %w", id, ErrConflict)
		}
		return Node{}, nil, 0, fmt.Errorf("store: update node config %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Node{}, nil, 0, fmt.Errorf("store: update node config rows: %w", err)
	}
	if n == 0 {
		return Node{}, nil, 0, ErrNotFound
	}

	updatedNode, err := getNodeTx(ctx, tx, id)
	if err != nil {
		return Node{}, nil, 0, err
	}
	affectedRelayNodes, err := syncRelaysForLandingNodeTx(ctx, tx, updatedNode, now)
	if err != nil {
		return Node{}, nil, 0, err
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: updatedNode.Name,
		Action:     HistoryActionUpdate,
		Before:     makeNodeSnapshot(oldNode),
		After:      makeNodeSnapshot(updatedNode),
	}); herr != nil {
		return Node{}, nil, 0, herr
	}
	renamedCount, err := applyNodeInboundRenamesTx(ctx, tx, oldNode, updatedNode, now, renameFn)
	if err != nil {
		return Node{}, nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return Node{}, nil, 0, fmt.Errorf("store: commit update node config %d: %w", id, err)
	}
	return updatedNode, affectedRelayNodes, renamedCount, nil
}

func (s *Store) UpdateNodeTokenHash(ctx context.Context, id int64, tokenHash string) error {
	now := Now()
	res, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET token_hash = ?, updated_at = ? WHERE id = ?`,
		tokenHash, now, id,
	)
	if err != nil {
		return fmt.Errorf("store: update node token %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update node token rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteNode(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin delete node %d: %w", id, err)
	}
	defer tx.Rollback()

	oldNode, err := getNodeTx(ctx, tx, id)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete node %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete node rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: oldNode.Name,
		Action:     HistoryActionDelete,
		Before:     makeNodeSnapshot(oldNode),
	}); herr != nil {
		return herr
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit delete node %d: %w", id, err)
	}
	return nil
}

func (s *Store) UpdateNodeHello(ctx context.Context, id int64, agentVersion, sysInfoJSON string, seenAt int64) error {
	if sysInfoJSON == "" {
		sysInfoJSON = "{}"
	}
	_, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET agent_version = ?, sysinfo_json = ?, last_seen_at = ?, updated_at = ? WHERE id = ?`,
		agentVersion, sysInfoJSON, seenAt, Now(), id,
	)
	if err != nil {
		return fmt.Errorf("store: update node hello %d: %w", id, err)
	}
	return nil
}

func (s *Store) UpdateNodeLastSeen(ctx context.Context, id int64, seenAt int64) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET last_seen_at = ? WHERE id = ?`,
		seenAt, id,
	)
	if err != nil {
		return fmt.Errorf("store: update node last_seen %d: %w", id, err)
	}
	return nil
}

func (s *Store) UpdateNodeAppliedRev(ctx context.Context, id int64, appliedRev int64) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET applied_rev = ?, updated_at = ? WHERE id = ?`,
		appliedRev, Now(), id,
	)
	if err != nil {
		return fmt.Errorf("store: update node applied_rev %d: %w", id, err)
	}
	return nil
}

// BumpNodeRevision 递增单个节点的期望配置版本，入站变更时调用。
func (s *Store) BumpNodeRevision(ctx context.Context, id int64) (int64, error) {
	var rev int64
	err := s.DB.QueryRowContext(ctx,
		`UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ? RETURNING revision`,
		Now(), id,
	).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("store: bump node revision %d: %w", id, err)
	}
	return rev, nil
}

// BumpNodesRevision 批量递增指定节点的期望配置版本，返回实际存在并被更新的节点 ID 列表。
func (s *Store) BumpNodesRevision(ctx context.Context, ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[int64]struct{}, len(ids))
	uniq := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		uniq = append(uniq, id)
	}
	if len(uniq) == 0 {
		return nil, nil
	}
	now := Now()
	bumped := make([]int64, 0, len(uniq))
	const chunkSize = 500
	for start := 0; start < len(uniq); start += chunkSize {
		end := start + chunkSize
		if end > len(uniq) {
			end = len(uniq)
		}
		chunk := uniq[start:end]
		placeholders := strings.Repeat("?,", len(chunk))
		placeholders = placeholders[:len(placeholders)-1]
		args := make([]any, 0, len(chunk)+1)
		args = append(args, now)
		for _, id := range chunk {
			args = append(args, id)
		}
		rows, err := s.DB.QueryContext(ctx,
			`UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id IN (`+placeholders+`) RETURNING id`,
			args...,
		)
		if err != nil {
			return bumped, fmt.Errorf("store: bump nodes revision: %w", err)
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return bumped, fmt.Errorf("store: scan bumped node id: %w", err)
			}
			bumped = append(bumped, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return bumped, fmt.Errorf("store: iterate bumped node ids: %w", err)
		}
		rows.Close()
	}
	return bumped, nil
}

// BumpAllNodesRevision 递增所有节点的期望配置版本，用户变更时调用。
func (s *Store) BumpAllNodesRevision(ctx context.Context) error {
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET revision = revision + 1, updated_at = ?`,
		Now(),
	); err != nil {
		return fmt.Errorf("store: bump all nodes revision: %w", err)
	}
	return nil
}

// UpdateNodeToken 同时更新节点令牌哈希与加密令牌。
func (s *Store) UpdateNodeToken(ctx context.Context, id int64, tokenHash, tokenEnc string) error {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET token_hash = ?, token_enc = ?, updated_at = ? WHERE id = ?`,
		tokenHash, tokenEnc, Now(), id,
	)
	if err != nil {
		return fmt.Errorf("store: update node token %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update node token rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// BackfillNodeTokenEnc 仅当 token_enc 为空时回填加密令牌（兼容老节点首次重连）。
func (s *Store) BackfillNodeTokenEnc(ctx context.Context, id int64, tokenEnc string) error {
	if tokenEnc == "" {
		return nil
	}
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET token_enc = ? WHERE id = ? AND token_enc = ''`,
		tokenEnc, id,
	); err != nil {
		return fmt.Errorf("store: backfill node token_enc %d: %w", id, err)
	}
	return nil
}

// UpdateNodeReportedIP 更新 Agent 上报的公网 IPv4 / IPv6 与上报时间。
func (s *Store) UpdateNodeReportedIP(ctx context.Context, id int64, ipv4, ipv6 string, reportedAt int64) error {
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET reported_ipv4 = ?, reported_ipv6 = ?, reported_ip_at = ?, updated_at = ? WHERE id = ?`,
		ipv4, ipv6, reportedAt, Now(), id,
	); err != nil {
		return fmt.Errorf("store: update node reported ip %d: %w", id, err)
	}
	return nil
}

// AutoFillNodeAddress 将节点地址设为 Agent 上报的公网地址（调用方已判断当前地址为空或非法）。
func (s *Store) AutoFillNodeAddress(ctx context.Context, id int64, address string) error {
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET address = ?, updated_at = ? WHERE id = ?`,
		address, Now(), id,
	); err != nil {
		return fmt.Errorf("store: auto-fill node address %d: %w", id, err)
	}
	return nil
}

// IsValidNodeAddress 校验节点地址是否为合法 RFC 1123 主机名（允许单标签，如 Docker 服务名）、IPv4 或 IPv6。
func IsValidNodeAddress(addr string) bool {
	if addr == "" || len(addr) > 255 {
		return false
	}
	if a, err := netip.ParseAddr(addr); err == nil {
		return a.Zone() == ""
	}
	if len(addr) > 253 {
		return false
	}
	labels := strings.Split(addr, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlphaNum && (c != '-' || i == 0 || i == len(label)-1) {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}
