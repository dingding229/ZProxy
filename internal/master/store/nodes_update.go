package store

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
)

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
	// H09：已超额节点在「仅告警 ↔ 停用入站」间切换处置动作时，实际停用状态发生变化，必须在同一事务内递增 revision。
	oldQuotaDisabled := oldNode.QuotaExceeded && oldNode.QuotaAction == QuotaActionDisableInbounds
	newQuotaDisabled := updatedNode.QuotaExceeded && updatedNode.QuotaAction == QuotaActionDisableInbounds
	if oldQuotaDisabled != newQuotaDisabled {
		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`,
			now, id,
		); err != nil {
			return Node{}, nil, 0, fmt.Errorf("store: bump revision on quota action toggle %d: %w", id, err)
		}
		updatedNode.Revision++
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
	n, relays, _, err := s.updateNodeConfigTx(ctx, id, name, address, relayAddress, true, "", true, "", enabled, sort, routeSetID, quota, nil)
	return n, relays, err
}

// UpdateNodeConfigTxWithRegion 在同一事务内原子更新节点配置（含 egress_ips、country_code）并按需同步自动格式入站名称及配置历史。
func (s *Store) UpdateNodeConfigTxWithRegion(ctx context.Context, id int64, name, address, relayAddress, egressIPs, countryCode string, enabled bool, sort int, routeSetID *int64, quota NodeQuotaConfig, renameFn NodeInboundRenameFunc) (Node, []int64, int, error) {
	return s.updateNodeConfigTx(ctx, id, name, address, relayAddress, false, egressIPs, false, countryCode, enabled, sort, routeSetID, quota, renameFn)
}

func (s *Store) updateNodeConfigTx(ctx context.Context, id int64, name, address, relayAddress string, keepEgressIPs bool, egressIPs string, keepCountryCode bool, countryCode string, enabled bool, sort int, routeSetID *int64, quota NodeQuotaConfig, renameFn NodeInboundRenameFunc) (Node, []int64, int, error) {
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
	if keepEgressIPs {
		egressIPs = oldNode.EgressIPs
	}
	if keepCountryCode {
		countryCode = oldNode.CountryCode
	}
	beforeSnap := makeNodeSnapshot(oldNode)
	candidateSnap := beforeSnap
	candidateSnap.Name = name
	candidateSnap.Address = address
	candidateSnap.RelayAddress = relayAddress
	candidateSnap.EgressIPs = egressIPs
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
		    SET name = ?, address = ?, relay_address = ?, egress_ips = ?, country_code = ?, enabled = ?, sort = ?, route_set_id = ?,
		        quota_bytes = ?, quota_reset_day = ?, quota_mode = ?, quota_calib_bytes = ?,
		        quota_action = ?, renew_price = ?, renew_at = ?, updated_at = ?
		  WHERE id = ?`,
		name, address, relayAddress, egressIPs, countryCode, boolToInt(enabled), sort, nullInt64Ptr(routeSetID),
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
	// H09：已超额节点在「仅告警 ↔ 停用入站」间切换处置动作时，实际停用状态发生变化，必须在同一事务内递增 revision。
	oldQuotaDisabled := oldNode.QuotaExceeded && oldNode.QuotaAction == QuotaActionDisableInbounds
	newQuotaDisabled := updatedNode.QuotaExceeded && updatedNode.QuotaAction == QuotaActionDisableInbounds
	if oldQuotaDisabled != newQuotaDisabled {
		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`,
			now, id,
		); err != nil {
			return Node{}, nil, 0, fmt.Errorf("store: bump revision on quota action toggle %d: %w", id, err)
		}
		updatedNode.Revision++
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
