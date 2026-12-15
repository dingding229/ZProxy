package store

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
)

func (s *Store) CreateInbound(ctx context.Context, inb Inbound) (Inbound, error) {
	return s.CreateInboundWithSplit(ctx, inb, nil)
}

// CreateInboundWithSplit 在同一事务中创建入站、生成直连订阅节点、写入 #12 XHTTP 分离绑定（若有），
// 并在下行 REALITY 入站缺少回落规则时自动补上且递增节点 revision。
func (s *Store) CreateInboundWithSplit(ctx context.Context, inb Inbound, split *XHTTPSplit) (Inbound, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Inbound{}, fmt.Errorf("store: begin create inbound: %w", err)
	}
	defer tx.Rollback()

	if err := checkNodePortConflictTx(ctx, tx, inb, 0); err != nil {
		return Inbound{}, err
	}

	if inb.Sort <= 0 {
		var nextSort int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(sort), 0) + 1 FROM inbounds WHERE node_id = ?`, inb.NodeID).Scan(&nextSort); err != nil {
			return Inbound{}, fmt.Errorf("store: next inbound sort: %w", err)
		}
		inb.Sort = nextSort
	}

	now := Now()
	certID := ExtractCertIDFromSettings(inb.Protocol, inb.SettingsJSON)
	res, err := tx.ExecContext(ctx,
		`INSERT INTO inbounds (node_id, tag, name, protocol, listen, port, public_port, settings_json, cert_id, access_log, enabled, sort, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inb.NodeID, inb.Tag, inb.Name, inb.Protocol, inb.Listen, inb.Port, inb.PublicPort, inb.SettingsJSON, nullableID(certID),
		boolToInt(inb.AccessLog), boolToInt(inb.Enabled), inb.Sort, now, now,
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

	if _, err := ensureDirectSubNodeTx(ctx, tx, id, now); err != nil {
		return Inbound{}, err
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

	newInb, err := loadInboundForHistoryTx(ctx, tx, id)
	if err != nil {
		return Inbound{}, fmt.Errorf("store: reload created inbound %d for history: %w", id, err)
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "inbound",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: inboundHistoryName(newInb),
		Action:     HistoryActionCreate,
		After:      makeInboundSnapshot(newInb),
	}); herr != nil {
		return Inbound{}, herr
	}

	if err := tx.Commit(); err != nil {
		return Inbound{}, fmt.Errorf("store: commit create inbound: %w", err)
	}
	return s.GetInbound(ctx, id)
}

func (s *Store) UpdateInbound(ctx context.Context, inb Inbound) (Inbound, error) {
	updated, _, err := s.UpdateInboundWithRelays(ctx, inb)
	return updated, err
}

// UpdateInboundWithRelays 在同一事务中更新入站、同步其所有中转入口，并返回受影响的中转节点 ID 列表。
func (s *Store) UpdateInboundWithRelays(ctx context.Context, inb Inbound) (Inbound, []int64, error) {
	return s.UpdateInboundWithRelaysAndSplit(ctx, inb, nil)
}

// UpdateInboundWithRelaysAndSplit 在同一事务中更新入站、中转入口与 #12 XHTTP 上下行分离绑定，
// 显式检查被引用的 REALITY 入站停用/变更冲突，并自动维护下行 REALITY 入站的回落规则与 revision。
func (s *Store) UpdateInboundWithRelaysAndSplit(ctx context.Context, inb Inbound, splitOpt *XHTTPSplitUpdate) (Inbound, []int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Inbound{}, nil, fmt.Errorf("store: begin update inbound: %w", err)
	}
	defer tx.Rollback()

	oldInb, err := getInboundTx(ctx, tx, inb.ID)
	if err != nil {
		return Inbound{}, nil, err
	}
	// node_id 不可通过更新修改，强制使用库内原值避免入参 NodeID 异常绕过端口冲突/分离校验（FA-D M9）
	inb.NodeID = oldInb.NodeID
	oldInbFull, err := loadInboundForHistoryTx(ctx, tx, inb.ID)
	if err != nil {
		return Inbound{}, nil, fmt.Errorf("store: load old inbound %d for history: %w", inb.ID, err)
	}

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
		    SET tag = ?, name = ?, protocol = ?, listen = ?, port = ?, public_port = ?, settings_json = ?, cert_id = ?,
		        access_log = ?, enabled = ?, sort = ?, updated_at = ?
		  WHERE id = ?`,
		inb.Tag, inb.Name, inb.Protocol, inb.Listen, inb.Port, inb.PublicPort, inb.SettingsJSON, nullableID(certID),
		boolToInt(inb.AccessLog), boolToInt(inb.Enabled), inb.Sort, now, inb.ID,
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

	newInbFull, err := loadInboundForHistoryTx(ctx, tx, inb.ID)
	if err != nil {
		return Inbound{}, nil, fmt.Errorf("store: reload updated inbound %d for history: %w", inb.ID, err)
	}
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

	if err := tx.Commit(); err != nil {
		return Inbound{}, nil, fmt.Errorf("store: commit update inbound: %w", err)
	}
	updated, err := s.GetInbound(ctx, inb.ID)
	if err != nil {
		return Inbound{}, nil, err
	}
	return updated, affectedRelayNodes, nil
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
	oldInbFull, err := loadInboundForHistoryTx(ctx, tx, id)
	if err != nil {
		return nil, nil, fmt.Errorf("store: load inbound %d for delete history: %w", id, err)
	}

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
		    SELECT id FROM forwards WHERE relay_inbound_id = ?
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
	return getInboundTx(ctx, tx, id)
}

// ReorderInbounds 在单事务内按给定排列重写指定节点的全部入站 sort=1..N（INBSORT）。
// 仅改排序值，不递增节点 revision、不触发配置下发；顺序未变时不写库并返回 changed=false。
// 参数非法（nodeID<=0、ids 为空或含非法/重复 ID）返回 ErrInvalidInput；
// 节点不存在返回 ErrNotFound；ids 与当前节点入站集合不一致返回 ErrConflict。
func (s *Store) ReorderInbounds(ctx context.Context, nodeID int64, ids []int64) (bool, error) {
	if nodeID <= 0 || len(ids) == 0 {
		return false, ErrInvalidInput
	}
	seen := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return false, ErrInvalidInput
		}
		if _, dup := seen[id]; dup {
			return false, ErrInvalidInput
		}
		seen[id] = struct{}{}
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: begin reorder inbounds: %w", err)
	}
	defer tx.Rollback()

	var nodeExists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM nodes WHERE id = ?`, nodeID).Scan(&nodeExists); err != nil {
		if err == sql.ErrNoRows {
			return false, ErrNotFound
		}
		return false, fmt.Errorf("store: check node %d for reorder inbounds: %w", nodeID, err)
	}

	rows, err := tx.QueryContext(ctx, `SELECT id, sort FROM inbounds WHERE node_id = ? ORDER BY sort ASC, id ASC`, nodeID)
	if err != nil {
		return false, fmt.Errorf("store: list node %d inbounds for reorder: %w", nodeID, err)
	}
	type rowItem struct {
		id   int64
		sort int
	}
	var current []rowItem
	for rows.Next() {
		var r rowItem
		if err := rows.Scan(&r.id, &r.sort); err != nil {
			rows.Close()
			return false, fmt.Errorf("store: scan inbound for reorder: %w", err)
		}
		current = append(current, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, fmt.Errorf("store: iterate inbounds for reorder: %w", err)
	}
	rows.Close()

	if len(current) != len(ids) {
		return false, ErrConflict
	}
	for _, c := range current {
		if _, ok := seen[c.id]; !ok {
			return false, ErrConflict
		}
	}

	sameOrder := true
	for i, c := range current {
		if c.id != ids[i] {
			sameOrder = false
			break
		}
	}
	if sameOrder {
		return false, nil
	}

	for idx, id := range ids {
		wantSort := idx + 1
		if _, err := tx.ExecContext(ctx, `UPDATE inbounds SET sort = ? WHERE id = ? AND node_id = ?`, wantSort, id, nodeID); err != nil {
			return false, fmt.Errorf("store: update inbound %d sort: %w", id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store: commit reorder inbounds: %w", err)
	}
	return true, nil
}
