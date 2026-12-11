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

// IPBlock 表示一条节点来源 IP/CIDR 屏蔽记录（IPBLOCK1）。
type IPBlock struct {
	ID         int64   `json:"id"`
	Prefix     string  `json:"prefix"`
	Remark     string  `json:"remark"`
	Source     string  `json:"source"`
	Reason     string  `json:"reason"`
	AllNodes   bool    `json:"all_nodes"`
	NodeIDs    []int64 `json:"node_ids"`
	Enabled    bool    `json:"enabled"`
	ExpiresAt  int64   `json:"expires_at"`
	HitCount   int64   `json:"hit_count"`
	HitPackets int64   `json:"hit_packets"`
	LastHitAt  int64   `json:"last_hit_at"`
	CreatedBy  string  `json:"created_by"`
	CreatedAt  int64   `json:"created_at"`
	UpdatedAt  int64   `json:"updated_at"`
}

// IPBlockSnapshot 用于 V9D 配置变更历史与回滚。
type IPBlockSnapshot struct {
	ID        int64   `json:"id"`
	Prefix    string  `json:"prefix"`
	Remark    string  `json:"remark"`
	Source    string  `json:"source"`
	Reason    string  `json:"reason"`
	AllNodes  bool    `json:"all_nodes"`
	NodeIDs   []int64 `json:"node_ids"`
	Enabled   bool    `json:"enabled"`
	ExpiresAt int64   `json:"expires_at"`
}

func makeIPBlockSnapshot(b IPBlock) IPBlockSnapshot {
	nids := append([]int64(nil), b.NodeIDs...)
	if nids == nil {
		nids = []int64{}
	}
	return IPBlockSnapshot{
		ID:        b.ID,
		Prefix:    b.Prefix,
		Remark:    b.Remark,
		Source:    b.Source,
		Reason:    b.Reason,
		AllNodes:  b.AllNodes,
		NodeIDs:   nids,
		Enabled:   b.Enabled,
		ExpiresAt: b.ExpiresAt,
	}
}

// IPBlockFilter 用于分页查询来源 IP 屏蔽列表。
type IPBlockFilter struct {
	Query    string
	Source   string // "" | manual | auto
	Status   string // "" | active | expired | disabled
	Page     int
	PageSize int
}

// IPBlockPatch 描述 PATCH /api/ip-blocks/{id} 的可选更新字段。
type IPBlockPatch struct {
	Remark    *string
	NodeIDs   *[]int64 // nil = 不改；空切片 = 全部节点（all_nodes=true）；非空 = 指定节点（all_nodes=false）
	ExpiresAt *int64
	Enabled   *bool
}

// IPBlockHitDelta 描述单条屏蔽记录的增量命中统计。
type IPBlockHitDelta struct {
	EntryID  int64
	Count    int64
	Packets  int64
	LastSeen int64
}

const ipBlockCols = `id, prefix, remark, source, reason, all_nodes, enabled, expires_at, hit_count, hit_packets, last_hit_at, created_by, created_at, updated_at`

func scanIPBlock(scan func(...any) error) (IPBlock, error) {
	var b IPBlock
	var allNodes, enabled int
	if err := scan(
		&b.ID, &b.Prefix, &b.Remark, &b.Source, &b.Reason,
		&allNodes, &enabled, &b.ExpiresAt, &b.HitCount, &b.HitPackets, &b.LastHitAt,
		&b.CreatedBy, &b.CreatedAt, &b.UpdatedAt,
	); err != nil {
		return IPBlock{}, err
	}
	b.AllNodes = allNodes != 0
	b.Enabled = enabled != 0
	b.NodeIDs = []int64{}
	return b, nil
}

func dedupSortedNodeIDs(ids []int64) []int64 {
	if len(ids) == 0 {
		return []int64{}
	}
	seen := make(map[int64]struct{}, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func loadIPBlockNodesTx(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, blockIDs []int64) (map[int64][]int64, error) {
	out := make(map[int64][]int64, len(blockIDs))
	if len(blockIDs) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(blockIDs))
	args := make([]any, len(blockIDs))
	for i, id := range blockIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := q.QueryContext(ctx,
		`SELECT block_id, node_id FROM ip_block_nodes WHERE block_id IN (`+strings.Join(placeholders, ",")+`) ORDER BY node_id ASC`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("store: load ip_block_nodes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var bid, nid int64
		if err := rows.Scan(&bid, &nid); err != nil {
			return nil, fmt.Errorf("store: scan ip_block_nodes: %w", err)
		}
		out[bid] = append(out[bid], nid)
	}
	return out, rows.Err()
}

func replaceIPBlockNodesTx(ctx context.Context, tx *sql.Tx, blockID int64, allNodes bool, nodeIDs []int64) ([]int64, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM ip_block_nodes WHERE block_id = ?`, blockID); err != nil {
		return nil, fmt.Errorf("store: clear ip_block_nodes %d: %w", blockID, err)
	}
	if allNodes {
		return []int64{}, nil
	}
	clean := dedupSortedNodeIDs(nodeIDs)
	for _, nid := range clean {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO ip_block_nodes (block_id, node_id) VALUES (?, ?)`, blockID, nid); err != nil {
			return nil, fmt.Errorf("store: insert ip_block_nodes (%d,%d): %w", blockID, nid, err)
		}
	}
	return clean, nil
}

// ListIPBlocks 按筛选与分页返回屏蔽记录及总数。
func (s *Store) ListIPBlocks(ctx context.Context, f IPBlockFilter) ([]IPBlock, int, error) {
	page := f.Page
	if page <= 0 {
		page = 1
	}
	pageSize := f.PageSize
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 200 {
		pageSize = 200
	}

	var conds []string
	var args []any
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		conds = append(conds, `(prefix LIKE ? OR remark LIKE ? OR reason LIKE ?)`)
		args = append(args, like, like, like)
	}
	if src := strings.TrimSpace(f.Source); src != "" {
		conds = append(conds, `source = ?`)
		args = append(args, src)
	}
	now := Now()
	switch strings.TrimSpace(f.Status) {
	case "active":
		conds = append(conds, `enabled = 1 AND (expires_at = 0 OR expires_at > ?)`)
		args = append(args, now)
	case "expired":
		conds = append(conds, `enabled = 1 AND expires_at > 0 AND expires_at <= ?`)
		args = append(args, now)
	case "disabled":
		conds = append(conds, `enabled = 0`)
	}

	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM ip_blocks `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count ip_blocks: %w", err)
	}

	offset := (page - 1) * pageSize
	qargs := append(append([]any{}, args...), pageSize, offset)
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+ipBlockCols+` FROM ip_blocks `+where+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
		qargs...,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("store: list ip_blocks: %w", err)
	}
	defer rows.Close()

	items := make([]IPBlock, 0)
	ids := make([]int64, 0)
	for rows.Next() {
		b, err := scanIPBlock(rows.Scan)
		if err != nil {
			return nil, 0, fmt.Errorf("store: scan ip_block: %w", err)
		}
		items = append(items, b)
		ids = append(ids, b.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("store: list ip_blocks rows: %w", err)
	}

	nodeMap, err := loadIPBlockNodesTx(ctx, s.DB, ids)
	if err != nil {
		return nil, 0, err
	}
	for i := range items {
		if nids, ok := nodeMap[items[i].ID]; ok {
			items[i].NodeIDs = nids
		}
	}
	return items, total, nil
}

// GetIPBlock 按 ID 查询单条屏蔽记录。
func (s *Store) GetIPBlock(ctx context.Context, id int64) (IPBlock, error) {
	b, err := scanIPBlock(s.DB.QueryRowContext(ctx, `SELECT `+ipBlockCols+` FROM ip_blocks WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return IPBlock{}, ErrNotFound
	}
	if err != nil {
		return IPBlock{}, fmt.Errorf("store: get ip_block %d: %w", id, err)
	}
	nodeMap, err := loadIPBlockNodesTx(ctx, s.DB, []int64{b.ID})
	if err != nil {
		return IPBlock{}, err
	}
	if nids, ok := nodeMap[b.ID]; ok {
		b.NodeIDs = nids
	}
	return b, nil
}

// GetIPBlockByPrefix 按归一化前缀查询屏蔽记录。
func (s *Store) GetIPBlockByPrefix(ctx context.Context, prefix string) (IPBlock, error) {
	b, err := scanIPBlock(s.DB.QueryRowContext(ctx, `SELECT `+ipBlockCols+` FROM ip_blocks WHERE prefix = ?`, prefix).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return IPBlock{}, ErrNotFound
	}
	if err != nil {
		return IPBlock{}, fmt.Errorf("store: get ip_block by prefix %s: %w", prefix, err)
	}
	nodeMap, err := loadIPBlockNodesTx(ctx, s.DB, []int64{b.ID})
	if err != nil {
		return IPBlock{}, err
	}
	if nids, ok := nodeMap[b.ID]; ok {
		b.NodeIDs = nids
	}
	return b, nil
}

// UpsertIPBlock 按唯一 prefix 创建或更新屏蔽记录。
// 当 preserveManual 为 true（自动封禁场景）且已存在 source='manual' 的条目时，不覆盖并原样返回（created=false, skipped=true）。
func (s *Store) UpsertIPBlock(ctx context.Context, in IPBlock, preserveManual bool) (out IPBlock, created bool, skipped bool, err error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return IPBlock{}, false, false, fmt.Errorf("store: begin upsert ip_block: %w", err)
	}
	defer tx.Rollback()

	now := Now()
	existing, gerr := scanIPBlock(tx.QueryRowContext(ctx, `SELECT `+ipBlockCols+` FROM ip_blocks WHERE prefix = ?`, in.Prefix).Scan)
	if gerr != nil && !errors.Is(gerr, sql.ErrNoRows) {
		return IPBlock{}, false, false, fmt.Errorf("store: lookup ip_block %s: %w", in.Prefix, gerr)
	}

	if errors.Is(gerr, sql.ErrNoRows) {
		res, ierr := tx.ExecContext(ctx,
			`INSERT INTO ip_blocks (prefix, remark, source, reason, all_nodes, enabled, expires_at, hit_count, last_hit_at, created_by, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)`,
			in.Prefix, in.Remark, in.Source, in.Reason, boolToInt(in.AllNodes), boolToInt(in.Enabled), in.ExpiresAt, in.CreatedBy, now, now,
		)
		if ierr != nil {
			return IPBlock{}, false, false, fmt.Errorf("store: insert ip_block %s: %w", in.Prefix, ierr)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return IPBlock{}, false, false, fmt.Errorf("store: insert ip_block last id: %w", err)
		}
		nids, err := replaceIPBlockNodesTx(ctx, tx, id, in.AllNodes, in.NodeIDs)
		if err != nil {
			return IPBlock{}, false, false, err
		}
		after, err := scanIPBlock(tx.QueryRowContext(ctx, `SELECT `+ipBlockCols+` FROM ip_blocks WHERE id = ?`, id).Scan)
		if err != nil {
			return IPBlock{}, false, false, fmt.Errorf("store: load created ip_block %d: %w", id, err)
		}
		after.NodeIDs = nids
		if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "ip_block",
			ObjectID:   strconv.FormatInt(after.ID, 10),
			ObjectName: after.Prefix,
			Action:     HistoryActionCreate,
			Before:     nil,
			After:      makeIPBlockSnapshot(after),
		}); err != nil {
			return IPBlock{}, false, false, err
		}
		if err := tx.Commit(); err != nil {
			return IPBlock{}, false, false, fmt.Errorf("store: commit insert ip_block: %w", err)
		}
		return after, true, false, nil
	}

	// 已存在
	beforeNodes, err := loadIPBlockNodesTx(ctx, tx, []int64{existing.ID})
	if err != nil {
		return IPBlock{}, false, false, err
	}
	if nids, ok := beforeNodes[existing.ID]; ok {
		existing.NodeIDs = nids
	}

	if preserveManual && existing.Source == IPBlockSourceManual {
		return existing, false, true, nil
	}

	nextAllNodes := in.AllNodes
	nextNodeIDs := in.NodeIDs
	if preserveManual && existing.Source == IPBlockSourceAuto && !existing.AllNodes && !in.AllNodes {
		// 同一 IP 在不同节点触发自动封禁时合并目标节点集合
		merged := append(append([]int64(nil), existing.NodeIDs...), in.NodeIDs...)
		nextNodeIDs = dedupSortedNodeIDs(merged)
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE ip_blocks
		    SET remark = ?, source = ?, reason = ?, all_nodes = ?, enabled = ?, expires_at = ?, updated_at = ?
		  WHERE id = ?`,
		in.Remark, in.Source, in.Reason, boolToInt(nextAllNodes), boolToInt(in.Enabled), in.ExpiresAt, now, existing.ID,
	); err != nil {
		return IPBlock{}, false, false, fmt.Errorf("store: update ip_block %d: %w", existing.ID, err)
	}
	nids, err := replaceIPBlockNodesTx(ctx, tx, existing.ID, nextAllNodes, nextNodeIDs)
	if err != nil {
		return IPBlock{}, false, false, err
	}
	after, err := scanIPBlock(tx.QueryRowContext(ctx, `SELECT `+ipBlockCols+` FROM ip_blocks WHERE id = ?`, existing.ID).Scan)
	if err != nil {
		return IPBlock{}, false, false, fmt.Errorf("store: load updated ip_block %d: %w", existing.ID, err)
	}
	after.NodeIDs = nids
	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "ip_block",
		ObjectID:   strconv.FormatInt(after.ID, 10),
		ObjectName: after.Prefix,
		Action:     HistoryActionUpdate,
		Before:     makeIPBlockSnapshot(existing),
		After:      makeIPBlockSnapshot(after),
	}); err != nil {
		return IPBlock{}, false, false, err
	}
	if err := tx.Commit(); err != nil {
		return IPBlock{}, false, false, fmt.Errorf("store: commit update ip_block: %w", err)
	}
	return after, false, false, nil
}

// UpdateIPBlock 按 ID 局部更新屏蔽记录。
func (s *Store) UpdateIPBlock(ctx context.Context, id int64, patch IPBlockPatch) (before IPBlock, after IPBlock, err error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return IPBlock{}, IPBlock{}, fmt.Errorf("store: begin update ip_block %d: %w", id, err)
	}
	defer tx.Rollback()

	before, err = scanIPBlock(tx.QueryRowContext(ctx, `SELECT `+ipBlockCols+` FROM ip_blocks WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return IPBlock{}, IPBlock{}, ErrNotFound
	}
	if err != nil {
		return IPBlock{}, IPBlock{}, fmt.Errorf("store: load ip_block %d: %w", id, err)
	}
	nodeMap, err := loadIPBlockNodesTx(ctx, tx, []int64{before.ID})
	if err != nil {
		return IPBlock{}, IPBlock{}, err
	}
	if nids, ok := nodeMap[before.ID]; ok {
		before.NodeIDs = nids
	}

	remark := before.Remark
	if patch.Remark != nil {
		remark = *patch.Remark
	}
	allNodes := before.AllNodes
	nodeIDs := before.NodeIDs
	nodesChanged := false
	if patch.NodeIDs != nil {
		nodesChanged = true
		clean := dedupSortedNodeIDs(*patch.NodeIDs)
		if len(clean) == 0 {
			allNodes = true
			nodeIDs = []int64{}
		} else {
			allNodes = false
			nodeIDs = clean
		}
	}
	expiresAt := before.ExpiresAt
	if patch.ExpiresAt != nil {
		expiresAt = *patch.ExpiresAt
	}
	enabled := before.Enabled
	if patch.Enabled != nil {
		enabled = *patch.Enabled
	}

	now := Now()
	if _, err := tx.ExecContext(ctx,
		`UPDATE ip_blocks SET remark = ?, all_nodes = ?, enabled = ?, expires_at = ?, updated_at = ? WHERE id = ?`,
		remark, boolToInt(allNodes), boolToInt(enabled), expiresAt, now, id,
	); err != nil {
		return IPBlock{}, IPBlock{}, fmt.Errorf("store: update ip_block %d: %w", id, err)
	}
	if nodesChanged {
		nodeIDs, err = replaceIPBlockNodesTx(ctx, tx, id, allNodes, nodeIDs)
		if err != nil {
			return IPBlock{}, IPBlock{}, err
		}
	}
	after, err = scanIPBlock(tx.QueryRowContext(ctx, `SELECT `+ipBlockCols+` FROM ip_blocks WHERE id = ?`, id).Scan)
	if err != nil {
		return IPBlock{}, IPBlock{}, fmt.Errorf("store: load updated ip_block %d: %w", id, err)
	}
	after.NodeIDs = nodeIDs
	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "ip_block",
		ObjectID:   strconv.FormatInt(after.ID, 10),
		ObjectName: after.Prefix,
		Action:     HistoryActionUpdate,
		Before:     makeIPBlockSnapshot(before),
		After:      makeIPBlockSnapshot(after),
	}); err != nil {
		return IPBlock{}, IPBlock{}, err
	}
	if err := tx.Commit(); err != nil {
		return IPBlock{}, IPBlock{}, fmt.Errorf("store: commit update ip_block %d: %w", id, err)
	}
	return before, after, nil
}

// DeleteIPBlock 删除单条屏蔽记录，返回被删记录用于审计和确定受影响节点。
func (s *Store) DeleteIPBlock(ctx context.Context, id int64) (IPBlock, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return IPBlock{}, fmt.Errorf("store: begin delete ip_block %d: %w", id, err)
	}
	defer tx.Rollback()

	before, err := scanIPBlock(tx.QueryRowContext(ctx, `SELECT `+ipBlockCols+` FROM ip_blocks WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return IPBlock{}, ErrNotFound
	}
	if err != nil {
		return IPBlock{}, fmt.Errorf("store: load ip_block %d before delete: %w", id, err)
	}
	nodeMap, err := loadIPBlockNodesTx(ctx, tx, []int64{before.ID})
	if err != nil {
		return IPBlock{}, err
	}
	if nids, ok := nodeMap[before.ID]; ok {
		before.NodeIDs = nids
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM ip_blocks WHERE id = ?`, id); err != nil {
		return IPBlock{}, fmt.Errorf("store: delete ip_block %d: %w", id, err)
	}
	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "ip_block",
		ObjectID:   strconv.FormatInt(before.ID, 10),
		ObjectName: before.Prefix,
		Action:     HistoryActionDelete,
		Before:     makeIPBlockSnapshot(before),
		After:      nil,
	}); err != nil {
		return IPBlock{}, err
	}
	if err := tx.Commit(); err != nil {
		return IPBlock{}, fmt.Errorf("store: commit delete ip_block %d: %w", id, err)
	}
	return before, nil
}

// BatchDeleteIPBlocks 批量删除屏蔽记录，返回实际删除的记录列表。
func (s *Store) BatchDeleteIPBlocks(ctx context.Context, ids []int64) ([]IPBlock, error) {
	clean := dedupSortedNodeIDs(ids)
	if len(clean) == 0 {
		return nil, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin batch delete ip_blocks: %w", err)
	}
	defer tx.Rollback()

	placeholders := make([]string, len(clean))
	args := make([]any, len(clean))
	for i, id := range clean {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+ipBlockCols+` FROM ip_blocks WHERE id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: query batch delete ip_blocks: %w", err)
	}
	deleted := make([]IPBlock, 0, len(clean))
	delIDs := make([]int64, 0, len(clean))
	for rows.Next() {
		b, err := scanIPBlock(rows.Scan)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: scan batch delete ip_block: %w", err)
		}
		deleted = append(deleted, b)
		delIDs = append(delIDs, b.ID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if len(delIDs) == 0 {
		return nil, nil
	}
	nodeMap, err := loadIPBlockNodesTx(ctx, tx, delIDs)
	if err != nil {
		return nil, err
	}
	for i := range deleted {
		if nids, ok := nodeMap[deleted[i].ID]; ok {
			deleted[i].NodeIDs = nids
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM ip_blocks WHERE id IN (`+strings.Join(placeholders, ",")+`)`, args...); err != nil {
		return nil, fmt.Errorf("store: batch delete ip_blocks: %w", err)
	}
	for _, b := range deleted {
		if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "ip_block",
			ObjectID:   strconv.FormatInt(b.ID, 10),
			ObjectName: b.Prefix,
			Action:     HistoryActionDelete,
			Before:     makeIPBlockSnapshot(b),
			After:      nil,
		}); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit batch delete ip_blocks: %w", err)
	}
	return deleted, nil
}

// ListActiveIPBlocksForNode 查询某节点当前所有有效（已启用且未到期）的屏蔽条目。
func (s *Store) ListActiveIPBlocksForNode(ctx context.Context, nodeID int64, now int64) ([]IPBlock, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+ipBlockCols+`
		   FROM ip_blocks
		  WHERE enabled = 1
		    AND (expires_at = 0 OR expires_at > ?)
		    AND (
		        all_nodes = 1
		        OR EXISTS (
		            SELECT 1 FROM ip_block_nodes bn
		             WHERE bn.block_id = ip_blocks.id AND bn.node_id = ?
		        )
		    )
		  ORDER BY id ASC`,
		now, nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list active ip_blocks for node %d: %w", nodeID, err)
	}
	defer rows.Close()
	out := make([]IPBlock, 0)
	for rows.Next() {
		b, err := scanIPBlock(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan active ip_block: %w", err)
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// NextIPBlockExpiry 返回当前未到期（或已到期但仍在库内）的已启用限时屏蔽条目的最早 expires_at；
// 若不存在任何 expires_at > 0 的已启用条目，返回 (0, false, nil)。
func (s *Store) NextIPBlockExpiry(ctx context.Context, afterUnix int64) (int64, bool, error) {
	var minExp sql.NullInt64
	err := s.DB.QueryRowContext(ctx,
		`SELECT MIN(expires_at) FROM ip_blocks WHERE enabled = 1 AND expires_at > ?`,
		afterUnix,
	).Scan(&minExp)
	if err != nil {
		return 0, false, fmt.Errorf("store: query next ip_block expiry: %w", err)
	}
	if !minExp.Valid || minExp.Int64 <= 0 {
		return 0, false, nil
	}
	return minExp.Int64, true, nil
}

// ListRecentlyExpiredIPBlocks 查询在 (since, now] 区间内刚刚到期的已启用屏蔽条目，供主控触发重推。
func (s *Store) ListRecentlyExpiredIPBlocks(ctx context.Context, since, now int64) ([]IPBlock, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+ipBlockCols+`
		   FROM ip_blocks
		  WHERE enabled = 1 AND expires_at > ? AND expires_at <= ?
		  ORDER BY id ASC`,
		since, now,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list recently expired ip_blocks: %w", err)
	}
	defer rows.Close()
	items := make([]IPBlock, 0)
	ids := make([]int64, 0)
	for rows.Next() {
		b, err := scanIPBlock(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan expired ip_block: %w", err)
		}
		items = append(items, b)
		ids = append(ids, b.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	nodeMap, err := loadIPBlockNodesTx(ctx, s.DB, ids)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if nids, ok := nodeMap[items[i].ID]; ok {
			items[i].NodeIDs = nids
		}
	}
	return items, nil
}

// AddIPBlockHitsBatch 在单个事务内批量累加连接尝试数（hit_count）、防火墙丢包数（hit_packets）并更新最近命中时间。
func (s *Store) AddIPBlockHitsBatch(ctx context.Context, deltas []IPBlockHitDelta) error {
	if len(deltas) == 0 {
		return nil
	}
	// 先在内存中按 entry_id 合并，减少 SQL 执行次数
	merged := make(map[int64]IPBlockHitDelta, len(deltas))
	for _, d := range deltas {
		if d.EntryID <= 0 || (d.Count <= 0 && d.Packets <= 0) {
			continue
		}
		cur := merged[d.EntryID]
		cur.EntryID = d.EntryID
		if d.Count > 0 {
			cur.Count += d.Count
		}
		if d.Packets > 0 {
			cur.Packets += d.Packets
		}
		if d.LastSeen > cur.LastSeen {
			cur.LastSeen = d.LastSeen
		}
		merged[d.EntryID] = cur
	}
	if len(merged) == 0 {
		return nil
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin add ip_block hits: %w", err)
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx,
		`UPDATE ip_blocks
		    SET hit_count = hit_count + ?,
		        hit_packets = hit_packets + ?,
		        last_hit_at = CASE WHEN ? > last_hit_at THEN ? ELSE last_hit_at END
		  WHERE id = ?`,
	)
	if err != nil {
		return fmt.Errorf("store: prepare add ip_block hits: %w", err)
	}
	defer stmt.Close()

	for _, d := range merged {
		if _, err := stmt.ExecContext(ctx, d.Count, d.Packets, d.LastSeen, d.LastSeen, d.EntryID); err != nil {
			return fmt.Errorf("store: add ip_block hits %d: %w", d.EntryID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit add ip_block hits: %w", err)
	}
	return nil
}

// CleanupExpiredAutoIPBlocks 清理过期超过指定截止时间的自动封禁条目（默认 30 天）。
func (s *Store) CleanupExpiredAutoIPBlocks(ctx context.Context, expiredBeforeUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx,
		`DELETE FROM ip_blocks WHERE source = ? AND expires_at > 0 AND expires_at < ?`,
		IPBlockSourceAuto, expiredBeforeUnix,
	)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup expired auto ip_blocks: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
