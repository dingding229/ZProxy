package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

// ---------- Outbounds ----------

type Outbound struct {
	ID              int64
	Name            string
	Type            string // direct | socks5 | http | node | wireguard
	NodeID          *int64
	TargetInboundID *int64
	ViaUserID       *int64
	SettingsJSON    string // 敏感字段已加密
	NeedsReentry    bool
	CreatedAt       int64
	UpdatedAt       int64
}

func (o Outbound) Tag() string {
	return fmt.Sprintf("out-%d", o.ID)
}

const outboundColumns = `id, name, type, node_id, target_inbound_id, via_user_id, settings_json, needs_reentry, created_at, updated_at`

func scanOutbound(scan func(dest ...any) error) (Outbound, error) {
	var o Outbound
	var nodeID, targetInbID, viaUserID sql.NullInt64
	var needs int
	if err := scan(&o.ID, &o.Name, &o.Type, &nodeID, &targetInbID, &viaUserID, &o.SettingsJSON, &needs, &o.CreatedAt, &o.UpdatedAt); err != nil {
		return Outbound{}, err
	}
	if nodeID.Valid {
		v := nodeID.Int64
		o.NodeID = &v
	}
	if targetInbID.Valid {
		v := targetInbID.Int64
		o.TargetInboundID = &v
	}
	if viaUserID.Valid {
		v := viaUserID.Int64
		o.ViaUserID = &v
	}
	o.NeedsReentry = needs != 0
	if o.SettingsJSON == "" {
		o.SettingsJSON = "{}"
	}
	return o, nil
}

func (s *Store) CreateOutbound(ctx context.Context, o Outbound) (Outbound, error) {
	now := Now()
	if o.SettingsJSON == "" {
		o.SettingsJSON = "{}"
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Outbound{}, fmt.Errorf("store: begin create outbound: %w", err)
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO outbounds (name, type, node_id, target_inbound_id, via_user_id, settings_json, needs_reentry, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		o.Name, o.Type, nullInt64Ptr(o.NodeID), nullInt64Ptr(o.TargetInboundID), nullInt64Ptr(o.ViaUserID),
		o.SettingsJSON, boolToInt(o.NeedsReentry), now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Outbound{}, fmt.Errorf("store: create outbound %q: %w", o.Name, ErrConflict)
		}
		return Outbound{}, fmt.Errorf("store: create outbound %q: %w", o.Name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Outbound{}, err
	}
	created, err := getOutboundTx(ctx, tx, id)
	if err != nil {
		return Outbound{}, err
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "outbound",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: created.Name,
		Action:     HistoryActionCreate,
		After:      makeOutboundSnapshot(created),
	}); herr != nil {
		return Outbound{}, herr
	}
	if err := tx.Commit(); err != nil {
		return Outbound{}, fmt.Errorf("store: commit create outbound: %w", err)
	}
	return created, nil
}

func getOutboundTx(ctx context.Context, tx *sql.Tx, id int64) (Outbound, error) {
	o, err := scanOutbound(tx.QueryRowContext(ctx, `SELECT `+outboundColumns+` FROM outbounds WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Outbound{}, ErrNotFound
	}
	if err != nil {
		return Outbound{}, fmt.Errorf("store: get outbound %d: %w", id, err)
	}
	return o, nil
}

func (s *Store) GetOutbound(ctx context.Context, id int64) (Outbound, error) {
	o, err := scanOutbound(s.DB.QueryRowContext(ctx, `SELECT `+outboundColumns+` FROM outbounds WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Outbound{}, ErrNotFound
	}
	if err != nil {
		return Outbound{}, fmt.Errorf("store: get outbound %d: %w", id, err)
	}
	return o, nil
}

func (s *Store) ListOutbounds(ctx context.Context) ([]Outbound, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+outboundColumns+` FROM outbounds ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list outbounds: %w", err)
	}
	defer rows.Close()
	var out []Outbound
	for rows.Next() {
		o, err := scanOutbound(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan outbound: %w", err)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) UpdateOutbound(ctx context.Context, o Outbound) (Outbound, error) {
	now := Now()
	if o.SettingsJSON == "" {
		o.SettingsJSON = "{}"
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Outbound{}, fmt.Errorf("store: begin update outbound: %w", err)
	}
	defer tx.Rollback()

	oldOb, err := getOutboundTx(ctx, tx, o.ID)
	if err != nil {
		return Outbound{}, err
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE outbounds
		SET name = ?, type = ?, node_id = ?, target_inbound_id = ?, via_user_id = ?, settings_json = ?, needs_reentry = ?, updated_at = ?
		WHERE id = ?`,
		o.Name, o.Type, nullInt64Ptr(o.NodeID), nullInt64Ptr(o.TargetInboundID), nullInt64Ptr(o.ViaUserID),
		o.SettingsJSON, boolToInt(o.NeedsReentry), now, o.ID,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Outbound{}, fmt.Errorf("store: update outbound %d: %w", o.ID, ErrConflict)
		}
		return Outbound{}, fmt.Errorf("store: update outbound %d: %w", o.ID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Outbound{}, err
	}
	if n == 0 {
		return Outbound{}, ErrNotFound
	}
	updated, err := getOutboundTx(ctx, tx, o.ID)
	if err != nil {
		return Outbound{}, err
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "outbound",
		ObjectID:   strconv.FormatInt(o.ID, 10),
		ObjectName: updated.Name,
		Action:     HistoryActionUpdate,
		Before:     makeOutboundSnapshot(oldOb),
		After:      makeOutboundSnapshot(updated),
	}); herr != nil {
		return Outbound{}, herr
	}
	if err := tx.Commit(); err != nil {
		return Outbound{}, fmt.Errorf("store: commit update outbound: %w", err)
	}
	return updated, nil
}

func (s *Store) MarkOutboundNeedsReentry(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE outbounds SET needs_reentry = 1, updated_at = ? WHERE id = ?`, Now(), id)
	return err
}

// OutboundInUseError 表示出站仍被分流规则集引用，无法删除（L8 事务内原子校验）。
type OutboundInUseError struct {
	References []OutboundRef
}

func (e *OutboundInUseError) Error() string {
	return fmt.Sprintf("store: outbound is referenced by %d route set(s)", len(e.References))
}

func findOutboundReferencesTx(ctx context.Context, tx *sql.Tx, outboundTag string) ([]OutboundRef, error) {
	var refs []OutboundRef
	r1, err := tx.QueryContext(ctx, `SELECT id, name FROM route_sets WHERE default_outbound = ? ORDER BY id ASC`, outboundTag)
	if err != nil {
		return nil, err
	}
	for r1.Next() {
		var ref OutboundRef
		if err := r1.Scan(&ref.RouteSetID, &ref.RouteSetName); err != nil {
			_ = r1.Close()
			return nil, err
		}
		ref.Remark = "default_outbound"
		refs = append(refs, ref)
	}
	if err := r1.Err(); err != nil {
		_ = r1.Close()
		return nil, err
	}
	_ = r1.Close()

	r2, err := tx.QueryContext(ctx, `
		SELECT rr.route_set_id, rs.name, rr.id, rr.remark
		FROM route_rules rr
		JOIN route_sets rs ON rs.id = rr.route_set_id
		WHERE rr.outbound = ?
		ORDER BY rr.route_set_id ASC, rr.position ASC`, outboundTag)
	if err != nil {
		return nil, err
	}
	defer r2.Close()
	for r2.Next() {
		var ref OutboundRef
		if err := r2.Scan(&ref.RouteSetID, &ref.RouteSetName, &ref.RuleID, &ref.Remark); err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	return refs, r2.Err()
}

func (s *Store) DeleteOutbound(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin delete outbound %d: %w", id, err)
	}
	defer tx.Rollback()

	oldOb, err := getOutboundTx(ctx, tx, id)
	if err != nil {
		return err
	}
	refs, err := findOutboundReferencesTx(ctx, tx, oldOb.Tag())
	if err != nil {
		return fmt.Errorf("store: check outbound %d references: %w", id, err)
	}
	if len(refs) > 0 {
		return &OutboundInUseError{References: refs}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM outbounds WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete outbound %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "outbound",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: oldOb.Name,
		Action:     HistoryActionDelete,
		Before:     makeOutboundSnapshot(oldOb),
	}); herr != nil {
		return herr
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit delete outbound %d: %w", id, err)
	}
	return nil
}

// CreateOutboundWithWarpAccount 在同一事务中创建 WARP 出站并写入 warp_accounts（L11）。
func (s *Store) CreateOutboundWithWarpAccount(ctx context.Context, o Outbound, acc WarpAccount) (Outbound, error) {
	now := Now()
	if o.SettingsJSON == "" {
		o.SettingsJSON = "{}"
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Outbound{}, fmt.Errorf("store: begin create outbound with warp: %w", err)
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO outbounds (name, type, node_id, target_inbound_id, via_user_id, settings_json, needs_reentry, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		o.Name, o.Type, o.NodeID, o.TargetInboundID, o.ViaUserID, o.SettingsJSON, boolToInt(o.NeedsReentry), now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Outbound{}, fmt.Errorf("store: create outbound %q: %w", o.Name, ErrConflict)
		}
		return Outbound{}, fmt.Errorf("store: create outbound %q: %w", o.Name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Outbound{}, fmt.Errorf("store: create outbound last insert id: %w", err)
	}
	acc.OutboundID = id
	if acc.Status == "" {
		acc.Status = WarpStatusPending
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO warp_accounts (outbound_id, node_id, status, error, device_id, token_enc, license, settings_enc, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(outbound_id, node_id) DO UPDATE SET
			status = excluded.status,
			error = excluded.error,
			device_id = excluded.device_id,
			token_enc = excluded.token_enc,
			license = excluded.license,
			settings_enc = excluded.settings_enc,
			updated_at = excluded.updated_at`,
		acc.OutboundID, acc.NodeID, acc.Status, acc.Error, acc.DeviceID, acc.TokenEnc, acc.License, acc.SettingsEnc, now, now,
	); err != nil {
		return Outbound{}, fmt.Errorf("store: upsert warp_account in tx: %w", err)
	}

	created, err := getOutboundTx(ctx, tx, id)
	if err != nil {
		return Outbound{}, err
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "outbound",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: created.Name,
		Action:     HistoryActionCreate,
		After:      makeOutboundSnapshot(created),
	}); herr != nil {
		return Outbound{}, herr
	}
	if err := tx.Commit(); err != nil {
		return Outbound{}, fmt.Errorf("store: commit create outbound with warp: %w", err)
	}
	return created, nil
}

// ---------- WARP Accounts ----------

const (
	WarpStatusPending = "pending"
	WarpStatusReady   = "ready"
	WarpStatusFailed  = "failed"
)

type WarpAccount struct {
	OutboundID  int64
	NodeID      int64
	Status      string // pending | ready | failed
	Error       string
	DeviceID    string
	TokenEnc    string
	License     string
	SettingsEnc string
	CreatedAt   int64
	UpdatedAt   int64
}

func (s *Store) UpsertWarpAccount(ctx context.Context, acc WarpAccount) error {
	now := Now()
	if acc.CreatedAt == 0 {
		acc.CreatedAt = now
	}
	if acc.UpdatedAt == 0 {
		acc.UpdatedAt = now
	}
	if acc.Status == "" {
		acc.Status = WarpStatusReady
	}
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO warp_accounts (outbound_id, node_id, status, error, device_id, token_enc, license, settings_enc, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(outbound_id, node_id) DO UPDATE SET
			status = excluded.status,
			error = excluded.error,
			device_id = CASE WHEN excluded.device_id != '' THEN excluded.device_id ELSE warp_accounts.device_id END,
			token_enc = CASE WHEN excluded.token_enc != '' THEN excluded.token_enc ELSE warp_accounts.token_enc END,
			license = CASE WHEN excluded.license != '' THEN excluded.license ELSE warp_accounts.license END,
			settings_enc = CASE WHEN excluded.settings_enc != '' THEN excluded.settings_enc ELSE warp_accounts.settings_enc END,
			updated_at = excluded.updated_at`,
		acc.OutboundID, acc.NodeID, acc.Status, acc.Error, acc.DeviceID, acc.TokenEnc, acc.License, acc.SettingsEnc, acc.CreatedAt, acc.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("store: upsert warp account (%d,%d): %w", acc.OutboundID, acc.NodeID, err)
	}
	return nil
}

// ResetWarpAccountFailed 在 secret.key 变更导致密文无法解密时重置记录状态并清空密文（M4）。
func (s *Store) ResetWarpAccountFailed(ctx context.Context, outboundID, nodeID int64, errMsg string) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE warp_accounts
		   SET status = ?, error = ?, settings_enc = '', token_enc = '', updated_at = ?
		 WHERE outbound_id = ? AND node_id = ?`,
		WarpStatusFailed, errMsg, Now(), outboundID, nodeID,
	)
	if err != nil {
		return fmt.Errorf("store: reset warp account (%d,%d): %w", outboundID, nodeID, err)
	}
	return nil
}

func (s *Store) GetWarpAccount(ctx context.Context, outboundID, nodeID int64) (WarpAccount, error) {
	var a WarpAccount
	err := s.DB.QueryRowContext(ctx, `
		SELECT outbound_id, node_id, status, error, device_id, token_enc, license, settings_enc, created_at, updated_at
		FROM warp_accounts WHERE outbound_id = ? AND node_id = ?`,
		outboundID, nodeID,
	).Scan(&a.OutboundID, &a.NodeID, &a.Status, &a.Error, &a.DeviceID, &a.TokenEnc, &a.License, &a.SettingsEnc, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return WarpAccount{}, ErrNotFound
	}
	if err != nil {
		return WarpAccount{}, fmt.Errorf("store: get warp account (%d,%d): %w", outboundID, nodeID, err)
	}
	return a, nil
}

func (s *Store) ListWarpAccountsByOutbound(ctx context.Context, outboundID int64) ([]WarpAccount, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT outbound_id, node_id, status, error, device_id, token_enc, license, settings_enc, created_at, updated_at
		FROM warp_accounts WHERE outbound_id = ? ORDER BY node_id ASC`, outboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WarpAccount
	for rows.Next() {
		var a WarpAccount
		if err := rows.Scan(&a.OutboundID, &a.NodeID, &a.Status, &a.Error, &a.DeviceID, &a.TokenEnc, &a.License, &a.SettingsEnc, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ListWarpAccountsByNode(ctx context.Context, nodeID int64) ([]WarpAccount, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT outbound_id, node_id, status, error, device_id, token_enc, license, settings_enc, created_at, updated_at
		FROM warp_accounts WHERE node_id = ? ORDER BY outbound_id ASC`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WarpAccount
	for rows.Next() {
		var a WarpAccount
		if err := rows.Scan(&a.OutboundID, &a.NodeID, &a.Status, &a.Error, &a.DeviceID, &a.TokenEnc, &a.License, &a.SettingsEnc, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListAllWarpAccounts 一次性加载全部节点的 WARP 账户并按 node_id 分组。
func (s *Store) ListAllWarpAccounts(ctx context.Context) (map[int64][]WarpAccount, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT outbound_id, node_id, status, error, device_id, token_enc, license, settings_enc, created_at, updated_at
		FROM warp_accounts ORDER BY node_id ASC, outbound_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list all warp_accounts: %w", err)
	}
	defer rows.Close()
	out := make(map[int64][]WarpAccount)
	for rows.Next() {
		var a WarpAccount
		if err := rows.Scan(&a.OutboundID, &a.NodeID, &a.Status, &a.Error, &a.DeviceID, &a.TokenEnc, &a.License, &a.SettingsEnc, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, fmt.Errorf("store: scan warp_account: %w", err)
		}
		out[a.NodeID] = append(out[a.NodeID], a)
	}
	return out, rows.Err()
}
