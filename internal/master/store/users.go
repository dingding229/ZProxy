package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// ErrSocksUserConflict 表示 Socks5 用户名与其他用户冲突（含不区分大小写重复）。
var ErrSocksUserConflict = errors.New("store: socks5 username conflict")

const userColumns = `id, name, enabled, sub_token, sub_entries, uuid, ss_key, anytls_pass,
	socks_user, socks_pass, snell_psk, shadowtls_pass, note, max_online_ips, online_ip_action, password_hash, login_enabled, totp_secret_enc, totp_enabled, credential_version, ext_sources_allowed, ext_merge_enabled, ext_merge_position, last_active_at, created_at, updated_at`

func scanUser(scan func(dest ...any) error) (User, error) {
	var u User
	var enabled, loginEnabled, totpEnabled, extMergeEnabled int
	var maxOnlineIPs sql.NullInt64
	err := scan(
		&u.ID, &u.Name, &enabled, &u.SubToken, &u.SubEntries, &u.UUID, &u.SSKey,
		&u.AnyTLSPass, &u.SocksUser, &u.SocksPass, &u.SnellPSK, &u.ShadowTLSPass, &u.Note,
		&maxOnlineIPs, &u.OnlineIPAction, &u.PasswordHash, &loginEnabled, &u.TOTPSecretEnc, &totpEnabled,
		&u.CredentialVersion, &u.ExtSourcesAllowed, &extMergeEnabled, &u.ExtMergePosition, &u.LastActiveAt, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return User{}, err
	}
	u.Enabled = enabled != 0
	if maxOnlineIPs.Valid {
		v := int(maxOnlineIPs.Int64)
		u.MaxOnlineIPs = &v
	}
	u.LoginEnabled = loginEnabled != 0
	u.TOTPEnabled = totpEnabled != 0
	u.ExtMergeEnabled = extMergeEnabled != 0
	if u.ExtSourcesAllowed == "" {
		u.ExtSourcesAllowed = ExtSourcesAllowedInherit
	}
	if u.ExtMergePosition == "" {
		u.ExtMergePosition = ExtMergePositionAfter
	}
	if u.SubEntries == "" {
		u.SubEntries = SubEntriesBoth
	}
	return u, nil
}

func (s *Store) CreateUser(ctx context.Context, u User) (User, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, fmt.Errorf("store: begin create user: %w", err)
	}
	defer tx.Rollback()

	now := Now()
	subEntries := u.SubEntries
	if subEntries == "" {
		subEntries = SubEntriesBoth
	}
	var maxIPVal any
	if u.MaxOnlineIPs != nil {
		maxIPVal = *u.MaxOnlineIPs
	}
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM users WHERE LOWER(socks_user) = LOWER(?) LIMIT 1`, u.SocksUser).Scan(&exists); err == nil {
		return User{}, fmt.Errorf("store: create user %q: %w", u.Name, ErrSocksUserConflict)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return User{}, fmt.Errorf("store: check socks_user uniqueness: %w", err)
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO users (name, enabled, sub_token, sub_entries, uuid, ss_key, anytls_pass, socks_user, socks_pass, snell_psk, shadowtls_pass, note, max_online_ips, online_ip_action, created_at, updated_at, login_enabled, password_hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.Name, boolToInt(u.Enabled), u.SubToken, subEntries, u.UUID, u.SSKey, u.AnyTLSPass,
		u.SocksUser, u.SocksPass, u.SnellPSK, u.ShadowTLSPass, u.Note, maxIPVal, u.OnlineIPAction, now, now, boolToInt(u.LoginEnabled), u.PasswordHash,
	)
	if err != nil {
		if isUniqueErr(err) {
			if strings.Contains(strings.ToLower(err.Error()), "socks_user") {
				return User{}, fmt.Errorf("store: create user %q: %w", u.Name, ErrSocksUserConflict)
			}
			return User{}, fmt.Errorf("store: create user %q: %w", u.Name, ErrConflict)
		}
		return User{}, fmt.Errorf("store: create user %q: %w", u.Name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, fmt.Errorf("store: create user last insert id: %w", err)
	}

	if err := syncAllRangeInboundsTx(ctx, tx); err != nil {
		return User{}, err
	}

	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("store: commit create user: %w", err)
	}
	s.InvalidateOnlineIPLimitsCache()
	return s.GetUser(ctx, id)
}

func (s *Store) GetUser(ctx context.Context, id int64) (User, error) {
	u, err := scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("store: get user %d: %w", id, err)
	}
	return u, nil
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+userColumns+` FROM users ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list users: %w", err)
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
		return nil, fmt.Errorf("store: list users rows: %w", err)
	}
	return out, nil
}

func (s *Store) UpdateUser(ctx context.Context, id int64, name, note string, enabled bool) (User, error) {
	return s.UpdateUserWithSubEntries(ctx, id, name, note, enabled, "")
}

func (s *Store) UpdateUserWithSubEntries(ctx context.Context, id int64, name, note string, enabled bool, subEntries string) (User, error) {
	return s.UpdateUserWithPortalPassword(ctx, id, name, note, enabled, subEntries, nil)
}

// UpdateUserWithPortalPassword 在同一事务更新基本信息、密码和会话，保留门户开关。
func (s *Store) UpdateUserWithPortalPassword(ctx context.Context, id int64, name, note string, enabled bool, subEntries string, hash *string) (User, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, fmt.Errorf("store: begin update user: %w", err)
	}
	defer tx.Rollback()

	now := Now()
	var (
		res sql.Result
	)
	// 同时停用和重置密码时，由 updateUserPortalTx 统一递增凭据版本并吊销会话。
	if subEntries != "" {
		res, err = tx.ExecContext(ctx,
			`UPDATE users SET name = ?, note = ?, enabled = ?, sub_entries = ?, credential_version = CASE WHEN ? = 0 THEN credential_version + 1 ELSE credential_version END, updated_at = ? WHERE id = ?`,
			name, note, boolToInt(enabled), subEntries, boolToInt(enabled || hash != nil), now, id,
		)
	} else {
		res, err = tx.ExecContext(ctx,
			`UPDATE users SET name = ?, note = ?, enabled = ?, credential_version = CASE WHEN ? = 0 THEN credential_version + 1 ELSE credential_version END, updated_at = ? WHERE id = ?`,
			name, note, boolToInt(enabled), boolToInt(enabled || hash != nil), now, id,
		)
	}
	if err != nil {
		if isUniqueErr(err) {
			return User{}, fmt.Errorf("store: update user %d: %w", id, ErrConflict)
		}
		return User{}, fmt.Errorf("store: update user %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return User{}, fmt.Errorf("store: update user rows affected: %w", err)
	}
	if n == 0 {
		return User{}, ErrNotFound
	}

	if hash != nil {
		if err := updateUserPortalTx(ctx, tx, id, nil, hash, false); err != nil {
			return User{}, err
		}
	} else if !enabled {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = ?`, id); err != nil {
			return User{}, fmt.Errorf("store: revoke user sessions on disable %d: %w", id, err)
		}
	}

	if err := syncAllRangeInboundsTx(ctx, tx); err != nil {
		return User{}, err
	}

	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("store: commit update user: %w", err)
	}
	s.InvalidateOnlineIPLimitsCache()
	return s.GetUser(ctx, id)
}

func (s *Store) UpdateUserCredentials(ctx context.Context, id int64, u User) (User, error) {
	now := Now()
	res, err := s.DB.ExecContext(ctx,
		`UPDATE users
		    SET uuid = ?, ss_key = ?, anytls_pass = ?, socks_user = ?, socks_pass = ?, snell_psk = ?, shadowtls_pass = ?, updated_at = ?
		  WHERE id = ?`,
		u.UUID, u.SSKey, u.AnyTLSPass, u.SocksUser, u.SocksPass, u.SnellPSK, u.ShadowTLSPass, now, id,
	)
	if err != nil {
		if isUniqueErr(err) {
			return User{}, fmt.Errorf("store: reset credentials user %d: %w", id, ErrConflict)
		}
		return User{}, fmt.Errorf("store: reset credentials user %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return User{}, fmt.Errorf("store: reset credentials rows affected: %w", err)
	}
	if n == 0 {
		return User{}, ErrNotFound
	}
	return s.GetUser(ctx, id)
}

// InboundSocksAccount 表示某 Socks5 入站下已授权用户的 Socks5 账号信息。
type InboundSocksAccount struct {
	UserID    int64  `json:"user_id"`
	UserName  string `json:"user_name"`
	Enabled   bool   `json:"enabled"`
	SocksUser string `json:"socks_user"`
	SocksPass string `json:"socks_pass"`
}

// UpdateUserSocksCredentials 在单事务内更新用户的 Socks5 用户名/密码（nil 表示保持不变）。
// 若值未发生变化，不写库也不递增任何节点配置版本，返回 changed=false。
// 若发生变更，检查全局不区分大小写唯一性，并仅递增该用户当前有权使用且已启用 Socks5 入站的节点配置版本。
func (s *Store) UpdateUserSocksCredentials(ctx context.Context, id int64, username, password *string) (updated User, changed bool, affectedNodes []int64, err error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, false, nil, fmt.Errorf("store: begin update socks credentials user %d: %w", id, err)
	}
	defer tx.Rollback()

	cur, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, false, nil, ErrNotFound
	}
	if err != nil {
		return User{}, false, nil, fmt.Errorf("store: load user %d for socks credentials: %w", id, err)
	}

	nextUser := cur.SocksUser
	if username != nil {
		nextUser = *username
	}
	nextPass := cur.SocksPass
	if password != nil {
		nextPass = *password
	}

	if nextUser == cur.SocksUser && nextPass == cur.SocksPass {
		return cur, false, nil, nil
	}

	if nextUser != cur.SocksUser {
		var exists int
		err := tx.QueryRowContext(ctx,
			`SELECT 1 FROM users WHERE LOWER(socks_user) = LOWER(?) AND id != ? LIMIT 1`,
			nextUser, id,
		).Scan(&exists)
		if err == nil {
			return User{}, false, nil, fmt.Errorf("store: update socks credentials user %d: %w", id, ErrSocksUserConflict)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return User{}, false, nil, fmt.Errorf("store: check socks_user conflict user %d: %w", id, err)
		}
	}

	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE users SET socks_user = ?, socks_pass = ?, updated_at = ? WHERE id = ?`,
		nextUser, nextPass, now, id,
	)
	if err != nil {
		if isUniqueErr(err) {
			return User{}, false, nil, fmt.Errorf("store: update socks credentials user %d: %w", id, ErrSocksUserConflict)
		}
		return User{}, false, nil, fmt.Errorf("store: update socks credentials user %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return User{}, false, nil, fmt.Errorf("store: update socks credentials rows affected: %w", err)
	}
	if n == 0 {
		return User{}, false, nil, ErrNotFound
	}

	var bumped []int64
	if cur.Enabled {
		rows, err := tx.QueryContext(ctx,
			`SELECT DISTINCT i.node_id
			   FROM inbounds i
			   JOIN nodes n ON n.id = i.node_id
			  WHERE n.enabled = 1
			    AND i.enabled = 1
			    AND i.protocol = 'socks5'
			    AND `+sqlUserAuthorizedForInbound("?", "i")+`
			  ORDER BY i.node_id ASC`,
			id,
		)
		if err != nil {
			return User{}, false, nil, fmt.Errorf("store: query affected socks5 nodes for user %d: %w", id, err)
		}
		var nodeIDs []int64
		for rows.Next() {
			var nid int64
			if err := rows.Scan(&nid); err != nil {
				rows.Close()
				return User{}, false, nil, fmt.Errorf("store: scan affected socks5 node for user %d: %w", id, err)
			}
			nodeIDs = append(nodeIDs, nid)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return User{}, false, nil, fmt.Errorf("store: iterate affected socks5 nodes for user %d: %w", id, err)
		}
		if len(nodeIDs) > 0 {
			bumped, err = bumpNodesRevisionTx(ctx, tx, nodeIDs, now)
			if err != nil {
				return User{}, false, nil, fmt.Errorf("store: bump socks5 nodes revision for user %d: %w", id, err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return User{}, false, nil, fmt.Errorf("store: commit update socks credentials user %d: %w", id, err)
	}

	cur.SocksUser = nextUser
	cur.SocksPass = nextPass
	cur.UpdatedAt = now
	return cur, true, bumped, nil
}

// ListInboundSocksAccounts 返回某 Socks5 入站下当前拥有有效套餐授权的用户 Socks5 账号列表。
func (s *Store) ListInboundSocksAccounts(ctx context.Context, inboundID int64) ([]InboundSocksAccount, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT u.id, u.name, u.enabled, u.socks_user, u.socks_pass
		   FROM users u
		   JOIN inbounds i ON i.id = ?
		  WHERE `+sqlUserAuthorizedForInbound("u.id", "i")+`
		  ORDER BY u.id ASC`,
		inboundID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list socks accounts for inbound %d: %w", inboundID, err)
	}
	defer rows.Close()

	out := make([]InboundSocksAccount, 0)
	for rows.Next() {
		var a InboundSocksAccount
		var enabled int
		if err := rows.Scan(&a.UserID, &a.UserName, &enabled, &a.SocksUser, &a.SocksPass); err != nil {
			return nil, fmt.Errorf("store: scan socks account for inbound %d: %w", inboundID, err)
		}
		a.Enabled = enabled != 0
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate socks accounts for inbound %d: %w", inboundID, err)
	}
	return out, nil
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin delete user %d: %w", id, err)
	}
	defer tx.Rollback()

	upRows, err := tx.QueryContext(ctx, `SELECT DISTINCT inbound_id FROM user_ports WHERE user_id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: query user_ports before delete user %d: %w", id, err)
	}
	var rangeInbIDs []int64
	for upRows.Next() {
		var inbID int64
		if err := upRows.Scan(&inbID); err != nil {
			upRows.Close()
			return err
		}
		rangeInbIDs = append(rangeInbIDs, inbID)
	}
	upRows.Close()
	if err := upRows.Err(); err != nil {
		return err
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete user %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete user rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM access_rules WHERE scope_type = 'user' AND scope_id = ?`, id); err != nil {
		return fmt.Errorf("store: delete access_rules for user %d: %w", id, err)
	}
	if len(rangeInbIDs) > 0 {
		if _, err := bumpRangeRelayNodesForInboundsTx(ctx, tx, rangeInbIDs, Now()); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit delete user %d: %w", id, err)
	}
	s.InvalidateOnlineIPLimitsCache()
	return nil
}

// AffectedNodeIDsForUser 返回所有受该用户变更影响的节点 ID（包含落地节点以及托管端口范围中转的中转节点）。
func (s *Store) AffectedNodeIDsForUser(ctx context.Context, userID int64) ([]int64, error) {
	return s.affectedNodeIDsForUserTx(ctx, s.DB, userID)
}

func (s *Store) affectedNodeIDsForUserTx(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, userID int64) ([]int64, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT node_id FROM (
		    SELECT DISTINCT i.node_id AS node_id
		      FROM inbounds i
		     WHERE `+sqlUserAnyScopeForInbound("?", "i")+`
		    UNION
		    SELECT DISTINCT f.node_id AS node_id
		      FROM forwards f
		      JOIN sub_nodes fsn ON fsn.forward_id = f.id AND fsn.kind = 'relay'
		      JOIN inbounds i ON i.id = fsn.inbound_id
		     WHERE f.port_span > 1
		       AND (
		            `+sqlUserAnyScopeForInbound("?", "i")+`
		            OR EXISTS (
		                 SELECT 1 FROM user_ports up
		                  WHERE up.inbound_id = i.id AND up.user_id = ?
		               )
		           )
		 )
		 ORDER BY node_id ASC`,
		userID, userID, userID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: affected nodes for user %d: %w", userID, err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("store: scan affected node id: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: affected nodes rows: %w", err)
	}
	return ids, nil
}

// TouchUsersLastActive 批量更新活跃用户的 last_active_at（单条 SQL，不逐行 UPDATE）。
func (s *Store) TouchUsersLastActive(ctx context.Context, userIDs []int64, activeAt int64) error {
	if activeAt <= 0 {
		return nil
	}
	uniq := dedupPositiveIDs(userIDs)
	if len(uniq) == 0 {
		return nil
	}
	args := make([]any, 0, len(uniq)+2)
	args = append(args, activeAt)
	args = append(args, int64Args(uniq)...)
	args = append(args, activeAt)
	query := fmt.Sprintf(
		`UPDATE users SET last_active_at = ? WHERE id IN (%s) AND last_active_at < ?`,
		sqlPlaceholders(len(uniq)),
	)
	if _, err := s.DB.ExecContext(ctx, query, args...); err != nil {
		return fmt.Errorf("store: touch users last_active_at: %w", err)
	}
	return nil
}

// UserIDName 是仅含 ID 与名称的轻量用户投影（供 stats/overview 等不需凭据列的查询使用）。
type UserIDName struct {
	ID   int64
	Name string
}

// ListUserIDNames 仅查询所有用户的 id 与 name，避免扫描大量凭据列。
func (s *Store) ListUserIDNames(ctx context.Context) ([]UserIDName, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name FROM users ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list user id names: %w", err)
	}
	defer rows.Close()
	out := make([]UserIDName, 0, 64)
	for rows.Next() {
		var u UserIDName
		if err := rows.Scan(&u.ID, &u.Name); err != nil {
			return nil, fmt.Errorf("store: scan user id name: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
