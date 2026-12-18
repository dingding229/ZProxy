package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

const (
	ExtSourceKindURL    = "url"
	ExtSourceKindManual = "manual"

	ExtSourceStatusOK    = "ok"
	ExtSourceStatusError = "error"
	ExtSourceStatusNever = "never"

	ExtSourceUADefault = "default"
	ExtSourceUAClash   = "clash"

	ExtSourcesAllowedInherit = "inherit"
	ExtSourcesAllowedAllow   = "allow"
	ExtSourcesAllowedDeny    = "deny"

	ExtMergePositionBefore = "before"
	ExtMergePositionAfter  = "after"
)

// ErrExtSourcesLimitExceeded 表示用户已创建的外部来源数量达到上限。
var ErrExtSourcesLimitExceeded = errors.New("store: user ext sources limit exceeded")

// UserExtSource 表示用户门户中配置的单个外部代理来源（URL 或手动节点）。
type UserExtSource struct {
	ID                 int64
	UserID             int64
	Kind               string // url | manual
	Name               string
	URLEnc             string
	ContentEnc         string
	UAMode             string // default | clash
	Enabled            bool
	Sort               int
	OptionsJSON        string
	RemovedJSON        string
	ResetRemoved       bool // 仅编辑手动内容时使用
	RefreshIntervalMin int
	ConfigGen          int64
	LastFetchAt        int64
	LastStatus         string // ok | error | never
	LastError          string
	NodeCount          int
	SkippedCount       int
	CreatedAt          int64
	UpdatedAt          int64
}

// UserExtCache 表示单个外部代理来源的解析缓存（原始解析结果 + 流水线处理后结果，均加密存储）。
type UserExtCache struct {
	SourceID      int64
	FetchedAt     int64
	RawJSONEnc    string
	ParsedJSONEnc string
	ConfigGen     int64
	ETag          string
}

const extSourceColumns = `id, user_id, kind, name, url_enc, content_enc, ua_mode, enabled, sort,
	options_json, refresh_interval_min, config_gen, last_fetch_at, last_status, last_error,
	node_count, skipped_count, created_at, updated_at, removed_json`

func scanExtSource(scan func(...any) error) (UserExtSource, error) {
	var src UserExtSource
	var enabled int
	err := scan(
		&src.ID, &src.UserID, &src.Kind, &src.Name, &src.URLEnc, &src.ContentEnc,
		&src.UAMode, &enabled, &src.Sort, &src.OptionsJSON, &src.RefreshIntervalMin,
		&src.ConfigGen, &src.LastFetchAt, &src.LastStatus, &src.LastError,
		&src.NodeCount, &src.SkippedCount, &src.CreatedAt, &src.UpdatedAt, &src.RemovedJSON,
	)
	if err != nil {
		return UserExtSource{}, err
	}
	src.Enabled = enabled != 0
	if src.UAMode == "" {
		src.UAMode = ExtSourceUADefault
	}
	if src.OptionsJSON == "" {
		src.OptionsJSON = "{}"
	}
	if src.LastStatus == "" {
		src.LastStatus = ExtSourceStatusNever
	}
	if src.ConfigGen <= 0 {
		src.ConfigGen = 1
	}
	return src, nil
}

// ValidExtSourcesAllowed 校验用户级外部来源权限取值。
func ValidExtSourcesAllowed(v string) bool {
	return v == ExtSourcesAllowedInherit || v == ExtSourcesAllowedAllow || v == ExtSourcesAllowedDeny
}

// ValidExtMergePosition 校验外部节点合并位置取值。
func ValidExtMergePosition(v string) bool {
	return v == ExtMergePositionBefore || v == ExtMergePositionAfter
}

// UpdateUserExtSourcesAllowed 由管理员更新单个用户的外部来源权限覆盖。
func (s *Store) UpdateUserExtSourcesAllowed(ctx context.Context, userID int64, allowed string) (User, error) {
	if !ValidExtSourcesAllowed(allowed) {
		return User{}, fmt.Errorf("store: invalid ext_sources_allowed %q", allowed)
	}
	res, err := s.DB.ExecContext(ctx,
		`UPDATE users SET ext_sources_allowed = ?, updated_at = ? WHERE id = ?`,
		allowed, Now(), userID,
	)
	if err != nil {
		return User{}, fmt.Errorf("store: update user %d ext_sources_allowed: %w", userID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return User{}, ErrNotFound
	}
	return s.GetUser(ctx, userID)
}

// UpdateUserExtMergeSettings 由用户门户更新本人的外部订阅合并开关与位置。
func (s *Store) UpdateUserExtMergeSettings(ctx context.Context, userID int64, mergeEnabled *bool, mergePosition *string) (User, error) {
	cur, err := s.GetUser(ctx, userID)
	if err != nil {
		return User{}, err
	}
	enabled := cur.ExtMergeEnabled
	if mergeEnabled != nil {
		enabled = *mergeEnabled
	}
	pos := cur.ExtMergePosition
	if mergePosition != nil {
		if !ValidExtMergePosition(*mergePosition) {
			return User{}, fmt.Errorf("store: invalid ext_merge_position %q", *mergePosition)
		}
		pos = *mergePosition
	}
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE users SET ext_merge_enabled = ?, ext_merge_position = ?, updated_at = ? WHERE id = ?`,
		boolToInt(enabled), pos, Now(), userID,
	); err != nil {
		return User{}, fmt.Errorf("store: update user %d ext merge settings: %w", userID, err)
	}
	return s.GetUser(ctx, userID)
}

// ListUserExtSources 按 sort ASC, id ASC 列出指定用户的全部外部来源。
func (s *Store) ListUserExtSources(ctx context.Context, userID int64) ([]UserExtSource, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+extSourceColumns+` FROM user_ext_sources WHERE user_id = ? ORDER BY sort ASC, id ASC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list user %d ext sources: %w", userID, err)
	}
	defer rows.Close()
	out := make([]UserExtSource, 0)
	for rows.Next() {
		src, err := scanExtSource(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan user ext source: %w", err)
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

// CountUserExtSources 返回指定用户已创建的外部来源总数。
func (s *Store) CountUserExtSources(ctx context.Context, userID int64) (int, error) {
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_ext_sources WHERE user_id = ?`, userID).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count user %d ext sources: %w", userID, err)
	}
	return n, nil
}

// GetUserExtSource 按 id 与 user_id 获取单条外部来源（严格用户隔离）。
func (s *Store) GetUserExtSource(ctx context.Context, userID, id int64) (UserExtSource, error) {
	src, err := scanExtSource(s.DB.QueryRowContext(ctx,
		`SELECT `+extSourceColumns+` FROM user_ext_sources WHERE id = ? AND user_id = ?`,
		id, userID,
	).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return UserExtSource{}, ErrNotFound
	}
	if err != nil {
		return UserExtSource{}, fmt.Errorf("store: get user %d ext source %d: %w", userID, id, err)
	}
	return src, nil
}

// GetExtSourceByID 按主键获取单条外部来源（仅限后台调度任务内部使用）。
func (s *Store) GetExtSourceByID(ctx context.Context, id int64) (UserExtSource, error) {
	src, err := scanExtSource(s.DB.QueryRowContext(ctx,
		`SELECT `+extSourceColumns+` FROM user_ext_sources WHERE id = ?`,
		id,
	).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return UserExtSource{}, ErrNotFound
	}
	if err != nil {
		return UserExtSource{}, fmt.Errorf("store: get ext source %d: %w", id, err)
	}
	return src, nil
}

// CreateUserExtSource 创建新的用户外部来源，自动分配末尾 sort（max+10）。
func (s *Store) CreateUserExtSource(ctx context.Context, src UserExtSource) (UserExtSource, error) {
	return s.CreateUserExtSourceWithLimit(ctx, src, 0)
}

// CreateUserExtSourceWithLimit 在同一写事务内原子校验数量上限（maxSources > 0 时）并创建来源（CT06）。
func (s *Store) CreateUserExtSourceWithLimit(ctx context.Context, src UserExtSource, maxSources int) (UserExtSource, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserExtSource{}, fmt.Errorf("store: begin create user ext source: %w", err)
	}
	defer tx.Rollback()

	if maxSources > 0 {
		var curCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_ext_sources WHERE user_id = ?`, src.UserID).Scan(&curCount); err != nil {
			return UserExtSource{}, fmt.Errorf("store: count user ext sources: %w", err)
		}
		if curCount >= maxSources {
			return UserExtSource{}, ErrExtSourcesLimitExceeded
		}
	}

	var maxSort int
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(sort), 0) FROM user_ext_sources WHERE user_id = ?`,
		src.UserID,
	).Scan(&maxSort); err != nil {
		return UserExtSource{}, fmt.Errorf("store: query max ext source sort: %w", err)
	}
	now := Now()
	if src.UAMode == "" {
		src.UAMode = ExtSourceUADefault
	}
	if src.OptionsJSON == "" {
		src.OptionsJSON = "{}"
	}
	if src.LastStatus == "" {
		src.LastStatus = ExtSourceStatusNever
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO user_ext_sources (
			user_id, kind, name, url_enc, content_enc, ua_mode, enabled, sort,
			options_json, refresh_interval_min, config_gen, last_fetch_at, last_status, last_error,
			node_count, skipped_count, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)`,
		src.UserID, src.Kind, src.Name, src.URLEnc, src.ContentEnc, src.UAMode,
		boolToInt(src.Enabled), maxSort+10, src.OptionsJSON, src.RefreshIntervalMin,
		src.LastFetchAt, src.LastStatus, src.LastError, src.NodeCount, src.SkippedCount,
		now, now,
	)
	if err != nil {
		return UserExtSource{}, fmt.Errorf("store: insert user ext source: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return UserExtSource{}, fmt.Errorf("store: user ext source last insert id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return UserExtSource{}, fmt.Errorf("store: commit create user ext source: %w", err)
	}
	return s.GetUserExtSource(ctx, src.UserID, id)
}

// UpdateUserExtSource 更新指定用户的外部来源配置；
// bumpConfigGen=true 时递增 config_gen；
// clearIdentityCache=true（URL 或类型变化，D05）时立即删除旧缓存并重置节点计数与状态，避免旧身份节点继续输出；
// clearUpstreamRaw=true（同 URL 仅 UA 变化）时清空 ETag 与 raw_json_enc。
func (s *Store) UpdateUserExtSource(ctx context.Context, src UserExtSource, bumpConfigGen, clearIdentityCache, clearUpstreamRaw bool) (UserExtSource, error) {
	if src.UAMode == "" {
		src.UAMode = ExtSourceUADefault
	}
	if src.OptionsJSON == "" {
		src.OptionsJSON = "{}"
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserExtSource{}, fmt.Errorf("store: begin update user %d ext source %d: %w", src.UserID, src.ID, err)
	}
	defer tx.Rollback()

	genInc := 0
	if bumpConfigGen {
		genInc = 1
	}
	now := Now()
	var res sql.Result
	if clearIdentityCache {
		res, err = tx.ExecContext(ctx, `
			UPDATE user_ext_sources
			   SET kind = ?, name = ?, url_enc = ?, content_enc = ?, ua_mode = ?,
			       enabled = ?, options_json = ?, refresh_interval_min = ?,
			       last_fetch_at = 0, last_status = ?, last_error = '',
			       node_count = 0, skipped_count = 0,
			       config_gen = config_gen + ?, updated_at = ?
			 WHERE id = ? AND user_id = ? AND (? = 0 OR config_gen = ?)`,
			src.Kind, src.Name, src.URLEnc, src.ContentEnc, src.UAMode,
			boolToInt(src.Enabled), src.OptionsJSON, src.RefreshIntervalMin,
			ExtSourceStatusNever,
			genInc, now, src.ID, src.UserID, src.ConfigGen, src.ConfigGen,
		)
	} else {
		res, err = tx.ExecContext(ctx, `
			UPDATE user_ext_sources
			   SET kind = ?, name = ?, url_enc = ?, content_enc = ?, ua_mode = ?,
			       enabled = ?, options_json = ?, refresh_interval_min = ?,
			       config_gen = config_gen + ?, updated_at = ?
			 WHERE id = ? AND user_id = ? AND (? = 0 OR config_gen = ?)`,
			src.Kind, src.Name, src.URLEnc, src.ContentEnc, src.UAMode,
			boolToInt(src.Enabled), src.OptionsJSON, src.RefreshIntervalMin,
			genInc, now, src.ID, src.UserID, src.ConfigGen, src.ConfigGen,
		)
	}
	if err != nil {
		return UserExtSource{}, fmt.Errorf("store: update user %d ext source %d: %w", src.UserID, src.ID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return UserExtSource{}, ErrNotFound
	}
	if clearIdentityCache || src.ResetRemoved {
		if _, err := tx.ExecContext(ctx, `UPDATE user_ext_sources SET removed_json='[]', original_content_enc='' WHERE id=? AND user_id=?`, src.ID, src.UserID); err != nil {
			return UserExtSource{}, fmt.Errorf("store: reset removed nodes: %w", err)
		}
	}
	if clearIdentityCache {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_ext_cache WHERE source_id = ?`, src.ID); err != nil {
			return UserExtSource{}, fmt.Errorf("store: delete old identity cache for ext source %d: %w", src.ID, err)
		}
	} else if clearUpstreamRaw {
		if _, err := tx.ExecContext(ctx,
			`UPDATE user_ext_cache SET etag = '', raw_json_enc = '', config_gen = 0 WHERE source_id = ?`,
			src.ID,
		); err != nil {
			return UserExtSource{}, fmt.Errorf("store: clear upstream cache for ext source %d: %w", src.ID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return UserExtSource{}, fmt.Errorf("store: commit update user %d ext source %d: %w", src.UserID, src.ID, err)
	}
	return s.GetUserExtSource(ctx, src.UserID, src.ID)
}

// DeleteUserExtSource 删除指定用户的外部来源（级联删除缓存）。
func (s *Store) DeleteUserExtSource(ctx context.Context, userID, id int64) error {
	res, err := s.DB.ExecContext(ctx,
		`DELETE FROM user_ext_sources WHERE id = ? AND user_id = ?`,
		id, userID,
	)
	if err != nil {
		return fmt.Errorf("store: delete user %d ext source %d: %w", userID, id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ReorderUserExtSources 在单个事务内按传入 ids 顺序重排指定用户的外部来源，并规范化 sort 为 10, 20, 30...。
func (s *Store) ReorderUserExtSources(ctx context.Context, userID int64, ids []int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin reorder user %d ext sources: %w", userID, err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx,
		`SELECT id FROM user_ext_sources WHERE user_id = ? ORDER BY sort ASC, id ASC`,
		userID,
	)
	if err != nil {
		return fmt.Errorf("store: list user %d ext source ids: %w", userID, err)
	}
	owned := make(map[int64]struct{})
	existingOrder := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		owned[id] = struct{}{}
		existingOrder = append(existingOrder, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	seen := make(map[int64]struct{}, len(existingOrder))
	finalOrder := make([]int64, 0, len(existingOrder))
	for _, id := range ids {
		if _, ok := owned[id]; !ok {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		finalOrder = append(finalOrder, id)
	}
	for _, id := range existingOrder {
		if _, dup := seen[id]; !dup {
			finalOrder = append(finalOrder, id)
		}
	}

	now := Now()
	for idx, id := range finalOrder {
		if _, err := tx.ExecContext(ctx,
			`UPDATE user_ext_sources SET sort = ?, updated_at = ? WHERE id = ? AND user_id = ?`,
			(idx+1)*10, now, id, userID,
		); err != nil {
			return fmt.Errorf("store: update ext source %d sort: %w", id, err)
		}
	}
	return tx.Commit()
}

// SaveExtSourceFetchSuccess 在单事务内写入解析缓存并更新来源状态为 ok（供迁移/单测兼容调用）。
func (s *Store) SaveExtSourceFetchSuccess(ctx context.Context, sourceID int64, fetchedAt int64, parsedJSONEnc, etag string, nodeCount, skippedCount int) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin save ext source %d success: %w", sourceID, err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_ext_cache (source_id, fetched_at, raw_json_enc, parsed_json_enc, config_gen, etag)
		VALUES (?, ?, '', ?, 1, ?)
		ON CONFLICT(source_id) DO UPDATE SET
			fetched_at = excluded.fetched_at,
			parsed_json_enc = excluded.parsed_json_enc,
			etag = excluded.etag`,
		sourceID, fetchedAt, parsedJSONEnc, etag,
	); err != nil {
		return fmt.Errorf("store: upsert user_ext_cache %d: %w", sourceID, err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE user_ext_sources
		   SET last_fetch_at = ?, last_status = ?, last_error = '',
		       node_count = ?, skipped_count = ?, updated_at = ?
		 WHERE id = ?`,
		fetchedAt, ExtSourceStatusOK, nodeCount, skippedCount, Now(), sourceID,
	); err != nil {
		return fmt.Errorf("store: update ext source %d status ok: %w", sourceID, err)
	}
	return tx.Commit()
}

// SaveExtSourceFetchSuccessIfMatch 按 (dbInstID, userID, sourceID, expectedGen) 四重条件原子提交拉取与解析结果（CS02/C06/C08）。
// 若数据库已恢复或来源已被编辑/删除导致代次不匹配，返回 (false, nil) 并丢弃过期结果。
func (s *Store) SaveExtSourceFetchSuccessIfMatch(
	ctx context.Context,
	dbInstID string,
	userID, sourceID, expectedGen, fetchedAt int64,
	rawJSONEnc, parsedJSONEnc, etag string,
	nodeCount, skippedCount int,
) (bool, error) {
	if dbInstID != "" && s.CurrentDBInstanceID() != dbInstID {
		return false, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: begin save ext source %d success: %w", sourceID, err)
	}
	defer tx.Rollback()

	if dbInstID != "" && s.CurrentDBInstanceID() != dbInstID {
		return false, nil
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE user_ext_sources
		   SET last_fetch_at = ?, last_status = ?, last_error = '',
		       node_count = ?, skipped_count = ?, updated_at = ?
		 WHERE id = ? AND user_id = ? AND config_gen = ?`,
		fetchedAt, ExtSourceStatusOK, nodeCount, skippedCount, Now(),
		sourceID, userID, expectedGen,
	)
	if err != nil {
		return false, fmt.Errorf("store: conditional update ext source %d ok: %w", sourceID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_ext_cache (source_id, fetched_at, raw_json_enc, parsed_json_enc, config_gen, etag)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(source_id) DO UPDATE SET
			fetched_at = excluded.fetched_at,
			raw_json_enc = excluded.raw_json_enc,
			parsed_json_enc = excluded.parsed_json_enc,
			config_gen = excluded.config_gen,
			etag = excluded.etag`,
		sourceID, fetchedAt, rawJSONEnc, parsedJSONEnc, expectedGen, etag,
	); err != nil {
		return false, fmt.Errorf("store: upsert user_ext_cache %d: %w", sourceID, err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store: commit save ext source %d success: %w", sourceID, err)
	}
	return true, nil
}

// SaveExtSourceReprocessedIfMatch 在 304 或仅修改处理选项时，保留既有 raw_json_enc 与 etag，仅原子更新处理后缓存与 config_gen（C06/D06）。
// updateFetchTime=false 时（纯本地选项重处理）不覆盖上游拉取时间 last_fetch_at。
func (s *Store) SaveExtSourceReprocessedIfMatch(
	ctx context.Context,
	dbInstID string,
	userID, sourceID, expectedGen, fetchedAt int64,
	parsedJSONEnc string,
	nodeCount, skippedCount int,
	updateFetchTime bool,
) (bool, error) {
	if dbInstID != "" && s.CurrentDBInstanceID() != dbInstID {
		return false, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: begin reprocess ext source %d: %w", sourceID, err)
	}
	defer tx.Rollback()

	if dbInstID != "" && s.CurrentDBInstanceID() != dbInstID {
		return false, nil
	}
	var res sql.Result
	if updateFetchTime {
		res, err = tx.ExecContext(ctx, `
			UPDATE user_ext_sources
			   SET last_fetch_at = ?, last_status = ?, last_error = '',
			       node_count = ?, skipped_count = ?
			 WHERE id = ? AND user_id = ? AND config_gen = ?`,
			fetchedAt, ExtSourceStatusOK, nodeCount, skippedCount,
			sourceID, userID, expectedGen,
		)
	} else {
		res, err = tx.ExecContext(ctx, `
			UPDATE user_ext_sources
			   SET last_status = ?, last_error = '',
			       node_count = ?, skipped_count = ?
			 WHERE id = ? AND user_id = ? AND config_gen = ?`,
			ExtSourceStatusOK, nodeCount, skippedCount,
			sourceID, userID, expectedGen,
		)
	}
	if err != nil {
		return false, fmt.Errorf("store: conditional update ext source %d reprocessed: %w", sourceID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE user_ext_cache
		   SET parsed_json_enc = ?, config_gen = ?
		 WHERE source_id = ?`,
		parsedJSONEnc, expectedGen, sourceID,
	); err != nil {
		return false, fmt.Errorf("store: update reprocessed cache %d: %w", sourceID, err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store: commit reprocess ext source %d: %w", sourceID, err)
	}
	return true, nil
}

// SaveExtSourceFetchErrorIfMatch 按 (dbInstID, userID, sourceID, expectedGen) 条件记录拉取/解析失败，绝不覆盖已有缓存（CS02/C07/C08/D06）。
// 注意：不修改 updated_at（保留配置变更时间），确保 last_fetch_at >= updated_at 以便调度退避生效。
func (s *Store) SaveExtSourceFetchErrorIfMatch(
	ctx context.Context,
	dbInstID string,
	userID, sourceID, expectedGen, fetchedAt int64,
	errMsg string,
) (bool, error) {
	if dbInstID != "" && s.CurrentDBInstanceID() != dbInstID {
		return false, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: begin save ext source %d error: %w", sourceID, err)
	}
	defer tx.Rollback()

	if dbInstID != "" && s.CurrentDBInstanceID() != dbInstID {
		return false, nil
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE user_ext_sources
		   SET last_fetch_at = ?, last_status = ?, last_error = ?
		 WHERE id = ? AND user_id = ? AND config_gen = ?`,
		fetchedAt, ExtSourceStatusError, errMsg,
		sourceID, userID, expectedGen,
	)
	if err != nil {
		return false, fmt.Errorf("store: conditional update ext source %d error: %w", sourceID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store: commit save ext source %d error: %w", sourceID, err)
	}
	return true, nil
}

// GetUserExtProcessedCache 仅读取处理后缓存字段（不加载 raw_json_enc，供普通订阅输出使用，D07）。
func (s *Store) GetUserExtProcessedCache(ctx context.Context, sourceID int64) (UserExtCache, error) {
	var c UserExtCache
	err := s.DB.QueryRowContext(ctx,
		`SELECT source_id, fetched_at, parsed_json_enc, config_gen FROM user_ext_cache WHERE source_id = ?`,
		sourceID,
	).Scan(&c.SourceID, &c.FetchedAt, &c.ParsedJSONEnc, &c.ConfigGen)
	if errors.Is(err, sql.ErrNoRows) {
		return UserExtCache{}, ErrNotFound
	}
	if err != nil {
		return UserExtCache{}, fmt.Errorf("store: get processed user_ext_cache %d: %w", sourceID, err)
	}
	return c, nil
}

// GetUserExtCache 读取指定来源的加密缓存。
func (s *Store) GetUserExtCache(ctx context.Context, sourceID int64) (UserExtCache, error) {
	var c UserExtCache
	err := s.DB.QueryRowContext(ctx,
		`SELECT source_id, fetched_at, raw_json_enc, parsed_json_enc, config_gen, etag FROM user_ext_cache WHERE source_id = ?`,
		sourceID,
	).Scan(&c.SourceID, &c.FetchedAt, &c.RawJSONEnc, &c.ParsedJSONEnc, &c.ConfigGen, &c.ETag)
	if errors.Is(err, sql.ErrNoRows) {
		return UserExtCache{}, ErrNotFound
	}
	if err != nil {
		return UserExtCache{}, fmt.Errorf("store: get user_ext_cache %d: %w", sourceID, err)
	}
	return c, nil
}

// ListUserExtCachesBySourceIDs 批量读取多个来源的加密缓存。
func (s *Store) ListUserExtCachesBySourceIDs(ctx context.Context, sourceIDs []int64) (map[int64]UserExtCache, error) {
	uniq := dedupPositiveIDs(sourceIDs)
	out := make(map[int64]UserExtCache, len(uniq))
	if len(uniq) == 0 {
		return out, nil
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT source_id, fetched_at, raw_json_enc, parsed_json_enc, config_gen, etag FROM user_ext_cache WHERE source_id IN (`+sqlPlaceholders(len(uniq))+`)`,
		int64Args(uniq)...,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list user_ext_cache: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var c UserExtCache
		if err := rows.Scan(&c.SourceID, &c.FetchedAt, &c.RawJSONEnc, &c.ParsedJSONEnc, &c.ConfigGen, &c.ETag); err != nil {
			return nil, fmt.Errorf("store: scan user_ext_cache: %w", err)
		}
		out[c.SourceID] = c
	}
	return out, rows.Err()
}

// ListDueURLSources 列出所有需要定时刷新的 URL 类型来源（启用中、用户启用、已到刷新周期或配置变更后尚未尝试，D06）。
// 失败后的来源（last_status='error' 且 last_fetch_at >= updated_at）至少遵守 minIntervalMin，并由调度层进一步做指数退避。
func (s *Store) ListDueURLSources(ctx context.Context, now int64, minIntervalMin int, globalEnabled bool) ([]UserExtSource, error) {
	if minIntervalMin < 1 {
		minIntervalMin = 30
	}
	q := `SELECT ` + prefixedExtSourceColumns("s") + `
		FROM user_ext_sources s
		JOIN users u ON u.id = s.user_id
		LEFT JOIN user_ext_cache c ON c.source_id = s.id
		WHERE s.kind = 'url'
		  AND s.enabled = 1
		  AND u.enabled = 1
		  AND (
		      u.ext_sources_allowed = 'allow'
		      OR (? = 1 AND u.ext_sources_allowed = 'inherit')
		  )
		  AND (
		      s.last_fetch_at = 0
		      OR (COALESCE(c.config_gen, 0) != s.config_gen AND s.last_fetch_at < s.updated_at)
		      OR (s.last_status = 'error' AND (? - s.last_fetch_at) >= ? * 60)
		      OR (s.last_status != 'error' AND (? - s.last_fetch_at) >= MAX(s.refresh_interval_min, ?) * 60)
		  )
		ORDER BY s.last_fetch_at ASC, s.id ASC
		LIMIT 200`
	rows, err := s.DB.QueryContext(ctx, q, boolToInt(globalEnabled), now, minIntervalMin, now, minIntervalMin)
	if err != nil {
		return nil, fmt.Errorf("store: list due ext sources: %w", err)
	}
	defer rows.Close()
	out := make([]UserExtSource, 0)
	for rows.Next() {
		src, err := scanExtSource(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan due ext source: %w", err)
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

func prefixedExtSourceColumns(alias string) string {
	return alias + `.id, ` + alias + `.user_id, ` + alias + `.kind, ` + alias + `.name, ` +
		alias + `.url_enc, ` + alias + `.content_enc, ` + alias + `.ua_mode, ` + alias + `.enabled, ` +
		alias + `.sort, ` + alias + `.options_json, ` + alias + `.refresh_interval_min, ` +
		alias + `.config_gen, ` + alias + `.last_fetch_at, ` + alias + `.last_status, ` + alias + `.last_error, ` +
		alias + `.node_count, ` + alias + `.skipped_count, ` + alias + `.created_at, ` + alias + `.updated_at, ` + alias + `.removed_json`
}

// GetManualOriginal 单独读取恢复副本，订阅热路径不加载它。
func (s *Store) GetManualOriginal(ctx context.Context, src UserExtSource) (string, error) {
	var enc string
	err := s.DB.QueryRowContext(ctx, `SELECT original_content_enc FROM user_ext_sources WHERE user_id=? AND id=? AND config_gen=?`, src.UserID, src.ID, src.ConfigGen).Scan(&enc)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: read manual recovery content: %w", err)
	}
	return enc, nil
}

// SaveExtNodeEdit 原子替换内容、排除键与两级缓存，不改上游拉取时间或 ETag。
func (s *Store) SaveExtNodeEdit(ctx context.Context, instance string, src UserExtSource, original string, cache UserExtCache) (bool, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: begin external node edit: %w", err)
	}
	defer tx.Rollback()
	if s.CurrentDBInstanceID() != instance {
		return false, nil
	}
	r, err := tx.ExecContext(ctx, `UPDATE user_ext_sources SET content_enc=?,original_content_enc=?,removed_json=?,node_count=?,skipped_count=?,config_gen=config_gen+1,updated_at=? WHERE user_id=? AND id=? AND config_gen=?`, src.ContentEnc, original, src.RemovedJSON, src.NodeCount, src.SkippedCount, Now(), src.UserID, src.ID, src.ConfigGen)
	if err != nil {
		return false, fmt.Errorf("store: update removed external nodes: %w", err)
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	r, err = tx.ExecContext(ctx, `UPDATE user_ext_cache SET raw_json_enc=?,parsed_json_enc=?,config_gen=? WHERE source_id=? AND config_gen=?`, cache.RawJSONEnc, cache.ParsedJSONEnc, src.ConfigGen+1, src.ID, cache.ConfigGen)
	if err != nil {
		return false, fmt.Errorf("store: update external node cache: %w", err)
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store: commit external node edit: %w", err)
	}
	return true, nil
}
