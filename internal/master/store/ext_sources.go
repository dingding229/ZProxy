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
	RefreshIntervalMin int
	LastFetchAt        int64
	LastStatus         string // ok | error | never
	LastError          string
	NodeCount          int
	SkippedCount       int
	CreatedAt          int64
	UpdatedAt          int64
}

// UserExtCache 表示单个外部代理来源的解析缓存（加密存储）。
type UserExtCache struct {
	SourceID      int64
	FetchedAt     int64
	ParsedJSONEnc string
	ETag          string
}

const extSourceColumns = `id, user_id, kind, name, url_enc, content_enc, ua_mode, enabled, sort,
	options_json, refresh_interval_min, last_fetch_at, last_status, last_error,
	node_count, skipped_count, created_at, updated_at`

func scanExtSource(scan func(...any) error) (UserExtSource, error) {
	var src UserExtSource
	var enabled int
	err := scan(
		&src.ID, &src.UserID, &src.Kind, &src.Name, &src.URLEnc, &src.ContentEnc,
		&src.UAMode, &enabled, &src.Sort, &src.OptionsJSON, &src.RefreshIntervalMin,
		&src.LastFetchAt, &src.LastStatus, &src.LastError,
		&src.NodeCount, &src.SkippedCount, &src.CreatedAt, &src.UpdatedAt,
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
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserExtSource{}, fmt.Errorf("store: begin create user ext source: %w", err)
	}
	defer tx.Rollback()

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
			options_json, refresh_interval_min, last_fetch_at, last_status, last_error,
			node_count, skipped_count, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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

// UpdateUserExtSource 更新指定用户的外部来源配置（保留 last_* 统计字段）。
func (s *Store) UpdateUserExtSource(ctx context.Context, src UserExtSource) (UserExtSource, error) {
	if src.UAMode == "" {
		src.UAMode = ExtSourceUADefault
	}
	if src.OptionsJSON == "" {
		src.OptionsJSON = "{}"
	}
	res, err := s.DB.ExecContext(ctx, `
		UPDATE user_ext_sources
		   SET kind = ?, name = ?, url_enc = ?, content_enc = ?, ua_mode = ?,
		       enabled = ?, options_json = ?, refresh_interval_min = ?, updated_at = ?
		 WHERE id = ? AND user_id = ?`,
		src.Kind, src.Name, src.URLEnc, src.ContentEnc, src.UAMode,
		boolToInt(src.Enabled), src.OptionsJSON, src.RefreshIntervalMin, Now(),
		src.ID, src.UserID,
	)
	if err != nil {
		return UserExtSource{}, fmt.Errorf("store: update user %d ext source %d: %w", src.UserID, src.ID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return UserExtSource{}, ErrNotFound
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

// SaveExtSourceFetchSuccess 在单事务内写入解析缓存并更新来源状态为 ok。
func (s *Store) SaveExtSourceFetchSuccess(ctx context.Context, sourceID int64, fetchedAt int64, parsedJSONEnc, etag string, nodeCount, skippedCount int) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin save ext source %d success: %w", sourceID, err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_ext_cache (source_id, fetched_at, parsed_json_enc, etag)
		VALUES (?, ?, ?, ?)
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

// SaveExtSourceNotModified 在 304 Not Modified 时刷新 fetched_at 与状态，保留既有缓存。
func (s *Store) SaveExtSourceNotModified(ctx context.Context, sourceID int64, fetchedAt int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin save ext source %d 304: %w", sourceID, err)
	}
	defer tx.Rollback()

	_, _ = tx.ExecContext(ctx, `UPDATE user_ext_cache SET fetched_at = ? WHERE source_id = ?`, fetchedAt, sourceID)
	if _, err := tx.ExecContext(ctx, `
		UPDATE user_ext_sources
		   SET last_fetch_at = ?, last_status = ?, last_error = '', updated_at = ?
		 WHERE id = ?`,
		fetchedAt, ExtSourceStatusOK, Now(), sourceID,
	); err != nil {
		return fmt.Errorf("store: update ext source %d 304 status: %w", sourceID, err)
	}
	return tx.Commit()
}

// SaveExtSourceFetchError 记录拉取失败信息，不覆盖已有缓存。
func (s *Store) SaveExtSourceFetchError(ctx context.Context, sourceID int64, fetchedAt int64, errMsg string) error {
	if _, err := s.DB.ExecContext(ctx, `
		UPDATE user_ext_sources
		   SET last_fetch_at = ?, last_status = ?, last_error = ?, updated_at = ?
		 WHERE id = ?`,
		fetchedAt, ExtSourceStatusError, errMsg, Now(), sourceID,
	); err != nil {
		return fmt.Errorf("store: update ext source %d status error: %w", sourceID, err)
	}
	return nil
}

// GetUserExtCache 读取指定来源的加密缓存。
func (s *Store) GetUserExtCache(ctx context.Context, sourceID int64) (UserExtCache, error) {
	var c UserExtCache
	err := s.DB.QueryRowContext(ctx,
		`SELECT source_id, fetched_at, parsed_json_enc, etag FROM user_ext_cache WHERE source_id = ?`,
		sourceID,
	).Scan(&c.SourceID, &c.FetchedAt, &c.ParsedJSONEnc, &c.ETag)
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
		`SELECT source_id, fetched_at, parsed_json_enc, etag FROM user_ext_cache WHERE source_id IN (`+sqlPlaceholders(len(uniq))+`)`,
		int64Args(uniq)...,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list user_ext_cache: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var c UserExtCache
		if err := rows.Scan(&c.SourceID, &c.FetchedAt, &c.ParsedJSONEnc, &c.ETag); err != nil {
			return nil, fmt.Errorf("store: scan user_ext_cache: %w", err)
		}
		out[c.SourceID] = c
	}
	return out, rows.Err()
}

// ListDueURLSources 列出所有需要定时刷新的 URL 类型来源（启用中、用户启用、已到刷新周期）。
func (s *Store) ListDueURLSources(ctx context.Context, now int64, minIntervalMin int, globalEnabled bool) ([]UserExtSource, error) {
	if minIntervalMin < 1 {
		minIntervalMin = 30
	}
	q := `SELECT ` + prefixedExtSourceColumns("s") + `
		FROM user_ext_sources s
		JOIN users u ON u.id = s.user_id
		WHERE s.kind = 'url'
		  AND s.enabled = 1
		  AND u.enabled = 1
		  AND (
		      u.ext_sources_allowed = 'allow'
		      OR (? = 1 AND u.ext_sources_allowed = 'inherit')
		  )
		  AND (
		      s.last_fetch_at = 0
		      OR (? - s.last_fetch_at) >= MAX(s.refresh_interval_min, ?) * 60
		  )
		ORDER BY s.last_fetch_at ASC, s.id ASC
		LIMIT 200`
	rows, err := s.DB.QueryContext(ctx, q, boolToInt(globalEnabled), now, minIntervalMin)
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
		alias + `.last_fetch_at, ` + alias + `.last_status, ` + alias + `.last_error, ` +
		alias + `.node_count, ` + alias + `.skipped_count, ` + alias + `.created_at, ` + alias + `.updated_at`
}
