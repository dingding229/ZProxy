package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	AlertChannelTelegram = "telegram"
	AlertChannelWebhook  = "webhook"

	AlertDeliverySent   = "sent"
	AlertDeliveryFailed = "failed"
)

type AlertChannel struct {
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	Type         string          `json:"type"`
	Enabled      bool            `json:"enabled"`
	ConfigJSON   json.RawMessage `json:"config_json"`
	SecretEnc    string          `json:"-"`
	NeedsReentry bool            `json:"needs_reentry"`
	CreatedAt    int64           `json:"created_at"`
	UpdatedAt    int64           `json:"updated_at"`
}

type AlertRule struct {
	EventType       string          `json:"event_type"`
	Enabled         bool            `json:"enabled"`
	ChannelIDs      []int64         `json:"channel_ids"`
	ThresholdJSON   json.RawMessage `json:"threshold_json"`
	CooldownMinutes int             `json:"cooldown_minutes"`
	UpdatedAt       int64           `json:"updated_at"`
}

type AlertDelivery struct {
	ID          int64           `json:"id"`
	EventType   string          `json:"event_type"`
	Severity    string          `json:"severity"`
	SubjectKind string          `json:"subject_kind"`
	SubjectID   string          `json:"subject_id"`
	SubjectName string          `json:"subject_name"`
	Message     string          `json:"message"`
	PayloadJSON json.RawMessage `json:"payload_json"`
	DedupKey    string          `json:"dedup_key"`
	ChannelID   int64           `json:"channel_id"`
	ChannelName string          `json:"channel_name"`
	ChannelType string          `json:"channel_type"`
	Status      string          `json:"status"`
	Attempts    int             `json:"attempts"`
	Error       string          `json:"error"`
	CreatedAt   int64           `json:"created_at"`
}

type AlertDeliveryFilter struct {
	EventType string
	ChannelID int64
	Status    string
	Limit     int
	Offset    int
}

func (s *Store) ListAlertChannels(ctx context.Context) ([]AlertChannel, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, name, type, enabled, config_json, secret_enc, needs_reentry, created_at, updated_at
		FROM alert_channels
		ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list alert channels: %w", err)
	}
	defer rows.Close()

	out := make([]AlertChannel, 0)
	for rows.Next() {
		ch, err := scanAlertChannel(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan alert channel: %w", err)
		}
		out = append(out, ch)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate alert channels: %w", err)
	}
	return out, nil
}

func (s *Store) GetAlertChannel(ctx context.Context, id int64) (AlertChannel, error) {
	row := s.DB.QueryRowContext(ctx, `
		SELECT id, name, type, enabled, config_json, secret_enc, needs_reentry, created_at, updated_at
		FROM alert_channels
		WHERE id = ?`, id)
	ch, err := scanAlertChannel(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AlertChannel{}, ErrNotFound
		}
		return AlertChannel{}, fmt.Errorf("store: get alert channel %d: %w", id, err)
	}
	return ch, nil
}

func (s *Store) CreateAlertChannel(ctx context.Context, ch AlertChannel) (AlertChannel, error) {
	now := Now()
	cfgRaw := "{}"
	if len(ch.ConfigJSON) > 0 && json.Valid(ch.ConfigJSON) {
		cfgRaw = string(ch.ConfigJSON)
	}
	res, err := s.DB.ExecContext(ctx, `
		INSERT INTO alert_channels (name, type, enabled, config_json, secret_enc, needs_reentry, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ch.Name, ch.Type, boolToInt(ch.Enabled), cfgRaw, ch.SecretEnc, boolToInt(ch.NeedsReentry), now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return AlertChannel{}, ErrConflict
		}
		return AlertChannel{}, fmt.Errorf("store: create alert channel: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return AlertChannel{}, fmt.Errorf("store: create alert channel last id: %w", err)
	}
	return s.GetAlertChannel(ctx, id)
}

func (s *Store) UpdateAlertChannel(ctx context.Context, ch AlertChannel) (AlertChannel, error) {
	now := Now()
	cfgRaw := "{}"
	if len(ch.ConfigJSON) > 0 && json.Valid(ch.ConfigJSON) {
		cfgRaw = string(ch.ConfigJSON)
	}
	res, err := s.DB.ExecContext(ctx, `
		UPDATE alert_channels
		SET name = ?, type = ?, enabled = ?, config_json = ?, secret_enc = ?, needs_reentry = ?, updated_at = ?
		WHERE id = ?`,
		ch.Name, ch.Type, boolToInt(ch.Enabled), cfgRaw, ch.SecretEnc, boolToInt(ch.NeedsReentry), now, ch.ID,
	)
	if err != nil {
		if isUniqueErr(err) {
			return AlertChannel{}, ErrConflict
		}
		return AlertChannel{}, fmt.Errorf("store: update alert channel %d: %w", ch.ID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return AlertChannel{}, ErrNotFound
	}
	return s.GetAlertChannel(ctx, ch.ID)
}

func (s *Store) MarkAlertChannelNeedsReentry(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE alert_channels SET needs_reentry = 1, updated_at = ? WHERE id = ?`,
		Now(), id,
	)
	if err != nil {
		return fmt.Errorf("store: mark alert channel needs_reentry %d: %w", id, err)
	}
	return nil
}

func (s *Store) DeleteAlertChannel(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM alert_channels WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete alert channel %d: %w", id, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanAlertChannel(sc interface{ Scan(dest ...any) error }) (AlertChannel, error) {
	var ch AlertChannel
	var enabled, needsReentry int
	var cfgRaw string
	if err := sc.Scan(
		&ch.ID, &ch.Name, &ch.Type, &enabled, &cfgRaw, &ch.SecretEnc, &needsReentry, &ch.CreatedAt, &ch.UpdatedAt,
	); err != nil {
		return AlertChannel{}, err
	}
	ch.Enabled = enabled != 0
	ch.NeedsReentry = needsReentry != 0
	if cfgRaw == "" || !json.Valid([]byte(cfgRaw)) {
		cfgRaw = "{}"
	}
	ch.ConfigJSON = json.RawMessage(cfgRaw)
	return ch, nil
}

func (s *Store) ListAlertRules(ctx context.Context) ([]AlertRule, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT event_type, enabled, channel_ids_json, threshold_json, cooldown_minutes, updated_at
		FROM alert_rules
		ORDER BY event_type ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list alert rules: %w", err)
	}
	defer rows.Close()

	out := make([]AlertRule, 0)
	for rows.Next() {
		r, err := scanAlertRule(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan alert rule: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate alert rules: %w", err)
	}
	return out, nil
}

func (s *Store) GetAlertRule(ctx context.Context, eventType string) (AlertRule, error) {
	row := s.DB.QueryRowContext(ctx, `
		SELECT event_type, enabled, channel_ids_json, threshold_json, cooldown_minutes, updated_at
		FROM alert_rules
		WHERE event_type = ?`, eventType)
	r, err := scanAlertRule(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AlertRule{}, ErrNotFound
		}
		return AlertRule{}, fmt.Errorf("store: get alert rule %s: %w", eventType, err)
	}
	return r, nil
}

func (s *Store) UpsertAlertRule(ctx context.Context, r AlertRule) (AlertRule, error) {
	now := Now()
	cids := r.ChannelIDs
	if cids == nil {
		cids = []int64{}
	}
	cidsBytes, err := json.Marshal(cids)
	if err != nil {
		return AlertRule{}, fmt.Errorf("store: marshal channel_ids: %w", err)
	}
	threshRaw := "{}"
	if len(r.ThresholdJSON) > 0 && json.Valid(r.ThresholdJSON) {
		threshRaw = string(r.ThresholdJSON)
	}
	_, err = s.DB.ExecContext(ctx, `
		INSERT INTO alert_rules (event_type, enabled, channel_ids_json, threshold_json, cooldown_minutes, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(event_type) DO UPDATE SET
			enabled = excluded.enabled,
			channel_ids_json = excluded.channel_ids_json,
			threshold_json = excluded.threshold_json,
			cooldown_minutes = excluded.cooldown_minutes,
			updated_at = excluded.updated_at`,
		r.EventType, boolToInt(r.Enabled), string(cidsBytes), threshRaw, r.CooldownMinutes, now,
	)
	if err != nil {
		return AlertRule{}, fmt.Errorf("store: upsert alert rule %s: %w", r.EventType, err)
	}
	return s.GetAlertRule(ctx, r.EventType)
}

func scanAlertRule(sc interface{ Scan(dest ...any) error }) (AlertRule, error) {
	var r AlertRule
	var enabled int
	var cidsRaw, threshRaw string
	if err := sc.Scan(&r.EventType, &enabled, &cidsRaw, &threshRaw, &r.CooldownMinutes, &r.UpdatedAt); err != nil {
		return AlertRule{}, err
	}
	r.Enabled = enabled != 0
	r.ChannelIDs = []int64{}
	if cidsRaw != "" {
		_ = json.Unmarshal([]byte(cidsRaw), &r.ChannelIDs)
		if r.ChannelIDs == nil {
			r.ChannelIDs = []int64{}
		}
	}
	if threshRaw == "" || !json.Valid([]byte(threshRaw)) {
		threshRaw = "{}"
	}
	r.ThresholdJSON = json.RawMessage(threshRaw)
	return r, nil
}

func (s *Store) CreateAlertDelivery(ctx context.Context, d AlertDelivery) (int64, error) {
	createdAt := d.CreatedAt
	if createdAt <= 0 {
		createdAt = Now()
	}
	payloadRaw := "{}"
	if len(d.PayloadJSON) > 0 && json.Valid(d.PayloadJSON) {
		payloadRaw = string(d.PayloadJSON)
	}
	res, err := s.DB.ExecContext(ctx, `
		INSERT INTO alert_deliveries (
			event_type, severity, subject_kind, subject_id, subject_name,
			message, payload_json, dedup_key,
			channel_id, channel_name, channel_type,
			status, attempts, error, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.EventType, d.Severity, d.SubjectKind, d.SubjectID, d.SubjectName,
		d.Message, payloadRaw, d.DedupKey,
		d.ChannelID, d.ChannelName, d.ChannelType,
		d.Status, d.Attempts, d.Error, createdAt,
	)
	if err != nil {
		return 0, fmt.Errorf("store: create alert delivery: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: create alert delivery last id: %w", err)
	}
	return id, nil
}

func (s *Store) ListAlertDeliveries(ctx context.Context, f AlertDeliveryFilter) ([]AlertDelivery, int, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	var conds []string
	var args []any
	if f.EventType != "" {
		conds = append(conds, "event_type = ?")
		args = append(args, f.EventType)
	}
	if f.ChannelID > 0 {
		conds = append(conds, "channel_id = ?")
		args = append(args, f.ChannelID)
	}
	if f.Status != "" {
		conds = append(conds, "status = ?")
		args = append(args, f.Status)
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM alert_deliveries "+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count alert deliveries: %w", err)
	}

	q := `SELECT id, event_type, severity, subject_kind, subject_id, subject_name,
		message, payload_json, dedup_key,
		channel_id, channel_name, channel_type,
		status, attempts, error, created_at
		FROM alert_deliveries ` + where + ` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
	qargs := append(append([]any{}, args...), limit, offset)
	rows, err := s.DB.QueryContext(ctx, q, qargs...)
	if err != nil {
		return nil, 0, fmt.Errorf("store: list alert deliveries: %w", err)
	}
	defer rows.Close()

	out := make([]AlertDelivery, 0)
	for rows.Next() {
		var d AlertDelivery
		var payloadRaw string
		if err := rows.Scan(
			&d.ID, &d.EventType, &d.Severity, &d.SubjectKind, &d.SubjectID, &d.SubjectName,
			&d.Message, &payloadRaw, &d.DedupKey,
			&d.ChannelID, &d.ChannelName, &d.ChannelType,
			&d.Status, &d.Attempts, &d.Error, &d.CreatedAt,
		); err != nil {
			return nil, 0, fmt.Errorf("store: scan alert delivery: %w", err)
		}
		if payloadRaw == "" || !json.Valid([]byte(payloadRaw)) {
			payloadRaw = "{}"
		}
		d.PayloadJSON = json.RawMessage(payloadRaw)
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("store: iterate alert deliveries: %w", err)
	}
	return out, total, nil
}

// HasSentAlertDelivery 判断指定 dedup_key 是否已有 status='sent' 的发送记录（用于持久化单次告警去重）。
func (s *Store) HasSentAlertDelivery(ctx context.Context, dedupKey string) (bool, error) {
	if dedupKey == "" {
		return false, nil
	}
	var exists int
	err := s.DB.QueryRowContext(ctx,
		`SELECT 1 FROM alert_deliveries WHERE dedup_key = ? AND status = 'sent' LIMIT 1`,
		dedupKey,
	).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: check sent alert delivery: %w", err)
	}
	return true, nil
}

// CleanupOldAlertDeliveries 删除早于 cutoffUnix 的告警发送历史（默认保留 45 天）。
func (s *Store) CleanupOldAlertDeliveries(ctx context.Context, cutoffUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM alert_deliveries WHERE created_at < ?`, cutoffUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup alert deliveries: %w", err)
	}
	return res.RowsAffected()
}

// CheckAdminLoginIPHistory 查询指定管理员之前是否已有登录记录，以及是否从该 IP 登录过。
func (s *Store) CheckAdminLoginIPHistory(ctx context.Context, username, ip string) (hasPriorLogins bool, seenIP bool, err error) {
	var prior int
	if err := s.DB.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM audit_logs WHERE actor = ? AND action = 'auth.login')`,
		username,
	).Scan(&prior); err != nil {
		return false, false, fmt.Errorf("store: check admin login history: %w", err)
	}
	if prior == 0 {
		return false, false, nil
	}
	var matched int
	if err := s.DB.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM audit_logs WHERE actor = ? AND action = 'auth.login' AND ip = ?)`,
		username, ip,
	).Scan(&matched); err != nil {
		return true, false, fmt.Errorf("store: check admin login ip history: %w", err)
	}
	return true, matched != 0, nil
}
