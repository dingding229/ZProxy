package store

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"zproxy/internal/wire"
)

const (
	SettingTrafficHourlyKeepDays = "traffic_hourly_keep_days"
	SettingTrafficDailyKeepDays  = "traffic_daily_keep_days"
	SettingUserIPDailyKeepDays   = "user_ip_daily_keep_days"

	DefaultTrafficHourlyKeepDays = 90
	DefaultTrafficDailyKeepDays  = 730
	DefaultUserIPDailyKeepDays   = 180

	maxIPsPerUserReport = 256
)

// TrafficRetentionConfig 保存流量明细保留天数配置。
type TrafficRetentionConfig struct {
	HourlyKeepDays      int `json:"traffic_hourly_keep_days"`
	DailyKeepDays       int `json:"traffic_daily_keep_days"`
	UserIPDailyKeepDays int `json:"user_ip_daily_keep_days"`
}

// LoadTrafficRetention 从 settings 读取保留策略（未设置或非法值使用默认值）。
func (s *Store) LoadTrafficRetention(ctx context.Context) TrafficRetentionConfig {
	cfg := TrafficRetentionConfig{
		HourlyKeepDays:      DefaultTrafficHourlyKeepDays,
		DailyKeepDays:       DefaultTrafficDailyKeepDays,
		UserIPDailyKeepDays: DefaultUserIPDailyKeepDays,
	}
	if raw, err := s.GetSetting(ctx, SettingTrafficHourlyKeepDays); err == nil && raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 7 && v <= 3650 {
			cfg.HourlyKeepDays = v
		}
	}
	if raw, err := s.GetSetting(ctx, SettingTrafficDailyKeepDays); err == nil && raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 30 && v <= 3650 {
			cfg.DailyKeepDays = v
		}
	}
	if raw, err := s.GetSetting(ctx, SettingUserIPDailyKeepDays); err == nil && raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 7 && v <= 3650 {
			cfg.UserIPDailyKeepDays = v
		}
	}
	return cfg
}

// ---------- 入库 ----------

func normalizeClientIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap().String()
	}
	return ""
}

// UpsertUserIPDaily 将 TrafficReport.Online[].IPs 去重聚合写入 user_ip_daily。
func (s *Store) UpsertUserIPDaily(ctx context.Context, reportTime int64, online []wire.OnlineUser, loc *time.Location) error {
	if len(online) == 0 {
		return nil
	}
	loc = defaultLocation(loc)
	if reportTime <= 0 {
		reportTime = Now()
	}
	dayStart := DayStartUnix(reportTime, loc)

	type entry struct {
		userID   int64
		ip       string
		maxConns int
	}
	var entries []entry
	for _, u := range online {
		if u.UserID <= 0 || len(u.IPs) == 0 {
			continue
		}
		conns := u.Conns
		if conns < 1 {
			conns = 1
		}
		seen := make(map[string]struct{}, len(u.IPs))
		for _, rawIP := range u.IPs {
			ip := normalizeClientIP(rawIP)
			if ip == "" {
				continue
			}
			if _, dup := seen[ip]; dup {
				continue
			}
			seen[ip] = struct{}{}
			entries = append(entries, entry{userID: u.UserID, ip: ip, maxConns: conns})
			if len(seen) >= maxIPsPerUserReport {
				break
			}
		}
	}
	if len(entries) == 0 {
		return nil
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin upsert user_ip_daily: %w", err)
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO user_ip_daily (user_id, day, ip, first_seen, last_seen, max_conns)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(user_id, day, ip) DO UPDATE SET
		   first_seen = MIN(first_seen, excluded.first_seen),
		   last_seen  = MAX(last_seen, excluded.last_seen),
		   max_conns  = MAX(max_conns, excluded.max_conns)`,
	)
	if err != nil {
		return fmt.Errorf("store: prepare upsert user_ip_daily: %w", err)
	}
	defer stmt.Close()

	for _, e := range entries {
		if _, err := stmt.ExecContext(ctx, e.userID, dayStart, e.ip, reportTime, reportTime, e.maxConns); err != nil {
			return fmt.Errorf("store: upsert user_ip_daily: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit user_ip_daily: %w", err)
	}
	return nil
}

// IngestTrafficPeaks 将 TrafficItem.PeakUpBps / PeakDownBps 按 max 合并写入 traffic_peak_hourly。
// 旧 Agent 峰值为 0 时直接跳过，完全兼容。
func (s *Store) IngestTrafficPeaks(ctx context.Context, nodeID int64, reportTime int64, items []wire.TrafficItem) error {
	if len(items) == 0 {
		return nil
	}
	hasPeak := false
	for _, it := range items {
		if it.PeakUpBps > 0 || it.PeakDownBps > 0 {
			hasPeak = true
			break
		}
	}
	if !hasPeak {
		return nil
	}
	if reportTime <= 0 {
		reportTime = Now()
	}
	hourStart := HourStartUnix(reportTime)

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin ingest traffic peaks: %w", err)
	}
	defer tx.Rollback()

	tagToID := make(map[string]int64)
	rows, err := tx.QueryContext(ctx, `SELECT id, tag FROM inbounds WHERE node_id = ?`, nodeID)
	if err != nil {
		return fmt.Errorf("store: load inbound tags for peaks: %w", err)
	}
	for rows.Next() {
		var id int64
		var tag string
		if err := rows.Scan(&id, &tag); err != nil {
			rows.Close()
			return fmt.Errorf("store: scan inbound tag for peaks: %w", err)
		}
		tagToID[tag] = id
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("store: iterate inbound tags for peaks: %w", err)
	}
	rows.Close()

	for _, it := range items {
		if it.UserID <= 0 || (it.PeakUpBps == 0 && it.PeakDownBps == 0) {
			continue
		}
		inbID, ok := tagToID[it.InboundTag]
		if !ok {
			continue
		}
		peakUp := it.PeakUpBps
		if peakUp > MaxSingleTrafficDelta {
			peakUp = MaxSingleTrafficDelta
		}
		peakDown := it.PeakDownBps
		if peakDown > MaxSingleTrafficDelta {
			peakDown = MaxSingleTrafficDelta
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO traffic_peak_hourly (user_id, inbound_id, hour, peak_up, peak_down)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(user_id, inbound_id, hour) DO UPDATE SET
			   peak_up   = MAX(peak_up, excluded.peak_up),
			   peak_down = MAX(peak_down, excluded.peak_down)`,
			it.UserID, inbID, hourStart, int64(peakUp), int64(peakDown),
		); err != nil {
			return fmt.Errorf("store: upsert traffic_peak_hourly: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit traffic peaks: %w", err)
	}
	return nil
}

// RecordNodePeakHourly 将心跳中的 NetRxBps / NetTxBps 按小时取 max 写入 node_peak_hourly。
func (s *Store) RecordNodePeakHourly(ctx context.Context, nodeID, hourStart int64, rxBps, txBps uint64) error {
	if nodeID <= 0 || (rxBps == 0 && txBps == 0) {
		return nil
	}
	if hourStart <= 0 {
		hourStart = HourStartUnix(Now())
	}
	if rxBps > MaxSingleTrafficDelta {
		rxBps = MaxSingleTrafficDelta
	}
	if txBps > MaxSingleTrafficDelta {
		txBps = MaxSingleTrafficDelta
	}
	if _, err := s.DB.ExecContext(ctx,
		`INSERT INTO node_peak_hourly (node_id, hour, peak_rx, peak_tx)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(node_id, hour) DO UPDATE SET
		   peak_rx = MAX(peak_rx, excluded.peak_rx),
		   peak_tx = MAX(peak_tx, excluded.peak_tx)`,
		nodeID, hourStart, int64(rxBps), int64(txBps),
	); err != nil {
		return fmt.Errorf("store: upsert node_peak_hourly: %w", err)
	}
	return nil
}

// ---------- 保留策略清理 ----------

type TrafficCleanupResult struct {
	TrafficHourly        int64
	ForwardTrafficHourly int64
	TrafficPeakHourly    int64
	NodePeakHourly       int64
	TrafficDaily         int64
	NodeTrafficDaily     int64
	OutboundTrafficDaily int64
	UserIPDaily          int64
}

// CleanupTrafficDimensions 按保留策略清理过期的小时表、天表及用户 IP 日表。
func (s *Store) CleanupTrafficDimensions(ctx context.Context, hourlyCutoff, dailyCutoff, ipDailyCutoff int64, dailyDayStrCutoff string) (TrafficCleanupResult, error) {
	var res TrafficCleanupResult
	execDel := func(query string, arg any) (int64, error) {
		r, err := s.DB.ExecContext(ctx, query, arg)
		if err != nil {
			return 0, err
		}
		return r.RowsAffected()
	}

	var err error
	if res.TrafficHourly, err = execDel(`DELETE FROM traffic_hourly WHERE hour < ?`, hourlyCutoff); err != nil {
		return res, fmt.Errorf("store: cleanup traffic_hourly: %w", err)
	}
	if res.ForwardTrafficHourly, err = execDel(`DELETE FROM forward_traffic_hourly WHERE hour_ts < ?`, hourlyCutoff); err != nil {
		return res, fmt.Errorf("store: cleanup forward_traffic_hourly: %w", err)
	}
	if res.TrafficPeakHourly, err = execDel(`DELETE FROM traffic_peak_hourly WHERE hour < ?`, hourlyCutoff); err != nil {
		return res, fmt.Errorf("store: cleanup traffic_peak_hourly: %w", err)
	}
	if res.NodePeakHourly, err = execDel(`DELETE FROM node_peak_hourly WHERE hour < ?`, hourlyCutoff); err != nil {
		return res, fmt.Errorf("store: cleanup node_peak_hourly: %w", err)
	}
	if res.TrafficDaily, err = execDel(`DELETE FROM traffic_daily WHERE day < ?`, dailyCutoff); err != nil {
		return res, fmt.Errorf("store: cleanup traffic_daily: %w", err)
	}
	if res.NodeTrafficDaily, err = execDel(`DELETE FROM node_traffic_daily WHERE day < ?`, dailyCutoff); err != nil {
		return res, fmt.Errorf("store: cleanup node_traffic_daily: %w", err)
	}
	if dailyDayStrCutoff != "" {
		if res.OutboundTrafficDaily, err = execDel(`DELETE FROM outbound_traffic_daily WHERE day < ?`, dailyDayStrCutoff); err != nil {
			return res, fmt.Errorf("store: cleanup outbound_traffic_daily: %w", err)
		}
	}
	if res.UserIPDaily, err = execDel(`DELETE FROM user_ip_daily WHERE day < ?`, ipDailyCutoff); err != nil {
		return res, fmt.Errorf("store: cleanup user_ip_daily: %w", err)
	}
	return res, nil
}
