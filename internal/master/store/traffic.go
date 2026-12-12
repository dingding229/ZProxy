package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"time"
	"zproxy/internal/wire"
)

const (
	DefaultTimezone = "Asia/Shanghai"
	// MaxSingleTrafficDelta 是单条上报流量的上限（1 PiB），防止 uint64→int64 溢出回绕为负数。
	MaxSingleTrafficDelta uint64 = 1 << 50
)

func saturatingAddInt64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

type TrafficPair struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type NodeTrafficSummary struct {
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
}

type UserTrafficSummary struct {
	UserID    int64 `json:"user_id"`
	TodayUp   int64 `json:"today_up"`
	TodayDown int64 `json:"today_down"`
	MonthUp   int64 `json:"month_up"`
	MonthDown int64 `json:"month_down"`
}

type TrafficPoint struct {
	Time int64 `json:"time"`
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type GroupTrafficPoint struct {
	T    int64 `json:"t"`
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type GroupedTrafficSeries struct {
	Key    string              `json:"key"`
	Label  string              `json:"label"`
	Points []GroupTrafficPoint `json:"points"`
	total  int64
}

const maxSettingsCacheEntries = 512

func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	cacheable := key != ""
	var gen uint64
	now := time.Now()
	if cacheable {
		s.settingsMu.RLock()
		if s.settingsCache != nil {
			if ent, ok := s.settingsCache[key]; ok && now.Before(ent.expiresAt) {
				s.settingsMu.RUnlock()
				return ent.val, nil
			}
		}
		gen = s.settingsGen
		s.settingsMu.RUnlock()
	}

	var val string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		val = ""
	} else if err != nil {
		return "", fmt.Errorf("store: get setting %q: %w", key, err)
	}

	if cacheable {
		s.settingsMu.Lock()
		if s.settingsGen == gen {
			if s.settingsCache == nil {
				s.settingsCache = make(map[string]cachedSetting, 32)
			}
			if len(s.settingsCache) >= maxSettingsCacheEntries {
				clear(s.settingsCache)
			}
			s.settingsCache[key] = cachedSetting{
				val:       val,
				expiresAt: now.Add(settingsCacheTTL),
			}
		}
		s.settingsMu.Unlock()
	}
	return val, nil
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		key, value,
	)
	if err != nil {
		return fmt.Errorf("store: set setting %q: %w", key, err)
	}
	s.onSettingWritten(key)
	return nil
}

// SetSettingsAtomic 在单个 SQLite 事务内原子写入多个设置项（不写配置历史，适合含加密凭据的备份/远端设置，I-06）。
func (s *Store) SetSettingsAtomic(ctx context.Context, pairs map[string]string) error {
	if len(pairs) == 0 {
		return nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin set settings atomic: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	keys := make([]string, 0, len(pairs))
	for k := range pairs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			k, pairs[k],
		); err != nil {
			return fmt.Errorf("store: set setting %q: %w", k, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit set settings atomic: %w", err)
	}
	for _, k := range keys {
		s.onSettingWritten(k)
	}
	return nil
}

// LoadTimezone 加载配置的时区（默认 Asia/Shanghai），直查数据库并由 tzMu/tzGen 单一权威缓存，
// 避免与 settingsCache 双层缓存交错失效导致旧值回填；库里无 timezone 行时同样缓存默认值。
func (s *Store) LoadTimezone(ctx context.Context) *time.Location {
	s.tzMu.RLock()
	if s.tzLoaded && s.tzLoc != nil {
		loc := s.tzLoc
		s.tzMu.RUnlock()
		return loc
	}
	gen := s.tzGen
	hook := s.tzLoadHook
	s.tzMu.RUnlock()

	var tzName string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'timezone'`).Scan(&tzName)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
		tzName = ""
	}
	if err != nil || tzName == "" {
		tzName = DefaultTimezone
	}
	loc, lerr := time.LoadLocation(tzName)
	if lerr != nil {
		loc = time.FixedZone("CST", 8*3600)
	}
	if hook != nil {
		hook()
	}
	if err == nil {
		s.tzMu.Lock()
		if s.tzGen == gen {
			s.tzLoaded = true
			s.tzLoc = loc
		}
		s.tzMu.Unlock()
	}
	return loc
}

// DayStartUnix 返回 unixSec 在指定时区下当天零点的 unix 秒。
func DayStartUnix(unixSec int64, loc *time.Location) int64 {
	t := time.Unix(unixSec, 0).In(loc)
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc).Unix()
}

// MonthStartUnix 返回 unixSec 在指定时区下当月 1 日零点的 unix 秒。
func MonthStartUnix(unixSec int64, loc *time.Location) int64 {
	t := time.Unix(unixSec, 0).In(loc)
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, loc).Unix()
}

// HourStartUnix 返回 unixSec 对齐到 UTC 整点的 unix 秒。
func HourStartUnix(unixSec int64) int64 {
	if unixSec <= 0 {
		return 0
	}
	return unixSec - (unixSec % 3600)
}

// IngestTraffic 在单个事务里去重并累加节点上报的流量增量。
// 若 seq <= nodes.last_traffic_seq 则直接返回 applied=false, nil（调用方仍应回 ack）。
func (s *Store) IngestTraffic(
	ctx context.Context,
	nodeID int64,
	seq uint64,
	reportTime int64,
	items []wire.TrafficItem,
	loc *time.Location,
	onUnknownTag func(tag string),
) (bool, error) {
	return s.IngestTrafficReport(ctx, nodeID, seq, reportTime, items, nil, nil, loc, onUnknownTag)
}

// IngestTrafficReport 在单个事务里去重并累加代理流量、转发流量、转发连接日志及节点日流量。
// 若 seq <= nodes.last_traffic_seq 则直接返回 applied=false, nil（调用方仍应回 ack）。
func (s *Store) IngestTrafficReport(
	ctx context.Context,
	nodeID int64,
	seq uint64,
	reportTime int64,
	items []wire.TrafficItem,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	loc *time.Location,
	onUnknownTag func(tag string),
) (bool, error) {
	return s.IngestTrafficReportFull(ctx, nodeID, seq, reportTime, items, forwards, connEvents, nil, nil, false, loc, onUnknownTag)
}

// IngestTrafficReportFull 在单个事务内原子提交全部流量维度（代理、套餐扣费、转发、连接日志、出站流量、规则命中与 last_traffic_seq，M14）。
// 当 skipPlanCharge=true（例如超过 7 天的过旧补报，M15）时，明细仍按原始时间写入但不扣当前套餐。
func (s *Store) IngestTrafficReportFull(
	ctx context.Context,
	nodeID int64,
	seq uint64,
	reportTime int64,
	items []wire.TrafficItem,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	skipPlanCharge bool,
	loc *time.Location,
	onUnknownTag func(tag string),
) (bool, error) {
	applied, _, _, _, _, err := s.IngestTrafficReportFullWithNet(
		ctx, nodeID, seq, reportTime,
		items, forwards, connEvents, outbounds, ruleHits,
		nil, 0, skipPlanCharge, loc, onUnknownTag,
	)
	return applied, err
}

// IngestTrafficReportFullWithNet 在同一个 SQLite 事务内原子提交全部流量维度、网卡分时快照（R-08）与 last_traffic_seq。
func (s *Store) IngestTrafficReportFullWithNet(
	ctx context.Context,
	nodeID int64,
	seq uint64,
	reportTime int64,
	items []wire.TrafficItem,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	netSnapshots []wire.NetCounterSnapshot,
	masterNow int64,
	skipPlanCharge bool,
	loc *time.Location,
	onUnknownTag func(tag string),
) (applied bool, netDeltaRx, netDeltaTx int64, lastNetRx, lastNetTx uint64, err error) {
	return s.IngestTrafficReportFullWithNetAndReconciliations(
		ctx, nodeID, seq, reportTime,
		items, forwards, connEvents, outbounds, ruleHits,
		netSnapshots, nil, masterNow, skipPlanCharge, loc, onUnknownTag,
	)
}

// IngestTrafficReportFullWithNetAndReconciliations 在同一个 SQLite 事务内原子提交全部流量维度、
// 网卡分时快照（R-08）、永久缺授权证据的待对账记录（R5-04）与 last_traffic_seq。
func (s *Store) IngestTrafficReportFullWithNetAndReconciliations(
	ctx context.Context,
	nodeID int64,
	seq uint64,
	reportTime int64,
	items []wire.TrafficItem,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	netSnapshots []wire.NetCounterSnapshot,
	reconciliations []TrafficScopeReconciliation,
	masterNow int64,
	skipPlanCharge bool,
	loc *time.Location,
	onUnknownTag func(tag string),
) (applied bool, netDeltaRx, netDeltaTx int64, lastNetRx, lastNetTx uint64, err error) {
	loc = defaultLocation(loc)
	if reportTime <= 0 {
		reportTime = Now()
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, 0, 0, 0, fmt.Errorf("store: begin ingest traffic: %w", err)
	}
	defer tx.Rollback()

	var lastSeq, lastNetAt int64
	if err := tx.QueryRowContext(ctx, `SELECT last_traffic_seq, last_net_at FROM nodes WHERE id = ?`, nodeID).Scan(&lastSeq, &lastNetAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, 0, 0, 0, 0, ErrNotFound
		}
		return false, 0, 0, 0, 0, fmt.Errorf("store: query node last_traffic_seq: %w", err)
	}
	if int64(seq) <= lastSeq {
		return false, 0, 0, 0, 0, nil
	}

	// 加载该节点的 inbound tag -> id 映射
	tagToID := make(map[string]int64)
	if len(items) > 0 {
		rows, err := tx.QueryContext(ctx, `SELECT id, tag FROM inbounds WHERE node_id = ?`, nodeID)
		if err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: load inbound tags for node %d: %w", nodeID, err)
		}
		for rows.Next() {
			var id int64
			var tag string
			if err := rows.Scan(&id, &tag); err != nil {
				rows.Close()
				return false, 0, 0, 0, 0, fmt.Errorf("store: scan inbound tag: %w", err)
			}
			tagToID[tag] = id
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return false, 0, 0, 0, 0, fmt.Errorf("store: iterate inbound tags: %w", err)
		}
		rows.Close()
	}

	// 加载该节点的有效 forward_id 集合（过滤已删除或跨节点的规则，避免外键失败）
	validForwards := make(map[int64]bool)
	if len(forwards) > 0 || len(connEvents) > 0 {
		frows, err := tx.QueryContext(ctx, `SELECT id FROM forwards WHERE node_id = ?`, nodeID)
		if err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: load forwards for node %d: %w", nodeID, err)
		}
		for frows.Next() {
			var id int64
			if err := frows.Scan(&id); err != nil {
				frows.Close()
				return false, 0, 0, 0, 0, fmt.Errorf("store: scan forward id: %w", err)
			}
			validForwards[id] = true
		}
		if err := frows.Err(); err != nil {
			frows.Close()
			return false, 0, 0, 0, 0, fmt.Errorf("store: iterate forward ids: %w", err)
		}
		frows.Close()
	}

	hourStart := HourStartUnix(reportTime)
	dayStart := DayStartUnix(reportTime, loc)

	var nodeUp, nodeDown int64

	if len(items) > 0 {
		hourlyStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO traffic_hourly (user_id, inbound_id, hour, up, down)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(user_id, inbound_id, hour) DO UPDATE SET
			   up = up + excluded.up,
			   down = down + excluded.down`,
		)
		if err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: prepare traffic_hourly: %w", err)
		}
		defer hourlyStmt.Close()

		dailyStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO traffic_daily (user_id, inbound_id, day, up, down)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(user_id, inbound_id, day) DO UPDATE SET
			   up = up + excluded.up,
			   down = down + excluded.down`,
		)
		if err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: prepare traffic_daily: %w", err)
		}
		defer dailyStmt.Close()

		var peakStmt *sql.Stmt
		defer func() {
			if peakStmt != nil {
				peakStmt.Close()
			}
		}()

		for _, it := range items {
			if it.Up == 0 && it.Down == 0 && it.PeakUpBps == 0 && it.PeakDownBps == 0 {
				continue
			}
			if it.Up > MaxSingleTrafficDelta || it.Down > MaxSingleTrafficDelta {
				slog.Warn("store: traffic item exceeds max delta, dropping",
					"node_id", nodeID, "seq", seq, "user_id", it.UserID, "inbound_tag", it.InboundTag,
					"up", it.Up, "down", it.Down)
				continue
			}
			inbID, ok := tagToID[it.InboundTag]
			if !ok {
				if onUnknownTag != nil {
					onUnknownTag(it.InboundTag)
				}
				continue
			}
			if it.Up > 0 || it.Down > 0 {
				if _, err := hourlyStmt.ExecContext(ctx, it.UserID, inbID, hourStart, int64(it.Up), int64(it.Down)); err != nil {
					return false, 0, 0, 0, 0, fmt.Errorf("store: upsert traffic_hourly: %w", err)
				}
				if _, err := dailyStmt.ExecContext(ctx, it.UserID, inbID, dayStart, int64(it.Up), int64(it.Down)); err != nil {
					return false, 0, 0, 0, 0, fmt.Errorf("store: upsert traffic_daily: %w", err)
				}
				nodeUp = saturatingAddInt64(nodeUp, int64(it.Up))
				nodeDown = saturatingAddInt64(nodeDown, int64(it.Down))
			}
			if it.PeakUpBps > 0 || it.PeakDownBps > 0 {
				if peakStmt == nil {
					peakStmt, err = tx.PrepareContext(ctx,
						`INSERT INTO traffic_peak_hourly (user_id, inbound_id, hour, peak_up, peak_down)
						 VALUES (?, ?, ?, ?, ?)
						 ON CONFLICT(user_id, inbound_id, hour) DO UPDATE SET
						   peak_up   = MAX(peak_up, excluded.peak_up),
						   peak_down = MAX(peak_down, excluded.peak_down)`,
					)
					if err != nil {
						return false, 0, 0, 0, 0, fmt.Errorf("store: prepare traffic_peak_hourly: %w", err)
					}
				}
				peakUp := it.PeakUpBps
				if peakUp > MaxSingleTrafficDelta {
					peakUp = MaxSingleTrafficDelta
				}
				peakDown := it.PeakDownBps
				if peakDown > MaxSingleTrafficDelta {
					peakDown = MaxSingleTrafficDelta
				}
				if _, err := peakStmt.ExecContext(ctx, it.UserID, inbID, hourStart, int64(peakUp), int64(peakDown)); err != nil {
					return false, 0, 0, 0, 0, fmt.Errorf("store: upsert traffic_peak_hourly: %w", err)
				}
			}
		}
	}

	if !skipPlanCharge {
		if err := s.chargeTrafficItemsTx(ctx, tx, nodeID, reportTime, tagToID, items, loc); err != nil {
			return false, 0, 0, 0, 0, err
		}
	}

	var unknownForwards map[int64]struct{}
	warnUnknownForward := func(fid int64, kind string) {
		if unknownForwards == nil {
			unknownForwards = make(map[int64]struct{})
		}
		if _, seen := unknownForwards[fid]; seen {
			return
		}
		unknownForwards[fid] = struct{}{}
		slog.Warn("store: traffic report references unknown forward_id, skipping",
			"node_id", nodeID, "seq", seq, "forward_id", fid, "kind", kind)
	}

	if len(forwards) > 0 {
		fwdStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO forward_traffic_hourly (forward_id, hour_ts, up, down)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT(forward_id, hour_ts) DO UPDATE SET
			   up = up + excluded.up,
			   down = down + excluded.down`,
		)
		if err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: prepare forward_traffic_hourly: %w", err)
		}
		defer fwdStmt.Close()

		for _, ft := range forwards {
			if ft.Up == 0 && ft.Down == 0 {
				continue
			}
			if ft.Up > MaxSingleTrafficDelta || ft.Down > MaxSingleTrafficDelta {
				slog.Warn("store: forward traffic exceeds max delta, dropping",
					"node_id", nodeID, "seq", seq, "forward_id", ft.ForwardID,
					"up", ft.Up, "down", ft.Down)
				continue
			}
			if !validForwards[ft.ForwardID] {
				warnUnknownForward(ft.ForwardID, "traffic")
				continue
			}
			if _, err := fwdStmt.ExecContext(ctx, ft.ForwardID, hourStart, int64(ft.Up), int64(ft.Down)); err != nil {
				return false, 0, 0, 0, 0, fmt.Errorf("store: upsert forward_traffic_hourly: %w", err)
			}
			nodeUp = saturatingAddInt64(nodeUp, int64(ft.Up))
			nodeDown = saturatingAddInt64(nodeDown, int64(ft.Down))
		}
	}

	// R-08：若本批携带网卡分时快照，在同一事务内先写入并推进 last_net_rx/tx/at；
	// 仅在节点既无历史网卡基线又无本批快照时回退写入代理+转发流量到 node_traffic_daily。
	if len(netSnapshots) > 0 {
		netDeltaRx, netDeltaTx, lastNetRx, lastNetTx, err = s.recordNodeNetCounterSnapshotsTx(ctx, tx, nodeID, netSnapshots, masterNow, loc)
		if err != nil {
			return false, 0, 0, 0, 0, err
		}
	} else if lastNetAt == 0 && (nodeUp > 0 || nodeDown > 0) {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO node_traffic_daily (node_id, day, rx, tx)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT(node_id, day) DO UPDATE SET
			   rx = rx + excluded.rx,
			   tx = tx + excluded.tx`,
			nodeID, dayStart, nodeUp, nodeDown,
		); err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: upsert node_traffic_daily: %w", err)
		}
	}

	if len(connEvents) > 0 {
		evStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO forward_conn_logs (ts, forward_id, network, source, target)
			 VALUES (?, ?, ?, ?, ?)`,
		)
		if err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: prepare forward_conn_logs: %w", err)
		}
		defer evStmt.Close()

		for _, ev := range connEvents {
			if !validForwards[ev.ForwardID] {
				warnUnknownForward(ev.ForwardID, "conn_event")
				continue
			}
			ts := ev.Time
			if ts <= 0 {
				ts = reportTime
			}
			if _, err := evStmt.ExecContext(ctx, ts, ev.ForwardID, ev.Network, ev.Source, ev.Target); err != nil {
				return false, 0, 0, 0, 0, fmt.Errorf("store: insert forward_conn_logs: %w", err)
			}
		}
	}

	if err := s.ingestRoutingStatsTx(ctx, tx, nodeID, reportTime, outbounds, ruleHits, loc); err != nil {
		return false, 0, 0, 0, 0, err
	}

	if len(reconciliations) > 0 {
		if err := insertTrafficScopeReconciliationsTx(ctx, tx, reconciliations, masterNow); err != nil {
			return false, 0, 0, 0, 0, err
		}
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE nodes SET last_traffic_seq = ? WHERE id = ?`,
		int64(seq), nodeID,
	); err != nil {
		return false, 0, 0, 0, 0, fmt.Errorf("store: update last_traffic_seq: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return false, 0, 0, 0, 0, fmt.Errorf("store: commit ingest traffic: %w", err)
	}
	return true, netDeltaRx, netDeltaTx, lastNetRx, lastNetTx, nil
}

// CleanupOldHourlyTraffic 分批删除早于 cutoffUnix 的小时流量记录（30 天保留期，FA-D L3）。
func (s *Store) CleanupOldHourlyTraffic(ctx context.Context, cutoffUnix int64) (int64, error) {
	n, err := s.deleteBatched(ctx, "traffic_hourly", "hour < ?", cutoffUnix)
	if err != nil {
		return n, fmt.Errorf("store: cleanup traffic_hourly: %w", err)
	}
	return n, nil
}

// UserTrafficTotals 返回所有用户今日和本月的流量合计。
