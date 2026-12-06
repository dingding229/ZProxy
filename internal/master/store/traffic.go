package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
	_ "time/tzdata"

	"zproxy/internal/wire"
)

const DefaultTimezone = "Asia/Shanghai"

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

func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var val string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("store: get setting %q: %w", key, err)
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
	return nil
}

// LoadTimezone 加载配置的时区（默认 Asia/Shanghai）。
func (s *Store) LoadTimezone(ctx context.Context) *time.Location {
	tzName, err := s.GetSetting(ctx, "timezone")
	if err != nil || tzName == "" {
		tzName = DefaultTimezone
	}
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		return time.FixedZone("CST", 8*3600)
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
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
	if reportTime <= 0 {
		reportTime = Now()
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: begin ingest traffic: %w", err)
	}
	defer tx.Rollback()

	var lastSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT last_traffic_seq FROM nodes WHERE id = ?`, nodeID).Scan(&lastSeq); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrNotFound
		}
		return false, fmt.Errorf("store: query node last_traffic_seq: %w", err)
	}
	if int64(seq) <= lastSeq {
		return false, nil
	}

	// 加载该节点的 inbound tag -> id 映射
	tagToID := make(map[string]int64)
	rows, err := tx.QueryContext(ctx, `SELECT id, tag FROM inbounds WHERE node_id = ?`, nodeID)
	if err != nil {
		return false, fmt.Errorf("store: load inbound tags for node %d: %w", nodeID, err)
	}
	for rows.Next() {
		var id int64
		var tag string
		if err := rows.Scan(&id, &tag); err != nil {
			rows.Close()
			return false, fmt.Errorf("store: scan inbound tag: %w", err)
		}
		tagToID[tag] = id
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, fmt.Errorf("store: iterate inbound tags: %w", err)
	}
	rows.Close()

	hourStart := HourStartUnix(reportTime)
	dayStart := DayStartUnix(reportTime, loc)

	for _, it := range items {
		if it.Up == 0 && it.Down == 0 {
			continue
		}
		inbID, ok := tagToID[it.InboundTag]
		if !ok {
			if onUnknownTag != nil {
				onUnknownTag(it.InboundTag)
			}
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO traffic_hourly (user_id, inbound_id, hour, up, down)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(user_id, inbound_id, hour) DO UPDATE SET
			   up = up + excluded.up,
			   down = down + excluded.down`,
			it.UserID, inbID, hourStart, int64(it.Up), int64(it.Down),
		); err != nil {
			return false, fmt.Errorf("store: upsert traffic_hourly: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO traffic_daily (user_id, inbound_id, day, up, down)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(user_id, inbound_id, day) DO UPDATE SET
			   up = up + excluded.up,
			   down = down + excluded.down`,
			it.UserID, inbID, dayStart, int64(it.Up), int64(it.Down),
		); err != nil {
			return false, fmt.Errorf("store: upsert traffic_daily: %w", err)
		}
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE nodes SET last_traffic_seq = ? WHERE id = ?`,
		int64(seq), nodeID,
	); err != nil {
		return false, fmt.Errorf("store: update last_traffic_seq: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store: commit ingest traffic: %w", err)
	}
	return true, nil
}

// CleanupOldHourlyTraffic 删除早于 cutoffUnix 的小时流量记录（30 天保留期）。
func (s *Store) CleanupOldHourlyTraffic(ctx context.Context, cutoffUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM traffic_hourly WHERE hour < ?`, cutoffUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup traffic_hourly: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: cleanup traffic_hourly rows: %w", err)
	}
	return n, nil
}

// UserTrafficTotals 返回所有用户今日和本月的流量合计。
func (s *Store) UserTrafficTotals(ctx context.Context, todayStart, monthStart int64) (map[int64]TrafficPair, map[int64]TrafficPair, error) {
	today := make(map[int64]TrafficPair)
	month := make(map[int64]TrafficPair)

	rows, err := s.DB.QueryContext(ctx,
		`SELECT user_id,
		        COALESCE(SUM(CASE WHEN day >= ? THEN up ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN day >= ? THEN down ELSE 0 END), 0),
		        COALESCE(SUM(up), 0),
		        COALESCE(SUM(down), 0)
		   FROM traffic_daily
		  WHERE day >= ?
		  GROUP BY user_id`,
		todayStart, todayStart, monthStart,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("store: user traffic totals: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var uid, tUp, tDown, mUp, mDown int64
		if err := rows.Scan(&uid, &tUp, &tDown, &mUp, &mDown); err != nil {
			return nil, nil, fmt.Errorf("store: scan user traffic total: %w", err)
		}
		today[uid] = TrafficPair{Up: tUp, Down: tDown}
		month[uid] = TrafficPair{Up: mUp, Down: mDown}
	}
	return today, month, rows.Err()
}

// NodeTodayTraffic 返回各节点今日流量合计。
func (s *Store) NodeTodayTraffic(ctx context.Context, todayStart int64) ([]NodeTrafficSummary, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT n.id, n.name,
		        COALESCE(SUM(td.up), 0),
		        COALESCE(SUM(td.down), 0)
		   FROM nodes n
		   LEFT JOIN inbounds i ON i.node_id = n.id
		   LEFT JOIN traffic_daily td ON td.inbound_id = i.id AND td.day >= ?
		  GROUP BY n.id, n.name
		  ORDER BY n.sort ASC, n.id ASC`,
		todayStart,
	)
	if err != nil {
		return nil, fmt.Errorf("store: node today traffic: %w", err)
	}
	defer rows.Close()
	out := make([]NodeTrafficSummary, 0)
	for rows.Next() {
		var n NodeTrafficSummary
		if err := rows.Scan(&n.NodeID, &n.NodeName, &n.Up, &n.Down); err != nil {
			return nil, fmt.Errorf("store: scan node today traffic: %w", err)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// QueryTrafficSeries 按小时或天返回流量时间序列。
func (s *Store) QueryTrafficSeries(
	ctx context.Context,
	userID, nodeID, inboundID, from, to int64,
	granularity string,
) ([]TrafficPoint, error) {
	table := "traffic_daily"
	timeCol := "day"
	if granularity == "hour" {
		table = "traffic_hourly"
		timeCol = "hour"
	}

	query := fmt.Sprintf(
		`SELECT t.%s, COALESCE(SUM(t.up), 0), COALESCE(SUM(t.down), 0)
		   FROM %s t`,
		timeCol, table,
	)
	args := []any{}
	if nodeID > 0 {
		query += ` JOIN inbounds i ON i.id = t.inbound_id`
	}
	query += fmt.Sprintf(` WHERE t.%s >= ? AND t.%s <= ?`, timeCol, timeCol)
	args = append(args, from, to)

	if userID > 0 {
		query += ` AND t.user_id = ?`
		args = append(args, userID)
	}
	if nodeID > 0 {
		query += ` AND i.node_id = ?`
		args = append(args, nodeID)
	}
	if inboundID > 0 {
		query += ` AND t.inbound_id = ?`
		args = append(args, inboundID)
	}
	query += fmt.Sprintf(` GROUP BY t.%s ORDER BY t.%s ASC`, timeCol, timeCol)

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: query traffic series: %w", err)
	}
	defer rows.Close()
	out := make([]TrafficPoint, 0)
	for rows.Next() {
		var p TrafficPoint
		if err := rows.Scan(&p.Time, &p.Up, &p.Down); err != nil {
			return nil, fmt.Errorf("store: scan traffic point: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// QueryTrafficSeriesGrouped 按 user|node|inbound 分组返回时间序列，按总量降序，最多 20 组，其余合并为「其他」。
func (s *Store) QueryTrafficSeriesGrouped(
	ctx context.Context,
	userID, nodeID, inboundID, from, to int64,
	granularity, groupBy string,
) ([]GroupedTrafficSeries, error) {
	table := "traffic_daily"
	timeCol := "day"
	if granularity == "hour" {
		table = "traffic_hourly"
		timeCol = "hour"
	}

	var keyExpr, labelExpr, joins string
	needInboundJoin := nodeID > 0
	switch groupBy {
	case "user":
		keyExpr = "CAST(t.user_id AS TEXT)"
		labelExpr = "COALESCE(u.name, 'user#' || t.user_id)"
		joins = ` LEFT JOIN users u ON u.id = t.user_id`
		if needInboundJoin {
			joins += ` JOIN inbounds i ON i.id = t.inbound_id`
		}
	case "node":
		keyExpr = "CAST(COALESCE(i.node_id, 0) AS TEXT)"
		labelExpr = "COALESCE(n.name, 'node#' || COALESCE(i.node_id, 0))"
		joins = ` LEFT JOIN inbounds i ON i.id = t.inbound_id LEFT JOIN nodes n ON n.id = i.node_id`
	case "inbound":
		keyExpr = "CAST(t.inbound_id AS TEXT)"
		labelExpr = "COALESCE(n.name || '/' || i.tag, 'inbound#' || t.inbound_id)"
		joins = ` LEFT JOIN inbounds i ON i.id = t.inbound_id LEFT JOIN nodes n ON n.id = i.node_id`
	default:
		return nil, fmt.Errorf("store: invalid group_by %q", groupBy)
	}

	query := fmt.Sprintf(
		`SELECT %s, %s, t.%s, COALESCE(SUM(t.up), 0), COALESCE(SUM(t.down), 0)
		   FROM %s t %s
		  WHERE t.%s >= ? AND t.%s <= ?`,
		keyExpr, labelExpr, timeCol, table, joins, timeCol, timeCol,
	)
	args := []any{from, to}
	if userID > 0 {
		query += ` AND t.user_id = ?`
		args = append(args, userID)
	}
	if nodeID > 0 {
		query += ` AND i.node_id = ?`
		args = append(args, nodeID)
	}
	if inboundID > 0 {
		query += ` AND t.inbound_id = ?`
		args = append(args, inboundID)
	}
	query += fmt.Sprintf(` GROUP BY %s, %s, t.%s ORDER BY t.%s ASC`, keyExpr, labelExpr, timeCol, timeCol)

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: query grouped traffic: %w", err)
	}
	defer rows.Close()

	byKey := make(map[string]*GroupedTrafficSeries)
	for rows.Next() {
		var key, label string
		var ts, up, down int64
		if err := rows.Scan(&key, &label, &ts, &up, &down); err != nil {
			return nil, fmt.Errorf("store: scan grouped traffic: %w", err)
		}
		g := byKey[key]
		if g == nil {
			g = &GroupedTrafficSeries{Key: key, Label: label}
			byKey[key] = g
		}
		g.Points = append(g.Points, GroupTrafficPoint{T: ts, Up: up, Down: down})
		g.total += up + down
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: grouped traffic rows: %w", err)
	}

	groups := make([]GroupedTrafficSeries, 0, len(byKey))
	for _, g := range byKey {
		groups = append(groups, *g)
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].total != groups[j].total {
			return groups[i].total > groups[j].total
		}
		return groups[i].Key < groups[j].Key
	})

	const maxGroups = 20
	if len(groups) > maxGroups {
		otherByTime := make(map[int64]*GroupTrafficPoint)
		for _, g := range groups[maxGroups:] {
			for _, p := range g.Points {
				cur := otherByTime[p.T]
				if cur == nil {
					cp := p
					otherByTime[p.T] = &cp
				} else {
					cur.Up += p.Up
					cur.Down += p.Down
				}
			}
		}
		otherPts := make([]GroupTrafficPoint, 0, len(otherByTime))
		for _, p := range otherByTime {
			otherPts = append(otherPts, *p)
		}
		sort.Slice(otherPts, func(i, j int) bool { return otherPts[i].T < otherPts[j].T })
		groups = append(groups[:maxGroups], GroupedTrafficSeries{
			Key:    "other",
			Label:  "其他",
			Points: otherPts,
		})
	}
	return groups, nil
}
