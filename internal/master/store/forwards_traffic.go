package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

func (s *Store) ForwardTrafficTotals(ctx context.Context, todayStart, monthStart int64) (map[int64]TrafficPair, map[int64]TrafficPair, error) {
	today := make(map[int64]TrafficPair)
	month := make(map[int64]TrafficPair)

	rows, err := s.DB.QueryContext(ctx,
		`SELECT forward_id,
		        COALESCE(SUM(CASE WHEN hour_ts >= ? THEN up ELSE 0 END), 0),
		        COALESCE(SUM(CASE WHEN hour_ts >= ? THEN down ELSE 0 END), 0),
		        COALESCE(SUM(up), 0),
		        COALESCE(SUM(down), 0)
		   FROM forward_traffic_hourly
		  WHERE hour_ts >= ?
		  GROUP BY forward_id`,
		todayStart, todayStart, monthStart,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("store: forward traffic totals: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var fid, tUp, tDown, mUp, mDown int64
		if err := rows.Scan(&fid, &tUp, &tDown, &mUp, &mDown); err != nil {
			return nil, nil, fmt.Errorf("store: scan forward traffic total: %w", err)
		}
		today[fid] = TrafficPair{Up: tUp, Down: tDown}
		month[fid] = TrafficPair{Up: mUp, Down: mDown}
	}
	return today, month, rows.Err()
}

// QueryForwardTrafficSeries 按小时或天返回单条转发规则的流量时间序列。
func (s *Store) QueryForwardTrafficSeries(
	ctx context.Context,
	forwardID, from, to int64,
	granularity string,
	loc *time.Location,
) ([]TrafficPoint, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT hour_ts, up, down
		   FROM forward_traffic_hourly
		  WHERE forward_id = ? AND hour_ts >= ? AND hour_ts <= ?
		  ORDER BY hour_ts ASC`,
		forwardID, from, to,
	)
	if err != nil {
		return nil, fmt.Errorf("store: query forward traffic series: %w", err)
	}
	defer rows.Close()

	if granularity == "hour" {
		out := make([]TrafficPoint, 0)
		for rows.Next() {
			var p TrafficPoint
			if err := rows.Scan(&p.Time, &p.Up, &p.Down); err != nil {
				return nil, fmt.Errorf("store: scan forward traffic point: %w", err)
			}
			out = append(out, p)
		}
		return out, rows.Err()
	}

	loc = defaultLocation(loc)
	byDay := make(map[int64]*TrafficPoint)
	for rows.Next() {
		var ts, up, down int64
		if err := rows.Scan(&ts, &up, &down); err != nil {
			return nil, fmt.Errorf("store: scan forward traffic daily: %w", err)
		}
		day := DayStartUnix(ts, loc)
		cur := byDay[day]
		if cur == nil {
			byDay[day] = &TrafficPoint{Time: day, Up: up, Down: down}
		} else {
			cur.Up += up
			cur.Down += down
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]TrafficPoint, 0, len(byDay))
	for _, p := range byDay {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time < out[j].Time })
	return out, nil
}

// CleanupOldForwardHourlyTraffic 删除早于 cutoffUnix 的转发小时流量记录（90 天保留期）。
func (s *Store) CleanupOldForwardHourlyTraffic(ctx context.Context, cutoffUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM forward_traffic_hourly WHERE hour_ts < ?`, cutoffUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup forward_traffic_hourly: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: cleanup forward_traffic_hourly rows: %w", err)
	}
	return n, nil
}

// CleanupOldForwardConnLogs 删除早于 cutoffUnix 的转发连接日志。
func (s *Store) CleanupOldForwardConnLogs(ctx context.Context, cutoffUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM forward_conn_logs WHERE ts < ?`, cutoffUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup forward_conn_logs: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: cleanup forward_conn_logs rows: %w", err)
	}
	return n, nil
}

// ListForwardConnLogs 按倒序分页查询转发连接日志。
func (s *Store) ListForwardConnLogs(ctx context.Context, filter ForwardConnLogFilter) ([]ForwardConnLog, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	query := `
		SELECT l.id, l.ts, l.forward_id, f.name, f.node_id, n.name, l.network, l.source, l.target
		  FROM forward_conn_logs l
		  JOIN forwards f ON f.id = l.forward_id
		  JOIN nodes n ON n.id = f.node_id
		 WHERE 1 = 1`
	var args []any
	if filter.NodeID > 0 {
		query += ` AND f.node_id = ?`
		args = append(args, filter.NodeID)
	}
	if filter.ForwardID > 0 {
		query += ` AND l.forward_id = ?`
		args = append(args, filter.ForwardID)
	}
	if ip := strings.TrimSpace(filter.IP); ip != "" {
		// source 格式为 "ip:port" 或 "[ipv6]:port"，支持按来源 IP 匹配
		query += ` AND (l.source = ? OR l.source LIKE ? OR l.source LIKE ?)`
		args = append(args, ip, ip+":%", "["+ip+"]:%")
	}
	if filter.BeforeID > 0 {
		query += ` AND l.id < ?`
		args = append(args, filter.BeforeID)
	}
	query += ` ORDER BY l.id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list forward conn logs: %w", err)
	}
	defer rows.Close()
	out := make([]ForwardConnLog, 0)
	for rows.Next() {
		var row ForwardConnLog
		if err := rows.Scan(
			&row.ID, &row.Ts, &row.ForwardID, &row.ForwardName,
			&row.NodeID, &row.NodeName, &row.Network, &row.Source, &row.Target,
		); err != nil {
			return nil, fmt.Errorf("store: scan forward conn log: %w", err)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
