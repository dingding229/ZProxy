package store

import (
	"context"
	"fmt"
	"sort"
)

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

// NodeTodayTraffic 返回各节点今日流量合计（包含入站与转发流量）。
func (s *Store) NodeTodayTraffic(ctx context.Context, todayStart int64) ([]NodeTrafficSummary, error) {
	nodeRows, err := s.DB.QueryContext(ctx, `SELECT id, name FROM nodes ORDER BY sort ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: node today traffic list nodes: %w", err)
	}
	defer nodeRows.Close()

	out := make([]NodeTrafficSummary, 0)
	idxByID := make(map[int64]int)
	for nodeRows.Next() {
		var n NodeTrafficSummary
		if err := nodeRows.Scan(&n.NodeID, &n.NodeName); err != nil {
			return nil, fmt.Errorf("store: scan node today traffic node: %w", err)
		}
		idxByID[n.NodeID] = len(out)
		out = append(out, n)
	}
	if err := nodeRows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}

	inbRows, err := s.DB.QueryContext(ctx,
		`SELECT i.node_id, COALESCE(SUM(td.up), 0), COALESCE(SUM(td.down), 0)
		   FROM traffic_daily td
		   JOIN inbounds i ON i.id = td.inbound_id
		  WHERE td.day >= ?
		  GROUP BY i.node_id`,
		todayStart,
	)
	if err != nil {
		return nil, fmt.Errorf("store: node today inbound traffic: %w", err)
	}
	defer inbRows.Close()
	for inbRows.Next() {
		var nid, up, down int64
		if err := inbRows.Scan(&nid, &up, &down); err != nil {
			return nil, fmt.Errorf("store: scan node today inbound traffic: %w", err)
		}
		if idx, ok := idxByID[nid]; ok {
			out[idx].Up += up
			out[idx].Down += down
		}
	}
	if err := inbRows.Err(); err != nil {
		return nil, err
	}

	fwdRows, err := s.DB.QueryContext(ctx,
		`SELECT f.node_id, COALESCE(SUM(ft.up), 0), COALESCE(SUM(ft.down), 0)
		   FROM forward_traffic_hourly ft
		   JOIN forwards f ON f.id = ft.forward_id
		  WHERE ft.hour_ts >= ?
		  GROUP BY f.node_id`,
		todayStart,
	)
	if err != nil {
		return nil, fmt.Errorf("store: node today forward traffic: %w", err)
	}
	defer fwdRows.Close()
	for fwdRows.Next() {
		var nid, up, down int64
		if err := fwdRows.Scan(&nid, &up, &down); err != nil {
			return nil, fmt.Errorf("store: scan node today forward traffic: %w", err)
		}
		if idx, ok := idxByID[nid]; ok {
			out[idx].Up += up
			out[idx].Down += down
		}
	}
	if err := fwdRows.Err(); err != nil {
		return nil, err
	}
	return out, nil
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
