package store

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// ---------- 查询：按服务器 ----------

type OutboundTrafficBreakdown struct {
	OutboundTag string `json:"outbound_tag"`
	Up          int64  `json:"up"`
	Down        int64  `json:"down"`
	Total       int64  `json:"total"`
}

type ServerTrafficTotals struct {
	NICRx         int64 `json:"nic_rx"`
	NICTx         int64 `json:"nic_tx"`
	NICTotal      int64 `json:"nic_total"`
	ProxyUp       int64 `json:"proxy_up"`
	ProxyDown     int64 `json:"proxy_down"`
	ProxyTotal    int64 `json:"proxy_total"`
	ForwardUp     int64 `json:"forward_up"`
	ForwardDown   int64 `json:"forward_down"`
	ForwardTotal  int64 `json:"forward_total"`
	OutboundUp    int64 `json:"outbound_up"`
	OutboundDown  int64 `json:"outbound_down"`
	OutboundTotal int64 `json:"outbound_total"`
	Other         int64 `json:"other"`
}

type ServerTrafficItem struct {
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
	ServerTrafficTotals
	Outbounds []OutboundTrafficBreakdown `json:"outbounds"`
}

type ServerTrafficDailyPoint struct {
	Day int64 `json:"day"`
	ServerTrafficTotals
}

type ServerTrafficReport struct {
	Summary ServerTrafficTotals       `json:"summary"`
	Servers []ServerTrafficItem       `json:"servers"`
	Daily   []ServerTrafficDailyPoint `json:"daily"`
}

func computeServerTotals(t *ServerTrafficTotals) {
	t.NICTotal = saturatingAddInt64(t.NICRx, t.NICTx)
	t.ProxyTotal = saturatingAddInt64(t.ProxyUp, t.ProxyDown)
	t.ForwardTotal = saturatingAddInt64(t.ForwardUp, t.ForwardDown)
	t.OutboundTotal = saturatingAddInt64(t.OutboundUp, t.OutboundDown)
	// 出站流量属于代理流量的出口拆分，计算已归属时取 max(proxy, outbound) + forward 避免重复扣除。
	proxyOrOut := t.ProxyTotal
	if t.OutboundTotal > proxyOrOut {
		proxyOrOut = t.OutboundTotal
	}
	attributed := saturatingAddInt64(proxyOrOut, t.ForwardTotal)
	if t.NICTotal > attributed {
		t.Other = t.NICTotal - attributed
	} else {
		t.Other = 0
	}
}

func (s *Store) loadNodeNames(ctx context.Context, nodeID int64) (map[int64]string, []int64, error) {
	q := `SELECT id, name FROM nodes`
	var args []any
	if nodeID > 0 {
		q += ` WHERE id = ?`
		args = append(args, nodeID)
	}
	q += ` ORDER BY sort ASC, id ASC`
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("store: list node names: %w", err)
	}
	defer rows.Close()
	names := make(map[int64]string)
	var ids []int64
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, nil, fmt.Errorf("store: scan node name: %w", err)
		}
		names[id] = name
		ids = append(ids, id)
	}
	return names, ids, rows.Err()
}

// QueryServerTraffic 按服务器维度聚合网卡总量、代理/转发/出站/其他拆分及每日序列（基于天表）。
func (s *Store) QueryServerTraffic(ctx context.Context, fromDay, toDay, nodeID, userID int64, loc *time.Location) (ServerTrafficReport, error) {
	loc = defaultLocation(loc)
	nodeNames, nodeOrder, err := s.loadNodeNames(ctx, nodeID)
	if err != nil {
		return ServerTrafficReport{}, err
	}

	perNode := make(map[int64]*ServerTrafficItem, len(nodeOrder))
	for _, nid := range nodeOrder {
		perNode[nid] = &ServerTrafficItem{
			NodeID:    nid,
			NodeName:  nodeNames[nid],
			Outbounds: make([]OutboundTrafficBreakdown, 0),
		}
	}
	ensureNode := func(nid int64) *ServerTrafficItem {
		if it, ok := perNode[nid]; ok {
			return it
		}
		name := nodeNames[nid]
		if name == "" {
			name = fmt.Sprintf("node#%d", nid)
		}
		it := &ServerTrafficItem{NodeID: nid, NodeName: name, Outbounds: make([]OutboundTrafficBreakdown, 0)}
		perNode[nid] = it
		nodeOrder = append(nodeOrder, nid)
		return it
	}

	dailyByNodeDay := make(map[int64]map[int64]*ServerTrafficTotals)
	ensureNodeDay := func(nid, day int64) *ServerTrafficTotals {
		m := dailyByNodeDay[day]
		if m == nil {
			m = make(map[int64]*ServerTrafficTotals)
			dailyByNodeDay[day] = m
		}
		t := m[nid]
		if t == nil {
			t = &ServerTrafficTotals{}
			m[nid] = t
		}
		return t
	}

	// 1. 网卡总量：node_traffic_daily（按用户筛选时不计整机网卡，除非未传 userID）
	if userID == 0 {
		q := `SELECT node_id, day, COALESCE(SUM(rx), 0), COALESCE(SUM(tx), 0)
		        FROM node_traffic_daily
		       WHERE day >= ? AND day <= ?`
		args := []any{fromDay, toDay}
		if nodeID > 0 {
			q += ` AND node_id = ?`
			args = append(args, nodeID)
		}
		q += ` GROUP BY node_id, day`
		rows, err := s.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return ServerTrafficReport{}, fmt.Errorf("store: query node_traffic_daily: %w", err)
		}
		for rows.Next() {
			var nid, day, rx, tx int64
			if err := rows.Scan(&nid, &day, &rx, &tx); err != nil {
				rows.Close()
				return ServerTrafficReport{}, fmt.Errorf("store: scan node_traffic_daily: %w", err)
			}
			it := ensureNode(nid)
			it.NICRx = saturatingAddInt64(it.NICRx, rx)
			it.NICTx = saturatingAddInt64(it.NICTx, tx)
			dt := ensureNodeDay(nid, day)
			dt.NICRx = saturatingAddInt64(dt.NICRx, rx)
			dt.NICTx = saturatingAddInt64(dt.NICTx, tx)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return ServerTrafficReport{}, err
		}
		rows.Close()
	}

	// 2. 代理流量：traffic_daily JOIN inbounds
	{
		q := `SELECT i.node_id, td.day, COALESCE(SUM(td.up), 0), COALESCE(SUM(td.down), 0)
		        FROM traffic_daily td
		        JOIN inbounds i ON i.id = td.inbound_id
		       WHERE td.day >= ? AND td.day <= ?`
		args := []any{fromDay, toDay}
		if nodeID > 0 {
			q += ` AND i.node_id = ?`
			args = append(args, nodeID)
		}
		if userID > 0 {
			q += ` AND td.user_id = ?`
			args = append(args, userID)
		}
		q += ` GROUP BY i.node_id, td.day`
		rows, err := s.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return ServerTrafficReport{}, fmt.Errorf("store: query server proxy traffic_daily: %w", err)
		}
		for rows.Next() {
			var nid, day, up, down int64
			if err := rows.Scan(&nid, &day, &up, &down); err != nil {
				rows.Close()
				return ServerTrafficReport{}, fmt.Errorf("store: scan server proxy traffic_daily: %w", err)
			}
			it := ensureNode(nid)
			it.ProxyUp = saturatingAddInt64(it.ProxyUp, up)
			it.ProxyDown = saturatingAddInt64(it.ProxyDown, down)
			dt := ensureNodeDay(nid, day)
			dt.ProxyUp = saturatingAddInt64(dt.ProxyUp, up)
			dt.ProxyDown = saturatingAddInt64(dt.ProxyDown, down)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return ServerTrafficReport{}, err
		}
		rows.Close()
	}

	// 3. 转发流量：forward_traffic_hourly（按节点 + 本地日聚合；仅未按用户筛选时统计）
	if userID == 0 {
		q := `SELECT f.node_id, ft.hour_ts, COALESCE(SUM(ft.up), 0), COALESCE(SUM(ft.down), 0)
		        FROM forward_traffic_hourly ft
		        JOIN forwards f ON f.id = ft.forward_id
		       WHERE ft.hour_ts >= ? AND ft.hour_ts < ?`
		toNextDay := time.Unix(toDay, 0).In(loc).AddDate(0, 0, 1).Unix()
		args := []any{fromDay, toNextDay}
		if nodeID > 0 {
			q += ` AND f.node_id = ?`
			args = append(args, nodeID)
		}
		q += ` GROUP BY f.node_id, ft.hour_ts`
		rows, err := s.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return ServerTrafficReport{}, fmt.Errorf("store: query server forward traffic: %w", err)
		}
		for rows.Next() {
			var nid, hourTs, up, down int64
			if err := rows.Scan(&nid, &hourTs, &up, &down); err != nil {
				rows.Close()
				return ServerTrafficReport{}, fmt.Errorf("store: scan server forward traffic: %w", err)
			}
			day := DayStartUnix(hourTs, loc)
			if day < fromDay || day > toDay {
				continue
			}
			it := ensureNode(nid)
			it.ForwardUp = saturatingAddInt64(it.ForwardUp, up)
			it.ForwardDown = saturatingAddInt64(it.ForwardDown, down)
			dt := ensureNodeDay(nid, day)
			dt.ForwardUp = saturatingAddInt64(dt.ForwardUp, up)
			dt.ForwardDown = saturatingAddInt64(dt.ForwardDown, down)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return ServerTrafficReport{}, err
		}
		rows.Close()
	}

	// 4. 出站流量：outbound_traffic_daily（day 为 YYYY-MM-DD；仅未按用户筛选时统计）
	if userID == 0 {
		fromStr := time.Unix(fromDay, 0).In(loc).Format("2006-01-02")
		toStr := time.Unix(toDay, 0).In(loc).Format("2006-01-02")
		q := `SELECT node_id, outbound_tag, day, COALESCE(SUM(up), 0), COALESCE(SUM(down), 0)
		        FROM outbound_traffic_daily
		       WHERE day >= ? AND day <= ?`
		args := []any{fromStr, toStr}
		if nodeID > 0 {
			q += ` AND node_id = ?`
			args = append(args, nodeID)
		}
		q += ` GROUP BY node_id, outbound_tag, day`
		rows, err := s.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return ServerTrafficReport{}, fmt.Errorf("store: query outbound_traffic_daily: %w", err)
		}
		outByNodeTag := make(map[int64]map[string]*OutboundTrafficBreakdown)
		for rows.Next() {
			var nid, up, down int64
			var tag, dayStr string
			if err := rows.Scan(&nid, &tag, &dayStr, &up, &down); err != nil {
				rows.Close()
				return ServerTrafficReport{}, fmt.Errorf("store: scan outbound_traffic_daily: %w", err)
			}
			parsed, perr := time.ParseInLocation("2006-01-02", dayStr, loc)
			if perr != nil {
				continue
			}
			day := parsed.Unix()
			it := ensureNode(nid)
			it.OutboundUp = saturatingAddInt64(it.OutboundUp, up)
			it.OutboundDown = saturatingAddInt64(it.OutboundDown, down)

			dt := ensureNodeDay(nid, day)
			dt.OutboundUp = saturatingAddInt64(dt.OutboundUp, up)
			dt.OutboundDown = saturatingAddInt64(dt.OutboundDown, down)

			tm := outByNodeTag[nid]
			if tm == nil {
				tm = make(map[string]*OutboundTrafficBreakdown)
				outByNodeTag[nid] = tm
			}
			ob := tm[tag]
			if ob == nil {
				ob = &OutboundTrafficBreakdown{OutboundTag: tag}
				tm[tag] = ob
			}
			ob.Up = saturatingAddInt64(ob.Up, up)
			ob.Down = saturatingAddInt64(ob.Down, down)
			ob.Total = saturatingAddInt64(ob.Up, ob.Down)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return ServerTrafficReport{}, err
		}
		rows.Close()

		for nid, tm := range outByNodeTag {
			list := make([]OutboundTrafficBreakdown, 0, len(tm))
			for _, ob := range tm {
				list = append(list, *ob)
			}
			sort.Slice(list, func(i, j int) bool {
				if list[i].Total != list[j].Total {
					return list[i].Total > list[j].Total
				}
				return list[i].OutboundTag < list[j].OutboundTag
			})
			ensureNode(nid).Outbounds = list
		}
	}

	// 汇总各服务器与总体
	servers := make([]ServerTrafficItem, 0, len(nodeOrder))
	var summary ServerTrafficTotals
	for _, nid := range nodeOrder {
		it := perNode[nid]
		computeServerTotals(&it.ServerTrafficTotals)
		servers = append(servers, *it)
		summary.NICRx = saturatingAddInt64(summary.NICRx, it.NICRx)
		summary.NICTx = saturatingAddInt64(summary.NICTx, it.NICTx)
		summary.NICTotal = saturatingAddInt64(summary.NICTotal, it.NICTotal)
		summary.ProxyUp = saturatingAddInt64(summary.ProxyUp, it.ProxyUp)
		summary.ProxyDown = saturatingAddInt64(summary.ProxyDown, it.ProxyDown)
		summary.ProxyTotal = saturatingAddInt64(summary.ProxyTotal, it.ProxyTotal)
		summary.ForwardUp = saturatingAddInt64(summary.ForwardUp, it.ForwardUp)
		summary.ForwardDown = saturatingAddInt64(summary.ForwardDown, it.ForwardDown)
		summary.ForwardTotal = saturatingAddInt64(summary.ForwardTotal, it.ForwardTotal)
		summary.OutboundUp = saturatingAddInt64(summary.OutboundUp, it.OutboundUp)
		summary.OutboundDown = saturatingAddInt64(summary.OutboundDown, it.OutboundDown)
		summary.OutboundTotal = saturatingAddInt64(summary.OutboundTotal, it.OutboundTotal)
		summary.Other = saturatingAddInt64(summary.Other, it.Other)
	}
	sort.Slice(servers, func(i, j int) bool {
		ti := servers[i].NICTotal
		if servers[i].ProxyTotal+servers[i].ForwardTotal > ti {
			ti = servers[i].ProxyTotal + servers[i].ForwardTotal
		}
		tj := servers[j].NICTotal
		if servers[j].ProxyTotal+servers[j].ForwardTotal > tj {
			tj = servers[j].ProxyTotal + servers[j].ForwardTotal
		}
		if ti != tj {
			return ti > tj
		}
		return servers[i].NodeID < servers[j].NodeID
	})

	// 每日序列：先按 (node, day) 算 other 再跨节点求和，确保每节点下限 0 不会互相抵消
	days := make([]int64, 0, len(dailyByNodeDay))
	for d := range dailyByNodeDay {
		days = append(days, d)
	}
	sort.Slice(days, func(i, j int) bool { return days[i] < days[j] })

	daily := make([]ServerTrafficDailyPoint, 0, len(days))
	for _, d := range days {
		var pt ServerTrafficDailyPoint
		pt.Day = d
		for _, nt := range dailyByNodeDay[d] {
			computeServerTotals(nt)
			pt.NICRx = saturatingAddInt64(pt.NICRx, nt.NICRx)
			pt.NICTx = saturatingAddInt64(pt.NICTx, nt.NICTx)
			pt.NICTotal = saturatingAddInt64(pt.NICTotal, nt.NICTotal)
			pt.ProxyUp = saturatingAddInt64(pt.ProxyUp, nt.ProxyUp)
			pt.ProxyDown = saturatingAddInt64(pt.ProxyDown, nt.ProxyDown)
			pt.ProxyTotal = saturatingAddInt64(pt.ProxyTotal, nt.ProxyTotal)
			pt.ForwardUp = saturatingAddInt64(pt.ForwardUp, nt.ForwardUp)
			pt.ForwardDown = saturatingAddInt64(pt.ForwardDown, nt.ForwardDown)
			pt.ForwardTotal = saturatingAddInt64(pt.ForwardTotal, nt.ForwardTotal)
			pt.OutboundUp = saturatingAddInt64(pt.OutboundUp, nt.OutboundUp)
			pt.OutboundDown = saturatingAddInt64(pt.OutboundDown, nt.OutboundDown)
			pt.OutboundTotal = saturatingAddInt64(pt.OutboundTotal, nt.OutboundTotal)
			pt.Other = saturatingAddInt64(pt.Other, nt.Other)
		}
		daily = append(daily, pt)
	}

	return ServerTrafficReport{
		Summary: summary,
		Servers: servers,
		Daily:   daily,
	}, nil
}
