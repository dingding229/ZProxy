package store

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// ---------- 查询：网速峰值 ----------

type UserInboundPeakSummary struct {
	UserID     int64  `json:"user_id"`
	UserName   string `json:"user_name"`
	InboundID  int64  `json:"inbound_id"`
	InboundTag string `json:"inbound_tag"`
	NodeID     int64  `json:"node_id"`
	NodeName   string `json:"node_name"`
	PeakUp     int64  `json:"peak_up"`
	PeakDown   int64  `json:"peak_down"`
	PeakUpAt   int64  `json:"peak_up_at"`
	PeakDownAt int64  `json:"peak_down_at"`
}

type UserInboundPeakPoint struct {
	Hour       int64  `json:"hour"`
	UserID     int64  `json:"user_id"`
	UserName   string `json:"user_name"`
	InboundID  int64  `json:"inbound_id"`
	InboundTag string `json:"inbound_tag"`
	NodeID     int64  `json:"node_id"`
	NodeName   string `json:"node_name"`
	PeakUp     int64  `json:"peak_up"`
	PeakDown   int64  `json:"peak_down"`
}

type NodePeakSummary struct {
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
	PeakRx   int64  `json:"peak_rx"`
	PeakTx   int64  `json:"peak_tx"`
	PeakRxAt int64  `json:"peak_rx_at"`
	PeakTxAt int64  `json:"peak_tx_at"`
}

type NodePeakPoint struct {
	Hour     int64  `json:"hour"`
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
	PeakRx   int64  `json:"peak_rx"`
	PeakTx   int64  `json:"peak_tx"`
}

type TrafficPeaksReport struct {
	UserInbounds      []UserInboundPeakSummary `json:"user_inbounds"`
	UserInboundSeries []UserInboundPeakPoint   `json:"user_inbound_series"`
	Nodes             []NodePeakSummary        `json:"nodes"`
	NodeSeries        []NodePeakPoint          `json:"node_series"`
}

// QueryTrafficPeaks 查询用户×入站峰值与节点网卡峰值（支持时间、节点、用户、入站筛选）。
func (s *Store) QueryTrafficPeaks(ctx context.Context, fromHour, toHour, nodeID, userID, inboundID int64) (TrafficPeaksReport, error) {
	rep := TrafficPeaksReport{
		UserInbounds:      make([]UserInboundPeakSummary, 0),
		UserInboundSeries: make([]UserInboundPeakPoint, 0),
		Nodes:             make([]NodePeakSummary, 0),
		NodeSeries:        make([]NodePeakPoint, 0),
	}

	// 1. 用户×入站峰值
	{
		q := `SELECT p.hour, p.user_id, COALESCE(u.name, 'user#' || p.user_id),
		             p.inbound_id, COALESCE(i.tag, 'inbound#' || p.inbound_id),
		             COALESCE(i.node_id, 0), COALESCE(n.name, 'node#' || COALESCE(i.node_id, 0)),
		             p.peak_up, p.peak_down
		        FROM traffic_peak_hourly p
		        LEFT JOIN users u ON u.id = p.user_id
		        LEFT JOIN inbounds i ON i.id = p.inbound_id
		        LEFT JOIN nodes n ON n.id = i.node_id
		       WHERE p.hour >= ? AND p.hour <= ?`
		args := []any{fromHour, toHour}
		if nodeID > 0 {
			q += ` AND i.node_id = ?`
			args = append(args, nodeID)
		}
		if userID > 0 {
			q += ` AND p.user_id = ?`
			args = append(args, userID)
		}
		if inboundID > 0 {
			q += ` AND p.inbound_id = ?`
			args = append(args, inboundID)
		}
		q += ` ORDER BY p.hour ASC, p.user_id ASC, p.inbound_id ASC`

		rows, err := s.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return rep, fmt.Errorf("store: query traffic_peak_hourly: %w", err)
		}
		const maxUserInboundPeakSeriesPoints = 50000
		type uiKey struct{ uid, inbID int64 }
		byUI := make(map[uiKey]*UserInboundPeakSummary)
		for rows.Next() {
			var pt UserInboundPeakPoint
			if err := rows.Scan(&pt.Hour, &pt.UserID, &pt.UserName, &pt.InboundID, &pt.InboundTag,
				&pt.NodeID, &pt.NodeName, &pt.PeakUp, &pt.PeakDown); err != nil {
				rows.Close()
				return rep, fmt.Errorf("store: scan traffic_peak_hourly: %w", err)
			}
			if len(rep.UserInboundSeries) < maxUserInboundPeakSeriesPoints {
				rep.UserInboundSeries = append(rep.UserInboundSeries, pt)
			}
			k := uiKey{pt.UserID, pt.InboundID}
			sum := byUI[k]
			if sum == nil {
				sum = &UserInboundPeakSummary{
					UserID:     pt.UserID,
					UserName:   pt.UserName,
					InboundID:  pt.InboundID,
					InboundTag: pt.InboundTag,
					NodeID:     pt.NodeID,
					NodeName:   pt.NodeName,
				}
				byUI[k] = sum
			}
			if pt.PeakUp > sum.PeakUp {
				sum.PeakUp = pt.PeakUp
				sum.PeakUpAt = pt.Hour
			}
			if pt.PeakDown > sum.PeakDown {
				sum.PeakDown = pt.PeakDown
				sum.PeakDownAt = pt.Hour
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return rep, err
		}
		rows.Close()

		for _, sum := range byUI {
			rep.UserInbounds = append(rep.UserInbounds, *sum)
		}
		sort.Slice(rep.UserInbounds, func(i, j int) bool {
			mi := max(rep.UserInbounds[i].PeakUp, rep.UserInbounds[i].PeakDown)
			mj := max(rep.UserInbounds[j].PeakUp, rep.UserInbounds[j].PeakDown)
			if mi != mj {
				return mi > mj
			}
			if rep.UserInbounds[i].UserID != rep.UserInbounds[j].UserID {
				return rep.UserInbounds[i].UserID < rep.UserInbounds[j].UserID
			}
			return rep.UserInbounds[i].InboundID < rep.UserInbounds[j].InboundID
		})
	}

	// 2. 节点网卡峰值（按用户/入站筛选时若未指定则查全部节点）
	if userID == 0 && inboundID == 0 {
		q := `SELECT p.hour, p.node_id, COALESCE(n.name, 'node#' || p.node_id), p.peak_rx, p.peak_tx
		        FROM node_peak_hourly p
		        LEFT JOIN nodes n ON n.id = p.node_id
		       WHERE p.hour >= ? AND p.hour <= ?`
		args := []any{fromHour, toHour}
		if nodeID > 0 {
			q += ` AND p.node_id = ?`
			args = append(args, nodeID)
		}
		q += ` ORDER BY p.hour ASC, p.node_id ASC`

		rows, err := s.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return rep, fmt.Errorf("store: query node_peak_hourly: %w", err)
		}
		byNode := make(map[int64]*NodePeakSummary)
		for rows.Next() {
			var pt NodePeakPoint
			if err := rows.Scan(&pt.Hour, &pt.NodeID, &pt.NodeName, &pt.PeakRx, &pt.PeakTx); err != nil {
				rows.Close()
				return rep, fmt.Errorf("store: scan node_peak_hourly: %w", err)
			}
			rep.NodeSeries = append(rep.NodeSeries, pt)
			sum := byNode[pt.NodeID]
			if sum == nil {
				sum = &NodePeakSummary{NodeID: pt.NodeID, NodeName: pt.NodeName}
				byNode[pt.NodeID] = sum
			}
			if pt.PeakRx > sum.PeakRx {
				sum.PeakRx = pt.PeakRx
				sum.PeakRxAt = pt.Hour
			}
			if pt.PeakTx > sum.PeakTx {
				sum.PeakTx = pt.PeakTx
				sum.PeakTxAt = pt.Hour
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return rep, err
		}
		rows.Close()

		for _, sum := range byNode {
			rep.Nodes = append(rep.Nodes, *sum)
		}
		sort.Slice(rep.Nodes, func(i, j int) bool {
			mi := max(rep.Nodes[i].PeakRx, rep.Nodes[i].PeakTx)
			mj := max(rep.Nodes[j].PeakRx, rep.Nodes[j].PeakTx)
			if mi != mj {
				return mi > mj
			}
			return rep.Nodes[i].NodeID < rep.Nodes[j].NodeID
		})
	}

	return rep, nil
}

// ---------- 查询：转发流量 ----------

type ForwardTrafficDetailItem struct {
	ForwardID int64  `json:"forward_id"`
	Name      string `json:"name"`
	NodeID    int64  `json:"node_id"`
	NodeName  string `json:"node_name"`
	Listen    string `json:"listen"`
	Port      int    `json:"port"`
	Network   string `json:"network"`
	Up        int64  `json:"up"`
	Down      int64  `json:"down"`
	Total     int64  `json:"total"`
}

type ForwardTrafficDetailReport struct {
	Forwards []ForwardTrafficDetailItem `json:"forwards"`
	Daily    []DailyTrafficPoint        `json:"daily"`
}

// QueryForwardTrafficDetail 按转发规则聚合区间流量及每日序列。
func (s *Store) QueryForwardTrafficDetail(ctx context.Context, fromDay, toDay, nodeID int64, loc *time.Location) (ForwardTrafficDetailReport, error) {
	loc = defaultLocation(loc)
	q := `SELECT f.id, f.name, f.node_id, COALESCE(n.name, 'node#' || f.node_id),
	             f.listen, f.port, f.network, ft.hour_ts, ft.up, ft.down
	        FROM forward_traffic_hourly ft
	        JOIN forwards f ON f.id = ft.forward_id
	        LEFT JOIN nodes n ON n.id = f.node_id
	       WHERE ft.hour_ts >= ? AND ft.hour_ts < ?`
	toNextDay := time.Unix(toDay, 0).In(loc).AddDate(0, 0, 1).Unix()
	args := []any{fromDay, toNextDay}
	if nodeID > 0 {
		q += ` AND f.node_id = ?`
		args = append(args, nodeID)
	}
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return ForwardTrafficDetailReport{}, fmt.Errorf("store: query forward traffic detail: %w", err)
	}
	defer rows.Close()

	byFwd := make(map[int64]*ForwardTrafficDetailItem)
	byDay := make(map[int64]*DailyTrafficPoint)
	for rows.Next() {
		var fid, nid, hourTs, up, down int64
		var name, nname, listen, network string
		var port int
		if err := rows.Scan(&fid, &name, &nid, &nname, &listen, &port, &network, &hourTs, &up, &down); err != nil {
			return ForwardTrafficDetailReport{}, fmt.Errorf("store: scan forward traffic detail: %w", err)
		}
		day := DayStartUnix(hourTs, loc)
		if day < fromDay || day > toDay {
			continue
		}
		it := byFwd[fid]
		if it == nil {
			it = &ForwardTrafficDetailItem{
				ForwardID: fid,
				Name:      name,
				NodeID:    nid,
				NodeName:  nname,
				Listen:    listen,
				Port:      port,
				Network:   network,
			}
			byFwd[fid] = it
		}
		it.Up = saturatingAddInt64(it.Up, up)
		it.Down = saturatingAddInt64(it.Down, down)
		it.Total = saturatingAddInt64(it.Up, it.Down)

		dp := byDay[day]
		if dp == nil {
			dp = &DailyTrafficPoint{Day: day}
			byDay[day] = dp
		}
		dp.Up = saturatingAddInt64(dp.Up, up)
		dp.Down = saturatingAddInt64(dp.Down, down)
		dp.Total = saturatingAddInt64(dp.Up, dp.Down)
	}
	if err := rows.Err(); err != nil {
		return ForwardTrafficDetailReport{}, err
	}

	fwds := make([]ForwardTrafficDetailItem, 0, len(byFwd))
	for _, it := range byFwd {
		fwds = append(fwds, *it)
	}
	sort.Slice(fwds, func(i, j int) bool {
		if fwds[i].Total != fwds[j].Total {
			return fwds[i].Total > fwds[j].Total
		}
		return fwds[i].ForwardID < fwds[j].ForwardID
	})

	daily := make([]DailyTrafficPoint, 0, len(byDay))
	for _, dp := range byDay {
		daily = append(daily, *dp)
	}
	sort.Slice(daily, func(i, j int) bool { return daily[i].Day < daily[j].Day })

	return ForwardTrafficDetailReport{Forwards: fwds, Daily: daily}, nil
}

// ---------- 查询：未归属流量 ----------

type UnattributedDayPoint struct {
	Day        int64 `json:"day"`
	NICTotal   int64 `json:"nic_total"`
	Attributed int64 `json:"attributed"`
	Other      int64 `json:"other"`
}

type UnattributedNodeItem struct {
	NodeID     int64                  `json:"node_id"`
	NodeName   string                 `json:"node_name"`
	NICTotal   int64                  `json:"nic_total"`
	Attributed int64                  `json:"attributed"`
	Other      int64                  `json:"other"`
	Daily      []UnattributedDayPoint `json:"daily"`
}

type UnattributedTrafficReport struct {
	Nodes []UnattributedNodeItem `json:"nodes"`
	Daily []UnattributedDayPoint `json:"daily"`
}

// QueryUnattributedTraffic 返回每节点「其他（未归属）」流量的每日趋势与汇总。
func (s *Store) QueryUnattributedTraffic(ctx context.Context, fromDay, toDay, nodeID int64, loc *time.Location) (UnattributedTrafficReport, error) {
	loc = defaultLocation(loc)
	nodeNames, nodeOrder, err := s.loadNodeNames(ctx, nodeID)
	if err != nil {
		return UnattributedTrafficReport{}, err
	}

	type nodeDayMap map[int64]*ServerTrafficTotals
	perNodeDay := make(map[int64]nodeDayMap, len(nodeOrder))
	ensure := func(nid, day int64) *ServerTrafficTotals {
		m := perNodeDay[nid]
		if m == nil {
			m = make(nodeDayMap)
			perNodeDay[nid] = m
		}
		if _, ok := nodeNames[nid]; !ok {
			nodeNames[nid] = fmt.Sprintf("node#%d", nid)
			nodeOrder = append(nodeOrder, nid)
		}
		t := m[day]
		if t == nil {
			t = &ServerTrafficTotals{}
			m[day] = t
		}
		return t
	}

	// 1. node_traffic_daily
	{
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
			return UnattributedTrafficReport{}, fmt.Errorf("store: unattributed node_traffic_daily: %w", err)
		}
		for rows.Next() {
			var nid, day, rx, tx int64
			if err := rows.Scan(&nid, &day, &rx, &tx); err != nil {
				rows.Close()
				return UnattributedTrafficReport{}, err
			}
			t := ensure(nid, day)
			t.NICRx = saturatingAddInt64(t.NICRx, rx)
			t.NICTx = saturatingAddInt64(t.NICTx, tx)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return UnattributedTrafficReport{}, err
		}
		rows.Close()
	}

	// 2. traffic_daily (proxy)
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
		q += ` GROUP BY i.node_id, td.day`
		rows, err := s.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return UnattributedTrafficReport{}, fmt.Errorf("store: unattributed proxy traffic: %w", err)
		}
		for rows.Next() {
			var nid, day, up, down int64
			if err := rows.Scan(&nid, &day, &up, &down); err != nil {
				rows.Close()
				return UnattributedTrafficReport{}, err
			}
			t := ensure(nid, day)
			t.ProxyUp = saturatingAddInt64(t.ProxyUp, up)
			t.ProxyDown = saturatingAddInt64(t.ProxyDown, down)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return UnattributedTrafficReport{}, err
		}
		rows.Close()
	}

	// 3. forward_traffic_hourly
	{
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
			return UnattributedTrafficReport{}, fmt.Errorf("store: unattributed forward traffic: %w", err)
		}
		for rows.Next() {
			var nid, hourTs, up, down int64
			if err := rows.Scan(&nid, &hourTs, &up, &down); err != nil {
				rows.Close()
				return UnattributedTrafficReport{}, err
			}
			day := DayStartUnix(hourTs, loc)
			if day < fromDay || day > toDay {
				continue
			}
			t := ensure(nid, day)
			t.ForwardUp = saturatingAddInt64(t.ForwardUp, up)
			t.ForwardDown = saturatingAddInt64(t.ForwardDown, down)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return UnattributedTrafficReport{}, err
		}
		rows.Close()
	}

	// 4. outbound_traffic_daily
	{
		fromStr := time.Unix(fromDay, 0).In(loc).Format("2006-01-02")
		toStr := time.Unix(toDay, 0).In(loc).Format("2006-01-02")
		q := `SELECT node_id, day, COALESCE(SUM(up), 0), COALESCE(SUM(down), 0)
		        FROM outbound_traffic_daily
		       WHERE day >= ? AND day <= ?`
		args := []any{fromStr, toStr}
		if nodeID > 0 {
			q += ` AND node_id = ?`
			args = append(args, nodeID)
		}
		q += ` GROUP BY node_id, day`
		rows, err := s.DB.QueryContext(ctx, q, args...)
		if err != nil {
			return UnattributedTrafficReport{}, fmt.Errorf("store: unattributed outbound traffic: %w", err)
		}
		for rows.Next() {
			var nid, up, down int64
			var dayStr string
			if err := rows.Scan(&nid, &dayStr, &up, &down); err != nil {
				rows.Close()
				return UnattributedTrafficReport{}, err
			}
			parsed, perr := time.ParseInLocation("2006-01-02", dayStr, loc)
			if perr != nil {
				continue
			}
			t := ensure(nid, parsed.Unix())
			t.OutboundUp = saturatingAddInt64(t.OutboundUp, up)
			t.OutboundDown = saturatingAddInt64(t.OutboundDown, down)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return UnattributedTrafficReport{}, err
		}
		rows.Close()
	}

	totalByDay := make(map[int64]*UnattributedDayPoint)
	nodes := make([]UnattributedNodeItem, 0, len(nodeOrder))
	for _, nid := range nodeOrder {
		item := UnattributedNodeItem{
			NodeID:   nid,
			NodeName: nodeNames[nid],
			Daily:    make([]UnattributedDayPoint, 0),
		}
		m := perNodeDay[nid]
		days := make([]int64, 0, len(m))
		for d := range m {
			days = append(days, d)
		}
		sort.Slice(days, func(i, j int) bool { return days[i] < days[j] })
		for _, d := range days {
			t := m[d]
			computeServerTotals(t)
			proxyOrOut := t.ProxyTotal
			if t.OutboundTotal > proxyOrOut {
				proxyOrOut = t.OutboundTotal
			}
			attr := saturatingAddInt64(proxyOrOut, t.ForwardTotal)
			pt := UnattributedDayPoint{
				Day:        d,
				NICTotal:   t.NICTotal,
				Attributed: attr,
				Other:      t.Other,
			}
			item.Daily = append(item.Daily, pt)
			item.NICTotal = saturatingAddInt64(item.NICTotal, pt.NICTotal)
			item.Attributed = saturatingAddInt64(item.Attributed, pt.Attributed)
			item.Other = saturatingAddInt64(item.Other, pt.Other)

			tdp := totalByDay[d]
			if tdp == nil {
				tdp = &UnattributedDayPoint{Day: d}
				totalByDay[d] = tdp
			}
			tdp.NICTotal = saturatingAddInt64(tdp.NICTotal, pt.NICTotal)
			tdp.Attributed = saturatingAddInt64(tdp.Attributed, pt.Attributed)
			tdp.Other = saturatingAddInt64(tdp.Other, pt.Other)
		}
		nodes = append(nodes, item)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Other != nodes[j].Other {
			return nodes[i].Other > nodes[j].Other
		}
		return nodes[i].NodeID < nodes[j].NodeID
	})

	daily := make([]UnattributedDayPoint, 0, len(totalByDay))
	for _, dp := range totalByDay {
		daily = append(daily, *dp)
	}
	sort.Slice(daily, func(i, j int) bool { return daily[i].Day < daily[j].Day })

	return UnattributedTrafficReport{Nodes: nodes, Daily: daily}, nil
}
