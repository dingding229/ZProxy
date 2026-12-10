package store

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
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
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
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

	for _, e := range entries {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_ip_daily (user_id, day, ip, first_seen, last_seen, max_conns)
			 VALUES (?, ?, ?, ?, ?, ?)
			 ON CONFLICT(user_id, day, ip) DO UPDATE SET
			   first_seen = MIN(first_seen, excluded.first_seen),
			   last_seen  = MAX(last_seen, excluded.last_seen),
			   max_conns  = MAX(max_conns, excluded.max_conns)`,
			e.userID, dayStart, e.ip, reportTime, reportTime, e.maxConns,
		); err != nil {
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
	NodeID    int64                      `json:"node_id"`
	NodeName  string                     `json:"node_name"`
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
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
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
		args := []any{fromDay, toDay + 86400}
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

// ---------- 查询：按用户 ----------

type DailyTrafficPoint struct {
	Day   int64 `json:"day"`
	Up    int64 `json:"up"`
	Down  int64 `json:"down"`
	Total int64 `json:"total"`
}

type UserInboundBreakdown struct {
	InboundID  int64  `json:"inbound_id"`
	InboundTag string `json:"inbound_tag"`
	NodeID     int64  `json:"node_id"`
	NodeName   string `json:"node_name"`
	Protocol   string `json:"protocol"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	Total      int64  `json:"total"`
}

type UserTrafficDetailItem struct {
	UserID   int64                  `json:"user_id"`
	UserName string                 `json:"user_name"`
	Up       int64                  `json:"up"`
	Down     int64                  `json:"down"`
	Total    int64                  `json:"total"`
	Inbounds []UserInboundBreakdown `json:"inbounds"`
}

type UserTrafficDetailReport struct {
	Users []UserTrafficDetailItem `json:"users"`
	Daily []DailyTrafficPoint     `json:"daily"`
}

// QueryUserTrafficDetail 按用户维度聚合原始上下行、按入站拆分及每日序列（基于 traffic_daily）。
func (s *Store) QueryUserTrafficDetail(ctx context.Context, fromDay, toDay, nodeID, userID int64) (UserTrafficDetailReport, error) {
	q := `SELECT td.user_id, COALESCE(u.name, 'user#' || td.user_id),
	             td.inbound_id, COALESCE(i.tag, 'inbound#' || td.inbound_id),
	             COALESCE(i.node_id, 0), COALESCE(n.name, 'node#' || COALESCE(i.node_id, 0)),
	             COALESCE(i.protocol, ''),
	             COALESCE(SUM(td.up), 0), COALESCE(SUM(td.down), 0)
	        FROM traffic_daily td
	        LEFT JOIN users u ON u.id = td.user_id
	        LEFT JOIN inbounds i ON i.id = td.inbound_id
	        LEFT JOIN nodes n ON n.id = i.node_id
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
	q += ` GROUP BY td.user_id, td.inbound_id`

	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return UserTrafficDetailReport{}, fmt.Errorf("store: query user traffic detail: %w", err)
	}
	byUser := make(map[int64]*UserTrafficDetailItem)
	for rows.Next() {
		var uid, inbID, nid, up, down int64
		var uname, tag, nname, proto string
		if err := rows.Scan(&uid, &uname, &inbID, &tag, &nid, &nname, &proto, &up, &down); err != nil {
			rows.Close()
			return UserTrafficDetailReport{}, fmt.Errorf("store: scan user traffic detail: %w", err)
		}
		item := byUser[uid]
		if item == nil {
			item = &UserTrafficDetailItem{UserID: uid, UserName: uname}
			byUser[uid] = item
		}
		item.Up = saturatingAddInt64(item.Up, up)
		item.Down = saturatingAddInt64(item.Down, down)
		item.Total = saturatingAddInt64(item.Up, item.Down)
		item.Inbounds = append(item.Inbounds, UserInboundBreakdown{
			InboundID:  inbID,
			InboundTag: tag,
			NodeID:     nid,
			NodeName:   nname,
			Protocol:   proto,
			Up:         up,
			Down:       down,
			Total:      saturatingAddInt64(up, down),
		})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return UserTrafficDetailReport{}, err
	}
	rows.Close()

	users := make([]UserTrafficDetailItem, 0, len(byUser))
	for _, it := range byUser {
		sort.Slice(it.Inbounds, func(i, j int) bool {
			if it.Inbounds[i].Total != it.Inbounds[j].Total {
				return it.Inbounds[i].Total > it.Inbounds[j].Total
			}
			return it.Inbounds[i].InboundID < it.Inbounds[j].InboundID
		})
		users = append(users, *it)
	}
	sort.Slice(users, func(i, j int) bool {
		if users[i].Total != users[j].Total {
			return users[i].Total > users[j].Total
		}
		return users[i].UserID < users[j].UserID
	})

	// 每日序列
	dq := `SELECT td.day, COALESCE(SUM(td.up), 0), COALESCE(SUM(td.down), 0)
	         FROM traffic_daily td`
	dargs := []any{}
	if nodeID > 0 {
		dq += ` JOIN inbounds i ON i.id = td.inbound_id`
	}
	dq += ` WHERE td.day >= ? AND td.day <= ?`
	dargs = append(dargs, fromDay, toDay)
	if nodeID > 0 {
		dq += ` AND i.node_id = ?`
		dargs = append(dargs, nodeID)
	}
	if userID > 0 {
		dq += ` AND td.user_id = ?`
		dargs = append(dargs, userID)
	}
	dq += ` GROUP BY td.day ORDER BY td.day ASC`
	drows, err := s.DB.QueryContext(ctx, dq, dargs...)
	if err != nil {
		return UserTrafficDetailReport{}, fmt.Errorf("store: query user traffic daily: %w", err)
	}
	defer drows.Close()
	daily := make([]DailyTrafficPoint, 0)
	for drows.Next() {
		var p DailyTrafficPoint
		if err := drows.Scan(&p.Day, &p.Up, &p.Down); err != nil {
			return UserTrafficDetailReport{}, fmt.Errorf("store: scan user traffic daily: %w", err)
		}
		p.Total = saturatingAddInt64(p.Up, p.Down)
		daily = append(daily, p)
	}
	return UserTrafficDetailReport{Users: users, Daily: daily}, drows.Err()
}

// ---------- 查询：按入站（含用户排行） ----------

type InboundTopUser struct {
	UserID   int64  `json:"user_id"`
	UserName string `json:"user_name"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
	Total    int64  `json:"total"`
}

type InboundTrafficDetailItem struct {
	InboundID  int64            `json:"inbound_id"`
	InboundTag string           `json:"inbound_tag"`
	NodeID     int64            `json:"node_id"`
	NodeName   string           `json:"node_name"`
	Protocol   string           `json:"protocol"`
	Port       int              `json:"port"`
	Up         int64            `json:"up"`
	Down       int64            `json:"down"`
	Total      int64            `json:"total"`
	TopUsers   []InboundTopUser `json:"top_users"`
}

type InboundTrafficDetailReport struct {
	Inbounds []InboundTrafficDetailItem `json:"inbounds"`
	Daily    []DailyTrafficPoint        `json:"daily"`
}

// QueryInboundTrafficDetail 按入站维度聚合上下行、每入站用户排行及每日序列（基于 traffic_daily）。
func (s *Store) QueryInboundTrafficDetail(ctx context.Context, fromDay, toDay, nodeID, userID, inboundID int64) (InboundTrafficDetailReport, error) {
	q := `SELECT td.inbound_id, COALESCE(i.tag, 'inbound#' || td.inbound_id),
	             COALESCE(i.node_id, 0), COALESCE(n.name, 'node#' || COALESCE(i.node_id, 0)),
	             COALESCE(i.protocol, ''), COALESCE(i.port, 0),
	             td.user_id, COALESCE(u.name, 'user#' || td.user_id),
	             COALESCE(SUM(td.up), 0), COALESCE(SUM(td.down), 0)
	        FROM traffic_daily td
	        LEFT JOIN inbounds i ON i.id = td.inbound_id
	        LEFT JOIN nodes n ON n.id = i.node_id
	        LEFT JOIN users u ON u.id = td.user_id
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
	if inboundID > 0 {
		q += ` AND td.inbound_id = ?`
		args = append(args, inboundID)
	}
	q += ` GROUP BY td.inbound_id, td.user_id`

	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return InboundTrafficDetailReport{}, fmt.Errorf("store: query inbound traffic detail: %w", err)
	}
	byInb := make(map[int64]*InboundTrafficDetailItem)
	for rows.Next() {
		var inbID, nid, uid, up, down int64
		var tag, nname, proto, uname string
		var port int
		if err := rows.Scan(&inbID, &tag, &nid, &nname, &proto, &port, &uid, &uname, &up, &down); err != nil {
			rows.Close()
			return InboundTrafficDetailReport{}, fmt.Errorf("store: scan inbound traffic detail: %w", err)
		}
		item := byInb[inbID]
		if item == nil {
			item = &InboundTrafficDetailItem{
				InboundID:  inbID,
				InboundTag: tag,
				NodeID:     nid,
				NodeName:   nname,
				Protocol:   proto,
				Port:       port,
			}
			byInb[inbID] = item
		}
		item.Up = saturatingAddInt64(item.Up, up)
		item.Down = saturatingAddInt64(item.Down, down)
		item.Total = saturatingAddInt64(item.Up, item.Down)
		item.TopUsers = append(item.TopUsers, InboundTopUser{
			UserID:   uid,
			UserName: uname,
			Up:       up,
			Down:     down,
			Total:    saturatingAddInt64(up, down),
		})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return InboundTrafficDetailReport{}, err
	}
	rows.Close()

	const maxTopUsers = 20
	inbounds := make([]InboundTrafficDetailItem, 0, len(byInb))
	for _, it := range byInb {
		sort.Slice(it.TopUsers, func(i, j int) bool {
			if it.TopUsers[i].Total != it.TopUsers[j].Total {
				return it.TopUsers[i].Total > it.TopUsers[j].Total
			}
			return it.TopUsers[i].UserID < it.TopUsers[j].UserID
		})
		if len(it.TopUsers) > maxTopUsers {
			it.TopUsers = it.TopUsers[:maxTopUsers]
		}
		inbounds = append(inbounds, *it)
	}
	sort.Slice(inbounds, func(i, j int) bool {
		if inbounds[i].Total != inbounds[j].Total {
			return inbounds[i].Total > inbounds[j].Total
		}
		return inbounds[i].InboundID < inbounds[j].InboundID
	})

	dq := `SELECT td.day, COALESCE(SUM(td.up), 0), COALESCE(SUM(td.down), 0)
	         FROM traffic_daily td`
	dargs := []any{}
	if nodeID > 0 {
		dq += ` JOIN inbounds i ON i.id = td.inbound_id`
	}
	dq += ` WHERE td.day >= ? AND td.day <= ?`
	dargs = append(dargs, fromDay, toDay)
	if nodeID > 0 {
		dq += ` AND i.node_id = ?`
		dargs = append(dargs, nodeID)
	}
	if userID > 0 {
		dq += ` AND td.user_id = ?`
		dargs = append(dargs, userID)
	}
	if inboundID > 0 {
		dq += ` AND td.inbound_id = ?`
		dargs = append(dargs, inboundID)
	}
	dq += ` GROUP BY td.day ORDER BY td.day ASC`
	drows, err := s.DB.QueryContext(ctx, dq, dargs...)
	if err != nil {
		return InboundTrafficDetailReport{}, fmt.Errorf("store: query inbound traffic daily: %w", err)
	}
	defer drows.Close()
	daily := make([]DailyTrafficPoint, 0)
	for drows.Next() {
		var p DailyTrafficPoint
		if err := drows.Scan(&p.Day, &p.Up, &p.Down); err != nil {
			return InboundTrafficDetailReport{}, fmt.Errorf("store: scan inbound traffic daily: %w", err)
		}
		p.Total = saturatingAddInt64(p.Up, p.Down)
		daily = append(daily, p)
	}
	return InboundTrafficDetailReport{Inbounds: inbounds, Daily: daily}, drows.Err()
}

// ---------- 查询：连接 IP ----------

type UserIPDailyRow struct {
	UserID    int64  `json:"user_id"`
	UserName  string `json:"user_name"`
	Day       int64  `json:"day"`
	IP        string `json:"ip"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
	MaxConns  int    `json:"max_conns"`
}

// QueryUserIPDaily 查询用户连接 IP 明细（支持用户、IP 精确/前缀过滤与分页）。
func (s *Store) QueryUserIPDaily(ctx context.Context, fromDay, toDay, userID int64, ipFilter string, limit, offset int) ([]UserIPDailyRow, int, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}

	where := ` WHERE d.day >= ? AND d.day <= ?`
	args := []any{fromDay, toDay}
	if userID > 0 {
		where += ` AND d.user_id = ?`
		args = append(args, userID)
	}
	ipFilter = strings.ToLower(strings.TrimSpace(ipFilter))
	if ipFilter != "" {
		// 使用字节范围比较替代 LIKE 'prefix%'，避免通配符注入并允许 SQLite 走 idx_user_ip_daily_ip_day 索引
		upper, hasUpper := asciiPrefixUpperBound(ipFilter)
		if hasUpper {
			where += ` AND d.ip >= ? AND d.ip < ?`
			args = append(args, ipFilter, upper)
		} else {
			where += ` AND d.ip >= ?`
			args = append(args, ipFilter)
		}
	}

	var total int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_ip_daily d`+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count user_ip_daily: %w", err)
	}

	q := `SELECT d.user_id, COALESCE(u.name, 'user#' || d.user_id),
	             d.day, d.ip, d.first_seen, d.last_seen, d.max_conns
	        FROM user_ip_daily d
	        LEFT JOIN users u ON u.id = d.user_id` + where +
		` ORDER BY d.day DESC, d.last_seen DESC, d.user_id ASC, d.ip ASC LIMIT ? OFFSET ?`
	qargs := append(append([]any{}, args...), limit, offset)

	rows, err := s.DB.QueryContext(ctx, q, qargs...)
	if err != nil {
		return nil, 0, fmt.Errorf("store: query user_ip_daily: %w", err)
	}
	defer rows.Close()

	out := make([]UserIPDailyRow, 0)
	for rows.Next() {
		var r UserIPDailyRow
		if err := rows.Scan(&r.UserID, &r.UserName, &r.Day, &r.IP, &r.FirstSeen, &r.LastSeen, &r.MaxConns); err != nil {
			return nil, 0, fmt.Errorf("store: scan user_ip_daily: %w", err)
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// asciiPrefixUpperBound 计算前缀字符串在二进制字典序下的最小严格上界，
// 使得 s >= prefix AND s < upper 等价于前缀匹配；若所有字节均为 0xFF 则无上界。
func asciiPrefixUpperBound(prefix string) (string, bool) {
	b := []byte(prefix)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < 0xff {
			b[i]++
			return string(b[:i+1]), true
		}
	}
	return "", false
}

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
		type uiKey struct{ uid, inbID int64 }
		byUI := make(map[uiKey]*UserInboundPeakSummary)
		for rows.Next() {
			var pt UserInboundPeakPoint
			if err := rows.Scan(&pt.Hour, &pt.UserID, &pt.UserName, &pt.InboundID, &pt.InboundTag,
				&pt.NodeID, &pt.NodeName, &pt.PeakUp, &pt.PeakDown); err != nil {
				rows.Close()
				return rep, fmt.Errorf("store: scan traffic_peak_hourly: %w", err)
			}
			rep.UserInboundSeries = append(rep.UserInboundSeries, pt)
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
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
	q := `SELECT f.id, f.name, f.node_id, COALESCE(n.name, 'node#' || f.node_id),
	             f.listen, f.port, f.network, ft.hour_ts, ft.up, ft.down
	        FROM forward_traffic_hourly ft
	        JOIN forwards f ON f.id = ft.forward_id
	        LEFT JOIN nodes n ON n.id = f.node_id
	       WHERE ft.hour_ts >= ? AND ft.hour_ts < ?`
	args := []any{fromDay, toDay + 86400}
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
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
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
		args := []any{fromDay, toDay + 86400}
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
