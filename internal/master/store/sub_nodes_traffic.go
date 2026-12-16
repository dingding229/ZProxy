package store

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"
)

// SubNodeTrafficStat 表示单个订阅节点在指定时间范围内的去重用量统计。
type SubNodeTrafficStat struct {
	SubNode      SubNode
	Up           int64
	Down         int64
	Estimated    bool
	MergedTarget string // 外部入口不单独统计："direct"（与直连合并统计）| "relay"（与该中转合并统计）| ""
}

// OverviewComparison 表示概览页所需的昨日同期、上月同期与今日峰值速率。
type OverviewComparison struct {
	YesterdaySameTime *TrafficPair
	LastMonthSameTime *TrafficPair
	TodayPeakBps      int64
}

// QuerySubNodeTraffic 单次聚合查询计算所有订阅节点在 [fromUnix, toUnix] 区间内的去重流量：
//   - 中转订阅节点 = 对应转发流量 - 以该转发为下一跳（relay_forward_id）的其他转发流量；
//   - 直连订阅节点 = 对应入站流量 - 直接指向该入站（relay_inbound_id）的转发流量；
//   - 所有相减结果截断至 >= 0；存在相减关系时 Estimated = true，无转发指向的直连节点 Estimated = false。
//
// 仅执行固定 3 条聚合 SQL（禁止逐节点查询）。
func (s *Store) QuerySubNodeTraffic(ctx context.Context, fromUnix, toUnix int64) ([]SubNodeTrafficStat, error) {
	subNodes, err := s.ListSubNodes(ctx, SubNodeFilter{})
	if err != nil {
		return nil, fmt.Errorf("store: sub-node traffic list sub_nodes: %w", err)
	}
	if len(subNodes) == 0 {
		return []SubNodeTrafficStat{}, nil
	}

	// 1. 按入站聚合流量（使用 traffic_daily，不受小时表短保留期限制）
	inbTraffic := make(map[int64]TrafficPair)
	inbRows, err := s.DB.QueryContext(ctx,
		`SELECT inbound_id, COALESCE(SUM(up), 0), COALESCE(SUM(down), 0)
		   FROM traffic_daily
		  WHERE day >= ? AND day <= ?
		  GROUP BY inbound_id`,
		fromUnix, toUnix,
	)
	if err != nil {
		return nil, fmt.Errorf("store: sub-node traffic inbound totals: %w", err)
	}
	for inbRows.Next() {
		var inbID, up, down int64
		if err := inbRows.Scan(&inbID, &up, &down); err != nil {
			_ = inbRows.Close()
			return nil, fmt.Errorf("store: scan inbound traffic total: %w", err)
		}
		inbTraffic[inbID] = TrafficPair{Up: up, Down: down}
	}
	if err := inbRows.Err(); err != nil {
		_ = inbRows.Close()
		return nil, err
	}
	_ = inbRows.Close()

	// 2. 一次性读取全部转发拓扑及其在区间内的流量（forward_traffic_hourly）
	fwdTraffic := make(map[int64]TrafficPair)
	childFwdSum := make(map[int64]TrafficPair)       // parent_forward_id -> sum(child forwards)
	hasChildFwd := make(map[int64]bool)              // parent_forward_id -> true
	directRelayFwdSum := make(map[int64]TrafficPair) // inbound_id -> sum(forwards with relay_inbound_id)
	hasRelayToInbound := make(map[int64]bool)        // inbound_id -> true

	fwdRows, err := s.DB.QueryContext(ctx,
		`SELECT f.id, COALESCE(f.relay_inbound_id, 0), COALESCE(f.relay_forward_id, 0),
		        COALESCE(t.up, 0), COALESCE(t.down, 0)
		   FROM forwards f
		   LEFT JOIN (
		     SELECT forward_id, SUM(up) AS up, SUM(down) AS down
		       FROM forward_traffic_hourly
		      WHERE hour_ts >= ? AND hour_ts <= ?
		      GROUP BY forward_id
		   ) t ON t.forward_id = f.id`,
		fromUnix, toUnix,
	)
	if err != nil {
		return nil, fmt.Errorf("store: sub-node traffic forward totals: %w", err)
	}
	for fwdRows.Next() {
		var fid, relayInbID, relayFwdID, up, down int64
		if err := fwdRows.Scan(&fid, &relayInbID, &relayFwdID, &up, &down); err != nil {
			_ = fwdRows.Close()
			return nil, fmt.Errorf("store: scan forward traffic total: %w", err)
		}
		fwdTraffic[fid] = TrafficPair{Up: up, Down: down}
		if relayFwdID > 0 {
			// 多跳上游转发：其流量已计入下一跳 relay_forward_id，仅从父转发中减去，不再重复从落地入站减去。
			hasChildFwd[relayFwdID] = true
			cur := childFwdSum[relayFwdID]
			cur.Up += up
			cur.Down += down
			childFwdSum[relayFwdID] = cur
		} else if relayInbID > 0 {
			// 直接指向落地入站的转发（末跳中转）：从直连入站流量中减去。
			hasRelayToInbound[relayInbID] = true
			cur := directRelayFwdSum[relayInbID]
			cur.Up += up
			cur.Down += down
			directRelayFwdSum[relayInbID] = cur
		}
	}
	if err := fwdRows.Err(); err != nil {
		_ = fwdRows.Close()
		return nil, err
	}
	_ = fwdRows.Close()

	// 3. 计算每个订阅节点的去重上下行流量
	out := make([]SubNodeTrafficStat, 0, len(subNodes))
	for _, sn := range subNodes {
		var up, down int64
		var estimated bool
		var mergedTarget string

		if sn.Kind == SubNodeKindExternal {
			if sn.ExtEntryTargetForwardID != nil && *sn.ExtEntryTargetForwardID > 0 {
				mergedTarget = "relay"
			} else {
				mergedTarget = "direct"
			}
		} else if sn.Kind == SubNodeKindRelay && sn.ForwardID != nil && *sn.ForwardID > 0 {
			fid := *sn.ForwardID
			raw := fwdTraffic[fid]
			sub := childFwdSum[fid]
			up = raw.Up - sub.Up
			down = raw.Down - sub.Down
			estimated = hasChildFwd[fid]
		} else {
			raw := inbTraffic[sn.InboundID]
			sub := directRelayFwdSum[sn.InboundID]
			up = raw.Up - sub.Up
			down = raw.Down - sub.Down
			estimated = hasRelayToInbound[sn.InboundID]
		}

		if up < 0 {
			up = 0
		}
		if down < 0 {
			down = 0
		}

		out = append(out, SubNodeTrafficStat{
			SubNode:      sn,
			Up:           up,
			Down:         down,
			Estimated:    estimated,
			MergedTarget: mergedTarget,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		ti := out[i].Up + out[i].Down
		tj := out[j].Up + out[j].Down
		if ti != tj {
			return ti > tj
		}
		if out[i].SubNode.Sort != out[j].SubNode.Sort {
			return out[i].SubNode.Sort < out[j].SubNode.Sort
		}
		return out[i].SubNode.ID < out[j].SubNode.ID
	})
	return out, nil
}

// OverviewComparisonStats 查询概览页同比数据（昨日同一时刻、上月同期）与今日峰值速率。
// 若历史周期无任何记录，对应指针返回 nil，前端展示「—」而非假百分比。
func (s *Store) OverviewComparisonStats(ctx context.Context, nowUnix int64, loc *time.Location) (OverviewComparison, error) {
	loc = defaultLocation(loc)
	nowT := time.Unix(nowUnix, 0).In(loc)
	todayStartT := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 0, 0, 0, 0, loc)
	todayStart := todayStartT.Unix()

	var res OverviewComparison

	// 1. 昨日同一时刻（按小时桶：昨日完整整点小时全额计入，当前对应小时桶按本小时已过比例折算）
	yestStartT := todayStartT.AddDate(0, 0, -1)
	yestStart := yestStartT.Unix()
	elapsedSec := nowUnix - todayStart
	if elapsedSec < 0 {
		elapsedSec = 0
	}
	fullHours := elapsedSec / 3600
	partialSec := elapsedSec % 3600
	yestFullEnd := yestStart + fullHours*3600

	var yCnt, yUp, yDown int64
	if fullHours > 0 {
		if err := s.DB.QueryRowContext(ctx,
			`SELECT COUNT(*), COALESCE(SUM(up), 0), COALESCE(SUM(down), 0)
			   FROM traffic_hourly
			  WHERE hour >= ? AND hour < ?`,
			yestStart, yestFullEnd,
		).Scan(&yCnt, &yUp, &yDown); err != nil {
			return res, fmt.Errorf("store: overview yesterday full hours: %w", err)
		}
	}
	if partialSec > 0 {
		var pCnt, pUp, pDown int64
		if err := s.DB.QueryRowContext(ctx,
			`SELECT COUNT(*), COALESCE(SUM(up), 0), COALESCE(SUM(down), 0)
			   FROM traffic_hourly
			  WHERE hour = ?`,
			yestFullEnd,
		).Scan(&pCnt, &pUp, &pDown); err != nil {
			return res, fmt.Errorf("store: overview yesterday partial hour: %w", err)
		}
		if pCnt > 0 {
			ratio := float64(partialSec) / 3600.0
			yCnt += pCnt
			yUp += int64(math.Round(float64(pUp) * ratio))
			yDown += int64(math.Round(float64(pDown) * ratio))
		}
	}
	if yCnt > 0 {
		res.YesterdaySameTime = &TrafficPair{Up: yUp, Down: yDown}
	}

	// 2. 上月同期（按日桶：上月 1 日至同日前一日全额计入，上月同日按今日已过比例折算）
	thisMonthStartT := time.Date(nowT.Year(), nowT.Month(), 1, 0, 0, 0, 0, loc)
	lastMonthStartT := thisMonthStartT.AddDate(0, -1, 0)
	lastMonthLastDayT := thisMonthStartT.AddDate(0, 0, -1)
	sameDay := nowT.Day()
	if sameDay > lastMonthLastDayT.Day() {
		sameDay = lastMonthLastDayT.Day()
	}
	lastMonthSameDayT := time.Date(lastMonthStartT.Year(), lastMonthStartT.Month(), sameDay, 0, 0, 0, 0, loc)
	var lmCnt, lmUp, lmDown int64
	if lastMonthSameDayT.After(lastMonthStartT) {
		if err := s.DB.QueryRowContext(ctx,
			`SELECT COUNT(*), COALESCE(SUM(up), 0), COALESCE(SUM(down), 0)
			   FROM traffic_daily
			  WHERE day >= ? AND day < ?`,
			lastMonthStartT.Unix(), lastMonthSameDayT.Unix(),
		).Scan(&lmCnt, &lmUp, &lmDown); err != nil {
			return res, fmt.Errorf("store: overview last month full days: %w", err)
		}
	}
	if elapsedSec > 0 {
		var sdCnt, sdUp, sdDown int64
		if err := s.DB.QueryRowContext(ctx,
			`SELECT COUNT(*), COALESCE(SUM(up), 0), COALESCE(SUM(down), 0)
			   FROM traffic_daily
			  WHERE day = ?`,
			lastMonthSameDayT.Unix(),
		).Scan(&sdCnt, &sdUp, &sdDown); err != nil {
			return res, fmt.Errorf("store: overview last month same day: %w", err)
		}
		if sdCnt > 0 {
			dayRatio := float64(elapsedSec) / 86400.0
			lmCnt += sdCnt
			lmUp += int64(math.Round(float64(sdUp) * dayRatio))
			lmDown += int64(math.Round(float64(sdDown) * dayRatio))
		}
	}
	if lmCnt > 0 {
		res.LastMonthSameTime = &TrafficPair{Up: lmUp, Down: lmDown}
	}

	// 3. 今日全网节点小时峰值速率（字节/秒）
	var peakBps int64
	if err := s.DB.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(peak_rx + peak_tx), 0)
		   FROM node_peak_hourly
		  WHERE hour >= ?`,
		todayStart,
	).Scan(&peakBps); err != nil {
		return res, fmt.Errorf("store: overview today peak bps: %w", err)
	}
	res.TodayPeakBps = peakBps

	return res, nil
}
