package store

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"time"
)

func (s *Store) EvaluateAllNodeQuotas(ctx context.Context, now time.Time, loc *time.Location) ([]int64, error) {
	loc = defaultLocation(loc)
	nodes, err := s.ListNodes(ctx)
	if err != nil {
		return nil, err
	}

	type candidate struct {
		node       Node
		pStartUnix int64
		pEndUnix   int64
	}
	candidates := make([]candidate, 0, len(nodes))
	minStart := int64(math.MaxInt64)
	maxEnd := int64(math.MinInt64)
	candIdx := make(map[int64]int, len(nodes))

	for _, n := range nodes {
		if n.QuotaBytes == 0 && !n.QuotaExceeded && n.QuotaPeriodStart == 0 {
			continue
		}
		pStart, pEnd := QuotaPeriodBounds(now, n.QuotaResetDay, loc)
		ps, pe := pStart.Unix(), pEnd.Unix()
		if ps < minStart {
			minStart = ps
		}
		if pe > maxEnd {
			maxEnd = pe
		}
		candIdx[n.ID] = len(candidates)
		candidates = append(candidates, candidate{node: n, pStartUnix: ps, pEndUnix: pe})
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	// 只读批量加载相关节点的本周期日流量，避免对未变更节点逐个开启写事务。
	type rxTx struct{ rx, tx int64 }
	totals := make([]rxTx, len(candidates))
	rows, err := s.DB.QueryContext(ctx,
		`SELECT node_id, day, rx, tx
		 FROM node_traffic_daily
		 WHERE day >= ? AND day < ?`,
		minStart, maxEnd,
	)
	if err != nil {
		return nil, fmt.Errorf("store: preload node_traffic_daily for quota eval: %w", err)
	}
	for rows.Next() {
		var nid, day, rx, tx int64
		if err := rows.Scan(&nid, &day, &rx, &tx); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: scan node_traffic_daily for quota eval: %w", err)
		}
		if idx, ok := candIdx[nid]; ok {
			c := candidates[idx]
			if day >= c.pStartUnix && day < c.pEndUnix {
				totals[idx].rx = saturatingAddInt64(totals[idx].rx, rx)
				totals[idx].tx = saturatingAddInt64(totals[idx].tx, tx)
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("store: iterate node_traffic_daily for quota eval: %w", err)
	}
	rows.Close()

	var changed []int64
	for i, c := range candidates {
		n := c.node
		needWrite := n.QuotaPeriodStart != c.pStartUnix
		if !needWrite {
			curUsed := SaturatingAddSignedInt64(ComputeQuotaBytes(totals[i].rx, totals[i].tx, n.QuotaMode), n.QuotaCalibBytes)
			var newExceeded, newWarn80, newWarn100 bool
			if n.QuotaBytes > 0 {
				newExceeded = curUsed >= n.QuotaBytes
				newWarn80 = n.QuotaWarned80 || float64(curUsed) >= float64(n.QuotaBytes)*0.8
				newWarn100 = n.QuotaWarned100 || curUsed >= n.QuotaBytes
			}
			prevDisabled := n.QuotaExceeded && n.QuotaAction == QuotaActionDisableInbounds
			nowDisabled := newExceeded && n.QuotaAction == QuotaActionDisableInbounds
			if newExceeded != n.QuotaExceeded || newWarn80 != n.QuotaWarned80 || newWarn100 != n.QuotaWarned100 || nowDisabled != prevDisabled {
				needWrite = true
			}
		}
		if !needWrite {
			continue
		}
		res, err := s.EvaluateNodeQuota(ctx, n.ID, now, loc)
		if err != nil {
			slog.Warn("store: evaluate node quota failed", "node_id", n.ID, "err", err)
			continue
		}
		if res.ConfigChanged {
			changed = append(changed, n.ID)
		}
	}
	return changed, nil
}

// ResetNodeQuotaUsage 通过在单写事务内重读节点配置、汇总本周期流量并将校准偏移设为 -rawUsed，
// 将本周期计量用量原子清零（不破坏 node_traffic_daily 历史明细，FA-D M2），并在清零后重新评估状态以恢复被暂停的入站。
func (s *Store) ResetNodeQuotaUsage(ctx context.Context, nodeID int64, now time.Time, loc *time.Location) (QuotaEvalResult, error) {
	loc = defaultLocation(loc)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return QuotaEvalResult{}, fmt.Errorf("store: begin reset node quota %d: %w", nodeID, err)
	}
	defer tx.Rollback()

	node, err := getNodeTx(ctx, tx, nodeID)
	if err != nil {
		return QuotaEvalResult{}, err
	}
	pStart, pEnd := QuotaPeriodBounds(now, node.QuotaResetDay, loc)
	rawRx, rawTx, err := s.sumNodeTrafficRangeTx(ctx, tx, nodeID, pStart.Unix(), pEnd.Unix())
	if err != nil {
		return QuotaEvalResult{}, fmt.Errorf("store: sum raw traffic for reset node %d: %w", nodeID, err)
	}
	rawUsed := ComputeQuotaBytes(rawRx, rawTx, node.QuotaMode)
	if _, err := tx.ExecContext(ctx,
		`UPDATE nodes
		 SET quota_calib_bytes = ?, quota_warned_80 = 0, quota_warned_100 = 0,
		     quota_period_start = CASE WHEN quota_period_start = 0 THEN ? ELSE quota_period_start END,
		     updated_at = ?
		 WHERE id = ?`,
		-rawUsed, pStart.Unix(), now.Unix(), nodeID,
	); err != nil {
		return QuotaEvalResult{}, fmt.Errorf("store: reset node quota calib %d: %w", nodeID, err)
	}
	if err := tx.Commit(); err != nil {
		return QuotaEvalResult{}, fmt.Errorf("store: commit reset node quota %d: %w", nodeID, err)
	}
	return s.EvaluateNodeQuota(ctx, nodeID, now, loc)
}

// ComputeNodeQuotaForecast 基于近 7 天日均用量推算本周期结束前的预计用量与预计用完时间。
func ComputeNodeQuotaForecast(
	now, periodStart, periodEnd time.Time,
	usedBytes, quotaBytes int64,
	quotaMode string,
	daily []NodeQuotaDailyPoint,
	loc *time.Location,
) NodeQuotaForecast {
	loc = defaultLocation(loc)
	todayStart := DayStartUnix(now.Unix(), loc)
	winStart := todayStart - 6*86400
	if periodStart.Unix() > winStart {
		winStart = periodStart.Unix()
	}

	var recentRx, recentTx int64
	for _, pt := range daily {
		if pt.Day >= winStart && pt.Day <= todayStart {
			recentRx = saturatingAddInt64(recentRx, pt.RxBytes)
			recentTx = saturatingAddInt64(recentTx, pt.TxBytes)
		}
	}
	recentUsed := ComputeQuotaBytes(recentRx, recentTx, quotaMode)

	windowDays := int((todayStart-winStart)/86400) + 1
	if windowDays < 1 {
		windowDays = 1
	}
	if windowDays > 7 {
		windowDays = 7
	}

	avgDaily := recentUsed / int64(windowDays)
	remainingSec := periodEnd.Sub(now).Seconds()
	if remainingSec < 0 {
		remainingSec = 0
	}
	remainingDays := remainingSec / 86400.0
	projected := saturatingAddInt64(usedBytes, int64(math.Round(float64(avgDaily)*remainingDays)))

	f := NodeQuotaForecast{
		AvgDailyBytes:  avgDaily,
		WindowDays:     windowDays,
		ProjectedBytes: projected,
	}

	if quotaBytes > 0 {
		if usedBytes >= quotaBytes {
			f.WillExceedBeforeReset = true
			f.EstimatedExhaustedAt = now.Unix()
		} else if avgDaily > 0 {
			remBytes := float64(quotaBytes - usedBytes)
			daysLeft := remBytes / float64(avgDaily)
			estSec := int64(math.Round(daysLeft * 86400.0))
			estAt := now.Unix() + estSec
			if estAt < periodEnd.Unix() {
				f.WillExceedBeforeReset = true
				f.EstimatedExhaustedAt = estAt
			}
		}
	}
	return f
}

func (s *Store) listNodeTrafficDailyRange(ctx context.Context, nodeID, startUnix, endUnix int64, mode string) ([]NodeQuotaDailyPoint, int64, int64, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT day, rx, tx, unapportioned
		 FROM node_traffic_daily
		 WHERE node_id = ? AND day >= ? AND day < ?
		 ORDER BY day ASC`,
		nodeID, startUnix, endUnix,
	)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("store: list node_traffic_daily: %w", err)
	}
	defer rows.Close()

	out := make([]NodeQuotaDailyPoint, 0)
	var sumRx, sumTx int64
	for rows.Next() {
		var pt NodeQuotaDailyPoint
		var unapp int
		if err := rows.Scan(&pt.Day, &pt.RxBytes, &pt.TxBytes, &unapp); err != nil {
			return nil, 0, 0, fmt.Errorf("store: scan node_traffic_daily: %w", err)
		}
		pt.Unapportioned = unapp != 0
		pt.UsedBytes = ComputeQuotaBytes(pt.RxBytes, pt.TxBytes, mode)
		sumRx = saturatingAddInt64(sumRx, pt.RxBytes)
		sumTx = saturatingAddInt64(sumTx, pt.TxBytes)
		out = append(out, pt)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, 0, fmt.Errorf("store: iterate node_traffic_daily: %w", err)
	}
	return out, sumRx, sumTx, nil
}

// ListNodeQuotaPeriods 返回指定节点的往期额度归档记录（按周期倒序，最多 limit 条）。
func (s *Store) ListNodeQuotaPeriods(ctx context.Context, nodeID int64, limit int) ([]NodeQuotaPeriod, error) {
	if limit <= 0 || limit > 120 {
		limit = 24
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, node_id, period_start, period_end, used_bytes, rx_bytes, tx_bytes, calib_bytes, quota_bytes, quota_mode, created_at
		 FROM node_quota_periods
		 WHERE node_id = ?
		 ORDER BY period_start DESC
		 LIMIT ?`,
		nodeID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list node_quota_periods: %w", err)
	}
	defer rows.Close()

	out := make([]NodeQuotaPeriod, 0)
	for rows.Next() {
		var p NodeQuotaPeriod
		if err := rows.Scan(
			&p.ID, &p.NodeID, &p.PeriodStart, &p.PeriodEnd,
			&p.UsedBytes, &p.RxBytes, &p.TxBytes, &p.CalibBytes,
			&p.QuotaBytes, &p.QuotaMode, &p.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan node_quota_period: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate node_quota_periods: %w", err)
	}
	return out, nil
}

func buildNodeQuotaSummaryFromDaily(
	node Node,
	now, pStart, pEnd time.Time,
	daily []NodeQuotaDailyPoint,
	sumRx, sumTx int64,
	loc *time.Location,
) (NodeQuotaSummary, NodeQuotaForecast) {
	used := SaturatingAddSignedInt64(ComputeQuotaBytes(sumRx, sumTx, node.QuotaMode), node.QuotaCalibBytes)
	var remaining int64
	var pct float64
	if node.QuotaBytes > 0 {
		if node.QuotaBytes > used {
			remaining = node.QuotaBytes - used
		}
		pct = math.Round(float64(used)/float64(node.QuotaBytes)*10000) / 100
	}
	exceeded := node.QuotaExceeded || (node.QuotaBytes > 0 && used >= node.QuotaBytes)
	forecast := ComputeNodeQuotaForecast(now, pStart, pEnd, used, node.QuotaBytes, node.QuotaMode, daily, loc)

	summary := NodeQuotaSummary{
		QuotaBytes:            node.QuotaBytes,
		QuotaResetDay:         node.QuotaResetDay,
		QuotaMode:             node.QuotaMode,
		QuotaCalibBytes:       node.QuotaCalibBytes,
		QuotaAction:           node.QuotaAction,
		RenewPrice:            node.RenewPrice,
		RenewAt:               node.RenewAt,
		PeriodStart:           pStart.Unix(),
		PeriodEnd:             pEnd.Unix(),
		RxBytes:               sumRx,
		TxBytes:               sumTx,
		UsedBytes:             used,
		RemainingBytes:        remaining,
		Percent:               pct,
		Exceeded:              exceeded,
		ExceededReason:        QuotaExceededReason(exceeded, node.QuotaAction),
		WillExceedBeforeReset: forecast.WillExceedBeforeReset,
		EstimatedExhaustedAt:  forecast.EstimatedExhaustedAt,
	}
	return summary, forecast
}

// BuildNodeQuotaSummary 组装单个节点的额度摘要（含预测）。
func (s *Store) BuildNodeQuotaSummary(ctx context.Context, node Node, now time.Time, loc *time.Location) (NodeQuotaSummary, []NodeQuotaDailyPoint, NodeQuotaForecast, error) {
	loc = defaultLocation(loc)
	pStart, pEnd := QuotaPeriodBounds(now, node.QuotaResetDay, loc)
	daily, sumRx, sumTx, err := s.listNodeTrafficDailyRange(ctx, node.ID, pStart.Unix(), pEnd.Unix(), node.QuotaMode)
	if err != nil {
		return NodeQuotaSummary{}, nil, NodeQuotaForecast{}, err
	}
	summary, forecast := buildNodeQuotaSummaryFromDaily(node, now, pStart, pEnd, daily, sumRx, sumTx, loc)
	return summary, daily, forecast, nil
}

// BuildNodeQuotaSummariesBatch 批量组装多个节点的额度摘要，仅执行一次 node_traffic_daily 查询。
func (s *Store) BuildNodeQuotaSummariesBatch(ctx context.Context, nodes []Node, now time.Time, loc *time.Location) (map[int64]NodeQuotaSummary, error) {
	out := make(map[int64]NodeQuotaSummary, len(nodes))
	if len(nodes) == 0 {
		return out, nil
	}
	loc = defaultLocation(loc)

	type nodeWindow struct {
		node   Node
		pStart time.Time
		pEnd   time.Time
		daily  []NodeQuotaDailyPoint
		sumRx  int64
		sumTx  int64
	}
	windows := make([]nodeWindow, len(nodes))
	idxByID := make(map[int64]int, len(nodes))
	minStart := int64(math.MaxInt64)
	maxEnd := int64(math.MinInt64)
	for i, n := range nodes {
		ps, pe := QuotaPeriodBounds(now, n.QuotaResetDay, loc)
		windows[i] = nodeWindow{node: n, pStart: ps, pEnd: pe}
		idxByID[n.ID] = i
		if ps.Unix() < minStart {
			minStart = ps.Unix()
		}
		if pe.Unix() > maxEnd {
			maxEnd = pe.Unix()
		}
	}

	rows, err := s.DB.QueryContext(ctx,
		`SELECT node_id, day, rx, tx, unapportioned
		 FROM node_traffic_daily
		 WHERE day >= ? AND day < ?
		 ORDER BY node_id ASC, day ASC`,
		minStart, maxEnd,
	)
	if err != nil {
		return nil, fmt.Errorf("store: batch list node_traffic_daily: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var nid, day, rx, tx int64
		var unapp int
		if err := rows.Scan(&nid, &day, &rx, &tx, &unapp); err != nil {
			return nil, fmt.Errorf("store: scan batch node_traffic_daily: %w", err)
		}
		idx, ok := idxByID[nid]
		if !ok {
			continue
		}
		w := &windows[idx]
		if day < w.pStart.Unix() || day >= w.pEnd.Unix() {
			continue
		}
		w.daily = append(w.daily, NodeQuotaDailyPoint{
			Day:           day,
			RxBytes:       rx,
			TxBytes:       tx,
			UsedBytes:     ComputeQuotaBytes(rx, tx, w.node.QuotaMode),
			Unapportioned: unapp != 0,
		})
		w.sumRx = saturatingAddInt64(w.sumRx, rx)
		w.sumTx = saturatingAddInt64(w.sumTx, tx)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate batch node_traffic_daily: %w", err)
	}

	for i := range windows {
		w := &windows[i]
		summary, _ := buildNodeQuotaSummaryFromDaily(w.node, now, w.pStart, w.pEnd, w.daily, w.sumRx, w.sumTx, loc)
		out[w.node.ID] = summary
	}
	return out, nil
}

// GetNodeQuotaReport 返回 GET /api/nodes/{id}/quota 所需的完整信息。
func (s *Store) GetNodeQuotaReport(ctx context.Context, nodeID int64, now time.Time, loc *time.Location) (NodeQuotaReport, error) {
	node, err := s.GetNode(ctx, nodeID)
	if err != nil {
		return NodeQuotaReport{}, err
	}
	summary, daily, forecast, err := s.BuildNodeQuotaSummary(ctx, node, now, loc)
	if err != nil {
		return NodeQuotaReport{}, err
	}
	periods, err := s.ListNodeQuotaPeriods(ctx, nodeID, 24)
	if err != nil {
		return NodeQuotaReport{}, err
	}
	return NodeQuotaReport{
		NodeID: node.ID,
		Config: NodeQuotaConfig{
			QuotaBytes:      node.QuotaBytes,
			QuotaResetDay:   node.QuotaResetDay,
			QuotaMode:       node.QuotaMode,
			QuotaCalibBytes: node.QuotaCalibBytes,
			QuotaAction:     node.QuotaAction,
			RenewPrice:      node.RenewPrice,
			RenewAt:         node.RenewAt,
		},
		Current:  summary,
		Daily:    daily,
		Forecast: forecast,
		Periods:  periods,
	}, nil
}

// CleanupOldNodeQuotaPeriods 删除早于 cutoffUnix 的历史周期归档记录。
func (s *Store) CleanupOldNodeQuotaPeriods(ctx context.Context, cutoffUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM node_quota_periods WHERE period_end > 0 AND period_end < ?`, cutoffUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup node_quota_periods: %w", err)
	}
	return res.RowsAffected()
}
