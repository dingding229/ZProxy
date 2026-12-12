package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"strconv"
	"time"

	"zproxy/internal/wire"
)

const (
	QuotaModeBoth = "both"
	QuotaModeMax  = "max"
	QuotaModeUp   = "up"
	QuotaModeDown = "down"

	QuotaActionNone            = "none"
	QuotaActionDisableInbounds = "disable_inbounds"

	EventNodeQuota80             = "node.quota_80"
	EventNodeQuota100            = "node.quota_100"
	EventNodeQuotaExceeded       = "node.quota_exceeded"
	EventNodeQuotaReset          = "node.quota_reset"
	EventNodeQuotaPeriodAdjusted = "node.quota_period_adjusted"
)

// NodeQuotaConfig 表示节点的服务器额度与续费配置。
type NodeQuotaConfig struct {
	QuotaBytes      int64  `json:"quota_bytes"`
	QuotaResetDay   int    `json:"quota_reset_day"`
	QuotaMode       string `json:"quota_mode"`
	QuotaCalibBytes int64  `json:"quota_calib_bytes"`
	QuotaAction     string `json:"quota_action"`
	RenewPrice      string `json:"renew_price"`
	RenewAt         int64  `json:"renew_at"`
}

// NodeQuotaPeriod 对应 node_quota_periods 表的往期结余归档记录。
type NodeQuotaPeriod struct {
	ID          int64  `json:"id"`
	NodeID      int64  `json:"node_id"`
	PeriodStart int64  `json:"period_start"`
	PeriodEnd   int64  `json:"period_end"`
	UsedBytes   int64  `json:"used_bytes"`
	RxBytes     int64  `json:"rx_bytes"`
	TxBytes     int64  `json:"tx_bytes"`
	CalibBytes  int64  `json:"calib_bytes"`
	QuotaBytes  int64  `json:"quota_bytes"`
	QuotaMode   string `json:"quota_mode"`
	CreatedAt   int64  `json:"created_at"`
}

// NodeQuotaDailyPoint 表示本周期内某一天的网卡流量与折算用量。
type NodeQuotaDailyPoint struct {
	Day           int64 `json:"day"`
	RxBytes       int64 `json:"rx_bytes"`
	TxBytes       int64 `json:"tx_bytes"`
	UsedBytes     int64 `json:"used_bytes"`
	Unapportioned bool  `json:"unapportioned,omitempty"`
}

// NodeQuotaForecast 基于近 7 天日均用量的周期预测。
type NodeQuotaForecast struct {
	AvgDailyBytes         int64 `json:"avg_daily_bytes"`
	WindowDays            int   `json:"window_days"`
	ProjectedBytes        int64 `json:"projected_bytes"`
	WillExceedBeforeReset bool  `json:"will_exceed_before_reset"`
	EstimatedExhaustedAt  int64 `json:"estimated_exhausted_at"`
}

// NodeQuotaSummary 用于节点列表/详情的额度摘要。
type NodeQuotaSummary struct {
	QuotaBytes            int64   `json:"quota_bytes"`
	QuotaResetDay         int     `json:"quota_reset_day"`
	QuotaMode             string  `json:"quota_mode"`
	QuotaCalibBytes       int64   `json:"quota_calib_bytes"`
	QuotaAction           string  `json:"quota_action"`
	RenewPrice            string  `json:"renew_price"`
	RenewAt               int64   `json:"renew_at"`
	PeriodStart           int64   `json:"period_start"`
	PeriodEnd             int64   `json:"period_end"`
	RxBytes               int64   `json:"rx_bytes"`
	TxBytes               int64   `json:"tx_bytes"`
	UsedBytes             int64   `json:"used_bytes"`
	RemainingBytes        int64   `json:"remaining_bytes"`
	Percent               float64 `json:"percent"`
	Exceeded              bool    `json:"exceeded"`
	ExceededReason        string  `json:"exceeded_reason,omitempty"`
	WillExceedBeforeReset bool    `json:"will_exceed_before_reset"`
	EstimatedExhaustedAt  int64   `json:"estimated_exhausted_at"`
}

// NodeQuotaReport 是 GET /api/nodes/{id}/quota 的完整返回结构。
type NodeQuotaReport struct {
	NodeID   int64                 `json:"node_id"`
	Config   NodeQuotaConfig       `json:"config"`
	Current  NodeQuotaSummary      `json:"current"`
	Daily    []NodeQuotaDailyPoint `json:"daily"`
	Forecast NodeQuotaForecast     `json:"forecast"`
	Periods  []NodeQuotaPeriod     `json:"periods"`
}

// QuotaEvalResult 描述一次节点额度评估后的状态变更。
type QuotaEvalResult struct {
	RolledOver    bool
	Exceeded      bool
	ConfigChanged bool
}

// ValidQuotaMode 校验计量方式。
func ValidQuotaMode(m string) bool {
	switch m {
	case QuotaModeBoth, QuotaModeMax, QuotaModeUp, QuotaModeDown:
		return true
	default:
		return false
	}
}

// ValidQuotaAction 校验超额动作。
func ValidQuotaAction(a string) bool {
	switch a {
	case QuotaActionNone, QuotaActionDisableInbounds:
		return true
	default:
		return false
	}
}

// QuotaExceededReason 返回面向节点详情展示的超额原因文案。
func QuotaExceededReason(exceeded bool, action string) string {
	if !exceeded {
		return ""
	}
	if action == QuotaActionDisableInbounds {
		return "服务器本周期流量已超额，所有入站已自动暂停，周期重置或调整额度后恢复"
	}
	return "服务器本周期流量已超额"
}

func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

func clampResetDay(year int, month time.Month, resetDay int) int {
	if resetDay < 1 {
		resetDay = 1
	}
	if resetDay > 31 {
		resetDay = 31
	}
	dim := daysInMonth(year, month)
	if resetDay > dim {
		return dim
	}
	return resetDay
}

// QuotaPeriodBounds 计算 now 所在计量周期的起止时间 [start, end)。
// 当 resetDay 大于当月天数时，按当月最后一天处理。
func QuotaPeriodBounds(now time.Time, resetDay int, loc *time.Location) (time.Time, time.Time) {
	loc = defaultLocation(loc)
	if resetDay < 1 || resetDay > 31 {
		resetDay = 1
	}
	t := now.In(loc)
	y, m, _ := t.Date()
	thisReset := time.Date(y, m, clampResetDay(y, m, resetDay), 0, 0, 0, 0, loc)
	if !t.Before(thisReset) {
		ny, nm := y, m+1
		if nm > time.December {
			ny++
			nm = time.January
		}
		nextReset := time.Date(ny, nm, clampResetDay(ny, nm, resetDay), 0, 0, 0, 0, loc)
		return thisReset, nextReset
	}
	py, pm := y, m-1
	if pm < time.January {
		py--
		pm = time.December
	}
	prevReset := time.Date(py, pm, clampResetDay(py, pm, resetDay), 0, 0, 0, 0, loc)
	return prevReset, thisReset
}

// ComputeQuotaBytes 按计量方式将网卡 rx（下行）/ tx（上行）折算为计量字节数。
func ComputeQuotaBytes(rx, tx int64, mode string) int64 {
	if rx < 0 {
		rx = 0
	}
	if tx < 0 {
		tx = 0
	}
	switch mode {
	case QuotaModeUp:
		return tx
	case QuotaModeDown:
		return rx
	case QuotaModeMax:
		if rx >= tx {
			return rx
		}
		return tx
	default: // both
		return saturatingAddInt64(rx, tx)
	}
}

// ComputeNetCounterDelta 计算相邻两次开机累计网卡计数器的增量，处理计数回绕（重启）。
// prevAt == 0 表示首次收到心跳，仅建基线，返回 delta = 0，避免把开机以来的历史累计全算到当天。
func ComputeNetCounterDelta(prevRx, prevTx, prevAt int64, curRx, curTx uint64) (deltaRx, deltaTx int64) {
	return computeNetCounterDeltaForNode(0, prevRx, prevTx, prevAt, curRx, curTx)
}

func computeNetCounterDeltaForNode(nodeID, prevRx, prevTx, prevAt int64, curRx, curTx uint64) (deltaRx, deltaTx int64) {
	if prevAt == 0 {
		return 0, 0
	}
	var drx, dtx uint64
	if prevRx >= 0 && curRx >= uint64(prevRx) {
		drx = curRx - uint64(prevRx)
	} else {
		// 机器或网卡计数回绕：差值为负时以新值为增量
		drx = curRx
	}
	if prevTx >= 0 && curTx >= uint64(prevTx) {
		dtx = curTx - uint64(prevTx)
	} else {
		dtx = curTx
	}
	if drx > MaxSingleTrafficDelta {
		slog.Warn("store: node net rx delta exceeds max delta, clamping to 0", "node_id", nodeID, "delta_rx", drx)
		drx = 0
	}
	if dtx > MaxSingleTrafficDelta {
		slog.Warn("store: node net tx delta exceeds max delta, clamping to 0", "node_id", nodeID, "delta_tx", dtx)
		dtx = 0
	}
	return int64(drx), int64(dtx)
}

// RecordNodeNetCounters 在单事务内将心跳网卡累计值差值累加到 node_traffic_daily，
// 并原子更新 nodes.last_net_rx/tx/at，保证心跳丢失、重复或主控重启均不重复计费。
func (s *Store) RecordNodeNetCounters(ctx context.Context, nodeID int64, rxTotal, txTotal uint64, nowUnix int64, loc *time.Location) (int64, int64, error) {
	if rxTotal == 0 && txTotal == 0 {
		return 0, 0, nil
	}
	loc = defaultLocation(loc)
	if nowUnix <= 0 {
		nowUnix = Now()
	}
	if rxTotal > math.MaxInt64 {
		rxTotal = math.MaxInt64
	}
	if txTotal > math.MaxInt64 {
		txTotal = math.MaxInt64
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("store: begin record net counters: %w", err)
	}
	defer tx.Rollback()

	var prevRx, prevTx, prevAt int64
	if err := tx.QueryRowContext(ctx,
		`SELECT last_net_rx, last_net_tx, last_net_at FROM nodes WHERE id = ?`, nodeID,
	).Scan(&prevRx, &prevTx, &prevAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, 0, ErrNotFound
		}
		return 0, 0, fmt.Errorf("store: query node net counters: %w", err)
	}

	// 若心跳时间戳早于已记录时间（乱序/重放），直接忽略
	if prevAt > 0 && nowUnix < prevAt {
		return 0, 0, nil
	}

	deltaRx, deltaTx := computeNetCounterDeltaForNode(nodeID, prevRx, prevTx, prevAt, rxTotal, txTotal)

	// 无任何计数器变化时跳过无意义的 UPDATE nodes 写事务（PERF）
	if prevAt > 0 && deltaRx == 0 && deltaTx == 0 && int64(rxTotal) == prevRx && int64(txTotal) == prevTx {
		return 0, 0, nil
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE nodes SET last_net_rx = ?, last_net_tx = ?, last_net_at = ? WHERE id = ?`,
		int64(rxTotal), int64(txTotal), nowUnix, nodeID,
	); err != nil {
		return 0, 0, fmt.Errorf("store: update node net counters: %w", err)
	}

	if deltaRx > 0 || deltaTx > 0 {
		dayStart := DayStartUnix(nowUnix, loc)
		unapportioned := 0
		if prevAt > 0 && dayStart > DayStartUnix(prevAt, loc) && nowUnix-prevAt > 3600 {
			unapportioned = 1
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO node_traffic_daily (node_id, day, rx, tx, unapportioned)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(node_id, day) DO UPDATE SET
			   rx = rx + excluded.rx,
			   tx = tx + excluded.tx,
			   unapportioned = MAX(unapportioned, excluded.unapportioned)`,
			nodeID, dayStart, deltaRx, deltaTx, unapportioned,
		); err != nil {
			return 0, 0, fmt.Errorf("store: upsert node_traffic_daily from heartbeat: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("store: commit record net counters: %w", err)
	}
	return deltaRx, deltaTx, nil
}

// RecordNodeNetCounterSnapshots 在单事务内按时间顺序消费 Agent 上报的网卡分时快照，
// 将跨日/跨周期离线期间的累计差值精确分摊到各自所属日期，并在单步跨日超过 1 小时时标注 unapportioned=1（M16）。
func (s *Store) RecordNodeNetCounterSnapshots(
	ctx context.Context,
	nodeID int64,
	snapshots []wire.NetCounterSnapshot,
	masterNow int64,
	loc *time.Location,
) (int64, int64, uint64, uint64, error) {
	if len(snapshots) == 0 {
		return 0, 0, 0, 0, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("store: begin record net snapshots: %w", err)
	}
	defer tx.Rollback()

	drx, dtx, lastRx, lastTx, err := s.recordNodeNetCounterSnapshotsTx(ctx, tx, nodeID, snapshots, masterNow, loc)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, 0, 0, fmt.Errorf("store: commit record net snapshots: %w", err)
	}
	return drx, dtx, lastRx, lastTx, nil
}

// recordNodeNetCounterSnapshotsTx 在调用方事务内消费网卡分时快照（R-08：与主流量账目、last_traffic_seq 原子提交）。
func (s *Store) recordNodeNetCounterSnapshotsTx(
	ctx context.Context,
	tx *sql.Tx,
	nodeID int64,
	snapshots []wire.NetCounterSnapshot,
	masterNow int64,
	loc *time.Location,
) (int64, int64, uint64, uint64, error) {
	if len(snapshots) == 0 {
		return 0, 0, 0, 0, nil
	}
	loc = defaultLocation(loc)
	if masterNow <= 0 {
		masterNow = Now()
	}
	ordered := make([]wire.NetCounterSnapshot, 0, len(snapshots))
	maxFuture := masterNow + 300
	for _, snap := range snapshots {
		if snap.Time <= 0 || (snap.RxTotal == 0 && snap.TxTotal == 0) {
			continue
		}
		if snap.Time > maxFuture {
			snap.Time = masterNow
		}
		if snap.RxTotal > math.MaxInt64 {
			snap.RxTotal = math.MaxInt64
		}
		if snap.TxTotal > math.MaxInt64 {
			snap.TxTotal = math.MaxInt64
		}
		ordered = append(ordered, snap)
	}
	if len(ordered) == 0 {
		return 0, 0, 0, 0, nil
	}
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Time < ordered[j].Time })

	var prevRx, prevTx, prevAt, quotaPeriodStart int64
	if err := tx.QueryRowContext(ctx,
		`SELECT last_net_rx, last_net_tx, last_net_at, quota_period_start FROM nodes WHERE id = ?`, nodeID,
	).Scan(&prevRx, &prevTx, &prevAt, &quotaPeriodStart); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, 0, 0, 0, ErrNotFound
		}
		return 0, 0, 0, 0, fmt.Errorf("store: query node net counters: %w", err)
	}

	var totalDRx, totalDTx int64
	var lateDays map[int64]struct{}
	changed := false
	for _, snap := range ordered {
		if prevAt > 0 && snap.Time < prevAt {
			continue
		}
		drx, dtx := computeNetCounterDeltaForNode(nodeID, prevRx, prevTx, prevAt, snap.RxTotal, snap.TxTotal)
		if drx > 0 || dtx > 0 {
			dayStart := DayStartUnix(snap.Time, loc)
			unapportioned := 0
			if prevAt > 0 && dayStart > DayStartUnix(prevAt, loc) && snap.Time-prevAt > 3600 {
				unapportioned = 1
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO node_traffic_daily (node_id, day, rx, tx, unapportioned)
				 VALUES (?, ?, ?, ?, ?)
				 ON CONFLICT(node_id, day) DO UPDATE SET
				   rx = rx + excluded.rx,
				   tx = tx + excluded.tx,
				   unapportioned = MAX(unapportioned, excluded.unapportioned)`,
				nodeID, dayStart, drx, dtx, unapportioned,
			); err != nil {
				return 0, 0, 0, 0, fmt.Errorf("store: upsert node_traffic_daily from snapshot: %w", err)
			}
			totalDRx = saturatingAddInt64(totalDRx, drx)
			totalDTx = saturatingAddInt64(totalDTx, dtx)
			// R2-10：若迟到快照落入已归档的历史额度周期（dayStart < quota_period_start），标记待重算归档表。
			if quotaPeriodStart > 0 && dayStart < quotaPeriodStart {
				if lateDays == nil {
					lateDays = make(map[int64]struct{})
				}
				lateDays[dayStart] = struct{}{}
			}
		}
		if prevAt == 0 || snap.Time > prevAt || int64(snap.RxTotal) != prevRx || int64(snap.TxTotal) != prevTx {
			prevRx = int64(snap.RxTotal)
			prevTx = int64(snap.TxTotal)
			prevAt = snap.Time
			changed = true
		}
	}

	if len(lateDays) > 0 {
		if err := s.reconcileArchivedQuotaPeriodsTx(ctx, tx, nodeID, lateDays, masterNow); err != nil {
			return 0, 0, 0, 0, err
		}
	}

	if changed {
		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes SET last_net_rx = ?, last_net_tx = ?, last_net_at = ? WHERE id = ?`,
			prevRx, prevTx, prevAt, nodeID,
		); err != nil {
			return 0, 0, 0, 0, fmt.Errorf("store: update node net counters from snapshots: %w", err)
		}
	}
	return totalDRx, totalDTx, uint64(prevRx), uint64(prevTx), nil
}

// reconcileArchivedQuotaPeriodsTx 在迟到网卡快照更新了历史日账后，在同一事务内重算受影响的已归档
// node_quota_periods 周期（保留该周期归档时的 quota_mode 与 calib_bytes），并写入可审计的调整事件（R2-10）。
func (s *Store) reconcileArchivedQuotaPeriodsTx(
	ctx context.Context,
	tx *sql.Tx,
	nodeID int64,
	lateDays map[int64]struct{},
	nowUnix int64,
) error {
	type archivedPeriod struct {
		periodStart int64
		periodEnd   int64
		rxBytes     int64
		txBytes     int64
		usedBytes   int64
		calibBytes  int64
		quotaMode   string
	}
	affected := make(map[int64]archivedPeriod)
	for day := range lateDays {
		rows, err := tx.QueryContext(ctx,
			`SELECT period_start, period_end, rx_bytes, tx_bytes, used_bytes, calib_bytes, quota_mode
			   FROM node_quota_periods
			  WHERE node_id = ? AND period_start <= ? AND period_end > ?`,
			nodeID, day, day,
		)
		if err != nil {
			return fmt.Errorf("store: find archived quota periods for node %d day %d: %w", nodeID, day, err)
		}
		for rows.Next() {
			var p archivedPeriod
			if err := rows.Scan(&p.periodStart, &p.periodEnd, &p.rxBytes, &p.txBytes, &p.usedBytes, &p.calibBytes, &p.quotaMode); err != nil {
				rows.Close()
				return fmt.Errorf("store: scan archived quota period: %w", err)
			}
			affected[p.periodStart] = p
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("store: iterate archived quota periods: %w", err)
		}
		rows.Close()
	}
	if len(affected) == 0 {
		return nil
	}

	starts := make([]int64, 0, len(affected))
	for ps := range affected {
		starts = append(starts, ps)
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })

	for _, ps := range starts {
		p := affected[ps]
		newRx, newTx, err := s.sumNodeTrafficRangeTx(ctx, tx, nodeID, p.periodStart, p.periodEnd)
		if err != nil {
			return err
		}
		newUsed := SaturatingAddSignedInt64(ComputeQuotaBytes(newRx, newTx, p.quotaMode), p.calibBytes)
		if newRx == p.rxBytes && newTx == p.txBytes && newUsed == p.usedBytes {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE node_quota_periods
			    SET rx_bytes = ?, tx_bytes = ?, used_bytes = ?
			  WHERE node_id = ? AND period_start = ?`,
			newRx, newTx, newUsed, nodeID, p.periodStart,
		); err != nil {
			return fmt.Errorf("store: update archived quota period (%d,%d): %w", nodeID, p.periodStart, err)
		}
		if err := insertEventTx(ctx, tx, EventNodeQuotaPeriodAdjusted, nodeID, map[string]any{
			"period_start":   p.periodStart,
			"period_end":     p.periodEnd,
			"quota_mode":     p.quotaMode,
			"calib_bytes":    p.calibBytes,
			"old_rx_bytes":   p.rxBytes,
			"old_tx_bytes":   p.txBytes,
			"old_used_bytes": p.usedBytes,
			"new_rx_bytes":   newRx,
			"new_tx_bytes":   newTx,
			"new_used_bytes": newUsed,
		}, nowUnix); err != nil {
			return fmt.Errorf("store: record archived quota period adjustment event (%d,%d): %w", nodeID, p.periodStart, err)
		}
	}
	return nil
}

// UpdateNodeQuota 更新节点的服务器流量额度与续费展示字段。
func (s *Store) UpdateNodeQuota(ctx context.Context, id int64, cfg NodeQuotaConfig) (Node, error) {
	if cfg.QuotaResetDay < 1 || cfg.QuotaResetDay > 31 {
		cfg.QuotaResetDay = 1
	}
	if !ValidQuotaMode(cfg.QuotaMode) {
		cfg.QuotaMode = QuotaModeBoth
	}
	if !ValidQuotaAction(cfg.QuotaAction) {
		cfg.QuotaAction = QuotaActionNone
	}
	if cfg.QuotaBytes < 0 {
		cfg.QuotaBytes = 0
	} else if cfg.QuotaBytes > MaxPlanTrafficBytes {
		return Node{}, fmt.Errorf("%w: quota_bytes exceeds 1 EiB", ErrLimitExceeded)
	}
	if cfg.QuotaCalibBytes < -MaxPlanTrafficBytes || cfg.QuotaCalibBytes > MaxPlanTrafficBytes {
		return Node{}, fmt.Errorf("%w: quota_calib_bytes out of range", ErrLimitExceeded)
	}
	if cfg.RenewAt < 0 {
		cfg.RenewAt = 0
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Node{}, fmt.Errorf("store: begin update node quota %d: %w", id, err)
	}
	defer tx.Rollback()

	oldNode, err := getNodeTx(ctx, tx, id)
	if err != nil {
		return Node{}, err
	}

	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE nodes
		 SET quota_bytes = ?, quota_reset_day = ?, quota_mode = ?, quota_calib_bytes = ?,
		     quota_action = ?, renew_price = ?, renew_at = ?, updated_at = ?
		 WHERE id = ?`,
		cfg.QuotaBytes, cfg.QuotaResetDay, cfg.QuotaMode, cfg.QuotaCalibBytes,
		cfg.QuotaAction, cfg.RenewPrice, cfg.RenewAt, now, id,
	)
	if err != nil {
		return Node{}, fmt.Errorf("store: update node quota %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Node{}, fmt.Errorf("store: update node quota rows: %w", err)
	}
	if n == 0 {
		return Node{}, ErrNotFound
	}
	updated, err := getNodeTx(ctx, tx, id)
	if err != nil {
		return Node{}, err
	}
	oldQuotaDisabled := oldNode.QuotaExceeded && oldNode.QuotaAction == QuotaActionDisableInbounds
	newQuotaDisabled := updated.QuotaExceeded && updated.QuotaAction == QuotaActionDisableInbounds
	if oldQuotaDisabled != newQuotaDisabled {
		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`,
			now, id,
		); err != nil {
			return Node{}, fmt.Errorf("store: bump revision on quota action toggle %d: %w", id, err)
		}
		updated.Revision++
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(id, 10),
		ObjectName: updated.Name,
		Action:     HistoryActionUpdate,
		Before:     makeNodeSnapshot(oldNode),
		After:      makeNodeSnapshot(updated),
	}); herr != nil {
		return Node{}, herr
	}
	if err := tx.Commit(); err != nil {
		return Node{}, fmt.Errorf("store: commit update node quota %d: %w", id, err)
	}
	return updated, nil
}

func (s *Store) sumNodeTrafficRangeTx(ctx context.Context, tx *sql.Tx, nodeID, startUnix, endUnix int64) (rx, txBytes int64, err error) {
	err = tx.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(rx), 0), COALESCE(SUM(tx), 0)
		 FROM node_traffic_daily
		 WHERE node_id = ? AND day >= ? AND day < ?`,
		nodeID, startUnix, endUnix,
	).Scan(&rx, &txBytes)
	if err != nil {
		return 0, 0, fmt.Errorf("store: sum node_traffic_daily: %w", err)
	}
	return rx, txBytes, nil
}

func insertEventTx(ctx context.Context, tx *sql.Tx, eventType string, nodeID int64, payload map[string]any, nowUnix int64) error {
	b, _ := json.Marshal(payload)
	if len(b) == 0 {
		b = []byte("{}")
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO events (type, user_id, user_plan_id, node_id, payload_json, created_at)
		 VALUES (?, 0, 0, ?, ?, ?)`,
		eventType, nodeID, string(b), nowUnix,
	)
	if err != nil {
		return fmt.Errorf("store: insert event %s: %w", eventType, err)
	}
	return nil
}

// EvaluateNodeQuota 评估指定节点的当前周期状态：
// 1. 跨周期时归档上一周期结余至 node_quota_periods，清零校准值与告警标志，若之前超额则自动恢复；
// 2. 计算本周期已用字节，触发 80% / 100% / exceeded 事件；
// 3. 当 disable_inbounds 的超额状态发生变化时，递增节点 revision 并返回 ConfigChanged = true。
func (s *Store) EvaluateNodeQuota(ctx context.Context, nodeID int64, now time.Time, loc *time.Location) (QuotaEvalResult, error) {
	loc = defaultLocation(loc)
	nowUnix := now.Unix()

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return QuotaEvalResult{}, fmt.Errorf("store: begin evaluate node quota: %w", err)
	}
	defer tx.Rollback()

	node, err := getNodeTx(ctx, tx, nodeID)
	if err != nil {
		return QuotaEvalResult{}, err
	}

	pStart, pEnd := QuotaPeriodBounds(now, node.QuotaResetDay, loc)
	pStartUnix := pStart.Unix()
	pEndUnix := pEnd.Unix()

	var res QuotaEvalResult
	prevDisabled := node.QuotaExceeded && node.QuotaAction == QuotaActionDisableInbounds

	// 1. 周期滚动与归档
	if node.QuotaPeriodStart == 0 {
		node.QuotaPeriodStart = pStartUnix
		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes SET quota_period_start = ? WHERE id = ?`, pStartUnix, node.ID,
		); err != nil {
			return QuotaEvalResult{}, fmt.Errorf("store: init quota_period_start: %w", err)
		}
	} else if pStartUnix > node.QuotaPeriodStart {
		// 跨一个或多个周期：按每个自然周期边界逐段归档至 node_quota_periods（M16），
		// 校准值仅计入首个旧周期，后续已结束周期校准值为 0。
		const maxArchiveSteps = 1200
		curStart := node.QuotaPeriodStart
		calib := node.QuotaCalibBytes
		var lastArchivedStart, lastArchivedEnd, lastArchivedUsed int64
		for step := 0; curStart < pStartUnix && step < maxArchiveSteps; step++ {
			_, nextEnd := QuotaPeriodBounds(time.Unix(curStart, 0), node.QuotaResetDay, loc)
			segEnd := nextEnd.Unix()
			if segEnd <= curStart {
				break
			}
			if segEnd > pStartUnix {
				segEnd = pStartUnix
			}
			prevRx, prevTx, err := s.sumNodeTrafficRangeTx(ctx, tx, node.ID, curStart, segEnd)
			if err != nil {
				return QuotaEvalResult{}, err
			}
			prevUsed := SaturatingAddSignedInt64(ComputeQuotaBytes(prevRx, prevTx, node.QuotaMode), calib)
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO node_quota_periods
				   (node_id, period_start, period_end, used_bytes, rx_bytes, tx_bytes, calib_bytes, quota_bytes, quota_mode, created_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				 ON CONFLICT(node_id, period_start) DO NOTHING`,
				node.ID, curStart, segEnd, prevUsed, prevRx, prevTx, calib, node.QuotaBytes, node.QuotaMode, nowUnix,
			); err != nil {
				return QuotaEvalResult{}, fmt.Errorf("store: archive node_quota_period: %w", err)
			}
			lastArchivedStart = curStart
			lastArchivedEnd = segEnd
			lastArchivedUsed = prevUsed
			calib = 0
			curStart = segEnd
		}

		wasExceeded := node.QuotaExceeded
		node.QuotaPeriodStart = pStartUnix
		node.QuotaCalibBytes = 0
		node.QuotaWarned80 = false
		node.QuotaWarned100 = false
		node.QuotaExceeded = false
		res.RolledOver = true

		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes
			 SET quota_period_start = ?, quota_calib_bytes = 0,
			     quota_warned_80 = 0, quota_warned_100 = 0, quota_exceeded = 0, updated_at = ?
			 WHERE id = ?`,
			pStartUnix, nowUnix, node.ID,
		); err != nil {
			return QuotaEvalResult{}, fmt.Errorf("store: reset node quota for new period: %w", err)
		}

		if wasExceeded || node.QuotaBytes > 0 {
			if err := insertEventTx(ctx, tx, EventNodeQuotaReset, node.ID, map[string]any{
				"node_name":    node.Name,
				"prev_start":   lastArchivedStart,
				"prev_end":     lastArchivedEnd,
				"prev_used":    lastArchivedUsed,
				"period_start": pStartUnix,
				"period_end":   pEndUnix,
				"quota_bytes":  node.QuotaBytes,
				"was_exceeded": wasExceeded,
			}, nowUnix); err != nil {
				slog.Warn("store: insert node quota event failed", "node_id", node.ID, "event_type", EventNodeQuotaReset, "err", err)
			}
		}
	} else if pStartUnix < node.QuotaPeriodStart {
		// 管理员调大了 reset_day 导致周期起始点前移，更新记录起点
		node.QuotaPeriodStart = pStartUnix
		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes SET quota_period_start = ? WHERE id = ?`, pStartUnix, node.ID,
		); err != nil {
			return QuotaEvalResult{}, fmt.Errorf("store: sync quota_period_start: %w", err)
		}
	}

	// 2. 计算本周期用量并检查阈值（未配置额度且无遗留超额/告警状态时跳过 SUM 查询）
	var curUsed int64
	if node.QuotaBytes > 0 {
		curRx, curTx, err := s.sumNodeTrafficRangeTx(ctx, tx, node.ID, pStartUnix, pEndUnix)
		if err != nil {
			return QuotaEvalResult{}, err
		}
		curUsed = SaturatingAddSignedInt64(ComputeQuotaBytes(curRx, curTx, node.QuotaMode), node.QuotaCalibBytes)
	}

	newExceeded := node.QuotaBytes > 0 && curUsed >= node.QuotaBytes
	newWarn80 := node.QuotaWarned80
	newWarn100 := node.QuotaWarned100

	if node.QuotaBytes > 0 {
		if !newWarn80 && float64(curUsed) >= float64(node.QuotaBytes)*0.8 {
			newWarn80 = true
			if err := insertEventTx(ctx, tx, EventNodeQuota80, node.ID, map[string]any{
				"node_name":    node.Name,
				"used_bytes":   curUsed,
				"quota_bytes":  node.QuotaBytes,
				"period_start": pStartUnix,
				"period_end":   pEndUnix,
			}, nowUnix); err != nil {
				slog.Warn("store: insert node quota event failed", "node_id", node.ID, "event_type", EventNodeQuota80, "err", err)
			}
		}
		if !newWarn100 && curUsed >= node.QuotaBytes {
			newWarn100 = true
			if err := insertEventTx(ctx, tx, EventNodeQuota100, node.ID, map[string]any{
				"node_name":    node.Name,
				"used_bytes":   curUsed,
				"quota_bytes":  node.QuotaBytes,
				"period_start": pStartUnix,
				"period_end":   pEndUnix,
			}, nowUnix); err != nil {
				slog.Warn("store: insert node quota event failed", "node_id", node.ID, "event_type", EventNodeQuota100, "err", err)
			}
		}
		if newExceeded && !node.QuotaExceeded {
			if err := insertEventTx(ctx, tx, EventNodeQuotaExceeded, node.ID, map[string]any{
				"node_name":    node.Name,
				"used_bytes":   curUsed,
				"quota_bytes":  node.QuotaBytes,
				"quota_action": node.QuotaAction,
				"period_start": pStartUnix,
				"period_end":   pEndUnix,
			}, nowUnix); err != nil {
				slog.Warn("store: insert node quota event failed", "node_id", node.ID, "event_type", EventNodeQuotaExceeded, "err", err)
			}
		}
	} else {
		newExceeded = false
		newWarn80 = false
		newWarn100 = false
	}

	nowDisabled := newExceeded && node.QuotaAction == QuotaActionDisableInbounds
	if nowDisabled != prevDisabled {
		res.ConfigChanged = true
		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`,
			nowUnix, node.ID,
		); err != nil {
			return QuotaEvalResult{}, fmt.Errorf("store: bump node revision on quota change: %w", err)
		}
	}

	if newExceeded != node.QuotaExceeded || newWarn80 != node.QuotaWarned80 || newWarn100 != node.QuotaWarned100 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes
			 SET quota_exceeded = ?, quota_warned_80 = ?, quota_warned_100 = ?, updated_at = ?
			 WHERE id = ?`,
			boolToInt(newExceeded), boolToInt(newWarn80), boolToInt(newWarn100), nowUnix, node.ID,
		); err != nil {
			return QuotaEvalResult{}, fmt.Errorf("store: update node quota flags: %w", err)
		}
	}

	res.Exceeded = newExceeded
	if err := tx.Commit(); err != nil {
		return QuotaEvalResult{}, fmt.Errorf("store: commit evaluate node quota: %w", err)
	}
	return res, nil
}

// EvaluateAllNodeQuotas 评估全部节点额度（供定时任务每分钟调用），返回需要重新下发配置的节点 ID 列表。
// 先通过一次只读批量查询预判每个节点是否发生周期切换或阈值/超额状态变化，仅对确需变更的节点开启写事务。
