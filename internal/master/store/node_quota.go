package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"time"
)

const (
	QuotaModeBoth = "both"
	QuotaModeMax  = "max"
	QuotaModeUp   = "up"
	QuotaModeDown = "down"

	QuotaActionNone            = "none"
	QuotaActionDisableInbounds = "disable_inbounds"

	EventNodeQuota80       = "node.quota_80"
	EventNodeQuota100      = "node.quota_100"
	EventNodeQuotaExceeded = "node.quota_exceeded"
	EventNodeQuotaReset    = "node.quota_reset"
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
	Day       int64 `json:"day"`
	RxBytes   int64 `json:"rx_bytes"`
	TxBytes   int64 `json:"tx_bytes"`
	UsedBytes int64 `json:"used_bytes"`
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
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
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
		slog.Warn("store: node net rx delta exceeds max delta, clamping to 0", "delta_rx", drx)
		drx = 0
	}
	if dtx > MaxSingleTrafficDelta {
		slog.Warn("store: node net tx delta exceeds max delta, clamping to 0", "delta_tx", dtx)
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
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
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

	deltaRx, deltaTx := ComputeNetCounterDelta(prevRx, prevTx, prevAt, rxTotal, txTotal)

	if _, err := tx.ExecContext(ctx,
		`UPDATE nodes SET last_net_rx = ?, last_net_tx = ?, last_net_at = ? WHERE id = ?`,
		int64(rxTotal), int64(txTotal), nowUnix, nodeID,
	); err != nil {
		return 0, 0, fmt.Errorf("store: update node net counters: %w", err)
	}

	if deltaRx > 0 || deltaTx > 0 {
		dayStart := DayStartUnix(nowUnix, loc)
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO node_traffic_daily (node_id, day, rx, tx)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT(node_id, day) DO UPDATE SET
			   rx = rx + excluded.rx,
			   tx = tx + excluded.tx`,
			nodeID, dayStart, deltaRx, deltaTx,
		); err != nil {
			return 0, 0, fmt.Errorf("store: upsert node_traffic_daily from heartbeat: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("store: commit record net counters: %w", err)
	}
	return deltaRx, deltaTx, nil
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
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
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
		// 上一周期结束：归档至 node_quota_periods
		prevStart := node.QuotaPeriodStart
		prevEnd := pStartUnix
		prevRx, prevTx, err := s.sumNodeTrafficRangeTx(ctx, tx, node.ID, prevStart, prevEnd)
		if err != nil {
			return QuotaEvalResult{}, err
		}
		prevUsed := ComputeQuotaBytes(prevRx, prevTx, node.QuotaMode) + node.QuotaCalibBytes
		if prevUsed < 0 {
			prevUsed = 0
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO node_quota_periods
			   (node_id, period_start, period_end, used_bytes, rx_bytes, tx_bytes, calib_bytes, quota_bytes, quota_mode, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(node_id, period_start) DO NOTHING`,
			node.ID, prevStart, prevEnd, prevUsed, prevRx, prevTx, node.QuotaCalibBytes, node.QuotaBytes, node.QuotaMode, nowUnix,
		); err != nil {
			return QuotaEvalResult{}, fmt.Errorf("store: archive node_quota_period: %w", err)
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
			_ = insertEventTx(ctx, tx, EventNodeQuotaReset, node.ID, map[string]any{
				"node_name":      node.Name,
				"prev_start":     prevStart,
				"prev_end":       prevEnd,
				"prev_used":      prevUsed,
				"period_start":   pStartUnix,
				"period_end":     pEndUnix,
				"quota_bytes":    node.QuotaBytes,
				"was_exceeded":   wasExceeded,
			}, nowUnix)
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

	// 2. 计算本周期用量并检查阈值
	curRx, curTx, err := s.sumNodeTrafficRangeTx(ctx, tx, node.ID, pStartUnix, pEndUnix)
	if err != nil {
		return QuotaEvalResult{}, err
	}
	curUsed := ComputeQuotaBytes(curRx, curTx, node.QuotaMode) + node.QuotaCalibBytes
	if curUsed < 0 {
		curUsed = 0
	}

	newExceeded := node.QuotaBytes > 0 && curUsed >= node.QuotaBytes
	newWarn80 := node.QuotaWarned80
	newWarn100 := node.QuotaWarned100

	if node.QuotaBytes > 0 {
		if !newWarn80 && float64(curUsed) >= float64(node.QuotaBytes)*0.8 {
			newWarn80 = true
			_ = insertEventTx(ctx, tx, EventNodeQuota80, node.ID, map[string]any{
				"node_name":    node.Name,
				"used_bytes":   curUsed,
				"quota_bytes":  node.QuotaBytes,
				"period_start": pStartUnix,
				"period_end":   pEndUnix,
			}, nowUnix)
		}
		if !newWarn100 && curUsed >= node.QuotaBytes {
			newWarn100 = true
			_ = insertEventTx(ctx, tx, EventNodeQuota100, node.ID, map[string]any{
				"node_name":    node.Name,
				"used_bytes":   curUsed,
				"quota_bytes":  node.QuotaBytes,
				"period_start": pStartUnix,
				"period_end":   pEndUnix,
			}, nowUnix)
		}
		if newExceeded && !node.QuotaExceeded {
			_ = insertEventTx(ctx, tx, EventNodeQuotaExceeded, node.ID, map[string]any{
				"node_name":    node.Name,
				"used_bytes":   curUsed,
				"quota_bytes":  node.QuotaBytes,
				"quota_action": node.QuotaAction,
				"period_start": pStartUnix,
				"period_end":   pEndUnix,
			}, nowUnix)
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
func (s *Store) EvaluateAllNodeQuotas(ctx context.Context, now time.Time, loc *time.Location) ([]int64, error) {
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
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
			curUsed := ComputeQuotaBytes(totals[i].rx, totals[i].tx, n.QuotaMode) + n.QuotaCalibBytes
			if curUsed < 0 {
				curUsed = 0
			}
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

// ResetNodeQuotaUsage 通过将本周期校准偏移设为 -rawUsed，将本周期计量用量清零（不破坏 node_traffic_daily 历史明细），
// 并在清零后重新评估状态以恢复被暂停的入站。
func (s *Store) ResetNodeQuotaUsage(ctx context.Context, nodeID int64, now time.Time, loc *time.Location) (QuotaEvalResult, error) {
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
	node, err := s.GetNode(ctx, nodeID)
	if err != nil {
		return QuotaEvalResult{}, err
	}
	pStart, pEnd := QuotaPeriodBounds(now, node.QuotaResetDay, loc)
	var rawRx, rawTx int64
	if err := s.DB.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(rx), 0), COALESCE(SUM(tx), 0)
		 FROM node_traffic_daily
		 WHERE node_id = ? AND day >= ? AND day < ?`,
		nodeID, pStart.Unix(), pEnd.Unix(),
	).Scan(&rawRx, &rawTx); err != nil {
		return QuotaEvalResult{}, fmt.Errorf("store: sum raw traffic for reset: %w", err)
	}
	rawUsed := ComputeQuotaBytes(rawRx, rawTx, node.QuotaMode)
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE nodes
		 SET quota_calib_bytes = ?, quota_warned_80 = 0, quota_warned_100 = 0, updated_at = ?
		 WHERE id = ?`,
		-rawUsed, now.Unix(), nodeID,
	); err != nil {
		return QuotaEvalResult{}, fmt.Errorf("store: reset node quota calib: %w", err)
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
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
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
		`SELECT day, rx, tx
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
		if err := rows.Scan(&pt.Day, &pt.RxBytes, &pt.TxBytes); err != nil {
			return nil, 0, 0, fmt.Errorf("store: scan node_traffic_daily: %w", err)
		}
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
	used := ComputeQuotaBytes(sumRx, sumTx, node.QuotaMode) + node.QuotaCalibBytes
	if used < 0 {
		used = 0
	}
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
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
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
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}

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
		`SELECT node_id, day, rx, tx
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
		if err := rows.Scan(&nid, &day, &rx, &tx); err != nil {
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
			Day:       day,
			RxBytes:   rx,
			TxBytes:   tx,
			UsedBytes: ComputeQuotaBytes(rx, tx, w.node.QuotaMode),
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
