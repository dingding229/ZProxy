package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"
	"zproxy/internal/wire"
)

const (
	// MaxSingleTrafficDelta 是单条上报流量的上限（1 PiB），防止 uint64→int64 溢出回绕为负数。
	MaxSingleTrafficDelta uint64 = 1 << 50
)

func saturatingAddInt64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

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

// IngestTrafficReportFullWithNet 在同一个 SQLite 事务内原子提交全部流量维度、网卡分时快照（R-08）与 last_traffic_seq。
func (s *Store) IngestTrafficReportFullWithNet(
	ctx context.Context,
	nodeID int64,
	seq uint64,
	reportTime int64,
	items []wire.TrafficItem,
	forwards []wire.ForwardTraffic,
	connEvents []wire.ConnEvent,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	netSnapshots []wire.NetCounterSnapshot,
	masterNow int64,
	skipPlanCharge bool,
	loc *time.Location,
	onUnknownTag func(tag string),
) (applied bool, netDeltaRx, netDeltaTx int64, lastNetRx, lastNetTx uint64, err error) {
	loc = defaultLocation(loc)
	if reportTime <= 0 {
		reportTime = Now()
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, 0, 0, 0, fmt.Errorf("store: begin ingest traffic: %w", err)
	}
	defer tx.Rollback()

	var lastSeq, lastNetAt int64
	if err := tx.QueryRowContext(ctx, `SELECT last_traffic_seq, last_net_at FROM nodes WHERE id = ?`, nodeID).Scan(&lastSeq, &lastNetAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, 0, 0, 0, 0, ErrNotFound
		}
		return false, 0, 0, 0, 0, fmt.Errorf("store: query node last_traffic_seq: %w", err)
	}
	if int64(seq) <= lastSeq {
		return false, 0, 0, 0, 0, nil
	}

	// 加载该节点的 inbound tag -> id 映射
	tagToID := make(map[string]int64)
	if len(items) > 0 {
		rows, err := tx.QueryContext(ctx, `SELECT id, tag FROM inbounds WHERE node_id = ?`, nodeID)
		if err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: load inbound tags for node %d: %w", nodeID, err)
		}
		for rows.Next() {
			var id int64
			var tag string
			if err := rows.Scan(&id, &tag); err != nil {
				rows.Close()
				return false, 0, 0, 0, 0, fmt.Errorf("store: scan inbound tag: %w", err)
			}
			tagToID[tag] = id
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return false, 0, 0, 0, 0, fmt.Errorf("store: iterate inbound tags: %w", err)
		}
		rows.Close()
	}

	// 加载该节点的有效 forward_id 集合（过滤已删除或跨节点的规则，避免外键失败）
	validForwards := make(map[int64]bool)
	if len(forwards) > 0 || len(connEvents) > 0 {
		frows, err := tx.QueryContext(ctx, `SELECT id FROM forwards WHERE node_id = ?`, nodeID)
		if err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: load forwards for node %d: %w", nodeID, err)
		}
		for frows.Next() {
			var id int64
			if err := frows.Scan(&id); err != nil {
				frows.Close()
				return false, 0, 0, 0, 0, fmt.Errorf("store: scan forward id: %w", err)
			}
			validForwards[id] = true
		}
		if err := frows.Err(); err != nil {
			frows.Close()
			return false, 0, 0, 0, 0, fmt.Errorf("store: iterate forward ids: %w", err)
		}
		frows.Close()
	}

	hourStart := HourStartUnix(reportTime)
	dayStart := DayStartUnix(reportTime, loc)

	var nodeUp, nodeDown int64

	if len(items) > 0 {
		hourlyStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO traffic_hourly (user_id, inbound_id, hour, up, down)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(user_id, inbound_id, hour) DO UPDATE SET
			   up = up + excluded.up,
			   down = down + excluded.down`,
		)
		if err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: prepare traffic_hourly: %w", err)
		}
		defer hourlyStmt.Close()

		dailyStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO traffic_daily (user_id, inbound_id, day, up, down)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(user_id, inbound_id, day) DO UPDATE SET
			   up = up + excluded.up,
			   down = down + excluded.down`,
		)
		if err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: prepare traffic_daily: %w", err)
		}
		defer dailyStmt.Close()

		var peakStmt *sql.Stmt
		defer func() {
			if peakStmt != nil {
				peakStmt.Close()
			}
		}()

		for _, it := range items {
			if it.Up == 0 && it.Down == 0 && it.PeakUpBps == 0 && it.PeakDownBps == 0 {
				continue
			}
			if it.Up > MaxSingleTrafficDelta || it.Down > MaxSingleTrafficDelta {
				slog.Warn("store: traffic item exceeds max delta, dropping",
					"node_id", nodeID, "seq", seq, "user_id", it.UserID, "inbound_tag", it.InboundTag,
					"up", it.Up, "down", it.Down)
				continue
			}
			inbID, ok := tagToID[it.InboundTag]
			if !ok {
				if onUnknownTag != nil {
					onUnknownTag(it.InboundTag)
				}
				continue
			}
			if it.Up > 0 || it.Down > 0 {
				if _, err := hourlyStmt.ExecContext(ctx, it.UserID, inbID, hourStart, int64(it.Up), int64(it.Down)); err != nil {
					return false, 0, 0, 0, 0, fmt.Errorf("store: upsert traffic_hourly: %w", err)
				}
				if _, err := dailyStmt.ExecContext(ctx, it.UserID, inbID, dayStart, int64(it.Up), int64(it.Down)); err != nil {
					return false, 0, 0, 0, 0, fmt.Errorf("store: upsert traffic_daily: %w", err)
				}
				nodeUp = saturatingAddInt64(nodeUp, int64(it.Up))
				nodeDown = saturatingAddInt64(nodeDown, int64(it.Down))
			}
			if it.PeakUpBps > 0 || it.PeakDownBps > 0 {
				if peakStmt == nil {
					peakStmt, err = tx.PrepareContext(ctx,
						`INSERT INTO traffic_peak_hourly (user_id, inbound_id, hour, peak_up, peak_down)
						 VALUES (?, ?, ?, ?, ?)
						 ON CONFLICT(user_id, inbound_id, hour) DO UPDATE SET
						   peak_up   = MAX(peak_up, excluded.peak_up),
						   peak_down = MAX(peak_down, excluded.peak_down)`,
					)
					if err != nil {
						return false, 0, 0, 0, 0, fmt.Errorf("store: prepare traffic_peak_hourly: %w", err)
					}
				}
				peakUp := it.PeakUpBps
				if peakUp > MaxSingleTrafficDelta {
					peakUp = MaxSingleTrafficDelta
				}
				peakDown := it.PeakDownBps
				if peakDown > MaxSingleTrafficDelta {
					peakDown = MaxSingleTrafficDelta
				}
				if _, err := peakStmt.ExecContext(ctx, it.UserID, inbID, hourStart, int64(peakUp), int64(peakDown)); err != nil {
					return false, 0, 0, 0, 0, fmt.Errorf("store: upsert traffic_peak_hourly: %w", err)
				}
			}
		}
	}

	if !skipPlanCharge {
		if err := s.chargeTrafficItemsTx(ctx, tx, nodeID, reportTime, tagToID, items, loc); err != nil {
			return false, 0, 0, 0, 0, err
		}
	}

	var unknownForwards map[int64]struct{}
	warnUnknownForward := func(fid int64, kind string) {
		if unknownForwards == nil {
			unknownForwards = make(map[int64]struct{})
		}
		if _, seen := unknownForwards[fid]; seen {
			return
		}
		unknownForwards[fid] = struct{}{}
		slog.Warn("store: traffic report references unknown forward_id, skipping",
			"node_id", nodeID, "seq", seq, "forward_id", fid, "kind", kind)
	}

	if len(forwards) > 0 {
		fwdStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO forward_traffic_hourly (forward_id, hour_ts, up, down)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT(forward_id, hour_ts) DO UPDATE SET
			   up = up + excluded.up,
			   down = down + excluded.down`,
		)
		if err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: prepare forward_traffic_hourly: %w", err)
		}
		defer fwdStmt.Close()

		for _, ft := range forwards {
			if ft.Up == 0 && ft.Down == 0 {
				continue
			}
			if ft.Up > MaxSingleTrafficDelta || ft.Down > MaxSingleTrafficDelta {
				slog.Warn("store: forward traffic exceeds max delta, dropping",
					"node_id", nodeID, "seq", seq, "forward_id", ft.ForwardID,
					"up", ft.Up, "down", ft.Down)
				continue
			}
			if !validForwards[ft.ForwardID] {
				warnUnknownForward(ft.ForwardID, "traffic")
				continue
			}
			if _, err := fwdStmt.ExecContext(ctx, ft.ForwardID, hourStart, int64(ft.Up), int64(ft.Down)); err != nil {
				return false, 0, 0, 0, 0, fmt.Errorf("store: upsert forward_traffic_hourly: %w", err)
			}
			nodeUp = saturatingAddInt64(nodeUp, int64(ft.Up))
			nodeDown = saturatingAddInt64(nodeDown, int64(ft.Down))
		}
	}

	// R-08：若本批携带网卡分时快照，在同一事务内先写入并推进 last_net_rx/tx/at；
	// 仅在节点既无历史网卡基线又无本批快照时回退写入代理+转发流量到 node_traffic_daily。
	if len(netSnapshots) > 0 {
		netDeltaRx, netDeltaTx, lastNetRx, lastNetTx, err = s.recordNodeNetCounterSnapshotsTx(ctx, tx, nodeID, netSnapshots, masterNow, loc)
		if err != nil {
			return false, 0, 0, 0, 0, err
		}
	} else if lastNetAt == 0 && (nodeUp > 0 || nodeDown > 0) {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO node_traffic_daily (node_id, day, rx, tx)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT(node_id, day) DO UPDATE SET
			   rx = rx + excluded.rx,
			   tx = tx + excluded.tx`,
			nodeID, dayStart, nodeUp, nodeDown,
		); err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: upsert node_traffic_daily: %w", err)
		}
	}

	if len(connEvents) > 0 {
		evStmt, err := tx.PrepareContext(ctx,
			`INSERT INTO forward_conn_logs (ts, forward_id, network, source, target)
			 VALUES (?, ?, ?, ?, ?)`,
		)
		if err != nil {
			return false, 0, 0, 0, 0, fmt.Errorf("store: prepare forward_conn_logs: %w", err)
		}
		defer evStmt.Close()

		for _, ev := range connEvents {
			if !validForwards[ev.ForwardID] {
				warnUnknownForward(ev.ForwardID, "conn_event")
				continue
			}
			ts := ev.Time
			if ts <= 0 {
				ts = reportTime
			}
			if _, err := evStmt.ExecContext(ctx, ts, ev.ForwardID, ev.Network, ev.Source, ev.Target); err != nil {
				return false, 0, 0, 0, 0, fmt.Errorf("store: insert forward_conn_logs: %w", err)
			}
		}
	}

	if err := s.ingestRoutingStatsTx(ctx, tx, nodeID, reportTime, outbounds, ruleHits, loc); err != nil {
		return false, 0, 0, 0, 0, err
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE nodes SET last_traffic_seq = ? WHERE id = ?`,
		int64(seq), nodeID,
	); err != nil {
		return false, 0, 0, 0, 0, fmt.Errorf("store: update last_traffic_seq: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return false, 0, 0, 0, 0, fmt.Errorf("store: commit ingest traffic: %w", err)
	}
	return true, netDeltaRx, netDeltaTx, lastNetRx, lastNetTx, nil
}

// UserTrafficTotals 返回所有用户今日和本月的流量合计。
