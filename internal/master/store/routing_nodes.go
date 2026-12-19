package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"zproxy/internal/master/mod/routing"
	"zproxy/internal/wire"
)

func (s *Store) UpdateNodeCapabilities(ctx context.Context, nodeID int64, caps []string) error {
	if caps == nil {
		caps = []string{}
	}
	b, _ := json.Marshal(caps)
	_, err := s.DB.ExecContext(ctx,
		`UPDATE nodes SET capabilities_json = ?, updated_at = ? WHERE id = ?`,
		string(b), Now(), nodeID,
	)
	return err
}

// ingestRoutingStatsTx 在调用方事务内写入出站流量与规则命中增量（M14：与主流量账目同事务提交）。
func (s *Store) ingestRoutingStatsTx(
	ctx context.Context,
	tx *sql.Tx,
	nodeID int64,
	reportTime int64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	loc *time.Location,
) error {
	if len(outbounds) == 0 && len(ruleHits) == 0 {
		return nil
	}
	if loc == nil {
		loc = time.UTC
	}
	if reportTime <= 0 {
		reportTime = Now()
	}
	day := time.Unix(reportTime, 0).In(loc).Format("2006-01-02")

	for _, ob := range outbounds {
		if ob.Tag == "" || (ob.Up == 0 && ob.Down == 0) {
			continue
		}
		if ob.Up > MaxSingleTrafficDelta || ob.Down > MaxSingleTrafficDelta {
			slog.Warn("store: outbound traffic exceeds max delta, dropping",
				"node_id", nodeID, "tag", ob.Tag, "up", ob.Up, "down", ob.Down)
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO outbound_traffic_daily (node_id, outbound_tag, day, up, down)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(node_id, outbound_tag, day) DO UPDATE SET
				up = up + excluded.up,
				down = down + excluded.down`,
			nodeID, ob.Tag, day, int64(ob.Up), int64(ob.Down),
		); err != nil {
			return fmt.Errorf("store: upsert outbound_traffic_daily: %w", err)
		}
	}

	for _, h := range ruleHits {
		if h.RuleID <= 0 || h.Count == 0 {
			continue
		}
		if h.Count > MaxSingleTrafficDelta {
			slog.Warn("store: rule hit count exceeds max delta, dropping",
				"node_id", nodeID, "rule_id", h.RuleID, "count", h.Count)
			continue
		}
		if err := routing.AddRuleHitsTx(ctx, tx, h.RuleID, int64(h.Count), reportTime); err != nil {
			return fmt.Errorf("store: update route_rule hit_count: %w", err)
		}
	}
	return nil
}

func nullInt64Ptr(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}
