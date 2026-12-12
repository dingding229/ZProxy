package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"zproxy/internal/wire"
)

func (s *Store) ListNodeIDsByRouteSet(ctx context.Context, routeSetID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM nodes WHERE route_set_id = ? ORDER BY id ASC`, routeSetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) ListNodeIDsAffectedByOutbound(ctx context.Context, outboundID int64) ([]int64, error) {
	tag := fmt.Sprintf("out-%d", outboundID)
	rows, err := s.DB.QueryContext(ctx, `
		SELECT DISTINCT n.id
		FROM nodes n
		JOIN route_sets rs ON rs.id = n.route_set_id
		LEFT JOIN route_rules rr ON rr.route_set_id = rs.id
		WHERE rs.default_outbound = ? OR rr.outbound = ?
		ORDER BY n.id ASC`, tag, tag)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) ListNodeIDsWithRouting(ctx context.Context) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM nodes WHERE route_set_id IS NOT NULL ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) ListNodeIDsAffectedByInbound(ctx context.Context, inboundID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM outbounds WHERE type = 'node' AND target_inbound_id = ?`, inboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var obIDs []int64
	for rows.Next() {
		var oid int64
		if err := rows.Scan(&oid); err != nil {
			return nil, err
		}
		obIDs = append(obIDs, oid)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return s.listNodeIDsAffectedByOutbounds(ctx, obIDs)
}

func (s *Store) ListNodeIDsAffectedByTargetNode(ctx context.Context, targetNodeID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT o.id
		FROM outbounds o
		JOIN inbounds i ON i.id = o.target_inbound_id
		WHERE o.type = 'node' AND i.node_id = ?`, targetNodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var obIDs []int64
	for rows.Next() {
		var oid int64
		if err := rows.Scan(&oid); err != nil {
			return nil, err
		}
		obIDs = append(obIDs, oid)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return s.listNodeIDsAffectedByOutbounds(ctx, obIDs)
}

func (s *Store) ListNodeIDsAffectedByUserOutbound(ctx context.Context, userID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM outbounds WHERE type = 'node' AND via_user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var obIDs []int64
	for rows.Next() {
		var oid int64
		if err := rows.Scan(&oid); err != nil {
			return nil, err
		}
		obIDs = append(obIDs, oid)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return s.listNodeIDsAffectedByOutbounds(ctx, obIDs)
}

func (s *Store) listNodeIDsAffectedByOutbounds(ctx context.Context, obIDs []int64) ([]int64, error) {
	if len(obIDs) == 0 {
		return nil, nil
	}
	if len(obIDs) == 1 {
		return s.ListNodeIDsAffectedByOutbound(ctx, obIDs[0])
	}
	ph := make([]string, len(obIDs))
	args := make([]any, 0, len(obIDs)*2)
	for i, oid := range obIDs {
		ph[i] = "?"
		args = append(args, fmt.Sprintf("out-%d", oid))
	}
	for _, oid := range obIDs {
		args = append(args, fmt.Sprintf("out-%d", oid))
	}
	inClause := strings.Join(ph, ",")
	rows, err := s.DB.QueryContext(ctx, fmt.Sprintf(`
		SELECT DISTINCT n.id
		FROM nodes n
		JOIN route_sets rs ON rs.id = n.route_set_id
		WHERE rs.default_outbound IN (%s)
		   OR EXISTS (
		       SELECT 1 FROM route_rules rr
		       WHERE rr.route_set_id = rs.id AND rr.outbound IN (%s)
		   )
		ORDER BY n.id ASC`, inClause, inClause), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var nid int64
		if err := rows.Scan(&nid); err != nil {
			return nil, err
		}
		out = append(out, nid)
	}
	return out, rows.Err()
}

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

// NodeHasCapability 判断节点最近上报的 Capabilities 是否包含指定能力。
func NodeHasCapability(capsJSON, want string) bool {
	if capsJSON == "" {
		return false
	}
	var caps []string
	if err := json.Unmarshal([]byte(capsJSON), &caps); err != nil {
		return false
	}
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}

// ---------- GeoData ----------

type GeoDataRecord struct {
	Kind      string `json:"kind"` // geosite | geoip
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	SourceURL string `json:"source_url"`
	FetchedAt int64  `json:"fetched_at"`
}

func (s *Store) UpsertGeoData(ctx context.Context, rec GeoDataRecord) error {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO geodata (kind, sha256, size, source_url, fetched_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(kind) DO UPDATE SET
			sha256 = excluded.sha256,
			size = excluded.size,
			source_url = excluded.source_url,
			fetched_at = excluded.fetched_at`,
		rec.Kind, strings.ToLower(rec.SHA256), rec.Size, rec.SourceURL, rec.FetchedAt,
	)
	if err != nil {
		return fmt.Errorf("store: upsert geodata %s: %w", rec.Kind, err)
	}
	return nil
}

func (s *Store) GetGeoData(ctx context.Context, kind string) (GeoDataRecord, error) {
	var r GeoDataRecord
	err := s.DB.QueryRowContext(ctx,
		`SELECT kind, sha256, size, source_url, fetched_at FROM geodata WHERE kind = ?`,
		kind,
	).Scan(&r.Kind, &r.SHA256, &r.Size, &r.SourceURL, &r.FetchedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return GeoDataRecord{}, ErrNotFound
	}
	if err != nil {
		return GeoDataRecord{}, fmt.Errorf("store: get geodata %s: %w", kind, err)
	}
	return r, nil
}

func (s *Store) ListGeoData(ctx context.Context) ([]GeoDataRecord, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT kind, sha256, size, source_url, fetched_at FROM geodata ORDER BY kind ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GeoDataRecord
	for rows.Next() {
		var r GeoDataRecord
		if err := rows.Scan(&r.Kind, &r.SHA256, &r.Size, &r.SourceURL, &r.FetchedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---------- Outbound Traffic Daily & Rule Hits ----------

// IngestRoutingStats 把 TrafficReport 中的出站流量与规则命中增量入库。
func (s *Store) IngestRoutingStats(
	ctx context.Context,
	nodeID int64,
	reportTime int64,
	outbounds []wire.OutboundTraffic,
	ruleHits []wire.RuleHit,
	loc *time.Location,
) error {
	if len(outbounds) == 0 && len(ruleHits) == 0 {
		return nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin ingest routing stats: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := s.ingestRoutingStatsTx(ctx, tx, nodeID, reportTime, outbounds, ruleHits, loc); err != nil {
		return err
	}
	return tx.Commit()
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
		if _, err := tx.ExecContext(ctx, `
			UPDATE route_rules SET hit_count = hit_count + ?, last_hit_at = ? WHERE id = ?`,
			int64(h.Count), reportTime, h.RuleID,
		); err != nil {
			return fmt.Errorf("store: update route_rule hit_count: %w", err)
		}
	}
	return nil
}

// ParseOutboundTagID 把 "out-12" 解析为 12；非 "out-<id>" 返回 (0, false)。
func ParseOutboundTagID(tag string) (int64, bool) {
	if !strings.HasPrefix(tag, "out-") {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(tag, "out-"), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

func nullInt64Ptr(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}
