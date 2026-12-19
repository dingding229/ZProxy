package routing

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"zproxy/internal/platform/db"
)

func (s *Repository) ListNodeIDsByRouteSet(ctx context.Context, routeSetID int64) ([]int64, error) {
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

func (s *Repository) ListNodeIDsAffectedByOutbound(ctx context.Context, outboundID int64) ([]int64, error) {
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

func (s *Repository) ListNodeIDsWithRouting(ctx context.Context) ([]int64, error) {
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

func (s *Repository) ListNodeIDsAffectedByInbound(ctx context.Context, inboundID int64) ([]int64, error) {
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

func (s *Repository) ListNodeIDsAffectedByTargetNode(ctx context.Context, targetNodeID int64) ([]int64, error) {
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

func (s *Repository) ListNodeIDsAffectedByUserOutbound(ctx context.Context, userID int64) ([]int64, error) {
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

func (s *Repository) listNodeIDsAffectedByOutbounds(ctx context.Context, obIDs []int64) ([]int64, error) {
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

func nodeHasCapability(capsJSON, want string) bool {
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

func (s *Repository) UpsertGeoData(ctx context.Context, rec GeoDataRecord) error {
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

func (s *Repository) GetGeoData(ctx context.Context, kind string) (GeoDataRecord, error) {
	var r GeoDataRecord
	err := s.DB.QueryRowContext(ctx,
		`SELECT kind, sha256, size, source_url, fetched_at FROM geodata WHERE kind = ?`,
		kind,
	).Scan(&r.Kind, &r.SHA256, &r.Size, &r.SourceURL, &r.FetchedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return GeoDataRecord{}, db.ErrNotFound
	}
	if err != nil {
		return GeoDataRecord{}, fmt.Errorf("store: get geodata %s: %w", kind, err)
	}
	return r, nil
}

func (s *Repository) ListGeoData(ctx context.Context) ([]GeoDataRecord, error) {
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

func parseOutboundTagID(tag string) (int64, bool) {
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

func addRuleHitsTx(ctx context.Context, tx *sql.Tx, ruleID, count, reportTime int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE route_rules SET hit_count = hit_count + ?, last_hit_at = ? WHERE id = ?`, count, reportTime, ruleID)
	return err
}
