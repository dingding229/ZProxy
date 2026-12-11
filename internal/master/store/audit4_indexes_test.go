package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func explainPlan(t *testing.T, st *Store, query string, args ...any) string {
	t.Helper()
	rows, err := st.DB.QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("explain %q: %v", query, err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan explain: %v", err)
		}
		lines = append(lines, detail)
	}
	return strings.Join(lines, "\n")
}

// TestAudit4_00046_ExplainQueryPlans 验证 00046_audit_indexes2.sql 新增/重建的所有索引均被 SQLite 查询计划真实命中（L13-L16, L5）。
func TestAudit4_00046_ExplainQueryPlans(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "idx.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	// L13: 确认冗余旧索引已删除
	var cnt int
	if err := st.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_alert_deliveries_created_at'`,
	).Scan(&cnt); err != nil || cnt != 0 {
		t.Fatalf("expected idx_alert_deliveries_created_at dropped, got count=%d err=%v", cnt, err)
	}

	cases := []struct {
		name        string
		query       string
		args        []any
		wantSubstr  string
		forbidSubstr string
	}{
		{
			name:         "L14_events_default_page",
			query:        `SELECT id, type, node_id, user_id, created_at FROM events ORDER BY created_at DESC, id DESC LIMIT 20 OFFSET 0`,
			wantSubstr:   "idx_events_created_id",
			forbidSubstr: "TEMP B-TREE",
		},
		{
			name:         "L14_events_by_node",
			query:        `SELECT id, type, node_id, user_id, created_at FROM events WHERE node_id = ? ORDER BY created_at DESC, id DESC LIMIT 20 OFFSET 0`,
			args:         []any{1},
			wantSubstr:   "idx_events_node_created_id",
			forbidSubstr: "TEMP B-TREE",
		},
		{
			name:         "L14_alert_deliveries_by_event_type",
			query:        `SELECT id FROM alert_deliveries WHERE event_type = ? ORDER BY created_at DESC, id DESC LIMIT 20 OFFSET 0`,
			args:         []any{"node_offline"},
			wantSubstr:   "idx_alert_deliveries_event_type_created_id",
			forbidSubstr: "TEMP B-TREE",
		},
		{
			name:         "L14_alert_deliveries_by_channel",
			query:        `SELECT id FROM alert_deliveries WHERE channel_id = ? ORDER BY created_at DESC, id DESC LIMIT 20 OFFSET 0`,
			args:         []any{1},
			wantSubstr:   "idx_alert_deliveries_channel_created_id",
			forbidSubstr: "TEMP B-TREE",
		},
		{
			name:       "L15_sub_fetch_ips_covering_risk",
			query:      `SELECT user_id, COUNT(DISTINCT CASE WHEN ip_key != '' THEN ip_key ELSE ip END), COUNT(DISTINCT CASE WHEN country_code != '' THEN country_code END) FROM sub_fetch_ips WHERE via_node = 0 AND last_seen >= ? GROUP BY user_id`,
			args:       []any{1000},
			wantSubstr: "COVERING INDEX idx_sub_fetch_ips_risk",
		},
		{
			name:         "L16_ip_blocks_default_page",
			query:        `SELECT id, prefix FROM ip_blocks ORDER BY created_at DESC, id DESC LIMIT 20 OFFSET 0`,
			wantSubstr:   "idx_ip_blocks_created_id",
			forbidSubstr: "TEMP B-TREE",
		},
		{
			name:       "L5_known_client_ips_by_ip",
			query:      `SELECT DISTINCT k.user_id, COALESCE(u.name, ''), k.ip FROM known_client_ips k LEFT JOIN users u ON u.id = k.user_id WHERE k.ip = ? AND k.last_seen >= ? ORDER BY k.user_id ASC LIMIT 200`,
			args:       []any{"1.2.3.4", 1000},
			wantSubstr: "idx_known_client_ips_ip_last_seen",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := explainPlan(t, st, tc.query, tc.args...)
			if !strings.Contains(plan, tc.wantSubstr) {
				t.Fatalf("plan missing %q:\n%s", tc.wantSubstr, plan)
			}
			if tc.forbidSubstr != "" && strings.Contains(plan, tc.forbidSubstr) {
				t.Fatalf("plan unexpectedly contains %q:\n%s", tc.forbidSubstr, plan)
			}
		})
	}
}
