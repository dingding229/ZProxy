package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

// TestAuditR2_13_CandidateValidationCovers00049To00052 验证 R2-13：
// 自报已迁移到最新（00052），但缺少 00049–00052 新增表/列/索引的候选库，
// 必须在恢复前被 PrepareCandidateDB / VerifyRestoredSchema 拒绝并返回 ErrInvalidBackup。
func TestAuditR2_13_CandidateValidationCovers00049To00052(t *testing.T) {
	ctx := context.Background()

	makeBaseCandidate := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, "cand.db")
		st, err := Open(ctx, p)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if _, err := st.CreateAdmin(ctx, "admin", "$2a$04$dummyhashdummyhashdummyhashdummyhashdummyhashdummyha"); err != nil {
			t.Fatalf("CreateAdmin: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		return p
	}

	tamper := func(t *testing.T, dbPath string, stmts ...string) {
		t.Helper()
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer db.Close()
		for _, q := range stmts {
			if _, err := db.ExecContext(ctx, q); err != nil {
				t.Fatalf("tamper exec %q: %v", q, err)
			}
		}
	}

	cases := []struct {
		name  string
		stmts []string
	}{
		{
			name:  "00049_missing_admins_credential_version",
			stmts: []string{`ALTER TABLE admins DROP COLUMN credential_version`},
		},
		{
			name:  "00049_missing_users_credential_version",
			stmts: []string{`ALTER TABLE users DROP COLUMN credential_version`},
		},
		{
			name:  "00050_missing_node_traffic_daily_unapportioned",
			stmts: []string{`ALTER TABLE node_traffic_daily DROP COLUMN unapportioned`},
		},
		{
			name:  "00051_missing_user_batch_requests_table",
			stmts: []string{`DROP TABLE user_batch_requests`},
		},
		{
			name:  "00051_missing_idx_user_batch_requests_expires",
			stmts: []string{`DROP INDEX idx_user_batch_requests_expires`},
		},
		{
			name:  "00052_missing_node_issued_user_scopes_table",
			stmts: []string{`DROP TABLE node_issued_user_scopes`},
		},
		{
			name:  "00052_missing_idx_node_issued_user_scopes_ts",
			stmts: []string{`DROP INDEX idx_node_issued_user_scopes_ts`},
		},
		{
			name:  "00052_missing_node_issued_rule_scopes_table",
			stmts: []string{`DROP TABLE node_issued_rule_scopes`},
		},
		{
			name:  "00052_missing_idx_node_issued_rule_scopes_ts",
			stmts: []string{`DROP INDEX idx_node_issued_rule_scopes_ts`},
		},
	}

	// 正常完整库应通过
	validPath := makeBaseCandidate(t)
	if err := PrepareCandidateDB(ctx, validPath); err != nil {
		t.Fatalf("valid candidate DB should pass PrepareCandidateDB, got: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := makeBaseCandidate(t)
			tamper(t, p, tc.stmts...)
			err := PrepareCandidateDB(ctx, p)
			if !errors.Is(err, ErrInvalidBackup) {
				t.Fatalf("expected ErrInvalidBackup for %s, got %v", tc.name, err)
			}
		})
	}
}
