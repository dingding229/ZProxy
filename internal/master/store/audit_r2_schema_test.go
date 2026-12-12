package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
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

// TestAuditR3_N19_SchemaPrecheckConstraintsAndNoErrorCaching 验证 N19：
// 1. 同名同列但主键顺序/组合主键缺失、唯一约束缺失、外键缺失或索引列不匹配的候选库必须被拒绝；
// 2. 预期结构生成遇到瞬时失败时不得被永久缓存，重试必须成功。
func TestAuditR3_N19_SchemaPrecheckConstraintsAndNoErrorCaching(t *testing.T) {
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

	constraintCases := []struct {
		name       string
		wantSubstr string
		stmts      []string
	}{
		{
			name:       "00054_usage_buckets_missing_composite_pk",
			wantSubstr: "primary key mismatch",
			stmts: []string{
				`DROP TABLE user_plan_usage_buckets`,
				`CREATE TABLE user_plan_usage_buckets (
					user_plan_id  INTEGER NOT NULL REFERENCES user_plans(id) ON DELETE CASCADE,
					period_start  INTEGER NOT NULL,
					node_id       INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
					hour          INTEGER NOT NULL,
					terms_version INTEGER NOT NULL DEFAULT 0,
					up_bytes      INTEGER NOT NULL DEFAULT 0,
					down_bytes    INTEGER NOT NULL DEFAULT 0,
					updated_at    INTEGER NOT NULL
				)`,
				`CREATE INDEX idx_user_plan_usage_buckets_hour ON user_plan_usage_buckets(hour)`,
				`CREATE INDEX idx_user_plan_usage_buckets_node_id ON user_plan_usage_buckets(node_id)`,
			},
		},
		{
			name:       "00054_usage_buckets_wrong_pk_order",
			wantSubstr: "primary key mismatch",
			stmts: []string{
				`DROP TABLE user_plan_usage_buckets`,
				`CREATE TABLE user_plan_usage_buckets (
					user_plan_id  INTEGER NOT NULL REFERENCES user_plans(id) ON DELETE CASCADE,
					period_start  INTEGER NOT NULL,
					node_id       INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
					hour          INTEGER NOT NULL,
					terms_version INTEGER NOT NULL DEFAULT 0,
					up_bytes      INTEGER NOT NULL DEFAULT 0,
					down_bytes    INTEGER NOT NULL DEFAULT 0,
					updated_at    INTEGER NOT NULL,
					PRIMARY KEY (terms_version, hour, node_id, period_start, user_plan_id)
				)`,
				`CREATE INDEX idx_user_plan_usage_buckets_hour ON user_plan_usage_buckets(hour)`,
				`CREATE INDEX idx_user_plan_usage_buckets_node_id ON user_plan_usage_buckets(node_id)`,
			},
		},
		{
			name:       "00052_missing_foreign_key",
			wantSubstr: "missing required foreign key",
			stmts: []string{
				`DROP TABLE node_issued_user_scopes`,
				`CREATE TABLE node_issued_user_scopes (
					node_id        INTEGER NOT NULL,
					inbound_tag    TEXT    NOT NULL,
					user_id        INTEGER NOT NULL,
					last_issued_at INTEGER NOT NULL,
					PRIMARY KEY (node_id, inbound_tag, user_id)
				)`,
				`CREATE INDEX idx_node_issued_user_scopes_ts ON node_issued_user_scopes(last_issued_at)`,
			},
		},
		{
			name:       "00051_index_wrong_column",
			wantSubstr: "columns mismatch",
			stmts: []string{
				`DROP INDEX idx_user_batch_requests_expires`,
				`CREATE INDEX idx_user_batch_requests_expires ON user_batch_requests(created_at)`,
			},
		},
		{
			name:       "00055_partial_index_flag_mismatch",
			wantSubstr: "partial flag mismatch",
			stmts: []string{
				`DROP INDEX idx_node_scope_user_intervals_revoked`,
				`CREATE INDEX idx_node_scope_user_intervals_revoked ON node_scope_user_intervals(revoked_at)`,
			},
		},
	}

	for _, tc := range constraintCases {
		t.Run(tc.name, func(t *testing.T) {
			p := makeBaseCandidate(t)
			tamper(t, p, tc.stmts...)
			err := PrepareCandidateDB(ctx, p)
			if !errors.Is(err, ErrInvalidBackup) {
				t.Fatalf("expected ErrInvalidBackup for %s, got %v", tc.name, err)
			}
			if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("expected error containing %q for %s, got %v", tc.wantSubstr, tc.name, err)
			}
		})
	}

	t.Run("schema_generation_error_not_cached", func(t *testing.T) {
		expectedSchemaMu.Lock()
		prevLoaded := expectedSchemaLoaded
		prevSpec := expectedSchemaSpec
		expectedSchemaLoaded = false
		expectedSchemaMu.Unlock()
		defer func() {
			expectedSchemaMu.Lock()
			testExpectedSchemaHook = nil
			expectedSchemaLoaded = prevLoaded
			expectedSchemaSpec = prevSpec
			expectedSchemaMu.Unlock()
		}()

		injectedErr := errors.New("transient schema build error")
		expectedSchemaMu.Lock()
		testExpectedSchemaHook = func() error { return injectedErr }
		expectedSchemaMu.Unlock()

		if _, err := loadExpectedSchemaFromMigrations(ctx); !errors.Is(err, injectedErr) {
			t.Fatalf("expected injected error on first load, got %v", err)
		}

		expectedSchemaMu.Lock()
		testExpectedSchemaHook = nil
		expectedSchemaMu.Unlock()

		spec, err := loadExpectedSchemaFromMigrations(ctx)
		if err != nil {
			t.Fatalf("expected retry after transient error to succeed, got %v", err)
		}
		if len(spec.tables) == 0 {
			t.Fatalf("expected populated schema tables after retry")
		}
	})
}
