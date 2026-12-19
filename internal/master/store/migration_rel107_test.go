package store

import (
	"context"
	"database/sql"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/pressly/goose/v3"

	"zproxy/migrations"
)

// TestMigrationUpgradeFrom106ToRel107 验证从 v1.0.6（已应用至 00005_sub_node_name.sql 的种子库）
// 升级到 rel107（00006_default_audit_rules、00007_node_local_addrs、00008_error_logs_version）
// 全部迁移成功、新表/新列可用，并且可以重复启动（幂等）。
func TestMigrationUpgradeFrom106ToRel107(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "upgrade_106_to_107.db")

	// 1. 先执行到 v1.0.6 的最新迁移（00005_sub_node_name.sql）
	sub, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		t.Fatalf("fs.Sub sqlite: %v", err)
	}
	rawDB, err := sql.Open("sqlite", dbPath+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open 1.0.6 db: %v", err)
	}
	prov, err := goose.NewProvider(goose.DialectSQLite3, rawDB, sub, goose.WithAllowOutofOrder(true))
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("new goose provider 1.0.6: %v", err)
	}
	if _, err := prov.UpTo(ctx, 5); err != nil {
		_ = rawDB.Close()
		t.Fatalf("goose up to v5 (1.0.6): %v", err)
	}

	// 写入 1.0.6 种子数据（节点、error_logs）以验证迁移兼容存量数据
	now := Now()
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO nodes (name, address, token_hash, enabled, created_at, updated_at) VALUES ('n1', '198.51.100.1', 'hash', 1, ?, ?)`,
		now, now,
	); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed 1.0.6 node: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO error_logs (source, node_id, level, component, message, fingerprint, count, first_at, last_at) VALUES ('master', 0, 'error', 'test', 'legacy err', 'fp-106', 1, ?, ?)`,
		now, now,
	); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed 1.0.6 error_log: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close 1.0.6 db: %v", err)
	}

	// 2. 用 rel107 Open 升级（执行 00006、00007、00008）
	st1, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("upgrade 1.0.6 -> rel107 failed: %v", err)
	}

	var maxVer int64
	if err := st1.DB.QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1`).Scan(&maxVer); err != nil {
		_ = st1.Close()
		t.Fatalf("query goose_db_version: %v", err)
	}
	if maxVer < 8 {
		_ = st1.Close()
		t.Fatalf("expected goose_db_version MAX>=8 after rel107 upgrade, got %d", maxVer)
	}

	// 校验 00006 默认审计规则已写入
	var defaultRules int
	if err := st1.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_rules`).Scan(&defaultRules); err != nil {
		_ = st1.Close()
		t.Fatalf("count access_rules: %v", err)
	}
	if defaultRules != 6 {
		_ = st1.Close()
		t.Fatalf("expected 00006_default_audit_rules to seed 6 default rules, got %d", defaultRules)
	}

	// 校验 00007 nodes.local_addrs_json 列与 00008 error_logs.master_version 列存在且可读
	var localAddrs string
	if err := st1.DB.QueryRowContext(ctx, `SELECT local_addrs_json FROM nodes WHERE name = 'n1'`).Scan(&localAddrs); err != nil {
		_ = st1.Close()
		t.Fatalf("query nodes.local_addrs_json: %v", err)
	}
	if localAddrs != "[]" {
		_ = st1.Close()
		t.Fatalf("expected default nodes.local_addrs_json='[]', got %q", localAddrs)
	}
	var masterVer string
	if err := st1.DB.QueryRowContext(ctx, `SELECT master_version FROM error_logs WHERE fingerprint = 'fp-106'`).Scan(&masterVer); err != nil {
		_ = st1.Close()
		t.Fatalf("query error_logs.master_version: %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("close st1: %v", err)
	}

	// 3. 模拟重复重启：再次 Open 必须幂等成功，默认规则不重复插入
	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("second startup Open failed: %v", err)
	}
	defer func() { _ = st2.Close() }()

	var rulesAfterRestart int
	if err := st2.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_rules`).Scan(&rulesAfterRestart); err != nil {
		t.Fatalf("count access_rules after restart: %v", err)
	}
	if rulesAfterRestart != defaultRules {
		t.Fatalf("expected idempotent access_rules count %d after restart, got %d", defaultRules, rulesAfterRestart)
	}
}

// TestMigrationUpgradeFrom106ToExtSub00009 验证从 1.0.6 -> rel107 -> 00009_user_ext_sources.sql 升级：
// 1. users 新增 ext_sources_allowed/ext_merge_enabled/ext_merge_position 默认值正确；
// 2. user_ext_sources 与 user_ext_cache 读写正常，删除用户时级联清理；
// 3. 重复重启幂等。
func TestMigrationUpgradeFrom106ToExtSub00009(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "upgrade_106_to_00009.db")

	sub, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		t.Fatalf("fs.Sub sqlite: %v", err)
	}
	rawDB, err := sql.Open("sqlite", dbPath+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open 1.0.6 db: %v", err)
	}
	prov, err := goose.NewProvider(goose.DialectSQLite3, rawDB, sub, goose.WithAllowOutofOrder(true))
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("new goose provider: %v", err)
	}
	if _, err := prov.UpTo(ctx, 5); err != nil {
		_ = rawDB.Close()
		t.Fatalf("goose up to v5: %v", err)
	}
	now := Now()
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO users (name, enabled, sub_token, uuid, ss_key, anytls_pass, socks_user, socks_pass, snell_psk, created_at, updated_at)
		 VALUES ('legacy-u1', 1, 'tok-legacy', 'uuid-legacy', 'ss', 'at', 'su', 'sp', 'psk', ?, ?)`,
		now, now,
	); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed legacy user: %v", err)
	}
	_ = rawDB.Close()

	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open upgrade to 00009: %v", err)
	}
	var maxVer int64
	if err := st.DB.QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1`).Scan(&maxVer); err != nil {
		_ = st.Close()
		t.Fatalf("query max version: %v", err)
	}
	if maxVer < 10 {
		_ = st.Close()
		t.Fatalf("expected MAX(version_id)>=10, got %d", maxVer)
	}

	u, err := st.GetUserBySubToken(ctx, "tok-legacy")
	if err != nil {
		_ = st.Close()
		t.Fatalf("load legacy user after upgrade: %v", err)
	}
	if u.ExtSourcesAllowed != ExtSourcesAllowedInherit || u.ExtMergeEnabled || u.ExtMergePosition != ExtMergePositionAfter {
		_ = st.Close()
		t.Fatalf("unexpected default ext columns on legacy user: allowed=%q merge=%v pos=%q",
			u.ExtSourcesAllowed, u.ExtMergeEnabled, u.ExtMergePosition)
	}

	src, err := st.CreateUserExtSourceWithLimit(ctx, UserExtSource{
		UserID: u.ID, Kind: ExtSourceKindManual, Name: "m1", ContentEnc: "enc", Enabled: true, RefreshIntervalMin: 360,
	}, 0)
	if err != nil {
		_ = st.Close()
		t.Fatalf("create ext source: %v", err)
	}
	if ok, err := st.SaveExtSourceFetchSuccessIfMatch(ctx, st.CurrentDBInstanceID(), u.ID, src.ID, src.ConfigGen, now, "", "cache-enc", "etag1", 2, 0); err != nil || !ok {
		_ = st.Close()
		t.Fatalf("save cache: %v", err)
	}
	if err := st.DeleteUser(ctx, u.ID); err != nil {
		_ = st.Close()
		t.Fatalf("delete user: %v", err)
	}
	var srcCnt, cacheCnt int
	_ = st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_ext_sources`).Scan(&srcCnt)
	_ = st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_ext_cache`).Scan(&cacheCnt)
	if srcCnt != 0 || cacheCnt != 0 {
		_ = st.Close()
		t.Fatalf("expected cascade delete on user deletion, got sources=%d cache=%d", srcCnt, cacheCnt)
	}
	_ = st.Close()

	// 二次启动幂等
	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("second Open failed: %v", err)
	}
	_ = st2.Close()
}

// TestRestoreBackupFromV106 验证 C16：v1.0.6（迁移版本 5）备份可在当前版本（v10）恢复，
// 候选库先在隔离连接完成迁移与结构校验；高于当前版本的备份仍被拒绝。
func TestRestoreBackupFromV106(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	backupPath := filepath.Join(tmp, "v106_backup.db")

	sub, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		t.Fatalf("fs.Sub sqlite: %v", err)
	}
	rawDB, err := sql.Open("sqlite", backupPath+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open v106 backup: %v", err)
	}
	prov, err := goose.NewProvider(goose.DialectSQLite3, rawDB, sub, goose.WithAllowOutofOrder(true))
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := prov.UpTo(ctx, 5); err != nil {
		_ = rawDB.Close()
		t.Fatalf("goose up to v5: %v", err)
	}
	now := Now()
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO admins (username, password_hash, created_at, updated_at) VALUES ('admin106', 'hash106', ?, ?)`,
		now, now,
	); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v106 admin: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO users (name, enabled, sub_token, uuid, ss_key, anytls_pass, socks_user, socks_pass, snell_psk, created_at, updated_at)
		 VALUES ('u106', 1, 'tok106', 'uuid106', 'ss', 'at', 'su', 'sp', 'psk', ?, ?)`,
		now, now,
	); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed v106 user: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close v106 backup: %v", err)
	}

	// 1. ValidateSQLiteFile 应放行 v5（1 <= version <= maxVer）
	if err := ValidateSQLiteFile(ctx, backupPath); err != nil {
		t.Fatalf("ValidateSQLiteFile rejected v1.0.6 backup: %v", err)
	}

	// 2. PrepareCandidateDB 应在隔离候选库上完成迁移到最新并校验通过
	if err := PrepareCandidateDB(ctx, backupPath); err != nil {
		t.Fatalf("PrepareCandidateDB failed for v1.0.6 backup: %v", err)
	}
	candDB, err := sql.Open("sqlite", backupPath+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open migrated candidate db: %v", err)
	}
	var maxVer int64
	if err := candDB.QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1`).Scan(&maxVer); err != nil {
		_ = candDB.Close()
		t.Fatalf("query migrated candidate version: %v", err)
	}
	if maxVer < 10 {
		_ = candDB.Close()
		t.Fatalf("expected candidate DB migrated to >= 10, got %d", maxVer)
	}
	var userName string
	if err := candDB.QueryRowContext(ctx, `SELECT name FROM users WHERE sub_token = 'tok106'`).Scan(&userName); err != nil || userName != "u106" {
		_ = candDB.Close()
		t.Fatalf("expected legacy user u106 preserved, got %q err=%v", userName, err)
	}
	_ = candDB.Close()

	// 3. 高于当前最高版本的备份必须拒绝
	futurePath := filepath.Join(tmp, "future_backup.db")
	stFuture, err := Open(ctx, futurePath)
	if err != nil {
		t.Fatalf("open future db: %v", err)
	}
	if _, err := stFuture.DB.ExecContext(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES (?, 1)`, maxVer+5); err != nil {
		_ = stFuture.Close()
		t.Fatalf("insert future version: %v", err)
	}
	_ = stFuture.Close()
	if err := ValidateSQLiteFile(ctx, futurePath); err == nil {
		t.Fatalf("expected ValidateSQLiteFile to reject future schema version %d", maxVer+5)
	}
}
