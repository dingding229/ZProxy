package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

// TestAuditV1_H03_PrepareCandidateSessionClearFailureBlocksSwitch 回归 H03：
// 验证候选库清理管理/门户会话失败时 PrepareCandidateDB 直接报错，绝不进入切换阶段。
func TestAuditV1_H03_PrepareCandidateSessionClearFailureBlocksSwitch(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "main.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if _, err := st.CreateAdmin(ctx, "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	cand := filepath.Join(dir, "cand.db")
	if err := st.VacuumInto(ctx, cand); err != nil {
		t.Fatal(err)
	}

	origHook := testCandidatePreCommitHook
	testCandidatePreCommitHook = func(context.Context, *sql.DB) error {
		return errors.New("injected session clear failure")
	}
	defer func() { testCandidatePreCommitHook = origHook }()

	if err := PrepareCandidateDB(ctx, cand); err == nil {
		t.Fatalf("expected PrepareCandidateDB to fail when session clear fails")
	}
}
