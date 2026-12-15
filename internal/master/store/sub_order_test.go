package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestUserSubOrder_CRUDAndCascade(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "sub_order.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// 确认迁移已包含 00011_user_sub_order.sql
	var maxVer int64
	if err := st.DB.QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1`).Scan(&maxVer); err != nil {
		t.Fatalf("query version: %v", err)
	}
	if maxVer < 11 {
		t.Fatalf("expected MAX(version_id) >= 11, got %d", maxVer)
	}

	u, err := st.CreateUser(ctx, User{
		Name: "order-u1", Enabled: true, SubToken: "tok-order-1",
		UUID: "uuid-o1", SocksUser: "su1", SocksPass: "sp1",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	has, err := st.HasUserSubOrder(ctx, u.ID)
	if err != nil || has {
		t.Fatalf("expected HasUserSubOrder=false initially, got %v err=%v", has, err)
	}

	// 写入排序（含重复键应自动去重）
	if err := st.ReplaceUserSubOrder(ctx, u.ID, []string{"ext:1:abc", "zp:d:2", "ext:1:abc", "zp:r:3:4"}); err != nil {
		t.Fatalf("ReplaceUserSubOrder: %v", err)
	}
	has, err = st.HasUserSubOrder(ctx, u.ID)
	if err != nil || !has {
		t.Fatalf("expected HasUserSubOrder=true after replace, got %v err=%v", has, err)
	}
	m, err := st.GetUserSubOrder(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUserSubOrder: %v", err)
	}
	if len(m) != 3 || !(m["ext:1:abc"] < m["zp:d:2"] && m["zp:d:2"] < m["zp:r:3:4"]) {
		t.Fatalf("unexpected order map: %+v", m)
	}

	// 覆盖替换会清理旧键
	if err := st.ReplaceUserSubOrder(ctx, u.ID, []string{"zp:d:2"}); err != nil {
		t.Fatalf("ReplaceUserSubOrder overwrite: %v", err)
	}
	m2, err := st.GetUserSubOrder(ctx, u.ID)
	if err != nil || len(m2) != 1 || m2["zp:d:2"] == 0 {
		t.Fatalf("expected old keys cleaned on replace, got %+v err=%v", m2, err)
	}

	// DeleteUserSubOrder 恢复默认
	if err := st.DeleteUserSubOrder(ctx, u.ID); err != nil {
		t.Fatalf("DeleteUserSubOrder: %v", err)
	}
	has, _ = st.HasUserSubOrder(ctx, u.ID)
	if has {
		t.Fatalf("expected HasUserSubOrder=false after delete")
	}

	// 重新写入后删除用户，验证 FK 级联清理
	if err := st.ReplaceUserSubOrder(ctx, u.ID, []string{"zp:d:2", "ext:1:xyz"}); err != nil {
		t.Fatalf("ReplaceUserSubOrder before delete user: %v", err)
	}
	if err := st.DeleteUser(ctx, u.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	var cnt int
	_ = st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_sub_order WHERE user_id = ?`, u.ID).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("expected cascade delete on user deletion, got %d rows", cnt)
	}
}
