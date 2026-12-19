package auth_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	. "zproxy/internal/master/mod/auth"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/config"
	"zproxy/internal/master/store"
)

// TestAuditR2_06_AdminLoginDistinguishesTwoDBsByInstanceID 验证 R2-06：
// 两个数据库拥有完全相同的管理员 ID、credential_version=1、totp_enabled=0，
// 在密码校验后发生整库恢复（db_instance_id 轮换）时，登录签发事务必须拒绝向新库签发会话。
func TestAuditR2_06_AdminLoginDistinguishesTwoDBsByInstanceID(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass123"), bcrypt.MinCost)
	admin, err := st.CreateAdmin(ctx, "admin", string(hash))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	candPath := filepath.Join(dir, "cand.db")
	if err := st.VacuumInto(ctx, candPath); err != nil {
		t.Fatalf("VacuumInto: %v", err)
	}
	if err := store.PrepareCandidateDB(ctx, candPath); err != nil {
		t.Fatalf("PrepareCandidateDB: %v", err)
	}
	_ = os.Remove(candPath + "-wal")
	_ = os.Remove(candPath + "-shm")

	origInstID := st.CurrentDBInstanceID()
	cfg := config.Default()
	cfg.DataDir = dir
	svc := NewService(st.AuthRepository(), &cfg, logger, WithBcryptCost(bcrypt.MinCost))

	var once sync.Once
	*svc.PasswordTestHook() = func() {
		once.Do(func() {
			swap := func(target string) error {
				_ = os.Remove(target)
				_ = os.Remove(target + "-wal")
				_ = os.Remove(target + "-shm")
				return os.Rename(candPath, target)
			}
			if rerr := st.ReplaceDBWithCommit(ctx, swap, nil, nil, nil); rerr != nil {
				t.Errorf("ReplaceDB in hook: %v", rerr)
			}
		})
	}
	defer func() { *svc.PasswordTestHook() = nil }()

	if _, _, err := svc.Login(ctx, "admin", "adminpass123", "127.0.0.1", "test"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials across DB restore, got %v", err)
	}
	if newInstID := st.CurrentDBInstanceID(); newInstID == "" || newInstID == origInstID {
		t.Fatalf("expected rotated db_instance_id, orig=%q new=%q", origInstID, newInstID)
	}
	// 直接调用底层 CreateSessionIfCredentialMatches 传入旧 db_instance_id 也必须被拒绝
	ok, err := st.CreateSessionIfCredentialMatches(ctx, store.Session{
		TokenHash: HashToken("stale-token"),
		AdminID:   admin.ID,
		IP:        "127.0.0.1",
		UserAgent: "test",
		ExpiresAt: store.Now() + 3600,
	}, admin.CredentialVersion, admin.TOTPEnabled, origInstID)
	if err != nil {
		t.Fatalf("CreateSessionIfCredentialMatches: %v", err)
	}
	if ok {
		t.Fatalf("expected CreateSessionIfCredentialMatches to reject stale db_instance_id")
	}
	sessions, err := st.ListSessionsByAdmin(ctx, admin.ID, store.Now())
	if err != nil {
		t.Fatalf("ListSessionsByAdmin: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("expected 0 admin sessions in restored DB, got %d", len(sessions))
	}
}
