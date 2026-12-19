package auth_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"
	. "zproxy/internal/master/mod/auth"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/config"
	"zproxy/internal/master/store"
)

// X04: ReadAuthEpoch 出错时不得静默放行缓存会话，必须回退直查库并在冷却期内限流避免打库风暴。
func TestCross1_X04_ReadAuthEpochErrorFallsBackAndCooldown(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "x04.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Unix(1_700_000_000, 0)
	cfg := config.Default()
	cfg.DataDir = dir
	svc := NewService(st.AuthRepository(), &cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithNow(func() time.Time { return now }),
		WithBcryptCost(bcrypt.MinCost),
	)
	hash, _ := bcrypt.GenerateFromPassword([]byte("pass123456"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatal(err)
	}
	_, tok, err := svc.Login(ctx, "admin", "pass123456", "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	// 预热会话缓存
	if _, _, err := svc.Authenticate(ctx, tok); err != nil {
		t.Fatalf("warm Authenticate: %v", err)
	}

	// 1. 模拟数据库彻底不可用（关闭 DB 使 ReadAuthEpoch 与 GetSessionWithAdmin 均报错），超过 2s 后不得静默放行缓存
	st2, err := store.Open(ctx, filepath.Join(dir, "x04_closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	svc2 := NewService(st2.AuthRepository(), &cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithNow(func() time.Time { return now }),
		WithBcryptCost(bcrypt.MinCost),
	)
	if _, err := st2.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatal(err)
	}
	_, tok2, err := svc2.Login(ctx, "admin", "pass123456", "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc2.Authenticate(ctx, tok2); err != nil {
		t.Fatal(err)
	}
	_ = st2.Close()
	now = now.Add(3 * time.Second)
	if _, _, err := svc2.Authenticate(ctx, tok2); err == nil {
		t.Fatalf("X04: Authenticate silently allowed cached session when ReadAuthEpoch failed")
	}

	// 2. 模拟仅 settings 表不可读导致 ReadAuthEpoch 报错，同时会话已被撤销：回退直查库应拒绝并记录冷却时间戳
	if _, err := st.DB.ExecContext(ctx, `DROP TABLE settings`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Authenticate(ctx, tok); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("X04: expected ErrUnauthorized after fallback DB query, got %v", err)
	}
	svc.CacheMutex().RLock()
	errRecorded := !svc.LastEpochError().IsZero()
	svc.CacheMutex().RUnlock()
	if !errRecorded {
		t.Fatalf("X04: expected lastEpochErr cooldown timestamp to be recorded on ReadAuthEpoch failure")
	}
}

// X05: 冷启动首次 Authenticate 与 CLI ResetAdminPassword 并发时，回填前必须复核 auth_epoch，绝不回填已撤销会话。
func TestCross1_X05_ColdStartAuthenticateVsCLIRevokeNoStaleBackfill(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "x05.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 另一个 Store 实例模拟 CLI 进程
	cliStore, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer cliStore.Close()

	now := time.Unix(1_700_000_000, 0)
	cfg := config.Default()
	cfg.DataDir = dir
	svc := NewService(st.AuthRepository(), &cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithNow(func() time.Time { return now }),
		WithBcryptCost(bcrypt.MinCost),
	)
	hash, _ := bcrypt.GenerateFromPassword([]byte("pass123456"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatal(err)
	}
	_, tok, err := svc.Login(ctx, "admin", "pass123456", "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}

	// 新建冷启动 Service（authEpochInit == false），注入屏障：在 GetSessionWithAdmin 之后、回填前执行 CLI 重置密码
	coldSvc := NewService(st.AuthRepository(), &cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		WithNow(func() time.Time { return now }),
		WithBcryptCost(bcrypt.MinCost),
	)
	hookFired := false
	coldSvc.CacheMutex().Lock()
	*coldSvc.LoadTestHook() = func() {
		hookFired = true
		if _, rerr := ResetAdminPassword(ctx, cliStore.AuthRepository()); rerr != nil {
			t.Errorf("CLI ResetAdminPassword failed: %v", rerr)
		}
	}
	coldSvc.CacheMutex().Unlock()

	if _, _, err := coldSvc.Authenticate(ctx, tok); err != nil {
		t.Fatalf("first cold Authenticate before revoke took effect: %v", err)
	}
	if !hookFired {
		t.Fatalf("expected authLoadHook to fire")
	}

	coldSvc.CacheMutex().Lock()
	*coldSvc.LoadTestHook() = nil
	coldSvc.CacheMutex().Unlock()

	// 关键断言：撤销后的下一次 Authenticate（即使在 2s 内）必须立即返回 ErrUnauthorized，不得命中被污染的缓存
	if _, _, err := coldSvc.Authenticate(ctx, tok); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("X05: revoked session was backfilled on cold start; expected ErrUnauthorized, got %v", err)
	}
}
