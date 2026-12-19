package backup

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
)

func TestRestoreClearsUserSessionsAndCallsMultipleHooks(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := st.CreateAdmin(ctx, "admin", "dummyhash"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	u, err := st.CreateUser(ctx, store.User{
		Name:      "alice",
		Note:      "note",
		UUID:      "uuid-1",
		SSKey:     "ss-1",
		SocksUser: "su-1",
		SocksPass: "sp-1",
		SubToken:  "sub-1",
		Enabled:   true, LoginEnabled: true,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := storetest.SeedPortalSession(ctx, st, store.UserSession{
		TokenHash:  "hash-before-backup",
		UserID:     u.ID,
		IP:         "1.2.3.4",
		CreatedAt:  time.Now().Unix(),
		ExpiresAt:  time.Now().Add(24 * time.Hour).Unix(),
		LastSeenAt: time.Now().Unix(),
	}); err != nil {
		t.Fatalf("create user session: %v", err)
	}

	var hook1, hook2 atomic.Int32
	svc := NewService(st, dir, nil, WithOnRestored(func() { hook1.Add(1) }))
	svc.AddOnRestored(func() { hook2.Add(1) })

	fi, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("create manual backup: %v", err)
	}
	f, err := os.Open(filepath.Join(svc.Dir(), fi.Name))
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	defer f.Close()

	if _, err := svc.RestoreFromReader(ctx, f); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if _, err := st.GetUserSessionByHash(ctx, "hash-before-backup"); err == nil {
		t.Fatalf("expected portal user sessions to be cleared after restore")
	}
	if hook1.Load() != 1 || hook2.Load() != 1 {
		t.Fatalf("expected both onRestored hooks to run once, got hook1=%d hook2=%d", hook1.Load(), hook2.Load())
	}
}
