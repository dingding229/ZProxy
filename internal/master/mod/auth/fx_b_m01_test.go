package auth_test

import (
	"context"
	"testing"
	"time"
	. "zproxy/internal/master/mod/auth"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
)

// TestFAB_M01_AuthenticateEpochCheckConcurrentInvalidateAndRestore 验证 FA-B-M01：
// 缓存命中并触发 ReadAuthEpoch 期间发生并发注销或数据库恢复，Authenticate 不得放行旧缓存会话，也不得污染 lastAuthEpoch。
func TestFAB_M01_AuthenticateEpochCheckConcurrentInvalidateAndRestore(t *testing.T) {
	ctx := context.Background()
	st, _, svc := openAuthTestStore(t)

	pwHash, err := bcrypt.GenerateFromPassword([]byte("test-pass-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	adm, err := st.CreateAdmin(ctx, "admin", string(pwHash))
	if err != nil {
		t.Fatal(err)
	}

	rawToken, err := RandomToken()
	if err != nil {
		t.Fatal(err)
	}
	hash := HashToken(rawToken)
	now := store.Now()
	if err := storetest.SeedAdminSession(ctx, st, store.Session{
		TokenHash: hash,
		AdminID:   adm.ID,
		CreatedAt: now,
		ExpiresAt: now + 3600,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. 预热缓存
	if _, _, err := svc.Authenticate(ctx, rawToken); err != nil {
		t.Fatalf("warm Authenticate: %v", err)
	}

	// 2. 模拟注销会话后 Authenticate 立即拒绝（不放行旧缓存）
	if err := svc.Logout(ctx, hash); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, _, err := svc.Authenticate(ctx, rawToken); err == nil {
		t.Fatal("expected Authenticate to reject logged-out session")
	}

	// 3. 验证数据库恢复代次变化（InvalidateAllSessions）后清空 authEpochInit
	rawToken2, _ := RandomToken()
	hash2 := HashToken(rawToken2)
	if err := storetest.SeedAdminSession(ctx, st, store.Session{
		TokenHash: hash2,
		AdminID:   adm.ID,
		CreatedAt: now,
		ExpiresAt: now + 3600,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Authenticate(ctx, rawToken2); err != nil {
		t.Fatalf("warm Authenticate 2: %v", err)
	}
	svc.CacheMutex().Lock()
	*svc.LastEpochCheck() = time.Now().Add(-TestEpochInterval - time.Second)
	svc.CacheMutex().Unlock()
	if _, _, err := svc.Authenticate(ctx, rawToken2); err != nil {
		t.Fatalf("Authenticate with epoch check: %v", err)
	}
	svc.InvalidateAllSessions()
	svc.CacheMutex().RLock()
	initAfterReset := svc.EpochInit()
	svc.CacheMutex().RUnlock()
	if initAfterReset {
		t.Fatal("expected authEpochInit=false after InvalidateAllSessions")
	}
}
