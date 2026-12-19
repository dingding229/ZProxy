package auth_test

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

func TestRFC6238Vectors(t *testing.T) {
	// RFC 6238 Appendix B 测试向量（8 位，步长 30s）
	secretSHA1 := []byte("12345678901234567890")
	secretSHA256 := []byte("12345678901234567890123456789012")
	secretSHA512 := []byte("1234567890123456789012345678901234567890123456789012345678901234")

	cases := []struct {
		name   string
		ts     int64
		hashFn func() hash.Hash
		secret []byte
		want   string
	}{
		{"SHA1-59", 59, sha1.New, secretSHA1, "94287082"},
		{"SHA256-59", 59, sha256.New, secretSHA256, "46119246"},
		{"SHA512-59", 59, sha512.New, secretSHA512, "90693936"},

		{"SHA1-1111111109", 1111111109, sha1.New, secretSHA1, "07081804"},
		{"SHA256-1111111109", 1111111109, sha256.New, secretSHA256, "68084774"},
		{"SHA512-1111111109", 1111111109, sha512.New, secretSHA512, "25091201"},

		{"SHA1-1111111111", 1111111111, sha1.New, secretSHA1, "14050471"},
		{"SHA256-1111111111", 1111111111, sha256.New, secretSHA256, "67062674"},
		{"SHA512-1111111111", 1111111111, sha512.New, secretSHA512, "99943326"},

		{"SHA1-1234567890", 1234567890, sha1.New, secretSHA1, "89005924"},
		{"SHA256-1234567890", 1234567890, sha256.New, secretSHA256, "91819424"},
		{"SHA512-1234567890", 1234567890, sha512.New, secretSHA512, "93441116"},

		{"SHA1-2000000000", 2000000000, sha1.New, secretSHA1, "69279037"},
		{"SHA256-2000000000", 2000000000, sha256.New, secretSHA256, "90698825"},
		{"SHA512-2000000000", 2000000000, sha512.New, secretSHA512, "38618901"},

		{"SHA1-20000000000", 20000000000, sha1.New, secretSHA1, "65353130"},
		{"SHA256-20000000000", 20000000000, sha256.New, secretSHA256, "77737706"},
		{"SHA512-20000000000", 20000000000, sha512.New, secretSHA512, "47863826"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			step := uint64(tc.ts / 30)
			got := auth.GenerateHOTPWithHash(tc.hashFn, tc.secret, step, 8)
			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}

	// 验证 6 位 SHA1 与 8 位后 6 位一致
	got6 := auth.GenerateTOTP(secretSHA1, time.Unix(59, 0))
	if got6 != "287082" {
		t.Fatalf("GenerateTOTP(59) = %s, want 287082", got6)
	}
}

func TestSecretEncryptionRoundTrip(t *testing.T) {
	dir := t.TempDir()
	k1, err := auth.LoadOrCreateSecretKey(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateSecretKey create: %v", err)
	}
	if len(k1) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(k1))
	}

	// 检查文件权限为 0600
	info, err := os.Stat(filepath.Join(dir, "secret.key"))
	if err != nil {
		t.Fatalf("stat secret.key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected secret.key perm 0600, got %o", perm)
	}

	// 再次加载应返回相同密钥
	k2, err := auth.LoadOrCreateSecretKey(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateSecretKey reload: %v", err)
	}
	if !bytes.Equal(k1, k2) {
		t.Fatalf("reloaded key mismatch")
	}

	subKey := auth.DeriveSubKey(k1, "zproxy-totp-secret-v1")
	plain := []byte("0123456789abcdefghij")
	enc1, err := auth.EncryptSecret(subKey, plain)
	if err != nil {
		t.Fatalf("EncryptSecret 1: %v", err)
	}
	enc2, err := auth.EncryptSecret(subKey, plain)
	if err != nil {
		t.Fatalf("EncryptSecret 2: %v", err)
	}
	if enc1 == enc2 {
		t.Fatalf("expected different ciphertexts due to random nonce")
	}

	dec, err := auth.DecryptSecret(subKey, enc1)
	if err != nil {
		t.Fatalf("DecryptSecret: %v", err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("decrypted mismatch: got %q, want %q", dec, plain)
	}

	// 错误密钥解密必须失败
	wrongKey := auth.DeriveSubKey(k1, "other-purpose")
	if _, err := auth.DecryptSecret(wrongKey, enc1); err == nil {
		t.Fatalf("expected decrypt with wrong key to fail")
	}
}

func setupAdminWithTOTP(t *testing.T, nowFn func() time.Time) (*store.Store, *auth.Service, store.Admin, []byte, []string) {
	t.Helper()
	ctx := context.Background()
	st := openTestStore(t)
	cfg := testConfig(t)
	cfg.DataDir = t.TempDir()

	hash, err := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	admin, err := st.CreateAdmin(ctx, "admin", string(hash))
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}

	svc := auth.NewService(st, cfg, testLogger(), auth.WithNow(nowFn), auth.WithBcryptCost(bcrypt.MinCost))
	setup, err := svc.SetupTOTP(ctx, admin.ID)
	if err != nil {
		t.Fatalf("SetupTOTP: %v", err)
	}
	secret, err := auth.DecodeTOTPSecret(setup.Secret)
	if err != nil {
		t.Fatalf("DecodeTOTPSecret: %v", err)
	}
	code := auth.GenerateTOTP(secret, nowFn())
	codes, err := svc.EnableTOTP(ctx, admin.ID, code)
	if err != nil {
		t.Fatalf("EnableTOTP: %v", err)
	}
	return st, svc, admin, secret, codes
}

func TestTOTPTimeWindowAndReplay(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	cur := time.Unix(1_700_000_010, 0) // 某步长内第 10 秒
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}

	_, svc, _, secret, _ := setupAdminWithTOTP(t, now)

	// EnableTOTP 已经消耗了当前步长，立即重放同一步长验证码应失败
	res1, err := svc.LoginStep1(ctx, "admin", "secret123", "10.0.0.1", "ua")
	if err != nil || !res1.TOTPRequired || res1.Challenge == "" {
		t.Fatalf("LoginStep1 unexpected: %+v, err=%v", res1, err)
	}
	sameStepCode := auth.GenerateTOTP(secret, now())
	if _, err := svc.VerifyLoginTOTP(ctx, res1.Challenge, sameStepCode, "10.0.0.1", "ua"); err != auth.ErrInvalidTOTP {
		t.Fatalf("expected replay of enable step to fail with ErrInvalidTOTP, got %v", err)
	}

	// +2 步长（超过 skew=1）的码必须被拒绝
	tooFarCode := auth.GenerateTOTP(secret, now().Add(60*time.Second))
	if _, err := svc.VerifyLoginTOTP(ctx, res1.Challenge, tooFarCode, "10.0.0.1", "ua"); err != auth.ErrInvalidTOTP {
		t.Fatalf("expected +60s code to fail with ErrInvalidTOTP, got %v", err)
	}

	// +1 步长（skew=1 允许范围内）应成功
	nextStepCode := auth.GenerateTOTP(secret, now().Add(30*time.Second))
	totpRes, err := svc.VerifyLoginTOTP(ctx, res1.Challenge, nextStepCode, "10.0.0.1", "ua")
	if err != nil || totpRes.Token == "" {
		t.Fatalf("expected +30s code to succeed, got %+v, err=%v", totpRes, err)
	}

	// 前进 60 秒后，测试并发重放同一步长验证码：仅 1 个 goroutine 能成功
	advance(60 * time.Second)
	codeNow := auth.GenerateTOTP(secret, now())

	const workers = 6
	challenges := make([]string, workers)
	for i := 0; i < workers; i++ {
		r, err := svc.LoginStep1(ctx, "admin", "secret123", "10.0.1."+string(rune('1'+i)), "ua")
		if err != nil {
			t.Fatalf("LoginStep1 worker %d: %v", i, err)
		}
		challenges[i] = r.Challenge
	}

	var okCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, err := svc.VerifyLoginTOTP(ctx, challenges[idx], codeNow, "10.0.1."+string(rune('1'+idx)), "ua"); err == nil {
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if got := okCount.Load(); got != 1 {
		t.Fatalf("concurrent TOTP replay: expected exactly 1 success, got %d", got)
	}
}

func TestRecoveryCodeOneTimeAndConcurrency(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	cur := time.Unix(1_700_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}

	st, svc, admin, secret, codes := setupAdminWithTOTP(t, now)
	if len(codes) != auth.RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d", auth.RecoveryCodeCount, len(codes))
	}
	re := regexp.MustCompile(`^[a-z0-9]{4}-[a-z0-9]{4}$`)
	for _, c := range codes {
		if !re.MatchString(c) {
			t.Fatalf("recovery code %q does not match xxxx-xxxx", c)
		}
	}

	// 并发使用同一个恢复码，仅 1 次成功
	const workers = 5
	challenges := make([]string, workers)
	for i := 0; i < workers; i++ {
		r, err := svc.LoginStep1(ctx, "admin", "secret123", "10.1.0."+string(rune('1'+i)), "ua")
		if err != nil {
			t.Fatalf("LoginStep1 %d: %v", i, err)
		}
		challenges[i] = r.Challenge
	}

	var okCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, err := svc.VerifyLoginTOTP(ctx, challenges[idx], codes[0], "10.1.0."+string(rune('1'+idx)), "ua")
			if err == nil {
				if !res.UsedRecoveryCode || res.RecoveryCodesLeft != 9 {
					t.Errorf("unexpected recovery login result: %+v", res)
				}
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if got := okCount.Load(); got != 1 {
		t.Fatalf("concurrent recovery code use: expected 1 success, got %d", got)
	}

	// 再次使用已消费的恢复码必须失败
	r2, err := svc.LoginStep1(ctx, "admin", "secret123", "10.2.0.1", "ua")
	if err != nil {
		t.Fatalf("LoginStep1: %v", err)
	}
	if _, err := svc.VerifyLoginTOTP(ctx, r2.Challenge, codes[0], "10.2.0.1", "ua"); err != auth.ErrInvalidTOTP {
		t.Fatalf("reused recovery code should fail with ErrInvalidTOTP, got %v", err)
	}

	// 重新生成恢复码后，旧恢复码全部作废
	mu.Lock()
	cur = cur.Add(60 * time.Second)
	mu.Unlock()
	newCodes, err := svc.RegenerateRecoveryCodes(ctx, admin.ID, "secret123", auth.GenerateTOTP(secret, now()))
	if err != nil {
		t.Fatalf("RegenerateRecoveryCodes: %v", err)
	}
	if len(newCodes) != auth.RecoveryCodeCount {
		t.Fatalf("expected %d new codes, got %d", auth.RecoveryCodeCount, len(newCodes))
	}
	left, err := st.CountUnusedRecoveryCodes(ctx, admin.ID)
	if err != nil || left != auth.RecoveryCodeCount {
		t.Fatalf("expected %d unused codes, got %d (err=%v)", auth.RecoveryCodeCount, left, err)
	}

	// 旧的第 2 个恢复码已失效
	r3, _ := svc.LoginStep1(ctx, "admin", "secret123", "10.2.0.2", "ua")
	if _, err := svc.VerifyLoginTOTP(ctx, r3.Challenge, codes[1], "10.2.0.2", "ua"); err != auth.ErrInvalidTOTP {
		t.Fatalf("old recovery code should be invalidated, got %v", err)
	}
	// 新恢复码可用
	resNew, err := svc.VerifyLoginTOTP(ctx, r3.Challenge, newCodes[0], "10.2.0.2", "ua")
	if err != nil || !resNew.UsedRecoveryCode || resNew.RecoveryCodesLeft != 9 {
		t.Fatalf("new recovery code should succeed: %+v, err=%v", resNew, err)
	}
}

func TestChallengeExpiryAndMaxAttempts(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	cur := time.Unix(1_700_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}

	_, svc, _, secret, _ := setupAdminWithTOTP(t, now)

	// 1. challenge 5 分钟后过期
	r1, err := svc.LoginStep1(ctx, "admin", "secret123", "10.3.0.1", "ua")
	if err != nil {
		t.Fatalf("LoginStep1: %v", err)
	}
	advance(5*time.Minute + time.Second)
	if _, err := svc.VerifyLoginTOTP(ctx, r1.Challenge, auth.GenerateTOTP(secret, now()), "10.3.0.1", "ua"); err != auth.ErrInvalidChallenge {
		t.Fatalf("expected expired challenge ErrInvalidChallenge, got %v", err)
	}

	// 2. challenge 最多尝试 5 次（用不同 IP 绕开单 IP 限速以单独验证 challenge 次数上限）
	r2, err := svc.LoginStep1(ctx, "admin", "secret123", "10.3.0.2", "ua")
	if err != nil {
		t.Fatalf("LoginStep1 2: %v", err)
	}
	for i := 0; i < 5; i++ {
		ip := "10.3.1." + string(rune('1'+i))
		if _, err := svc.VerifyLoginTOTP(ctx, r2.Challenge, "000000", ip, "ua"); err != auth.ErrInvalidTOTP {
			t.Fatalf("attempt %d: expected ErrInvalidTOTP, got %v", i+1, err)
		}
	}
	// 第 6 次即使用正确码也因为 challenge 已耗尽被删除而返回 ErrInvalidChallenge
	advance(30 * time.Second)
	if _, err := svc.VerifyLoginTOTP(ctx, r2.Challenge, auth.GenerateTOTP(secret, now()), "10.3.1.9", "ua"); err != auth.ErrInvalidChallenge {
		t.Fatalf("expected exhausted challenge ErrInvalidChallenge, got %v", err)
	}
}

func TestTOTPRateLimitIntegration(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	cur := time.Unix(1_700_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}

	_, svc, _, secret, _ := setupAdminWithTOTP(t, now)
	ip := "198.51.100.42"

	// 先错 2 次密码
	for i := 0; i < 2; i++ {
		if _, err := svc.LoginStep1(ctx, "admin", "wrong", ip, "ua"); err != auth.ErrInvalidCredentials {
			t.Fatalf("wrong pass %d: %v", i, err)
		}
	}
	// 再输对密码拿 challenge，错 3 次 TOTP（累计 5 次失败）
	r, err := svc.LoginStep1(ctx, "admin", "secret123", ip, "ua")
	if err != nil {
		t.Fatalf("LoginStep1: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := svc.VerifyLoginTOTP(ctx, r.Challenge, "000000", ip, "ua"); err != auth.ErrInvalidTOTP {
			t.Fatalf("wrong totp %d: %v", i, err)
		}
	}
	// 第 6 次即使是正确的 TOTP 码也被同一 IP 限速拦截
	mu.Lock()
	cur = cur.Add(60 * time.Second)
	mu.Unlock()
	if _, err := svc.VerifyLoginTOTP(ctx, r.Challenge, auth.GenerateTOTP(secret, now()), ip, "ua"); err != auth.ErrRateLimited {
		t.Fatalf("expected ErrRateLimited on TOTP after 5 combined failures, got %v", err)
	}
	// 密码登录接口同样被限速
	if _, err := svc.LoginStep1(ctx, "admin", "secret123", ip, "ua"); err != auth.ErrRateLimited {
		t.Fatalf("expected ErrRateLimited on LoginStep1, got %v", err)
	}
}

func TestSetupExpiryAndResetAdminTOTP(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	cur := time.Unix(1_700_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}

	st := openTestStore(t)
	cfg := testConfig(t)
	cfg.DataDir = t.TempDir()
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	admin, _ := st.CreateAdmin(ctx, "admin", string(hash))
	svc := auth.NewService(st, cfg, testLogger(), auth.WithNow(now), auth.WithBcryptCost(bcrypt.MinCost))

	// setup 10 分钟后过期
	setup, err := svc.SetupTOTP(ctx, admin.ID)
	if err != nil {
		t.Fatalf("SetupTOTP: %v", err)
	}
	secret, _ := auth.DecodeTOTPSecret(setup.Secret)
	mu.Lock()
	cur = cur.Add(10*time.Minute + time.Second)
	mu.Unlock()
	if _, err := svc.EnableTOTP(ctx, admin.ID, auth.GenerateTOTP(secret, now())); err != auth.ErrTOTPSetupExpired {
		t.Fatalf("expected ErrTOTPSetupExpired, got %v", err)
	}

	// 重新 setup 并启用
	setup2, err := svc.SetupTOTP(ctx, admin.ID)
	if err != nil {
		t.Fatalf("SetupTOTP 2: %v", err)
	}
	secret2, _ := auth.DecodeTOTPSecret(setup2.Secret)
	if _, err := svc.EnableTOTP(ctx, admin.ID, auth.GenerateTOTP(secret2, now())); err != nil {
		t.Fatalf("EnableTOTP 2: %v", err)
	}

	// 紧急关闭
	if err := auth.ResetAdminTOTP(ctx, st, "admin"); err != nil {
		t.Fatalf("ResetAdminTOTP: %v", err)
	}
	after, err := st.GetAdminByUsername(ctx, "admin")
	if err != nil {
		t.Fatalf("GetAdminByUsername: %v", err)
	}
	if after.TOTPEnabled || after.TOTPSecretEnc != "" {
		t.Fatalf("expected TOTP disabled after ResetAdminTOTP, got %+v", after)
	}
	left, _ := st.CountUnusedRecoveryCodes(ctx, admin.ID)
	if left != 0 {
		t.Fatalf("expected 0 recovery codes after reset, got %d", left)
	}
	// 关闭后登录直接发会话，不再需要 TOTP
	res, err := svc.LoginStep1(ctx, "admin", "secret123", "10.4.0.1", "ua")
	if err != nil || res.TOTPRequired || res.Token == "" {
		t.Fatalf("expected direct login after reset-totp, got %+v, err=%v", res, err)
	}
}

func TestSecretKeyFingerprintCheck(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	cfg := testConfig(t)
	cfg.DataDir = t.TempDir()

	hash, _ := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	admin, err := st.CreateAdmin(ctx, "admin", string(hash))
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}

	var hookCalls atomic.Int32
	svc := auth.NewService(
		st, cfg, testLogger(),
		auth.WithBcryptCost(bcrypt.MinCost),
		auth.WithOnKeyMismatch(func(ctx context.Context) error {
			hookCalls.Add(1)
			return nil
		}),
	)

	// 1. 首次启动：生成 secret.key 并写入指纹
	mismatch, err := svc.CheckSecretKey(ctx)
	if err != nil {
		t.Fatalf("first CheckSecretKey: %v", err)
	}
	if mismatch {
		t.Fatalf("expected no mismatch on first startup")
	}
	if hookCalls.Load() != 0 {
		t.Fatalf("expected hook not called on first startup")
	}

	key1, err := auth.LoadOrCreateSecretKey(cfg.DataDir)
	if err != nil {
		t.Fatalf("load key1: %v", err)
	}
	fp1 := auth.SecretKeyFingerprint(key1)
	if len(fp1) != 32 {
		t.Fatalf("expected 32 hex chars fingerprint, got %d (%q)", len(fp1), fp1)
	}
	savedFP, err := st.GetSetting(ctx, auth.SettingSecretKeyFingerprint)
	if err != nil || savedFP != fp1 {
		t.Fatalf("saved fingerprint = %q (err=%v), want %q", savedFP, err, fp1)
	}

	// 启用 TOTP
	setup, err := svc.SetupTOTP(ctx, admin.ID)
	if err != nil {
		t.Fatalf("SetupTOTP: %v", err)
	}
	secret, _ := auth.DecodeTOTPSecret(setup.Secret)
	if _, err := svc.EnableTOTP(ctx, admin.ID, auth.GenerateTOTP(secret, time.Now())); err != nil {
		t.Fatalf("EnableTOTP: %v", err)
	}

	// 2. 指纹一致：不动 TOTP，不触发钩子，不写 reset 审计
	mismatch, err = svc.CheckSecretKey(ctx)
	if err != nil {
		t.Fatalf("second CheckSecretKey: %v", err)
	}
	if mismatch {
		t.Fatalf("expected no mismatch when secret.key unchanged")
	}
	gotAdmin, _ := st.GetAdminByID(ctx, admin.ID)
	if !gotAdmin.TOTPEnabled {
		t.Fatalf("expected TOTP to stay enabled when fingerprint matches")
	}
	left, _ := st.CountUnusedRecoveryCodes(ctx, admin.ID)
	if left != auth.RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes untouched, got %d", auth.RecoveryCodeCount, left)
	}
	if hookCalls.Load() != 0 {
		t.Fatalf("expected hook not called when fingerprint matches")
	}

	// 3. 模拟 secret.key 丢失（被删除后重新生成）：M03 默认保留管理员 TOTP 要求，
	// 触发钩子、写 auth.key_mismatch 审计，但不自动关闭 TOTP，也不提交新指纹。
	if err := os.Remove(filepath.Join(cfg.DataDir, "secret.key")); err != nil {
		t.Fatalf("remove secret.key: %v", err)
	}
	mismatch, err = svc.CheckSecretKey(ctx)
	if err != nil {
		t.Fatalf("mismatch CheckSecretKey: %v", err)
	}
	if !mismatch {
		t.Fatalf("expected mismatch=true after secret.key loss")
	}
	if hookCalls.Load() != 1 {
		t.Fatalf("expected hook called once, got %d", hookCalls.Load())
	}

	gotAdmin, _ = st.GetAdminByID(ctx, admin.ID)
	if !gotAdmin.TOTPEnabled || gotAdmin.TOTPSecretEnc == "" {
		t.Fatalf("expected TOTP preserved on key mismatch (M03), got %+v", gotAdmin)
	}
	left, _ = st.CountUnusedRecoveryCodes(ctx, admin.ID)
	if left != auth.RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes preserved on key mismatch, got %d", auth.RecoveryCodeCount, left)
	}
	// 指纹仍保持旧值（未提交新指纹）
	savedFPAfterMismatch, _ := st.GetSetting(ctx, auth.SettingSecretKeyFingerprint)
	if savedFPAfterMismatch != fp1 {
		t.Fatalf("expected fingerprint unchanged while TOTP still preserved, got %q want %q", savedFPAfterMismatch, fp1)
	}

	// 4. 管理员通过 CLI 显式执行 ResetAdminTOTP 后，再次 CheckSecretKey 且钩子全部成功时才提交新指纹
	if err := auth.ResetAdminTOTP(ctx, st, admin.Username); err != nil {
		t.Fatalf("ResetAdminTOTP: %v", err)
	}
	mismatch, err = svc.CheckSecretKey(ctx)
	if err != nil {
		t.Fatalf("CheckSecretKey after CLI reset-totp: %v", err)
	}
	if !mismatch {
		t.Fatalf("expected mismatch=true before new fingerprint committed")
	}

	key2, err := auth.LoadOrCreateSecretKey(cfg.DataDir)
	if err != nil {
		t.Fatalf("load key2: %v", err)
	}
	fp2 := auth.SecretKeyFingerprint(key2)
	if fp2 == fp1 {
		t.Fatalf("expected new secret.key to produce different fingerprint")
	}
	savedFP2, _ := st.GetSetting(ctx, auth.SettingSecretKeyFingerprint)
	if savedFP2 != fp2 {
		t.Fatalf("saved fingerprint after CLI reset = %q, want %q", savedFP2, fp2)
	}
	mismatch, err = svc.CheckSecretKey(ctx)
	if err != nil || mismatch {
		t.Fatalf("expected no mismatch after fingerprint updated, got mismatch=%v err=%v", mismatch, err)
	}
	if hookCalls.Load() != 2 {
		t.Fatalf("expected hook called twice (before and after CLI reset), got %d", hookCalls.Load())
	}
}
