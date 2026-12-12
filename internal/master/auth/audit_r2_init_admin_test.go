package auth

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/config"
	"zproxy/internal/master/store"
)

// TestAuditR2_24_IdempotentInitAdminAndUnclaimableDetection 验证 R2-24：
// 1. 首次写一次性密码文件失败时绝不提前提交管理员，修复后再次启动可幂等完成初始化；
// 2. 尚未领取前重复启动幂等提示文件路径；
// 3. 若处于 pending_claim 但一次性密码文件缺失/损坏，明确检测「有初始化账户、无可领取凭据」并给出 reset-admin 恢复提示；
// 4. 首次登录或 reset-admin 后标记 claimed，后续启动不再告警。
func TestAuditR2_24_IdempotentInitAdminAndUnclaimableDetection(t *testing.T) {
	ctx := context.Background()
	t.Setenv(InitPasswordEnv, "")

	t.Run("file_write_failure_leaves_zero_admins_and_retries_cleanly", func(t *testing.T) {
		dataDir := t.TempDir()
		dbPath := filepath.Join(dataDir, "zproxy.db")
		st, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		// 用同名目录占位临时文件路径，迫使 writeInitPasswordFile 失败
		blockingTmp := InitPasswordFilePath(dataDir) + ".tmp"
		if err := os.Mkdir(blockingTmp, 0o700); err != nil {
			t.Fatal(err)
		}

		logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
		if err := EnsureInitAdmin(ctx, st, logger); err == nil {
			t.Fatalf("expected EnsureInitAdmin to fail when init password file cannot be written")
		}

		// 旧代码会先提交管理员再写文件导致 count==1；修复后必须为 0
		count, err := st.CountAdmins(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("expected 0 admins after failed password file write, got %d", count)
		}

		// 清除故障后再次调用，必须幂等成功并生成可登录的一次性密码文件
		if err := os.Remove(blockingTmp); err != nil {
			t.Fatal(err)
		}
		if err := EnsureInitAdmin(ctx, st, logger); err != nil {
			t.Fatalf("retry EnsureInitAdmin failed: %v", err)
		}
		raw, err := os.ReadFile(InitPasswordFilePath(dataDir))
		if err != nil {
			t.Fatalf("read init password file: %v", err)
		}
		pass := strings.TrimSpace(string(raw))
		cfg := config.Default()
		cfg.DataDir = dataDir
		svc := NewService(st, &cfg, logger, WithBcryptCost(bcrypt.MinCost))
		if _, _, err := svc.Login(ctx, DefaultAdminUser, pass, "127.0.0.1", "test"); err != nil {
			t.Fatalf("login with retried init password failed: %v", err)
		}
	})

	t.Run("detect_unclaimable_state_and_clear_on_reset", func(t *testing.T) {
		dataDir := t.TempDir()
		dbPath := filepath.Join(dataDir, "zproxy.db")
		st, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		var buf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&buf, nil))
		if err := EnsureInitAdmin(ctx, st, logger); err != nil {
			t.Fatal(err)
		}

		// 未领取前再次启动：文件仍在，幂等提示文件路径（不报 unclaimable）
		buf.Reset()
		if err := EnsureInitAdmin(ctx, st, logger); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), InitPasswordFilename) || strings.Contains(buf.String(), "unclaimable") {
			t.Fatalf("expected idempotent pending_claim reminder, got: %s", buf.String())
		}

		// 删除一次性密码文件模拟「有初始化账户、无可领取凭据」
		if err := os.Remove(InitPasswordFilePath(dataDir)); err != nil {
			t.Fatal(err)
		}
		buf.Reset()
		if err := EnsureInitAdmin(ctx, st, logger); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		if !strings.Contains(out, "unclaimable") || !strings.Contains(out, "zproxy-master reset-admin") {
			t.Fatalf("expected explicit unclaimable detection and reset-admin hint, got: %s", out)
		}

		// 执行 ResetAdminPassword 后标记为 claimed，后续启动不再报错
		if _, err := ResetAdminPassword(ctx, st); err != nil {
			t.Fatal(err)
		}
		buf.Reset()
		if err := EnsureInitAdmin(ctx, st, logger); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "unclaimable") {
			t.Fatalf("expected unclaimable warning cleared after ResetAdminPassword, got: %s", buf.String())
		}
	})
}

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
	svc := NewService(st, &cfg, logger, WithBcryptCost(bcrypt.MinCost))

	var once sync.Once
	svc.afterPasswordVerifyHook = func() {
		once.Do(func() {
			swap := func(target string) error {
				_ = os.Remove(target)
				_ = os.Remove(target + "-wal")
				_ = os.Remove(target + "-shm")
				return os.Rename(candPath, target)
			}
			if rerr := st.ReplaceDB(ctx, swap, nil); rerr != nil {
				t.Errorf("ReplaceDB in hook: %v", rerr)
			}
		})
	}
	defer func() { svc.afterPasswordVerifyHook = nil }()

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
