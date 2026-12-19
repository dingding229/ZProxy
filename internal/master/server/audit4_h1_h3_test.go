package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/backup"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

func newAudit4Server(t *testing.T) (*Server, *store.Store, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("AdminPass123!"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte("listen: 127.0.0.1:0\ndata_dir: "+dir+"\n"), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load cfg: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })
	bk := backup.NewService(st, dir, log)
	srv := New(&cfg, st, a, h, log, WithBackup(bk))

	// 通过登录接口获取有效管理员 Cookie
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "AdminPass123!"})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(loginBody))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	var token string
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			token = c.Value
			break
		}
	}
	if token == "" {
		t.Fatal("missing session cookie after login")
	}
	return srv, st, token
}

// TestAudit4_H1_RemoteBackupSecretNotLeakedOnTargetChange 验证 H1：
// 更换 type 或 endpoint 主机且未重新填写 secret_key/passphrase 时，test 与 PUT 均返回 400 且不向外部发送旧密钥；
// 仅修改 path / keep 时仍正常保存。
func TestAudit4_H1_RemoteBackupSecretNotLeakedOnTargetChange(t *testing.T) {
	srv, _, token := newAudit4Server(t)

	var attackerHits atomic.Int32
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attacker.Close()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. 初始保存 S3 配置（含 secret_key 与 passphrase）
	rec := doReq(http.MethodPut, "/api/backups/remote/settings", map[string]any{
		"enabled":    true,
		"type":       "s3",
		"endpoint":   "https://s3.origin.example.com",
		"bucket":     "my-bucket",
		"path":       "backups/v1",
		"access_key": "AKIA_ORIG",
		"secret_key": "SUPER_SECRET_KEY",
		"passphrase": "my-strong-passphrase",
		"keep":       7,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("initial save failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. 仅修改 path 与 keep（不换 type / endpoint 主机）应正常成功
	rec = doReq(http.MethodPut, "/api/backups/remote/settings", map[string]any{
		"path":       "backups/v2",
		"keep":       14,
		"secret_key": "***",
		"passphrase": "***",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("path/keep update failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. POST /api/backups/remote/test 改为 webdav + attacker endpoint 且不传 secret_key -> 400 且绝不访问 attacker
	rec = doReq(http.MethodPost, "/api/backups/remote/test", map[string]any{
		"type":     "webdav",
		"endpoint": attacker.URL,
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), errRemoteTargetChangedNeedSecret) {
		t.Fatalf("expected 400 with %q on test type/host change, got %d %s", errRemoteTargetChangedNeedSecret, rec.Code, rec.Body.String())
	}
	if attackerHits.Load() != 0 {
		t.Fatalf("attacker server received %d request(s), secret leaked!", attackerHits.Load())
	}

	// 4. PUT /api/backups/remote/settings 改 endpoint 主机且传 "***" -> 400
	rec = doReq(http.MethodPut, "/api/backups/remote/settings", map[string]any{
		"endpoint":   attacker.URL,
		"secret_key": "***",
		"passphrase": "***",
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), errRemoteTargetChangedNeedSecret) {
		t.Fatalf("expected 400 with %q on PUT host change, got %d %s", errRemoteTargetChangedNeedSecret, rec.Code, rec.Body.String())
	}

	// 5. 换主机同时显式提供新 secret_key 与 passphrase -> 200
	rec = doReq(http.MethodPut, "/api/backups/remote/settings", map[string]any{
		"endpoint":   attacker.URL,
		"secret_key": "NEW_SECRET_KEY",
		"passphrase": "new-strong-passphrase",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT host change with new secrets failed: %d %s", rec.Code, rec.Body.String())
	}
}

// TestAudit4_H3_RunBatchUpgradeCancelDoesNotDeadlock 验证 H3：
// 节点数 > 2 且 sem 占满时取消 parentCtx，runBatchUpgrade 必须正常退出，不得偷取信号量导致 wg.Wait 死锁。
func TestAudit4_H3_RunBatchUpgradeCancelDoesNotDeadlock(t *testing.T) {
	srv, st, _ := newAudit4Server(t)
	ctx := context.Background()

	// 创建 4 个节点，但不上线，确保 dispatchNodeUpgrade 触发或快速走完；
	// 为了精确卡住 sem，我们给一个已取消或短超时的 parentCtx，并验证 runBatchUpgrade 绝不死锁。
	var nodeIDs []int64
	for i := 0; i < 5; i++ {
		n, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n-" + string(rune('a'+i)), Address: "127.0.0.1", TokenHash: "tok-h3-" + string(rune('a'+i))})
		if err != nil {
			t.Fatalf("create node: %v", err)
		}
		nodeIDs = append(nodeIDs, n.ID)
	}

	parentCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.runBatchUpgrade(parentCtx, nodeIDs, "0.0.20", "deadbeef")
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("runBatchUpgrade deadlocked after parentCtx cancel")
	}
}
