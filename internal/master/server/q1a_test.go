package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/backup"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func newQ1aTestServer(t *testing.T) (*server.Server, *store.Store, *auth.Service, *backup.Service) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 7)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log,
		auth.WithBcryptCost(bcrypt.MinCost),
		auth.WithSecretKey(masterKey),
	)
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })
	bkSvc := backup.NewService(st, dir, log, backup.WithOnRestored(h.KickAll))
	srv := server.New(&cfg, st, authSvc, h, log, server.WithBackup(bkSvc))
	return srv, st, authSvc, bkSvc
}

func TestBackupRestoreMultipartCSRFAndPreAuthCheck(t *testing.T) {
	srv, _, _, bkSvc := newQ1aTestServer(t)
	cookie := loginCookie(t, srv, "adminpass")

	// 1. 缺少 X-ZProxy-Request: 1 必须返回 403，且不写临时文件
	var form1 bytes.Buffer
	mw1 := multipart.NewWriter(&form1)
	_ = mw1.WriteField("password", "adminpass")
	fw1, _ := mw1.CreateFormFile("file", "test.db.gz")
	_, _ = fw1.Write([]byte("payload"))
	_ = mw1.Close()

	req1 := httptest.NewRequest(http.MethodPost, "/api/backups/restore", &form1)
	req1.Header.Set("Content-Type", mw1.FormDataContentType())
	req1.AddCookie(cookie)
	rr1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without X-ZProxy-Request header, got %d %s", rr1.Code, rr1.Body.String())
	}

	// 2. file 放在 password 之前必须直接返回 403，且不创建 .tmp 目录或临时文件
	var form2 bytes.Buffer
	mw2 := multipart.NewWriter(&form2)
	fw2, _ := mw2.CreateFormFile("file", "test.db.gz")
	_, _ = fw2.Write([]byte("payload"))
	_ = mw2.WriteField("password", "adminpass")
	_ = mw2.Close()

	req2 := httptest.NewRequest(http.MethodPost, "/api/backups/restore", &form2)
	req2.Header.Set("Content-Type", mw2.FormDataContentType())
	req2.Header.Set("X-ZProxy-Request", "1")
	req2.AddCookie(cookie)
	rr2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when file precedes password, got %d %s", rr2.Code, rr2.Body.String())
	}
	if _, err := os.Stat(filepath.Join(bkSvc.Dir(), ".tmp")); !os.IsNotExist(err) {
		t.Fatalf("expected .tmp dir not created before password verification")
	}
}

func TestBackupRestoreRequiresTOTPWhenEnabled(t *testing.T) {
	srv, st, authSvc, _ := newQ1aTestServer(t)
	cookie := loginCookie(t, srv, "adminpass")

	// 创建一个手动备份
	createReq := httptest.NewRequest(http.MethodPost, "/api/backups", strings.NewReader(`{}`))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.AddCookie(cookie)
	createRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRR, createReq)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("create backup failed: %d %s", createRR.Code, createRR.Body.String())
	}
	var created struct {
		File backup.FileInfo `json:"file"`
	}
	_ = json.Unmarshal(createRR.Body.Bytes(), &created)

	// 为管理员启用 TOTP
	admin, err := st.GetAdminByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatalf("GetAdminByUsername: %v", err)
	}
	setup, err := authSvc.SetupTOTP(context.Background(), admin.ID)
	if err != nil {
		t.Fatalf("SetupTOTP: %v", err)
	}
	sec, _ := auth.DecodeTOTPSecret(setup.Secret)
	recoveryCodes, err := authSvc.EnableTOTP(context.Background(), admin.ID, auth.GenerateTOTP(sec, time.Now()))
	if err != nil {
		t.Fatalf("EnableTOTP: %v", err)
	}

	// JSON 恢复不带 TOTP 码应返回 403
	noCode := httptest.NewRequest(http.MethodPost, "/api/backups/restore",
		strings.NewReader(`{"name":"`+created.File.Name+`","password":"adminpass"}`))
	noCode.Header.Set("Content-Type", "application/json")
	noCode.AddCookie(cookie)
	noCodeRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(noCodeRR, noCode)
	if noCodeRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without totp code, got %d %s", noCodeRR.Code, noCodeRR.Body.String())
	}

	// 使用一次性恢复码可通过 TOTP 校验并恢复成功
	okReq := httptest.NewRequest(http.MethodPost, "/api/backups/restore",
		strings.NewReader(`{"name":"`+created.File.Name+`","password":"adminpass","code":"`+recoveryCodes[0]+`"}`))
	okReq.Header.Set("Content-Type", "application/json")
	okReq.AddCookie(cookie)
	okRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okRR, okReq)
	if okRR.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid recovery code, got %d %s", okRR.Code, okRR.Body.String())
	}
}

func TestSensitiveEndpointsRateLimitAndPasswordMaxLen(t *testing.T) {
	srv, _, _, _ := newQ1aTestServer(t)
	cookie := loginCookie(t, srv, "adminpass")

	// L-2: 超过 72 字节密码返回 400（而非 500）
	longPass := strings.Repeat("a", 73)
	req := httptest.NewRequest(http.MethodPut, "/api/auth/password",
		strings.NewReader(`{"old_password":"adminpass","new_password":"`+longPass+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >72 byte password, got %d %s", rr.Code, rr.Body.String())
	}

	// M-2: 同一会话+IP 连续尝试 5 次（上面已用 1 次，再试 4 次），第 6 次必须 429
	for i := 0; i < 4; i++ {
		r := httptest.NewRequest(http.MethodPut, "/api/auth/password",
			strings.NewReader(`{"old_password":"wrong","new_password":"validpass123"}`))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: expected 400, got %d %s", i+2, w.Code, w.Body.String())
		}
	}
	r6 := httptest.NewRequest(http.MethodPut, "/api/auth/password",
		strings.NewReader(`{"old_password":"adminpass","new_password":"validpass123"}`))
	r6.Header.Set("Content-Type", "application/json")
	r6.AddCookie(cookie)
	w6 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w6, r6)
	if w6.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 6th sensitive attempt, got %d %s", w6.Code, w6.Body.String())
	}
}

func TestStrictDecodeJSONAndNodeFieldLimits(t *testing.T) {
	srv, _, _, _ := newQ1aTestServer(t)
	cookie := loginCookie(t, srv, "adminpass")

	// M-4: 未知字段必须返回 400
	unk := httptest.NewRequest(http.MethodPost, "/api/nodes",
		strings.NewReader(`{"name":"n1","address":"1.2.3.4","unknown_field":true}`))
	unk.Header.Set("Content-Type", "application/json")
	unk.AddCookie(cookie)
	unkRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unkRR, unk)
	if unkRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown JSON field, got %d %s", unkRR.Code, unkRR.Body.String())
	}

	// M-4: 尾随数据必须返回 400
	trail := httptest.NewRequest(http.MethodPost, "/api/nodes",
		strings.NewReader(`{"name":"n1","address":"1.2.3.4"}{"extra":1}`))
	trail.Header.Set("Content-Type", "application/json")
	trail.AddCookie(cookie)
	trailRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(trailRR, trail)
	if trailRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for trailing JSON data, got %d %s", trailRR.Code, trailRR.Body.String())
	}

	// M-4: nodes.go 长度上限校验
	longName := strings.Repeat("n", 129)
	lnReq := httptest.NewRequest(http.MethodPost, "/api/nodes",
		strings.NewReader(`{"name":"`+longName+`","address":"1.2.3.4"}`))
	lnReq.Header.Set("Content-Type", "application/json")
	lnReq.AddCookie(cookie)
	lnRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(lnRR, lnReq)
	if lnRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >128 char node name, got %d %s", lnRR.Code, lnRR.Body.String())
	}

	longAddr := strings.Repeat("a", 256)
	laReq := httptest.NewRequest(http.MethodPost, "/api/nodes",
		strings.NewReader(`{"name":"n1","address":"`+longAddr+`"}`))
	laReq.Header.Set("Content-Type", "application/json")
	laReq.AddCookie(cookie)
	laRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(laRR, laReq)
	if laRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >255 byte node address, got %d %s", laRR.Code, laRR.Body.String())
	}
}
