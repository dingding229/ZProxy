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
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/backup"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func newBackupTestServer(t *testing.T) (*server.Server, *store.Store, *backup.Service) {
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

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })
	bkSvc := backup.NewService(st, dir, log, backup.WithOnRestored(h.KickAll))

	srv := server.New(&cfg, st, authSvc, h, log, server.WithBackup(bkSvc))
	return srv, st, bkSvc
}

func loginCookie(t *testing.T, srv *server.Server, password string) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"`+password+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rr.Code, rr.Body.String())
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			return c
		}
	}
	t.Fatalf("missing session cookie")
	return nil
}

func TestBackupHTTPWorkflow(t *testing.T) {
	srv, st, _ := newBackupTestServer(t)
	cookie := loginCookie(t, srv, "adminpass")

	// 1. GET /api/backups 默认设置
	req := httptest.NewRequest(http.MethodGet, "/api/backups", nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/backups: %d %s", rr.Code, rr.Body.String())
	}
	var listResp backup.Status
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !listResp.Settings.Enabled || listResp.Settings.Time != "04:00" || listResp.Settings.Keep != 7 {
		t.Fatalf("unexpected default backup settings: %+v", listResp.Settings)
	}

	// 2. PUT /api/backups/settings 修改设置 + 校验非法值
	badSet := httptest.NewRequest(http.MethodPut, "/api/backups/settings", strings.NewReader(`{"keep":99}`))
	badSet.Header.Set("Content-Type", "application/json")
	badSet.AddCookie(cookie)
	badRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRR, badSet)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for keep=99, got %d %s", badRR.Code, badRR.Body.String())
	}

	okSet := httptest.NewRequest(http.MethodPut, "/api/backups/settings", strings.NewReader(`{"enabled":true,"time":"03:30","keep":14}`))
	okSet.Header.Set("Content-Type", "application/json")
	okSet.AddCookie(cookie)
	okRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okRR, okSet)
	if okRR.Code != http.StatusOK {
		t.Fatalf("PUT /api/backups/settings: %d %s", okRR.Code, okRR.Body.String())
	}

	// 验证 /api/settings 也同步返回了备份设置
	gsReq := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	gsReq.AddCookie(cookie)
	gsRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(gsRR, gsReq)
	if gsRR.Code != http.StatusOK || !strings.Contains(gsRR.Body.String(), `"backup_time":"03:30"`) || !strings.Contains(gsRR.Body.String(), `"backup_keep":14`) {
		t.Fatalf("GET /api/settings missing backup fields: %d %s", gsRR.Code, gsRR.Body.String())
	}

	// 3. 建一个用户并手动备份
	u1, err := st.CreateUser(context.Background(), store.User{
		Name: "backup-user-1", Enabled: true,
		SubToken: "st1", UUID: "u1", SSKey: "ss1", AnyTLSPass: "ap1",
		SocksUser: "su1", SocksPass: "sp1", SnellPSK: "sk1",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	createReq := httptest.NewRequest(http.MethodPost, "/api/backups", strings.NewReader(`{}`))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.AddCookie(cookie)
	createRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRR, createReq)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("POST /api/backups: %d %s", createRR.Code, createRR.Body.String())
	}
	var created struct {
		File backup.FileInfo `json:"file"`
	}
	if err := json.Unmarshal(createRR.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if created.File.Name == "" || created.File.Type != backup.TypeManual || created.File.Size <= 0 {
		t.Fatalf("unexpected created file: %+v", created.File)
	}

	// 4. 下载备份
	dlReq := httptest.NewRequest(http.MethodGet, "/api/backups/"+created.File.Name+"/download", nil)
	dlReq.AddCookie(cookie)
	dlRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dlRR, dlReq)
	if dlRR.Code != http.StatusOK || dlRR.Body.Len() != int(created.File.Size) {
		t.Fatalf("download failed: %d len=%d want=%d", dlRR.Code, dlRR.Body.Len(), created.File.Size)
	}
	downloadedBytes := append([]byte(nil), dlRR.Body.Bytes()...)

	// 5. 路径穿越 / 非法文件名下载与删除应返回 400
	badDel := httptest.NewRequest(http.MethodDelete, "/api/backups/not-a-valid-name.db.gz", strings.NewReader(`{}`))
	badDel.Header.Set("Content-Type", "application/json")
	badDel.AddCookie(cookie)
	badDelRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badDelRR, badDel)
	if badDelRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid delete name, got %d", badDelRR.Code)
	}

	// 6. 删除用户，测试错误密码恢复返回 403
	if err := st.DeleteUser(context.Background(), u1.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	wrongPw := httptest.NewRequest(http.MethodPost, "/api/backups/restore", strings.NewReader(`{"name":"`+created.File.Name+`","password":"wrong"}`))
	wrongPw.Header.Set("Content-Type", "application/json")
	wrongPw.AddCookie(cookie)
	wrongPwRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wrongPwRR, wrongPw)
	if wrongPwRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong password, got %d %s", wrongPwRR.Code, wrongPwRR.Body.String())
	}

	// 7. 上传坏文件恢复返回 400，数据不变
	var badForm bytes.Buffer
	mw := multipart.NewWriter(&badForm)
	_ = mw.WriteField("password", "adminpass")
	fw, _ := mw.CreateFormFile("file", "bad.db.gz")
	_, _ = fw.Write([]byte("not a sqlite or gzip"))
	_ = mw.Close()

	badUpReq := httptest.NewRequest(http.MethodPost, "/api/backups/restore", &badForm)
	badUpReq.Header.Set("Content-Type", mw.FormDataContentType())
	badUpReq.Header.Set("X-ZProxy-Request", "1")
	badUpReq.AddCookie(cookie)
	badUpRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badUpRR, badUpReq)
	if badUpRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for corrupt multipart upload, got %d %s", badUpRR.Code, badUpRR.Body.String())
	}

	// 8. 上传合法 .db.gz 恢复：password 必须在 file 之前且携带 X-ZProxy-Request: 1；用户回来，旧会话失效
	var goodForm bytes.Buffer
	gmw := multipart.NewWriter(&goodForm)
	_ = gmw.WriteField("password", "adminpass")
	gfw, _ := gmw.CreateFormFile("file", created.File.Name)
	_, _ = gfw.Write(downloadedBytes)
	_ = gmw.Close()

	upReq := httptest.NewRequest(http.MethodPost, "/api/backups/restore", &goodForm)
	upReq.Header.Set("Content-Type", gmw.FormDataContentType())
	upReq.Header.Set("X-ZProxy-Request", "1")
	upReq.AddCookie(cookie)
	upRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(upRR, upReq)
	if upRR.Code != http.StatusOK {
		t.Fatalf("multipart restore failed: %d %s", upRR.Code, upRR.Body.String())
	}

	// 旧会话必须失效（返回 401）
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(cookie)
	meRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(meRR, meReq)
	if meRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after restore invalidated sessions, got %d", meRR.Code)
	}

	// 重新登录，确认用户已恢复
	cookie2 := loginCookie(t, srv, "adminpass")
	users, err := st.ListUsers(context.Background())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 1 || users[0].Name != "backup-user-1" {
		t.Fatalf("expected restored user backup-user-1, got %+v", users)
	}

	// 9. 删除备份文件
	delReq := httptest.NewRequest(http.MethodDelete, "/api/backups/"+created.File.Name, strings.NewReader(`{}`))
	delReq.Header.Set("Content-Type", "application/json")
	delReq.AddCookie(cookie2)
	delRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(delRR, delReq)
	if delRR.Code != http.StatusOK {
		t.Fatalf("DELETE /api/backups/%s: %d %s", created.File.Name, delRR.Code, delRR.Body.String())
	}
}
