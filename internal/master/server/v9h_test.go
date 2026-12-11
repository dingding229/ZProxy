package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func TestValidateAdminPath(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"", "/"},
		{"/", "/"},
		{"/my-admin", "/my-admin"},
		{"/Admin_1234/", "/Admin_1234"},
		{"/abcd", "/abcd"},
	}
	for _, tc := range valid {
		got, err := server.ValidateAdminPath(tc.in)
		if err != nil {
			t.Errorf("ValidateAdminPath(%q) unexpected err: %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ValidateAdminPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"my-admin",       // missing leading slash
		"/abc",           // too short (<4)
		"/a/b/c",         // multi segment
		"/bad space",     // invalid char
		"/bad.dot",       // invalid char
		"/api",           // reserved
		"/sub",           // reserved
		"/dl",            // reserved
		"/ws",            // reserved
		"/assets",        // reserved
		"/healthz",       // reserved
		"/portal",        // reserved
		"/login",         // reserved
		"/" + strings.Repeat("a", 65), // too long
	}
	for _, in := range invalid {
		if _, err := server.ValidateAdminPath(in); err == nil {
			t.Errorf("ValidateAdminPath(%q) expected error, got nil", in)
		}
	}
}

func TestJoinBaseAndAdminPath(t *testing.T) {
	cases := []struct {
		base, admin, want string
	}{
		{"/", "/", "/"},
		{"", "/", "/"},
		{"/", "/secret-88", "/secret-88"},
		{"/zproxy", "/", "/zproxy"},
		{"/zproxy/", "/secret-88/", "/zproxy/secret-88"},
	}
	for _, tc := range cases {
		if got := server.JoinBaseAndAdminPath(tc.base, tc.admin); got != tc.want {
			t.Errorf("JoinBaseAndAdminPath(%q, %q) = %q, want %q", tc.base, tc.admin, got, tc.want)
		}
	}
}

func TestV9HCustomAdminPath(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "v9h.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}

	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	cfg.BasePath = "/zproxy"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	srv := server.New(&cfg, st, authSvc, h, log)

	loginAt := func(prefix string) (*http.Response, *http.Cookie) {
		body := `{"username":"admin","password":"adminpass"}`
		req := httptest.NewRequest(http.MethodPost, prefix+"/api/auth/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "127.0.0.1:12345"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		res := rec.Result()
		var sess *http.Cookie
		for _, c := range res.Cookies() {
			if c.Name == auth.SessionCookieName {
				sess = c
			}
		}
		return res, sess
	}

	// 1. Default admin_path="/": login at /api/auth/login succeeds, cookie path is /zproxy
	res, sess := loginAt("")
	if res.StatusCode != http.StatusOK || sess == nil {
		t.Fatalf("default login failed: status=%d cookie=%v", res.StatusCode, sess)
	}
	if sess.Path != "/zproxy" {
		t.Fatalf("default cookie path = %q, want /zproxy", sess.Path)
	}

	// 2. Reject reserved admin_path via PUT /api/settings
	badReq := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(`{"admin_path":"/portal"}`))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.AddCookie(sess)
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("reserved admin_path status = %d, want 400", badRec.Code)
	}

	// 3. Set admin_path to /my-panel-88
	putReq := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(`{"admin_path":"/my-panel-88"}`))
	putReq.Header.Set("Content-Type", "application/json")
	putReq.AddCookie(sess)
	putRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("set admin_path status = %d, body=%s", putRec.Code, putRec.Body.String())
	}

	// 4. Root /api/auth/login, /api/settings and w2-w5 admin APIs now return 404 (no redirect)
	for _, p := range []string{"/api/auth/me", "/api/settings", "/api/nodes", "/api/alerts/channels", "/api/config-history", "/api/access-rules", "/api/users/1/online-ips", "/"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.AddCookie(sess)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s with custom admin_path: status=%d, want 404", p, rec.Code)
		}
	}

	// 5. Exempt routes still work at root
	healthReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	healthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(healthRec, healthReq)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status=%d, want 200", healthRec.Code)
	}

	// 6. Login at /my-panel-88/api/auth/login succeeds and sets Cookie Path=/zproxy/my-panel-88
	res2, sess2 := loginAt("/my-panel-88")
	if res2.StatusCode != http.StatusOK || sess2 == nil {
		t.Fatalf("custom path login failed: status=%d cookie=%v", res2.StatusCode, sess2)
	}
	if sess2.Path != "/zproxy/my-panel-88" {
		t.Fatalf("custom cookie path = %q, want /zproxy/my-panel-88", sess2.Path)
	}

	// 7. GET /my-panel-88/api/settings returns admin_path="/my-panel-88"
	getReq := httptest.NewRequest(http.MethodGet, "/my-panel-88/api/settings", nil)
	getReq.AddCookie(sess2)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /my-panel-88/api/settings status=%d", getRec.Code)
	}
	var dto struct {
		AdminPath string `json:"admin_path"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &dto); err != nil || dto.AdminPath != "/my-panel-88" {
		t.Fatalf("admin_path in settings = %q (err=%v), want /my-panel-88", dto.AdminPath, err)
	}

	// 8. Reset back to "/"
	resetReq := httptest.NewRequest(http.MethodPut, "/my-panel-88/api/settings", bytes.NewBufferString(`{"admin_path":"/"}`))
	resetReq.Header.Set("Content-Type", "application/json")
	resetReq.AddCookie(sess2)
	resetRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(resetRec, resetReq)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("reset admin_path status=%d", resetRec.Code)
	}
	res3, _ := loginAt("")
	if res3.StatusCode != http.StatusOK {
		t.Fatalf("login after reset status=%d, want 200", res3.StatusCode)
	}
}
