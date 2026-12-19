package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

func newInternalTestServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"))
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
	srv := New(&cfg, st, authSvc, h, log)
	return srv, st
}

func TestPortalLoginRateLimitAndTOTPOverwriteAndReplay(t *testing.T) {
	ctx := context.Background()
	srv, st := newInternalTestServer(t)

	u, err := st.CreateUser(ctx, store.User{
		Name:      "alice",
		UUID:      "u1",
		SSKey:     "s1",
		SocksUser: "su1",
		SocksPass: "sp1",
		SubToken:  "sub1",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	passHash, _ := bcrypt.GenerateFromPassword([]byte("password123"), bcrypt.MinCost)
	en := true
	ph := string(passHash)
	if _, err := st.UpdateUserPortalConfig(ctx, u.ID, &en, &ph, false); err != nil {
		t.Fatalf("enable portal: %v", err)
	}

	// 1. Verify IP rate limiter actually records failures on portal login (MASTER-01).
	// Use distinct usernames so per-(username, ip) lockout (SEC-03, 5 attempts) doesn't trigger before the 10-attempt IP limit.
	for i := 0; i < 10; i++ {
		body, _ := json.Marshal(map[string]string{"username": fmt.Sprintf("nonexistent-%d", i), "password": "wrongpassword"})
		req := httptest.NewRequest(http.MethodPost, "/api/portal/auth/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.10:12345"
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, rr.Code)
		}
	}
	body, _ := json.Marshal(map[string]string{"username": "nonexistent-11", "password": "wrongpassword"})
	req := httptest.NewRequest(http.MethodPost, "/api/portal/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.10:12345"
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("11th attempt from same IP should be rate limited (429), got %d", rr.Code)
	}

	// 2. Login as alice from another IP, enable TOTP, verify setup overwrite is rejected with 409 (MASTER-02),
	// and verify TOTP replay is rejected (MASTER-15).
	loginBody, _ := json.Marshal(map[string]string{"username": "alice", "password": "password123"})
	req = httptest.NewRequest(http.MethodPost, "/api/portal/auth/login", bytes.NewReader(loginBody))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.20:12345"
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("portal login failed: %d %s", rr.Code, rr.Body.String())
	}
	var portalCookie *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == PortalSessionCookieName {
			portalCookie = c
		}
	}
	if portalCookie == nil {
		t.Fatalf("missing portal session cookie")
	}

	setupBody, _ := json.Marshal(map[string]string{"password": "password123"})
	req = httptest.NewRequest(http.MethodPost, "/api/portal/totp/setup", bytes.NewReader(setupBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(portalCookie)
	req.RemoteAddr = "203.0.113.20:12345"
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("totp setup failed: %d %s", rr.Code, rr.Body.String())
	}
	var setupResp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &setupResp)
	secretBytes, err := auth.DecodeTOTPSecret(setupResp.Secret)
	if err != nil {
		t.Fatalf("decode totp secret: %v", err)
	}
	code := auth.GenerateTOTP(secretBytes, time.Unix(store.Now(), 0))

	confirmBody, _ := json.Marshal(map[string]string{"code": code})
	req = httptest.NewRequest(http.MethodPost, "/api/portal/totp/confirm", bytes.NewReader(confirmBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(portalCookie)
	req.RemoteAddr = "203.0.113.20:12345"
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("totp confirm failed: %d %s", rr.Code, rr.Body.String())
	}

	// Second setup while already enabled must return 409 Conflict (MASTER-02).
	req = httptest.NewRequest(http.MethodPost, "/api/portal/totp/setup", bytes.NewReader(setupBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(portalCookie)
	req.RemoteAddr = "203.0.113.20:12345"
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 when TOTP already enabled, got %d %s", rr.Code, rr.Body.String())
	}

	// Replaying the bind confirmation code in the same 30s step must be rejected (FA-D M4);
	// a fresh code from the next 30s step (within TOTPSkew=1) succeeds once and then fails on replay (MASTER-15).
	doTOTPLogin := func(ip, totpCode string) *httptest.ResponseRecorder {
		r1 := httptest.NewRequest(http.MethodPost, "/api/portal/auth/login", bytes.NewReader(loginBody))
		r1.Header.Set("Content-Type", "application/json")
		r1.RemoteAddr = ip
		w1 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w1, r1)
		var step1 struct {
			PendingToken string `json:"pending_token"`
		}
		_ = json.Unmarshal(w1.Body.Bytes(), &step1)

		totpLoginBody, _ := json.Marshal(map[string]string{"pending_token": step1.PendingToken, "code": totpCode})
		r2 := httptest.NewRequest(http.MethodPost, "/api/portal/auth/login/totp", bytes.NewReader(totpLoginBody))
		r2.Header.Set("Content-Type", "application/json")
		r2.RemoteAddr = ip
		w2 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w2, r2)
		return w2
	}
	if rrBindReplay := doTOTPLogin("203.0.113.20:12345", code); rrBindReplay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP bind confirmation code should be rejected (401), got %d %s", rrBindReplay.Code, rrBindReplay.Body.String())
	}
	nextCode := auth.GenerateTOTP(secretBytes, time.Unix(store.Now(), 0).Add(30*time.Second))
	if rr1 := doTOTPLogin("203.0.113.21:12345", nextCode); rr1.Code != http.StatusOK {
		t.Fatalf("first TOTP login should succeed (200), got %d %s", rr1.Code, rr1.Body.String())
	}
	if rr2 := doTOTPLogin("203.0.113.22:12345", nextCode); rr2.Code != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP code should be rejected (401), got %d %s", rr2.Code, rr2.Body.String())
	}
}

func TestAdminPathTraversalRejected(t *testing.T) {
	srv, _ := newInternalTestServer(t)
	srv.SetAdminPath("/secret-panel")

	for _, p := range []string{"/api/portal/../users", "/sub/../api/users", "/secret-panel/api/../healthz"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("path %q expected 404, got %d (location=%q)", p, rr.Code, rr.Header().Get("Location"))
		}
	}
}

func TestSanitizeCSVCell(t *testing.T) {
	cases := map[string]string{
		"=CMD|' /C calc'!A0": "'=CMD|' /C calc'!A0",
		"+1+1":               "'+1+1",
		"-2+3":               "'-2+3",
		"@SUM(A1:A2)":        "'@SUM(A1:A2)",
		"example.com":        "example.com",
		"":                   "",
	}
	for in, want := range cases {
		if got := sanitizeCSVCell(in); got != want {
			t.Fatalf("sanitizeCSVCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDecodeOptionalJSONChunked(t *testing.T) {
	type payload struct {
		Target string `json:"target"`
	}
	// Chunked request has ContentLength == -1
	req := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(`{"target":"after"}`))
	req.ContentLength = -1
	var p payload
	if err := decodeOptionalJSON(req, &p); err != nil {
		t.Fatalf("decodeOptionalJSON chunked failed: %v", err)
	}
	if p.Target != "after" {
		t.Fatalf("expected target=after, got %q", p.Target)
	}

	// Empty chunked body succeeds with zero value
	req2 := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(""))
	req2.ContentLength = -1
	var p2 payload
	if err := decodeOptionalJSON(req2, &p2); err != nil {
		t.Fatalf("decodeOptionalJSON empty failed: %v", err)
	}
}

func TestSubLeakDetectorConcurrentLookupRace(t *testing.T) {
	ctx := context.Background()
	srv, st := newInternalTestServer(t)
	_, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "node1.example.com", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			srv.SetSubLeakLookup(func(ctx context.Context, host string) ([]string, error) {
				return []string{"198.51.100.1"}, nil
			})
		}()
		go func() {
			defer wg.Done()
			_ = srv.subLeak.isNodeIP(ctx, st, "198.51.100.1")
		}()
	}
	wg.Wait()
}
