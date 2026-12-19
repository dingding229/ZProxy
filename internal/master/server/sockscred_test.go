package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func newSocksCredTestServer(t *testing.T, logBuf *bytes.Buffer) (*Server, *store.Store, *http.Cookie) {
	t.Helper()
	ctx := context.Background()
	tmpDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmpDir, "sockscred.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, err := bcrypt.GenerateFromPassword([]byte("AdminPass123!"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	cfgPath := filepath.Join(tmpDir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte("listen: 127.0.0.1:0\ndata_dir: "+tmpDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	var logger *slog.Logger
	if logBuf != nil {
		logger = slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	} else {
		logger = slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	}

	authSvc := auth.NewService(st, &cfg, logger, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, logger)
	t.Cleanup(func() { h.Close() })

	srv := New(&cfg, st, authSvc, h, logger)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"AdminPass123!"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			cookie = c
			break
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie")
	}
	return srv, st, cookie
}

func doSocksJSON(t *testing.T, srv *Server, cookie *http.Cookie, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ZProxy-Request", "1")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestSocksCredValidationBoundaries(t *testing.T) {
	srv, _, cookie := newSocksCredTestServer(t, nil)

	rec := doSocksJSON(t, srv, cookie, http.MethodPost, "/api/users", map[string]any{"name": "u-val"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", rec.Code, rec.Body.String())
	}
	var created userDetailDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode user: %v", err)
	}
	url := fmt.Sprintf("/api/users/%d/socks-credentials", created.ID)

	badCases := []struct {
		name string
		body map[string]any
	}{
		{"empty_username", map[string]any{"username": ""}},
		{"username_65", map[string]any{"username": strings.Repeat("a", 65)}},
		{"username_space", map[string]any{"username": "bad user"}},
		{"username_colon", map[string]any{"username": "bad:user"}},
		{"username_slash", map[string]any{"username": "bad/user"}},
		{"username_unicode", map[string]any{"username": "用户123"}},
		{"password_7", map[string]any{"password": "Ab1!234"}},
		{"password_129", map[string]any{"password": "A" + strings.Repeat("x", 128)}},
		{"password_space", map[string]any{"password": "Good Pass1!"}},
		{"password_comma", map[string]any{"password": "Good,Pass1!"}},
		{"password_dquote", map[string]any{"password": `Good"Pass1!`}},
		{"password_squote", map[string]any{"password": `Good'Pass1!`}},
		{"password_backslash", map[string]any{"password": `Good\Pass1!`}},
		{"password_non_ascii", map[string]any{"password": "GoodPass密码1!"}},
		{"password_weak_common", map[string]any{"password": "password123"}},
		{"password_weak_digits", map[string]any{"password": "12345678"}},
		{"password_weak_repeat", map[string]any{"password": "aaaaaaaa"}},
		{"password_weak_seq", map[string]any{"password": "abcdefgh"}},
		{"password_equals_username", map[string]any{"username": "MyUser_01", "password": "myuser_01"}},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			r := doSocksJSON(t, srv, cookie, http.MethodPut, url, tc.body)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("case %s: got status %d, want 400 (body=%s)", tc.name, r.Code, r.Body.String())
			}
		})
	}

	// Valid boundary: 64-char username with allowed chars & 128-char password with allowed special chars
	u64 := "a.b_c@d-" + strings.Repeat("Z", 56)
	p128 := "P@ss#123:456!%&()*+-./;<=>?[]^_{|}~" + strings.Repeat("k", 93)
	r := doSocksJSON(t, srv, cookie, http.MethodPut, url, map[string]any{
		"username": u64,
		"password": p128,
	})
	if r.Code != http.StatusOK {
		t.Fatalf("valid boundary failed: %d %s", r.Code, r.Body.String())
	}
	var updated userDetailDTO
	if err := json.Unmarshal(r.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated: %v", err)
	}
	if updated.SocksUser != u64 || updated.SocksPass != p128 {
		t.Fatalf("unexpected credentials after boundary update: got (%q, %q)", updated.SocksUser, updated.SocksPass)
	}

	// Valid minimum boundary: 1-char username, 8-char password
	r = doSocksJSON(t, srv, cookie, http.MethodPut, url, map[string]any{
		"username": "x",
		"password": "K9!mN2#q",
	})
	if r.Code != http.StatusOK {
		t.Fatalf("valid min boundary failed: %d %s", r.Code, r.Body.String())
	}
}

func TestSocksCredPartialUpdateNoopAndConflict(t *testing.T) {
	var logBuf bytes.Buffer
	srv, st, cookie := newSocksCredTestServer(t, &logBuf)
	ctx := context.Background()

	// Create user1 with custom socks creds
	r1 := doSocksJSON(t, srv, cookie, http.MethodPost, "/api/users", map[string]any{
		"name":       "u-one",
		"socks_user": "Custom.One@demo",
		"socks_pass": "SecretPass#2026",
	})
	if r1.Code != http.StatusCreated {
		t.Fatalf("create u-one: %d %s", r1.Code, r1.Body.String())
	}
	var u1 userDetailDTO
	_ = json.Unmarshal(r1.Body.Bytes(), &u1)
	if u1.SocksUser != "Custom.One@demo" || u1.SocksPass != "SecretPass#2026" {
		t.Fatalf("create with custom socks creds mismatch: %+v", u1)
	}

	// Create user2 with case-insensitive conflicting socks_user -> 409
	rConflictCreate := doSocksJSON(t, srv, cookie, http.MethodPost, "/api/users", map[string]any{
		"name":       "u-two-dup",
		"socks_user": "custom.one@DEMO",
	})
	if rConflictCreate.Code != http.StatusConflict {
		t.Fatalf("expected 409 on create duplicate socks_user, got %d %s", rConflictCreate.Code, rConflictCreate.Body.String())
	}
	if !strings.Contains(rConflictCreate.Body.String(), "已被其他用户使用") {
		t.Fatalf("expected Chinese conflict message, got %s", rConflictCreate.Body.String())
	}

	// Create user2 normally
	r2 := doSocksJSON(t, srv, cookie, http.MethodPost, "/api/users", map[string]any{"name": "u-two"})
	if r2.Code != http.StatusCreated {
		t.Fatalf("create u-two: %d %s", r2.Code, r2.Body.String())
	}
	var u2 userDetailDTO
	_ = json.Unmarshal(r2.Body.Bytes(), &u2)

	// Update u2 to case-insensitive duplicate of u1 -> 409
	rConflictUpdate := doSocksJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/users/%d/socks-credentials", u2.ID), map[string]any{
		"username": "CUSTOM.ONE@demo",
	})
	if rConflictUpdate.Code != http.StatusConflict {
		t.Fatalf("expected 409 on update duplicate socks_user, got %d %s", rConflictUpdate.Code, rConflictUpdate.Body.String())
	}

	// Partial update: only username (password omitted)
	origPass2 := u2.SocksPass
	rPart1 := doSocksJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/users/%d/socks-credentials", u2.ID), map[string]any{
		"username": "user.two_renamed",
	})
	if rPart1.Code != http.StatusOK {
		t.Fatalf("partial username update: %d %s", rPart1.Code, rPart1.Body.String())
	}
	var u2After1 userDetailDTO
	_ = json.Unmarshal(rPart1.Body.Bytes(), &u2After1)
	if u2After1.SocksUser != "user.two_renamed" || u2After1.SocksPass != origPass2 {
		t.Fatalf("partial username update mismatch: got (%q, %q), want (%q, %q)", u2After1.SocksUser, u2After1.SocksPass, "user.two_renamed", origPass2)
	}

	// Partial update: only password (username omitted)
	newPass2 := "VeryStrong#Pass99"
	rPart2 := doSocksJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/users/%d/socks-credentials", u2.ID), map[string]any{
		"password": newPass2,
	})
	if rPart2.Code != http.StatusOK {
		t.Fatalf("partial password update: %d %s", rPart2.Code, rPart2.Body.String())
	}
	var u2After2 userDetailDTO
	_ = json.Unmarshal(rPart2.Body.Bytes(), &u2After2)
	if u2After2.SocksUser != "user.two_renamed" || u2After2.SocksPass != newPass2 {
		t.Fatalf("partial password update mismatch: got (%q, %q)", u2After2.SocksUser, u2After2.SocksPass)
	}

	// Count audit logs before no-op
	var auditCountBefore int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'user.update_socks_credentials'`).Scan(&auditCountBefore); err != nil {
		t.Fatalf("count audit_logs: %v", err)
	}
	if auditCountBefore != 2 {
		t.Fatalf("expected 2 audit_logs before noop, got %d", auditCountBefore)
	}

	// No-op update: exact same values -> no audit log, no DB write
	rNoop := doSocksJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/users/%d/socks-credentials", u2.ID), map[string]any{
		"username": "user.two_renamed",
		"password": newPass2,
	})
	if rNoop.Code != http.StatusOK {
		t.Fatalf("noop update: %d %s", rNoop.Code, rNoop.Body.String())
	}
	var auditCountAfter int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'user.update_socks_credentials'`).Scan(&auditCountAfter); err != nil {
		t.Fatalf("count audit_logs after: %v", err)
	}
	if auditCountAfter != auditCountBefore {
		t.Fatalf("noop update must not write audit_log: before=%d after=%d", auditCountBefore, auditCountAfter)
	}

	// Verify audit logs and slog output contain NO plaintext username or password
	rows, err := st.DB.QueryContext(ctx, `SELECT detail_json FROM audit_logs WHERE action = 'user.update_socks_credentials'`)
	if err != nil {
		t.Fatalf("query audit details: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var detail string
		if err := rows.Scan(&detail); err != nil {
			t.Fatalf("scan detail: %v", err)
		}
		for _, secret := range []string{"user.two_renamed", newPass2, "Custom.One@demo", "SecretPass#2026"} {
			if strings.Contains(detail, secret) {
				t.Fatalf("audit detail leaked secret %q: %s", secret, detail)
			}
		}
	}
	logStr := logBuf.String()
	for _, secret := range []string{"user.two_renamed", newPass2, "Custom.One@demo", "SecretPass#2026"} {
		if strings.Contains(logStr, secret) {
			t.Fatalf("slog output leaked secret %q: %s", secret, logStr)
		}
	}
}

func TestSocksCredConcurrentConflict(t *testing.T) {
	srv, _, cookie := newSocksCredTestServer(t, nil)

	const workers = 6
	userIDs := make([]int64, workers)
	for i := 0; i < workers; i++ {
		r := doSocksJSON(t, srv, cookie, http.MethodPost, "/api/users", map[string]any{
			"name": fmt.Sprintf("race-u-%d", i),
		})
		if r.Code != http.StatusCreated {
			t.Fatalf("create user %d: %d %s", i, r.Code, r.Body.String())
		}
		var u userDetailDTO
		_ = json.Unmarshal(r.Body.Bytes(), &u)
		userIDs[i] = u.ID
	}

	var okCount, conflictCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			uname := "RaceTarget_01"
			if idx%2 == 1 {
				uname = "racetarget_01"
			}
			r := doSocksJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/users/%d/socks-credentials", userIDs[idx]), map[string]any{
				"username": uname,
			})
			switch r.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusConflict:
				conflictCount.Add(1)
			default:
				t.Errorf("worker %d unexpected status %d: %s", idx, r.Code, r.Body.String())
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if okCount.Load() != 1 || conflictCount.Load() != workers-1 {
		t.Fatalf("concurrent conflict: ok=%d conflict=%d, want ok=1 conflict=%d", okCount.Load(), conflictCount.Load(), workers-1)
	}
}

func TestSocksCredOnlyAffectsAuthorizedEnabledSocksNodes(t *testing.T) {
	srv, st, cookie := newSocksCredTestServer(t, nil)
	ctx := context.Background()

	mkNode := func(name string) store.Node {
		n, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: name, Address: name + ".example.com", TokenHash: "hash-" + name})
		if err != nil {
			t.Fatalf("create node %s: %v", name, err)
		}
		return n
	}
	nAuthSocks := mkNode("n-auth-socks")
	nDisabledSocks := mkNode("n-disabled-socks")
	nVlessOnly := mkNode("n-vless-only")
	nUnauthSocks := mkNode("n-unauth-socks")

	mkInb := func(nodeID int64, tag, proto string, port int, enabled bool) store.Inbound {
		settings := `{"udp":true}`
		if proto == wire.ProtoVLESS {
			settings = `{"security":"none"}`
		}
		inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
			NodeID:       nodeID,
			Tag:          tag,
			Protocol:     proto,
			Listen:       "0.0.0.0",
			Port:         port,
			SettingsJSON: settings,
			Enabled:      enabled,
		}, nil)
		if err != nil {
			t.Fatalf("create inbound %s: %v", tag, err)
		}
		return inb
	}
	ibAuthSocks := mkInb(nAuthSocks.ID, "socks-auth", wire.ProtoSocks5, 1080, true)
	ibDisabledSocks := mkInb(nDisabledSocks.ID, "socks-off", wire.ProtoSocks5, 1081, false)
	ibVless := mkInb(nVlessOnly.ID, "vless-on", wire.ProtoVLESS, 443, true)
	_ = mkInb(nUnauthSocks.ID, "socks-unauth", wire.ProtoSocks5, 1082, true)

	// Create user via API
	rUser := doSocksJSON(t, srv, cookie, http.MethodPost, "/api/users", map[string]any{"name": "u-scope"})
	if rUser.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", rUser.Code, rUser.Body.String())
	}
	var usr userDetailDTO
	_ = json.Unmarshal(rUser.Body.Bytes(), &usr)

	// Collect direct sub_nodes for ibAuthSocks, ibDisabledSocks, ibVless and assign via plan
	subNodes, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		t.Fatalf("list sub_nodes: %v", err)
	}
	var planSubNodeIDs []int64
	for _, sn := range subNodes {
		if sn.InboundID == ibAuthSocks.ID || sn.InboundID == ibDisabledSocks.ID || sn.InboundID == ibVless.ID {
			planSubNodeIDs = append(planSubNodeIDs, sn.ID)
		}
	}
	rPlan := doSocksJSON(t, srv, cookie, http.MethodPost, "/api/plans", map[string]any{
		"name":         "p-scope",
		"sub_node_ids": planSubNodeIDs,
	})
	if rPlan.Code != http.StatusCreated {
		t.Fatalf("create plan: %d %s", rPlan.Code, rPlan.Body.String())
	}
	var planResp struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rPlan.Body.Bytes(), &planResp)

	rAssign := doSocksJSON(t, srv, cookie, http.MethodPost, fmt.Sprintf("/api/users/%d/plans", usr.ID), map[string]any{
		"plan_id": planResp.ID,
	})
	if rAssign.Code != http.StatusCreated {
		t.Fatalf("assign plan: %d %s", rAssign.Code, rAssign.Body.String())
	}

	getRev := func(nodeID int64) int64 {
		n, err := st.GetNode(ctx, nodeID)
		if err != nil {
			t.Fatalf("get node %d: %v", nodeID, err)
		}
		return n.Revision
	}
	revBefore := map[int64]int64{
		nAuthSocks.ID:     getRev(nAuthSocks.ID),
		nDisabledSocks.ID: getRev(nDisabledSocks.ID),
		nVlessOnly.ID:     getRev(nVlessOnly.ID),
		nUnauthSocks.ID:   getRev(nUnauthSocks.ID),
	}

	// Update socks credentials -> ONLY nAuthSocks should bump revision
	rUpd := doSocksJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/users/%d/socks-credentials", usr.ID), map[string]any{
		"username": "scope.socks.user",
		"password": "Scope#Password99",
	})
	if rUpd.Code != http.StatusOK {
		t.Fatalf("update socks creds: %d %s", rUpd.Code, rUpd.Body.String())
	}

	if got := getRev(nAuthSocks.ID); got != revBefore[nAuthSocks.ID]+1 {
		t.Fatalf("authorized enabled socks5 node revision = %d, want %d", got, revBefore[nAuthSocks.ID]+1)
	}
	if got := getRev(nDisabledSocks.ID); got != revBefore[nDisabledSocks.ID] {
		t.Fatalf("disabled socks5 node should not bump: got %d want %d", got, revBefore[nDisabledSocks.ID])
	}
	if got := getRev(nVlessOnly.ID); got != revBefore[nVlessOnly.ID] {
		t.Fatalf("vless-only node should not bump: got %d want %d", got, revBefore[nVlessOnly.ID])
	}
	if got := getRev(nUnauthSocks.ID); got != revBefore[nUnauthSocks.ID] {
		t.Fatalf("unauthorized socks5 node should not bump: got %d want %d", got, revBefore[nUnauthSocks.ID])
	}

	// GET /api/inbounds/{id}/socks-accounts returns authorized user for ibAuthSocks
	rAcc := doSocksJSON(t, srv, cookie, http.MethodGet, fmt.Sprintf("/api/inbounds/%d/socks-accounts", ibAuthSocks.ID), nil)
	if rAcc.Code != http.StatusOK {
		t.Fatalf("list socks accounts: %d %s", rAcc.Code, rAcc.Body.String())
	}
	var accResp struct {
		Accounts []store.InboundSocksAccount `json:"accounts"`
	}
	if err := json.Unmarshal(rAcc.Body.Bytes(), &accResp); err != nil {
		t.Fatalf("decode socks accounts: %v", err)
	}
	if len(accResp.Accounts) != 1 || accResp.Accounts[0].SocksUser != "scope.socks.user" || accResp.Accounts[0].SocksPass != "Scope#Password99" {
		t.Fatalf("unexpected socks accounts: %+v", accResp.Accounts)
	}

	// Non-socks5 inbound -> 400
	rBad := doSocksJSON(t, srv, cookie, http.MethodGet, fmt.Sprintf("/api/inbounds/%d/socks-accounts", ibVless.ID), nil)
	if rBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-socks5 inbound, got %d", rBad.Code)
	}
}
