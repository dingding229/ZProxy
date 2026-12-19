package server_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/master/updatecheck"
)

func TestUPD1SystemUpdateAndBatchUpgradeOfflineSkip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "upd1.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}

	// Fake GitHub Releases API
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"tag_name":     "master-v0.0.99",
				"body":         "### 主控\n- 测试新版本",
				"html_url":     "https://github.com/dingding229/ZProxy/releases/tag/master-v0.0.99",
				"draft":        false,
				"prerelease":   false,
				"published_at": "2026-12-10T12:00:00Z",
			},
		})
	}))
	defer ghSrv.Close()

	// Prepare a fake compatible Agent release manifest in dir/dl/agent/0.0.12
	relDir := filepath.Join(dir, "dl", "agent", "0.0.12")
	if err := os.MkdirAll(relDir, 0o755); err != nil {
		t.Fatalf("mkdir relDir: %v", err)
	}
	manifestJSON := `{"version":"0.0.12","created_at":1700000000,"protocol_version":1,"files":{"linux-amd64":{"url":"/dl/agent/0.0.12/zproxy-agent-linux-amd64","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","size":10}}}`
	if err := os.WriteFile(filepath.Join(relDir, "manifest.json"), []byte(manifestJSON), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log)
	h := hub.New(st, log)
	uc := updatecheck.New(st, log,
		updatecheck.WithCurrentVersion("0.0.14"),
		updatecheck.WithReleasesAPI(ghSrv.URL),
		updatecheck.WithManualCooldown(time.Minute),
	)
	srv := server.New(&cfg, st, authSvc, h, log, server.WithUpdateCheck(uc))

	doReq := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, r)
		if body != "" || method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete {
			req.Header.Set("Content-Type", "application/json")
		}
		req.RemoteAddr = "127.0.0.1:22222"
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	loginRec := doReq(http.MethodPost, "/api/auth/login", `{"username":"admin","password":"adminpass"}`, nil)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRec.Code)
	}
	var adminCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			adminCookie = c
		}
	}

	// 1. Trigger check -> discovers master-v0.0.99
	chk1 := doReq(http.MethodPost, "/api/system/update/check", `{}`, adminCookie)
	if chk1.Code != http.StatusOK {
		t.Fatalf("POST /api/system/update/check = %d %s", chk1.Code, chk1.Body.String())
	}
	var st1 updatecheck.Status
	_ = json.Unmarshal(chk1.Body.Bytes(), &st1)
	if !st1.HasUpdate || st1.LatestVersion != "0.0.99" || st1.Ignored {
		t.Fatalf("unexpected update status: %+v", st1)
	}

	// 2. Immediate second check -> 429 rate_limited
	chk2 := doReq(http.MethodPost, "/api/system/update/check", `{}`, adminCookie)
	if chk2.Code != http.StatusTooManyRequests {
		t.Fatalf("second check status = %d, want 429", chk2.Code)
	}

	// 3. Ignore version -> ignored=true
	ignRec := doReq(http.MethodPut, "/api/system/update/ignore", `{"version":"0.0.99"}`, adminCookie)
	if ignRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/system/update/ignore = %d %s", ignRec.Code, ignRec.Body.String())
	}
	var st2 updatecheck.Status
	_ = json.Unmarshal(ignRec.Body.Bytes(), &st2)
	if !st2.Ignored || st2.IgnoredVersion != "0.0.99" {
		t.Fatalf("expected ignored=true, got %+v", st2)
	}

	// 4. Toggle master_update_check_enabled via settings
	setRec := doReq(http.MethodPut, "/api/settings", `{"master_update_check_enabled":false}`, adminCookie)
	if setRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings = %d %s", setRec.Code, setRec.Body.String())
	}
	getUpd := doReq(http.MethodGet, "/api/system/update", "", adminCookie)
	var st3 updatecheck.Status
	_ = json.Unmarshal(getUpd.Body.Bytes(), &st3)
	if st3.Enabled {
		t.Fatalf("expected enabled=false after settings update, got %+v", st3)
	}

	// 5. POST /api/nodes/upgrade-batch skips offline node with clear reason
	n1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "offline-node", Address: "1.2.3.4", TokenHash: "tokhash1"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if err := st.UpdateNodeHello(ctx, n1.ID, "0.0.10", "{}", store.Now()); err != nil {
		t.Fatalf("UpdateNodeHello: %v", err)
	}
	batchRec := doReq(http.MethodPost, "/api/nodes/upgrade-batch", `{"node_ids":[1]}`, adminCookie)
	if batchRec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/nodes/upgrade-batch = %d %s", batchRec.Code, batchRec.Body.String())
	}
	var batchResp struct {
		NodeIDs       []int64 `json:"node_ids"`
		TargetVersion string  `json:"target_version"`
		Skipped       []struct {
			NodeID   int64  `json:"node_id"`
			NodeName string `json:"node_name"`
			Reason   string `json:"reason"`
		} `json:"skipped"`
	}
	_ = json.Unmarshal(batchRec.Body.Bytes(), &batchResp)
	if batchResp.TargetVersion != "0.0.12" || len(batchResp.NodeIDs) != 0 || len(batchResp.Skipped) != 1 || batchResp.Skipped[0].Reason != "node is offline" {
		t.Fatalf("unexpected batch upgrade response: %+v", batchResp)
	}
}
