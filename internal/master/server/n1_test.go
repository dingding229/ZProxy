package server_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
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

func TestN1EmptyAgentVersionNotUpgradeableAndSkippedInBatch(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	hash, _ := bcrypt.GenerateFromPassword([]byte("test-pass-123"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	// 准备一个发布包 v1.2.0 放在 data_dir/dl/agent/v1.2.0
	relDir := filepath.Join(dir, "dl", "agent", "v1.2.0")
	if err := os.MkdirAll(relDir, 0o755); err != nil {
		t.Fatalf("mkdir release dir: %v", err)
	}
	binData := []byte("fake-agent-binary")
	binSum := sha256.Sum256(binData)
	if err := os.WriteFile(filepath.Join(relDir, "zproxy-agent-linux-amd64"), binData, 0o644); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	manifest := map[string]any{
		"version":    "v1.2.0",
		"created_at": 1700000000,
		"files": map[string]any{
			"linux-amd64": map[string]any{
				"url":    "/dl/agent/v1.2.0/zproxy-agent-linux-amd64",
				"sha256": hex.EncodeToString(binSum[:]),
				"size":   len(binData),
			},
		},
	}
	mb, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(relDir, "manifest.json"), mb, 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	// 节点 1：从未连上过（agent_version == ""）
	nNever, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "never-connected", Address: "1.2.3.4", TokenHash: auth.HashToken("tok-1")})
	if err != nil {
		t.Fatalf("create node 1: %v", err)
	}
	// 节点 2：曾经连上过，旧版本 v1.0.0
	nOld, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "old-connected", Address: "1.2.3.5", TokenHash: auth.HashToken("tok-2")})
	if err != nil {
		t.Fatalf("create node 2: %v", err)
	}
	if err := st.UpdateNodeHello(ctx, nOld.ID, "v1.0.0", "{}", store.Now()); err != nil {
		t.Fatalf("update node 2 hello: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	defer h.Close()
	srv := server.New(&cfg, st, authSvc, h, log)

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"test-pass-123"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRR, loginReq)
	if loginRR.Code != http.StatusOK {
		t.Fatalf("login: %d %s", loginRR.Code, loginRR.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range loginRR.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			cookie = c
		}
	}

	// 1. GET /api/nodes：never-connected 的 upgrade_available 必须为 false，old-connected 为 true
	listReq := httptest.NewRequest(http.MethodGet, "/api/nodes", nil)
	listReq.AddCookie(cookie)
	listRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRR, listReq)
	if listRR.Code != http.StatusOK {
		t.Fatalf("list nodes: %d %s", listRR.Code, listRR.Body.String())
	}
	var listResp struct {
		Nodes []struct {
			ID               int64  `json:"id"`
			AgentVersion     string `json:"agent_version"`
			UpgradeAvailable bool   `json:"upgrade_available"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(listRR.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	for _, n := range listResp.Nodes {
		if n.ID == nNever.ID && n.UpgradeAvailable {
			t.Fatalf("list: never-connected node got upgrade_available=true, want false")
		}
		if n.ID == nOld.ID && !n.UpgradeAvailable {
			t.Fatalf("list: old-connected node (v1.0.0) got upgrade_available=false, want true")
		}
	}

	// 2. GET /api/nodes/{id}：never-connected 的 upgrade_available 必须为 false
	getReq := httptest.NewRequest(http.MethodGet, "/api/nodes/1", nil)
	getReq.AddCookie(cookie)
	getRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRR, getReq)
	if getRR.Code != http.StatusOK {
		t.Fatalf("get node 1: %d %s", getRR.Code, getRR.Body.String())
	}
	var getResp struct {
		UpgradeAvailable bool `json:"upgrade_available"`
	}
	if err := json.Unmarshal(getRR.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("unmarshal get: %v", err)
	}
	if getResp.UpgradeAvailable {
		t.Fatalf("get: never-connected node got upgrade_available=true, want false")
	}

	// 3. POST /api/nodes/upgrade：只传从未连上过的节点，应全部跳过且在 skipped 里说明原因
	batchBody, _ := json.Marshal(map[string]any{
		"node_ids": []int64{nNever.ID},
		"version":  "v1.2.0",
	})
	batchReq := httptest.NewRequest(http.MethodPost, "/api/nodes/upgrade", strings.NewReader(string(batchBody)))
	batchReq.Header.Set("Content-Type", "application/json")
	batchReq.Header.Set("X-ZProxy-Request", "1")
	batchReq.AddCookie(cookie)
	batchRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(batchRR, batchReq)
	if batchRR.Code != http.StatusAccepted {
		t.Fatalf("batch upgrade: %d %s", batchRR.Code, batchRR.Body.String())
	}
	var batchResp struct {
		OK      bool    `json:"ok"`
		NodeIDs []int64 `json:"node_ids"`
		Skipped []struct {
			NodeID int64  `json:"node_id"`
			Reason string `json:"reason"`
		} `json:"skipped"`
	}
	if err := json.Unmarshal(batchRR.Body.Bytes(), &batchResp); err != nil {
		t.Fatalf("unmarshal batch: %v", err)
	}
	if len(batchResp.NodeIDs) != 0 {
		t.Fatalf("batch: expected empty node_ids when all skipped, got %v", batchResp.NodeIDs)
	}
	if len(batchResp.Skipped) != 1 || batchResp.Skipped[0].NodeID != nNever.ID || batchResp.Skipped[0].Reason == "" {
		t.Fatalf("batch: unexpected skipped list: %+v", batchResp.Skipped)
	}
}
