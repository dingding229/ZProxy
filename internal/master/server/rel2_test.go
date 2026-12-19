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
	"zproxy/internal/master/releasesync"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/release"
	"zproxy/internal/wire"
)

func TestREL2DirectoryMergeCompatibilityAndRejectUpgrade(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	bundledDir := filepath.Join(dir, "bundled")
	t.Setenv("ZPROXY_AGENT_DL_DIR", bundledDir)

	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	hash, _ := bcrypt.GenerateFromPassword([]byte("rel2-pass-123"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "rel2-node", Address: "1.2.3.4", TokenHash: auth.HashToken("tok-rel2")})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	_ = st.UpdateNodeHello(ctx, node.ID, "0.0.1", "{}", store.Now())

	writeRelease := func(root, ver string, protoVer int, binContent string) {
		t.Helper()
		rdir := filepath.Join(root, ver)
		if err := os.MkdirAll(rdir, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		b := []byte(binContent)
		sum := sha256.Sum256(b)
		if err := os.WriteFile(filepath.Join(rdir, "zproxy-agent-linux-amd64"), b, 0o755); err != nil {
			t.Fatalf("write bin: %v", err)
		}
		m := release.Manifest{
			Version:         ver,
			CreatedAt:       1700000000,
			ProtocolVersion: protoVer,
			Files: map[string]release.ManifestFile{
				"linux-amd64": {
					URL:    "zproxy-agent-linux-amd64",
					SHA256: hex.EncodeToString(sum[:]),
					Size:   int64(len(b)),
				},
			},
		}
		mb, _ := json.Marshal(m)
		if err := os.WriteFile(filepath.Join(rdir, "manifest.json"), mb, 0o644); err != nil {
			t.Fatalf("write manifest: %v", err)
		}
	}

	// 1. bundled 中有 0.0.1 与 0.0.2；data_dir（downloaded）中也有 0.0.2（数据卷优先）和一个协议不兼容的 0.0.9
	writeRelease(bundledDir, "0.0.1", wire.ProtocolVersion, "bundled-001")
	writeRelease(bundledDir, "0.0.2", wire.ProtocolVersion, "bundled-002")
	writeRelease(filepath.Join(dir, "dl", "agent"), "0.0.2", wire.ProtocolVersion, "downloaded-002")
	writeRelease(filepath.Join(dir, "dl", "agent"), "0.0.9", wire.ProtocolVersion+99, "incompat-009")

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	defer h.Close()
	rsSvc := releasesync.New(st, dir, log)
	srv := server.New(&cfg, st, authSvc, h, log, server.WithReleaseSync(rsSvc))

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"rel2-pass-123"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRR, loginReq)
	var cookie *http.Cookie
	for _, c := range loginRR.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			cookie = c
		}
	}

	// GET /api/agent-releases：0.0.2 应为 downloaded，0.0.1 应为 bundled，0.0.9 为不兼容，latest 应为 0.0.2
	req := httptest.NewRequest(http.MethodGet, "/api/agent-releases", nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("list releases: %d %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Latest   string `json:"latest"`
		Releases []struct {
			Version        string `json:"version"`
			Source         string `json:"source"`
			Compatible     bool   `json:"compatible"`
			IncompatReason string `json:"incompat_reason"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Latest != "0.0.2" {
		t.Fatalf("latest = %q, want 0.0.2 (skipping incompatible 0.0.9)", resp.Latest)
	}
	byVer := map[string]struct {
		Source     string
		Compatible bool
		Reason     string
	}{}
	for _, r := range resp.Releases {
		byVer[r.Version] = struct {
			Source     string
			Compatible bool
			Reason     string
		}{r.Source, r.Compatible, r.IncompatReason}
	}
	if byVer["0.0.2"].Source != "downloaded" || !byVer["0.0.2"].Compatible {
		t.Fatalf("0.0.2 expected downloaded+compatible, got %+v", byVer["0.0.2"])
	}
	if byVer["0.0.1"].Source != "bundled" || !byVer["0.0.1"].Compatible {
		t.Fatalf("0.0.1 expected bundled+compatible, got %+v", byVer["0.0.1"])
	}
	if byVer["0.0.9"].Compatible || byVer["0.0.9"].Reason == "" {
		t.Fatalf("0.0.9 expected incompatible with reason, got %+v", byVer["0.0.9"])
	}

	// 拒绝对不兼容版本 0.0.9 发起升级
	upReq := httptest.NewRequest(http.MethodPost, "/api/nodes/1/upgrade", strings.NewReader(`{"version":"0.0.9"}`))
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("X-ZProxy-Request", "1")
	upReq.AddCookie(cookie)
	upRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(upRR, upReq)
	if upRR.Code != http.StatusBadRequest || !strings.Contains(upRR.Body.String(), "incompatible_release") {
		t.Fatalf("expected 400 incompatible_release, got %d %s", upRR.Code, upRR.Body.String())
	}

	// PUT /api/settings 不再接受 agent_release_source（返回 400 bad_request），GET 也不再返回该字段
	setReq := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"agent_release_source":"off"}`))
	setReq.Header.Set("Content-Type", "application/json")
	setReq.Header.Set("X-ZProxy-Request", "1")
	setReq.AddCookie(cookie)
	setRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(setRR, setReq)
	if setRR.Code != http.StatusBadRequest || !strings.Contains(setRR.Body.String(), "bad_request") {
		t.Fatalf("expected 400 bad_request for agent_release_source, got %d %s", setRR.Code, setRR.Body.String())
	}
	getSetReq := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	getSetReq.AddCookie(cookie)
	getSetRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getSetRR, getSetReq)
	if getSetRR.Code != http.StatusOK || strings.Contains(getSetRR.Body.String(), "agent_release_source") {
		t.Fatalf("GET /api/settings should not include agent_release_source: %d %s", getSetRR.Code, getSetRR.Body.String())
	}
}
