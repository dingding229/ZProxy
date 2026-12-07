package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zproxy/internal/buildinfo"
	"zproxy/internal/wire"
)

func TestHandleMeta(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)

	// 未登录访问 /api/meta 返回 401
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/meta", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/meta: status = %d, want 401", rec.Code)
	}

	// 登录获取会话 Cookie
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("login returned no cookies")
	}

	getMeta := func() struct {
		Version             string `json:"version"`
		Commit              string `json:"commit"`
		ProtocolVersion     int    `json:"protocol_version"`
		BundledAgentVersion string `json:"bundled_agent_version"`
		BuildTime           string `json:"build_time"`
	} {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/meta", nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		r := httptest.NewRecorder()
		srv.Handler().ServeHTTP(r, req)
		if r.Code != http.StatusOK {
			t.Fatalf("GET /api/meta: status = %d, body = %s", r.Code, r.Body.String())
		}
		var out struct {
			Version             string `json:"version"`
			Commit              string `json:"commit"`
			ProtocolVersion     int    `json:"protocol_version"`
			BundledAgentVersion string `json:"bundled_agent_version"`
			BuildTime           string `json:"build_time"`
		}
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatalf("decode meta: %v", err)
		}
		return out
	}

	// 准备临时内置 Agent 目录
	bundledDir := t.TempDir()
	t.Setenv("ZPROXY_AGENT_DL_DIR", bundledDir)

	// 无内置版本时 bundled_agent_version 为空
	got := getMeta()
	if got.Version != buildinfo.Version {
		t.Errorf("version = %q, want %q", got.Version, buildinfo.Version)
	}
	if got.ProtocolVersion != wire.ProtocolVersion {
		t.Errorf("protocol_version = %d, want %d", got.ProtocolVersion, wire.ProtocolVersion)
	}
	if got.BundledAgentVersion != "" {
		t.Errorf("bundled_agent_version = %q, want empty", got.BundledAgentVersion)
	}

	// 写入两个内置版本，返回较新的兼容版本
	for _, ver := range []string{"v0.0.1", "v0.0.2"} {
		dir := filepath.Join(bundledDir, ver)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		manifest := map[string]any{
			"version":          ver,
			"protocol_version": wire.ProtocolVersion,
			"created_at":       1700000000,
			"files": map[string]any{
				"linux-amd64": map[string]any{
					"url":    "zproxy-agent-linux-amd64",
					"sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
					"size":   100,
				},
			},
		}
		raw, _ := json.Marshal(manifest)
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got = getMeta()
	if got.BundledAgentVersion != "v0.0.2" {
		t.Errorf("bundled_agent_version = %q, want v0.0.2", got.BundledAgentVersion)
	}

	// 验证 build_time 注入后正确透传
	origBT := buildinfo.BuildTime
	buildinfo.BuildTime = "2026-12-08T00:00:00Z"
	t.Cleanup(func() { buildinfo.BuildTime = origBT })
	got = getMeta()
	if got.BuildTime != "2026-12-08T00:00:00Z" {
		t.Errorf("build_time = %q, want 2026-12-08T00:00:00Z", got.BuildTime)
	}

	// 验证 settings 中 events_retention_days 默认值与更新校验
	getSettings := func() int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		r := httptest.NewRecorder()
		srv.Handler().ServeHTTP(r, req)
		if r.Code != http.StatusOK {
			t.Fatalf("GET /api/settings: %d %s", r.Code, r.Body.String())
		}
		var out struct {
			EventsRetentionDays int `json:"events_retention_days"`
		}
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatalf("decode settings: %v", err)
		}
		return out.EventsRetentionDays
	}
	if d := getSettings(); d != 90 {
		t.Errorf("default events_retention_days = %d, want 90", d)
	}

	putSettings := func(body string) int {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		r := httptest.NewRecorder()
		srv.Handler().ServeHTTP(r, req)
		return r.Code
	}
	if code := putSettings(`{"events_retention_days": 3}`); code != http.StatusBadRequest {
		t.Errorf("PUT events_retention_days=3: status = %d, want 400", code)
	}
	if code := putSettings(`{"events_retention_days": 30}`); code != http.StatusOK {
		t.Errorf("PUT events_retention_days=30: status = %d, want 200", code)
	}
	if d := getSettings(); d != 30 {
		t.Errorf("updated events_retention_days = %d, want 30", d)
	}
}
