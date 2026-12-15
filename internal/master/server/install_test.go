package server_test

import (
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

func TestNodeInstallCommandFieldsAndMasterURLConfigured(t *testing.T) {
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

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	cfg.PublicURL = "" // 初始未配置

	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	defer h.Close()
	srv := server.New(&cfg, st, authSvc, h, log)

	// 登录获取 session cookie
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
	if cookie == nil {
		t.Fatalf("missing session cookie")
	}

	type installFields struct {
		Token                         string `json:"token"`
		InstallCommand                string `json:"install_command"`
		InstallCommandInsecure        string `json:"install_command_insecure"`
		UninstallCommand              string `json:"uninstall_command"`
		InstallCommandOpenWrt         string `json:"install_command_openwrt"`
		InstallCommandOpenWrtInsecure string `json:"install_command_openwrt_insecure"`
		UninstallCommandOpenWrt       string `json:"uninstall_command_openwrt"`
		MasterURLConfigured           *bool  `json:"master_url_configured"`
	}

	checkFields := func(t *testing.T, label string, f installFields, wantConfigured bool, wantHost, wantToken string) {
		t.Helper()
		if f.MasterURLConfigured == nil {
			t.Fatalf("%s: master_url_configured missing from JSON", label)
		}
		if *f.MasterURLConfigured != wantConfigured {
			t.Fatalf("%s: master_url_configured = %v, want %v", label, *f.MasterURLConfigured, wantConfigured)
		}
		wantURL := "'" + wantHost + "/dl/install-agent.sh'"
		wantTok := "--token '" + wantToken + "'"
		if !strings.Contains(f.InstallCommand, wantURL) || !strings.Contains(f.InstallCommand, wantTok) {
			t.Fatalf("%s: unexpected install_command: %q", label, f.InstallCommand)
		}
		if !strings.Contains(f.InstallCommandInsecure, "--insecure") || !strings.Contains(f.InstallCommandInsecure, wantTok) {
			t.Fatalf("%s: unexpected install_command_insecure: %q", label, f.InstallCommandInsecure)
		}
		if !strings.Contains(f.UninstallCommand, wantURL+" | sh -s -- uninstall --purge") {
			t.Fatalf("%s: unexpected uninstall_command: %q", label, f.UninstallCommand)
		}
		wantOwrt := "wget -O - " + wantURL + " | sh -s -- " + wantTok
		if f.InstallCommandOpenWrt != wantOwrt {
			t.Fatalf("%s: install_command_openwrt = %q, want %q", label, f.InstallCommandOpenWrt, wantOwrt)
		}
		wantOwrtIns := "wget -O - --no-check-certificate " + wantURL + " | sh -s -- " + wantTok + " --insecure"
		if f.InstallCommandOpenWrtInsecure != wantOwrtIns {
			t.Fatalf("%s: install_command_openwrt_insecure = %q, want %q", label, f.InstallCommandOpenWrtInsecure, wantOwrtIns)
		}
		wantOwrtUn := "wget -O - " + wantURL + " | sh -s -- uninstall --purge"
		if f.UninstallCommandOpenWrt != wantOwrtUn {
			t.Fatalf("%s: uninstall_command_openwrt = %q, want %q", label, f.UninstallCommandOpenWrt, wantOwrtUn)
		}
	}

	// 1. 未配置 public_url / panel_url 时：三处接口均返回 master_url_configured: false
	createReq := httptest.NewRequest(http.MethodPost, "http://fallback.local/api/nodes", strings.NewReader(`{"name":"n1","address":"1.2.3.4"}`))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("X-ZProxy-Request", "1")
	createReq.AddCookie(cookie)
	createRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRR, createReq)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", createRR.Code, createRR.Body.String())
	}
	var created installFields
	if err := json.Unmarshal(createRR.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal create: %v", err)
	}
	checkFields(t, "POST /api/nodes (unconfigured)", created, false, "http://fallback.local", created.Token)

	getReq := httptest.NewRequest(http.MethodGet, "http://fallback.local/api/nodes/1", nil)
	getReq.AddCookie(cookie)
	getRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRR, getReq)
	if getRR.Code != http.StatusOK {
		t.Fatalf("get node: %d %s", getRR.Code, getRR.Body.String())
	}
	var got installFields
	if err := json.Unmarshal(getRR.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal get: %v", err)
	}
	checkFields(t, "GET /api/nodes/1 (unconfigured)", got, false, "http://fallback.local", created.Token)

	rotReq := httptest.NewRequest(http.MethodPost, "http://fallback.local/api/nodes/1/token", strings.NewReader(`{}`))
	rotReq.Header.Set("Content-Type", "application/json")
	rotReq.Header.Set("X-ZProxy-Request", "1")
	rotReq.AddCookie(cookie)
	rotRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rotRR, rotReq)
	if rotRR.Code != http.StatusOK {
		t.Fatalf("rotate token: %d %s", rotRR.Code, rotRR.Body.String())
	}
	var rotated installFields
	if err := json.Unmarshal(rotRR.Body.Bytes(), &rotated); err != nil {
		t.Fatalf("unmarshal rotate: %v", err)
	}
	checkFields(t, "POST /api/nodes/1/token (unconfigured)", rotated, false, "http://fallback.local", rotated.Token)

	// 2. 通过系统设置配置 panel_url 后：三处接口均返回 master_url_configured: true 且使用 panel_url
	if err := st.SetSetting(ctx, "panel_url", "https://panel.example.com"); err != nil {
		t.Fatalf("set panel_url: %v", err)
	}

	createReq2 := httptest.NewRequest(http.MethodPost, "http://fallback.local/api/nodes", strings.NewReader(`{"name":"n2","address":"1.2.3.5"}`))
	createReq2.Header.Set("Content-Type", "application/json")
	createReq2.Header.Set("X-ZProxy-Request", "1")
	createReq2.AddCookie(cookie)
	createRR2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRR2, createReq2)
	if createRR2.Code != http.StatusCreated {
		t.Fatalf("create node 2: %d %s", createRR2.Code, createRR2.Body.String())
	}
	var created2 installFields
	if err := json.Unmarshal(createRR2.Body.Bytes(), &created2); err != nil {
		t.Fatalf("unmarshal create 2: %v", err)
	}
	checkFields(t, "POST /api/nodes (configured)", created2, true, "https://panel.example.com", created2.Token)

	getReq2 := httptest.NewRequest(http.MethodGet, "http://fallback.local/api/nodes/2", nil)
	getReq2.AddCookie(cookie)
	getRR2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRR2, getReq2)
	if getRR2.Code != http.StatusOK {
		t.Fatalf("get node 2: %d %s", getRR2.Code, getRR2.Body.String())
	}
	var got2 installFields
	if err := json.Unmarshal(getRR2.Body.Bytes(), &got2); err != nil {
		t.Fatalf("unmarshal get 2: %v", err)
	}
	checkFields(t, "GET /api/nodes/2 (configured)", got2, true, "https://panel.example.com", created2.Token)

	rotReq2 := httptest.NewRequest(http.MethodPost, "http://fallback.local/api/nodes/2/token", strings.NewReader(`{}`))
	rotReq2.Header.Set("Content-Type", "application/json")
	rotReq2.Header.Set("X-ZProxy-Request", "1")
	rotReq2.AddCookie(cookie)
	rotRR2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rotRR2, rotReq2)
	if rotRR2.Code != http.StatusOK {
		t.Fatalf("rotate token 2: %d %s", rotRR2.Code, rotRR2.Body.String())
	}
	var rotated2 installFields
	if err := json.Unmarshal(rotRR2.Body.Bytes(), &rotated2); err != nil {
		t.Fatalf("unmarshal rotate 2: %v", err)
	}
	checkFields(t, "POST /api/nodes/2/token (configured)", rotated2, true, "https://panel.example.com", rotated2.Token)
}
