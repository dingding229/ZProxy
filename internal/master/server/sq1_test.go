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
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func TestSQ1NodeQuotaAPIAndDisableInbounds(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	hash, _ := bcrypt.GenerateFromPassword([]byte("sq1-pass-123"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	defer h.Close()
	srv := server.New(&cfg, st, authSvc, h, log)

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"sq1-pass-123"}`))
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

	// 1. 创建带额度配置的节点（quota_bytes=10000, calib=12000 直接触发超额 + disable_inbounds）
	createBody := `{
		"name": "sq1-node",
		"address": "1.2.3.4",
		"quota_bytes": 10000,
		"quota_reset_day": 15,
		"quota_mode": "both",
		"quota_calib_bytes": 12000,
		"quota_action": "disable_inbounds",
		"renew_price": "$5/mo",
		"renew_at": 1798761600
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(createBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ZProxy-Request", "1")
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", rr.Code, rr.Body.String())
	}

	// 给节点加一个启用的 socks5 入站，验证超额时 configbuild 暂停下发入站
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: 1, Tag: "sq-socks", Protocol: "socks5", Listen: "::", Port: 18150,
		SettingsJSON: `{"udp":true}`, AllUsers: true, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	ca, err := configbuild.BuildForNode(ctx, st, 1)
	if err != nil {
		t.Fatalf("BuildForNode: %v", err)
	}
	if len(ca.Inbounds) != 0 {
		t.Fatalf("expected 0 inbounds when quota exceeded with disable_inbounds, got %d", len(ca.Inbounds))
	}

	// 2. GET /api/nodes 列表包含额度摘要
	listReq := httptest.NewRequest(http.MethodGet, "/api/nodes", nil)
	listReq.AddCookie(cookie)
	listRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRR, listReq)
	if listRR.Code != http.StatusOK {
		t.Fatalf("list nodes: %d %s", listRR.Code, listRR.Body.String())
	}
	var listResp struct {
		Nodes []struct {
			ID                  int64                   `json:"id"`
			QuotaExceeded       bool                    `json:"quota_exceeded"`
			QuotaExceededReason string                  `json:"quota_exceeded_reason"`
			Quota               *store.NodeQuotaSummary `json:"quota"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(listRR.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(listResp.Nodes) != 1 || !listResp.Nodes[0].QuotaExceeded || listResp.Nodes[0].QuotaExceededReason == "" || listResp.Nodes[0].Quota == nil {
		t.Fatalf("unexpected node list quota summary: %+v", listResp.Nodes)
	}

	// 3. GET /api/nodes/1/quota
	qReq := httptest.NewRequest(http.MethodGet, "/api/nodes/1/quota", nil)
	qReq.AddCookie(cookie)
	qRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(qRR, qReq)
	if qRR.Code != http.StatusOK {
		t.Fatalf("get quota: %d %s", qRR.Code, qRR.Body.String())
	}
	var qRep store.NodeQuotaReport
	if err := json.Unmarshal(qRR.Body.Bytes(), &qRep); err != nil {
		t.Fatalf("unmarshal quota report: %v", err)
	}
	if qRep.Current.UsedBytes != 12000 || !qRep.Current.Exceeded {
		t.Fatalf("unexpected quota report: %+v", qRep.Current)
	}

	// 4. POST /api/nodes/1/quota/reset 清零用量后恢复入站下发
	rstReq := httptest.NewRequest(http.MethodPost, "/api/nodes/1/quota/reset", strings.NewReader(`{}`))
	rstReq.Header.Set("Content-Type", "application/json")
	rstReq.Header.Set("X-ZProxy-Request", "1")
	rstReq.AddCookie(cookie)
	rstRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rstRR, rstReq)
	if rstRR.Code != http.StatusOK {
		t.Fatalf("reset quota: %d %s", rstRR.Code, rstRR.Body.String())
	}
	ca2, err := configbuild.BuildForNode(ctx, st, 1)
	if err != nil {
		t.Fatalf("BuildForNode after reset: %v", err)
	}
	if len(ca2.Inbounds) != 1 || ca2.Inbounds[0].Tag != "sq-socks" {
		t.Fatalf("expected inbound restored after quota reset, got %+v", ca2.Inbounds)
	}

	// 5. PUT /api/nodes/1 校验非法 quota_mode 返回 400
	badReq := httptest.NewRequest(http.MethodPut, "/api/nodes/1", strings.NewReader(`{"quota_mode":"invalid"}`))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("X-ZProxy-Request", "1")
	badReq.AddCookie(cookie)
	badRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRR, badReq)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid quota_mode, got %d %s", badRR.Code, badRR.Body.String())
	}
}
