package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func setupInbSortTestServer(t *testing.T) (*Server, *store.Store, *http.Cookie) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "inbsort_api.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := &config.Config{SessionTTL: time.Hour}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hash, _ := bcrypt.GenerateFromPassword([]byte("inbsort-pass-123"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	authSvc := auth.NewService(st, cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })

	srv := New(cfg, st, authSvc, h, log)
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"inbsort-pass-123"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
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

func TestRandomPortAndInboundReorderAPI(t *testing.T) {
	ctx := context.Background()
	srv, st, cookie := setupInbSortTestServer(t)

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo JP", Address: "198.51.100.30", TokenHash: "tok-demo-jp"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	// 写入缓存端口防护扫描结果，验证随机端口会读取且不会触发扫描
	srv.portGuard.CacheScanResult(node.ID, wire.PortGuardScanResp{
		SSHPorts: []int{22022},
		Listeners: []wire.PortGuardListener{
			{Proto: "tcp", Port: 18888, Kind: "other", Process: "demo-svc"},
		},
	})

	// 1. GET /api/nodes/{id}/random-port 正常返回
	rec := doAdminJSON(t, srv, cookie, http.MethodGet, fmt.Sprintf("/api/nodes/%d/random-port?network=tcp%%2Budp&count=10", node.ID), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET random-port: %d %s", rec.Code, rec.Body.String())
	}
	var rp struct {
		Port    int    `json:"port"`
		EndPort int    `json:"end_port"`
		Count   int    `json:"count"`
		Network string `json:"network"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rp); err != nil {
		t.Fatalf("decode random-port: %v", err)
	}
	if rp.Port < store.RandomPortMin || rp.EndPort > store.RandomPortMax || rp.EndPort-rp.Port+1 != 10 || rp.Network != wire.ForwardNetTCPUDP {
		t.Fatalf("unexpected random-port response: %+v", rp)
	}

	// 2. 参数非法返回 400，节点不存在返回 404
	if r := doAdminJSON(t, srv, cookie, http.MethodGet, fmt.Sprintf("/api/nodes/%d/random-port?network=sctp", node.ID), nil); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid network, got %d", r.Code)
	}
	if r := doAdminJSON(t, srv, cookie, http.MethodGet, fmt.Sprintf("/api/nodes/%d/random-port?count=1001", node.ID), nil); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for count>1000, got %d", r.Code)
	}
	if r := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/nodes/99999/random-port", nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing node, got %d", r.Code)
	}

	// 3. 创建 3 个入站并测试 PUT /api/inbounds/reorder
	i1, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "demo-1", Name: "Demo 1", Protocol: wire.ProtoVLESS,
		Listen: "::", Port: 17001, SettingsJSON: `{"transport":{"type":"tcp"},"security":{"type":"none"}}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create i1: %v", err)
	}
	i2, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "demo-2", Name: "Demo 2", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 17002, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create i2: %v", err)
	}
	i3, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "demo-3", Name: "Demo 3", Protocol: wire.ProtoVLESS,
		Listen: "::", Port: 17003, SettingsJSON: `{"transport":{"type":"tcp"},"security":{"type":"none"}}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create i3: %v", err)
	}

	nodeBefore, _ := st.GetNode(ctx, node.ID)

	// 合法重排
	rReord := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/inbounds/reorder", map[string]any{
		"node_id": node.ID,
		"ids":     []int64{i3.ID, i1.ID, i2.ID},
	})
	if rReord.Code != http.StatusOK {
		t.Fatalf("PUT reorder: %d %s", rReord.Code, rReord.Body.String())
	}
	nodeAfter, _ := st.GetNode(ctx, node.ID)
	if nodeAfter.Revision != nodeBefore.Revision {
		t.Fatalf("reorder bumped revision: %d -> %d", nodeBefore.Revision, nodeAfter.Revision)
	}
	logs, _ := st.ListAuditLogs(ctx, 10, 0)
	foundAudit := false
	for _, l := range logs {
		if l.Action == "inbound.reorder" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected inbound.reorder audit log, got %+v", logs)
	}

	// 再次提交相同顺序 -> changed=false
	rSame := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/inbounds/reorder", map[string]any{
		"node_id": node.ID,
		"ids":     []int64{i3.ID, i1.ID, i2.ID},
	})
	if rSame.Code != http.StatusOK || !strings.Contains(rSame.Body.String(), `"changed":false`) {
		t.Fatalf("expected changed=false on no-op reorder, got %d %s", rSame.Code, rSame.Body.String())
	}

	// 集合不完整 -> 409 中文提示
	rConflict := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/inbounds/reorder", map[string]any{
		"node_id": node.ID,
		"ids":     []int64{i3.ID, i1.ID},
	})
	if rConflict.Code != http.StatusConflict || !strings.Contains(rConflict.Body.String(), "已变化") {
		t.Fatalf("expected 409 with Chinese conflict message, got %d %s", rConflict.Code, rConflict.Body.String())
	}

	// 重复 ID -> 400
	rBad := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/inbounds/reorder", map[string]any{
		"node_id": node.ID,
		"ids":     []int64{i1.ID, i1.ID, i2.ID},
	})
	if rBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate ids, got %d %s", rBad.Code, rBad.Body.String())
	}

	// 未传 sort 编辑 i3，保持 sort=1 不变
	rUpd := doAdminJSON(t, srv, cookie, http.MethodPut, fmt.Sprintf("/api/inbounds/%d", i3.ID), map[string]any{
		"name": "Demo 3 Renamed",
	})
	if rUpd.Code != http.StatusOK {
		t.Fatalf("PUT inbound rename: %d %s", rUpd.Code, rUpd.Body.String())
	}
	got3, _ := st.GetInbound(ctx, i3.ID)
	if got3.Sort != 1 {
		t.Fatalf("expected sort preserved as 1 after edit without sort, got %d", got3.Sort)
	}
}
