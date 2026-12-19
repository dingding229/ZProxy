package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

func newIPLCTestServer(t *testing.T) (*Server, *store.Store, *http.Cookie) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "iplc-srv.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	hash, err := auth.HashPassword("pass123456")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := st.CreateAdmin(ctx, "admin", hash); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{Listen: "127.0.0.1:0", DataDir: t.TempDir(), SessionTTL: time.Hour}
	authSvc := auth.NewService(st, &cfg, log)
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })
	srv := New(&cfg, st, authSvc, h, log, WithIPBlockDebounce(5*time.Millisecond))
	t.Cleanup(func() {
		if srv.ipBlock != nil {
			srv.ipBlock.Stop()
		}
	})

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"username":"admin","password":"pass123456"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-ZProxy-Request", "1")
	loginRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRR, loginReq)
	if loginRR.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", loginRR.Code, loginRR.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range loginRR.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			cookie = c
			break
		}
	}
	if cookie == nil {
		t.Fatalf("missing session cookie")
	}
	return srv, st, cookie
}

func TestIPLCEgressIPsAllowListProtectionAndSubLeak(t *testing.T) {
	srv, st, cookie := newIPLCTestServer(t)
	ctx := context.Background()

	// 1. 创建节点并传入多格式 egress_ips，验证自动规范化存储
	body := `{"name":"IPLC-SZ","address":"203.0.113.50","egress_ips":"198.51.100.77\n2001:db8::77, 198.51.100.77"}`
	req := httptest.NewRequest(http.MethodPost, "/api/nodes", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ZProxy-Request", "1")
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create node status=%d body=%s", rr.Code, rr.Body.String())
	}
	var createResp struct {
		Node nodeDTO `json:"node"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode create node: %v", err)
	}
	if createResp.Node.EgressIPs != "198.51.100.77,2001:db8::77" {
		t.Fatalf("egress_ips = %q, want %q", createResp.Node.EgressIPs, "198.51.100.77,2001:db8::77")
	}

	// 2. 非法 egress_ips 返回 400 invalid_egress_ips
	badReq := httptest.NewRequest(http.MethodPut, "/api/nodes/"+strconv.FormatInt(createResp.Node.ID, 10), bytes.NewBufferString(`{"egress_ips":"127.0.0.1"}`))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("X-ZProxy-Request", "1")
	badReq.AddCookie(cookie)
	badRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRR, badReq)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for loopback egress_ips, got %d %s", badRR.Code, badRR.Body.String())
	}

	// 3. 验证 egress_ips 进入 IP 封禁自动白名单（buildAllowList）与保护列表（buildProtectedPrefixes）
	allNodes, err := st.ListNodes(ctx)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	settings := st.LoadIPBlockSettings(ctx)
	allow := buildAllowList(settings, allNodes)
	if !slices.Contains(allow, "198.51.100.77/32") || !slices.Contains(allow, "2001:db8::77/128") {
		t.Fatalf("expected egress IPs in allow list, got %v", allow)
	}

	protected := srv.ipBlock.BuildProtectedPrefixes(ctx, settings, store.IPControlNodes(allNodes))
	foundV4, foundV6 := false, false
	for _, p := range protected {
		if p.Prefix().String() == "198.51.100.77/32" {
			foundV4 = true
		}
		if p.Prefix().String() == "2001:db8::77/128" {
			foundV6 = true
		}
	}
	if !foundV4 || !foundV6 {
		t.Fatalf("expected egress IPs in protected prefixes, v4=%v v6=%v", foundV4, foundV6)
	}

	// 4. 手动封禁该出口 IP 应被保护列表拦截
	blkReq := httptest.NewRequest(http.MethodPost, "/api/ip-blocks", bytes.NewBufferString(`{"prefixes":["198.51.100.77"],"remark":"test"}`))
	blkReq.Header.Set("Content-Type", "application/json")
	blkReq.Header.Set("X-ZProxy-Request", "1")
	blkReq.AddCookie(cookie)
	blkRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(blkRR, blkReq)
	if blkRR.Code != http.StatusConflict || !bytes.Contains(blkRR.Body.Bytes(), []byte("protected_ip")) {
		t.Fatalf("expected 409 protected_ip when blocking node egress IP, got %d %s", blkRR.Code, blkRR.Body.String())
	}

	// 5. sub_leak buildNodeIPSet 应包含 egress_ips
	det := newSubLeakDetector()
	nodeIPs, err := det.buildNodeIPSet(ctx, st, nil)
	if err != nil {
		t.Fatalf("buildNodeIPSet: %v", err)
	}
	if _, ok := nodeIPs["198.51.100.77"]; !ok {
		t.Fatalf("expected 198.51.100.77 in sub_leak nodeIPs, got %v", nodeIPs)
	}
	if _, ok := nodeIPs["2001:db8::77"]; !ok {
		t.Fatalf("expected 2001:db8::77 in sub_leak nodeIPs, got %v", nodeIPs)
	}
}

func TestIPLCPublicPortAPIAndAgentConfigUsesListenPort(t *testing.T) {
	srv, st, cookie := newIPLCTestServer(t)
	ctx := context.Background()

	n, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "IPLC-Node", Address: "203.0.113.60", TokenHash: "tok-iplc-60"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	// 创建带 public_port 的入站
	inbBody := `{"tag":"s5-iplc","protocol":"socks5","listen":"::","port":10080,"public_port":20080,"settings":{"udp":false},"enabled":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/"+strconv.FormatInt(n.ID, 10)+"/inbounds", bytes.NewBufferString(inbBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ZProxy-Request", "1")
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create inbound status=%d body=%s", rr.Code, rr.Body.String())
	}
	var inbDTO inboundDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &inbDTO); err != nil {
		t.Fatalf("decode inbound: %v", err)
	}
	if inbDTO.Port != 10080 || inbDTO.PublicPort != 20080 {
		t.Fatalf("inbound dto port=%d public_port=%d", inbDTO.Port, inbDTO.PublicPort)
	}

	// Agent 下发的 config.apply 仍使用真实监听端口 10080（不是 20080）
	cfg, err := configbuild.BuildForNode(ctx, st, n.ID)
	if err != nil {
		t.Fatalf("BuildForNode: %v", err)
	}
	if len(cfg.Inbounds) != 1 || cfg.Inbounds[0].Port != 10080 {
		t.Fatalf("expected agent config listen port 10080, got %+v", cfg.Inbounds)
	}

	// 非法 public_port 返回 400
	badReq := httptest.NewRequest(http.MethodPut, "/api/inbounds/"+strconv.FormatInt(inbDTO.ID, 10), bytes.NewBufferString(`{"public_port":70000}`))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("X-ZProxy-Request", "1")
	badReq.AddCookie(cookie)
	badRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRR, badReq)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid public_port, got %d %s", badRR.Code, badRR.Body.String())
	}

	// 中转节点创建带 public_port 的转发，验证 Agent 下发仍监听真实端口
	relayNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "IPLC-Relay", Address: "203.0.113.61", TokenHash: "tok-iplc-61"})
	if err != nil {
		t.Fatalf("CreateNode relay: %v", err)
	}
	fwdBody := `{"node_id":` + strconv.FormatInt(relayNode.ID, 10) + `,"relay_inbound_id":` + strconv.FormatInt(inbDTO.ID, 10) + `,"name":"r1","port":18080,"public_port":28080,"network":"tcp"}`
	fReq := httptest.NewRequest(http.MethodPost, "/api/forwards", bytes.NewBufferString(fwdBody))
	fReq.Header.Set("Content-Type", "application/json")
	fReq.Header.Set("X-ZProxy-Request", "1")
	fReq.AddCookie(cookie)
	fRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(fRR, fReq)
	if fRR.Code != http.StatusCreated {
		t.Fatalf("create forward status=%d body=%s", fRR.Code, fRR.Body.String())
	}
	var fDTO forwardDTO
	if err := json.Unmarshal(fRR.Body.Bytes(), &fDTO); err != nil {
		t.Fatalf("decode forward: %v", err)
	}
	if fDTO.Port != 18080 || fDTO.PublicPort != 28080 {
		t.Fatalf("forward dto port=%d public_port=%d", fDTO.Port, fDTO.PublicPort)
	}
	if len(fDTO.Targets) != 1 || fDTO.Targets[0].Addr != "203.0.113.60:20080" {
		t.Fatalf("expected relay target 203.0.113.60:20080, got %+v", fDTO.Targets)
	}
	relayCfg, err := configbuild.BuildForNode(ctx, st, relayNode.ID)
	if err != nil {
		t.Fatalf("BuildForNode relay: %v", err)
	}
	if len(relayCfg.Forwards) != 1 || relayCfg.Forwards[0].Port != 18080 {
		t.Fatalf("expected relay agent config listen port 18080, got %+v", relayCfg.Forwards)
	}
}
