package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestH1Hysteria2InboundValidationPortConflictsAndConfigBuild(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	node, err := st.CreateNodeAtomic(context.Background(), store.CreateNodeAtomicParams{Name: "hy2-node", Address: "1.2.3.4", TokenHash: "hy2-token-hash"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	userReq := httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":"hy2-user"}`))
	userReq.Header.Set("Content-Type", "application/json")
	userReq.AddCookie(cookie)
	userRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(userRR, userReq)
	if userRR.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", userRR.Code, userRR.Body.String())
	}
	var user struct {
		ID   int64  `json:"id"`
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal(userRR.Body.Bytes(), &user); err != nil {
		t.Fatalf("unmarshal user: %v", err)
	}

	// 复用自签证书生成接口拿到测试证书
	ssReq := httptest.NewRequest(http.MethodPost, "/api/inbounds/anytls-selfsigned", strings.NewReader(`{"server_name":"hy2.example.com"}`))
	ssReq.Header.Set("Content-Type", "application/json")
	ssReq.AddCookie(cookie)
	ssRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(ssRR, ssReq)
	if ssRR.Code != http.StatusOK {
		t.Fatalf("selfsigned: %d %s", ssRR.Code, ssRR.Body.String())
	}
	var ssResp struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := json.Unmarshal(ssRR.Body.Bytes(), &ssResp); err != nil {
		t.Fatalf("unmarshal selfsigned: %v", err)
	}

	postInbound := func(payload map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", node.ID), strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. 非法参数校验
	expCert, expKey := genExpiredCertPEM(t)
	badCases := []struct {
		name    string
		port    int
		setting map[string]any
	}{
		{"expired_cert", 18443, map[string]any{"cert_pem": expCert, "key_pem": expKey, "udp": true}},
		{"short_obfs", 18443, map[string]any{"cert_pem": ssResp.CertPEM, "key_pem": ssResp.KeyPEM, "obfs_password": "abc", "udp": true}},
		{"neg_up", 18443, map[string]any{"cert_pem": ssResp.CertPEM, "key_pem": ssResp.KeyPEM, "up_mbps": -1, "udp": true}},
		{"hop_below_1024", 18443, map[string]any{"cert_pem": ssResp.CertPEM, "key_pem": ssResp.KeyPEM, "port_hop_start": 800, "port_hop_end": 2000, "udp": true}},
		{"hop_start_gt_end", 18443, map[string]any{"cert_pem": ssResp.CertPEM, "key_pem": ssResp.KeyPEM, "port_hop_start": 21000, "port_hop_end": 20000, "udp": true}},
		{"hop_contains_port", 20050, map[string]any{"cert_pem": ssResp.CertPEM, "key_pem": ssResp.KeyPEM, "port_hop_start": 20000, "port_hop_end": 20099, "udp": true}},
		{"hop_only_start", 18443, map[string]any{"cert_pem": ssResp.CertPEM, "key_pem": ssResp.KeyPEM, "port_hop_start": 20000, "udp": true}},
	}
	for _, bc := range badCases {
		rr := postInbound(map[string]any{
			"tag":      "hy2-bad",
			"protocol": wire.ProtoHysteria2,
			"port":     bc.port,
			"settings": bc.setting,
		})
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("case %s: expected 400, got %d %s", bc.name, rr.Code, rr.Body.String())
		}
	}

	// 2. 创建合法 Hysteria2 入站（port=18443, hop=20000-20099）
	createRR := postInbound(map[string]any{
		"tag":      "hy2-main",
		"protocol": wire.ProtoHysteria2,
		"port":     18443,
		"settings": map[string]any{
			"cert_pem":                ssResp.CertPEM,
			"key_pem":                 ssResp.KeyPEM,
			"obfs_password":           "salamander-psk",
			"up_mbps":                 100,
			"down_mbps":               200,
			"ignore_client_bandwidth": true,
			"udp":                     true,
			"port_hop_start":          20000,
			"port_hop_end":            20099,
		},
	})
	if createRR.Code != http.StatusCreated {
		t.Fatalf("create hy2: %d %s", createRR.Code, createRR.Body.String())
	}
	if strings.Contains(createRR.Body.String(), "PRIVATE KEY") {
		t.Fatalf("create response leaked private key")
	}
	var created struct {
		ID       int64 `json:"id"`
		CertInfo *struct {
			SubjectCN string `json:"subject_cn"`
		} `json:"cert_info"`
	}
	if err := json.Unmarshal(createRR.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if created.CertInfo == nil || created.CertInfo.SubjectCN != "hy2.example.com" {
		t.Fatalf("unexpected cert_info: %+v", created.CertInfo)
	}

	// 3. 编辑时不提交 key_pem 应保留原私钥
	updBody, _ := json.Marshal(map[string]any{
		"settings": map[string]any{
			"cert_pem":       ssResp.CertPEM,
			"obfs_password":  "new-salamander",
			"udp":            true,
			"port_hop_start": 20000,
			"port_hop_end":   20099,
		},
	})
	updReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/inbounds/%d", created.ID), strings.NewReader(string(updBody)))
	updReq.Header.Set("Content-Type", "application/json")
	updReq.AddCookie(cookie)
	updRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(updRR, updReq)
	if updRR.Code != http.StatusOK {
		t.Fatalf("update hy2 without key_pem: %d %s", updRR.Code, updRR.Body.String())
	}
	if strings.Contains(updRR.Body.String(), "PRIVATE KEY") {
		t.Fatalf("update response leaked private key")
	}

	// 4. 端口共存与冲突校验：
	// 4a. 同端口 18443 创建 AnyTLS（仅 TCP）应允许共存
	rrAnyTLS := postInbound(map[string]any{
		"tag":      "anytls-same-port",
		"protocol": wire.ProtoAnyTLS,
		"port":     18443,
		"settings": map[string]any{"cert_pem": ssResp.CertPEM, "key_pem": ssResp.KeyPEM},
	})
	if rrAnyTLS.Code != http.StatusCreated {
		t.Fatalf("expected TCP-only AnyTLS to coexist with Hysteria2 on port 18443, got %d %s", rrAnyTLS.Code, rrAnyTLS.Body.String())
	}

	// 4b. 在跳跃范围内（20050）创建 AnyTLS（仅 TCP）应允许共存
	rrAnyTLSHop := postInbound(map[string]any{
		"tag":      "anytls-in-hop",
		"protocol": wire.ProtoAnyTLS,
		"port":     20050,
		"settings": map[string]any{"cert_pem": ssResp.CertPEM, "key_pem": ssResp.KeyPEM},
	})
	if rrAnyTLSHop.Code != http.StatusCreated {
		t.Fatalf("expected TCP-only AnyTLS to coexist with Hysteria2 hop range on 20050, got %d %s", rrAnyTLSHop.Code, rrAnyTLSHop.Body.String())
	}

	// 4c. 同端口 18443 创建开了 UDP 的 Socks5 应报 409 port_conflict
	rrSocksConflict := postInbound(map[string]any{
		"tag":      "socks-udp-conflict",
		"protocol": wire.ProtoSocks5,
		"port":     18443,
		"settings": map[string]any{"udp": true},
	})
	if rrSocksConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 for UDP socks5 on hy2 port 18443, got %d %s", rrSocksConflict.Code, rrSocksConflict.Body.String())
	}

	// 4d. 跳跃范围内 20050 创建开了 UDP 的 Socks5 应报 409 port_conflict
	rrHopUDPConflict := postInbound(map[string]any{
		"tag":      "socks-hop-conflict",
		"protocol": wire.ProtoSocks5,
		"port":     20050,
		"settings": map[string]any{"udp": true},
	})
	if rrHopUDPConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 for UDP socks5 inside hy2 hop range, got %d %s", rrHopUDPConflict.Code, rrHopUDPConflict.Body.String())
	}

	// 4e. 另一条 Hysteria2 跳跃范围重叠（20050-20150）应报 409 port_conflict
	rrHy2Overlap := postInbound(map[string]any{
		"tag":      "hy2-overlap",
		"protocol": wire.ProtoHysteria2,
		"port":     18444,
		"settings": map[string]any{
			"cert_pem":       ssResp.CertPEM,
			"key_pem":        ssResp.KeyPEM,
			"udp":            true,
			"port_hop_start": 20050,
			"port_hop_end":   20150,
		},
	})
	if rrHy2Overlap.Code != http.StatusConflict {
		t.Fatalf("expected 409 for overlapping hy2 hop range, got %d %s", rrHy2Overlap.Code, rrHy2Overlap.Body.String())
	}

	// 5. configbuild 校验：Hysteria2 的 UserCred.Password == users.uuid
	mustBindAllSubNodesPlan(t, st, "p-h1", user.ID)
	cfg, err := configbuild.BuildForNode(context.Background(), st, node.ID)
	if err != nil {
		t.Fatalf("BuildForNode: %v", err)
	}
	var found bool
	for _, inb := range cfg.Inbounds {
		if inb.Tag == "hy2-main" {
			found = true
			if len(inb.Users) != 1 || inb.Users[0].Password != user.UUID {
				t.Fatalf("expected hy2 user password=%q, got %+v", user.UUID, inb.Users)
			}
		}
	}
	if !found {
		t.Fatalf("hy2-main not found in built ConfigApply")
	}
}
