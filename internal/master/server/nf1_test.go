package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestNF1InboundNameBackfillSubAndRelayNetwork(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	ctx := context.Background()
	cookie := loginForTest(t, srv, "admin", "adminpass")

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo JP", Address: "203.0.113.10", TokenHash: "hash-nf1-l"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	relayNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "HK Relay", Address: "198.51.100.20", TokenHash: "hash-nf1-r"})
	if err != nil {
		t.Fatalf("CreateNode relay: %v", err)
	}

	// 1. 创建 Snell 入站不传 name -> 自动生成 "Demo JP | Snell"（无 ipgeo 时省略国旗、无前导空格）
	rr := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", landing.ID), map[string]any{
		"protocol": wire.ProtoSnell,
		"port":     0,
		"settings": map[string]any{
			"version":          6,
			"mode":             "default",
			"port_range_start": 30000,
			"port_range_end":   30005,
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create snell #1: %d %s", rr.Code, rr.Body.String())
	}
	var inb1 struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
		Tag  string `json:"tag"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &inb1)
	if inb1.Name != "Demo JP | Snell" {
		t.Fatalf("expected auto name 'Demo JP | Snell', got %q", inb1.Name)
	}

	// 2. 同节点再建 Snell 不传 name -> 自动追加 " 2"
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", landing.ID), map[string]any{
		"protocol": wire.ProtoSnell,
		"port":     0,
		"settings": map[string]any{
			"version":          6,
			"mode":             "default",
			"port_range_start": 30010,
			"port_range_end":   30015,
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create snell #2: %d %s", rr.Code, rr.Body.String())
	}
	var inb2 struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &inb2)
	if inb2.Name != "Demo JP | Snell 2" {
		t.Fatalf("expected auto name 'Demo JP | Snell 2', got %q", inb2.Name)
	}

	// 3. 名称超长（>64 runes）应返回 400；手动重名允许成功
	tooLong := strings.Repeat("日", 65)
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/inbounds/%d", inb2.ID), map[string]any{"name": tooLong})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >64 runes name, got %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/inbounds/%d", inb2.ID), map[string]any{"name": "🇯🇵 自定义 | Snell"})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "🇯🇵 自定义 | Snell") {
		t.Fatalf("manual rename failed: %d %s", rr.Code, rr.Body.String())
	}

	// 4. 存量空名称补全（ipgeo 不可用时不写入，避免永久丢失国旗）
	legacyInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: landing.ID, Tag: "legacy-socks", Name: "", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound legacy: %v", err)
	}
	srv.BackfillAllInboundNames(ctx)
	gotLegacy, _ := st.GetInbound(ctx, legacyInb.ID)
	if gotLegacy.Name != "" {
		t.Fatalf("backfill without ipgeo should leave name empty, got %q", gotLegacy.Name)
	}
	gotInb2, _ := st.GetInbound(ctx, inb2.ID)
	if gotInb2.Name != "🇯🇵 自定义 | Snell" {
		t.Fatalf("backfill overwrote manual name: %q", gotInb2.Name)
	}

	// 5. 中转 network：默认 tcp；允许 tcp_udp；拒绝 udp（非 Hysteria2）；Hysteria2 强制 udp
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/inbounds/%d/relays", legacyInb.ID), map[string]any{
		"items": []map[string]any{{"node_id": relayNode.ID, "network": "udp"}},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-hy2 relay udp, got %d %s", rr.Code, rr.Body.String())
	}

	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/inbounds/%d/relays", legacyInb.ID), map[string]any{
		"items": []map[string]any{{"node_id": relayNode.ID}},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create default tcp relay: %d %s", rr.Code, rr.Body.String())
	}
	var relayResp struct {
		Relays []struct {
			ID      int64  `json:"id"`
			Network string `json:"network"`
		} `json:"relays"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &relayResp)
	if len(relayResp.Relays) != 1 || relayResp.Relays[0].Network != "tcp" {
		t.Fatalf("expected default network=tcp, got %+v", relayResp)
	}
	relayID := relayResp.Relays[0].ID

	// PUT 修改中转 network 为 tcp_udp -> 规范化为 tcp+udp，且落地入站变动后仍保留 tcp+udp
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/forwards/%d", relayID), map[string]any{
		"network": "tcp_udp",
	})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"network":"tcp+udp"`) {
		t.Fatalf("update relay network to tcp_udp: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/inbounds/%d", legacyInb.ID), map[string]any{
		"port": 1081,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("update landing inbound port: %d %s", rr.Code, rr.Body.String())
	}
	fwdAfter, _ := st.GetForward(ctx, relayID)
	if fwdAfter.Network != wire.ForwardNetTCPUDP {
		t.Fatalf("relay network was overwritten on landing rebuild: got %q, want tcp+udp", fwdAfter.Network)
	}

	// Hysteria2 落地强制 udp，传 tcp 返回 400
	ssCert := doJSON(http.MethodPost, "/api/inbounds/anytls-selfsigned", map[string]any{"server_name": "hy2.test.local"})
	var certPair struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	_ = json.Unmarshal(ssCert.Body.Bytes(), &certPair)
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", landing.ID), map[string]any{
		"protocol": wire.ProtoHysteria2,
		"port":     18443,
		"settings": map[string]any{
			"cert_pem": certPair.CertPEM,
			"key_pem":  certPair.KeyPEM,
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create hy2 inbound: %d %s", rr.Code, rr.Body.String())
	}
	var hy2Inb struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &hy2Inb)
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/inbounds/%d/relays", hy2Inb.ID), map[string]any{
		"items": []map[string]any{{"node_id": relayNode.ID, "network": "tcp"}},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for hy2 relay network=tcp, got %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/inbounds/%d/relays", hy2Inb.ID), map[string]any{
		"items": []map[string]any{{"node_id": relayNode.ID}},
	})
	if rr.Code != http.StatusCreated || !strings.Contains(rr.Body.String(), `"network":"udp"`) {
		t.Fatalf("expected hy2 default relay network=udp, got %d %s", rr.Code, rr.Body.String())
	}

	// 6. 订阅输出默认使用 {name} 和 {relay} → {name}
	uRR := doJSON(http.MethodPost, "/api/users", map[string]any{"name": "nf1-user"})
	if uRR.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", uRR.Code, uRR.Body.String())
	}
	var userResp struct {
		ID       int64  `json:"id"`
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(uRR.Body.Bytes(), &userResp)
	mustBindAllSubNodesPlan(t, st, "p-nf1", userResp.ID)

	subReq := httptest.NewRequest(http.MethodGet, "/sub/"+userResp.SubToken+"?target=clash", nil)
	subReq.RemoteAddr = "203.0.113.50:1234"
	subRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(subRR, subReq)
	if subRR.Code != http.StatusOK {
		t.Fatalf("GET /sub clash: %d %s", subRR.Code, subRR.Body.String())
	}
	var clashDoc struct {
		Proxies []struct {
			Name string `yaml:"name"`
		} `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(subRR.Body.Bytes(), &clashDoc); err != nil {
		t.Fatalf("unmarshal clash yaml: %v\n%s", err, subRR.Body.String())
	}
	names := make(map[string]bool, len(clashDoc.Proxies))
	for _, p := range clashDoc.Proxies {
		names[p.Name] = true
	}
	if !names["Demo JP | Snell"] || !names["HK Relay -> Demo JP | Socks5"] {
		t.Fatalf("subscription missing expected default entries, got=%v\n%s", names, subRR.Body.String())
	}
}

func TestNF1DeferredBackfillConditions(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir()+"/nf1-backfill.db")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	// 节点使用域名且尚未上报公网 IP
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo JP", Address: "jp.example.com", TokenHash: "hash-nf1-def"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "socks-def", Name: "", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{DataDir: t.TempDir()}
	h := hub.New(st, log)
	defer h.Close()
	authSvc := auth.NewService(st, cfg, log)

	// 1. ipgeo 不可用 -> 不写 name
	srvNoGeo := server.New(cfg, st, authSvc, h, log)
	srvNoGeo.BackfillAllInboundNames(ctx)
	got, _ := st.GetInbound(ctx, inb.ID)
	if got.Name != "" {
		t.Fatalf("expected empty name when ipgeo unavailable, got %q", got.Name)
	}

	// 2. ipgeo 可用，但节点无公网 IP（仅有域名、未上报 IP） -> 不写 name
	geoSvc := ipgeo.NewStaticService(map[string]ipgeo.LookupResult{
		"45.76.100.10": {Country: "日本", CountryCode: "JP"},
	})
	srvWithGeo := server.New(cfg, st, authSvc, h, log, server.WithIPGeo(geoSvc))
	srvWithGeo.BackfillAllInboundNames(ctx)
	got, _ = st.GetInbound(ctx, inb.ID)
	if got.Name != "" {
		t.Fatalf("expected empty name when node has no public IP, got %q", got.Name)
	}

	// 3. 节点上报公网 IP 后触发补全 -> 写入带国旗名称 "🇯🇵 Demo JP | Socks5"
	if err := st.UpdateNodeReportedIP(ctx, node.ID, "45.76.100.10", "", store.Now()); err != nil {
		t.Fatalf("UpdateNodeReportedIP: %v", err)
	}
	srvWithGeo.BackfillInboundNamesForNode(ctx, node.ID)
	got, _ = st.GetInbound(ctx, inb.ID)
	if got.Name != "🇯🇵 Demo JP | Socks5" {
		t.Fatalf("expected '🇯🇵 Demo JP | Socks5' after public IP reported, got %q", got.Name)
	}

	// 4. 再次补全幂等不覆盖
	srvWithGeo.BackfillAllInboundNames(ctx)
	got, _ = st.GetInbound(ctx, inb.ID)
	if got.Name != "🇯🇵 Demo JP | Socks5" {
		t.Fatalf("expected idempotent name, got %q", got.Name)
	}
}
