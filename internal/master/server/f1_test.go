package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestF1ForwardsAPIValidationPortConflictAndConfigBuild(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	ctx := context.Background()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "f1-node", Address: "203.0.113.10", TokenHash: "f1-token-hash"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	landNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "f1-land", Address: "203.0.113.20", TokenHash: "f1-land-hash"})
	if err != nil {
		t.Fatalf("CreateNode land: %v", err)
	}
	landTCPInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: landNode.ID, Tag: "land-tcp", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 29001, SettingsJSON: `{"udp":false}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound landTCP: %v", err)
	}
	landUDPInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: landNode.ID, Tag: "land-udp", Protocol: wire.ProtoHysteria2,
		Listen: "::", Port: 29002, SettingsJSON: `{"cert_pem":"c","key_pem":"k","udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound landUDP: %v", err)
	}

	doJSON := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body string
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = string(b)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. 创建一个仅 TCP 的 Socks5 入站 (:19001)
	rr := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", node.ID), map[string]any{
		"tag":      "socks-19001",
		"protocol": wire.ProtoSocks5,
		"port":     19001,
		"settings": map[string]any{"udp": false},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create socks5 inbound: %d %s", rr.Code, rr.Body.String())
	}

	// 2. 在 :19001 创建 TCP 转发应返回 409 port_conflict 并说明冲突对象
	rr = doJSON(http.MethodPost, "/api/forwards", map[string]any{
		"node_id":          node.ID,
		"name":             "bad-conflict",
		"port":             19001,
		"network":          "tcp",
		"relay_inbound_id": landTCPInb.ID,
	})
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "port_conflict") || !strings.Contains(rr.Body.String(), "socks-19001") {
		t.Fatalf("expected 409 port_conflict mentioning socks-19001, got %d %s", rr.Code, rr.Body.String())
	}

	// 3. 在 :19001 创建 UDP 转发应成功（与 TCP 入站共存）
	rr = doJSON(http.MethodPost, "/api/forwards", map[string]any{
		"node_id":          node.ID,
		"name":             "udp-coexist",
		"port":             19001,
		"network":          "udp",
		"relay_inbound_id": landUDPInb.ID,
		"conn_log":         true,
		"udp_idle_sec":     90,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create udp forward on :19001: %d %s", rr.Code, rr.Body.String())
	}
	var created struct {
		ID     int64  `json:"id"`
		Tag    string `json:"tag"`
		Listen string `json:"listen"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created forward: %v", err)
	}
	if created.Tag != fmt.Sprintf("fwd-%d", created.ID) || created.Listen != "::" || created.Status != "offline" {
		t.Fatalf("unexpected created forward dto: %+v", created)
	}

	// 4. 在 :19002 创建 TCP 转发，然后尝试在 :19002 创建 Socks5 入站应冲突
	rr = doJSON(http.MethodPost, "/api/forwards", map[string]any{
		"node_id":          node.ID,
		"name":             "tcp-19002",
		"port":             19002,
		"network":          "tcp",
		"relay_inbound_id": landTCPInb.ID,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create tcp forward: %d %s", rr.Code, rr.Body.String())
	}
	var fwd2 struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &fwd2)

	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", node.ID), map[string]any{
		"tag":      "socks-conflict",
		"protocol": wire.ProtoSocks5,
		"port":     19002,
		"settings": map[string]any{"udp": false},
	})
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "port_conflict") {
		t.Fatalf("expected 409 port_conflict when inbound conflicts with forward, got %d %s", rr.Code, rr.Body.String())
	}

	// 5. 节点详情应返回 forward_count = 2
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d", node.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get node: %d %s", rr.Code, rr.Body.String())
	}
	var nodeResp struct {
		ForwardCount int `json:"forward_count"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &nodeResp)
	if nodeResp.ForwardCount != 2 {
		t.Fatalf("expected forward_count=2, got %d", nodeResp.ForwardCount)
	}

	// 6. disable / enable 并验证 configbuild 仅包含 enabled 规则
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/forwards/%d/disable", fwd2.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("disable forward: %d %s", rr.Code, rr.Body.String())
	}
	cfg, err := configbuild.BuildForNode(ctx, st, node.ID)
	if err != nil {
		t.Fatalf("BuildForNode: %v", err)
	}
	if len(cfg.Forwards) != 1 || cfg.Forwards[0].ID != created.ID {
		t.Fatalf("expected 1 enabled forward in configbuild, got %+v", cfg.Forwards)
	}

	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/forwards/%d/enable", fwd2.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("enable forward: %d %s", rr.Code, rr.Body.String())
	}
	cfg, err = configbuild.BuildForNode(ctx, st, node.ID)
	if err != nil {
		t.Fatalf("BuildForNode #2: %v", err)
	}
	if len(cfg.Forwards) != 2 {
		t.Fatalf("expected 2 enabled forwards after re-enable, got %d", len(cfg.Forwards))
	}

	// 7. 注入流量和连接日志，验证查询接口
	now := time.Now().Unix()
	_, _, _, _, _, err = st.IngestTrafficReportFullWithNet(
		ctx, node.ID, 55, now,
		nil,
		[]wire.ForwardTraffic{{ForwardID: created.ID, Up: 1234, Down: 5678}},
		[]wire.ConnEvent{{Time: now, ForwardID: created.ID, Network: "udp", Source: "198.51.100.7:12345", Target: "10.0.0.2:53"}}, nil, nil, nil, 0, false,
		time.UTC, nil,
	)
	if err != nil {
		t.Fatalf("IngestTrafficReport: %v", err)
	}

	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/forwards/%d/traffic?granularity=hour", created.ID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "1234") {
		t.Fatalf("GET /api/forwards/{id}/traffic: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/forwards/%d/conn-logs", created.ID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "198.51.100.7:12345") {
		t.Fatalf("GET /api/forwards/{id}/conn-logs: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, "/api/forward-conn-logs?ip=198.51.100.7", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "198.51.100.7:12345") {
		t.Fatalf("GET /api/forward-conn-logs: %d %s", rr.Code, rr.Body.String())
	}

	// 8. 删除转发规则
	rr = doJSON(http.MethodDelete, fmt.Sprintf("/api/forwards/%d", fwd2.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete forward: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/forwards?node_id=%d", node.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list forwards: %d %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Forwards []map[string]any `json:"forwards"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &listResp)
	if len(listResp.Forwards) != 1 {
		t.Fatalf("expected 1 forward after delete, got %d", len(listResp.Forwards))
	}
}
