package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestF1bRelayEntriesAPI(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	ctx := context.Background()

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "jp-landing", Address: "203.0.113.20", TokenHash: "tok-landing"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	relayNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "hk-relay", Address: "198.51.100.20", TokenHash: "tok-relay"})
	if err != nil {
		t.Fatalf("CreateNode relay: %v", err)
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

	// 1. 在落地节点创建 Socks5 入站 (:18500) 和 SS2022 chacha20 入站 (21000-21010)
	rr := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", landing.ID), map[string]any{
		"tag":      "socks-land",
		"protocol": wire.ProtoSocks5,
		"port":     18500,
		"settings": map[string]any{"udp": true},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create socks inbound: %d %s", rr.Code, rr.Body.String())
	}
	var socksInb struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &socksInb)

	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", landing.ID), map[string]any{
		"tag":      "ss-chacha",
		"protocol": wire.ProtoSS2022,
		"port":     0,
		"settings": map[string]any{
			"method":           "2022-blake3-chacha20-poly1305",
			"udp":              true,
			"port_range_start": 21000,
			"port_range_end":   21010,
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create ss2022 chacha20 inbound: %d %s", rr.Code, rr.Body.String())
	}
	var chachaInb struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &chachaInb)

	// 2. 对 SS2022 chacha20（端口范围类）创建中转应成功，返回 port 与 port_end（RL2）
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/inbounds/%d/relays", chachaInb.ID), map[string]any{
		"items": []map[string]any{{"node_id": relayNode.ID}},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 for chacha20 range relay, got %d %s", rr.Code, rr.Body.String())
	}
	var chachaRelayResp struct {
		Relays []struct {
			ID      int64  `json:"id"`
			Port    int    `json:"port"`
			PortEnd int    `json:"port_end"`
			Network string `json:"network"`
		} `json:"relays"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &chachaRelayResp)
	if len(chachaRelayResp.Relays) != 1 || chachaRelayResp.Relays[0].Port != 21000 || chachaRelayResp.Relays[0].PortEnd != 21010 || chachaRelayResp.Relays[0].Network != "tcp" {
		t.Fatalf("unexpected chacha20 relay resp: %+v", chachaRelayResp)
	}

	// 3. POST /api/forwards 不允许直接创建 kind=relay
	rr = doJSON(http.MethodPost, "/api/forwards", map[string]any{
		"node_id": relayNode.ID,
		"kind":    "relay",
		"name":    "bad",
		"port":    18500,
		"network": "tcp",
		"targets": []map[string]any{{"addr": "203.0.113.20:18500"}},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for POST /api/forwards with kind=relay, got %d %s", rr.Code, rr.Body.String())
	}

	// 4. 端口建议与批量创建中转入口
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/inbounds/%d/relays/port-suggest?node_ids=%d", socksInb.ID, relayNode.ID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "18500") {
		t.Fatalf("port-suggest: %d %s", rr.Code, rr.Body.String())
	}

	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/inbounds/%d/relays", socksInb.ID), map[string]any{
		"items": []map[string]any{{"node_id": relayNode.ID}},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create relay: %d %s", rr.Code, rr.Body.String())
	}
	var createResp struct {
		Relays []struct {
			ID      int64  `json:"id"`
			Network string `json:"network"`
			Port    int    `json:"port"`
		} `json:"relays"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &createResp)
	if len(createResp.Relays) != 1 || createResp.Relays[0].Network != "tcp" || createResp.Relays[0].Port != 18500 {
		t.Fatalf("unexpected relay create resp: %+v", createResp)
	}
	relayID := createResp.Relays[0].ID

	// 5. relay 修改锁定字段应返回 400 relay_locked，修改 port/remark 应成功
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/forwards/%d", relayID), map[string]any{
		"targets": []map[string]any{{"addr": "1.1.1.1:80"}},
	})
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "relay_locked") {
		t.Fatalf("expected 400 relay_locked, got %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/forwards/%d", relayID), map[string]any{
		"port":   18501,
		"remark": "hk-entry",
	})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "18501") {
		t.Fatalf("update relay port/remark: %d %s", rr.Code, rr.Body.String())
	}

	// 6. 停用落地入站后，中转列表状态应显示 landing_disabled
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/inbounds/%d", socksInb.ID), map[string]any{
		"enabled": false,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("disable landing inbound: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/inbounds/%d/relays", socksInb.ID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"landing_disabled"`) {
		t.Fatalf("expected landing_disabled status, got %d %s", rr.Code, rr.Body.String())
	}

	// 7. 入站详情带 relay_count/relays，节点详情带 relays_hosted/relays_inbound，转发列表支持 ?kind=
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/inbounds/%d", socksInb.ID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"relay_count":1`) {
		t.Fatalf("inbound detail missing relay_count: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d", relayNode.ID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"relays_hosted"`) {
		t.Fatalf("relay node detail missing relays_hosted: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d", landing.ID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"relays_inbound"`) {
		t.Fatalf("landing node detail missing relays_inbound: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, "/api/forwards", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"relay_inbound"`) {
		t.Fatalf("forwards missing relay_inbound: %d %s", rr.Code, rr.Body.String())
	}

	// 8. 删除落地入站时响应带 deleted_relays
	rr = doJSON(http.MethodDelete, fmt.Sprintf("/api/inbounds/%d", socksInb.ID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"deleted_relays"`) || !strings.Contains(rr.Body.String(), `"forward_id"`) {
		t.Fatalf("delete inbound missing deleted_relays: %d %s", rr.Code, rr.Body.String())
	}
}
