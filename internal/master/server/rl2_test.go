package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestRL2PortRangeRelayAPIAndTrafficAccumulation(t *testing.T) {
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

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "jp-rl2", Address: "203.0.113.30", TokenHash: "hash-rl2-l"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	relayNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "hk-rl2", Address: "198.51.100.40", TokenHash: "hash-rl2-r"})
	if err != nil {
		t.Fatalf("CreateNode relay: %v", err)
	}

	// 创建 Snell 范围入站 [30000, 30009]
	rr := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", landing.ID), map[string]any{
		"tag":      "snell-rl2",
		"protocol": wire.ProtoSnell,
		"port":     0,
		"settings": map[string]any{
			"version":          6,
			"mode":             "default",
			"port_range_start": 30000,
			"port_range_end":   30009,
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create snell inbound: %d %s", rr.Code, rr.Body.String())
	}
	var snellInb struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &snellInb)

	// 1. port-suggest 返回 port 与 port_end
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/inbounds/%d/relays/port-suggest?node_ids=%d", snellInb.ID, relayNode.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("port-suggest: %d %s", rr.Code, rr.Body.String())
	}
	var sugResp struct {
		Suggestions []struct {
			NodeID  int64 `json:"node_id"`
			Port    int   `json:"port"`
			PortEnd int   `json:"port_end"`
		} `json:"suggestions"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &sugResp)
	if len(sugResp.Suggestions) != 1 || sugResp.Suggestions[0].Port != 30000 || sugResp.Suggestions[0].PortEnd != 30009 {
		t.Fatalf("unexpected port-suggest: %+v", sugResp)
	}

	// 2. 创建范围中转，校验 port_end
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/inbounds/%d/relays", snellInb.ID), map[string]any{
		"items": []map[string]any{{"node_id": relayNode.ID, "port": 32000}},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create snell relay: %d %s", rr.Code, rr.Body.String())
	}
	var createResp struct {
		Relays []struct {
			ID      int64  `json:"id"`
			Port    int    `json:"port"`
			PortEnd int    `json:"port_end"`
			Network string `json:"network"`
		} `json:"relays"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &createResp)
	if len(createResp.Relays) != 1 || createResp.Relays[0].Port != 32000 || createResp.Relays[0].PortEnd != 32009 || createResp.Relays[0].Network != "tcp" {
		t.Fatalf("unexpected createResp: %+v", createResp)
	}
	fwdID := createResp.Relays[0].ID

	// 3. PUT /api/forwards/{id} 可改块起点，且锁定 port_span
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/forwards/%d", fwdID), map[string]any{
		"port_span": 20,
	})
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "relay_locked") {
		t.Fatalf("expected 400 relay_locked when changing port_span, got %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/forwards/%d", fwdID), map[string]any{
		"port": 33000,
	})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"port_end":33009`) {
		t.Fatalf("update range relay start port: %d %s", rr.Code, rr.Body.String())
	}

	// 4. 在中转节点 33010 放一个障碍入站，然后扩大落地入站范围到 [30000, 30010] -> 必须返回 409 relay_port_conflict
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", relayNode.ID), map[string]any{
		"tag":      "block-33010",
		"protocol": wire.ProtoSocks5,
		"port":     33010,
		"settings": map[string]any{"udp": false},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create blocker inbound: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/inbounds/%d", snellInb.ID), map[string]any{
		"tag":      "snell-rl2",
		"protocol": wire.ProtoSnell,
		"port":     0,
		"settings": map[string]any{
			"version":          6,
			"mode":             "default",
			"port_range_start": 30000,
			"port_range_end":   30010,
		},
	})
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "relay_port_conflict") {
		t.Fatalf("expected 409 relay_port_conflict, got %d %s", rr.Code, rr.Body.String())
	}

	// 5. 检查入站详情、转发列表、节点详情均返回 port_end
	for _, path := range []string{
		fmt.Sprintf("/api/inbounds/%d", snellInb.ID),
		fmt.Sprintf("/api/forwards/%d", fwdID),
		"/api/forwards",
		fmt.Sprintf("/api/nodes/%d", relayNode.ID),
		fmt.Sprintf("/api/nodes/%d", landing.ID),
	} {
		rr = doJSON(http.MethodGet, path, nil)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"port_end":33009`) {
			t.Fatalf("GET %s missing port_end=33009: %d %s", path, rr.Code, rr.Body.String())
		}
	}

	// 6. 验证多条同 forward_id 流量增量累加
	now := time.Now().Unix()
	_, _, _, _, _, err = st.IngestTrafficReportFullWithNet(
		ctx, relayNode.ID, 1, now, nil,
		[]wire.ForwardTraffic{
			{ForwardID: fwdID, Up: 1000, Down: 2000},
			{ForwardID: fwdID, Up: 500, Down: 700},
		},
		nil, nil, nil, nil, 0, false, time.UTC, nil,
	)
	if err != nil {
		t.Fatalf("IngestTrafficReport: %v", err)
	}
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/forwards/%d", fwdID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET forward after traffic: %d %s", rr.Code, rr.Body.String())
	}
	var fwdResp struct {
		TodayUp   int64 `json:"today_up"`
		TodayDown int64 `json:"today_down"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &fwdResp)
	if fwdResp.TodayUp != 1500 || fwdResp.TodayDown != 2700 {
		t.Fatalf("expected accumulated traffic up=1500 down=2700, got up=%d down=%d", fwdResp.TodayUp, fwdResp.TodayDown)
	}
}
