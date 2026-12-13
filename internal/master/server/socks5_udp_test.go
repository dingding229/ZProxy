package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type testSocks5Settings struct {
	UDP                  bool `json:"udp"`
	UDPPort              int  `json:"udp_port,omitempty"`
	UDPFallbackPortStart int  `json:"udp_fallback_port_start,omitempty"`
	UDPFallbackPortEnd   int  `json:"udp_fallback_port_end,omitempty"`
}

func TestSocks5UDPPortValidationConflictsConfigBuildAndRollback(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	node, err := st.CreateNode(context.Background(), "s5-udp-node", "198.51.100.20", "s5-udp-token-hash")
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	inbURL := fmt.Sprintf("/api/nodes/%d/inbounds", node.ID)

	// 1. 参数校验矩阵
	badCases := []struct {
		name     string
		port     int
		settings map[string]any
	}{
		{"udp_port_gt_65535", 1080, map[string]any{"udp": true, "udp_port": 70000}},
		{"udp_port_neg", 1080, map[string]any{"udp": true, "udp_port": -1}},
		{"fb_below_1024", 1080, map[string]any{"udp": true, "udp_fallback_port_start": 800, "udp_fallback_port_end": 1050}},
		{"fb_start_gt_end", 1080, map[string]any{"udp": true, "udp_fallback_port_start": 44210, "udp_fallback_port_end": 44200}},
		{"fb_only_start", 1080, map[string]any{"udp": true, "udp_fallback_port_start": 44200}},
		{"fb_span_gt_256", 1080, map[string]any{"udp": true, "udp_fallback_port_start": 44000, "udp_fallback_port_end": 44300}},
		{"fb_overlaps_default_udp_port", 44205, map[string]any{"udp": true, "udp_fallback_port_start": 44200, "udp_fallback_port_end": 44210}},
		{"fb_overlaps_custom_udp_port", 1080, map[string]any{"udp": true, "udp_port": 44205, "udp_fallback_port_start": 44200, "udp_fallback_port_end": 44210}},
	}
	for _, tc := range badCases {
		res := doJSON(http.MethodPost, inbURL, map[string]any{
			"tag":       "bad-" + tc.name,
			"protocol":  wire.ProtoSocks5,
			"listen":    "::",
			"port":      tc.port,
			"settings":  tc.settings,
			"all_users": true,
			"enabled":   true,
		})
		if res.Code != http.StatusBadRequest {
			t.Fatalf("case %s: status=%d, want 400; body=%s", tc.name, res.Code, res.Body.String())
		}
	}

	// 2. 创建合法 SOCKS5 入站（带自定义 udp_port 与回退范围）
	createRes := doJSON(http.MethodPost, inbURL, map[string]any{
		"tag":      "s5-main",
		"protocol": wire.ProtoSocks5,
		"listen":   "::",
		"port":     1080,
		"settings": map[string]any{
			"udp":                     true,
			"udp_port":                21080,
			"udp_fallback_port_start": 44200,
			"udp_fallback_port_end":   44215,
		},
		"all_users": true,
		"enabled":   true,
	})
	if createRes.Code != http.StatusCreated {
		t.Fatalf("create valid socks5: %d %s", createRes.Code, createRes.Body.String())
	}
	var createdInb struct {
		ID       int64          `json:"id"`
		Settings map[string]any `json:"settings"`
	}
	_ = json.Unmarshal(createRes.Body.Bytes(), &createdInb)
	if int(createdInb.Settings["udp_port"].(float64)) != 21080 ||
		int(createdInb.Settings["udp_fallback_port_start"].(float64)) != 44200 ||
		int(createdInb.Settings["udp_fallback_port_end"].(float64)) != 44215 {
		t.Fatalf("unexpected saved settings: %+v", createdInb.Settings)
	}

	// 3. 验证下发到 Agent 的配置包含 udp_port 与回退范围
	applied, err := configbuild.BuildForNode(context.Background(), st, node.ID)
	if err != nil {
		t.Fatalf("BuildForNode: %v", err)
	}
	if len(applied.Inbounds) != 1 {
		t.Fatalf("built inbounds len=%d, want 1", len(applied.Inbounds))
	}
	var pushed testSocks5Settings
	if err := json.Unmarshal(applied.Inbounds[0].Settings, &pushed); err != nil {
		t.Fatalf("unmarshal pushed settings: %v", err)
	}
	if !pushed.UDP || pushed.UDPPort != 21080 || pushed.UDPFallbackPortStart != 44200 || pushed.UDPFallbackPortEnd != 44215 {
		t.Fatalf("pushed settings mismatch: %+v", pushed)
	}

	// 4. 端口冲突检测：同节点其他入站（UDP 端口重叠）与转发规则（回退范围重叠）均返回 409
	conflictInb1 := doJSON(http.MethodPost, inbURL, map[string]any{
		"tag":       "s5-conflict-udp",
		"protocol":  wire.ProtoSocks5,
		"listen":    "::",
		"port":      1081,
		"settings":  map[string]any{"udp": true, "udp_port": 21080},
		"all_users": true,
		"enabled":   true,
	})
	if conflictInb1.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate udp_port, got %d %s", conflictInb1.Code, conflictInb1.Body.String())
	}

	conflictInb2 := doJSON(http.MethodPost, inbURL, map[string]any{
		"tag":      "s5-conflict-fb",
		"protocol": wire.ProtoSocks5,
		"listen":   "::",
		"port":     1082,
		"settings": map[string]any{
			"udp":                     true,
			"udp_fallback_port_start": 44210,
			"udp_fallback_port_end":   44220,
		},
		"all_users": true,
		"enabled":   true,
	})
	if conflictInb2.Code != http.StatusConflict {
		t.Fatalf("expected 409 for overlapping fallback range, got %d %s", conflictInb2.Code, conflictInb2.Body.String())
	}

	landNode, err := st.CreateNode(context.Background(), "s5-udp-land", "198.51.100.99", "s5-udp-land-hash")
	if err != nil {
		t.Fatalf("create land node: %v", err)
	}
	landUDPInb, err := st.CreateInbound(context.Background(), store.Inbound{
		NodeID: landNode.ID, Tag: "land-hy2", Protocol: wire.ProtoHysteria2,
		Listen: "::", Port: 25053, SettingsJSON: `{"cert_pem":"c","key_pem":"k","udp":true}`, AllUsers: true, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create land udp inbound: %v", err)
	}
	conflictFwd := doJSON(http.MethodPost, "/api/forwards", map[string]any{
		"node_id":          node.ID,
		"name":             "fwd-conflict-fb",
		"port":             44205,
		"network":          "udp",
		"relay_inbound_id": landUDPInb.ID,
	})
	if conflictFwd.Code != http.StatusConflict {
		t.Fatalf("expected 409 for forward overlapping socks5 fallback range, got %d %s", conflictFwd.Code, conflictFwd.Body.String())
	}

	// 5. 更新配置后通过配置历史回滚，验证 udp_port 与回退范围完整恢复
	updURL := fmt.Sprintf("/api/inbounds/%d", createdInb.ID)
	updRes := doJSON(http.MethodPut, updURL, map[string]any{
		"tag":      "s5-main",
		"protocol": wire.ProtoSocks5,
		"listen":   "::",
		"port":     1080,
		"settings": map[string]any{
			"udp":                     true,
			"udp_port":                21090,
			"udp_fallback_port_start": 44300,
			"udp_fallback_port_end":   44310,
		},
		"all_users": true,
		"enabled":   true,
	})
	if updRes.Code != http.StatusOK {
		t.Fatalf("update socks5: %d %s", updRes.Code, updRes.Body.String())
	}

	histRes := doJSON(http.MethodGet, fmt.Sprintf("/api/config-history?object_type=inbound&object_id=%d", createdInb.ID), nil)
	if histRes.Code != http.StatusOK {
		t.Fatalf("list history: %d %s", histRes.Code, histRes.Body.String())
	}
	var histList struct {
		Items []struct {
			ID     int64  `json:"id"`
			Action string `json:"action"`
		} `json:"items"`
	}
	_ = json.Unmarshal(histRes.Body.Bytes(), &histList)
	var updateHistID int64
	for _, item := range histList.Items {
		if item.Action == "update" {
			updateHistID = item.ID
			break
		}
	}
	if updateHistID == 0 {
		t.Fatalf("expected update history entry, got %+v", histList.Items)
	}

	rbRes := doJSON(http.MethodPost, fmt.Sprintf("/api/config-history/%d/rollback", updateHistID), map[string]any{"target": "before"})
	if rbRes.Code != http.StatusOK {
		t.Fatalf("rollback history: %d %s", rbRes.Code, rbRes.Body.String())
	}
	afterInb, err := st.GetInbound(context.Background(), createdInb.ID)
	if err != nil {
		t.Fatalf("GetInbound after rollback: %v", err)
	}
	var rolled testSocks5Settings
	if err := json.Unmarshal([]byte(afterInb.SettingsJSON), &rolled); err != nil {
		t.Fatalf("unmarshal rolled settings: %v", err)
	}
	if !rolled.UDP || rolled.UDPPort != 21080 || rolled.UDPFallbackPortStart != 44200 || rolled.UDPFallbackPortEnd != 44215 {
		t.Fatalf("rollback did not restore socks5 udp settings: %+v", rolled)
	}

	// 6. 关闭 UDP 时自动清空 udp_port 与回退范围
	disableRes := doJSON(http.MethodPut, updURL, map[string]any{
		"tag":      "s5-main",
		"protocol": wire.ProtoSocks5,
		"listen":   "::",
		"port":     1080,
		"settings": map[string]any{
			"udp":                     false,
			"udp_port":                21080,
			"udp_fallback_port_start": 44200,
			"udp_fallback_port_end":   44215,
		},
		"all_users": true,
		"enabled":   true,
	})
	if disableRes.Code != http.StatusOK {
		t.Fatalf("disable udp: %d %s", disableRes.Code, disableRes.Body.String())
	}
	afterOff, _ := st.GetInbound(context.Background(), createdInb.ID)
	var offSettings testSocks5Settings
	_ = json.Unmarshal([]byte(afterOff.SettingsJSON), &offSettings)
	if offSettings.UDP || offSettings.UDPPort != 0 || offSettings.UDPFallbackPortStart != 0 || offSettings.UDPFallbackPortEnd != 0 {
		t.Fatalf("expected cleared udp ports when udp=false, got %+v", offSettings)
	}
}
