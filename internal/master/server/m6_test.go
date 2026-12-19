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

func TestM6SnellInboundValidationAllocationStabilityAndExhaustion(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	node, err := st.CreateNodeAtomic(context.Background(), store.CreateNodeAtomicParams{Name: "snell-node", Address: "1.2.3.4", TokenHash: "snell-token-hash"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	createUser := func(name string) (int64, string) {
		req := httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(fmt.Sprintf(`{"name":%q}`, name)))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("create user %s: %d %s", name, rr.Code, rr.Body.String())
		}
		var u struct {
			ID       int64  `json:"id"`
			SnellPSK string `json:"snell_psk"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &u)
		return u.ID, u.SnellPSK
	}

	u1ID, u1PSK := createUser("snell-u1")
	u2ID, u2PSK := createUser("snell-u2")

	postInbound := func(payload map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", node.ID), strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. 参数校验
	badCases := []map[string]any{
		{"version": 3, "port_range_start": 30000, "port_range_end": 30010},
		{"version": 7, "port_range_start": 30000, "port_range_end": 30010},
		{"version": 5, "obfs": "quic", "port_range_start": 30000, "port_range_end": 30010},
		{"version": 6, "mode": "invalid", "port_range_start": 30000, "port_range_end": 30010},
		{"version": 5, "mode": "unshaped", "port_range_start": 30000, "port_range_end": 30010},
		{"version": 6, "port_range_start": 800, "port_range_end": 30010},
		{"version": 6, "port_range_start": 30010, "port_range_end": 30000},
	}
	for i, bc := range badCases {
		rr := postInbound(map[string]any{
			"tag":      "snell-bad",
			"protocol": wire.ProtoSnell,
			"port":     0,
			"settings": bc,
		})
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("badCase %d: expected 400, got %d %s", i, rr.Code, rr.Body.String())
		}
	}

	// 2. 创建容量为 2 的 Snell v6 入站（30100-30101），现有 2 个启用用户应全部成功分配
	rrCreate := postInbound(map[string]any{
		"tag":      "snell-v6",
		"protocol": wire.ProtoSnell,
		"port":     0,
		"settings": map[string]any{
			"version":          6,
			"mode":             "default",
			"ipv6":             false,
			"port_range_start": 30100,
			"port_range_end":   30101,
		},
	})
	if rrCreate.Code != http.StatusCreated {
		t.Fatalf("create snell-v6: %d %s", rrCreate.Code, rrCreate.Body.String())
	}
	var created struct {
		ID        int64 `json:"id"`
		Port      int   `json:"port"`
		UserPorts []struct {
			UserID   int64  `json:"user_id"`
			UserName string `json:"user_name"`
			Port     int    `json:"port"`
		} `json:"user_ports"`
	}
	if err := json.Unmarshal(rrCreate.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	m6Plan := mustBindAllSubNodesPlan(t, st, "p-m6", u1ID, u2ID)
	reqGetInb := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/inbounds/%d", created.ID), nil)
	reqGetInb.AddCookie(cookie)
	recGet := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recGet, reqGetInb)
	_ = json.Unmarshal(recGet.Body.Bytes(), &created)
	if created.Port != 0 || len(created.UserPorts) != 2 {
		t.Fatalf("expected port=0 and 2 user_ports, got %+v", created)
	}
	portOf := map[int64]int{}
	for _, up := range created.UserPorts {
		portOf[up.UserID] = up.Port
	}
	if portOf[u1ID] != 30100 || portOf[u2ID] != 30101 {
		t.Fatalf("unexpected initial ports: %+v", portOf)
	}

	// 3. 端口范围冲突检测：在 30100-30101 内创建其他入站应返回 409 port_conflict
	rrConflict := postInbound(map[string]any{
		"tag":      "socks-conflict",
		"protocol": wire.ProtoSocks5,
		"port":     30101,
		"settings": map[string]any{"udp": false},
	})
	if rrConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 port_conflict, got %d %s", rrConflict.Code, rrConflict.Body.String())
	}

	// 4. 端口耗尽：新增第 3 个用户并绑定套餐时范围 30100-30101 容量不足，应返回 409 port_range_exhausted
	u3ID, _ := createUser("snell-u3")
	reqU3Bind := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/users/%d/plans", u3ID), strings.NewReader(fmt.Sprintf(`{"plan_id":%d}`, m6Plan.ID)))
	reqU3Bind.Header.Set("Content-Type", "application/json")
	reqU3Bind.AddCookie(cookie)
	rrU3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrU3, reqU3Bind)
	if rrU3.Code != http.StatusConflict || !strings.Contains(rrU3.Body.String(), "port_range_exhausted") {
		t.Fatalf("expected 409 port_range_exhausted, got %d %s", rrU3.Code, rrU3.Body.String())
	}

	// 5. 回收与分配稳定性：停用 u1 释放 30100，u2 仍保留 30101；此时为 u3 绑定套餐拿到 30100，u2 端口不变
	reqDis := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/users/%d", u1ID), strings.NewReader(`{"enabled":false}`))
	reqDis.Header.Set("Content-Type", "application/json")
	reqDis.AddCookie(cookie)
	rrDis := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrDis, reqDis)
	if rrDis.Code != http.StatusOK {
		t.Fatalf("disable u1: %d %s", rrDis.Code, rrDis.Body.String())
	}
	reqU3Bind2 := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/users/%d/plans", u3ID), strings.NewReader(fmt.Sprintf(`{"plan_id":%d}`, m6Plan.ID)))
	reqU3Bind2.Header.Set("Content-Type", "application/json")
	reqU3Bind2.AddCookie(cookie)
	rrU3Bind2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrU3Bind2, reqU3Bind2)
	if rrU3Bind2.Code != http.StatusCreated {
		t.Fatalf("bind u3 after reclaim: %d %s", rrU3Bind2.Code, rrU3Bind2.Body.String())
	}

	reqGet := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/inbounds/%d", created.ID), nil)
	reqGet.AddCookie(cookie)
	rrGet := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrGet, reqGet)
	if rrGet.Code != http.StatusOK {
		t.Fatalf("get inbound: %d %s", rrGet.Code, rrGet.Body.String())
	}
	var detail struct {
		UserPorts []struct {
			UserID int64 `json:"user_id"`
			Port   int   `json:"port"`
		} `json:"user_ports"`
	}
	_ = json.Unmarshal(rrGet.Body.Bytes(), &detail)
	afterPorts := map[int64]int{}
	for _, up := range detail.UserPorts {
		afterPorts[up.UserID] = up.Port
	}
	if afterPorts[u2ID] != 30101 || afterPorts[u3ID] != 30100 {
		t.Fatalf("expected u2=30101 (stable) and u3=30100 (reclaimed), got %+v", afterPorts)
	}

	// 6. configbuild 验证：Snell 下发 port=0，UserCred 包含 PSK 与 Port
	cfg, err := configbuild.BuildForNode(context.Background(), st, node.ID)
	if err != nil {
		t.Fatalf("BuildForNode: %v", err)
	}
	var found bool
	for _, inb := range cfg.Inbounds {
		if inb.Tag == "snell-v6" {
			found = true
			if inb.Port != 0 {
				t.Fatalf("expected ConfigApply port=0, got %d", inb.Port)
			}
			for _, uc := range inb.Users {
				if uc.ID == u2ID && (uc.PSK != u2PSK || uc.Port != 30101) {
					t.Fatalf("unexpected u2 cred: %+v (want psk=%s port=30101)", uc, u2PSK)
				}
			}
		}
	}
	if !found {
		t.Fatalf("snell-v6 not found in ConfigApply")
	}
	_ = u1PSK
}
