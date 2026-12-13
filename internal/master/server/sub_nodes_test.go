package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func mustBindAllSubNodesPlan(t *testing.T, st *store.Store, planName string, userIDs ...int64) store.Plan {
	t.Helper()
	ctx := context.Background()
	sns, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		t.Fatalf("ListSubNodes: %v", err)
	}
	ids := make([]int64, 0, len(sns))
	for _, sn := range sns {
		ids = append(ids, sn.ID)
	}
	p, err := st.CreatePlan(ctx, store.Plan{
		Name:       planName,
		PeriodKind: store.PeriodNone,
		CountMode:  store.CountModeBoth,
		Multiplier: 1.0,
		SubNodeIDs: ids,
	})
	if err != nil {
		t.Fatalf("CreatePlan %s: %v", planName, err)
	}
	for _, uid := range userIDs {
		if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: uid, PlanID: p.ID}, nil); err != nil {
			t.Fatalf("CreateUserPlan user=%d plan=%d: %v", uid, p.ID, err)
		}
	}
	return p
}

func TestSubNodesAPILifecycleAndUserSubNodes(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginAdminAtPath(t, srv, "")
	ctx := context.Background()

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	landing, err := st.CreateNode(ctx, "JP", "1.1.1.1", "h1")
	if err != nil {
		t.Fatal(err)
	}
	relayNode, err := st.CreateNode(ctx, "HK", "2.2.2.2", "h2")
	if err != nil {
		t.Fatal(err)
	}
	inb, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: landing.ID, Tag: "s5", Name: "JP S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18080, SettingsJSON: `{"udp":true}`, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	relays, _, err := st.CreateRelayForwards(ctx, inb.ID, []store.RelayCreateItem{
		{NodeID: relayNode.ID, Port: 28080, Name: "hk-1"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. GET /api/sub-nodes 返回 1 direct + 1 relay
	rr := doJSON(http.MethodGet, "/api/sub-nodes", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/sub-nodes: %d %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		SubNodes []store.SubNode `json:"sub_nodes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.SubNodes) != 2 {
		t.Fatalf("expected 2 sub_nodes, got %d", len(listResp.SubNodes))
	}
	var directID, relayID int64
	for _, sn := range listResp.SubNodes {
		if sn.Kind == store.SubNodeKindDirect {
			directID = sn.ID
		} else if sn.ForwardID != nil && *sn.ForwardID == relays[0].ID {
			relayID = sn.ID
		}
	}
	if directID == 0 || relayID == 0 {
		t.Fatalf("missing direct or relay sub_node: %+v", listResp.SubNodes)
	}

	// 2. PUT /api/sub-nodes/{id} 隐藏 direct
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/sub-nodes/%d", directID), map[string]any{"visible": false})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT sub_node: %d %s", rr.Code, rr.Body.String())
	}

	// 3. PUT /api/sub-nodes/reorder 调整顺序
	rr = doJSON(http.MethodPut, "/api/sub-nodes/reorder", map[string]any{
		"items": []map[string]any{
			{"id": relayID, "sort": 10},
			{"id": directID, "sort": 20},
		},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT reorder: %d %s", rr.Code, rr.Body.String())
	}

	// 4. 创建用户与套餐，校验 GET /api/users/{id}/sub-nodes
	u, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true, SubToken: "tok-a", UUID: "u1", SocksUser: "a", SocksPass: "p"})
	if err != nil {
		t.Fatal(err)
	}
	rr = doJSON(http.MethodPost, "/api/plans", map[string]any{
		"name": "relay-only", "quota_bytes": 0, "period_kind": "none", "count_mode": "both",
		"multiplier": 1, "sub_node_ids": []int64{relayID},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST /api/plans: %d %s", rr.Code, rr.Body.String())
	}
	var pResp struct{ ID int64 `json:"id"` }
	_ = json.Unmarshal(rr.Body.Bytes(), &pResp)

	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/users/%d/plans", u.ID), map[string]any{"plan_id": pResp.ID})
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST user plan: %d %s", rr.Code, rr.Body.String())
	}

	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/users/%d/sub-nodes", u.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET user sub-nodes: %d %s", rr.Code, rr.Body.String())
	}
	var uSNResp struct {
		SubNodes []store.SubNode `json:"sub_nodes"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &uSNResp)
	if len(uSNResp.SubNodes) != 1 || uSNResp.SubNodes[0].ID != relayID {
		t.Fatalf("expected only relayID(%d), got %+v", relayID, uSNResp.SubNodes)
	}

	// 5. PUT /api/sub-nodes/batch-visible 批量恢复显示
	rr = doJSON(http.MethodPut, "/api/sub-nodes/batch-visible", map[string]any{
		"ids": []int64{directID, relayID}, "visible": true,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT batch-visible: %d %s", rr.Code, rr.Body.String())
	}
}
