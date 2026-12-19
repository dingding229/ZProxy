package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zproxy/internal/master/store"
)

func TestNodeSort_ReorderAPIValidationConflictAuditAndNoPush(t *testing.T) {
	ctx := context.Background()
	srv, st, _ := newR2BarrierTestServer(t)
	cookie := r2LoginCookie(t, srv, "adminpass")

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if raw, ok := body.(string); ok {
				buf.WriteString(raw)
			} else if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. 创建 3 个节点（测试 CreateNodeWithRegionAndEgress 与 POST /api/nodes -> CreateNodeAtomic 两个入口）
	n1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-alpha", Address: "198.51.100.1", CountryCode: "JP", TokenHash: "hash-n1"})
	if err != nil {
		t.Fatalf("create n1: %v", err)
	}
	n2, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-beta", Address: "198.51.100.2", CountryCode: "SG", TokenHash: "hash-n2"})
	if err != nil {
		t.Fatalf("create n2: %v", err)
	}
	rrCreate := doReq(http.MethodPost, "/api/nodes", map[string]any{
		"name":         "node-gamma",
		"address":      "198.51.100.3",
		"country_code": "US",
	})
	if rrCreate.Code != http.StatusCreated {
		t.Fatalf("POST /api/nodes: %d %s", rrCreate.Code, rrCreate.Body.String())
	}
	var createdResp struct {
		Node struct {
			ID   int64 `json:"id"`
			Sort int   `json:"sort"`
		} `json:"node"`
	}
	if err := json.Unmarshal(rrCreate.Body.Bytes(), &createdResp); err != nil {
		t.Fatalf("decode create node: %v", err)
	}
	n3ID := createdResp.Node.ID

	// 新建节点应按 sort 递增排在最后
	if !(n1.Sort < n2.Sort && n2.Sort < createdResp.Node.Sort) {
		t.Fatalf("expected strictly increasing sort for new nodes, got n1=%d n2=%d n3=%d", n1.Sort, n2.Sort, createdResp.Node.Sort)
	}

	// 记录排序前 revision / applied_rev 与配置历史数
	beforeNodes, err := st.ListNodes(ctx)
	if err != nil {
		t.Fatalf("ListNodes before: %v", err)
	}
	beforeRev := make(map[int64][2]int64, len(beforeNodes))
	for _, n := range beforeNodes {
		beforeRev[n.ID] = [2]int64{n.Revision, n.AppliedRev}
	}
	beforeHist, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{ObjectType: "node", Limit: 50})
	if err != nil {
		t.Fatalf("ListConfigHistory before: %v", err)
	}
	beforeHistTotal := len(beforeHist)

	// 2. 400 参数校验各情况
	badBodies := []struct {
		name string
		body any
	}{
		{"invalid_json", "{not-json"},
		{"empty_ids", map[string]any{"ids": []int64{}}},
		{"duplicate_ids", map[string]any{"ids": []int64{n1.ID, n1.ID, n2.ID}}},
		{"zero_id", map[string]any{"ids": []int64{0, n1.ID, n2.ID}}},
		{"negative_id", map[string]any{"ids": []int64{-5, n1.ID, n2.ID}}},
	}
	for _, tc := range badBodies {
		t.Run("400_"+tc.name, func(t *testing.T) {
			rr := doReq(http.MethodPut, "/api/nodes/reorder", tc.body)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("%s: expected 400, got %d body=%s", tc.name, rr.Code, rr.Body.String())
			}
		})
	}

	// 3. 409 冲突：缺少节点 / 多出不存在节点，均不得改库
	for _, tc := range []struct {
		name string
		ids  []int64
	}{
		{"missing_one", []int64{n1.ID, n2.ID}},
		{"extra_unknown", []int64{n1.ID, n2.ID, n3ID, 99999}},
		{"replaced_unknown", []int64{n1.ID, n2.ID, 99999}},
	} {
		t.Run("409_"+tc.name, func(t *testing.T) {
			rr := doReq(http.MethodPut, "/api/nodes/reorder", map[string]any{"ids": tc.ids})
			if rr.Code != http.StatusConflict {
				t.Fatalf("%s: expected 409, got %d body=%s", tc.name, rr.Code, rr.Body.String())
			}
			if !strings.Contains(rr.Body.String(), "服务器列表已变化，请刷新后重新排序") {
				t.Fatalf("%s: expected Chinese conflict message, got %s", tc.name, rr.Body.String())
			}
		})
	}

	// 4. 顺序没变时：返回 200 updated=0，不写库也不写审计
	rrNoop := doReq(http.MethodPut, "/api/nodes/reorder", map[string]any{"ids": []int64{n1.ID, n2.ID, n3ID}})
	if rrNoop.Code != http.StatusOK {
		t.Fatalf("noop reorder: %d %s", rrNoop.Code, rrNoop.Body.String())
	}
	var noopResp struct {
		OK      bool `json:"ok"`
		Updated int  `json:"updated"`
	}
	if err := json.Unmarshal(rrNoop.Body.Bytes(), &noopResp); err != nil || !noopResp.OK || noopResp.Updated != 0 {
		t.Fatalf("noop reorder unexpected resp: %s", rrNoop.Body.String())
	}
	allAuditsBefore, err := st.ListAuditLogs(ctx, 50, 0)
	if err != nil {
		t.Fatalf("ListAuditLogs before: %v", err)
	}
	for _, a := range allAuditsBefore {
		if a.Action == "node.reorder" {
			t.Fatalf("noop reorder must not write audit log, got %+v", a)
		}
	}

	// 5. 正常重排为 [n3, n1, n2]
	wantOrder := []int64{n3ID, n1.ID, n2.ID}
	rrOK := doReq(http.MethodPut, "/api/nodes/reorder", map[string]any{"ids": wantOrder})
	if rrOK.Code != http.StatusOK {
		t.Fatalf("reorder ok: %d %s", rrOK.Code, rrOK.Body.String())
	}
	var okResp struct {
		OK      bool `json:"ok"`
		Updated int  `json:"updated"`
	}
	if err := json.Unmarshal(rrOK.Body.Bytes(), &okResp); err != nil || !okResp.OK || okResp.Updated != 3 {
		t.Fatalf("reorder unexpected resp: %s", rrOK.Body.String())
	}

	// 验证 GET /api/nodes 按新顺序返回，且 sort=1..3、revision/applied_rev 不变
	rrList := doReq(http.MethodGet, "/api/nodes", nil)
	if rrList.Code != http.StatusOK {
		t.Fatalf("GET /api/nodes: %d %s", rrList.Code, rrList.Body.String())
	}
	var listResp struct {
		Nodes []struct {
			ID         int64 `json:"id"`
			Sort       int   `json:"sort"`
			Revision   int64 `json:"revision"`
			AppliedRev int64 `json:"applied_rev"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(rrList.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode nodes list: %v", err)
	}
	if len(listResp.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(listResp.Nodes))
	}
	for i, wantID := range wantOrder {
		got := listResp.Nodes[i]
		if got.ID != wantID || got.Sort != i+1 {
			t.Fatalf("pos %d: got id=%d sort=%d, want id=%d sort=%d", i, got.ID, got.Sort, wantID, i+1)
		}
		prev := beforeRev[got.ID]
		if got.Revision != prev[0] || got.AppliedRev != prev[1] {
			t.Fatalf("node %d revision changed: got (%d,%d), want (%d,%d)", got.ID, got.Revision, got.AppliedRev, prev[0], prev[1])
		}
	}

	// 不写逐节点变更历史
	afterHist, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{ObjectType: "node", Limit: 50})
	if err != nil {
		t.Fatalf("ListConfigHistory after: %v", err)
	}
	if len(afterHist) != beforeHistTotal {
		t.Fatalf("node reorder must not write per-node config history: before=%d after=%d", beforeHistTotal, len(afterHist))
	}

	// 写一条 node.reorder 审计（含 count）
	allAuditsAfter, err := st.ListAuditLogs(ctx, 50, 0)
	if err != nil {
		t.Fatalf("ListAuditLogs after: %v", err)
	}
	var reorderAudits []store.AuditLog
	for _, a := range allAuditsAfter {
		if a.Action == "node.reorder" {
			reorderAudits = append(reorderAudits, a)
		}
	}
	if len(reorderAudits) != 1 || !strings.Contains(reorderAudits[0].DetailJSON, `"count":3`) {
		t.Fatalf("expected 1 node.reorder audit with count=3, got %+v", reorderAudits)
	}

	// 6. 排序后再新建节点，应排在最后（sort = 4）
	rrCreate4 := doReq(http.MethodPost, "/api/nodes", map[string]any{
		"name":    "node-delta",
		"address": "198.51.100.4",
	})
	if rrCreate4.Code != http.StatusCreated {
		t.Fatalf("POST /api/nodes 4th: %d %s", rrCreate4.Code, rrCreate4.Body.String())
	}
	afterCreate4, err := st.ListNodes(ctx)
	if err != nil {
		t.Fatalf("ListNodes after 4th: %v", err)
	}
	if len(afterCreate4) != 4 || afterCreate4[3].Name != "node-delta" || afterCreate4[3].Sort != 4 {
		t.Fatalf("expected new node-delta at last position with sort=4, got %+v", afterCreate4[3])
	}

	// 期间新增节点后，用旧 3 节点列表提交应返回 409
	rrStale := doReq(http.MethodPut, "/api/nodes/reorder", map[string]any{"ids": wantOrder})
	if rrStale.Code != http.StatusConflict {
		t.Fatalf("stale reorder after node creation: expected 409, got %d", rrStale.Code)
	}
}

func TestNodeSort_DoesNotAffectSubscriptionOutput(t *testing.T) {
	ctx := context.Background()
	srv, st, _ := newR2BarrierTestServer(t)
	cookie := r2LoginCookie(t, srv, "adminpass")

	// 创建 2 个节点 + 各 1 个 socks5 入站 + 1 个套餐 + 1 个用户
	nA, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "sub-node-a", Address: "198.51.100.21", TokenHash: "hash-sub-a"})
	if err != nil {
		t.Fatalf("create nA: %v", err)
	}
	nB, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "sub-node-b", Address: "198.51.100.22", TokenHash: "hash-sub-b"})
	if err != nil {
		t.Fatalf("create nB: %v", err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: nA.ID, Tag: "socks-a", Name: "Alpha", Protocol: "socks5",
		Listen: "::", Port: 21001, SettingsJSON: "{}", Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create inbA: %v", err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: nB.ID, Tag: "socks-b", Name: "Beta", Protocol: "socks5",
		Listen: "::", Port: 21002, SettingsJSON: "{}", Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create inbB: %v", err)
	}
	allSNs, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil || len(allSNs) < 2 {
		t.Fatalf("ListSubNodes: len=%d err=%v", len(allSNs), err)
	}
	var snIDs []int64
	for _, sn := range allSNs {
		snIDs = append(snIDs, sn.ID)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name:       "sub-plan",
		SubNodeIDs: snIDs,
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{
		Name:      "sub-user",
		UUID:      "00000000-0000-4000-8000-000000000001",
		SocksUser: "socks-sub-001",
		SocksPass: "pass-sub-001",
		SubToken:  "subtok-nodesort-001",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: user.ID,
		PlanID: plan.ID,
	}, nil); err != nil {
		t.Fatalf("CreateUserPlan: %v", err)
	}

	fetchSub := func() string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/sub/"+user.SubToken, nil)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /sub: %d %s", rr.Code, rr.Body.String())
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rr.Body.String()))
		if err != nil {
			return rr.Body.String()
		}
		return string(raw)
	}

	beforeSub := fetchSub()
	if !strings.Contains(beforeSub, "198.51.100.21") || !strings.Contains(beforeSub, "198.51.100.22") {
		t.Fatalf("unexpected initial sub content: %s", beforeSub)
	}

	// 颠倒服务器节点顺序：[nB, nA]
	var body bytes.Buffer
	_ = json.NewEncoder(&body).Encode(map[string]any{"ids": []int64{nB.ID, nA.ID}})
	req := httptest.NewRequest(http.MethodPut, "/api/nodes/reorder", &body)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /api/nodes/reorder: %d %s", rr.Code, rr.Body.String())
	}

	afterSub := fetchSub()
	if afterSub != beforeSub {
		t.Fatalf("node reorder must not change subscription output!\nbefore:\n%s\nafter:\n%s", beforeSub, afterSub)
	}
}
