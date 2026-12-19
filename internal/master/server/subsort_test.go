package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
	"zproxy/internal/wire"
)

// TestSubSort_CrossServerReorderAndHiddenPlanValidation 覆盖 SUBSORT 核心行为：
// 1. 跨服务器 reorder 后，sort 连续规范化（10, 20, 30），套餐 sub_node_ids 与订阅输出严格按全局顺序；
// 2. 创建/更新套餐时新增隐藏订阅节点返回 400 和中文错误；
// 3. 原已绑定的订阅节点在被隐藏后：更新套餐其他字段仍允许保留，但不会出现在用户订阅中；解绑后不可重新勾选。
func TestSubSort_CrossServerReorderAndHiddenPlanValidation(t *testing.T) {
	srv, st, cookie := newAudit4Server(t)
	ctx := context.Background()

	hkNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo HK", Address: "10.10.1.1", TokenHash: "tok-subsort-hk"})
	if err != nil {
		t.Fatalf("create hk node: %v", err)
	}
	jpNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo JP", Address: "10.10.2.2", TokenHash: "tok-subsort-jp"})
	if err != nil {
		t.Fatalf("create jp node: %v", err)
	}

	hkInb1, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: hkNode.ID, Tag: "hk-s5-1", Name: "HK 1", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 19101, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create hk inb1: %v", err)
	}
	hkInb2, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: hkNode.ID, Tag: "hk-s5-2", Name: "HK 2", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 19102, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create hk inb2: %v", err)
	}
	jpInb1, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: jpNode.ID, Tag: "jp-s5-1", Name: "JP 1", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 19201, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create jp inb1: %v", err)
	}

	allSN, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil || len(allSN) != 3 {
		t.Fatalf("list sub_nodes: err=%v len=%d", err, len(allSN))
	}
	var hkSN1, hkSN2, jpSN1 store.SubNode
	for _, sn := range allSN {
		switch sn.InboundID {
		case hkInb1.ID:
			hkSN1 = sn
		case hkInb2.ID:
			hkSN2 = sn
		case jpInb1.ID:
			jpSN1 = sn
		}
	}

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. 跨服务器 reorder：将 JP 节点移到最前，故意传入非连续 sort 值（5, 37, 99），验证后端规范化为 10, 20, 30
	rec := doJSON(http.MethodPut, "/api/sub-nodes/reorder", map[string]any{
		"items": []map[string]any{
			{"id": jpSN1.ID, "sort": 5},
			{"id": hkSN2.ID, "sort": 37},
			{"id": hkSN1.ID, "sort": 99},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("reorder status=%d body=%s", rec.Code, rec.Body.String())
	}

	reordered, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil || len(reordered) != 3 {
		t.Fatalf("list after reorder: err=%v len=%d", err, len(reordered))
	}
	wantIDs := []int64{jpSN1.ID, hkSN2.ID, hkSN1.ID}
	wantSorts := []int{10, 20, 30}
	for i := range wantIDs {
		if reordered[i].ID != wantIDs[i] || reordered[i].Sort != wantSorts[i] {
			t.Fatalf("sub_nodes[%d] = (id=%d, sort=%d), want (id=%d, sort=%d)",
				i, reordered[i].ID, reordered[i].Sort, wantIDs[i], wantSorts[i])
		}
	}

	// 创建包含全部 3 个节点的套餐，验证 plan.sub_node_ids 与订阅输出均按全局顺序 [JP, HK2, HK1]
	rec = doJSON(http.MethodPost, "/api/plans", map[string]any{
		"name":         "subsort-plan",
		"quota_bytes":  0,
		"period_kind":  "none",
		"count_mode":   "both",
		"multiplier":   1.0,
		"duration_days": 0,
		"sub_node_ids": []int64{hkSN1.ID, hkSN2.ID, jpSN1.ID},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plan status=%d body=%s", rec.Code, rec.Body.String())
	}
	var createdPlan store.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &createdPlan); err != nil {
		t.Fatalf("decode created plan: %v", err)
	}
	for i, wantID := range wantIDs {
		if createdPlan.SubNodeIDs[i] != wantID {
			t.Fatalf("plan.SubNodeIDs[%d] = %d, want %d (full=%v)", i, createdPlan.SubNodeIDs[i], wantID, createdPlan.SubNodeIDs)
		}
	}

	user, err := st.CreateUser(ctx, store.User{
		Name: "subsort-user", Enabled: true, SubToken: "tok-subsort-u1",
		UUID: "uuid-subsort-u1", SocksUser: "su", SocksPass: "sp",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: user.ID, PlanID: createdPlan.ID,
	}, time.UTC); err != nil {
		t.Fatalf("bind plan: %v", err)
	}

	nodes, err := subscription.BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(nodes))
	}
	wantPorts := []int{19201, 19102, 19101}
	for i, wp := range wantPorts {
		if nodes[i].Port != wp {
			t.Fatalf("subscription node[%d].Port = %d, want %d (order: %+v)", i, nodes[i].Port, wp, nodes)
		}
	}

	// 2. 隐藏 hkSN2：
	//    (a) 已绑定了 hkSN2 的套餐在订阅中不再输出 hkSN2
	//    (b) 原已绑定 hkSN2 的套餐更新其他字段（保留 hkSN2）应成功
	//    (c) 新建套餐包含隐藏节点 hkSN2 应返回 400 + 中文错误信息
	hide := false
	if _, err := st.UpdateSubNode(ctx, hkSN2.ID, &hide, nil, nil); err != nil {
		t.Fatalf("hide hkSN2: %v", err)
	}

	nodesAfterHide, err := subscription.BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser after hide: %v", err)
	}
	if len(nodesAfterHide) != 2 || nodesAfterHide[0].Port != 19201 || nodesAfterHide[1].Port != 19101 {
		t.Fatalf("expected [19201, 19101] after hiding hkSN2, got %+v", nodesAfterHide)
	}

	// 原已绑定 hkSN2 的套餐更新名称且保留 hkSN2：应成功
	rec = doJSON(http.MethodPut, "/api/plans/"+strconv.FormatInt(createdPlan.ID, 10), map[string]any{
		"name":         "subsort-plan-renamed",
		"sub_node_ids": []int64{jpSN1.ID, hkSN2.ID, hkSN1.ID},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update plan keeping already-bound hidden sub_node should succeed, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 新建套餐勾选隐藏节点 hkSN2：应返回 400 + 中文错误
	rec = doJSON(http.MethodPost, "/api/plans", map[string]any{
		"name":          "subsort-plan-bad",
		"quota_bytes":   0,
		"period_kind":   "none",
		"count_mode":    "both",
		"multiplier":    1.0,
		"duration_days": 0,
		"sub_node_ids":  []int64{hkSN2.ID},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("create plan with hidden sub_node: status=%d, want 400, body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "已隐藏") {
		t.Fatalf("expected Chinese hidden error message, got: %s", rec.Body.String())
	}

	// 取消勾选 hkSN2 后保存应成功，再尝试重新勾选 hkSN2 应返回 400
	rec = doJSON(http.MethodPut, "/api/plans/"+strconv.FormatInt(createdPlan.ID, 10), map[string]any{
		"sub_node_ids": []int64{jpSN1.ID, hkSN1.ID},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("uncheck hidden sub_node should succeed, got %d body=%s", rec.Code, rec.Body.String())
	}
	rec = doJSON(http.MethodPut, "/api/plans/"+strconv.FormatInt(createdPlan.ID, 10), map[string]any{
		"sub_node_ids": []int64{jpSN1.ID, hkSN2.ID, hkSN1.ID},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("re-adding hidden sub_node should fail with 400, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "已隐藏") {
		t.Fatalf("expected Chinese hidden error message on re-add, got: %s", rec.Body.String())
	}
}
