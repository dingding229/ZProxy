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

// TestR2_11_AccessControlModeSettingAndRollback 验证 R2-11 全链路：
// 1. 默认 access_control_mode 为 strict，BuildAccessRulesApply 默认下发 strict；
// 2. PUT /api/settings 支持切换为 remote_dns_compat 并拒绝非法值，且 BuildAccessRulesApply 立即反映；
// 3. 通过 /api/config-history/{id}/rollback 可将 access_control_mode 回滚回 strict。
func TestR2_11_AccessControlModeSettingAndRollback(t *testing.T) {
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

	// 1. 默认严格模式
	rr := doJSON(http.MethodGet, "/api/settings", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/settings: %d %s", rr.Code, rr.Body.String())
	}
	var got struct {
		AccessControlMode string `json:"access_control_mode"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if got.AccessControlMode != wire.AccessControlModeStrict {
		t.Fatalf("default access_control_mode = %q, want %q", got.AccessControlMode, wire.AccessControlModeStrict)
	}
	apply0, err := st.BuildAccessRulesApply(ctx)
	if err != nil {
		t.Fatalf("BuildAccessRulesApply: %v", err)
	}
	if apply0.AccessControlMode != wire.AccessControlModeStrict {
		t.Fatalf("default apply.AccessControlMode = %q, want %q", apply0.AccessControlMode, wire.AccessControlModeStrict)
	}

	// 2. 非法值应返回 400
	rr = doJSON(http.MethodPut, "/api/settings", map[string]any{"access_control_mode": "invalid_mode"})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid access_control_mode, got %d %s", rr.Code, rr.Body.String())
	}

	// 3. 显式开启 remote_dns_compat
	rr = doJSON(http.MethodPut, "/api/settings", map[string]any{"access_control_mode": wire.AccessControlModeRemoteDNSCompat})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings remote_dns_compat: %d %s", rr.Code, rr.Body.String())
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode updated settings: %v", err)
	}
	if got.AccessControlMode != wire.AccessControlModeRemoteDNSCompat {
		t.Fatalf("updated access_control_mode = %q, want %q", got.AccessControlMode, wire.AccessControlModeRemoteDNSCompat)
	}
	apply1, err := st.BuildAccessRulesApply(ctx)
	if err != nil {
		t.Fatalf("BuildAccessRulesApply after update: %v", err)
	}
	if apply1.AccessControlMode != wire.AccessControlModeRemoteDNSCompat {
		t.Fatalf("apply1.AccessControlMode = %q, want %q", apply1.AccessControlMode, wire.AccessControlModeRemoteDNSCompat)
	}

	// 4. 再切回 strict 后，查询 setting 历史并回滚到 remote_dns_compat，再回滚回 strict
	rr = doJSON(http.MethodGet, "/api/config-history?object_type=setting&limit=10", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/config-history: %d %s", rr.Code, rr.Body.String())
	}
	var histResp struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &histResp); err != nil {
		t.Fatalf("decode history: %v", err)
	}
	if len(histResp.Items) == 0 {
		t.Fatalf("expected at least 1 setting config history entry")
	}
	histID := histResp.Items[0].ID

	// 回滚该条将 access_control_mode 从 "" 改为 remote_dns_compat 的变更 -> 应恢复回 strict
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/config-history/%d/rollback", histID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST rollback: %d %s", rr.Code, rr.Body.String())
	}
	apply2, err := st.BuildAccessRulesApply(ctx)
	if err != nil {
		t.Fatalf("BuildAccessRulesApply after rollback: %v", err)
	}
	if apply2.AccessControlMode != wire.AccessControlModeStrict {
		t.Fatalf("after rollback apply2.AccessControlMode = %q, want %q", apply2.AccessControlMode, wire.AccessControlModeStrict)
	}
}

// TestAccessControlNodeStatus 验证访问控制模式状态展示：
//  1. 严格模式下，离线节点缺实时确认证据，节点列表/详情展示 applied_mode=unknown，且出现在 GET /api/settings 的 access_control_unknown_nodes；
//  2. 未曾连接过的节点（LastSeenAt=0 且不在线）不触发设置页未知告警；
//  3. 切换全局模式为 remote_dns_compat 后，节点 desired_mode 正确更新为 remote_dns_compat。
func TestAccessControlNodeStatus(t *testing.T) {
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

	seenNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "seen-node", Address: "198.51.100.12", TokenHash: "hash-seen"})
	if err != nil {
		t.Fatalf("CreateNode seen: %v", err)
	}
	if err := st.UpdateNodeHello(ctx, seenNode.ID, "1.0.0", "{}", 1700000000); err != nil {
		t.Fatalf("UpdateNodeHello seen: %v", err)
	}

	// 未曾连接过的节点不应污染设置页未知列表
	if _, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "never-seen-node", Address: "198.51.100.13", TokenHash: "hash-unseen"}); err != nil {
		t.Fatalf("CreateNode never-seen: %v", err)
	}

	type nodeResp struct {
		ID                         int64  `json:"id"`
		Name                       string `json:"name"`
		AccessControlDesiredMode   string `json:"access_control_desired_mode"`
		AccessControlAppliedMode   string `json:"access_control_applied_mode"`
		AccessControlAppliedRev    int64  `json:"access_control_applied_rev"`
		AccessControlEffectiveMode string `json:"access_control_effective_mode"`
	}

	// 1. 节点详情校验（节点离线缺实时确认证据时，applied_mode 必须显示 unknown）
	rr := doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d", seenNode.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET seen node: %d %s", rr.Code, rr.Body.String())
	}
	var gotSeen nodeResp
	if err := json.Unmarshal(rr.Body.Bytes(), &gotSeen); err != nil {
		t.Fatalf("decode seen node: %v", err)
	}
	if gotSeen.AccessControlDesiredMode != wire.AccessControlModeStrict ||
		gotSeen.AccessControlAppliedMode != "unknown" {
		t.Fatalf("offline seen node = %+v, want desired=strict applied=unknown", gotSeen)
	}

	// 2. 节点列表校验
	rr = doJSON(http.MethodGet, "/api/nodes", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/nodes: %d %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Nodes []nodeResp `json:"nodes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode /api/nodes: %v", err)
	}
	byName := map[string]nodeResp{}
	for _, item := range listResp.Nodes {
		byName[item.Name] = item
	}
	if byName["seen-node"].AccessControlAppliedMode != "unknown" {
		t.Fatalf("list seen-node = %+v, want applied=unknown", byName["seen-node"])
	}

	// 3. 设置页未知节点提示校验
	rr = doJSON(http.MethodGet, "/api/settings", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/settings: %d %s", rr.Code, rr.Body.String())
	}
	var setResp struct {
		AccessControlMode         string   `json:"access_control_mode"`
		AccessControlUnknownNodes []string `json:"access_control_unknown_nodes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &setResp); err != nil {
		t.Fatalf("decode /api/settings: %v", err)
	}
	if len(setResp.AccessControlUnknownNodes) != 1 || setResp.AccessControlUnknownNodes[0] != "seen-node" {
		t.Fatalf("access_control_unknown_nodes = %v, want [seen-node]", setResp.AccessControlUnknownNodes)
	}

	// 4. 切换全局模式为 remote_dns_compat
	rr = doJSON(http.MethodPut, "/api/settings", map[string]any{"access_control_mode": wire.AccessControlModeRemoteDNSCompat})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings compat: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d", seenNode.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET seen node in compat mode: %d %s", rr.Code, rr.Body.String())
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &gotSeen); err != nil {
		t.Fatalf("decode seen node in compat mode: %v", err)
	}
	if gotSeen.AccessControlDesiredMode != wire.AccessControlModeRemoteDNSCompat {
		t.Fatalf("seen node in compat mode got desired=%q, want remote_dns_compat", gotSeen.AccessControlDesiredMode)
	}
}
