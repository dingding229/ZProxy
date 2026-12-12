package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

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

// TestN14_AccessControlCapabilityAndDegradedNodeStatus 验证 N14：
//  1. 严格模式下，未声明 CapAccessControlStrict 能力的旧版 Agent 节点在节点列表/详情中展示为 degraded + access_control_degraded=true，
//     且出现在 GET /api/settings 的 access_control_degraded_nodes 中；
//  2. 声明了 CapAccessControlStrict 的新版节点展示为 strict + access_control_degraded=false，不出现在降级列表；
//  3. 未曾连接过的节点（LastSeenAt=0 且不在线）不触发设置页降级告警；
//  4. 切换全局模式为 remote_dns_compat 后，所有节点展示为 remote_dns_compat 且无降级告警。
func TestN14_AccessControlCapabilityAndDegradedNodeStatus(t *testing.T) {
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

	legacyNode, err := st.CreateNode(ctx, "legacy-node", "198.51.100.11", "hash-legacy")
	if err != nil {
		t.Fatalf("CreateNode legacy: %v", err)
	}
	if err := st.UpdateNodeHello(ctx, legacyNode.ID, "0.0.18", "{}", 1700000000); err != nil {
		t.Fatalf("UpdateNodeHello legacy: %v", err)
	}
	if err := st.UpdateNodeCapabilities(ctx, legacyNode.ID, []string{wire.CapAccessStats}); err != nil {
		t.Fatalf("UpdateNodeCapabilities legacy: %v", err)
	}

	modernNode, err := st.CreateNode(ctx, "modern-node", "198.51.100.12", "hash-modern")
	if err != nil {
		t.Fatalf("CreateNode modern: %v", err)
	}
	if err := st.UpdateNodeHello(ctx, modernNode.ID, "1.0.0", "{}", 1700000000); err != nil {
		t.Fatalf("UpdateNodeHello modern: %v", err)
	}
	if err := st.UpdateNodeCapabilities(ctx, modernNode.ID, []string{wire.CapAccessStats, wire.CapAccessControlStrict}); err != nil {
		t.Fatalf("UpdateNodeCapabilities modern: %v", err)
	}

	// 未曾连接过的节点不应污染设置页降级列表
	if _, err := st.CreateNode(ctx, "never-seen-node", "198.51.100.13", "hash-unseen"); err != nil {
		t.Fatalf("CreateNode never-seen: %v", err)
	}

	type nodeResp struct {
		ID                         int64  `json:"id"`
		Name                       string `json:"name"`
		AccessControlDesiredMode   string `json:"access_control_desired_mode"`
		AccessControlCapable       bool   `json:"access_control_capable"`
		AccessControlAppliedMode   string `json:"access_control_applied_mode"`
		AccessControlAppliedRev    int64  `json:"access_control_applied_rev"`
		AccessControlEffectiveMode string `json:"access_control_effective_mode"`
		AccessControlDegraded      bool   `json:"access_control_degraded"`
	}

	// 1. 节点详情校验（R4-M05：节点离线缺实时确认证据时，applied_mode 必须显示 unknown，同时保留 desired 与 capable）
	rr := doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d", legacyNode.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET legacy node: %d %s", rr.Code, rr.Body.String())
	}
	var gotLegacy nodeResp
	if err := json.Unmarshal(rr.Body.Bytes(), &gotLegacy); err != nil {
		t.Fatalf("decode legacy node: %v", err)
	}
	if gotLegacy.AccessControlDesiredMode != wire.AccessControlModeStrict ||
		gotLegacy.AccessControlCapable ||
		gotLegacy.AccessControlAppliedMode != "unknown" ||
		!gotLegacy.AccessControlDegraded {
		t.Fatalf("offline legacy node = %+v, want desired=strict capable=false applied=unknown degraded=true", gotLegacy)
	}

	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d", modernNode.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET modern node: %d %s", rr.Code, rr.Body.String())
	}
	var gotModern nodeResp
	if err := json.Unmarshal(rr.Body.Bytes(), &gotModern); err != nil {
		t.Fatalf("decode modern node: %v", err)
	}
	if gotModern.AccessControlDesiredMode != wire.AccessControlModeStrict ||
		!gotModern.AccessControlCapable ||
		gotModern.AccessControlAppliedMode != "unknown" ||
		gotModern.AccessControlDegraded {
		t.Fatalf("offline modern node = %+v, want desired=strict capable=true applied=unknown degraded=false", gotModern)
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
	if !byName["legacy-node"].AccessControlDegraded || byName["legacy-node"].AccessControlAppliedMode != "unknown" {
		t.Fatalf("list legacy-node = %+v, want degraded=true applied=unknown", byName["legacy-node"])
	}
	if byName["modern-node"].AccessControlDegraded || !byName["modern-node"].AccessControlCapable || byName["modern-node"].AccessControlAppliedMode != "unknown" {
		t.Fatalf("list modern-node = %+v, want capable=true applied=unknown", byName["modern-node"])
	}

	// 3. 设置页降级节点与未知节点提示校验
	rr = doJSON(http.MethodGet, "/api/settings", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/settings: %d %s", rr.Code, rr.Body.String())
	}
	var setResp struct {
		AccessControlMode          string   `json:"access_control_mode"`
		AccessControlDegradedNodes []string `json:"access_control_degraded_nodes"`
		AccessControlUnknownNodes  []string `json:"access_control_unknown_nodes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &setResp); err != nil {
		t.Fatalf("decode /api/settings: %v", err)
	}
	if len(setResp.AccessControlDegradedNodes) != 1 || setResp.AccessControlDegradedNodes[0] != "legacy-node" {
		t.Fatalf("access_control_degraded_nodes = %v, want [legacy-node]", setResp.AccessControlDegradedNodes)
	}
	if len(setResp.AccessControlUnknownNodes) != 1 || setResp.AccessControlUnknownNodes[0] != "modern-node" {
		t.Fatalf("access_control_unknown_nodes = %v, want [modern-node]", setResp.AccessControlUnknownNodes)
	}

	// 4. 切换全局模式为 remote_dns_compat 后不再降级
	rr = doJSON(http.MethodPut, "/api/settings", map[string]any{"access_control_mode": wire.AccessControlModeRemoteDNSCompat})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings compat: %d %s", rr.Code, rr.Body.String())
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &setResp); err != nil {
		t.Fatalf("decode updated /api/settings: %v", err)
	}
	if len(setResp.AccessControlDegradedNodes) != 0 {
		t.Fatalf("in remote_dns_compat mode, access_control_degraded_nodes = %v, want empty", setResp.AccessControlDegradedNodes)
	}

	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d", legacyNode.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET legacy node in compat mode: %d %s", rr.Code, rr.Body.String())
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &gotLegacy); err != nil {
		t.Fatalf("decode legacy node in compat mode: %v", err)
	}
	if gotLegacy.AccessControlDesiredMode != wire.AccessControlModeRemoteDNSCompat || gotLegacy.AccessControlDegraded {
		t.Fatalf("legacy node in compat mode got desired=%q degraded=%v, want remote_dns_compat/false", gotLegacy.AccessControlDesiredMode, gotLegacy.AccessControlDegraded)
	}
}
