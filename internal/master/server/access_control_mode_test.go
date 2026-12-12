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
