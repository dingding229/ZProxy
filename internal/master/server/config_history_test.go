package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestV9DConfigHistoryAndRollback(t *testing.T) {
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

	// 1. 验证对象类型列表与可插拔注册（一行注册 V9C access_rule）
	customCalled := false
	srv.RegisterHistoryType(server.HistoryTypeSpec{
		Type:  "access_rule",
		Label: "访问规则",
		Restore: func(_ context.Context, objectID string, _ json.RawMessage) (server.HistoryRestoreResult, error) {
			customCalled = true
			return server.HistoryRestoreResult{ObjectID: objectID}, nil
		},
	})
	rr := doJSON(http.MethodGet, "/api/config-history/types", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/config-history/types: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"access_rule"`) || !strings.Contains(rr.Body.String(), `"inbound"`) {
		t.Fatalf("missing expected types: %s", rr.Body.String())
	}

	// 2. 创建节点 -> 创建入站 -> 修改端口 -> 查看 diff -> 回滚端口 -> 验证端口恢复与新历史记录
	rr = doJSON(http.MethodPost, "/api/nodes", map[string]any{
		"name":    "v9d-node",
		"address": "203.0.113.50",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", rr.Code, rr.Body.String())
	}
	var nodeResp struct {
		Node struct {
			ID int64 `json:"id"`
		} `json:"node"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &nodeResp)
	nodeID := nodeResp.Node.ID

	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":      "socks-v9d",
		"name":     "Socks V9D",
		"protocol": wire.ProtoSocks5,
		"listen":   "::",
		"port":     12001,
		"settings": map[string]any{},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create inbound: %d %s", rr.Code, rr.Body.String())
	}
	var inbResp struct {
		ID   int64 `json:"id"`
		Port int   `json:"port"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &inbResp)

	// 修改端口 12001 -> 12002
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/inbounds/%d", inbResp.ID), map[string]any{
		"port": 12002,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("update inbound port: %d %s", rr.Code, rr.Body.String())
	}

	// 查询该入站的历史列表
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/config-history?object_type=inbound&object_id=%d", inbResp.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list inbound history: %d %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Items []struct {
			ID     int64  `json:"id"`
			Action string `json:"action"`
		} `json:"items"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &listResp)
	if len(listResp.Items) != 2 || listResp.Items[0].Action != "update" || listResp.Items[1].Action != "create" {
		t.Fatalf("unexpected inbound history items: %+v", listResp.Items)
	}
	updateHistID := listResp.Items[0].ID

	// 查看单条 diff
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/config-history/%d", updateHistID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get history diff: %d %s", rr.Code, rr.Body.String())
	}
	var detailResp struct {
		Diff []server.JSONDiffEntry `json:"diff"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &detailResp)
	foundPortDiff := false
	for _, d := range detailResp.Diff {
		if d.Path == "port" && d.Kind == "changed" {
			foundPortDiff = true
		}
	}
	if !foundPortDiff {
		t.Fatalf("expected port diff, got %+v", detailResp.Diff)
	}

	// 制造端口冲突（占用 12001）-> 回滚应返回 409 port_conflict
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":      "socks-conflict",
		"name":     "Socks Conflict",
		"protocol": wire.ProtoSocks5,
		"listen":   "::",
		"port":     12001,
		"settings": map[string]any{},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create conflict inbound: %d %s", rr.Code, rr.Body.String())
	}
	var conflictInb struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &conflictInb)

	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/config-history/%d/rollback", updateHistID), map[string]any{"target": "before"})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 port_conflict on rollback, got %d %s", rr.Code, rr.Body.String())
	}

	// 删除冲突入站后再回滚 -> 端口恢复为 12001
	rr = doJSON(http.MethodDelete, fmt.Sprintf("/api/inbounds/%d", conflictInb.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete conflict inbound: %d %s", rr.Code, rr.Body.String())
	}

	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/config-history/%d/rollback", updateHistID), map[string]any{"target": "before"})
	if rr.Code != http.StatusOK {
		t.Fatalf("rollback inbound: %d %s", rr.Code, rr.Body.String())
	}
	gotInb, err := st.GetInbound(ctx, inbResp.ID)
	if err != nil {
		t.Fatalf("GetInbound after rollback: %v", err)
	}
	if gotInb.Port != 12001 {
		t.Fatalf("expected port 12001 after rollback, got %d", gotInb.Port)
	}
	// 验证回滚本身产生了 rollback 类型的历史记录
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/config-history?object_type=inbound&object_id=%d", inbResp.ID), nil)
	_ = json.Unmarshal(rr.Body.Bytes(), &listResp)
	if len(listResp.Items) != 3 || listResp.Items[0].Action != "rollback" {
		t.Fatalf("expected rollback history record, got %+v", listResp.Items)
	}

	// 3. 转发删除 -> 回滚重建
	relayNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "relay-hist", Address: "203.0.113.88", TokenHash: "tok-relay-hist"})
	if err != nil {
		t.Fatalf("CreateNode relay-hist: %v", err)
	}
	rr = doJSON(http.MethodPost, "/api/forwards", map[string]any{
		"node_id":          relayNode.ID,
		"name":             "fwd-v9d",
		"listen":           "::",
		"port":             13001,
		"network":          "tcp",
		"relay_inbound_id": inbResp.ID,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create forward: %d %s", rr.Code, rr.Body.String())
	}
	var fwdResp struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &fwdResp)

	rr = doJSON(http.MethodDelete, fmt.Sprintf("/api/forwards/%d", fwdResp.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete forward: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/config-history?object_type=forward&object_id=%d", fwdResp.ID), nil)
	_ = json.Unmarshal(rr.Body.Bytes(), &listResp)
	if len(listResp.Items) < 1 || listResp.Items[0].Action != "delete" {
		t.Fatalf("expected delete history for forward, got %+v", listResp.Items)
	}
	delHistID := listResp.Items[0].ID

	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/config-history/%d/rollback", delHistID), map[string]any{"target": "before"})
	if rr.Code != http.StatusOK {
		t.Fatalf("rollback deleted forward: %d %s", rr.Code, rr.Body.String())
	}
	var rbFwdResp struct {
		OK        bool   `json:"ok"`
		ObjectID  string `json:"object_id"`
		Recreated bool   `json:"recreated"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &rbFwdResp)
	if !rbFwdResp.OK || !rbFwdResp.Recreated {
		t.Fatalf("expected recreated forward, got %+v", rbFwdResp)
	}
	newFwdID, _ := strconv.ParseInt(rbFwdResp.ObjectID, 10, 64)
	recreatedFwd, err := st.GetForward(ctx, newFwdID)
	if err != nil {
		t.Fatalf("GetForward recreated %d: %v", newFwdID, err)
	}
	if recreatedFwd.Name != "fwd-v9d" || recreatedFwd.Port != 13001 {
		t.Fatalf("unexpected recreated forward: %+v", recreatedFwd)
	}

	// 4. 敏感字段保留：出站密码脱敏且回滚其他字段时保留原密码
	rr = doJSON(http.MethodPost, "/api/outbounds", map[string]any{
		"name": "ob-socks-v9d",
		"type": wire.OutboundTypeSocks5,
		"settings": map[string]any{
			"server":   "198.51.100.1",
			"port":     1080,
			"username": "u1",
			"password": "secret-password-v9d",
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create outbound: %d %s", rr.Code, rr.Body.String())
	}
	var obResp struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &obResp)

	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/outbounds/%d", obResp.ID), map[string]any{
		"name": "ob-socks-v9d-renamed",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("update outbound name: %d %s", rr.Code, rr.Body.String())
	}

	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/config-history?object_type=outbound&object_id=%d", obResp.ID), nil)
	if strings.Contains(rr.Body.String(), "secret-password-v9d") {
		t.Fatalf("outbound password leaked in history API: %s", rr.Body.String())
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &listResp)
	obUpdHistID := listResp.Items[0].ID

	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/config-history/%d/rollback", obUpdHistID), map[string]any{"target": "before"})
	if rr.Code != http.StatusOK {
		t.Fatalf("rollback outbound: %d %s", rr.Code, rr.Body.String())
	}
	obAfter, err := st.GetOutbound(ctx, obResp.ID)
	if err != nil {
		t.Fatalf("GetOutbound after rollback: %v", err)
	}
	if obAfter.Name != "ob-socks-v9d" {
		t.Fatalf("expected outbound name restored to ob-socks-v9d, got %q", obAfter.Name)
	}
	if strings.Contains(obAfter.SettingsJSON, store.RedactedPrefix) {
		t.Fatalf("rollback overwrote outbound secret with redacted placeholder: %s", obAfter.SettingsJSON)
	}

	// 5. 系统设置变更与回滚
	rr = doJSON(http.MethodPut, "/api/settings", map[string]any{
		"timezone": "UTC",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("put settings: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPut, "/api/settings", map[string]any{
		"timezone": "Asia/Tokyo",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("put settings 2: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, "/api/config-history?object_type=setting&object_id=global", nil)
	_ = json.Unmarshal(rr.Body.Bytes(), &listResp)
	if len(listResp.Items) < 2 {
		t.Fatalf("expected setting history entries, got %+v", listResp.Items)
	}
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/config-history/%d/rollback", listResp.Items[0].ID), map[string]any{"target": "before"})
	if rr.Code != http.StatusOK {
		t.Fatalf("rollback setting: %d %s", rr.Code, rr.Body.String())
	}
	tz, _ := st.GetSetting(ctx, "timezone")
	if tz != "UTC" {
		t.Fatalf("expected timezone restored to UTC, got %q", tz)
	}

	// 6. 验证自定义插拔类型能被回滚路由调度
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	customHistID, err := store.RecordConfigHistoryTx(ctx, tx, store.ConfigHistoryInput{
		ObjectType: "access_rule",
		ObjectID:   "99",
		ObjectName: "block-example",
		Action:     store.HistoryActionUpdate,
		Before:     map[string]any{"pattern": "example.com", "action": "block"},
		After:      map[string]any{"pattern": "example.org", "action": "log"},
	})
	if err != nil {
		t.Fatalf("RecordConfigHistoryTx custom: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit custom history: %v", err)
	}
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/config-history/%d/rollback", customHistID), map[string]any{"target": "before"})
	if rr.Code != http.StatusOK || !customCalled {
		t.Fatalf("expected custom pluggable type rollback to succeed, code=%d called=%v body=%s", rr.Code, customCalled, rr.Body.String())
	}
}
