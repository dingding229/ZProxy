package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestR5_04_TrafficReconciliationAPIAndAudit 验证 R5-04 待对账查询、受控补记、拒绝及审计日志闭环。
func TestR5_04_TrafficReconciliationAPIAndAudit(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookies := loginAdminCookies(t, srv)
	ctx := context.Background()

	node, err := st.CreateNode(ctx, "n-rec-api", "203.0.113.58", "tok-rec-api")
	if err != nil {
		t.Fatal(err)
	}
	u1, err := st.CreateUser(ctx, store.User{
		Name: "rec-u1", UUID: "11111111-1111-1111-1111-111111115801", SubToken: "tok-5801", SocksUser: "u5801", SocksPass: "p", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	inb, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node.ID, Name: "inb-rec", Tag: "inb-rec", Protocol: wire.ProtoSocks5, Port: 15801, Enabled: true, SettingsJSON: `{}`,
	}, []int64{u1.ID})
	if err != nil {
		t.Fatal(err)
	}

	sampleAt := time.Date(2026, 6, 15, 10, 20, 0, 0, time.UTC).Unix()
	if err := st.InsertTrafficScopeReconciliations(ctx, []store.TrafficScopeReconciliation{
		{
			NodeID:     node.ID,
			Seq:        21,
			Kind:       store.ReconciliationKindTrafficItem,
			SampleAt:   sampleAt,
			InboundTag: inb.Tag,
			UserID:     u1.ID,
			UpBytes:    2500,
			DownBytes:  7500,
			Reason:     store.ReconciliationReasonLegacyUnknownGrantStart,
		},
		{
			NodeID:   node.ID,
			Seq:      21,
			Kind:     store.ReconciliationKindRuleHit,
			SampleAt: sampleAt,
			RuleID:   77,
			Hits:     9,
			Reason:   store.ReconciliationReasonLegacyUnknownGrantStart,
		},
	}); err != nil {
		t.Fatal(err)
	}

	doAdmin := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. 查询 pending 列表
	res := doAdmin(http.MethodGet, fmt.Sprintf("/api/traffic/reconciliations?status=pending&node_id=%d", node.ID), nil)
	if res.Code != http.StatusOK {
		t.Fatalf("GET reconciliations status=%d body=%s", res.Code, res.Body.String())
	}
	var listResp struct {
		Items []store.TrafficScopeReconciliation `json:"items"`
		Total int                                `json:"total"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Total != 2 || len(listResp.Items) != 2 {
		t.Fatalf("expected 2 pending reconciliations, got total=%d len=%d", listResp.Total, len(listResp.Items))
	}

	var trafficID, ruleID int64
	for _, it := range listResp.Items {
		if it.Kind == store.ReconciliationKindTrafficItem {
			trafficID = it.ID
		} else {
			ruleID = it.ID
		}
	}

	// 2. 受控补记 traffic_item
	res = doAdmin(http.MethodPost, fmt.Sprintf("/api/traffic/reconciliations/%d/approve", trafficID), map[string]any{
		"note": "已核对旧库授权",
	})
	if res.Code != http.StatusOK {
		t.Fatalf("POST approve status=%d body=%s", res.Code, res.Body.String())
	}
	// 重复审批必须返回 409
	res = doAdmin(http.MethodPost, fmt.Sprintf("/api/traffic/reconciliations/%d/approve", trafficID), nil)
	if res.Code != http.StatusConflict {
		t.Fatalf("duplicate approve expected 409, got %d body=%s", res.Code, res.Body.String())
	}

	// 3. 受控拒绝 rule_hit
	res = doAdmin(http.MethodPost, fmt.Sprintf("/api/traffic/reconciliations/%d/reject", ruleID), map[string]any{
		"note": "确认越权丢弃",
	})
	if res.Code != http.StatusOK {
		t.Fatalf("POST reject status=%d body=%s", res.Code, res.Body.String())
	}

	// 4. pending 归零，且审计日志包含 approve 与 reject 两条记录
	res = doAdmin(http.MethodGet, "/api/traffic/reconciliations?status=pending", nil)
	if res.Code != http.StatusOK {
		t.Fatalf("GET pending after resolve status=%d", res.Code)
	}
	if err := json.Unmarshal(res.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Total != 0 {
		t.Fatalf("expected 0 pending after resolve, got %d", listResp.Total)
	}

	logs, err := st.ListAuditLogs(ctx, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	var sawApprove, sawReject bool
	for _, l := range logs {
		if l.Action == "traffic.reconciliation.approve" {
			sawApprove = true
		}
		if l.Action == "traffic.reconciliation.reject" {
			sawReject = true
		}
	}
	if !sawApprove || !sawReject {
		t.Fatalf("expected both approve and reject audit logs, got approve=%v reject=%v", sawApprove, sawReject)
	}
}
