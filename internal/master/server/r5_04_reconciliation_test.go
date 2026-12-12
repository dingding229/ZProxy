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

// TestR5_04_TrafficReconciliationAPIAndAudit 验证 R5-04 + R6-04 待对账查询、受控补记（含双向 skip_plan_charge 覆盖持久化与回读一致）、拒绝、重复审批 409 及审计日志闭环。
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
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "plan-rec-api", QuotaBytes: 1 << 30, PeriodKind: store.PeriodMonthly, ResetDay: 1,
		CountMode: store.CountModeBoth, Multiplier: 1.0, InboundIDs: []int64{inb.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	loc := st.LoadTimezone(ctx)
	sampleAt := time.Date(2026, 6, 15, 10, 20, 0, 0, loc).Unix()
	up, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u1.ID, PlanID: plan.ID, StartsAt: sampleAt - 7200, Priority: 100,
	}, loc)
	if err != nil {
		t.Fatal(err)
	}

	// 写入 3 条待对账记录：
	// - recSkipOverrideTrue：原始 skip_plan_charge=false，审批时覆盖为 true（仅记明细、不扣套餐）
	// - recSkipOverrideFalse：原始 skip_plan_charge=true，审批时覆盖为 false（补记明细并扣套餐）
	// - rule_hit：拒绝
	if err := st.InsertTrafficScopeReconciliations(ctx, []store.TrafficScopeReconciliation{
		{
			NodeID:         node.ID,
			Seq:            21,
			Kind:           store.ReconciliationKindTrafficItem,
			SampleAt:       sampleAt,
			InboundTag:     inb.Tag,
			UserID:         u1.ID,
			UpBytes:        2500,
			DownBytes:      7500,
			Reason:         store.ReconciliationReasonLegacyUnknownGrantStart,
			SkipPlanCharge: false,
		},
		{
			NodeID:         node.ID,
			Seq:            22,
			Kind:           store.ReconciliationKindTrafficItem,
			SampleAt:       sampleAt,
			InboundTag:     inb.Tag,
			UserID:         u1.ID,
			UpBytes:        1000,
			DownBytes:      3000,
			Reason:         store.ReconciliationReasonLegacyUnknownGrantStart,
			SkipPlanCharge: true,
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
	if listResp.Total != 3 || len(listResp.Items) != 3 {
		t.Fatalf("expected 3 pending reconciliations, got total=%d len=%d", listResp.Total, len(listResp.Items))
	}

	var recOrigFalseID, recOrigTrueID, ruleID int64
	for _, it := range listResp.Items {
		switch {
		case it.Kind == store.ReconciliationKindTrafficItem && !it.SkipPlanCharge:
			recOrigFalseID = it.ID
		case it.Kind == store.ReconciliationKindTrafficItem && it.SkipPlanCharge:
			recOrigTrueID = it.ID
		case it.Kind == store.ReconciliationKindRuleHit:
			ruleID = it.ID
		}
	}
	if recOrigFalseID == 0 || recOrigTrueID == 0 || ruleID == 0 {
		t.Fatalf("failed to locate all 3 reconciliation IDs: %+v", listResp.Items)
	}

	// 2. 方向一（false -> true 覆盖）：审批不扣套餐，POST 响应与重新查询均须为 skip_plan_charge=true，且套餐用量保持 0
	res = doAdmin(http.MethodPost, fmt.Sprintf("/api/traffic/reconciliations/%d/approve", recOrigFalseID), map[string]any{
		"note":             "仅补明细不扣套餐",
		"skip_plan_charge": true,
	})
	if res.Code != http.StatusOK {
		t.Fatalf("POST approve (false->true) status=%d body=%s", res.Code, res.Body.String())
	}
	var approved1 store.TrafficScopeReconciliation
	if err := json.Unmarshal(res.Body.Bytes(), &approved1); err != nil {
		t.Fatal(err)
	}
	if !approved1.SkipPlanCharge {
		t.Fatalf("R6-04: POST response expected skip_plan_charge=true, got false")
	}
	// 重复审批必须返回 409
	res = doAdmin(http.MethodPost, fmt.Sprintf("/api/traffic/reconciliations/%d/approve", recOrigFalseID), nil)
	if res.Code != http.StatusConflict {
		t.Fatalf("duplicate approve (recOrigFalseID) expected 409, got %d body=%s", res.Code, res.Body.String())
	}
	// 实际套餐用量必须为 0
	gotUP, err := st.GetUserPlan(ctx, up.ID, sampleAt, loc)
	if err != nil {
		t.Fatal(err)
	}
	if gotUP.UsedBytes != 0 {
		t.Fatalf("R6-04: expected user_plan used_bytes=0 when skip_plan_charge overridden to true, got %d", gotUP.UsedBytes)
	}

	// 3. 方向二（true -> false 覆盖）：审批强制补扣套餐，POST 响应与重新查询均须为 skip_plan_charge=false，且套餐用量增加 4000
	res = doAdmin(http.MethodPost, fmt.Sprintf("/api/traffic/reconciliations/%d/approve", recOrigTrueID), map[string]any{
		"note":             "强制补扣套餐",
		"skip_plan_charge": false,
	})
	if res.Code != http.StatusOK {
		t.Fatalf("POST approve (true->false) status=%d body=%s", res.Code, res.Body.String())
	}
	var approved2 store.TrafficScopeReconciliation
	if err := json.Unmarshal(res.Body.Bytes(), &approved2); err != nil {
		t.Fatal(err)
	}
	if approved2.SkipPlanCharge {
		t.Fatalf("R6-04: POST response expected skip_plan_charge=false, got true")
	}
	// 重复审批必须返回 409 且不重复扣费
	res = doAdmin(http.MethodPost, fmt.Sprintf("/api/traffic/reconciliations/%d/approve", recOrigTrueID), nil)
	if res.Code != http.StatusConflict {
		t.Fatalf("duplicate approve (recOrigTrueID) expected 409, got %d body=%s", res.Code, res.Body.String())
	}

	// 重新通过列表 API 回读已审批记录，校验持久化字段与实际扣费完全一致（旧代码此处 recOrigFalseID 回读为 false、recOrigTrueID 回读为 true）
	res = doAdmin(http.MethodGet, fmt.Sprintf("/api/traffic/reconciliations?status=approved&node_id=%d", node.ID), nil)
	if res.Code != http.StatusOK {
		t.Fatalf("GET approved reconciliations status=%d body=%s", res.Code, res.Body.String())
	}
	if err := json.Unmarshal(res.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Total != 2 || len(listResp.Items) != 2 {
		t.Fatalf("expected 2 approved reconciliations, got total=%d len=%d", listResp.Total, len(listResp.Items))
	}
	byID := make(map[int64]store.TrafficScopeReconciliation, 2)
	for _, it := range listResp.Items {
		byID[it.ID] = it
	}
	if !byID[recOrigFalseID].SkipPlanCharge {
		t.Fatalf("R6-04 violated: persisted readback for recOrigFalseID=%d has skip_plan_charge=false, want true", recOrigFalseID)
	}
	if byID[recOrigTrueID].SkipPlanCharge {
		t.Fatalf("R6-04 violated: persisted readback for recOrigTrueID=%d has skip_plan_charge=true, want false", recOrigTrueID)
	}

	// 核对实际 traffic_hourly 与 user_plan_usage：
	// traffic_hourly = (2500+1000, 7500+3000) = (3500, 10500)；user_plan_usage = 1000+3000 = 4000
	var gotUp, gotDown int64
	if err := st.DB.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(up),0), COALESCE(SUM(down),0) FROM traffic_hourly WHERE user_id = ? AND inbound_id = ?`,
		u1.ID, inb.ID,
	).Scan(&gotUp, &gotDown); err != nil {
		t.Fatal(err)
	}
	if gotUp != 3500 || gotDown != 10500 {
		t.Fatalf("traffic_hourly=(%d,%d), want (3500,10500)", gotUp, gotDown)
	}
	gotUP, err = st.GetUserPlan(ctx, up.ID, sampleAt, loc)
	if err != nil {
		t.Fatal(err)
	}
	if gotUP.UsedBytes != 4000 {
		t.Fatalf("R6-04: user_plan used_bytes=%d, want 4000", gotUP.UsedBytes)
	}

	// 4. 受控拒绝 rule_hit
	res = doAdmin(http.MethodPost, fmt.Sprintf("/api/traffic/reconciliations/%d/reject", ruleID), map[string]any{
		"note": "确认越权丢弃",
	})
	if res.Code != http.StatusOK {
		t.Fatalf("POST reject status=%d body=%s", res.Code, res.Body.String())
	}

	// 5. pending 归零，且审计日志包含 approve 与 reject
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
	var approveCount, rejectCount int
	for _, l := range logs {
		switch l.Action {
		case "traffic.reconciliation.approve":
			approveCount++
		case "traffic.reconciliation.reject":
			rejectCount++
		}
	}
	if approveCount != 2 || rejectCount != 1 {
		t.Fatalf("expected 2 approve and 1 reject audit logs, got approve=%d reject=%d", approveCount, rejectCount)
	}
}
