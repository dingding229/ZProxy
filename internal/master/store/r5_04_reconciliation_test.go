package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/wire"
)

// TestR5_04_StoreReconciliationApproveRejectAndIdempotency 验证：
// 1. IngestTrafficReportFullWithNetAndReconciliations 与 last_traffic_seq 原子提交且重复 seq 幂等不重复落盘待对账；
// 2. ApproveTrafficScopeReconciliation 受控补记明细与套餐用量，二次审批返回 ErrConflict 不重复扣费；
// 3. RejectTrafficScopeReconciliation 标记拒绝且不入账。
func TestR5_04_StoreReconciliationApproveRejectAndIdempotency(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "r5_04_store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "n-r504", "203.0.113.54", "tok-r504")
	if err != nil {
		t.Fatal(err)
	}
	u1, err := st.CreateUser(ctx, User{
		Name: "r504-u1", UUID: "11111111-1111-1111-1111-111111115401", SubToken: "tok-5401", SocksUser: "u5401", SocksPass: "p", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	inb, err := st.CreateInbound(ctx, Inbound{
		NodeID: node.ID, Name: "inb-r504", Tag: "inb-r504", Protocol: wire.ProtoSocks5, Port: 15401, Enabled: true, SettingsJSON: `{}`,
	}, []int64{u1.ID})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := st.CreatePlan(ctx, Plan{
		Name: "plan-r504", QuotaBytes: 1 << 30, PeriodKind: PeriodMonthly, ResetDay: 1, CountMode: CountModeBoth, Multiplier: 1.0,
		InboundIDs: []int64{inb.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	sampleAt := time.Date(2026, 6, 10, 14, 15, 0, 0, time.UTC).Unix()
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
		UserID: u1.ID, PlanID: plan.ID, StartsAt: sampleAt - 7200, Priority: 100,
	}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	recs := []TrafficScopeReconciliation{
		{
			NodeID:     node.ID,
			Seq:        7,
			Kind:       ReconciliationKindTrafficItem,
			SampleAt:   sampleAt,
			InboundTag: inb.Tag,
			UserID:     u1.ID,
			UpBytes:    1200,
			DownBytes:  3400,
			Reason:     ReconciliationReasonLegacyUnknownGrantStart,
			Status:     ReconciliationStatusPending,
		},
		{
			NodeID:   node.ID,
			Seq:      7,
			Kind:     ReconciliationKindRuleHit,
			SampleAt: sampleAt,
			RuleID:   999,
			Hits:     5,
			Reason:   ReconciliationReasonLegacyUnknownGrantStart,
			Status:   ReconciliationStatusPending,
		},
	}

	applied, _, _, _, _, err := st.IngestTrafficReportFullWithNetAndReconciliations(
		ctx, node.ID, 7, sampleAt, nil, nil, nil, nil, nil, nil, recs, sampleAt+10, false, time.UTC, nil,
	)
	if err != nil || !applied {
		t.Fatalf("ingest with reconciliations: applied=%v err=%v", applied, err)
	}
	// 重复 seq=7 幂等跳过，不得重复插入待对账记录
	applied2, _, _, _, _, err := st.IngestTrafficReportFullWithNetAndReconciliations(
		ctx, node.ID, 7, sampleAt, nil, nil, nil, nil, nil, nil, recs, sampleAt+10, false, time.UTC, nil,
	)
	if err != nil || applied2 {
		t.Fatalf("duplicate seq should not apply: applied=%v err=%v", applied2, err)
	}

	list, total, err := st.ListTrafficScopeReconciliations(ctx, TrafficScopeReconciliationFilter{Status: ReconciliationStatusPending})
	if err != nil || total != 2 || len(list) != 2 {
		t.Fatalf("list pending: total=%d len=%d err=%v", total, len(list), err)
	}

	var trafficRecID, ruleRecID int64
	for _, r := range list {
		if r.Kind == ReconciliationKindTrafficItem {
			trafficRecID = r.ID
		} else {
			ruleRecID = r.ID
		}
	}

	// 审批补记 traffic_item
	approved, err := st.ApproveTrafficScopeReconciliation(ctx, trafficRecID, "admin", "核对通过", nil, time.UTC)
	if err != nil {
		t.Fatalf("approve traffic reconciliation: %v", err)
	}
	if approved.Status != ReconciliationStatusApproved || approved.ResolvedBy != "admin" {
		t.Fatalf("unexpected approved record: %+v", approved)
	}
	// 再次审批返回 ErrConflict，绝不重复扣费
	if _, err := st.ApproveTrafficScopeReconciliation(ctx, trafficRecID, "admin", "重复", nil, time.UTC); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate approve, got %v", err)
	}

	// 校验 traffic_hourly 与 user_plan_usage 均已准确补记 1200 + 3400 = 4600
	var gotUp, gotDown int64
	if err := st.DB.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(up),0), COALESCE(SUM(down),0) FROM traffic_hourly WHERE user_id = ? AND inbound_id = ?`,
		u1.ID, inb.ID,
	).Scan(&gotUp, &gotDown); err != nil {
		t.Fatalf("query traffic_hourly: %v", err)
	}
	if gotUp != 1200 || gotDown != 3400 {
		t.Fatalf("traffic_hourly=(%d,%d), want (1200,3400)", gotUp, gotDown)
	}
	gotUP, err := st.GetUserPlan(ctx, up.ID, sampleAt, time.UTC)
	if err != nil {
		t.Fatalf("GetUserPlan: %v", err)
	}
	if gotUP.UsedBytes != 4600 {
		t.Fatalf("user_plan used_bytes=%d, want 4600", gotUP.UsedBytes)
	}

	// 拒绝 rule_hit
	rejected, err := st.RejectTrafficScopeReconciliation(ctx, ruleRecID, "admin", "确认越权")
	if err != nil {
		t.Fatalf("reject rule reconciliation: %v", err)
	}
	if rejected.Status != ReconciliationStatusRejected {
		t.Fatalf("unexpected rejected record: %+v", rejected)
	}
	if _, err := st.ApproveTrafficScopeReconciliation(ctx, ruleRecID, "admin", "", nil, time.UTC); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict approving rejected record, got %v", err)
	}
}
