package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
	"time"

	"github.com/pressly/goose/v3"

	"zproxy/internal/wire"
	"zproxy/migrations"
)

// TestR5_04_Migration00058RemediatesLegacy00055AndReconciliations 验证 R5-04（旧代码必败）：
// 1. 已经执行过旧版 00055（以正值 granted_at、revision=0 回填）的库升级到 00058 后，旧回填行被纠正为负哨兵；
//    同时不影响正常线上 SyncNodeIssuedScopes 写入的 revision > 0 区间；
// 2. traffic_scope_reconciliations 表及索引在 Up/Down/重 Up 中行为正确。
func TestR5_04_Migration00058RemediatesLegacy00055AndReconciliations(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "mig_58.db")
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	sub, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		t.Fatalf("fs.Sub: %v", err)
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, db, sub, goose.WithAllowOutofOrder(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}

	if _, err := p.UpTo(ctx, 57); err != nil {
		t.Fatalf("UpTo 57: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO nodes (id, name, address, token_hash, created_at, updated_at) VALUES (1, 'n1', '1.1.1.1', 'h', 1, 1)`); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	// 模拟旧版 00055 留下的正值回填行（revision=0）与零值回填行，以及一条线上真实下发区间（revision=5）
	if _, err := db.ExecContext(ctx, `
		INSERT INTO node_scope_user_intervals (node_id, inbound_tag, user_id, revision, granted_at, revoked_at) VALUES
		  (1, 'inb-legacy', 10, 0, 1700000000, 0),
		  (1, 'inb-zero',   11, 0, 0,          0),
		  (1, 'inb-live',   12, 5, 1700001000, 0)`); err != nil {
		t.Fatalf("seed user intervals: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO node_scope_rule_intervals (node_id, rule_id, revision, granted_at, revoked_at) VALUES
		  (1, 100, 0, 1700000000, 0),
		  (1, 101, 5, 1700001000, 0)`); err != nil {
		t.Fatalf("seed rule intervals: %v", err)
	}

	if _, err := p.UpTo(ctx, 58); err != nil {
		t.Fatalf("UpTo 58: %v", err)
	}

	checkUser := func(tag string, uid int64, want int64) {
		t.Helper()
		var got int64
		if err := db.QueryRowContext(ctx,
			`SELECT granted_at FROM node_scope_user_intervals WHERE node_id = 1 AND inbound_tag = ? AND user_id = ?`,
			tag, uid,
		).Scan(&got); err != nil {
			t.Fatalf("query user interval %s/%d: %v", tag, uid, err)
		}
		if got != want {
			t.Fatalf("user interval %s/%d granted_at=%d, want %d", tag, uid, got, want)
		}
	}
	checkUser("inb-legacy", 10, -1700000000)
	checkUser("inb-zero", 11, -1)
	checkUser("inb-live", 12, 1700001000)

	var rLegacy, rLive int64
	if err := db.QueryRowContext(ctx, `SELECT granted_at FROM node_scope_rule_intervals WHERE node_id = 1 AND rule_id = 100`).Scan(&rLegacy); err != nil {
		t.Fatalf("query legacy rule interval: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT granted_at FROM node_scope_rule_intervals WHERE node_id = 1 AND rule_id = 101`).Scan(&rLive); err != nil {
		t.Fatalf("query live rule interval: %v", err)
	}
	if rLegacy != -1700000000 || rLive != 1700001000 {
		t.Fatalf("rule intervals got legacy=%d live=%d, want -1700000000 and 1700001000", rLegacy, rLive)
	}

	// 验证 00058 Down 与重 Up
	if _, err := p.DownTo(ctx, 57); err != nil {
		t.Fatalf("DownTo 57: %v", err)
	}
	var tblCnt int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='traffic_scope_reconciliations'`).Scan(&tblCnt); err != nil {
		t.Fatalf("check table dropped: %v", err)
	}
	if tblCnt != 0 {
		t.Fatalf("expected traffic_scope_reconciliations dropped on Down")
	}
	if _, err := p.UpTo(ctx, 58); err != nil {
		t.Fatalf("re-UpTo 58: %v", err)
	}
}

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
