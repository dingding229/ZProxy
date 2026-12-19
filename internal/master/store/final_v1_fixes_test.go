package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// B-M11: DeleteNodeWithAffected 递归收集并同事务递增跨节点中转节点 revision。
func TestBM11_DeleteNodeBumpsRelayNodesRevision(t *testing.T) {
	ctx := context.Background()
	st := openAuditTestStore(t)

	nLanding, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "landing", Address: "10.0.0.1", TokenHash: "tok-1"})
	if err != nil {
		t.Fatal(err)
	}
	nRelay1, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "relay1", Address: "10.0.0.2", TokenHash: "tok-2"})
	if err != nil {
		t.Fatal(err)
	}
	nRelay2, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "relay2", Address: "10.0.0.3", TokenHash: "tok-3"})
	if err != nil {
		t.Fatal(err)
	}

	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID:   nLanding.ID,
		Name:     "vless-1",
		Protocol: "vless",
		Listen:   "0.0.0.0",
		Port:     10443,
		Enabled:  true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fwd1, err := st.CreateForward(ctx, Forward{
		NodeID:      nRelay1.ID,
		Name:        "r1",
		Listen:      "0.0.0.0",
		Port:        20443,
		TargetsJSON: `[{"host":"10.0.0.1","port":10443,"weight":1}]`,
		Network:     "tcp",
		Enabled:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, `UPDATE forwards SET relay_inbound_id = ? WHERE id = ?`, inb.ID, fwd1.ID); err != nil {
		t.Fatal(err)
	}
	fwd2, err := st.CreateForward(ctx, Forward{
		NodeID:      nRelay2.ID,
		Name:        "r2",
		Listen:      "0.0.0.0",
		Port:        30443,
		TargetsJSON: `[{"host":"10.0.0.2","port":20443,"weight":1}]`,
		Network:     "tcp",
		Enabled:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, `UPDATE forwards SET relay_inbound_id = ?, relay_forward_id = ? WHERE id = ?`, inb.ID, fwd1.ID, fwd2.ID); err != nil {
		t.Fatal(err)
	}

	r1Before, _ := st.GetNode(ctx, nRelay1.ID)
	r2Before, _ := st.GetNode(ctx, nRelay2.ID)

	affected, err := st.DeleteNodeWithAffected(ctx, nLanding.ID)
	if err != nil {
		t.Fatalf("DeleteNodeWithAffected: %v", err)
	}
	if len(affected) != 2 {
		t.Fatalf("expected 2 affected relay nodes, got %v", affected)
	}
	r1After, _ := st.GetNode(ctx, nRelay1.ID)
	r2After, _ := st.GetNode(ctx, nRelay2.ID)
	if r1After.Revision <= r1Before.Revision || r2After.Revision <= r2Before.Revision {
		t.Fatalf("B-M11: expected relay node revisions bumped: r1 %d->%d, r2 %d->%d",
			r1Before.Revision, r1After.Revision, r2Before.Revision, r2After.Revision)
	}
}

// B-M12: SetUserPlanDisabled 与 DeleteUserPlan 必须在单事务内递增受影响节点 revision 并校验 RowsAffected。
func TestBM12_DeleteAndDisableUserPlanBumpRevisionInTx(t *testing.T) {
	ctx := context.Background()
	st := openAuditTestStore(t)

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "bm12-node", Address: "10.0.1.1", TokenHash: "tok-bm12"})
	if err != nil {
		t.Fatal(err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID:   node.ID,
		Name:     "ib-bm12",
		Protocol: "vless",
		Listen:   "0.0.0.0",
		Port:     11443,
		Enabled:  true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := st.CreatePlan(ctx, Plan{
		Name:         "BM12Plan",
		QuotaBytes:   10 << 30,
		PeriodKind:   PeriodMonthly,
		ResetDay:     1,
		CountMode:    CountModeBoth,
		Multiplier:   1,
		DurationDays: 30,
		SubNodeIDs:   mustSubNodeIDsForInbounds(t, st, inb.ID),
	})
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, User{Name: "bm12-u", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u.ID, PlanID: plan.ID}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	getRev := func() int64 {
		n, err := st.GetNode(ctx, node.ID)
		if err != nil {
			t.Fatal(err)
		}
		return n.Revision
	}

	r0 := getRev()
	if _, _, _, err := st.SetUserPlanDisabled(ctx, up.ID, true, Now(), time.UTC); err != nil {
		t.Fatal(err)
	}
	r1 := getRev()
	if r1 <= r0 {
		t.Fatalf("B-M12: SetUserPlanDisabled did not bump node revision: %d -> %d", r0, r1)
	}

	if _, _, err := st.DeleteUserPlan(ctx, up.ID); err != nil {
		t.Fatal(err)
	}
	r2 := getRev()
	if r2 <= r1 {
		t.Fatalf("B-M12: DeleteUserPlan did not bump node revision: %d -> %d", r1, r2)
	}
	if _, _, err := st.DeleteUserPlan(ctx, up.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on second DeleteUserPlan, got %v", err)
	}
}

// B-L05: SaveIPBlockRevision 单调递增，乱序写入较小版本不得倒退水位。
func TestBL05_SaveIPBlockRevisionMonotonic(t *testing.T) {
	ctx := context.Background()
	st := openAuditTestStore(t)

	if err := st.SaveIPBlockRevision(ctx, 200); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveIPBlockRevision(ctx, 150); err != nil {
		t.Fatal(err)
	}
	if got := st.LoadIPBlockRevision(ctx); got != 200 {
		t.Fatalf("B-L05: SaveIPBlockRevision regressed: got %d, want 200", got)
	}
	if err := st.SaveIPBlockRevision(ctx, 500); err != nil {
		t.Fatal(err)
	}
	if got := st.LoadIPBlockRevision(ctx); got != 500 {
		t.Fatalf("expected 500, got %d", got)
	}
}

// B-L06: ListInboundsByNode 与 ListAllInbounds 批量回填 UserPorts 结果正确。
func TestBL06_ListInboundsBatchHydrate(t *testing.T) {
	ctx := context.Background()
	st := openAuditTestStore(t)

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "bl06-node", Address: "10.0.2.1", TokenHash: "tok-bl06"})
	if err != nil {
		t.Fatal(err)
	}
	u1, err := st.CreateUser(ctx, makeAudit2User("bl06-u1"))
	if err != nil {
		t.Fatal(err)
	}
	u2, err := st.CreateUser(ctx, makeAudit2User("bl06-u2"))
	if err != nil {
		t.Fatal(err)
	}
	ib1, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: node.ID, Tag: "ib1", Name: "ib1", Protocol: "snell", Listen: "0.0.0.0", Port: 0,
		SettingsJSON: `{"port_range_start":32100,"port_range_end":32110}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ib2, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: node.ID, Tag: "ib2", Name: "ib2", Protocol: "trojan", Listen: "0.0.0.0", Port: 12002, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := st.CreatePlan(ctx, Plan{
		Name: "bl06-plan", PeriodKind: PeriodNone, CountMode: CountModeBoth, Multiplier: 1,
		SubNodeIDs: mustSubNodeIDsForInbounds(t, st, ib1.ID),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u1.ID, PlanID: plan.ID}, time.UTC); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u2.ID, PlanID: plan.ID}, time.UTC); err != nil {
		t.Fatal(err)
	}

	byNode, err := st.ListInboundsByNode(ctx, node.ID)
	if err != nil || len(byNode) != 2 {
		t.Fatalf("ListInboundsByNode: err=%v len=%d", err, len(byNode))
	}
	if byNode[0].ID != ib1.ID || len(byNode[0].UserPorts) != 2 {
		t.Fatalf("expected ib1 with 2 user_ports, got %+v", byNode[0])
	}
	if byNode[1].ID != ib2.ID || len(byNode[1].UserPorts) != 0 {
		t.Fatalf("expected ib2 with 0 user_ports, got %+v", byNode[1])
	}

	all, err := st.ListAllInbounds(ctx, 0, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("ListAllInbounds: err=%v len=%d", err, len(all))
	}
	if len(all[0].UserPorts) != 2 || len(all[1].UserPorts) != 0 {
		t.Fatalf("unexpected hydrated user_ports in ListAllInbounds: %+v", all)
	}
}

// R2-18: 批量换套餐不保留旧有效期时，若目标模板天数导致到期时间超过 2100-12-31，必须返回 ErrLimitExceeded 且不删除旧实例。
func TestR218_ChangeUserPlansEnforcesMaxExpiry2100(t *testing.T) {
	ctx := context.Background()
	st := openAuditTestStore(t)

	u, err := st.CreateUser(ctx, User{Name: "r218-u", Enabled: true, SubToken: "tok-r218"})
	if err != nil {
		t.Fatal(err)
	}
	fromPlan, err := st.CreatePlan(ctx, Plan{
		Name: "from-plan", QuotaBytes: 10 << 30, PeriodKind: PeriodMonthly, ResetDay: 1,
		CountMode: CountModeBoth, Multiplier: 1, DurationDays: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	// 36500 天在当前时间（2026+）下计算出的到期日将超过 2100-12-31
	longPlan, err := st.CreatePlan(ctx, Plan{
		Name: "long-plan", QuotaBytes: 10 << 30, PeriodKind: PeriodMonthly, ResetDay: 1,
		CountMode: CountModeBoth, Multiplier: 1, DurationDays: 36500,
	})
	if err != nil {
		t.Fatal(err)
	}
	nowUnix := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).Unix()
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
		UserID: u.ID, PlanID: fromPlan.ID, StartsAt: nowUnix,
	}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := CalcChangedPlanExpiry([]UserPlan{up}, longPlan, false, nowUnix); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("R2-18: expected ErrLimitExceeded from CalcChangedPlanExpiry, got %v", err)
	}
	if _, _, err := st.ChangeUserPlans(ctx, u.ID, []UserPlan{up}, longPlan, false, nowUnix, time.UTC); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("R2-18: expected ErrLimitExceeded from ChangeUserPlans, got %v", err)
	}
	// 旧实例必须仍存在（未误删）
	if _, err := st.GetUserPlan(ctx, up.ID, nowUnix, time.UTC); err != nil {
		t.Fatalf("R2-18: old user_plan should remain intact after rejected ChangeUserPlans, got %v", err)
	}
}
