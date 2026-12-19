package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestChangeUserPlansTxRereadAndBump(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "batch.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n1", Address: "1.1.1.1", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	ib, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: node.ID, Tag: "ss-1", Protocol: "shadowsocks", Listen: "0.0.0.0", Port: 10001, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	pFrom, err := st.CreatePlan(ctx, Plan{
		Name: "from-plan", QuotaBytes: 10 << 30, PeriodKind: PeriodMonthly, DurationDays: 30, SubNodeIDs: mustSubNodeIDsForInbounds(t, st, ib.ID),
	})
	if err != nil {
		t.Fatalf("create from plan: %v", err)
	}
	pTo, err := st.CreatePlan(ctx, Plan{
		Name: "to-plan", QuotaBytes: 20 << 30, PeriodKind: PeriodMonthly, DurationDays: 30, SubNodeIDs: mustSubNodeIDsForInbounds(t, st, ib.ID),
	})
	if err != nil {
		t.Fatalf("create to plan: %v", err)
	}
	u, err := st.CreateUser(ctx, User{
		Name: "alice", UUID: "u-a", SSKey: "s-a", SubToken: "t-a", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	nowUnix := int64(1_700_000_000)
	origExp := nowUnix + 10*86400
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
		UserID: u.ID, PlanID: pFrom.ID, StartsAt: nowUnix, ExpiresAt: &origExp, Priority: 50,
	}, time.UTC)
	if err != nil {
		t.Fatalf("assign from plan: %v", err)
	}

	// 模拟单用户接口在 ChangeUserPlans 事务前并发续期了原套餐
	renewedExp := origExp + 30*86400
	if _, _, err := st.RenewUserPlanWithExpiry(ctx, up.ID, 30, nil, nowUnix, time.UTC); err != nil {
		t.Fatalf("concurrent renew: %v", err)
	}
	nodeBefore, err := st.GetNode(ctx, node.ID)
	if err != nil {
		t.Fatalf("get node before: %v", err)
	}

	// 传入旧快照 up（ExpiresAt 仍为 origExp），ChangeUserPlans 应在事务内重读最新 expires_at 并递增节点 revision
	created, affected, err := st.ChangeUserPlans(ctx, u.ID, []UserPlan{up}, pTo, true, nowUnix, time.UTC)
	if err != nil {
		t.Fatalf("ChangeUserPlans: %v", err)
	}
	if created.ExpiresAt != renewedExp {
		t.Fatalf("expected keepExpiry to preserve concurrent renewal %d, got %d", renewedExp, created.ExpiresAt)
	}
	if len(affected) != 1 || affected[0] != node.ID {
		t.Fatalf("expected affected=[%d], got %v", node.ID, affected)
	}
	nodeAfter, err := st.GetNode(ctx, node.ID)
	if err != nil {
		t.Fatalf("get node after: %v", err)
	}
	if nodeAfter.Revision <= nodeBefore.Revision {
		t.Fatalf("expected node revision bumped in tx: before=%d after=%d", nodeBefore.Revision, nodeAfter.Revision)
	}

	// 若原套餐已被并发删除，再次调用 ChangeUserPlans 必须返回 ErrNotFound 且不凭空开通
	if _, _, err := st.ChangeUserPlans(ctx, u.ID, []UserPlan{up}, pTo, true, nowUnix, time.UTC); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound when fromPlan already gone, got %v", err)
	}

	// 若用户已同时拥有目标套餐，必须返回 ErrUserPlanConflict
	upFrom2, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
		UserID: u.ID, PlanID: pFrom.ID, StartsAt: nowUnix, ExpiresAt: &origExp, Priority: 50,
	}, time.UTC)
	if err != nil {
		t.Fatalf("re-assign from plan: %v", err)
	}
	if _, _, err := st.ChangeUserPlans(ctx, u.ID, []UserPlan{upFrom2}, pTo, true, nowUnix, time.UTC); !errors.Is(err, ErrUserPlanConflict) {
		t.Fatalf("expected ErrUserPlanConflict when target plan already exists, got %v", err)
	}
}

func TestBatchPlanMutationsBumpRevisionInTx(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "batch2.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n1", Address: "1.1.1.1", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	ib, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: node.ID, Tag: "ss-1", Protocol: "shadowsocks", Listen: "0.0.0.0", Port: 10002, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	plan, err := st.CreatePlan(ctx, Plan{
		Name: "p1", QuotaBytes: 10 << 30, PeriodKind: PeriodMonthly, DurationDays: 30, SubNodeIDs: mustSubNodeIDsForInbounds(t, st, ib.ID),
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	u, err := st.CreateUser(ctx, User{
		Name: "bob", UUID: "u-b", SSKey: "s-b", SubToken: "t-b", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	nowUnix := int64(1_700_000_000)
	exp := nowUnix + 10*86400
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
		UserID: u.ID, PlanID: plan.ID, StartsAt: nowUnix, ExpiresAt: &exp, Priority: 100,
	}, time.UTC)
	if err != nil {
		t.Fatalf("assign plan: %v", err)
	}

	getRev := func() int64 {
		n, err := st.GetNode(ctx, node.ID)
		if err != nil {
			t.Fatalf("get node: %v", err)
		}
		return n.Revision
	}

	r0 := getRev()
	if _, affected, err := st.BatchRenewUserPlans(ctx, []UserPlan{up}, 5, nowUnix, time.UTC); err != nil || len(affected) != 1 {
		t.Fatalf("BatchRenewUserPlans: affected=%v err=%v", affected, err)
	}
	r1 := getRev()
	if r1 <= r0 {
		t.Fatalf("renew did not bump node revision: %d -> %d", r0, r1)
	}

	if _, affected, err := st.BatchAddUserPlanTraffic(ctx, []UserPlan{up}, 1<<30, nowUnix, time.UTC); err != nil || len(affected) != 1 {
		t.Fatalf("BatchAddUserPlanTraffic: affected=%v err=%v", affected, err)
	}
	r2 := getRev()
	if r2 <= r1 {
		t.Fatalf("add traffic did not bump node revision: %d -> %d", r1, r2)
	}

	if _, affected, err := st.BatchResetUserPlanUsage(ctx, []UserPlan{up}, nowUnix, time.UTC); err != nil || len(affected) != 1 {
		t.Fatalf("BatchResetUserPlanUsage: affected=%v err=%v", affected, err)
	}
	r3 := getRev()
	if r3 <= r2 {
		t.Fatalf("reset usage did not bump node revision: %d -> %d", r2, r3)
	}
}
