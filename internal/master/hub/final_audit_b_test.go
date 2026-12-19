package hub

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func bindUsersToAllSubNodes(t *testing.T, st *store.Store, userIDs ...int64) {
	t.Helper()
	ctx := context.Background()
	subNodes, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		t.Fatalf("list sub_nodes: %v", err)
	}
	ids := make([]int64, 0, len(subNodes))
	for _, sn := range subNodes {
		ids = append(ids, sn.ID)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{Name: "test-plan", SubNodeIDs: ids})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	for _, uid := range userIDs {
		if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: uid, PlanID: plan.ID}, time.UTC); err != nil {
			t.Fatalf("bind user %d to plan: %v", uid, err)
		}
	}
}

func TestBM05_PushInitialConfigRecordsIssuedScope(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "hub-bm05.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-bm05", Address: "203.0.113.10", TokenHash: "tok-hash-bm05"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	u, err := st.CreateUser(ctx, store.User{
		Name:      "alice",
		UUID:      "11111111-1111-1111-1111-111111111111",
		SubToken:  "sub-bm05",
		SocksUser: "alice",
		SocksPass: "pass1234",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Name:         "socks-1",
		Tag:          "socks-1",
		Protocol:     wire.ProtoSocks5,
		Port:         10800,
		Enabled:      true,
		SettingsJSON: `{}`,
	}, nil); err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	bindUsersToAllSubNodes(t, st, u.ID)

	h := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer h.Close()

	sess := &session{
		hub:    h,
		ctx:    ctx,
		nodeID: node.ID,
		sendCh: make(chan []byte, 8),
	}
	if err := h.pushInitialConfig(ctx, node.ID, sess); err != nil {
		t.Fatalf("pushInitialConfig: %v", err)
	}

	h.reportScopes.mu.Lock()
	ent := h.reportScopes.byNode[node.ID]
	pendingCount := 0
	hasUser := false
	if ent != nil {
		pendingCount = len(ent.pending)
		for _, sc := range ent.pending {
			if _, uok := sc.users[u.ID]; uok {
				hasUser = true
			}
		}
	}
	h.reportScopes.mu.Unlock()

	if pendingCount == 0 || !hasUser {
		t.Fatalf("expected pushInitialConfig to record issued scope in pending (pending=%d hasUser=%v)", pendingCount, hasUser)
	}
}

func TestBM06_OnlineIPPolicyBroadcastResendThrottle(t *testing.T) {
	h := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer h.Close()

	now := time.Unix(1_700_000_000, 0)
	h.now = func() time.Time { return now }

	sess1 := &session{hub: h, ctx: context.Background(), nodeID: 1, sendCh: make(chan []byte, 32), connectedAt: now, lastHeartbeatAt: now}
	sess2 := &session{hub: h, ctx: context.Background(), nodeID: 2, sendCh: make(chan []byte, 32), connectedAt: now, lastHeartbeatAt: now}
	h.mu.Lock()
	h.sessions[1] = sess1
	h.sessions[2] = sess2
	h.mu.Unlock()

	h.onlineIP.mu.Lock()
	h.onlineIP.policyRev = 1
	h.onlineIP.lastPolicy = wire.OnlineIPPolicy{
		Revision: 1,
		Users: []wire.OnlineIPUserPolicy{
			{UserID: 10, MaxOnlineIPs: 1, Action: wire.OnlineIPActionReject, AllowedIPs: []string{"1.1.1.1"}},
		},
	}
	h.onlineIP.nodeAckedRev[1] = 1 // 节点 1 已确认，节点 2 空闲/未确认
	h.onlineIP.mu.Unlock()

	// 首次非强制广播：应向未确认的节点 2 发送一次
	h.broadcastLatestOnlineIPPolicy(false)
	if got := len(sess2.sendCh); got != 1 {
		t.Fatalf("first broadcast: node 2 got %d frames, want 1", got)
	}
	if got := len(sess1.sendCh); got != 0 {
		t.Fatalf("first broadcast: acked node 1 got %d frames, want 0", got)
	}

	// 退避窗口内（10 秒后）再次非强制广播：不得重复轰炸节点 2
	now = now.Add(10 * time.Second)
	h.broadcastLatestOnlineIPPolicy(false)
	h.broadcastLatestOnlineIPPolicy(false)
	if got := len(sess2.sendCh); got != 1 {
		t.Fatalf("within backoff window: node 2 got %d frames, want 1 (throttled)", got)
	}

	// 超过退避间隔后允许重发一次（保持节点心跳在线）
	now = now.Add(onlineIPPolicyResendInterval)
	sess2.mu.Lock()
	sess2.lastHeartbeatAt = now
	sess2.mu.Unlock()
	h.broadcastLatestOnlineIPPolicy(false)
	if got := len(sess2.sendCh); got != 2 {
		t.Fatalf("after backoff window: node 2 got %d frames, want 2", got)
	}
}

func TestR204_ThreeStateScopeCurrentOnlineAndSampleTime(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "hub-r204.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-r204", Address: "203.0.113.20", TokenHash: "tok-r204"})
	if err != nil {
		t.Fatal(err)
	}
	u1, err := st.CreateUser(ctx, store.User{
		Name:      "u1",
		UUID:      "11111111-2222-3333-4444-555555555501",
		SubToken:  "sub-r204-u1",
		SocksUser: "r204u1",
		SocksPass: "pass1",
		Enabled:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	u2, err := st.CreateUser(ctx, store.User{
		Name:      "u2",
		UUID:      "11111111-2222-3333-4444-555555555502",
		SubToken:  "sub-r204-u2",
		SocksUser: "r204u2",
		SocksPass: "pass2",
		Enabled:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1_700_000_000, 0)
	h := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), WithNow(func() time.Time { return now }))
	defer h.Close()

	// 1. 下发 rev=1（含 u1、u2）并确认持久化；随后下发 rev=2（移除 u2）并确认
	h.recordNodeIssuedScope(node.ID, wire.ConfigApply{
		Revision: 1,
		Inbounds: []wire.InboundSpec{{
			Tag:      "inb-1",
			Protocol: wire.ProtoSocks5,
			Users:    []wire.UserCred{{ID: u1.ID, Name: u1.Name}, {ID: u2.ID, Name: u2.Name}},
		}},
	})
	h.confirmNodeAppliedScope(ctx, node.ID, 1)

	h.recordNodeIssuedScope(node.ID, wire.ConfigApply{
		Revision: 2,
		Inbounds: []wire.InboundSpec{{
			Tag:      "inb-1",
			Protocol: wire.ProtoSocks5,
			Users:    []wire.UserCred{{ID: u1.ID, Name: u1.Name}},
		}},
	})
	h.confirmNodeAppliedScope(ctx, node.ID, 2)

	// 2. 实时在线态（rep.Online 与 OnlineIPReport）只接受当前授权：u2 已从 rev=2 移除，即使在 8 天历史中也必须被拒绝；
	// 撤销前产生的历史尾流量（sampleAt <= revokedAt）在 8 天查询保留期内到达仍应放行（R4-H07）。
	sampleBeforeRevoke := now.Unix()
	now = now.Add(2 * time.Hour)
	rep := wire.TrafficReport{
		Time: sampleBeforeRevoke,
		Items: []wire.TrafficItem{
			{UserID: u2.ID, InboundTag: "inb-1", Up: 100, Down: 200}, // 历史尾流量应放行
		},
		Online: []wire.OnlineUser{
			{UserID: u1.ID, Conns: 1},
			{UserID: u2.ID, Conns: 2}, // 实时在线态必须拒绝
		},
	}
	if ok := h.filterTrafficReportForNode(ctx, node.ID, &rep); !ok {
		t.Fatal("expected determinate scope result")
	}
	if len(rep.Items) != 1 || rep.Items[0].UserID != u2.ID {
		t.Fatalf("expected u2 historical trailing traffic kept, got %+v", rep.Items)
	}
	if len(rep.Online) != 1 || rep.Online[0].UserID != u1.ID {
		t.Fatalf("expected removed u2 rejected from real-time Online, got %+v", rep.Online)
	}

	ipRep := wire.OnlineIPReport{
		Users: []wire.OnlineIPUserReport{
			{UserID: u1.ID, IPs: []string{"1.1.1.1"}},
			{UserID: u2.ID, IPs: []string{"2.2.2.2"}},
		},
	}
	if ok := h.filterOnlineIPReportForNode(ctx, node.ID, &ipRep); !ok {
		t.Fatal("expected determinate online IP scope result")
	}
	if len(ipRep.Users) != 1 || ipRep.Users[0].UserID != u1.ID {
		t.Fatalf("expected removed u2 rejected from OnlineIPReport, got %+v", ipRep.Users)
	}

	// 3. 按采样时刻与到达保留期分离核对历史授权区间（R4-H07）：
	// 当前时间在撤销后第 6 天（仍在 8 天查询保留期内），撤销前采样（t0）应允许，而撤销后 1 天的新样本必须拒绝。
	t0 := time.Unix(1_700_000_000, 0)
	now = t0.Add(6 * 24 * time.Hour)
	backfillRep := wire.TrafficReport{
		Time: t0.Unix(),
		Items: []wire.TrafficItem{
			{UserID: u2.ID, InboundTag: "inb-1", Up: 55, Down: 66},
		},
	}
	if ok := h.filterTrafficReportForNode(ctx, node.ID, &backfillRep); !ok {
		t.Fatal("expected determinate result for backfill report")
	}
	if len(backfillRep.Items) != 1 {
		t.Fatalf("expected pre-revoke backfill report arriving within 8d retention to be allowed, got %+v", backfillRep.Items)
	}
	postRevokeRep := wire.TrafficReport{
		Time: t0.Add(24 * time.Hour).Unix(),
		Items: []wire.TrafficItem{
			{UserID: u2.ID, InboundTag: "inb-1", Up: 55, Down: 66},
		},
	}
	if ok := h.filterTrafficReportForNode(ctx, node.ID, &postRevokeRep); !ok {
		t.Fatal("expected determinate result for post-revoke report")
	}
	if len(postRevokeRep.Items) != 0 {
		t.Fatalf("expected post-revoke new sample to be rejected (R4-H07), got %+v", postRevokeRep.Items)
	}

	// 4. 数据库不可用（授权暂不可判定）时必须返回 false（不提交、不丢弃、不 ACK）
	hBroken := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), WithNow(func() time.Time { return now }))
	defer hBroken.Close()
	_ = st.Close()

	indetRep := wire.TrafficReport{
		Seq:  99,
		Time: now.Unix(),
		Items: []wire.TrafficItem{
			{UserID: u1.ID, InboundTag: "inb-1", Up: 10, Down: 20},
		},
	}
	if ok := hBroken.filterTrafficReportForNode(ctx, node.ID, &indetRep); ok {
		t.Fatal("expected indeterminate (false) when store is unavailable, got true")
	}
	if len(indetRep.Items) != 1 {
		t.Fatalf("indeterminate report must not mutate/drop items, got %+v", indetRep.Items)
	}
}

func TestR228_ScopeRefreshThrottleAndNegCache(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "hub-r228.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-r228", Address: "203.0.113.28", TokenHash: "tok-r228"})
	if err != nil {
		t.Fatal(err)
	}
	u1, err := st.CreateUser(ctx, store.User{Name: "u1", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Name:         "socks-r228",
		Protocol:     wire.ProtoSocks5,
		Port:         10828,
		Enabled:      true,
		SettingsJSON: `{}`,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sns, err := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	if err != nil || len(sns) == 0 {
		t.Fatalf("list sub_nodes: %v", err)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{Name: "p-r228", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{sns[0].ID}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u1.ID, PlanID: plan.ID}, time.UTC); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1_700_000_000, 0)
	h := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), WithNow(func() time.Time { return now }))
	defer h.Close()

	// 连续 10 份包含同一未授权用户 999 的报告：由于限频刷新 + 按 revision 负缓存，不应反复触发昂贵的 DB 重算
	for i := 0; i < 10; i++ {
		rep := wire.TrafficReport{
			Time: now.Unix(),
			Items: []wire.TrafficItem{
				{UserID: 999, InboundTag: "inb-bad", Up: 1, Down: 1},
			},
		}
		if ok := h.filterTrafficReportForNode(ctx, node.ID, &rep); !ok {
			t.Fatalf("iter %d: expected determinate result", i)
		}
		if len(rep.Items) != 0 {
			t.Fatalf("iter %d: expected unauthorized item dropped", i)
		}
	}

	h.reportScopes.mu.RLock()
	refreshes := h.reportScopes.byNode[node.ID].refreshCount.Load()
	h.reportScopes.mu.RUnlock()
	if refreshes > 2 {
		t.Fatalf("expected refresh count <= 2 due to throttling & negative cache, got %d", refreshes)
	}
}

func TestR220_ConfigSyncStructuredErrorConservativeRetry(t *testing.T) {
	// 未知错误 / 本地化非英文错误 / applied.json 持久化失败：均必须保守重试（非永久）
	if isPermanentConfigErrors([]wire.InboundError{{Tag: "inb-1", Error: "端口监听失败：临时故障"}}) {
		t.Fatal("unknown/localized error must not be classified as permanent")
	}
	if isPermanentConfigErrors([]wire.InboundError{{Tag: "applied.json", Error: "persist applied.json failed: disk full"}}) {
		t.Fatal("applied.json persist error must be transient/retriable")
	}
	// 明确确定性配置错误：归为永久错误
	if !isPermanentConfigErrors([]wire.InboundError{{Tag: "inb-1", Error: "unsupported protocol: foo"}}) {
		t.Fatal("explicit unsupported protocol error should be classified as permanent")
	}
	// 混合永久 + 未知错误：保守重试
	if isPermanentConfigErrors([]wire.InboundError{
		{Tag: "inb-1", Error: "unsupported protocol: foo"},
		{Tag: "inb-2", Error: "unexpected runtime failure"},
	}) {
		t.Fatal("mixed permanent + unknown errors must conservatively retry")
	}
}
