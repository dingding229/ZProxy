package hub

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestN12_ScopeIntervalsStableConfigAndRevokeWindow(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "hub-n12.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-n12", "203.0.113.12", "tok-n12")
	if err != nil {
		t.Fatal(err)
	}
	u1, err := st.CreateUser(ctx, store.User{
		Name: "n12-u1", UUID: "11111111-1111-1111-1111-111111111101", SubToken: "tok-n12-1", SocksUser: "n12u1", SocksPass: "p1", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	u2, err := st.CreateUser(ctx, store.User{
		Name: "n12-u2", UUID: "11111111-1111-1111-1111-111111111102", SubToken: "tok-n12-2", SocksUser: "n12u2", SocksPass: "p2", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	u3, err := st.CreateUser(ctx, store.User{
		Name: "n12-u3", UUID: "11111111-1111-1111-1111-111111111103", SubToken: "tok-n12-3", SocksUser: "n12u3", SocksPass: "p3", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node.ID, Name: "inb-1", Tag: "inb-1", Protocol: wire.ProtoSocks5, Port: 10812, Enabled: true, SettingsJSON: `{}`,
	}, []int64{u1.ID, u2.ID}); err != nil {
		t.Fatal(err)
	}

	t0 := time.Unix(1_760_000_000, 0)
	now := t0
	nowFn := func() time.Time { return now }

	// 1. T0：下发并确认 rev=1（含 u1、u2）
	h1 := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), WithNow(nowFn))
	h1.recordNodeIssuedScope(node.ID, wire.ConfigApply{
		Revision: 1,
		Inbounds: []wire.InboundSpec{{
			Tag:      "inb-1",
			Protocol: wire.ProtoSocks5,
			Users:    []wire.UserCred{{ID: u1.ID, Name: u1.Name}, {ID: u2.ID, Name: u2.Name}},
		}},
	})
	h1.confirmNodeAppliedScope(ctx, node.ID, 1)

	// 2. 长期无配置变更：推进 30 天并执行清理；当前有效区间（revoked_at=0）不得自然过期或被清理
	now = t0.Add(30 * 24 * time.Hour)
	cleaned, err := st.CleanupOldNodeIssuedScopes(ctx, now.Add(-store.NodeScopeRetentionWindow).Unix())
	if err != nil {
		t.Fatalf("cleanup day 30: %v", err)
	}
	if cleaned != 0 {
		t.Fatalf("active intervals must not be cleaned after 30 days without config changes, got cleaned=%d", cleaned)
	}

	// 3. 第 30 天撤销 u2、新增 u3（rev=2）：同步更新 DB 并确认配置，u2 的 8 天尾账窗口必须从第 30 天（撤销时刻）起算
	if err := st.DeleteUser(ctx, u2.ID); err != nil {
		t.Fatalf("delete u2 at day 30: %v", err)
	}
	h1.recordNodeIssuedScope(node.ID, wire.ConfigApply{
		Revision: 2,
		Inbounds: []wire.InboundSpec{{
			Tag:      "inb-1",
			Protocol: wire.ProtoSocks5,
			Users:    []wire.UserCred{{ID: u1.ID, Name: u1.Name}, {ID: u3.ID, Name: u3.Name}},
		}},
	})
	h1.confirmNodeAppliedScope(ctx, node.ID, 2)
	h1.Close()

	// 4. 模拟主控重启，第 35 天（距撤销 5 天，距首次下发 35 天）：
	//    - u2 采样于第 30 天前后的尾流必须放行
	//    - u3 在第 30 天才授权，伪造第 20 天的回补样本必须拒绝
	now = t0.Add(35 * 24 * time.Hour)
	h2 := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), WithNow(nowFn))
	defer h2.Close()

	repDay35 := wire.TrafficReport{
		Time: t0.Add(30*24*time.Hour - time.Hour).Unix(),
		Items: []wire.TrafficItem{
			{UserID: u1.ID, InboundTag: "inb-1", Up: 10, Down: 20},
			{UserID: u2.ID, InboundTag: "inb-1", Up: 30, Down: 40},
		},
	}
	if ok := h2.filterTrafficReportForNode(ctx, node.ID, &repDay35); !ok {
		t.Fatal("expected determinate result at day 35")
	}
	if len(repDay35.Items) != 2 {
		t.Fatalf("expected u1 and recently-revoked u2 trailing traffic allowed at day 35, got %+v", repDay35.Items)
	}

	forgedPreGrant := wire.TrafficReport{
		Time: t0.Add(20 * 24 * time.Hour).Unix(),
		Items: []wire.TrafficItem{
			{UserID: u3.ID, InboundTag: "inb-1", Up: 99, Down: 99},
		},
	}
	if ok := h2.filterTrafficReportForNode(ctx, node.ID, &forgedPreGrant); !ok {
		t.Fatal("expected determinate result for pre-grant sample")
	}
	if len(forgedPreGrant.Items) != 0 {
		t.Fatalf("sample predating u3 grant must be denied, got %+v", forgedPreGrant.Items)
	}

	// 5. 第 39 天（距撤销 9 天，超过 8 天尾账窗口）：u2 必须拒绝，清理仅删 u2 保留 u1/u3
	now = t0.Add(39 * 24 * time.Hour)
	repDay39 := wire.TrafficReport{
		Time: now.Unix(),
		Items: []wire.TrafficItem{
			{UserID: u1.ID, InboundTag: "inb-1", Up: 1, Down: 2},
			{UserID: u2.ID, InboundTag: "inb-1", Up: 3, Down: 4},
		},
	}
	if ok := h2.filterTrafficReportForNode(ctx, node.ID, &repDay39); !ok {
		t.Fatal("expected determinate result at day 39")
	}
	if len(repDay39.Items) != 1 || repDay39.Items[0].UserID != u1.ID {
		t.Fatalf("expected only active u1 allowed at day 39, got %+v", repDay39.Items)
	}
	cleaned39, err := st.CleanupOldNodeIssuedScopes(ctx, now.Add(-store.NodeScopeRetentionWindow).Unix())
	if err != nil {
		t.Fatalf("cleanup day 39: %v", err)
	}
	if cleaned39 != 1 {
		t.Fatalf("expected cleanup to remove exactly 1 expired revoked interval (u2), got %d", cleaned39)
	}
}

func TestN13_OnlineSnapshotExplicitAndLegacyCompat(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "hub-n13.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-n13", "203.0.113.13", "tok-n13")
	if err != nil {
		t.Fatal(err)
	}
	u1, err := st.CreateUser(ctx, store.User{
		Name: "n13-u1", UUID: "11111111-1111-1111-1111-111111111301", SubToken: "tok-n13-1", SocksUser: "n13u1", SocksPass: "p1", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node.ID, Name: "inb-1", Tag: "inb-1", Protocol: wire.ProtoSocks5, Port: 10813, Enabled: true, SettingsJSON: `{}`,
	}, []int64{u1.ID}); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1_760_000_000, 0)
	h := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), WithNow(func() time.Time { return now }))
	defer h.Close()

	makeEnv := func(rep wire.TrafficReport) wire.Envelope {
		raw, _ := json.Marshal(rep)
		return wire.Envelope{Type: wire.TypeTrafficReport, Data: raw}
	}

	// 1. 新 Agent（hasTrafficV2=true）：
	sessV2 := &session{
		hub:             h,
		ctx:             ctx,
		nodeID:          node.ID,
		hasTrafficV2:    true,
		sendCh:          make(chan []byte, 16),
		connectedAt:     now,
		lastHeartbeatAt: now,
	}
	h.mu.Lock()
	h.sessions[node.ID] = sessV2
	h.mu.Unlock()
	// 1a. 显式在线快照（OnlineSnapshot=true）更新在线态
	sessV2.handleTrafficReport(makeEnv(wire.TrafficReport{
		Seq:            0,
		Time:           now.Unix(),
		OnlineSnapshot: true,
		Online:         []wire.OnlineUser{{UserID: u1.ID, Conns: 2, IPs: []string{"1.1.1.1"}}},
	}))
	if got := h.OnlineUsersSummary(); len(got) != 1 || got[u1.ID].Conns != 2 {
		t.Fatalf("after explicit snapshot: expected u1 conns=2, got %+v", got)
	}

	// 1b. 随后发送可靠计费帧（Seq=1, OnlineSnapshot=false, Online=nil）：绝不能把在线态清空！
	sessV2.handleTrafficReport(makeEnv(wire.TrafficReport{
		Seq:   1,
		Time:  now.Unix(),
		Items: []wire.TrafficItem{{UserID: u1.ID, InboundTag: "inb-1", Up: 100, Down: 200}},
	}))
	if got := h.OnlineUsersSummary(); len(got) != 1 || got[u1.ID].Conns != 2 {
		t.Fatalf("billing frame without online_snapshot must not wipe online users, got %+v", got)
	}

	// 1c. 显式空在线快照（OnlineSnapshot=true, Online=nil）：应清空在线态
	sessV2.handleTrafficReport(makeEnv(wire.TrafficReport{
		Seq:            0,
		Time:           now.Unix(),
		OnlineSnapshot: true,
		Online:         nil,
	}))
	if got := h.OnlineUsersSummary(); len(got) != 0 {
		t.Fatalf("explicit empty online snapshot should clear online users, got %+v", got)
	}

	// 2. 旧 Agent（hasTrafficV2=false）：维持旧行为（省略 online_snapshot 依然更新在线态）
	sessOld := &session{
		hub:             h,
		ctx:             ctx,
		nodeID:          node.ID,
		hasTrafficV2:    false,
		sendCh:          make(chan []byte, 16),
		connectedAt:     now,
		lastHeartbeatAt: now,
	}
	h.mu.Lock()
	h.sessions[node.ID] = sessOld
	h.mu.Unlock()
	sessOld.handleTrafficReport(makeEnv(wire.TrafficReport{
		Seq:    2,
		Time:   now.Unix(),
		Online: []wire.OnlineUser{{UserID: u1.ID, Conns: 1}},
	}))
	if got := h.OnlineUsersSummary(); len(got) != 1 || got[u1.ID].Conns != 1 {
		t.Fatalf("legacy agent report should update online users, got %+v", got)
	}
	sessOld.handleTrafficReport(makeEnv(wire.TrafficReport{
		Seq:    3,
		Time:   now.Unix(),
		Online: nil,
	}))
	if got := h.OnlineUsersSummary(); len(got) != 0 {
		t.Fatalf("legacy agent empty online report should clear online users, got %+v", got)
	}

	// 3. R4-M05：过渡版 traffic.v2 Agent（已声明 CapTrafficV2 但未发送 online_snapshot 字段）：
	//    Seq=0 独立快照帧应更新/清空在线态，Seq>0 计费帧仍不得清空在线态。
	h.mu.Lock()
	h.sessions[node.ID] = sessV2
	h.mu.Unlock()
	sessV2.handleTrafficReport(makeEnv(wire.TrafficReport{
		Seq:            0,
		Time:           now.Unix(),
		OnlineSnapshot: false,
		Online:         []wire.OnlineUser{{UserID: u1.ID, Conns: 3}},
	}))
	if got := h.OnlineUsersSummary(); len(got) != 1 || got[u1.ID].Conns != 3 {
		t.Fatalf("R4-M05: transitional v2 Seq=0 online snapshot should update online users, got %+v", got)
	}
	sessV2.handleTrafficReport(makeEnv(wire.TrafficReport{
		Seq:   4,
		Time:  now.Unix(),
		Items: []wire.TrafficItem{{UserID: u1.ID, InboundTag: "inb-1", Up: 50, Down: 60}},
	}))
	if got := h.OnlineUsersSummary(); len(got) != 1 || got[u1.ID].Conns != 3 {
		t.Fatalf("R4-M05: transitional v2 Seq>0 billing frame must not wipe online users, got %+v", got)
	}
	sessV2.handleTrafficReport(makeEnv(wire.TrafficReport{
		Seq:            0,
		Time:           now.Unix(),
		OnlineSnapshot: false,
		Online:         nil,
	}))
	if got := h.OnlineUsersSummary(); len(got) != 0 {
		t.Fatalf("R4-M05: transitional v2 Seq=0 empty snapshot should clear online users, got %+v", got)
	}
}

func TestN22_IndeterminateScopeFailureBackoffAndSharedError(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "hub-n22.db"))
	if err != nil {
		t.Fatal(err)
	}
	node, err := st.CreateNode(ctx, "node-n22", "203.0.113.22", "tok-n22")
	if err != nil {
		t.Fatal(err)
	}
	// 关闭数据库模拟后端持续故障
	_ = st.Close()

	var clkMu sync.Mutex
	now := time.Unix(1_760_000_000, 0)
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}

	h := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), WithNow(nowFn))
	defer h.Close()

	// 并发/连续 10 次请求在失败退避窗口内：全部返回 false（暂不可判定，不入账、不丢弃、不 ACK），且只执行 1 次查库尝试
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep := wire.TrafficReport{
				Seq:   1,
				Time:  nowFn().Unix(),
				Items: []wire.TrafficItem{{UserID: 1, InboundTag: "inb-1", Up: 10, Down: 20}},
			}
			if ok := h.filterTrafficReportForNode(ctx, node.ID, &rep); ok {
				t.Errorf("expected indeterminate (false) during DB failure, got true")
			}
			if len(rep.Items) != 1 {
				t.Errorf("indeterminate failure must not drop items, got %+v", rep.Items)
			}
		}()
	}
	wg.Wait()

	h.reportScopes.mu.RLock()
	refreshes1 := h.reportScopes.byNode[node.ID].refreshCount.Load()
	h.reportScopes.mu.RUnlock()
	if refreshes1 != 1 {
		t.Fatalf("expected exactly 1 DB refresh attempt shared across failure backoff, got %d", refreshes1)
	}

	// 推进时钟超过首次失败退避（2s）后允许重试一次，且仍保持暂不可判定（退避翻倍至 4s）
	clkMu.Lock()
	now = now.Add(scopeFailureBackoffBase + time.Second)
	clkMu.Unlock()

	repRetry := wire.TrafficReport{
		Seq:   2,
		Time:  nowFn().Unix(),
		Items: []wire.TrafficItem{{UserID: 1, InboundTag: "inb-1", Up: 10, Down: 20}},
	}
	if ok := h.filterTrafficReportForNode(ctx, node.ID, &repRetry); ok {
		t.Fatal("expected indeterminate (false) on retry while DB still down")
	}

	h.reportScopes.mu.RLock()
	refreshes2 := h.reportScopes.byNode[node.ID].refreshCount.Load()
	h.reportScopes.mu.RUnlock()
	if refreshes2 != 2 {
		t.Fatalf("expected 2nd DB refresh attempt after backoff elapsed, got %d", refreshes2)
	}
}
