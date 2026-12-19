package hub

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func newCodexAuditHub(t *testing.T) (*Hub, *store.Store, store.Node) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	token, err := auth.RandomToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-audit", Address: "1.2.3.4", TokenHash: auth.HashToken(token)})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	h := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { h.Close() })
	return h, st, node
}

func snapshotAuthGen(h *Hub, nodeID int64) (uint64, uint64) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.authEpoch, h.nodeAuthGen[nodeID]
}

// TestCodexAudit_H08_RevokedInFlightHandshakeRejected 验证 H08：
// 1. 令牌轮换/禁用（Kick）后，握手中持有旧代次的会话不能注册，也不能顶替新代次会话；
// 2. 数据库恢复（KickAll）后，持有旧 authEpoch 的会话不能注册。
func TestCodexAudit_H08_RevokedInFlightHandshakeRejected(t *testing.T) {
	h, _, node := newCodexAuditHub(t)

	// 模拟连接 A 在令牌轮换前完成鉴权，快照旧代次
	epochA, genA := snapshotAuthGen(h, node.ID)

	// 模拟令牌轮换 / 禁用触发 Kick
	h.Kick(node.ID)

	// 连接 A 握手完成后尝试注册：必须被拒绝
	sessA := newSession(h, node.ID, node.Name, "1.2.3.4", "", "", nil, time.Now())
	sessA.authEpoch = epochA
	sessA.authGen = genA
	if h.registerSession(sessA) {
		t.Fatal("stale session A from before Kick must be rejected")
	}

	// 新令牌连接 B 获取新代次并注册：必须成功
	epochB, genB := snapshotAuthGen(h, node.ID)
	sessB := newSession(h, node.ID, node.Name, "1.2.3.4", "", "", nil, time.Now())
	sessB.authEpoch = epochB
	sessB.authGen = genB
	if !h.registerSession(sessB) {
		t.Fatal("fresh session B after Kick should register")
	}
	defer sessB.close(websocket.StatusNormalClosure, "test")

	// 旧代次连接再次尝试注册不得顶替 sessB
	if h.registerSession(sessA) {
		t.Fatal("stale session A must not replace fresh session B")
	}
	h.mu.RLock()
	cur := h.sessions[node.ID]
	h.mu.RUnlock()
	if cur != sessB {
		t.Fatal("session B should still be active")
	}

	// 模拟数据库恢复（KickAll）：全局 authEpoch 递增
	h.KickAll()
	// 持有旧 epochB 的会话 C 不能注册
	sessC := newSession(h, node.ID, node.Name, "1.2.3.4", "", "", nil, time.Now())
	sessC.authEpoch = epochB
	sessC.authGen = genB
	if h.registerSession(sessC) {
		t.Fatal("session with stale authEpoch after KickAll must be rejected")
	}

	// 新 epoch 下的会话 D 可以正常注册
	epochD, genD := snapshotAuthGen(h, node.ID)
	sessD := newSession(h, node.ID, node.Name, "1.2.3.4", "", "", nil, time.Now())
	sessD.authEpoch = epochD
	sessD.authGen = genD
	if !h.registerSession(sessD) {
		t.Fatal("session D with new authEpoch should register")
	}
	sessD.close(websocket.StatusNormalClosure, "test")
}

// TestCodexAudit_H13_NodeReportScopeValidation 验证 H13：
// 1. 已下发并确认应用的授权范围持久化到数据库，主控重启后（哪怕移除/删除用户并推送多版新配置）
//    在 8 天保留窗口内仍接受合法尾流量；
// 2. 超过 8 天窗口的过期授权与从未下发过的用户/入站/规则会被拒绝，同时递增丢弃计数器并写入 error_logs；
// 3. CleanupOldNodeIssuedScopes 正确清理过期行且保留有效行。
func TestCodexAudit_H13_NodeReportScopeValidation(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	token, _ := auth.RandomToken()
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-h13", Address: "1.2.3.4", TokenHash: auth.HashToken(token)})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	u10, err := st.CreateUser(ctx, store.User{Name: "u10", Enabled: true, SubToken: "tok-10", UUID: "10101010-1010-1010-1010-101010101010", SocksUser: "u10"})
	if err != nil {
		t.Fatalf("create u10: %v", err)
	}
	u20, err := st.CreateUser(ctx, store.User{Name: "u20", Enabled: true, SubToken: "tok-20", UUID: "20202020-2020-2020-2020-202020202020", SocksUser: "u20"})
	if err != nil {
		t.Fatalf("create u20: %v", err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Name:         "inb-1",
		Tag:          "inb-1",
		Protocol:     wire.ProtoSocks5,
		Port:         10813,
		Enabled:      true,
		SettingsJSON: `{}`,
	}, nil); err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	bindUsersToAllSubNodes(t, st, u10.ID, u20.ID)

	var mu sync.Mutex
	cur := time.Unix(1_750_000_000, 0)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}

	h1 := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), WithNow(nowFn))

	// 下发 rev=1（含 u10、u20、inb-1、规则 101）并模拟 Agent 上报 ConfigResult(OK=true) 持久化到 DB
	h1.recordNodeIssuedScope(node.ID, wire.ConfigApply{
		Revision: 1,
		Inbounds: []wire.InboundSpec{
			{
				Tag:      "inb-1",
				Protocol: wire.ProtoSocks5,
				Users: []wire.UserCred{
					{ID: u10.ID, Name: u10.Name},
					{ID: u20.ID, Name: u20.Name},
				},
			},
		},
		Routing: &wire.RoutingSpec{
			Rules: []wire.RoutingRule{{ID: 101, OutboundTag: "block"}},
		},
	})
	h1.confirmNodeAppliedScope(ctx, node.ID, 1)

	// 管理员删除 u20，并连续推送 10 个不含 u20 的新版本（远超内存 pending 窗口）
	if err := st.DeleteUser(ctx, u20.ID); err != nil {
		t.Fatalf("delete u20: %v", err)
	}
	for rev := int64(2); rev <= 11; rev++ {
		h1.recordNodeIssuedScope(node.ID, wire.ConfigApply{
			Revision: rev,
			Inbounds: []wire.InboundSpec{
				{
					Tag:      "inb-1",
					Protocol: wire.ProtoSocks5,
					Users:    []wire.UserCred{{ID: u10.ID, Name: u10.Name}},
				},
			},
			Routing: &wire.RoutingSpec{
				Rules: []wire.RoutingRule{{ID: 101, OutboundTag: "block"}},
			},
		})
		h1.confirmNodeAppliedScope(ctx, node.ID, rev)
	}
	h1.Close()

	// 模拟主控重启（全新 Hub 实例挂载同一 SQLite 库），前进 3 天（仍在 8 天保留窗口内）
	sampleBeforeRevoke := nowFn().Unix() - 60
	advance(3 * 24 * time.Hour)
	h2 := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), WithNow(nowFn))
	defer h2.Close()

	// 1. 重启后 3 天：已删除用户 u20 在撤销前产生的历史尾流量仍应放行；从未下发的 u999 / inb-other / rule 999 应被拒绝并记入 error_logs
	rep := wire.TrafficReport{
		Time: sampleBeforeRevoke,
		Items: []wire.TrafficItem{
			{UserID: u10.ID, InboundTag: "inb-1", Up: 100, Down: 200},
			{UserID: u20.ID, InboundTag: "inb-1", Up: 50, Down: 60},
			{UserID: 999, InboundTag: "inb-1", Up: 1234, Down: 5678},
			{UserID: u10.ID, InboundTag: "never-issued", Up: 300, Down: 400},
		},
		Online: []wire.OnlineUser{
			{UserID: u10.ID, Conns: 1},
			{UserID: 999, Conns: 3},
		},
		RuleHits: []wire.RuleHit{
			{RuleID: 101, Count: 2},
			{RuleID: 999, Count: 50},
		},
	}
	h2.filterTrafficReportForNode(ctx, node.ID, &rep)
	if len(rep.Items) != 2 {
		t.Fatalf("after restart within 8d window, expected 2 allowed traffic items (u10 + deleted u20 trailing), got %+v", rep.Items)
	}
	if len(rep.Online) != 1 || rep.Online[0].UserID != u10.ID {
		t.Fatalf("expected only u10 online, got %+v", rep.Online)
	}
	if len(rep.RuleHits) != 1 || rep.RuleHits[0].RuleID != 101 {
		t.Fatalf("expected only rule 101 hit, got %+v", rep.RuleHits)
	}

	stats := h2.UnauthorizedReportDropStats()
	if stats.TrafficItems != 2 || stats.TrafficUpBytes != 1534 || stats.TrafficDnBytes != 6078 {
		t.Fatalf("unexpected drop stats: %+v", stats)
	}
	if stats.OnlineUsers != 1 || stats.RuleHits != 1 {
		t.Fatalf("unexpected online/rule drop stats: %+v", stats)
	}

	// 验证越权丢弃已写入 error_logs（含 node_id 与字节数）
	logs, _, err := st.ListErrorLogs(ctx, store.ErrorLogFilter{
		Source: store.ErrorSourceMaster,
		NodeID: node.ID,
		Limit:  20,
	})
	if err != nil {
		t.Fatalf("list error logs: %v", err)
	}
	foundTrafficDrop := false
	for _, l := range logs {
		if l.Component == reportScopeDropComponent && strings.Contains(l.Fingerprint, "traffic_items") {
			foundTrafficDrop = true
			if !strings.Contains(l.Detail, "1534") || !strings.Contains(l.Detail, "never-issued") {
				t.Fatalf("error log detail missing bytes/inbound info: %s", l.Detail)
			}
		}
	}
	if !foundTrafficDrop {
		t.Fatalf("expected hub.report_scope traffic_items drop in error_logs, got %+v", logs)
	}

	// 2. 在线 IP 上报过滤：丢弃未授权用户 999
	ipRep := wire.OnlineIPReport{
		Users: []wire.OnlineIPUserReport{
			{UserID: u10.ID, IPs: []string{"1.1.1.1"}},
			{UserID: 999, IPs: []string{"2.2.2.2"}},
		},
	}
	h2.filterOnlineIPReportForNode(ctx, node.ID, &ipRep)
	if len(ipRep.Users) != 1 || ipRep.Users[0].UserID != u10.ID {
		t.Fatalf("expected only u10 in online IP report, got %+v", ipRep.Users)
	}

	// 3. 超过 8 天保留窗口后（推进 6 天，累计距 u20 最后下发已 9 天），u20 尾流量必须被拒绝并记入 error_logs
	advance(6 * 24 * time.Hour)
	expiredRep := wire.TrafficReport{
		Items: []wire.TrafficItem{
			{UserID: u20.ID, InboundTag: "inb-1", Up: 77, Down: 88},
		},
	}
	h2.filterTrafficReportForNode(ctx, node.ID, &expiredRep)
	if len(expiredRep.Items) != 0 {
		t.Fatalf("u20 traffic beyond 8-day retention window must be rejected, got %+v", expiredRep.Items)
	}
	if h2.UnauthorizedReportDropStats().TrafficItems != 3 {
		t.Fatalf("expected TrafficItems drop counter=3 after expired u20 drop, got %d", h2.UnauthorizedReportDropStats().TrafficItems)
	}

	// 4. 定期清理应删除超过 8 天的历史行
	cleaned, err := st.CleanupOldNodeIssuedScopes(ctx, nowFn().Add(-store.NodeScopeRetentionWindow).Unix())
	if err != nil {
		t.Fatalf("CleanupOldNodeIssuedScopes: %v", err)
	}
	if cleaned == 0 {
		t.Fatalf("expected CleanupOldNodeIssuedScopes to remove expired rows, got 0")
	}
}

// TestCodexAudit_X07_1_RegisterSessionClearsOldOnlineUsers 验证 X07.1：
// 新会话替换旧会话时同步清理 h.onlineUsers[nodeID]，避免新 Agent 空载跳过空包时旧在线用户残留。
func TestCodexAudit_X07_1_RegisterSessionClearsOldOnlineUsers(t *testing.T) {
	h, _, node := newCodexAuditHub(t)

	epoch1, gen1 := snapshotAuthGen(h, node.ID)
	s1 := newSession(h, node.ID, node.Name, "1.2.3.4", "", "", nil, time.Now())
	s1.lastHeartbeatAt = time.Now()
	s1.authEpoch = epoch1
	s1.authGen = gen1
	if !h.registerSession(s1) {
		t.Fatal("register s1 failed")
	}
	h.setOnlineUsers(node.ID, []wire.OnlineUser{{UserID: 42, Conns: 2}})
	if got := h.OnlineUserCount(); got != 1 {
		t.Fatalf("expected OnlineUserCount=1 before replacement, got %d", got)
	}

	// 新会话替换旧会话：必须立即清理旧会话遗留的在线用户记录
	epoch2, gen2 := snapshotAuthGen(h, node.ID)
	s2 := newSession(h, node.ID, node.Name, "1.2.3.4", "", "", nil, time.Now())
	s2.lastHeartbeatAt = time.Now()
	s2.authEpoch = epoch2
	s2.authGen = gen2
	if !h.registerSession(s2) {
		t.Fatal("register s2 failed")
	}
	defer s2.close(websocket.StatusNormalClosure, "test")

	if got := h.OnlineUserCount(); got != 0 {
		t.Fatalf("expected OnlineUserCount=0 after session replacement, got %d", got)
	}
}

// TestCodexAudit_X10_1_WriteLoopForcesPingEveryThreeCycles 验证 X10.1：
// 即使持续收到 Agent 帧，主控 writeLoop 最多连续跳过 2 次 Ping（至少每 3 个周期强制发一次）。
func TestCodexAudit_X10_1_WriteLoopForcesPingEveryThreeCycles(t *testing.T) {
	now := time.Now()
	freshRecv := now.Add(-1 * time.Second).UnixNano()
	interval := 30 * time.Second

	if !shouldSkipPing(0, freshRecv, now, interval) {
		t.Fatal("cycle 1 with fresh recv should skip ping")
	}
	if !shouldSkipPing(1, freshRecv, now, interval) {
		t.Fatal("cycle 2 with fresh recv should skip ping")
	}
	if shouldSkipPing(2, freshRecv, now, interval) {
		t.Fatal("cycle 3 must NOT skip ping even with fresh recv (detect one-way blackhole)")
	}
	staleRecv := now.Add(-35 * time.Second).UnixNano()
	if shouldSkipPing(0, staleRecv, now, interval) {
		t.Fatal("stale recv must never skip ping")
	}
}

// TestCodexAudit_M09_OnlineIPPolicyRevisionAndResend 验证 M09（主控侧）：
// 下发在线 IP 策略带单调递增 Revision；未确认的在线节点在下一轮对账时会被重发，确认后不再重复发。
func TestCodexAudit_M09_OnlineIPPolicyRevisionAndResend(t *testing.T) {
	h, st, node := newCodexAuditHub(t)
	ctx := context.Background()

	// 创建用户并设置在线 IP 限额=1
	maxIPs := 1
	u, err := st.CreateUser(ctx, store.User{
		Name:           "m09-user",
		Enabled:        true,
		SubToken:       "tok-m09-user",
		UUID:           "11111111-1111-1111-1111-111111111111",
		MaxOnlineIPs:   &maxIPs,
		OnlineIPAction: "reject",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 注册一个带 sendCh 缓冲的在线会话（仅用于检查发出的帧）
	sess := newSession(h, node.ID, node.Name, "1.2.3.4", "", "", nil, time.Now())
	sess.lastHeartbeatAt = time.Now()
	epoch, gen := snapshotAuthGen(h, node.ID)
	sess.authEpoch = epoch
	sess.authGen = gen
	if !h.registerSession(sess) {
		t.Fatal("register session failed")
	}
	defer sess.close(websocket.StatusNormalClosure, "test")

	// 模拟用户已在该节点上报 2 个 IP（超限），让策略产生 kick/block 变化
	h.recordNodeIssuedScope(node.ID, wire.ConfigApply{
		Revision: 1,
		Inbounds: []wire.InboundSpec{{Tag: "inb-1", Users: []wire.UserCred{{ID: u.ID, Name: u.Name}}}},
	})
	nowUnix := time.Now().Unix()
	h.RecordOnlineIPReport(ctx, node.ID, wire.OnlineIPReport{
		Time:  nowUnix,
		Users: []wire.OnlineIPUserReport{{UserID: u.ID, IPs: []string{"10.0.0.1", "10.0.0.2"}}},
	})

	// 第一次对账（RecordOnlineIPReport 内部已触发一次对账，或再显式触发一次）：生成 rev=1 并下发
	var raw1 []byte
	select {
	case raw1 = <-sess.sendCh:
	default:
		h.reconcileOnlineIPPolicies(ctx, nowUnix, 60, true)
		select {
		case raw1 = <-sess.sendCh:
		default:
			t.Fatal("expected initial online IP policy to be sent to online node")
		}
	}
	env1, err := wire.Decode(raw1)
	if err != nil {
		t.Fatalf("decode env1: %v", err)
	}
	if env1.Type != wire.TypeOnlineIPPolicy {
		t.Fatalf("expected TypeOnlineIPPolicy, got %s", env1.Type)
	}
	var pol1 wire.OnlineIPPolicy
	if err := json.Unmarshal(env1.Data, &pol1); err != nil {
		t.Fatalf("unmarshal pol1: %v", err)
	}
	if pol1.Revision < 1 {
		t.Fatalf("expected positive policy revision, got %d", pol1.Revision)
	}

	// 节点尚未确认 pol1.Revision：超过退避重发间隔后再次对账必须重发同一最新策略（B-M06 + M09）
	h.onlineIP.mu.Lock()
	h.onlineIP.nodeSentAt[node.ID] = h.now().Add(-onlineIPPolicyResendInterval - time.Second)
	h.onlineIP.mu.Unlock()
	h.reconcileOnlineIPPolicies(ctx, nowUnix+5, 60, false)
	select {
	case rawResend := <-sess.sendCh:
		envResend, err := wire.Decode(rawResend)
		if err != nil {
			t.Fatalf("decode resend: %v", err)
		}
		var polResend wire.OnlineIPPolicy
		if err := json.Unmarshal(envResend.Data, &polResend); err != nil {
			t.Fatalf("unmarshal resend: %v", err)
		}
		if polResend.Revision != pol1.Revision {
			t.Fatalf("expected resent revision %d, got %d", pol1.Revision, polResend.Revision)
		}
	default:
		t.Fatal("expected unacked node to receive resent online IP policy")
	}

	// 节点上报确认 pol1.Revision 后，无变化再次对账不再重发
	h.RecordOnlineIPReport(ctx, node.ID, wire.OnlineIPReport{
		Time:           nowUnix + 10,
		PolicyRevision: pol1.Revision,
		Users:          []wire.OnlineIPUserReport{{UserID: u.ID, IPs: []string{"10.0.0.1"}}},
	})
	// 再对账一次（可能因恢复未超限产生 rev=2）
	h.reconcileOnlineIPPolicies(ctx, nowUnix+10, 60, false)
	select {
	case raw2 := <-sess.sendCh:
		env2, _ := wire.Decode(raw2)
		var pol2 wire.OnlineIPPolicy
		_ = json.Unmarshal(env2.Data, &pol2)
		if pol2.Revision <= pol1.Revision {
			t.Fatalf("expected monotonic increasing revision > %d, got %d", pol1.Revision, pol2.Revision)
		}
		// 确认 pol2 后不再重发
		h.RecordOnlineIPReport(ctx, node.ID, wire.OnlineIPReport{
			Time:           nowUnix + 15,
			PolicyRevision: pol2.Revision,
			Users:          []wire.OnlineIPUserReport{{UserID: u.ID, IPs: []string{"10.0.0.1"}}},
		})
		h.reconcileOnlineIPPolicies(ctx, nowUnix+15, 60, false)
		select {
		case extra := <-sess.sendCh:
			t.Fatalf("acked node should not receive duplicate policy, got %s", string(extra))
		default:
		}
	default:
	}
}

// TestCodexAudit_M20_MasterConfigSelfHealBackoffAndPermanentStop 验证 M20（主控侧）：
// 1. 确定性配置错误（如 unsupported protocol）记录 permanentFailRev 后停止自愈重试；
// 2. 临时错误（如 address already in use）记录指数退避并在退避到期后允许重试。
func TestCodexAudit_M20_MasterConfigSelfHealBackoffAndPermanentStop(t *testing.T) {
	if !isPermanentConfigErrors([]wire.InboundError{{Tag: "bad", Error: "unsupported protocol: foo"}}) {
		t.Fatal("unsupported protocol should be classified as permanent error")
	}
	if isPermanentConfigErrors([]wire.InboundError{{Tag: "busy", Error: "listen tcp :443: bind: address already in use"}}) {
		t.Fatal("address already in use should be classified as transient error")
	}
	if isPermanentConfigErrors([]wire.InboundError{
		{Tag: "bad", Error: "unsupported protocol: foo"},
		{Tag: "busy", Error: "bind: address already in use"},
	}) {
		t.Fatal("mixed permanent + transient errors should allow retry")
	}

	var ns nodeConfigSync
	now := time.Now()

	// 永久错误：标记 permanentFailRev=5，同版本不再重试；版本推进到 6 后不再阻塞
	ns.recordApplyFailure(now, 5, true)
	if !ns.isPermanentlyFailed(5) {
		t.Fatal("expected rev 5 to be marked permanently failed")
	}
	if ns.isPermanentlyFailed(6) {
		t.Fatal("newer rev 6 must not be blocked by rev 5 permanent failure")
	}

	// 临时错误：清除 permanentFailRev，退避递增且有上限
	ns.recordApplyFailure(now, 6, false)
	if ns.isPermanentlyFailed(6) {
		t.Fatal("transient failure must not be marked permanent")
	}
	if !ns.nextRetry.After(now) {
		t.Fatalf("expected nextRetry after now, got %v", ns.nextRetry)
	}
	firstBackoff := ns.nextRetry.Sub(now)
	ns.recordApplyFailure(now, 6, false)
	secondBackoff := ns.nextRetry.Sub(now)
	if secondBackoff <= firstBackoff {
		t.Fatalf("expected exponential backoff (%v -> %v)", firstBackoff, secondBackoff)
	}

	// 成功应用后清零所有失败状态
	ns.recordApplyOK()
	if ns.failCount != 0 || !ns.nextRetry.IsZero() || ns.permanentFailRev != 0 {
		t.Fatalf("expected clean state after recordApplyOK, got failCount=%d nextRetry=%v perm=%d",
			ns.failCount, ns.nextRetry, ns.permanentFailRev)
	}
}
