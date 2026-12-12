package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pressly/goose/v3"

	"zproxy/internal/wire"
	"zproxy/migrations"
)

// TestFXD_H1_AffectedNodeIDsIncludesPlanInbounds 验证 FA-D H1（旧代码必败）与 L6：
// 用户仅通过 user_plans + plan_inbounds 获得 all_users=0 入站权限时，
// AffectedNodeIDsForUser 必须包含落地节点与范围中转节点；禁用用户同时吊销既有门户会话。
func TestFXD_H1_AffectedNodeIDsIncludesPlanInbounds(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "fxd_h1.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNode(ctx, "landing", "10.0.1.1", "tok-l")
	if err != nil {
		t.Fatalf("create landing: %v", err)
	}
	relayNode, err := st.CreateNode(ctx, "relay", "10.0.1.2", "tok-r")
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	inb, err := st.CreateInbound(ctx, Inbound{
		NodeID: landing.ID, Tag: "snell-plan", Name: "snell-plan", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 31000, SettingsJSON: `{"port_range_start":31000,"port_range_end":31005}`, AllUsers: false, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	// 创建指向该范围入站的中转转发（port_span > 1）
	if _, _, err := st.CreateRelayForwards(ctx, inb.ID, []RelayCreateItem{
		{NodeID: relayNode.ID, Port: 41000},
	}); err != nil {
		t.Fatalf("create relay: %v", err)
	}

	u, err := st.CreateUser(ctx, User{
		Name: "plan-only-user", Enabled: true, SubToken: "sub-h1",
		UUID: "11111111-1111-1111-1111-111111111101", SocksUser: "u-h1", SnellPSK: "psk-h1",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	p, err := st.CreatePlan(ctx, Plan{
		Name: "p-h1", QuotaBytes: 1 << 30, PeriodKind: PeriodMonthly, ResetDay: 1,
		CountMode: CountModeBoth, Multiplier: 1.0, DurationDays: 30, InboundIDs: []int64{inb.ID},
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u.ID, PlanID: p.ID}, time.UTC); err != nil {
		t.Fatalf("assign plan: %v", err)
	}

	affected, err := st.AffectedNodeIDsForUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("AffectedNodeIDsForUser: %v", err)
	}
	if !slices.Contains(affected, landing.ID) || !slices.Contains(affected, relayNode.ID) {
		t.Fatalf("expected affected nodes to include landing=%d and relay=%d, got %v", landing.ID, relayNode.ID, affected)
	}

	authNodes, err := st.ListAuthorizedNodeIDsForUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("ListAuthorizedNodeIDsForUser: %v", err)
	}
	if !slices.Equal(authNodes, []int64{landing.ID}) {
		t.Fatalf("expected authorized nodes [%d], got %v", landing.ID, authNodes)
	}

	// L6：禁用用户同时清除 user_sessions
	if _, err := st.CreateUserSession(ctx, UserSession{
		TokenHash: "hash-h1", UserID: u.ID, IP: "127.0.0.1", UserAgent: "ua",
		CreatedAt: Now(), ExpiresAt: Now() + 3600, LastSeenAt: Now(),
	}); err != nil {
		t.Fatalf("create user session: %v", err)
	}
	if _, err := st.UpdateUserWithSubEntries(ctx, u.ID, u.Name, u.Note, false, ""); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if _, err := st.GetUserSessionByHash(ctx, "hash-h1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected user session revoked on disable, got err=%v", err)
	}
}

// TestFXD_H2_UserPortsRespectsPlanAuthorization 验证 FA-D H2（旧代码必败）：
// 端口范围入站（Snell / SS2022 chacha20）分配 user_ports 时必须遵循直授 + 套餐 plan_inbounds 统一权限语义。
func TestFXD_H2_UserPortsRespectsPlanAuthorization(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "fxd_h2.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "n-h2", "10.0.2.1", "tok-h2")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	// 入站 1：all_users=0，仅通过套餐授权
	inbPlanOnly, err := st.CreateInbound(ctx, Inbound{
		NodeID: node.ID, Tag: "snell-p", Name: "snell-p", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 32000, SettingsJSON: `{"port_range_start":32000,"port_range_end":32002}`, AllUsers: false, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbPlanOnly: %v", err)
	}
	// 入站 2：all_users=1，对无套餐用户开放，但不应给持有其他套餐的用户占端口
	inbAllUsers, err := st.CreateInbound(ctx, Inbound{
		NodeID: node.ID, Tag: "snell-all", Name: "snell-all", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 33000, SettingsJSON: `{"port_range_start":33000,"port_range_end":33000}`, AllUsers: true, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbAllUsers: %v", err)
	}

	uPlan, err := st.CreateUser(ctx, User{
		Name: "u-plan", Enabled: true, SubToken: "sub-h2-1",
		UUID: "11111111-1111-1111-1111-111111111201", SocksUser: "u-h2-1", SnellPSK: "psk1",
	})
	if err != nil {
		t.Fatalf("create uPlan: %v", err)
	}
	// 先为 uPlan 分配仅含 inbPlanOnly 的套餐：必须释放其对 inbAllUsers(33000) 的占用，随后创建 uDirect 才能成功拿到唯一端口 33000
	plan, err := st.CreatePlan(ctx, Plan{
		Name: "p-h2", QuotaBytes: 1 << 30, PeriodKind: PeriodMonthly, ResetDay: 1,
		CountMode: CountModeBoth, Multiplier: 1.0, DurationDays: 30, InboundIDs: []int64{inbPlanOnly.ID},
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: uPlan.ID, PlanID: plan.ID}, time.UTC)
	if err != nil {
		t.Fatalf("assign plan: %v", err)
	}
	uDirect, err := st.CreateUser(ctx, User{
		Name: "u-direct", Enabled: true, SubToken: "sub-h2-2",
		UUID: "11111111-1111-1111-1111-111111111202", SocksUser: "u-h2-2", SnellPSK: "psk2",
	})
	if err != nil {
		t.Fatalf("create uDirect: %v", err)
	}

	// uPlan 必须在 inbPlanOnly 拿到端口，且不占用 inbAllUsers 端口
	portsPlan, err := st.ListUserPortsByUser(ctx, uPlan.ID)
	if err != nil {
		t.Fatalf("ListUserPortsByUser uPlan: %v", err)
	}
	if portsPlan[inbPlanOnly.ID] < 32000 || portsPlan[inbPlanOnly.ID] > 32002 {
		t.Fatalf("expected uPlan allocated port on inbPlanOnly, got %v", portsPlan)
	}
	if _, occupied := portsPlan[inbAllUsers.ID]; occupied {
		t.Fatalf("expected uPlan NOT to occupy inbAllUsers port, got %v", portsPlan)
	}
	// uDirect 无套餐，应拿到 inbAllUsers 的唯一端口 33000
	portsDirect, err := st.ListUserPortsByUser(ctx, uDirect.ID)
	if err != nil {
		t.Fatalf("ListUserPortsByUser uDirect: %v", err)
	}
	if portsDirect[inbAllUsers.ID] != 33000 {
		t.Fatalf("expected uDirect allocated port 33000 on inbAllUsers, got %v", portsDirect)
	}

	// 停用 uPlan 套餐后，inbPlanOnly 端口应立即回收
	if _, _, _, err := st.SetUserPlanDisabled(ctx, up.ID, true, Now(), time.UTC); err != nil {
		t.Fatalf("disable user plan: %v", err)
	}
	portsAfterDisable, err := st.ListUserPortsByUser(ctx, uPlan.ID)
	if err != nil {
		t.Fatalf("ListUserPortsByUser after disable: %v", err)
	}
	if _, stillHas := portsAfterDisable[inbPlanOnly.ID]; stillHas {
		t.Fatalf("expected uPlan port reclaimed after plan disable, got %v", portsAfterDisable)
	}
}

// TestFXD_H3_And_M1_Migration00055And00056 验证：
// 1. H3：从 00054 升级到 00055 时，00052 存量行回填 granted_at=0, revoked_at=0（不误拒早于 last_issued_at 的离线补报）；
// 2. L12：00055 Down 回滚时将开放区间回写至 node_issued_*_scopes；
// 3. M1：00056 索引 idx_user_plan_usage_buckets_node_id 存在且 DELETE BY node_id 命中该索引。
func TestFXD_H3_And_M1_Migration00055And00056(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "mig_55_56.db")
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

	// 1. 升级到 00054，写入 00052 存量授权行
	if _, err := p.UpTo(ctx, 54); err != nil {
		t.Fatalf("UpTo 54: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO nodes (id, name, address, token_hash, created_at, updated_at) VALUES (1, 'n1', '1.1.1.1', 'h', 1, 1)`); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_issued_user_scopes (node_id, inbound_tag, user_id, last_issued_at) VALUES (1, 'inb-1', 42, 1700000000)`); err != nil {
		t.Fatalf("seed 00052 user scope: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_issued_rule_scopes (node_id, rule_id, last_issued_at) VALUES (1, 99, 1700000000)`); err != nil {
		t.Fatalf("seed 00052 rule scope: %v", err)
	}

	// 2. 升级到 00055：检查回填行 granted_at == -1700000000（历史起点未知哨兵）, revoked_at == 0（R4-H07）
	if _, err := p.UpTo(ctx, 55); err != nil {
		t.Fatalf("UpTo 55: %v", err)
	}
	var uGranted, uRevoked, rGranted, rRevoked int64
	if err := db.QueryRowContext(ctx, `SELECT granted_at, revoked_at FROM node_scope_user_intervals WHERE node_id = 1 AND inbound_tag = 'inb-1' AND user_id = 42`).Scan(&uGranted, &uRevoked); err != nil {
		t.Fatalf("query user interval: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT granted_at, revoked_at FROM node_scope_rule_intervals WHERE node_id = 1 AND rule_id = 99`).Scan(&rGranted, &rRevoked); err != nil {
		t.Fatalf("query rule interval: %v", err)
	}
	if uGranted != -1700000000 || uRevoked != 0 || rGranted != -1700000000 || rRevoked != 0 {
		t.Fatalf("R4-H07 violated: expected granted_at=-1700000000,revoked_at=0, got user=(%d,%d) rule=(%d,%d)", uGranted, uRevoked, rGranted, rRevoked)
	}

	// 3. L12：清空旧表后执行 00055 Down，验证开放区间回写旧表
	if _, err := db.ExecContext(ctx, `DELETE FROM node_issued_user_scopes; DELETE FROM node_issued_rule_scopes;`); err != nil {
		t.Fatalf("clear legacy scopes: %v", err)
	}
	if _, err := p.DownTo(ctx, 54); err != nil {
		t.Fatalf("DownTo 54: %v", err)
	}
	var legacyUserCnt, legacyRuleCnt int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_issued_user_scopes WHERE node_id = 1 AND user_id = 42`).Scan(&legacyUserCnt); err != nil {
		t.Fatalf("count legacy user scopes: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_issued_rule_scopes WHERE node_id = 1 AND rule_id = 99`).Scan(&legacyRuleCnt); err != nil {
		t.Fatalf("count legacy rule scopes: %v", err)
	}
	if legacyUserCnt != 1 || legacyRuleCnt != 1 {
		t.Fatalf("L12 violated: expected 00055 Down to restore open intervals, got user=%d rule=%d", legacyUserCnt, legacyRuleCnt)
	}

	// 4. 升级至最新（含 00056），验证 M1 索引被 EXPLAIN QUERY PLAN 命中
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("Up latest: %v", err)
	}
	rows, err := db.QueryContext(ctx, `EXPLAIN QUERY PLAN DELETE FROM user_plan_usage_buckets WHERE node_id = 1`)
	if err != nil {
		t.Fatalf("explain delete buckets: %v", err)
	}
	defer rows.Close()
	var planDetails []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan explain: %v", err)
		}
		planDetails = append(planDetails, detail)
	}
	joined := strings.Join(planDetails, " | ")
	if !strings.Contains(joined, "idx_user_plan_usage_buckets_node_id") {
		t.Fatalf("M1 violated: expected idx_user_plan_usage_buckets_node_id in plan, got %q", joined)
	}
}

// TestFXD_M2_M3_M4_M5_M6_M7_M9_M11_L7_L8_L9 覆盖 FA-D 中低危核心回归断言。
func TestFXD_M2_M3_M4_M5_M6_M7_M9_M11_L7_L8_L9(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "fxd_med.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "n-med", "10.0.3.1", "tok-med")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb1, err := st.CreateInbound(ctx, Inbound{
		NodeID: node.ID, Tag: "inb-b", Name: "inb-b", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 21001, SettingsJSON: `{}`, AllUsers: true, Enabled: true, Sort: 20,
	}, nil)
	if err != nil {
		t.Fatalf("create inb1: %v", err)
	}
	inb2, err := st.CreateInbound(ctx, Inbound{
		NodeID: node.ID, Tag: "inb-a", Name: "inb-a", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 21002, SettingsJSON: `{}`, AllUsers: true, Enabled: true, Sort: 5,
	}, nil)
	if err != nil {
		t.Fatalf("create inb2: %v", err)
	}
	u, err := st.CreateUser(ctx, User{
		Name: "u-med", Enabled: true, SubToken: "sub-med",
		UUID: "11111111-1111-1111-1111-111111111301", SocksUser: "u-med",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// L7：ListEnabledInboundsForUser 按 i.sort ASC 排序
	inbsForUser, err := st.ListEnabledInboundsForUser(ctx, u.ID)
	if err != nil || len(inbsForUser) != 2 || inbsForUser[0].ID != inb2.ID {
		t.Fatalf("L7 violated: expected inb2(sort=5) before inb1(sort=20), got %+v err=%v", inbsForUser, err)
	}

	// M3：UpdatePlan 与 SyncPlanToUserPlans 在事务内递增节点 revision
	plan, err := st.CreatePlan(ctx, Plan{
		Name: "p-med", QuotaBytes: 1 << 30, PeriodKind: PeriodMonthly, ResetDay: 1,
		CountMode: CountModeBoth, Multiplier: 1.0, DurationDays: 30, InboundIDs: []int64{inb1.ID},
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u.ID, PlanID: plan.ID}, time.UTC); err != nil {
		t.Fatalf("assign plan: %v", err)
	}
	nBefore, _ := st.GetNode(ctx, node.ID)
	plan.InboundIDs = []int64{inb1.ID, inb2.ID}
	if _, _, err := st.UpdatePlan(ctx, plan); err != nil {
		t.Fatalf("UpdatePlan: %v", err)
	}
	nAfterUpdate, _ := st.GetNode(ctx, node.ID)
	if nAfterUpdate.Revision <= nBefore.Revision {
		t.Fatalf("M3 violated: UpdatePlan did not bump node revision in tx (%d -> %d)", nBefore.Revision, nAfterUpdate.Revision)
	}
	if _, _, _, err := st.SyncPlanToUserPlans(ctx, plan.ID); err != nil {
		t.Fatalf("SyncPlanToUserPlans: %v", err)
	}
	nAfterSync, _ := st.GetNode(ctx, node.ID)
	if nAfterSync.Revision <= nAfterUpdate.Revision {
		t.Fatalf("M3 violated: SyncPlanToUserPlans did not bump node revision in tx (%d -> %d)", nAfterUpdate.Revision, nAfterSync.Revision)
	}

	// M4：门户 TOTP 绑定防重放、重置清零 totp_last_step、未启用时 ConsumeUserTOTPStep 返回 false
	if err := st.EnableUserTOTPWithStep(ctx, u.ID, "enc-sec", nil, 500); err != nil {
		t.Fatalf("EnableUserTOTPWithStep: %v", err)
	}
	if ok, err := st.ConsumeUserTOTPStep(ctx, u.ID, 500); err != nil || ok {
		t.Fatalf("M4 violated: replay of bind step 500 should fail, got ok=%v err=%v", ok, err)
	}
	if ok, err := st.ConsumeUserTOTPStep(ctx, u.ID, 501); err != nil || !ok {
		t.Fatalf("M4 violated: step 501 should succeed, got ok=%v err=%v", ok, err)
	}
	if _, err := st.UpdateUserPortalConfig(ctx, u.ID, nil, nil, true); err != nil {
		t.Fatalf("resetTOTP: %v", err)
	}
	var lastStep int64
	if err := st.DB.QueryRowContext(ctx, `SELECT totp_last_step FROM users WHERE id = ?`, u.ID).Scan(&lastStep); err != nil {
		t.Fatalf("query totp_last_step: %v", err)
	}
	if lastStep != 0 {
		t.Fatalf("M4 violated: resetTOTP did not reset totp_last_step to 0, got %d", lastStep)
	}
	if ok, err := st.ConsumeUserTOTPStep(ctx, u.ID, 502); err != nil || ok {
		t.Fatalf("M4 violated: ConsumeUserTOTPStep should reject when totp_enabled=0, got ok=%v err=%v", ok, err)
	}

	// M5：UpsertKnownClientIPsBatch 跳过并发删用户外键错，但不吞已取消 ctx 等真实错误
	if err := st.UpsertKnownClientIPsBatch(ctx, []KnownClientIPRecord{{IP: "1.2.3.4", UserID: 999999, LastSeen: Now()}}); err != nil {
		t.Fatalf("M5: expected FK error skipped, got %v", err)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := st.UpsertKnownClientIPsBatch(canceledCtx, []KnownClientIPRecord{{IP: "1.2.3.4", UserID: u.ID, LastSeen: Now()}}); err == nil {
		t.Fatalf("M5 violated: expected canceled context error, got nil")
	}

	// M6：RestoreIPListSnapshot 节点全删时自动停用并写提示；名称冲突返回 ErrConflict
	nodeTmp, err := st.CreateNode(ctx, "n-tmp", "10.0.3.2", "tok-tmp")
	if err != nil {
		t.Fatalf("create nodeTmp: %v", err)
	}
	if err := st.DeleteNode(ctx, nodeTmp.ID); err != nil {
		t.Fatalf("delete nodeTmp: %v", err)
	}
	restored, err := st.RestoreIPListSnapshot(ctx, IPListSnapshot{
		ID: 77, Name: "list-empty-scope", Kind: IPListKindURL, URL: "https://example.com/a.txt",
		Action: IPListActionBlock, Enabled: true, AllNodes: false, NodeIDs: []int64{nodeTmp.ID},
	})
	if err != nil {
		t.Fatalf("RestoreIPListSnapshot: %v", err)
	}
	if restored.Enabled || restored.LastError != IPListScopeEmptyErrMsg {
		t.Fatalf("M6 violated: expected empty-scope restored list disabled with err msg, got enabled=%v last_error=%q", restored.Enabled, restored.LastError)
	}
	if _, err := st.RestoreIPListSnapshot(ctx, IPListSnapshot{
		ID: 78, Name: "list-empty-scope", Kind: IPListKindURL, URL: "https://example.com/b.txt",
		Action: IPListActionBlock, Enabled: true, AllNodes: true,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("M6 violated: expected ErrConflict on duplicate name restore, got %v", err)
	}

	// M7：UpsertIPBlock 对不存在的 node_id 显式报外键错误，而非静默成功返回幽灵 NodeIDs
	if _, _, _, err := st.UpsertIPBlock(ctx, IPBlock{
		Prefix: "203.0.113.1/32", Source: IPBlockSourceManual,
		Enabled: true, AllNodes: false, NodeIDs: []int64{999999},
	}, false); err == nil {
		t.Fatalf("M7 violated: expected FK error for nonexistent node_id in UpsertIPBlock, got nil")
	}

	// M9：UpdateForward 忽略调用方误传的 f.NodeID，按库内 oldFwd.NodeID 检查端口冲突
	fwd1, err := st.CreateForward(ctx, Forward{
		NodeID: node.ID, Name: "f1", Listen: "0.0.0.0", Port: 22001, Network: "tcp",
		Targets: []wire.ForwardTarget{{Addr: "1.1.1.1:80", Weight: 1}}, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create fwd1: %v", err)
	}
	fwd2, err := st.CreateForward(ctx, Forward{
		NodeID: node.ID, Name: "f2", Listen: "0.0.0.0", Port: 22002, Network: "tcp",
		Targets: []wire.ForwardTarget{{Addr: "1.1.1.1:81", Weight: 1}}, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create fwd2: %v", err)
	}
	fwd2.NodeID = 999999 // 误传其他/零值节点 ID
	fwd2.Port = fwd1.Port
	if _, err := st.UpdateForward(ctx, fwd2); err == nil {
		t.Fatalf("M9 violated: expected port conflict on oldFwd.NodeID even when f.NodeID is bogus")
	}

	// M11：QueryProbeMatrix 单条 SQL 正确返回全丢包错误信息
	tgt, err := st.CreateProbeTarget(ctx, "t1", "tcp", nil, "1.1.1.1:443", true)
	if err != nil {
		t.Fatalf("create probe target: %v", err)
	}
	nowTS := Now()
	if err := st.InsertProbeResults(ctx, node.ID, nowTS, []wire.ProbeResult{
		{TargetID: tgt.ID, Sent: 5, Lost: 5, Error: "dial timeout"},
	}); err != nil {
		t.Fatalf("insert probe results: %v", err)
	}
	cells, err := st.QueryProbeMatrix(ctx, nowTS-60)
	if err != nil || len(cells) != 1 || cells[0].Error != "dial timeout" {
		t.Fatalf("M11 violated: expected 1 cell with error 'dial timeout', got %+v err=%v", cells, err)
	}

	// L8：UTF-8 截断不切碎中文字符
	zh := strings.Repeat("中", 200) // 600 字节
	cut := truncateUTF8(zh, 500)
	if !utf8.ValidString(cut) || len(cut) > 500 {
		t.Fatalf("L8 violated: invalid utf8 truncation len=%d valid=%v", len(cut), utf8.ValidString(cut))
	}

	// L9：DeleteIPBlockCandidate 原子删除
	if err := st.UpsertIPBlockCandidate(ctx, IPBlockCandidate{Prefix: "198.51.100.1/32", Verdict: "would_block", LastSeen: nowTS, FirstSeen: nowTS}); err != nil {
		t.Fatalf("upsert candidate: %v", err)
	}
	cands, _, err := st.ListIPBlockCandidates(ctx, 1, 10)
	if err != nil || len(cands) != 1 {
		t.Fatalf("list candidates: %+v err=%v", cands, err)
	}
	if pfx, err := st.DeleteIPBlockCandidate(ctx, cands[0].ID); err != nil || pfx != "198.51.100.1/32" {
		t.Fatalf("delete candidate 1: pfx=%q err=%v", pfx, err)
	}
	if _, err := st.DeleteIPBlockCandidate(ctx, cands[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("L9 violated: second delete expected ErrNotFound, got %v", err)
	}

	// M2：ResetNodeQuotaUsage 单事务清零
	nowTime := time.Unix(nowTS, 0).UTC()
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO node_traffic_daily (node_id, day, rx, tx) VALUES (?, ?, 1000, 2000)`, node.ID, DayStartUnix(nowTS, time.UTC)); err != nil {
		t.Fatalf("seed node_traffic_daily: %v", err)
	}
	if _, err := st.ResetNodeQuotaUsage(ctx, node.ID, nowTime, time.UTC); err != nil {
		t.Fatalf("ResetNodeQuotaUsage: %v", err)
	}
	nReset, _ := st.GetNode(ctx, node.ID)
	if nReset.QuotaCalibBytes != -3000 || nReset.QuotaPeriodStart == 0 {
		t.Fatalf("M2 violated: expected calib=-3000 and period_start set, got calib=%d ps=%d", nReset.QuotaCalibBytes, nReset.QuotaPeriodStart)
	}
}

// TestR4_H05_MidHourInboundAddDisableReenableAndNewHighPrioPlan 验证 R4-H05 三个反例（旧代码必败）：
// 1. 同小时 14:30 模板新增 inb2 后，14:40 合法流量不漏计费且与离线压缩 14:00 等价；
// 2. 高优先级套餐 A 在 10:00 停用、12:00 恢复后，补报 11:00 流量仍归属当时服务的套餐 B（不被重置 deactivated_at 改归 A）；
// 3. 同小时 14:30 新建更高优先级套餐，不会回溯抢走 14:00 桶中已有活跃套餐的流量，15:05 起按新套餐计费。
func TestR4_H05_MidHourInboundAddDisableReenableAndNewHighPrioPlan(t *testing.T) {
	ctx := context.Background()
	h10 := time.Date(2026, 5, 10, 10, 0, 0, 0, time.UTC).Unix()
	h11 := h10 + 3600
	h12 := h10 + 2*3600
	h14 := h10 + 4*3600
	t1430 := h14 + 1800
	t1440 := h14 + 2400
	t1505 := h14 + 3900

	// 场景 1：同小时新增入站不漏扣费，在线与离线等价
	st1, n1, inb1, inb2, u1, up1 := setupR2BillingFixture(t, CountModeBoth, 1.0)
	// 先把模板缩减为仅含 inb1（从 0 起），再在 14:30 新增 inb2
	p1, err := st1.GetPlan(ctx, up1.PlanID)
	if err != nil {
		t.Fatalf("get plan: %v", err)
	}
	if _, err := st1.DB.ExecContext(ctx, `DELETE FROM plan_inbounds_history WHERE plan_id = ?`, p1.ID); err != nil {
		t.Fatalf("clear plan_inbounds_history: %v", err)
	}
	p1.InboundIDs = []int64{inb1.ID}
	if _, _, err := st1.UpdatePlan(ctx, p1); err != nil {
		t.Fatalf("shrink plan: %v", err)
	}
	pinLatestPlanInboundsEffectiveFrom(t, st1, p1.ID, 0)
	p1.InboundIDs = []int64{inb1.ID, inb2.ID}
	if _, _, err := st1.UpdatePlan(ctx, p1); err != nil {
		t.Fatalf("expand plan with inb2: %v", err)
	}
	pinLatestPlanInboundsEffectiveFrom(t, st1, p1.ID, t1430)

	if _, err := st1.IngestTraffic(ctx, n1.ID, 1, t1440, []wire.TrafficItem{
		{UserID: u1.ID, InboundTag: inb2.Tag, Up: 100, Down: 200},
	}, time.UTC, nil); err != nil {
		t.Fatalf("ingest mid-hour added inbound: %v", err)
	}
	got1, err := st1.GetUserPlan(ctx, up1.ID, t1440, time.UTC)
	if err != nil {
		t.Fatalf("get up1: %v", err)
	}
	if got1.UsedBytes != 300 {
		t.Fatalf("R4-H05(1) violated: expected mid-hour newly added inbound charged 300, got %d", got1.UsedBytes)
	}

	// 场景 2：高优先级 A 10:00 停用 -> 12:00 恢复后，迟报 11:00 流量仍归低优先级 B
	st2, n2, inb21, _, u2, upA := setupR2BillingFixture(t, CountModeBoth, 1.0)
	upB, _, err := st2.CreateUserPlan(ctx, CreateUserPlanRequest{
		UserID: u2.ID, PlanID: upA.PlanID, StartsAt: time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC).Unix(), Priority: 10,
	}, time.UTC)
	if err != nil {
		t.Fatalf("create upB: %v", err)
	}
	if _, _, _, err := st2.SetUserPlanDisabled(ctx, upA.ID, true, h10, time.UTC); err != nil {
		t.Fatalf("disable upA: %v", err)
	}
	pinLatestUserPlanTermsEffectiveFrom(t, st2, upA.ID, h10)
	if _, _, _, err := st2.SetUserPlanDisabled(ctx, upA.ID, false, h12, time.UTC); err != nil {
		t.Fatalf("reenable upA: %v", err)
	}
	pinLatestUserPlanTermsEffectiveFrom(t, st2, upA.ID, h12)
	// 迟报 11:00 流量（A 当时处于 disabled，B 处于 active）
	if _, err := st2.IngestTraffic(ctx, n2.ID, 1, h11+600, []wire.TrafficItem{
		{UserID: u2.ID, InboundTag: inb21.Tag, Up: 150, Down: 50},
	}, time.UTC, nil); err != nil {
		t.Fatalf("ingest late 11:00: %v", err)
	}
	gotA, _ := st2.GetUserPlan(ctx, upA.ID, h12+60, time.UTC)
	gotB, _ := st2.GetUserPlan(ctx, upB.ID, h12+60, time.UTC)
	if gotA.UsedBytes != 0 || gotB.UsedBytes != 200 {
		t.Fatalf("R4-H05(2) violated: expected late 11:00 charged to B(200) not re-enabled A(0), got A=%d B=%d", gotA.UsedBytes, gotB.UsedBytes)
	}

	// 场景 3：14:30 新建更高优先级套餐，不回溯抢走 14:00 已有活跃套餐流量；15:05 切至新套餐
	st3, n3, inb31, _, u3, upOld := setupR2BillingFixture(t, CountModeBoth, 1.0)
	// 把 upOld priority 调为 10
	p10 := 10
	if _, _, err := st3.UpdateUserPlan(ctx, UpdateUserPlanRequest{ID: upOld.ID, Priority: &p10}, h10, time.UTC); err != nil {
		t.Fatalf("update upOld priority: %v", err)
	}
	pinLatestUserPlanTermsEffectiveFrom(t, st3, upOld.ID, 0)
	// 14:30 新建更高优先级（priority=1）套餐
	upNew, _, err := st3.CreateUserPlan(ctx, CreateUserPlanRequest{
		UserID: u3.ID, PlanID: upOld.PlanID, StartsAt: t1430, Priority: 1,
	}, time.UTC)
	if err != nil {
		t.Fatalf("create upNew: %v", err)
	}
	if _, err := st3.IngestTraffic(ctx, n3.ID, 1, t1440, []wire.TrafficItem{
		{UserID: u3.ID, InboundTag: inb31.Tag, Up: 100, Down: 0},
	}, time.UTC, nil); err != nil {
		t.Fatalf("ingest 14:40: %v", err)
	}
	if _, err := st3.IngestTraffic(ctx, n3.ID, 2, t1505, []wire.TrafficItem{
		{UserID: u3.ID, InboundTag: inb31.Tag, Up: 250, Down: 0},
	}, time.UTC, nil); err != nil {
		t.Fatalf("ingest 15:05: %v", err)
	}
	gotOld, _ := st3.GetUserPlan(ctx, upOld.ID, t1505, time.UTC)
	gotNew, _ := st3.GetUserPlan(ctx, upNew.ID, t1505, time.UTC)
	if gotOld.UsedBytes != 100 || gotNew.UsedBytes != 250 {
		t.Fatalf("R4-H05(3) violated: expected 14:40->upOld(100) and 15:05->upNew(250), got old=%d new=%d", gotOld.UsedBytes, gotNew.UsedBytes)
	}
}

// TestR4_H06_UnifiedPeriodAndResetWatermark 验证 R4-H06（旧代码必败）：
// 1. 非整点 days 套餐在 14:30（跨 14:23:17 边界但仍在 14:00 小时内），展示、清零、加量与 14:40 扣费全部落在同一周期；
// 2. 清零写入 reset_before_hour 水位，清零前更早小时（11:00）的迟报不会重建已清桶，而同小时清零后流量（14:40）正常计费。
func TestR4_H06_UnifiedPeriodAndResetWatermark(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "r4_h06.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, _ := st.CreateNode(ctx, "n-h06", "10.0.6.1", "tok-h06")
	inb, _ := st.CreateInbound(ctx, Inbound{
		NodeID: node.ID, Tag: "inb-1", Name: "inb-1", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 26001, SettingsJSON: `{}`, AllUsers: true, Enabled: true,
	}, nil)
	u, _ := st.CreateUser(ctx, User{
		Name: "u-h06", Enabled: true, SubToken: "sub-h06",
		UUID: "11111111-1111-1111-1111-111111111601", SocksUser: "u-h06",
	})
	plan, _ := st.CreatePlan(ctx, Plan{
		Name: "daily-h06", QuotaBytes: 1 << 30, PeriodKind: PeriodDays, PeriodDays: 1,
		CountMode: CountModeBoth, Multiplier: 1.0, DurationDays: 30, InboundIDs: []int64{inb.ID},
	})
	startsAt := time.Date(2026, 5, 1, 14, 23, 17, 0, time.UTC).Unix()
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
		UserID: u.ID, PlanID: plan.ID, StartsAt: startsAt, Priority: 1,
	}, time.UTC)
	if err != nil {
		t.Fatalf("create user_plan: %v", err)
	}

	t1100 := time.Date(2026, 5, 2, 11, 0, 0, 0, time.UTC).Unix()
	t1430 := time.Date(2026, 5, 2, 14, 30, 0, 0, time.UTC).Unix()
	t1440 := time.Date(2026, 5, 2, 14, 40, 0, 0, time.UTC).Unix()

	// 14:30 加量与清零均应作用于周期 1（与 14:40 扣费同一周期）
	if _, _, err := st.AddUserPlanTraffic(ctx, up.ID, 500, t1430, time.UTC); err != nil {
		t.Fatalf("add traffic at 14:30: %v", err)
	}
	if _, _, err := st.ResetUserPlanUsage(ctx, up.ID, t1430, time.UTC); err != nil {
		t.Fatalf("reset at 14:30: %v", err)
	}
	// 清零后到达一条 11:00（早于 reset_before_hour=14:00）的迟报 -> 必须被水位拦截，不重建旧桶
	if _, err := st.IngestTraffic(ctx, node.ID, 1, t1100, []wire.TrafficItem{
		{UserID: u.ID, InboundTag: inb.Tag, Up: 999, Down: 0},
	}, time.UTC, nil); err != nil {
		t.Fatalf("ingest pre-reset late 11:00: %v", err)
	}
	gotAfterLate, _ := st.GetUserPlan(ctx, up.ID, t1430, time.UTC)
	if gotAfterLate.UsedBytes != 0 {
		t.Fatalf("R4-H06(watermark) violated: pre-reset late 11:00 inflated reset period to %d", gotAfterLate.UsedBytes)
	}
	// 14:40 产生新流量 -> 与 14:30 展示/加量在同一周期，GetUserPlan(14:40) 必须立即可见 UsedBytes=120 且 ExtraBytes=500
	if _, err := st.IngestTraffic(ctx, node.ID, 2, t1440, []wire.TrafficItem{
		{UserID: u.ID, InboundTag: inb.Tag, Up: 120, Down: 0},
	}, time.UTC, nil); err != nil {
		t.Fatalf("ingest 14:40: %v", err)
	}
	got1440, _ := st.GetUserPlan(ctx, up.ID, t1440, time.UTC)
	if got1440.UsedBytes != 120 || got1440.ExtraBytes != 500 {
		t.Fatalf("R4-H06(period) violated: expected UsedBytes=120 ExtraBytes=500 at 14:40, got used=%d extra=%d",
			got1440.UsedBytes, got1440.ExtraBytes)
	}
}

// TestR4_M10_CorruptPlanInboundsJSONErrorsAndHistoryCompaction 验证 R4-M10：
// 1. plan_inbounds_history.inbound_ids JSON 损坏时返回显式错误而非静默视为空集；
// 2. CleanupOldPlanTermsHistory 清理 cutoff 之前的旧版本同时保留每个实例/模板的基准版本。
func TestR4_M10_CorruptPlanInboundsJSONErrorsAndHistoryCompaction(t *testing.T) {
	ctx := context.Background()
	st, n, inb1, _, u, up := setupR2BillingFixture(t, CountModeBoth, 1.0)

	// 写入 3 条不同时间点的历史条款，验证清理保留 cutoff 之前最新一条基准
	for i, eff := range []int64{1000, 2000, 5000} {
		m := 1.0 + float64(i+1)*0.5
		if _, _, err := st.UpdateUserPlan(ctx, UpdateUserPlanRequest{ID: up.ID, Multiplier: &m}, eff, time.UTC); err != nil {
			t.Fatalf("update mult %d: %v", i, err)
		}
		pinLatestUserPlanTermsEffectiveFrom(t, st, up.ID, eff)
	}
	// cutoff=3000：0 与 1000 应被清理，2000（<=3000 的最新基准）与 5000（>3000）必须保留
	deleted, err := st.CleanupOldPlanTermsHistory(ctx, 3000)
	if err != nil {
		t.Fatalf("CleanupOldPlanTermsHistory: %v", err)
	}
	if deleted < 2 {
		t.Fatalf("expected at least 2 old terms rows compacted, got %d", deleted)
	}
	var rem []int64
	rows, err := st.DB.QueryContext(ctx, `SELECT effective_from FROM user_plan_terms_history WHERE user_plan_id = ? ORDER BY effective_from ASC`, up.ID)
	if err != nil {
		t.Fatalf("query remaining history: %v", err)
	}
	for rows.Next() {
		var eff int64
		_ = rows.Scan(&eff)
		rem = append(rem, eff)
	}
	rows.Close()
	if !slices.Equal(rem, []int64{2000, 5000}) {
		t.Fatalf("R4-M10 compaction mismatch: got remaining effective_from=%v want [2000 5000]", rem)
	}

	// 注入损坏 JSON：入账必须报错而非静默跳过
	if _, err := st.DB.ExecContext(ctx, `UPDATE plan_inbounds_history SET inbound_ids = '{corrupt' WHERE plan_id = ?`, up.PlanID); err != nil {
		t.Fatalf("corrupt inbound_ids: %v", err)
	}
	if _, err := st.IngestTraffic(ctx, n.ID, 1, 10000, []wire.TrafficItem{
		{UserID: u.ID, InboundTag: inb1.Tag, Up: 100, Down: 100},
	}, time.UTC, nil); err == nil || !strings.Contains(err.Error(), "decode plan_inbounds_history") {
		t.Fatalf("R4-M10 violated: expected decode error on corrupt inbound_ids, got %v", err)
	}
}
