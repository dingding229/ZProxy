package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pressly/goose/v3"

	platformdb "zproxy/internal/platform/db"
	"zproxy/internal/wire"
	"zproxy/migrations"
)

func openTestStoreForSubNodes(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "subnodes.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func mustSubNodeIDsForInbounds(t testing.TB, st *Store, inboundIDs ...int64) []int64 {
	t.Helper()
	var out []int64
	for _, iid := range inboundIDs {
		sns, err := st.ListSubNodes(context.Background(), SubNodeFilter{InboundID: iid})
		if err != nil {
			t.Fatalf("list sub_nodes for inbound %d: %v", iid, err)
		}
		for _, sn := range sns {
			out = append(out, sn.ID)
		}
	}
	return out
}

func TestSubNodesLifecycleAndAuthorization(t *testing.T) {
	ctx := context.Background()
	st := openTestStoreForSubNodes(t)

	landing, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "jp-landing", Address: "1.1.1.1", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create landing node: %v", err)
	}
	relay1Node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "hk-relay1", Address: "2.2.2.2", TokenHash: "h2"})
	if err != nil {
		t.Fatalf("create relay1 node: %v", err)
	}
	relay2Node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "sg-relay2", Address: "3.3.3.3", TokenHash: "h3"})
	if err != nil {
		t.Fatalf("create relay2 node: %v", err)
	}

	// 1. 创建入站自动生成 direct sub_node
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID:       landing.ID,
		Tag:          "s5-main",
		Name:         "JP Socks5",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         18080,
		SettingsJSON: `{"udp":true}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	sns, err := st.ListSubNodes(ctx, SubNodeFilter{InboundID: inb.ID})
	if err != nil {
		t.Fatalf("list sub_nodes: %v", err)
	}
	if len(sns) != 1 || sns[0].Kind != SubNodeKindDirect || !sns[0].Visible {
		t.Fatalf("expected 1 visible direct sub_node, got %+v", sns)
	}
	directSN := sns[0]

	// 2. 创建单跳中转与两跳中转自动生成 relay sub_node（且都指向落地入站）
	relays1, _, err := st.CreateRelayForwards(ctx, inb.ID, []RelayCreateItem{
		{NodeID: relay1Node.ID, Port: 28080, Name: "hk-to-jp"},
	})
	if err != nil {
		t.Fatalf("create relay1: %v", err)
	}
	relays2, _, err := st.CreateChainedRelayForwards(ctx, relays1[0].ID, []RelayCreateItem{
		{NodeID: relay2Node.ID, Port: 38080, Name: "sg-to-hk"},
	})
	if err != nil {
		t.Fatalf("create relay2: %v", err)
	}

	sns, err = st.ListSubNodes(ctx, SubNodeFilter{InboundID: inb.ID})
	if err != nil {
		t.Fatalf("list sub_nodes after relays: %v", err)
	}
	if len(sns) != 3 {
		t.Fatalf("expected 3 sub_nodes (1 direct + 2 relay), got %d", len(sns))
	}
	var relay1SN, relay2SN SubNode
	for _, sn := range sns {
		if sn.ForwardID != nil && *sn.ForwardID == relays1[0].ID {
			relay1SN = sn
		}
		if sn.ForwardID != nil && *sn.ForwardID == relays2[0].ID {
			relay2SN = sn
		}
	}
	if relay1SN.ID == 0 || relay2SN.ID == 0 {
		t.Fatalf("relay sub_nodes not found: %+v", sns)
	}
	if relay2SN.InboundID != inb.ID {
		t.Fatalf("chained relay sub_node should resolve landing inbound_id %d, got %d", inb.ID, relay2SN.InboundID)
	}

	// 3. 无套餐用户：订阅为空、Agent 授权为空
	u1, err := st.CreateUser(ctx, User{Name: "alice", Enabled: true, SubToken: "tok-a", UUID: "u1", SocksUser: "a", SocksPass: "p1"})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	vis, err := st.ListVisibleSubNodesForUser(ctx, u1.ID)
	if err != nil {
		t.Fatalf("list visible sub_nodes for no-plan user: %v", err)
	}
	if len(vis) != 0 {
		t.Fatalf("no-plan user should have 0 visible sub_nodes, got %d", len(vis))
	}
	acc, err := st.LoadPlanAccessForNode(ctx, landing.ID)
	if err != nil {
		t.Fatalf("load plan access: %v", err)
	}
	if _, ok := acc.Allowed[inb.ID][u1.ID]; ok {
		t.Fatalf("no-plan user must NOT be authorized on landing inbound")
	}

	// 4. 两个套餐的并集 + 排序 + 隐藏
	p1, err := st.CreatePlan(ctx, Plan{Name: "P1", PeriodKind: PeriodNone, CountMode: CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{directSN.ID, relay1SN.ID}})
	if err != nil {
		t.Fatalf("create plan1: %v", err)
	}
	p2, err := st.CreatePlan(ctx, Plan{Name: "P2", PeriodKind: PeriodNone, CountMode: CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{relay1SN.ID, relay2SN.ID}})
	if err != nil {
		t.Fatalf("create plan2: %v", err)
	}
	up1, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u1.ID, PlanID: p1.ID}, time.UTC)
	if err != nil {
		t.Fatalf("bind p1: %v", err)
	}
	up2, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u1.ID, PlanID: p2.ID}, time.UTC)
	if err != nil {
		t.Fatalf("bind p2: %v", err)
	}

	// 调整排序：relay2(10), relay1(20), direct(30)
	if err := st.ReorderSubNodes(ctx, []SubNodeSortItem{
		{ID: relay2SN.ID, Sort: 10},
		{ID: relay1SN.ID, Sort: 20},
		{ID: directSN.ID, Sort: 30},
	}); err != nil {
		t.Fatalf("reorder: %v", err)
	}
	vis, err = st.ListVisibleSubNodesForUser(ctx, u1.ID)
	if err != nil {
		t.Fatalf("list visible after reorder: %v", err)
	}
	if len(vis) != 3 || vis[0].ID != relay2SN.ID || vis[1].ID != relay1SN.ID || vis[2].ID != directSN.ID {
		t.Fatalf("unexpected union/order: %+v", vis)
	}

	// 隐藏直连节点：订阅中不再出现直连，但落地 Agent 仍保留凭据（因为有 relay）
	hide := false
	if _, err := st.UpdateSubNode(ctx, directSN.ID, &hide, nil, nil); err != nil {
		t.Fatalf("hide direct: %v", err)
	}
	vis, err = st.ListVisibleSubNodesForUser(ctx, u1.ID)
	if err != nil {
		t.Fatalf("list visible after hide: %v", err)
	}
	if len(vis) != 2 || vis[0].ID != relay2SN.ID || vis[1].ID != relay1SN.ID {
		t.Fatalf("expected 2 relay sub_nodes after hiding direct, got %+v", vis)
	}
	acc, err = st.LoadPlanAccessForNode(ctx, landing.ID)
	if err != nil {
		t.Fatalf("load plan access after hide: %v", err)
	}
	if _, ok := acc.Allowed[inb.ID][u1.ID]; !ok {
		t.Fatalf("user with relay sub_nodes must still have landing Agent credential")
	}

	// 5. 停用套餐：仅剩 P1 时只有 relay1（direct 隐藏）；全部解绑后订阅和 Agent 凭据均清空
	if _, _, _, err := st.SetUserPlanDisabled(ctx, up2.ID, true, Now(), time.UTC); err != nil {
		t.Fatalf("disable up2: %v", err)
	}
	vis, err = st.ListVisibleSubNodesForUser(ctx, u1.ID)
	if err != nil {
		t.Fatalf("list visible with only p1 active: %v", err)
	}
	if len(vis) != 1 || vis[0].ID != relay1SN.ID {
		t.Fatalf("expected only relay1, got %+v", vis)
	}

	if _, _, err := st.DeleteUserPlan(ctx, up1.ID); err != nil {
		t.Fatalf("delete up1: %v", err)
	}
	if _, _, err := st.DeleteUserPlan(ctx, up2.ID); err != nil {
		t.Fatalf("delete up2: %v", err)
	}
	vis, err = st.ListVisibleSubNodesForUser(ctx, u1.ID)
	if err != nil {
		t.Fatalf("list visible after unbind: %v", err)
	}
	if len(vis) != 0 {
		t.Fatalf("expected 0 visible sub_nodes after unbinding plans, got %d", len(vis))
	}
	acc, err = st.LoadPlanAccessForNode(ctx, landing.ID)
	if err != nil {
		t.Fatalf("load plan access after unbind: %v", err)
	}
	if _, ok := acc.Allowed[inb.ID][u1.ID]; ok {
		t.Fatalf("unbound user must NOT remain in landing Agent plan access")
	}

	// 6. 删除中转与入站自动级联删除 sub_nodes
	if err := st.DeleteForward(ctx, relays2[0].ID); err != nil {
		t.Fatalf("delete relay2: %v", err)
	}
	sns, err = st.ListSubNodes(ctx, SubNodeFilter{InboundID: inb.ID})
	if err != nil {
		t.Fatalf("list sub_nodes after delete relay2: %v", err)
	}
	if len(sns) != 2 {
		t.Fatalf("expected 2 sub_nodes after deleting relay2, got %d", len(sns))
	}
	if _, _, err := st.DeleteInboundWithRelays(ctx, inb.ID); err != nil {
		t.Fatalf("delete inbound: %v", err)
	}
	sns, err = st.ListSubNodes(ctx, SubNodeFilter{})
	if err != nil {
		t.Fatalf("list sub_nodes after delete inbound: %v", err)
	}
	if len(sns) != 0 {
		t.Fatalf("expected 0 sub_nodes after deleting inbound, got %d", len(sns))
	}
}

func TestMigration00003PreservesPlanSubscriptions(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "mig00003.db")
	db, err := sql.Open("sqlite", dbPath+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer db.Close()

	sub, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		t.Fatalf("fs.Sub: %v", err)
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, db, sub, goose.WithAllowOutofOrder(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}
	// 先只执行到 00001_init.sql
	if _, err := p.UpTo(ctx, 1); err != nil {
		t.Fatalf("up to v1: %v", err)
	}

	now := Now()
	// 插入节点、入站、单跳与两跳中转、用户、套餐、plan_inbounds、inbound_users
	_, err = db.ExecContext(ctx, `INSERT INTO nodes (id, name, address, token_hash, enabled, created_at, updated_at) VALUES
		(1, 'jp', '1.1.1.1', 't1', 1, ?, ?),
		(2, 'hk', '2.2.2.2', 't2', 1, ?, ?),
		(3, 'sg', '3.3.3.3', 't3', 1, ?, ?)`, now, now, now, now, now, now)
	if err != nil {
		t.Fatalf("seed nodes: %v", err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO inbounds (id, node_id, tag, name, protocol, listen, port, settings_json, all_users, enabled, created_at, updated_at) VALUES
		(10, 1, 's5', 'JP S5', 'socks5', '::', 1080, '{}', 1, 1, ?, ?)`, now, now)
	if err != nil {
		t.Fatalf("seed inbounds: %v", err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO forwards (id, node_id, name, listen, port, port_span, network, targets, relay_inbound_id, relay_forward_id, enabled, created_at, updated_at) VALUES
		(20, 2, 'hk-relay', '::', 2080, 1, 'tcp+udp', '[]', 10, NULL, 1, ?, ?),
		(21, 3, 'sg-relay', '::', 3080, 1, 'tcp+udp', '[]', NULL, 20, 1, ?, ?)`, now, now, now, now)
	if err != nil {
		t.Fatalf("seed forwards: %v", err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO users (id, name, enabled, sub_token, uuid, ss_key, anytls_pass, socks_user, socks_pass, snell_psk, created_at, updated_at) VALUES
		(100, 'alice', 1, 'tok100', 'uuid-100', 'k100', 'a100', 'su100', 'sp100', 'psk100', ?, ?)`, now, now)
	if err != nil {
		t.Fatalf("seed users: %v", err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO inbound_users (inbound_id, user_id) VALUES (10, 100)`)
	if err != nil {
		t.Fatalf("seed inbound_users: %v", err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO plans (id, name, period_kind, count_mode, multiplier, created_at, updated_at) VALUES
		(50, 'starter', 'none', 'both', 1.0, ?, ?)`, now, now)
	if err != nil {
		t.Fatalf("seed plans: %v", err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO plan_inbounds (plan_id, inbound_id) VALUES (50, 10)`)
	if err != nil {
		t.Fatalf("seed plan_inbounds: %v", err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO user_plans (id, user_id, plan_id, status, starts_at, created_at, updated_at) VALUES
		(60, 100, 50, 'active', ?, ?, ?)`, now, now, now)
	if err != nil {
		t.Fatalf("seed user_plans: %v", err)
	}

	// 执行迁移到最新（含 00003_sub_nodes.sql）
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("migrate up to latest: %v", err)
	}

	// 验证旧表/列已删除
	for _, tbl := range []string{"plan_inbounds", "inbound_users"} {
		var cnt int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&cnt); err != nil {
			t.Fatalf("check table %s: %v", tbl, err)
		}
		if cnt != 0 {
			t.Fatalf("expected table %s to be dropped", tbl)
		}
	}

	// 使用 Store API 验证迁移后的订阅节点和套餐映射（1 direct + 2 relay = 3）
	st := &Store{Database: &platformdb.Database{DB: db}}
	vis, err := st.ListVisibleSubNodesForUser(ctx, 100)
	if err != nil {
		t.Fatalf("ListVisibleSubNodesForUser after migration: %v", err)
	}
	if len(vis) != 3 {
		t.Fatalf("expected 3 visible sub_nodes (1 direct + 2 relays) preserved by migration, got %d: %+v", len(vis), vis)
	}
	for _, sn := range vis {
		if sn.InboundID != 10 {
			t.Fatalf("expected all migrated sub_nodes to reference landing inbound 10, got %+v", sn)
		}
	}
}

func TestSubNodesConcurrentAccess(t *testing.T) {
	ctx := context.Background()
	st := openTestStoreForSubNodes(t)
	n, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n1", Address: "1.1.1.1", TokenHash: "h"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: n.ID, Tag: "s5", Name: "S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18081, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	sns, err := st.ListSubNodes(ctx, SubNodeFilter{InboundID: inb.ID})
	if err != nil || len(sns) != 1 {
		t.Fatalf("list sub_nodes: %v, len=%d", err, len(sns))
	}
	snID := sns[0].ID

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			vis := idx%2 == 0
			sortVal := idx * 10
			_, _ = st.UpdateSubNode(ctx, snID, &vis, &sortVal, nil)
			_, _ = st.ListSubNodes(ctx, SubNodeFilter{})
			_ = st.ReorderSubNodes(ctx, []SubNodeSortItem{{ID: snID, Sort: sortVal}})
		}(i)
	}
	wg.Wait()
}

func TestSubNodeCustomName(t *testing.T) {
	ctx := context.Background()
	st := openTestStoreForSubNodes(t)
	n, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo SG", Address: "1.1.1.1", TokenHash: "h"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: n.ID, Tag: "s5-sg", Name: "SG S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18082, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	sns, err := st.ListSubNodes(ctx, SubNodeFilter{InboundID: inb.ID})
	if err != nil || len(sns) != 1 {
		t.Fatalf("list sub_nodes: %v, len=%d", err, len(sns))
	}
	snID := sns[0].ID
	if sns[0].Name != "" {
		t.Fatalf("expected empty initial name, got %q", sns[0].Name)
	}

	// 改名（自动去除首尾空白）
	custom := "  狮城专线 {protocol}  "
	updated, err := st.UpdateSubNode(ctx, snID, nil, nil, &custom)
	if err != nil {
		t.Fatalf("update name: %v", err)
	}
	if updated.Name != "狮城专线 {protocol}" {
		t.Fatalf("expected trimmed name, got %q", updated.Name)
	}

	// 只改 visible 不应清空自定义名
	hide := false
	updated, err = st.UpdateSubNode(ctx, snID, &hide, nil, nil)
	if err != nil {
		t.Fatalf("update visible: %v", err)
	}
	if updated.Name != "狮城专线 {protocol}" || updated.Visible {
		t.Fatalf("expected name preserved and visible=false, got %+v", updated)
	}

	// 64 个 Unicode 字符允许，65 个拒绝
	exact64 := strings.Repeat("中", MaxSubNodeNameLen)
	if _, err := st.UpdateSubNode(ctx, snID, nil, nil, &exact64); err != nil {
		t.Fatalf("expected 64-rune name allowed, got %v", err)
	}
	tooLong := strings.Repeat("中", MaxSubNodeNameLen+1)
	if _, err := st.UpdateSubNode(ctx, snID, nil, nil, &tooLong); !errors.Is(err, ErrInvalidSubNodeName) {
		t.Fatalf("expected ErrInvalidSubNodeName for 65 runes, got %v", err)
	}

	// 换行与控制字符拒绝
	for _, bad := range []string{"line1\nline2", "line1\rline2", "null\x00byte", "ctrl\x1fchar", "del\x7fchar", "tab\tchar"} {
		b := bad
		if _, err := st.UpdateSubNode(ctx, snID, nil, nil, &b); !errors.Is(err, ErrInvalidSubNodeName) {
			t.Fatalf("expected ErrInvalidSubNodeName for %q, got %v", bad, err)
		}
	}

	// 空字符串 / 纯空白恢复默认
	blank := "   "
	updated, err = st.UpdateSubNode(ctx, snID, nil, nil, &blank)
	if err != nil {
		t.Fatalf("reset name: %v", err)
	}
	if updated.Name != "" {
		t.Fatalf("expected empty name after reset, got %q", updated.Name)
	}
}
