package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"net/url"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pressly/goose/v3"

	"zproxy/internal/wire"
	"zproxy/migrations"
)

func openDBAtVersion(t *testing.T, path string, version int64) *sql.DB {
	t.Helper()
	ctx := context.Background()
	q := url.Values{}
	for _, p := range []string{
		"journal_mode(WAL)",
		"busy_timeout(15000)",
		"foreign_keys(1)",
		"synchronous(FULL)",
	} {
		q.Add("_pragma", p)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	sub, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		db.Close()
		t.Fatalf("fs.Sub: %v", err)
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, db, sub, goose.WithAllowOutofOrder(true))
	if err != nil {
		db.Close()
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := p.UpTo(ctx, version); err != nil {
		db.Close()
		t.Fatalf("migrate up to %d: %v", version, err)
	}
	return db
}

func TestMigration00014PreservesPlanSubNodesAndRoundtrip(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "upgrade14.db")
	rawDB := openDBAtVersion(t, dbPath, 13)

	// 写入版本 13 真实结构数据：管理员、服务器、入站、中转转发、自定义名称/排序/可见性的 sub_nodes、多个套餐分配、用户排序
	now := int64(1700000000)
	stmts := []string{
		`INSERT INTO admins (id, username, password_hash, created_at, updated_at) VALUES (1, 'admin', 'hash', 1700000000, 1700000000)`,
		`INSERT INTO nodes (id, name, address, token_hash, token_enc, enabled, revision, applied_rev, agent_version, sysinfo_json, last_seen_at, last_traffic_seq, sort, created_at, updated_at)
		 VALUES (1, 'Demo JP', '198.51.100.10', 'th1', 'te1', 1, 1, 1, '1.0.0', '{}', 1700000000, 0, 10, 1700000000, 1700000000),
		        (2, 'Demo HK', '198.51.100.20', 'th2', 'te2', 1, 1, 1, '1.0.0', '{}', 1700000000, 0, 20, 1700000000, 1700000000)`,
		`INSERT INTO inbounds (id, node_id, tag, name, protocol, listen, port, settings_json, access_log, enabled, sort, created_at, updated_at)
		 VALUES (10, 1, 'vless-jp', 'JP VLESS', 'vless', '::', 443, '{}', 0, 1, 10, 1700000000, 1700000000),
		        (11, 1, 'snell-jp', 'JP Snell', 'snell', '::', 20000, '{"version":5,"port_range_start":20000,"port_range_end":20009}', 0, 1, 20, 1700000000, 1700000000)`,
		`INSERT INTO forwards (id, node_id, name, listen, port, public_port, port_span, network, targets, health_check, conn_log, udp_idle_sec, enabled, remark, relay_inbound_id, created_at, updated_at)
		 VALUES (20, 2, 'HK->JP', '::', 20001, 0, 1, 'tcp', '[{"addr":"198.51.100.10:443"}]', 1, 0, 60, 1, '', 10, 1700000000, 1700000000)`,
		`INSERT INTO sub_nodes (id, kind, inbound_id, forward_id, name, visible, sort, created_at, updated_at)
		 VALUES (100, 'direct', 10, NULL, '自定义直连', 1, 30, 1700000000, 1700000000),
		        (101, 'direct', 11, NULL, '', 0, 10, 1700000000, 1700000000),
		        (102, 'relay',  10, 20,   '自定义中转', 1, 20, 1700000000, 1700000000)`,
		`INSERT INTO plans (id, name, quota_bytes, period_kind, period_days, reset_day, count_mode, multiplier, rate_mbps, max_conns, duration_days, sort, note, created_at, updated_at)
		 VALUES (1, 'Plan A', 0, 'none', 0, 1, 'both', 1, 0, 0, 0, 1, '', 1700000000, 1700000000),
		        (2, 'Plan B', 0, 'none', 0, 1, 'both', 1, 0, 0, 0, 2, '', 1700000000, 1700000000)`,
		`INSERT INTO plan_sub_nodes (plan_id, sub_node_id) VALUES (1, 100), (1, 102), (2, 101), (2, 102)`,
		`INSERT INTO users (id, name, enabled, sub_token, uuid, ss_key, anytls_pass, socks_user, socks_pass, snell_psk, note, created_at, updated_at)
		 VALUES (1, 'alice', 1, 'tok1', '11111111-1111-1111-1111-111111111111', 'sskey1', 'anypass1', 'socks1', 'sockspass1', 'psk1', '', 1700000000, 1700000000)`,
		`INSERT INTO user_sub_order (user_id, item_key, position) VALUES (1, 'zp:r:10:20', 0), (1, 'zp:d:10', 1)`,
	}
	for _, s := range stmts {
		if _, err := rawDB.ExecContext(ctx, s); err != nil {
			rawDB.Close()
			t.Fatalf("seed v13 (%s): %v", s[:40], err)
		}
	}
	_ = now

	// 另存一份 v13 备份文件，用于验证「旧版备份恢复到新版」
	backupV13Path := filepath.Join(t.TempDir(), "backup-v13.db")
	if _, err := rawDB.ExecContext(ctx, `VACUUM INTO ?`, backupV13Path); err != nil {
		rawDB.Close()
		t.Fatalf("vacuum backup v13: %v", err)
	}

	type snRow struct {
		id        int64
		kind      string
		inboundID int64
		forwardID sql.NullInt64
		name      string
		visible   int
		sort      int
	}
	readSubNodes := func(db *sql.DB) []snRow {
		rows, err := db.QueryContext(ctx, `SELECT id, kind, inbound_id, forward_id, name, visible, sort FROM sub_nodes ORDER BY id ASC`)
		if err != nil {
			t.Fatalf("query sub_nodes: %v", err)
		}
		defer rows.Close()
		var out []snRow
		for rows.Next() {
			var r snRow
			if err := rows.Scan(&r.id, &r.kind, &r.inboundID, &r.forwardID, &r.name, &r.visible, &r.sort); err != nil {
				t.Fatalf("scan sub_nodes: %v", err)
			}
			out = append(out, r)
		}
		return out
	}
	readPlanSubNodes := func(db *sql.DB) [][2]int64 {
		rows, err := db.QueryContext(ctx, `SELECT plan_id, sub_node_id FROM plan_sub_nodes ORDER BY plan_id ASC, sub_node_id ASC`)
		if err != nil {
			t.Fatalf("query plan_sub_nodes: %v", err)
		}
		defer rows.Close()
		var out [][2]int64
		for rows.Next() {
			var a, b int64
			if err := rows.Scan(&a, &b); err != nil {
				t.Fatalf("scan plan_sub_nodes: %v", err)
			}
			out = append(out, [2]int64{a, b})
		}
		return out
	}
	assertFKClean := func(db *sql.DB) {
		rows, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
		if err != nil {
			t.Fatalf("pragma foreign_key_check: %v", err)
		}
		defer rows.Close()
		if rows.Next() {
			t.Fatalf("PRAGMA foreign_key_check found violations!")
		}
	}

	wantSN := readSubNodes(rawDB)
	wantPSN := readPlanSubNodes(rawDB)

	// 升级到 14（通过 goose provider）
	sub, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		rawDB.Close()
		t.Fatalf("fs.Sub: %v", err)
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, rawDB, sub, goose.WithAllowOutofOrder(true))
	if err != nil {
		rawDB.Close()
		t.Fatalf("goose provider: %v", err)
	}
	if _, err := p.Up(ctx); err != nil {
		rawDB.Close()
		t.Fatalf("upgrade to 14: %v", err)
	}
	assertFKClean(rawDB)

	if gotSN := readSubNodes(rawDB); !reflect.DeepEqual(gotSN, wantSN) {
		t.Fatalf("sub_nodes changed after upgrade:\ngot:  %+v\nwant: %+v", gotSN, wantSN)
	}
	if gotPSN := readPlanSubNodes(rawDB); !reflect.DeepEqual(gotPSN, wantPSN) {
		t.Fatalf("plan_sub_nodes lost/changed after upgrade:\ngot:  %+v\nwant: %+v", gotPSN, wantPSN)
	}

	// 插入一条 external 入口与对应 sub_node 及套餐分配，验证 Down 只丢弃 external，原有直连/中转与套餐分配全部保留
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO ext_entries (id, inbound_id, forward_id, name, host, port, source_ips, enabled, remark, created_at, updated_at)
		 VALUES (1, 10, NULL, 'Ext-1', '203.0.113.5', 30001, '', 1, '', 1700000000, 1700000000)`); err != nil {
		t.Fatalf("insert ext_entry: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO sub_nodes (id, kind, inbound_id, forward_id, ext_entry_id, name, visible, sort, created_at, updated_at)
		 VALUES (103, 'external', 10, NULL, 1, '', 1, 40, 1700000000, 1700000000)`); err != nil {
		t.Fatalf("insert external sub_node: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `INSERT INTO plan_sub_nodes (plan_id, sub_node_id) VALUES (1, 103)`); err != nil {
		t.Fatalf("insert external plan_sub_node: %v", err)
	}

	// Down (latest -> 13)
	if _, err := p.DownTo(ctx, 13); err != nil {
		t.Fatalf("down -> 13: %v", err)
	}
	assertFKClean(rawDB)
	if gotSN := readSubNodes(rawDB); !reflect.DeepEqual(gotSN, wantSN) {
		t.Fatalf("sub_nodes mismatch after Down:\ngot:  %+v\nwant: %+v", gotSN, wantSN)
	}
	if gotPSN := readPlanSubNodes(rawDB); !reflect.DeepEqual(gotPSN, wantPSN) {
		t.Fatalf("plan_sub_nodes mismatch after Down:\ngot:  %+v\nwant: %+v", gotPSN, wantPSN)
	}

	// Re-Up (13 -> 14)
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("re-up 13 -> 14: %v", err)
	}
	assertFKClean(rawDB)
	if gotPSN := readPlanSubNodes(rawDB); !reflect.DeepEqual(gotPSN, wantPSN) {
		t.Fatalf("plan_sub_nodes mismatch after Re-Up:\ngot:  %+v\nwant: %+v", gotPSN, wantPSN)
	}
	rawDB.Close()

	// 验证旧版（v13）备份恢复到新版（PrepareCandidateDB + Open 校验 schema 与数据完整保留）
	if err := PrepareCandidateDB(ctx, backupV13Path); err != nil {
		t.Fatalf("PrepareCandidateDB on v13 backup: %v", err)
	}
	st, err := Open(ctx, backupV13Path)
	if err != nil {
		t.Fatalf("open restored v13 backup: %v", err)
	}
	defer st.Close()
	assertFKClean(st.DB)
	if gotSN := readSubNodes(st.DB); !reflect.DeepEqual(gotSN, wantSN) {
		t.Fatalf("sub_nodes mismatch after v13 backup restore:\ngot:  %+v\nwant: %+v", gotSN, wantSN)
	}
	if gotPSN := readPlanSubNodes(st.DB); !reflect.DeepEqual(gotPSN, wantPSN) {
		t.Fatalf("plan_sub_nodes mismatch after v13 backup restore:\ngot:  %+v\nwant: %+v", gotPSN, wantPSN)
	}
}

func TestExtEntryCRUDValidationCascadeAndAuth(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "ext.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// 创建 3 台服务器：落地 JP、中转 HK、中转 SG
	jp, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo JP", Address: "198.51.100.10", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create jp: %v", err)
	}
	hk, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo HK", Address: "198.51.100.20", TokenHash: "h2"})
	if err != nil {
		t.Fatalf("create hk: %v", err)
	}
	sg, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo SG", Address: "198.51.100.30", TokenHash: "h3"})
	if err != nil {
		t.Fatalf("create sg: %v", err)
	}

	// 入站 1：VLESS 443；入站 2：Snell 端口段 20000-20009 (span=10)
	vlessInb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: jp.ID, Tag: "vless-jp", Name: "JP VLESS", Protocol: wire.ProtoVLESS,
		Listen: "::", Port: 443, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create vless inbound: %v", err)
	}
	snellInb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: jp.ID, Tag: "snell-jp", Name: "JP Snell", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 20000, SettingsJSON: `{"version":5,"port_range_start":20000,"port_range_end":20009}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create snell inbound: %v", err)
	}

	// 单跳中转 HK -> JP VLESS；两跳中转 SG -> HK -> JP VLESS
	relays1, _, err := st.CreateRelayForwards(ctx, vlessInb.ID, []RelayCreateItem{
		{NodeID: hk.ID, Port: 20001, Name: "HK->JP"},
	})
	if err != nil || len(relays1) != 1 {
		t.Fatalf("create relay1: %v", err)
	}
	relays2, _, err := st.CreateChainedRelayForwards(ctx, relays1[0].ID, []RelayCreateItem{
		{NodeID: sg.ID, Port: 20002, Name: "SG->HK->JP"},
	})
	if err != nil || len(relays2) != 1 {
		t.Fatalf("create relay2: %v", err)
	}

	// 1. 校验拒绝场景
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &vlessInb.ID, Name: "Self", Host: "198.51.100.10", Port: 443, Enabled: true,
	}); !errors.Is(err, ErrExtEntrySameAsTarget) {
		t.Fatalf("expected ErrExtEntrySameAsTarget, got %v", err)
	}
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &vlessInb.ID, Name: "BadCIDR", Host: "203.0.113.5", Port: 30001, SourceIPs: "0.0.0.0/0", Enabled: true,
	}); !errors.Is(err, ErrExtEntryInvalid) {
		t.Fatalf("expected ErrExtEntryInvalid for 0.0.0.0/0, got %v", err)
	}
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &vlessInb.ID, Name: "BadLoopback", Host: "127.0.0.1", Port: 30001, Enabled: true,
	}); !errors.Is(err, ErrExtEntryInvalid) {
		t.Fatalf("expected ErrExtEntryInvalid for loopback host, got %v", err)
	}
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &snellInb.ID, Name: "Overflow", Host: "203.0.113.5", Port: 65530, Enabled: true,
	}); !errors.Is(err, ErrExtEntryInvalid) {
		t.Fatalf("expected ErrExtEntryInvalid for port range overflow, got %v", err)
	}

	// 2. 创建指向入站、单跳中转、两跳中转的外部入口
	extDirect, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &vlessInb.ID, Name: "Ext-Direct", Host: "203.0.113.5", Port: 30001,
		SourceIPs: "203.0.113.6, 2001:db8::5", Enabled: true, Remark: "nft direct",
	})
	if err != nil {
		t.Fatalf("create extDirect: %v", err)
	}
	if extDirect.SubNodeID <= 0 || extDirect.TargetNodeID != jp.ID || extDirect.LandingInboundID != vlessInb.ID {
		t.Fatalf("unexpected extDirect: %+v", extDirect)
	}
	// 重复 host+port 拒绝（大小写不敏感）
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &vlessInb.ID, Name: "Dup", Host: "203.0.113.5", Port: 30001, Enabled: true,
	}); !errors.Is(err, ErrExtEntryDuplicate) {
		t.Fatalf("expected ErrExtEntryDuplicate, got %v", err)
	}

	extSnell, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &snellInb.ID, Name: "Ext-Snell", Host: "203.0.113.5", Port: 31000, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create extSnell: %v", err)
	}
	if extSnell.PortSpan != 10 || extSnell.PortEnd != 31009 {
		t.Fatalf("expected span=10 port_end=31009, got span=%d end=%d", extSnell.PortSpan, extSnell.PortEnd)
	}

	extFwd2, err := st.CreateExtEntry(ctx, ExtEntryInput{
		ForwardID: &relays2[0].ID, Name: "Ext-2Hop", Host: "203.0.113.9", Port: 30002, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create extFwd2: %v", err)
	}
	if extFwd2.TargetNodeID != sg.ID || extFwd2.LandingInboundID != vlessInb.ID || len(extFwd2.Chain) != 2 {
		t.Fatalf("unexpected extFwd2: %+v", extFwd2)
	}

	// 3. 只分配外部入口给用户的套餐：用户必须拥有落地入站授权（含 Snell 端口分配），但可见订阅节点只有外部入口
	planExtOnly, err := st.CreatePlan(ctx, Plan{
		Name: "ExtOnly", PeriodKind: PeriodNone, CountMode: CountModeBoth, Multiplier: 1,
		SubNodeIDs: []int64{extDirect.SubNodeID, extSnell.SubNodeID},
	})
	if err != nil {
		t.Fatalf("create planExtOnly: %v", err)
	}
	user, err := st.CreateUser(ctx, User{Name: "bob", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: user.ID, PlanID: planExtOnly.ID}, nil); err != nil {
		t.Fatalf("assign planExtOnly: %v", err)
	}

	authInbs, err := st.ListEnabledInboundsForUser(ctx, user.ID)
	if err != nil || len(authInbs) != 2 {
		t.Fatalf("expected 2 authorized inbounds, got %d err=%v", len(authInbs), err)
	}
	userPorts, err := st.ListUserPortsByUser(ctx, user.ID)
	if err != nil || userPorts[snellInb.ID] < 20000 || userPorts[snellInb.ID] > 20009 {
		t.Fatalf("expected snell user port in [20000,20009], got %+v err=%v", userPorts, err)
	}
	visSubNodes, err := st.ListVisibleSubNodesForUser(ctx, user.ID)
	if err != nil || len(visSubNodes) != 2 {
		t.Fatalf("expected 2 visible sub_nodes, got %+v err=%v", visSubNodes, err)
	}
	for _, sn := range visSubNodes {
		if sn.Kind != SubNodeKindExternal {
			t.Fatalf("expected only external sub_nodes, got kind=%s", sn.Kind)
		}
	}

	// 4. 用量统计不重复：写入直连流量，外部入口必须为 0 且标注 MergedTarget
	dayStart := Now() - (Now() % 86400)
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO traffic_daily (day, user_id, inbound_id, up, down) VALUES (?, ?, ?, 1000, 2000)`,
		dayStart, user.ID, vlessInb.ID,
	); err != nil {
		t.Fatalf("insert traffic_daily: %v", err)
	}
	trafficStats, err := st.QuerySubNodeTraffic(ctx, dayStart-3600, dayStart+86400)
	if err != nil {
		t.Fatalf("QuerySubNodeTraffic: %v", err)
	}
	var sumUp, sumDown int64
	foundDirectExt, foundRelayExt := false, false
	for _, ts := range trafficStats {
		sumUp += ts.Up
		sumDown += ts.Down
		if ts.SubNode.Kind == SubNodeKindExternal {
			if ts.Up != 0 || ts.Down != 0 {
				t.Fatalf("external sub_node should have 0 traffic, got up=%d down=%d", ts.Up, ts.Down)
			}
			if ts.SubNode.ExtEntryID != nil && *ts.SubNode.ExtEntryID == extDirect.ID {
				foundDirectExt = true
				if ts.MergedTarget != "direct" {
					t.Fatalf("expected MergedTarget=direct, got %q", ts.MergedTarget)
				}
			}
			if ts.SubNode.ExtEntryID != nil && *ts.SubNode.ExtEntryID == extFwd2.ID {
				foundRelayExt = true
				if ts.MergedTarget != "relay" {
					t.Fatalf("expected MergedTarget=relay, got %q", ts.MergedTarget)
				}
			}
		}
	}
	if !foundDirectExt || !foundRelayExt {
		t.Fatalf("missing external entries in traffic stats: direct=%v relay=%v", foundDirectExt, foundRelayExt)
	}
	if sumUp != 1000 || sumDown != 2000 {
		t.Fatalf("double counted traffic: sumUp=%d sumDown=%d want 1000/2000", sumUp, sumDown)
	}

	// 5. 级联删除：删除转发 relays2[0] 自动级联删除 extFwd2
	if err := st.DeleteForward(ctx, relays2[0].ID); err != nil {
		t.Fatalf("delete relay2: %v", err)
	}
	if _, err := st.GetExtEntry(ctx, extFwd2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected extFwd2 cascade deleted, got err=%v", err)
	}

	// 6. 删除外部入口 extDirect 后，套餐不再包含它
	if _, affected, err := st.DeleteExtEntry(ctx, extDirect.ID); err != nil {
		t.Fatalf("delete extDirect: %v", err)
	} else if len(affected) == 0 {
		t.Fatalf("expected landing node affected when deleting plan-referenced extDirect")
	}
}

func TestExtEntryDeleteForwardAndDeleteRelayNodeRevokesLandingAuth(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "ext-revoke.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	jp, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo JP", Address: "198.51.100.10", TokenHash: "h-jp"})
	if err != nil {
		t.Fatalf("create jp: %v", err)
	}
	hk, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo HK", Address: "198.51.100.20", TokenHash: "h-hk"})
	if err != nil {
		t.Fatalf("create hk: %v", err)
	}

	// 落地 Snell 端口段入站（20000-20009）
	snellInb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: jp.ID, Tag: "snell-jp", Name: "JP Snell", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 20000, SettingsJSON: `{"version":5,"port_range_start":20000,"port_range_end":20009}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create snell inbound: %v", err)
	}

	// 查找直连订阅节点
	allSNs, err := st.ListSubNodes(ctx, SubNodeFilter{InboundID: snellInb.ID, Kind: SubNodeKindDirect})
	if err != nil || len(allSNs) != 1 {
		t.Fatalf("find direct sub_node: %+v err=%v", allSNs, err)
	}
	directSNID := allSNs[0].ID

	// 创建两个用户：userA（仅外部入口）与 userB（外部入口 + 直连）
	userA, err := st.CreateUser(ctx, User{
		Name: "userA", UUID: "aaaa1111-1111-1111-1111-111111111111", SubToken: "tok-a",
		SocksUser: "socksA", SocksPass: "passA", SnellPSK: "pskA", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create userA: %v", err)
	}
	userB, err := st.CreateUser(ctx, User{
		Name: "userB", UUID: "bbbb2222-2222-2222-2222-222222222222", SubToken: "tok-b",
		SocksUser: "socksB", SocksPass: "passB", SnellPSK: "pskB", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create userB: %v", err)
	}

	// ---------- 场景 1：删除中转转发 fwd1 ----------
	rel1, _, err := st.CreateRelayForwards(ctx, snellInb.ID, []RelayCreateItem{
		{NodeID: hk.ID, Port: 21000, Name: "HK->JP Snell 1"},
	})
	if err != nil || len(rel1) != 1 {
		t.Fatalf("create rel1: %v", err)
	}
	ext1, err := st.CreateExtEntry(ctx, ExtEntryInput{
		ForwardID: &rel1[0].ID, Name: "Ext-Fwd1", Host: "203.0.113.5", Port: 31000, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create ext1: %v", err)
	}

	planExtOnly, err := st.CreatePlan(ctx, Plan{
		Name: "ExtOnly1", PeriodKind: PeriodNone, CountMode: CountModeBoth, Multiplier: 1,
		SubNodeIDs: []int64{ext1.SubNodeID},
	})
	if err != nil {
		t.Fatalf("create planExtOnly: %v", err)
	}
	planWithDirect, err := st.CreatePlan(ctx, Plan{
		Name: "ExtPlusDirect", PeriodKind: PeriodNone, CountMode: CountModeBoth, Multiplier: 1,
		SubNodeIDs: []int64{ext1.SubNodeID, directSNID},
	})
	if err != nil {
		t.Fatalf("create planWithDirect: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: userA.ID, PlanID: planExtOnly.ID}, nil); err != nil {
		t.Fatalf("assign planExtOnly to userA: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: userB.ID, PlanID: planWithDirect.ID}, nil); err != nil {
		t.Fatalf("assign planWithDirect to userB: %v", err)
	}

	portsBeforeA, _ := st.ListUserPortsByUser(ctx, userA.ID)
	portsBeforeB, _ := st.ListUserPortsByUser(ctx, userB.ID)
	if portsBeforeA[snellInb.ID] == 0 || portsBeforeB[snellInb.ID] == 0 {
		t.Fatalf("expected both users allocated ports before delete: A=%+v B=%+v", portsBeforeA, portsBeforeB)
	}
	jpBefore1, _ := st.GetNode(ctx, jp.ID)

	if err := st.DeleteForward(ctx, rel1[0].ID); err != nil {
		t.Fatalf("DeleteForward rel1: %v", err)
	}

	jpAfter1, _ := st.GetNode(ctx, jp.ID)
	if jpAfter1.Revision <= jpBefore1.Revision {
		t.Fatalf("expected landing node revision bumped after DeleteForward: before=%d after=%d", jpBefore1.Revision, jpAfter1.Revision)
	}
	if nodesA, _ := st.ListEnabledInboundsForUser(ctx, userA.ID); len(nodesA) != 0 {
		t.Fatalf("userA should lose landing authorization after DeleteForward, got %v", nodesA)
	}
	if portsAfterA, _ := st.ListUserPortsByUser(ctx, userA.ID); portsAfterA[snellInb.ID] != 0 {
		t.Fatalf("userA user_port should be reclaimed after DeleteForward, got %+v", portsAfterA)
	}
	if nodesB, _ := st.ListEnabledInboundsForUser(ctx, userB.ID); len(nodesB) != 1 || nodesB[0].NodeID != jp.ID {
		t.Fatalf("userB should retain landing authorization via direct node, got %v", nodesB)
	}
	if portsAfterB, _ := st.ListUserPortsByUser(ctx, userB.ID); portsAfterB[snellInb.ID] != portsBeforeB[snellInb.ID] {
		t.Fatalf("userB user_port should remain unchanged: got %d want %d", portsAfterB[snellInb.ID], portsBeforeB[snellInb.ID])
	}

	// ---------- 场景 2：删除中转服务器 hk ----------
	rel2, _, err := st.CreateRelayForwards(ctx, snellInb.ID, []RelayCreateItem{
		{NodeID: hk.ID, Port: 22000, Name: "HK->JP Snell 2"},
	})
	if err != nil || len(rel2) != 1 {
		t.Fatalf("create rel2: %v", err)
	}
	ext2, err := st.CreateExtEntry(ctx, ExtEntryInput{
		ForwardID: &rel2[0].ID, Name: "Ext-Fwd2", Host: "203.0.113.6", Port: 32000, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create ext2: %v", err)
	}
	planExtOnly2, err := st.CreatePlan(ctx, Plan{
		Name: "ExtOnly2", PeriodKind: PeriodNone, CountMode: CountModeBoth, Multiplier: 1,
		SubNodeIDs: []int64{ext2.SubNodeID},
	})
	if err != nil {
		t.Fatalf("create planExtOnly2: %v", err)
	}
	userC, err := st.CreateUser(ctx, User{
		Name: "userC", UUID: "cccc3333-3333-3333-3333-333333333333", SubToken: "tok-c",
		SocksUser: "socksC", SocksPass: "passC", SnellPSK: "pskC", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create userC: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: userC.ID, PlanID: planExtOnly2.ID}, nil); err != nil {
		t.Fatalf("assign planExtOnly2 to userC: %v", err)
	}
	if portsBeforeC, _ := st.ListUserPortsByUser(ctx, userC.ID); portsBeforeC[snellInb.ID] == 0 {
		t.Fatalf("expected userC allocated snell port before DeleteNode, got %+v", portsBeforeC)
	}
	jpBefore2, _ := st.GetNode(ctx, jp.ID)

	affected, err := st.DeleteNodeWithAffected(ctx, hk.ID)
	if err != nil {
		t.Fatalf("DeleteNodeWithAffected hk: %v", err)
	}
	foundJP := false
	for _, nid := range affected {
		if nid == jp.ID {
			foundJP = true
		}
	}
	if !foundJP {
		t.Fatalf("expected landing node JP (%d) in affected nodes after deleting relay server HK, got %v", jp.ID, affected)
	}
	jpAfter2, _ := st.GetNode(ctx, jp.ID)
	if jpAfter2.Revision <= jpBefore2.Revision {
		t.Fatalf("expected landing node revision bumped after DeleteNodeWithAffected: before=%d after=%d", jpBefore2.Revision, jpAfter2.Revision)
	}
	if nodesC, _ := st.ListEnabledInboundsForUser(ctx, userC.ID); len(nodesC) != 0 {
		t.Fatalf("userC should lose landing authorization after DeleteNodeWithAffected, got %v", nodesC)
	}
	if portsAfterC, _ := st.ListUserPortsByUser(ctx, userC.ID); portsAfterC[snellInb.ID] != 0 {
		t.Fatalf("userC user_port should be reclaimed after DeleteNodeWithAffected, got %+v", portsAfterC)
	}
	if portsAfterB2, _ := st.ListUserPortsByUser(ctx, userB.ID); portsAfterB2[snellInb.ID] != portsBeforeB[snellInb.ID] {
		t.Fatalf("userB user_port should remain unchanged after DeleteNodeWithAffected: got %d want %d", portsAfterB2[snellInb.ID], portsBeforeB[snellInb.ID])
	}
}
