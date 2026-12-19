package store

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pressly/goose/v3"

	"zproxy/internal/wire"
	"zproxy/migrations"
)

func TestMigration00015ExtEntryUserUpDown(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "mig15.db")
	rawDB := openDBAtVersion(t, dbPath, 14)

	sub, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		rawDB.Close()
		t.Fatalf("fs.Sub: %v", err)
	}
	prov, err := goose.NewProvider(goose.DialectSQLite3, rawDB, sub, goose.WithAllowOutofOrder(true))
	if err != nil {
		rawDB.Close()
		t.Fatalf("goose provider: %v", err)
	}

	now := int64(1700000000)
	for _, stmt := range []string{
		`INSERT INTO nodes (id, name, address, token_hash, token_enc, enabled, revision, applied_rev, agent_version, sysinfo_json, last_seen_at, last_traffic_seq, sort, created_at, updated_at)
		 VALUES (1, 'Demo JP', '203.0.113.10', 'th1', 'te1', 1, 1, 1, '1.0.0', '{}', 1700000000, 0, 10, 1700000000, 1700000000)`,
		`INSERT INTO inbounds (id, node_id, tag, name, protocol, listen, port, settings_json, access_log, enabled, sort, created_at, updated_at)
		 VALUES (10, 1, 'snell-mig15', 'JP Snell', 'snell', '::', 20000, '{"version":5,"port_range_start":20000,"port_range_end":20009}', 0, 1, 10, 1700000000, 1700000000)`,
	} {
		if _, err := rawDB.ExecContext(ctx, stmt); err != nil {
			rawDB.Close()
			t.Fatalf("seed v14: %v", err)
		}
	}
	res, err := rawDB.ExecContext(ctx,
		`INSERT INTO ext_entries (inbound_id, forward_id, name, host, port, source_ips, enabled, remark, created_at, updated_at)
		 VALUES (10, NULL, 'Legacy-Ext', '203.0.113.50', 30000, '', 1, '', ?, ?)`,
		now, now,
	)
	if err != nil {
		rawDB.Close()
		t.Fatalf("insert legacy ext_entry: %v", err)
	}
	legacyID, _ := res.LastInsertId()
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO sub_nodes (kind, inbound_id, forward_id, ext_entry_id, name, visible, sort, created_at, updated_at)
		 VALUES ('external', 10, NULL, ?, 'Legacy-SN', 1, 100, ?, ?)`,
		legacyID, now, now,
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert legacy sub_node: %v", err)
	}

	// 升到 00015
	if _, err := prov.UpTo(ctx, 15); err != nil {
		rawDB.Close()
		t.Fatalf("up to 15: %v", err)
	}
	rawDB.Close()

	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store after up: %v", err)
	}
	got, err := st.GetExtEntry(ctx, legacyID)
	if err != nil {
		st.Close()
		t.Fatalf("get legacy ext_entry after up: %v", err)
	}
	if got.UserID != nil || got.PortSpan != 10 || got.PortEnd != 30009 {
		st.Close()
		t.Fatalf("legacy ext_entry mutated after migration 00015: %+v", got)
	}
	st.Close()

	// 降回 00014 验证 external sub_node 不被级联清空，再升回 00015
	db2 := openDBAtVersion(t, dbPath, 15)
	defer db2.Close()
	prov2, err := goose.NewProvider(goose.DialectSQLite3, db2, sub, goose.WithAllowOutofOrder(true))
	if err != nil {
		t.Fatalf("goose provider2: %v", err)
	}
	if _, err := prov2.DownTo(ctx, 14); err != nil {
		t.Fatalf("down to 14: %v", err)
	}
	var snCnt int
	if err := db2.QueryRowContext(ctx, `SELECT COUNT(*) FROM sub_nodes WHERE kind = 'external' AND ext_entry_id = ?`, legacyID).Scan(&snCnt); err != nil {
		t.Fatalf("count external sub_nodes after down: %v", err)
	}
	if snCnt != 1 {
		t.Fatalf("expected external sub_node preserved on down, got %d", snCnt)
	}
	if _, err := prov2.UpTo(ctx, 15); err != nil {
		t.Fatalf("up to 15 second time: %v", err)
	}
}

func TestExtEntryUserBindingPortMappingOverlapCascadeAndReassign(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "extuser.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	landNode, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo JP", Address: "203.0.113.10", TokenHash: "tok-jp"})
	if err != nil {
		t.Fatalf("create landNode: %v", err)
	}
	relayNode1, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo HK", Address: "198.51.100.10", TokenHash: "tok-hk"})
	if err != nil {
		t.Fatalf("create relayNode1: %v", err)
	}
	relayNode2, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo SG", Address: "198.51.100.20", TokenHash: "tok-sg"})
	if err != nil {
		t.Fatalf("create relayNode2: %v", err)
	}

	inbSnell, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: landNode.ID, Tag: "snell-jp", Protocol: wire.ProtoSnell, Port: 20000, PublicPort: 40000,
		SettingsJSON: `{"version":5,"port_range_start":20000,"port_range_end":20009}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create snell inbound: %v", err)
	}
	inbVless, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: landNode.ID, Tag: "vless-jp", Protocol: wire.ProtoVLESS, Port: 443, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create vless inbound: %v", err)
	}

	// 两跳中转：SG(fwd2, port 22000, public 52000) -> HK(fwd1, port 21000, public 51000) -> JP(snell 20000..20009)
	fwd1List, _, err := st.CreateRelayForwards(ctx, inbSnell.ID, []RelayCreateItem{{
		NodeID: relayNode1.ID, Name: "HK->JP", Port: 21000, PublicPort: 51000, Network: "tcp",
	}})
	if err != nil || len(fwd1List) != 1 {
		t.Fatalf("create fwd1: %v", err)
	}
	fwd1 := fwd1List[0]
	fwd2List, _, err := st.CreateChainedRelayForwards(ctx, fwd1.ID, []RelayCreateItem{{
		NodeID: relayNode2.ID, Name: "SG->HK", Port: 22000, PublicPort: 52000, Network: "tcp",
	}})
	if err != nil || len(fwd2List) != 1 {
		t.Fatalf("create fwd2: %v", err)
	}
	fwd2 := fwd2List[0]

	userA, err := st.CreateUser(ctx, User{Name: "demo-alice", SubToken: "tok-a", UUID: "11111111-1111-1111-1111-111111111101", SocksUser: "sa", SocksPass: "pa", Enabled: true})
	if err != nil {
		t.Fatalf("create userA: %v", err)
	}
	userB, err := st.CreateUser(ctx, User{Name: "demo-bob", SubToken: "tok-b", UUID: "11111111-1111-1111-1111-111111111102", SocksUser: "sb", SocksPass: "pb", Enabled: true})
	if err != nil {
		t.Fatalf("create userB: %v", err)
	}
	userUnassigned, err := st.CreateUser(ctx, User{Name: "demo-carol", SubToken: "tok-c", UUID: "11111111-1111-1111-1111-111111111103", SocksUser: "sc", SocksPass: "pc", Enabled: true})
	if err != nil {
		t.Fatalf("create userUnassigned: %v", err)
	}

	// 手动给 userA 分配 20000 (offset=0)，userB 分配 20003 (offset=3)
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO user_ports (node_id, user_id, inbound_id, port) VALUES (?, ?, ?, 20000), (?, ?, ?, 20003)`,
		landNode.ID, userA.ID, inbSnell.ID, landNode.ID, userB.ID, inbSnell.ID); err != nil {
		t.Fatalf("insert user_ports: %v", err)
	}

	// 1. 非端口段入站不能绑定用户 → ErrExtEntryInvalid
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &inbVless.ID, UserID: &userB.ID, Name: "Bad-NonRange", Host: "203.0.113.50", Port: 30001, Enabled: true,
	}); !errors.Is(err, ErrExtEntryInvalid) {
		t.Fatalf("expected ErrExtEntryInvalid for non-range inbound, got %v", err)
	}

	// 2. 不存在的用户 → ErrExtEntryUserNotFound
	missingUID := int64(999999)
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &inbSnell.ID, UserID: &missingUID, Name: "Bad-NoUser", Host: "203.0.113.50", Port: 30001, Enabled: true,
	}); !errors.Is(err, ErrExtEntryUserNotFound) {
		t.Fatalf("expected ErrExtEntryUserNotFound, got %v", err)
	}

	// 3. 未分配端口的用户 → ErrExtEntryInvalid（该用户尚未分配到此入站的端口）
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &inbSnell.ID, UserID: &userUnassigned.ID, Name: "Bad-NoPort", Host: "203.0.113.50", Port: 30001, Enabled: true,
	}); !errors.Is(err, ErrExtEntryInvalid) || !strings.Contains(err.Error(), "尚未分配") {
		t.Fatalf("expected unassigned port error, got %v", err)
	}

	// 4. same_as_target 按换算后的用户端口校验（JP Address=203.0.113.10, userB 端口 20003 / 对外 40003）
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &inbSnell.ID, UserID: &userB.ID, Name: "SameAsDirect", Host: "203.0.113.10", Port: 20003, Enabled: true,
	}); !errors.Is(err, ErrExtEntrySameAsTarget) {
		t.Fatalf("expected ErrExtEntrySameAsTarget on user listen port 20003, got %v", err)
	}
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &inbSnell.ID, UserID: &userB.ID, Name: "SameAsDirectPub", Host: "203.0.113.10", Port: 40003, Enabled: true,
	}); !errors.Is(err, ErrExtEntrySameAsTarget) {
		t.Fatalf("expected ErrExtEntrySameAsTarget on user public port 40003, got %v", err)
	}

	// 5. 创建直连用户 B 外部入口（端口 65535，按 1 端口校验通过）与两跳中转用户 B 外部入口
	extDirectB, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &inbSnell.ID, UserID: &userB.ID, Name: "Ext-Direct-Bob", Host: "203.0.113.60", Port: 65535, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create extDirectB: %v", err)
	}
	if extDirectB.PortSpan != 1 || extDirectB.PortEnd != 65535 || extDirectB.UserPort != 20003 || extDirectB.UserPortUnassigned ||
		extDirectB.TargetListenPort != 20003 || extDirectB.TargetPublicPort != 40003 || extDirectB.UserName != "demo-bob" {
		t.Fatalf("unexpected extDirectB fields: %+v", extDirectB)
	}

	extRelayB, err := st.CreateExtEntry(ctx, ExtEntryInput{
		ForwardID: &fwd2.ID, UserID: &userB.ID, Name: "Ext-SG-Bob", Host: "203.0.113.61", Port: 31005, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create extRelayB: %v", err)
	}
	// fwd2 起始 22000 / 对外 52000，offset=3 → 22003 / 52003
	if extRelayB.PortSpan != 1 || extRelayB.PortEnd != 31005 || extRelayB.UserPort != 20003 ||
		extRelayB.TargetListenPort != 22003 || extRelayB.TargetPublicPort != 52003 {
		t.Fatalf("unexpected extRelayB mapped ports: %+v", extRelayB)
	}

	// 6. 重叠冲突校验：同目标同 host 整段 32000..32009 与单端口 32005 冲突；单端口与单端口 32005 冲突
	extRange, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &inbSnell.ID, Name: "Ext-FullRange", Host: "203.0.113.70", Port: 32000, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create extRange: %v", err)
	}
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &inbSnell.ID, UserID: &userB.ID, Name: "Ext-OverlapSingle", Host: "203.0.113.70", Port: 32005, Enabled: true,
	}); !errors.Is(err, ErrExtEntryDuplicate) || !strings.Contains(err.Error(), "Ext-FullRange") {
		t.Fatalf("expected overlap conflict naming Ext-FullRange, got %v", err)
	}
	// 反向：先建单端口 33005，再建覆盖它的整段 33000..33009 → 冲突
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &inbSnell.ID, UserID: &userB.ID, Name: "Ext-SingleFirst", Host: "203.0.113.70", Port: 33005, Enabled: true,
	}); err != nil {
		t.Fatalf("create Ext-SingleFirst: %v", err)
	}
	if _, err := st.CreateExtEntry(ctx, ExtEntryInput{
		InboundID: &inbSnell.ID, Name: "Ext-RangeOverlap", Host: "203.0.113.70", Port: 33000, Enabled: true,
	}); !errors.Is(err, ErrExtEntryDuplicate) || !strings.Contains(err.Error(), "Ext-SingleFirst") {
		t.Fatalf("expected range-over-single overlap naming Ext-SingleFirst, got %v", err)
	}
	_ = extRange

	// 7. 用户换端口后（20003 -> 20007，offset=7），查询自动反映新端口
	if _, err := st.DB.ExecContext(ctx, `UPDATE user_ports SET port = 20007 WHERE user_id = ? AND inbound_id = ?`, userB.ID, inbSnell.ID); err != nil {
		t.Fatalf("update user_port: %v", err)
	}
	reloadedDirect, err := st.GetExtEntry(ctx, extDirectB.ID)
	if err != nil {
		t.Fatalf("reload extDirectB: %v", err)
	}
	if reloadedDirect.UserPort != 20007 || reloadedDirect.TargetListenPort != 20007 || reloadedDirect.TargetPublicPort != 40007 {
		t.Fatalf("expected updated direct ports 20007/40007, got %+v", reloadedDirect)
	}
	reloadedRelay, err := st.GetExtEntry(ctx, extRelayB.ID)
	if err != nil {
		t.Fatalf("reload extRelayB: %v", err)
	}
	if reloadedRelay.UserPort != 20007 || reloadedRelay.TargetListenPort != 22007 || reloadedRelay.TargetPublicPort != 52007 {
		t.Fatalf("expected updated relay ports 22007/52007, got %+v", reloadedRelay)
	}

	// 8. sub_nodes 列表带 ext_entry_user_id / ext_entry_user_name 且单端口不设 ExtEntryPortEnd
	sns, err := st.ListSubNodes(ctx, SubNodeFilter{Kind: SubNodeKindExternal})
	if err != nil {
		t.Fatalf("ListSubNodes: %v", err)
	}
	var foundBoundSN bool
	for _, sn := range sns {
		if sn.ExtEntryID != nil && *sn.ExtEntryID == extDirectB.ID {
			foundBoundSN = true
			if sn.ExtEntryUserID == nil || *sn.ExtEntryUserID != userB.ID || sn.ExtEntryUserName != "demo-bob" || sn.ExtEntryPortEnd != 0 {
				t.Fatalf("unexpected bound external sub_node: %+v", sn)
			}
		}
	}
	if !foundBoundSN {
		t.Fatal("bound external sub_node not found")
	}

	// 9. 绑定用户暂时失去端口后（如移出套餐）：user_id 未变时允许 PUT 改名/停用，换绑到未分配用户仍拒绝，删除后快照恢复允许（用户仍存在）
	if _, err := st.DB.ExecContext(ctx, `DELETE FROM user_ports WHERE user_id = ? AND inbound_id = ?`, userB.ID, inbSnell.ID); err != nil {
		t.Fatalf("clear userB port: %v", err)
	}
	updUnassigned, err := st.UpdateExtEntry(ctx, extDirectB.ID, ExtEntryInput{
		InboundID: extDirectB.InboundID,
		UserID:    &userB.ID,
		Name:      "Ext-Direct-Bob-Disabled",
		Host:      extDirectB.Host,
		Port:      extDirectB.Port,
		Enabled:   false,
		Remark:    "user temporarily unassigned",
	})
	if err != nil {
		t.Fatalf("UpdateExtEntry with unchanged user_id while port unassigned must succeed, got %v", err)
	}
	if updUnassigned.Name != "Ext-Direct-Bob-Disabled" || updUnassigned.Enabled || !updUnassigned.UserPortUnassigned || updUnassigned.EffectiveEnabled {
		t.Fatalf("unexpected updUnassigned: %+v", updUnassigned)
	}
	// 换绑到另一个未分配端口的用户 → 必须拒绝
	if _, err := st.UpdateExtEntry(ctx, extDirectB.ID, ExtEntryInput{
		InboundID: extDirectB.InboundID,
		UserID:    &userUnassigned.ID,
		Name:      "Ext-Rebind-Carol",
		Host:      extDirectB.Host,
		Port:      extDirectB.Port,
		Enabled:   true,
	}); !errors.Is(err, ErrExtEntryInvalid) || !strings.Contains(err.Error(), "尚未分配") {
		t.Fatalf("rebinding to unassigned user must be rejected, got %v", err)
	}
	// 删除后在 userB 仍存在（但无端口）时从快照恢复 → 允许恢复
	snapUnassigned := makeExtEntrySnapshot(updUnassigned)
	if _, _, err := st.DeleteExtEntry(ctx, extDirectB.ID); err != nil {
		t.Fatalf("delete extDirectB before restore: %v", err)
	}
	restoredUnassigned, recreated, err := st.RestoreExtEntryFromSnapshot(ctx, extDirectB.ID, snapUnassigned)
	if err != nil || !recreated || !restoredUnassigned.UserPortUnassigned {
		t.Fatalf("restore snapshot while bound user exists without port must succeed, got err=%v recreated=%v entry=%+v", err, recreated, restoredUnassigned)
	}

	// 10. 删除用户级联删除其绑定的外部入口，且从快照恢复时返回 ErrExtEntryUserNotFound
	snapBeforeDel := makeExtEntrySnapshot(restoredUnassigned)
	if err := st.DeleteUser(ctx, userB.ID); err != nil {
		t.Fatalf("delete userB: %v", err)
	}
	if _, err := st.GetExtEntry(ctx, restoredUnassigned.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected restoredUnassigned cascade-deleted with userB, got %v", err)
	}
	if _, _, err := st.RestoreExtEntryFromSnapshot(ctx, restoredUnassigned.ID, snapBeforeDel); !errors.Is(err, ErrExtEntryUserNotFound) {
		t.Fatalf("expected ErrExtEntryUserNotFound on restore after user deleted, got %v", err)
	}
}
