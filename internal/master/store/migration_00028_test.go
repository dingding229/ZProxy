package store

import (
	"context"
	"database/sql"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/pressly/goose/v3"

	"zproxy/migrations"
)

func TestMigration00027To00028PreservesForwardChildTables(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "migrate_00028.db")

	// 1. 将新库迁移到 00027（NF2 之前的状态）
	rawDB, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	subFS, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		rawDB.Close()
		t.Fatalf("fs.Sub: %v", err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, rawDB, subFS)
	if err != nil {
		rawDB.Close()
		t.Fatalf("goose.NewProvider: %v", err)
	}
	if _, err := provider.UpTo(ctx, 27); err != nil {
		rawDB.Close()
		t.Fatalf("goose UpTo 27: %v", err)
	}

	// 2. 在 00027 库中写入节点、入站、forwards 及子表 forward_traffic_hourly / forward_conn_logs
	now := int64(1700000000)
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO nodes (id, name, address, token_hash, enabled, revision, created_at, updated_at)
		 VALUES (1, 'landing', '203.0.113.10', 'h1', 1, 1, ?, ?),
		        (2, 'relayB',  '198.51.100.20', 'h2', 1, 1, ?, ?),
		        (3, 'relayA',  '198.51.100.30', 'h3', 1, 1, ?, ?)`,
		now, now, now, now, now, now,
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert nodes: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO inbounds (id, node_id, tag, name, protocol, listen, port, settings_json, all_users, enabled, created_at, updated_at)
		 VALUES (10, 1, 'ss-1', 'landing | SS', 'shadowsocks', '::', 20001, '{"method":"aes-128-gcm"}', 1, 1, ?, ?)`,
		now, now,
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert inbound: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO forwards (id, node_id, name, listen, port, port_span, network, targets, balance, health_check, conn_log, udp_idle_sec, enabled, remark, kind, relay_inbound_id, created_at, updated_at)
		 VALUES (100, 2, 'gen-fwd', '::', 30001, 1, 'tcp', '[{"addr":"1.1.1.1:443","weight":1}]', 'roundrobin', 0, 0, 0, 1, '', 'generic', NULL, ?, ?),
		        (101, 2, 'hop-b',   '::', 31001, 1, 'tcp+udp', '[{"addr":"203.0.113.10:20001","weight":1}]', 'roundrobin', 1, 0, 0, 1, '', 'relay', 10, ?, ?)`,
		now, now, now, now,
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert forwards: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO forward_traffic_hourly (forward_id, hour_ts, up, down)
		 VALUES (100, 1700000000, 1024, 2048),
		        (101, 1700000000, 4096, 8192)`,
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert forward_traffic_hourly: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO forward_conn_logs (ts, forward_id, network, source, target)
		 VALUES (1700000001, 100, 'tcp', '10.0.0.1:12345', '1.1.1.1:443'),
		        (1700000002, 101, 'tcp', '10.0.0.2:12346', '203.0.113.10:20001')`,
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert forward_conn_logs: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close rawDB: %v", err)
	}

	// 3. 经真实 store.Open 路径（连接池 MaxOpenConns=4 + foreign_keys(1)）升级到最新迁移
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open upgrade from 00027: %v", err)
	}
	defer st.Close()

	// 4. 断言 forwards 与子表行数完整保留
	for _, tc := range []struct {
		table string
		want  int
	}{
		{"forwards", 2},
		{"forward_traffic_hourly", 2},
		{"forward_conn_logs", 2},
	} {
		var cnt int
		if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+tc.table).Scan(&cnt); err != nil {
			t.Fatalf("count %s: %v", tc.table, err)
		}
		if cnt != tc.want {
			t.Fatalf("table %s row count after upgrade: got %d, want %d", tc.table, cnt, tc.want)
		}
	}

	// 5. 断言 PRAGMA foreign_key_check 为空
	fkRows, err := st.DB.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatalf("PRAGMA foreign_key_check: %v", err)
	}
	defer fkRows.Close()
	if fkRows.Next() {
		var tbl, parent string
		var rowid, fkid int64
		_ = fkRows.Scan(&tbl, &rowid, &parent, &fkid)
		t.Fatalf("foreign_key_check failed: table=%s rowid=%d parent=%s fkid=%d", tbl, rowid, parent, fkid)
	}

	// 6. 验证升级后可以创建多层转发，且新跳同时记录最终落地 relay_inbound_id=10 与上游 relay_forward_id=101
	created, _, err := st.CreateChainedRelayForwards(ctx, 101, []RelayCreateItem{
		{NodeID: 3, Port: 32001, Network: "tcp"},
	})
	if err != nil {
		t.Fatalf("CreateChainedRelayForwards after upgrade: %v", err)
	}
	if len(created) != 1 || created[0].RelayInboundID == nil || *created[0].RelayInboundID != 10 ||
		created[0].RelayForwardID == nil || *created[0].RelayForwardID != 101 {
		t.Fatalf("unexpected chained relay after upgrade: %+v", created)
	}
}
