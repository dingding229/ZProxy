package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pressly/goose/v3"

	"zproxy/internal/wire"
	"zproxy/migrations"
)

func TestMigrationOutOfOrder00006Before00004(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ooo.db")
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	// 1. 构造只包含 00001..00003 和 00006 的文件系统（跳过 00004 / 00005）
	sub, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		t.Fatalf("fs.Sub: %v", err)
	}
	memFS := fstest.MapFS{}
	entries, err := fs.ReadDir(sub, ".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".sql") {
			continue
		}
		// 仅加载 00001..00003 与 00006，验证 00006 先于 00004 执行（不加载依赖 00004 的后续迁移）。
		if !(strings.HasPrefix(ent.Name(), "00001_") ||
			strings.HasPrefix(ent.Name(), "00002_") ||
			strings.HasPrefix(ent.Name(), "00003_") ||
			strings.HasPrefix(ent.Name(), "00006_")) {
			continue
		}
		data, err := fs.ReadFile(sub, ent.Name())
		if err != nil {
			t.Fatalf("ReadFile %s: %v", ent.Name(), err)
		}
		memFS[ent.Name()] = &fstest.MapFile{Data: data}
	}

	p1, err := goose.NewProvider(goose.DialectSQLite3, db, memFS, goose.WithAllowOutofOrder(true))
	if err != nil {
		t.Fatalf("NewProvider #1: %v", err)
	}
	if _, err := p1.Up(ctx); err != nil {
		t.Fatalf("Up #1 (00006 before 00004): %v", err)
	}

	// 验证 forwards 表已存在
	var tbl string
	if err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name='forwards'`).Scan(&tbl); err != nil {
		t.Fatalf("forwards table missing after Up #1: %v", err)
	}

	// 2. 事后补上 00004 迁移，验证仍能正确执行
	memFS["00004_late_migration.sql"] = &fstest.MapFile{
		Data: []byte("-- +goose Up\nCREATE TABLE late_a1_test (id INTEGER PRIMARY KEY);\n-- +goose Down\nDROP TABLE late_a1_test;\n"),
	}
	p2, err := goose.NewProvider(goose.DialectSQLite3, db, memFS, goose.WithAllowOutofOrder(true))
	if err != nil {
		t.Fatalf("NewProvider #2: %v", err)
	}
	res, err := p2.Up(ctx)
	if err != nil {
		t.Fatalf("Up #2 (apply late 00004): %v", err)
	}
	if len(res) != 1 || res[0].Source.Version != 4 {
		t.Fatalf("expected late version 4 to be applied, got %+v", res)
	}
	if err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name='late_a1_test'`).Scan(&tbl); err != nil {
		t.Fatalf("late_a1_test table missing after Up #2: %v", err)
	}
}

func TestNodePortUsageConflictMatrix(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "ports.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "n-port", "1.2.3.4", "hash-n-port")
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	// 1. 创建一个仅 TCP 的 Socks5 入站 (:10001)
	if _, err := st.CreateInbound(ctx, Inbound{
		NodeID:       node.ID,
		Tag:          "socks-tcp",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         10001,
		SettingsJSON: `{"udp":false}`,
		AllUsers:     true,
		Enabled:      true,
	}, nil); err != nil {
		t.Fatalf("CreateInbound socks-tcp: %v", err)
	}

	// 2. 创建一个 Hysteria2 入站（UDP :10002 + 跳跃范围 20000-20010）
	if _, err := st.CreateInbound(ctx, Inbound{
		NodeID:       node.ID,
		Tag:          "hy2-udp",
		Protocol:     wire.ProtoHysteria2,
		Listen:       "::",
		Port:         10002,
		SettingsJSON: `{"cert_pem":"c","key_pem":"k","udp":true,"port_hop_start":20000,"port_hop_end":20010}`,
		AllUsers:     true,
		Enabled:      true,
	}, nil); err != nil {
		t.Fatalf("CreateInbound hy2-udp: %v", err)
	}

	// 3. 创建一个 Snell 范围入站（TCP+UDP 30000-30005）
	if _, err := st.CreateInbound(ctx, Inbound{
		NodeID:       node.ID,
		Tag:          "snell-range",
		Protocol:     wire.ProtoSnell,
		Listen:       "::",
		Port:         0,
		SettingsJSON: `{"version":4,"obfs":"off","port_range_start":30000,"port_range_end":30005}`,
		AllUsers:     true,
		Enabled:      true,
	}, nil); err != nil {
		t.Fatalf("CreateInbound snell-range: %v", err)
	}

	// 4. 在 :10001 上创建 TCP 转发应冲突
	_, err = st.CreateForward(ctx, Forward{
		NodeID:  node.ID,
		Name:    "conflict-tcp",
		Listen:  "::",
		Port:    10001,
		Network: wire.ForwardNetTCP,
		Targets: []wire.ForwardTarget{{Addr: "10.0.0.1:80", Weight: 1}},
		Balance: wire.BalanceRoundRobin,
		Enabled: true,
	})
	if !errors.Is(err, ErrPortConflict) {
		t.Fatalf("expected ErrPortConflict for tcp:10001, got %v", err)
	}
	if !strings.Contains(err.Error(), "socks-tcp") {
		t.Fatalf("expected conflict error to mention socks-tcp, got %q", err.Error())
	}

	// 5. 在 :10001 上创建 UDP 转发应与 TCP 入站共存
	fwdUDP, err := st.CreateForward(ctx, Forward{
		NodeID:  node.ID,
		Name:    "coexist-udp",
		Listen:  "::",
		Port:    10001,
		Network: wire.ForwardNetUDP,
		Targets: []wire.ForwardTarget{{Addr: "10.0.0.1:53", Weight: 1}},
		Balance: wire.BalanceRoundRobin,
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("UDP forward should coexist with TCP-only inbound on :10001: %v", err)
	}

	// 6. 在 :10002 上创建 TCP 转发应与 Hysteria2 (UDP) 共存
	fwdTCP, err := st.CreateForward(ctx, Forward{
		NodeID:  node.ID,
		Name:    "coexist-tcp",
		Listen:  "::",
		Port:    10002,
		Network: wire.ForwardNetTCP,
		Targets: []wire.ForwardTarget{{Addr: "10.0.0.1:443", Weight: 1}},
		Balance: wire.BalanceRoundRobin,
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("TCP forward should coexist with Hysteria2 UDP on :10002: %v", err)
	}

	// 7. 在 :10002 上创建 tcp+udp 转发应冲突（与 hy2 UDP 和 fwdTCP TCP 均冲突）
	_, err = st.CreateForward(ctx, Forward{
		NodeID:  node.ID,
		Name:    "conflict-both",
		Listen:  "::",
		Port:    10002,
		Network: wire.ForwardNetTCPUDP,
		Targets: []wire.ForwardTarget{{Addr: "10.0.0.1:443", Weight: 1}},
		Balance: wire.BalanceRoundRobin,
		Enabled: true,
	})
	if !errors.Is(err, ErrPortConflict) {
		t.Fatalf("expected ErrPortConflict for tcp+udp:10002, got %v", err)
	}

	// 8. 在 Hysteria2 跳跃范围 20005 上创建 UDP 转发应冲突，但 TCP 转发应共存
	_, err = st.CreateForward(ctx, Forward{
		NodeID:  node.ID,
		Name:    "conflict-hop-udp",
		Listen:  "::",
		Port:    20005,
		Network: wire.ForwardNetUDP,
		Targets: []wire.ForwardTarget{{Addr: "10.0.0.1:53", Weight: 1}},
		Balance: wire.BalanceRoundRobin,
		Enabled: true,
	})
	if !errors.Is(err, ErrPortConflict) {
		t.Fatalf("expected ErrPortConflict for udp:20005 in hop range, got %v", err)
	}
	if _, err := st.CreateForward(ctx, Forward{
		NodeID:  node.ID,
		Name:    "coexist-hop-tcp",
		Listen:  "::",
		Port:    20005,
		Network: wire.ForwardNetTCP,
		Targets: []wire.ForwardTarget{{Addr: "10.0.0.1:80", Weight: 1}},
		Balance: wire.BalanceRoundRobin,
		Enabled: true,
	}); err != nil {
		t.Fatalf("TCP forward should coexist with Hysteria2 UDP hop range: %v", err)
	}

	// 9. 在 Snell 范围 30003 上创建 TCP 转发应冲突
	_, err = st.CreateForward(ctx, Forward{
		NodeID:  node.ID,
		Name:    "conflict-snell-range",
		Listen:  "::",
		Port:    30003,
		Network: wire.ForwardNetTCP,
		Targets: []wire.ForwardTarget{{Addr: "10.0.0.1:80", Weight: 1}},
		Balance: wire.BalanceRoundRobin,
		Enabled: true,
	})
	if !errors.Is(err, ErrPortConflict) {
		t.Fatalf("expected ErrPortConflict for tcp:30003 in snell range, got %v", err)
	}

	// 10. 更新 fwdTCP 保持同端口不应与自身冲突
	fwdTCP.Name = "coexist-tcp-renamed"
	if _, err := st.UpdateForward(ctx, fwdTCP); err != nil {
		t.Fatalf("UpdateForward keeping same port failed: %v", err)
	}

	// 11. 创建入站与已有转发冲突应返回 ErrPortConflict
	_, err = st.CreateInbound(ctx, Inbound{
		NodeID:       node.ID,
		Tag:          "socks-conflict-fwd",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         10002,
		SettingsJSON: `{"udp":false}`,
		AllUsers:     true,
		Enabled:      true,
	}, nil)
	if !errors.Is(err, ErrPortConflict) {
		t.Fatalf("expected ErrPortConflict when inbound conflicts with forward, got %v", err)
	}
	if !strings.Contains(err.Error(), "coexist-tcp-renamed") {
		t.Fatalf("expected inbound conflict error to mention forward name, got %q", err.Error())
	}

	// 12. NodePortUsage 返回结构非空且包含 tcp 与 udp
	usage, err := st.NodePortUsage(ctx, node.ID)
	if err != nil {
		t.Fatalf("NodePortUsage: %v", err)
	}
	if len(usage.TCP) == 0 || len(usage.UDP) == 0 {
		t.Fatalf("expected both TCP and UDP allocations, got tcp=%d udp=%d", len(usage.TCP), len(usage.UDP))
	}
	_ = fwdUDP
}

func TestForwardTrafficConnLogsAndCascade(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "fwd_traffic.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "n-fwd", "1.2.3.4", "hash-n-fwd")
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	fwd, err := st.CreateForward(ctx, Forward{
		NodeID:      node.ID,
		Name:        "web-80",
		Listen:      "::",
		Port:        18080,
		Network:     wire.ForwardNetTCP,
		Targets:     []wire.ForwardTarget{{Addr: "10.0.0.2:80", Weight: 1}},
		Balance:     wire.BalanceRoundRobin,
		ConnLog:     true,
		Enabled:     true,
		HealthCheck: false,
	})
	if err != nil {
		t.Fatalf("CreateForward: %v", err)
	}

	loc := time.FixedZone("CST", 8*3600)
	ts := time.Date(2026, 12, 6, 14, 15, 0, 0, loc).Unix()

	applied, err := st.IngestTrafficReport(
		ctx, node.ID, 100, ts,
		nil,
		[]wire.ForwardTraffic{{ForwardID: fwd.ID, Up: 1000, Down: 2000}},
		[]wire.ConnEvent{
			{Time: ts, ForwardID: fwd.ID, Network: "tcp", Source: "192.0.2.1:50001", Target: "10.0.0.2:80"},
			{Time: ts + 1, ForwardID: fwd.ID, Network: "tcp", Source: "198.51.100.2:50002", Target: "10.0.0.2:80"},
		},
		loc, nil,
	)
	if err != nil || !applied {
		t.Fatalf("IngestTrafficReport #1: applied=%v err=%v", applied, err)
	}

	// 同 seq 去重
	applied, err = st.IngestTrafficReport(
		ctx, node.ID, 100, ts,
		nil,
		[]wire.ForwardTraffic{{ForwardID: fwd.ID, Up: 9999, Down: 9999}},
		[]wire.ConnEvent{{Time: ts + 2, ForwardID: fwd.ID, Network: "tcp", Source: "192.0.2.1:50003", Target: "10.0.0.2:80"}},
		loc, nil,
	)
	if err != nil || applied {
		t.Fatalf("IngestTrafficReport dup: applied=%v err=%v", applied, err)
	}

	// 验证 node_traffic_daily 包含转发流量
	var rx, tx int64
	if err := st.DB.QueryRowContext(ctx,
		`SELECT rx, tx FROM node_traffic_daily WHERE node_id = ? AND day = ?`,
		node.ID, DayStartUnix(ts, loc),
	).Scan(&rx, &tx); err != nil {
		t.Fatalf("query node_traffic_daily: %v", err)
	}
	if rx != 1000 || tx != 2000 {
		t.Fatalf("node_traffic_daily mismatch: got rx=%d tx=%d, want 1000/2000", rx, tx)
	}

	// 验证今日 / 本月合计与时间序列
	today, month, err := st.ForwardTrafficTotals(ctx, DayStartUnix(ts, loc), MonthStartUnix(ts, loc))
	if err != nil {
		t.Fatalf("ForwardTrafficTotals: %v", err)
	}
	if today[fwd.ID].Up != 1000 || today[fwd.ID].Down != 2000 || month[fwd.ID].Up != 1000 {
		t.Fatalf("unexpected totals: today=%+v month=%+v", today[fwd.ID], month[fwd.ID])
	}

	ptsHour, err := st.QueryForwardTrafficSeries(ctx, fwd.ID, ts-3600, ts+3600, "hour", loc)
	if err != nil || len(ptsHour) != 1 || ptsHour[0].Up != 1000 || ptsHour[0].Down != 2000 {
		t.Fatalf("QueryForwardTrafficSeries hour: %+v err=%v", ptsHour, err)
	}
	ptsDay, err := st.QueryForwardTrafficSeries(ctx, fwd.ID, ts-86400, ts+86400, "day", loc)
	if err != nil || len(ptsDay) != 1 || ptsDay[0].Up != 1000 || ptsDay[0].Down != 2000 {
		t.Fatalf("QueryForwardTrafficSeries day: %+v err=%v", ptsDay, err)
	}

	// 验证连接日志查询与 IP 过滤与分页
	allLogs, err := st.ListForwardConnLogs(ctx, ForwardConnLogFilter{ForwardID: fwd.ID, Limit: 10})
	if err != nil || len(allLogs) != 2 {
		t.Fatalf("ListForwardConnLogs all: got %d err=%v", len(allLogs), err)
	}
	byIP, err := st.ListForwardConnLogs(ctx, ForwardConnLogFilter{NodeID: node.ID, IP: "192.0.2.1"})
	if err != nil || len(byIP) != 1 || byIP[0].Source != "192.0.2.1:50001" {
		t.Fatalf("ListForwardConnLogs byIP: %+v err=%v", byIP, err)
	}
	paged, err := st.ListForwardConnLogs(ctx, ForwardConnLogFilter{ForwardID: fwd.ID, BeforeID: allLogs[0].ID, Limit: 10})
	if err != nil || len(paged) != 1 || paged[0].ID != allLogs[1].ID {
		t.Fatalf("ListForwardConnLogs before_id: %+v err=%v", paged, err)
	}

	// 验证删除规则级联删除流量与连接日志
	if err := st.DeleteForward(ctx, fwd.ID); err != nil {
		t.Fatalf("DeleteForward: %v", err)
	}
	var cnt int
	_ = st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM forward_traffic_hourly WHERE forward_id = ?`, fwd.ID).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("expected cascade delete of forward_traffic_hourly, got %d rows", cnt)
	}
	_ = st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM forward_conn_logs WHERE forward_id = ?`, fwd.ID).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("expected cascade delete of forward_conn_logs, got %d rows", cnt)
	}
}
