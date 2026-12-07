package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func openTD1TestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "td1.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestTrafficDimensionsIngestAndQuery(t *testing.T) {
	ctx := context.Background()
	st := openTD1TestStore(t)
	loc := time.FixedZone("CST", 8*3600)

	node, err := st.CreateNode(ctx, "td-node-1", "10.0.0.1", "tok-hash-td1")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	userA, err := st.CreateUser(ctx, User{
		Name: "alice", Enabled: true, SubToken: "sub-a", UUID: "11111111-1111-1111-1111-111111111111",
		SSKey: "ss-a", AnyTLSPass: "any-a", SocksUser: "sa", SocksPass: "pa", SnellPSK: "psk-a",
	})
	if err != nil {
		t.Fatalf("create user A: %v", err)
	}
	userB, err := st.CreateUser(ctx, User{
		Name: "bob", Enabled: true, SubToken: "sub-b", UUID: "22222222-2222-2222-2222-222222222222",
		SSKey: "ss-b", AnyTLSPass: "any-b", SocksUser: "sb", SocksPass: "pb", SnellPSK: "psk-b",
	})
	if err != nil {
		t.Fatalf("create user B: %v", err)
	}
	inb, err := st.CreateInbound(ctx, Inbound{
		NodeID: node.ID, Tag: "in-socks", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18100, SettingsJSON: `{"udp":true}`, AllUsers: true, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	fwd, err := st.CreateForward(ctx, Forward{
		NodeID: node.ID, Name: "fwd-1", Listen: "::", Port: 18200,
		Network: "tcp", Targets: []wire.ForwardTarget{{Addr: "1.1.1.1:80", Weight: 1}},
		Balance: "roundrobin", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create forward: %v", err)
	}

	ts1 := time.Date(2026, 12, 7, 10, 15, 0, 0, loc).Unix()
	ts2 := time.Date(2026, 12, 7, 10, 45, 0, 0, loc).Unix()
	dayStart := DayStartUnix(ts1, loc)
	hourStart := HourStartUnix(ts1)

	// 1. Proxy + Forward traffic
	applied, err := st.IngestTrafficReport(ctx, node.ID, 1, ts1,
		[]wire.TrafficItem{
			{UserID: userA.ID, InboundTag: inb.Tag, Up: 1000, Down: 4000, PeakUpBps: 500, PeakDownBps: 2000},
			{UserID: userB.ID, InboundTag: inb.Tag, Up: 300, Down: 700, PeakUpBps: 0, PeakDownBps: 0}, // 旧 Agent 兼容
		},
		[]wire.ForwardTraffic{
			{ForwardID: fwd.ID, Up: 200, Down: 800},
		},
		nil, loc, nil,
	)
	if err != nil || !applied {
		t.Fatalf("ingest traffic report: applied=%v err=%v", applied, err)
	}

	// Outbound traffic
	if err := st.IngestRoutingStats(ctx, node.ID, ts1, []wire.OutboundTraffic{
		{Tag: "direct", Up: 1300, Down: 4700},
	}, nil, loc); err != nil {
		t.Fatalf("ingest routing stats: %v", err)
	}

	// Extra NIC traffic (simulate non-proxy traffic on node_traffic_daily -> unattributed = 3000)
	if _, err := st.DB.ExecContext(ctx,
		`UPDATE node_traffic_daily SET rx = rx + 1000, tx = tx + 2000 WHERE node_id = ? AND day = ?`,
		node.ID, dayStart,
	); err != nil {
		t.Fatalf("bump node_traffic_daily: %v", err)
	}

	// 2. Peaks: max merge + old agent zero skipped
	if err := st.IngestTrafficPeaks(ctx, node.ID, ts1, []wire.TrafficItem{
		{UserID: userA.ID, InboundTag: inb.Tag, PeakUpBps: 500, PeakDownBps: 2000},
		{UserID: userB.ID, InboundTag: inb.Tag, PeakUpBps: 0, PeakDownBps: 0},
	}); err != nil {
		t.Fatalf("ingest peaks 1: %v", err)
	}
	if err := st.IngestTrafficPeaks(ctx, node.ID, ts2, []wire.TrafficItem{
		{UserID: userA.ID, InboundTag: inb.Tag, PeakUpBps: 800, PeakDownBps: 1500},
	}); err != nil {
		t.Fatalf("ingest peaks 2: %v", err)
	}

	if err := st.RecordNodePeakHourly(ctx, node.ID, hourStart, 10000, 20000); err != nil {
		t.Fatalf("record node peak 1: %v", err)
	}
	if err := st.RecordNodePeakHourly(ctx, node.ID, hourStart, 8000, 35000); err != nil {
		t.Fatalf("record node peak 2: %v", err)
	}

	// 3. User IP daily: dedup, port strip, IPv4-mapped IPv6, MIN(first_seen), MAX(last_seen), MAX(max_conns)
	if err := st.UpsertUserIPDaily(ctx, ts1, []wire.OnlineUser{
		{UserID: userA.ID, Conns: 2, IPs: []string{"192.0.2.10:54321", "::ffff:192.0.2.10", "2001:db8::1"}},
	}, loc); err != nil {
		t.Fatalf("upsert ip 1: %v", err)
	}
	if err := st.UpsertUserIPDaily(ctx, ts2, []wire.OnlineUser{
		{UserID: userA.ID, Conns: 5, IPs: []string{"192.0.2.10"}},
	}, loc); err != nil {
		t.Fatalf("upsert ip 2: %v", err)
	}

	// Verify QueryServerTraffic
	srvRep, err := st.QueryServerTraffic(ctx, dayStart, dayStart, 0, 0, loc)
	if err != nil {
		t.Fatalf("query server traffic: %v", err)
	}
	if srvRep.Summary.ProxyTotal != 6000 || srvRep.Summary.ForwardTotal != 1000 || srvRep.Summary.OutboundTotal != 6000 {
		t.Fatalf("unexpected server summary: %+v", srvRep.Summary)
	}
	if srvRep.Summary.NICTotal != 10000 || srvRep.Summary.Other != 3000 {
		t.Fatalf("expected NIC=10000 Other=3000, got %+v", srvRep.Summary)
	}
	if len(srvRep.Servers) != 1 || len(srvRep.Servers[0].Outbounds) != 1 || srvRep.Servers[0].Outbounds[0].OutboundTag != "direct" {
		t.Fatalf("unexpected server breakdown: %+v", srvRep.Servers)
	}

	// Verify QueryUserTrafficDetail
	uRep, err := st.QueryUserTrafficDetail(ctx, dayStart, dayStart, 0, 0)
	if err != nil {
		t.Fatalf("query user traffic: %v", err)
	}
	if len(uRep.Users) != 2 || uRep.Users[0].UserName != "alice" || uRep.Users[0].Total != 5000 {
		t.Fatalf("unexpected user traffic: %+v", uRep.Users)
	}

	// Verify QueryInboundTrafficDetail
	iRep, err := st.QueryInboundTrafficDetail(ctx, dayStart, dayStart, 0, 0, 0)
	if err != nil {
		t.Fatalf("query inbound traffic: %v", err)
	}
	if len(iRep.Inbounds) != 1 || len(iRep.Inbounds[0].TopUsers) != 2 || iRep.Inbounds[0].TopUsers[0].UserName != "alice" {
		t.Fatalf("unexpected inbound traffic: %+v", iRep.Inbounds)
	}

	// Verify QueryUserIPDaily
	ips, total, err := st.QueryUserIPDaily(ctx, dayStart, dayStart, userA.ID, "", 50, 0)
	if err != nil {
		t.Fatalf("query user ip daily: %v", err)
	}
	if total != 2 || len(ips) != 2 {
		t.Fatalf("expected 2 unique IPs, got total=%d len=%d (%+v)", total, len(ips), ips)
	}
	var foundV4 bool
	for _, r := range ips {
		if r.IP == "192.0.2.10" {
			foundV4 = true
			if r.FirstSeen != ts1 || r.LastSeen != ts2 || r.MaxConns != 5 {
				t.Fatalf("unexpected v4 ip row: %+v", r)
			}
		}
	}
	if !foundV4 {
		t.Fatalf("missing normalized 192.0.2.10 in %+v", ips)
	}

	// Verify QueryTrafficPeaks
	pRep, err := st.QueryTrafficPeaks(ctx, hourStart, hourStart, 0, 0, 0)
	if err != nil {
		t.Fatalf("query peaks: %v", err)
	}
	if len(pRep.UserInbounds) != 1 || pRep.UserInbounds[0].PeakUp != 800 || pRep.UserInbounds[0].PeakDown != 2000 {
		t.Fatalf("unexpected user_inbound peaks: %+v", pRep.UserInbounds)
	}
	if len(pRep.Nodes) != 1 || pRep.Nodes[0].PeakRx != 10000 || pRep.Nodes[0].PeakTx != 35000 {
		t.Fatalf("unexpected node peaks: %+v", pRep.Nodes)
	}

	// Verify QueryForwardTrafficDetail
	fRep, err := st.QueryForwardTrafficDetail(ctx, dayStart, dayStart, 0, loc)
	if err != nil {
		t.Fatalf("query forward traffic: %v", err)
	}
	if len(fRep.Forwards) != 1 || fRep.Forwards[0].Total != 1000 {
		t.Fatalf("unexpected forward traffic: %+v", fRep.Forwards)
	}

	// Verify QueryUnattributedTraffic
	unRep, err := st.QueryUnattributedTraffic(ctx, dayStart, dayStart, 0, loc)
	if err != nil {
		t.Fatalf("query unattributed traffic: %v", err)
	}
	if len(unRep.Nodes) != 1 || unRep.Nodes[0].Other != 3000 {
		t.Fatalf("unexpected unattributed: %+v", unRep.Nodes)
	}

	// Verify CleanupTrafficDimensions
	cres, err := st.CleanupTrafficDimensions(ctx, hourStart+3600, dayStart+86400, dayStart+86400, "2026-12-08")
	if err != nil {
		t.Fatalf("cleanup traffic dimensions: %v", err)
	}
	if cres.TrafficHourly == 0 || cres.ForwardTrafficHourly == 0 || cres.TrafficPeakHourly == 0 ||
		cres.NodePeakHourly == 0 || cres.TrafficDaily == 0 || cres.NodeTrafficDaily == 0 ||
		cres.OutboundTrafficDaily == 0 || cres.UserIPDaily == 0 {
		t.Fatalf("expected all tables cleaned, got %+v", cres)
	}
}
