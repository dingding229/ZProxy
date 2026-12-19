package store

import (
	"context"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestRefacR2_RoutingCRUDAndStats(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()

	n, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-route", Address: "1.1.1.1", TokenHash: "tok-route"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	ob, err := st.CreateOutbound(ctx, Outbound{
		Name:         "ob-1",
		Type:         wire.OutboundTypeSocks5,
		SettingsJSON: `{"server":"127.0.0.1","port":1080}`,
	})
	if err != nil {
		t.Fatalf("create outbound: %v", err)
	}
	ob.Name = "ob-1-renamed"
	ob, err = st.UpdateOutbound(ctx, ob)
	if err != nil || ob.Name != "ob-1-renamed" {
		t.Fatalf("update outbound: ob=%+v err=%v", ob, err)
	}
	allObs, err := st.ListOutbounds(ctx)
	if err != nil || len(allObs) != 1 {
		t.Fatalf("list outbounds: len=%d err=%v", len(allObs), err)
	}

	// WARP account
	if err := st.UpsertWarpAccount(ctx, WarpAccount{
		OutboundID: ob.ID,
		NodeID:     n.ID,
		Status:     WarpStatusReady,
	}); err != nil {
		t.Fatalf("upsert warp: %v", err)
	}
	if acc, err := st.GetWarpAccount(ctx, ob.ID, n.ID); err != nil || acc.Status != WarpStatusReady {
		t.Fatalf("get warp: %+v err=%v", acc, err)
	}
	if allWarp, err := st.ListAllWarpAccounts(ctx); err != nil || len(allWarp[n.ID]) != 1 {
		t.Fatalf("list all warp: %+v err=%v", allWarp, err)
	}

	// RouteSet + RouteRules
	rs, rules, err := st.CreateRouteSet(ctx, RouteSet{Name: "rs-1", DefaultOutbound: "direct"}, []RouteRule{
		{Enabled: true, Outbound: ob.Tag(), ConditionsJSON: `{"domain":["example.com"]}`, Remark: "r1"},
	})
	if err != nil || len(rules) != 1 {
		t.Fatalf("create route set: rules=%d err=%v", len(rules), err)
	}
	if _, err := st.AppendRouteRules(ctx, rs.ID, []RouteRule{
		{Enabled: true, Outbound: "block", ConditionsJSON: `{"domain":["ads.example"]}`, Remark: "r2"},
	}); err != nil {
		t.Fatalf("append route rules: %v", err)
	}
	// GeoData
	if err := st.UpsertGeoData(ctx, GeoDataRecord{Kind: "geoip", SHA256: "abc123", Size: 1024, FetchedAt: Now()}); err != nil {
		t.Fatalf("upsert geodata: %v", err)
	}
	if gd, err := st.GetGeoData(ctx, "geoip"); err != nil || gd.SHA256 != "abc123" {
		t.Fatalf("get geodata: %+v err=%v", gd, err)
	}
	if gds, err := st.ListGeoData(ctx); err != nil || len(gds) != 1 {
		t.Fatalf("list geodata: %+v err=%v", gds, err)
	}

	// Routing stats
	if _, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, n.ID, 2, Now(), nil, nil, nil, []wire.OutboundTraffic{
		{Tag: ob.Tag(), Up: 100, Down: 200},
	}, []wire.RuleHit{
		{RuleID: rules[0].ID, Count: 3},
	}, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("ingest routing stats: %v", err)
	}

	if err := st.DeleteRouteSet(ctx, rs.ID); err != nil {
		t.Fatalf("delete route set: %v", err)
	}
	if err := st.DeleteOutbound(ctx, ob.ID); err != nil {
		t.Fatalf("delete outbound: %v", err)
	}
}

func TestRefacR2_InboundsAndNodesUpdate(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()

	n, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-inb", Address: "1.2.3.4", TokenHash: "tok-inb"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	if _, err := st.CreateUser(ctx, makeAudit2User("u-inb")); err != nil {
		t.Fatalf("create user: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID:       n.ID,
		Tag:          "vless-1",
		Protocol:     "vless",
		Port:         1443,
		Enabled:      true,
		SettingsJSON: "{}",
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	changed, err := st.SetInboundNameIfEmpty(ctx, inb.ID, "auto-name")
	if err != nil || !changed {
		t.Fatalf("SetInboundNameIfEmpty: changed=%v err=%v", changed, err)
	}
	inb.Name = "updated-name"
	updated, _, err := st.UpdateInboundWithRelaysAndSplit(ctx, inb, nil)
	if err != nil || updated.Name != "updated-name" {
		t.Fatalf("UpdateInbound: %+v err=%v", updated, err)
	}
	byNode, err := st.ListInboundsByNode(ctx, n.ID)
	if err != nil || len(byNode) != 1 {
		t.Fatalf("ListInboundsByNode: len=%d err=%v", len(byNode), err)
	}

	// UpdateNodeConfigTx
	updatedNode, _, _, err := st.updateNodeConfigTx(ctx, n.ID, "n-inb-2", "1.2.3.5", "", true, "", true, "", true, 10, nil, NodeQuotaConfig{
		QuotaBytes:    1024 * 1024,
		QuotaResetDay: 1,
		QuotaMode:     QuotaModeBoth,
		QuotaAction:   QuotaActionNone,
	}, nil)
	if err != nil || updatedNode.Name != "n-inb-2" || updatedNode.QuotaBytes != 1024*1024 {
		t.Fatalf("UpdateNodeConfigTx: %+v err=%v", updatedNode, err)
	}
}

func TestRefacR2_TrafficDimensionsQueries(t *testing.T) {
	st := openAudit2TestStore(t)
	ctx := context.Background()
	loc := time.UTC
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, loc).Unix()
	day := DayStartUnix(now, loc)
	hour := HourStartUnix(now)

	n, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-td", Address: "3.3.3.3", TokenHash: "tok-td"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	u, err := st.CreateUser(ctx, makeAudit2User("u-td"))
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{NodeID: n.ID, Tag: "inb-td", Protocol: "vless", Port: 12443, Enabled: true, SettingsJSON: "{}"}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO node_traffic_daily (node_id, day, rx, tx) VALUES (?, ?, 1000, 2000)`, n.ID, day); err != nil {
		t.Fatalf("seed node_traffic_daily: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO traffic_daily (user_id, inbound_id, day, up, down) VALUES (?, ?, ?, 400, 600)`, u.ID, inb.ID, day); err != nil {
		t.Fatalf("seed traffic_daily: %v", err)
	}
	if err := st.RecordNodePeakHourly(ctx, n.ID, hour, 5000, 8000); err != nil {
		t.Fatalf("RecordNodePeakHourly: %v", err)
	}

	srvRep, err := st.QueryServerTraffic(ctx, day, day, n.ID, 0, loc)
	if err != nil || len(srvRep.Servers) != 1 || srvRep.Summary.NICTotal != 3000 {
		t.Fatalf("QueryServerTraffic: %+v err=%v", srvRep, err)
	}
	unattr, err := st.QueryUnattributedTraffic(ctx, day, day, n.ID, loc)
	if err != nil || len(unattr.Nodes) != 1 {
		t.Fatalf("QueryUnattributedTraffic: %+v err=%v", unattr, err)
	}
	peaks, err := st.QueryTrafficPeaks(ctx, hour, hour, n.ID, 0, 0)
	if err != nil || len(peaks.Nodes) != 1 || peaks.Nodes[0].PeakTx != 8000 {
		t.Fatalf("QueryTrafficPeaks: %+v err=%v", peaks, err)
	}
}

func TestRefacR2_SharedHelpers(t *testing.T) {
	if loc := defaultLocation(nil); loc == nil {
		t.Fatalf("defaultLocation(nil) returned nil")
	}
	if loc := defaultLocation(time.UTC); loc != time.UTC {
		t.Fatalf("defaultLocation(UTC) = %v", loc)
	}
	if got := sqlPlaceholders(0); got != "" {
		t.Fatalf("sqlPlaceholders(0) = %q", got)
	}
	if got := sqlPlaceholders(3); got != "?,?,?" {
		t.Fatalf("sqlPlaceholders(3) = %q", got)
	}
	uniq := dedupPositiveIDs([]int64{0, -1, 3, 1, 3, 2, 1})
	if len(uniq) != 3 || uniq[0] != 1 || uniq[1] != 2 || uniq[2] != 3 {
		t.Fatalf("dedupPositiveIDs = %v", uniq)
	}
	args := int64Args(uniq)
	if len(args) != 3 || args[0] != int64(1) || args[2] != int64(3) {
		t.Fatalf("int64Args = %v", args)
	}
}
