package store

import (
	"context"
	"math"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestQ1_H1_TrafficUpperBoundAndSaturatingAdd(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n1", Address: "1.1.1.1", TokenHash: "h1"})
	if err != nil {
		t.Fatal(err)
	}
	usr, err := st.CreateUser(ctx, User{
		Name: "u1", UUID: "11111111-1111-4111-8111-111111111111",
		SSKey: "c2VjcmV0a2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=", Enabled: true, SubToken: "tok1",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: node.ID, Tag: "in1", Protocol: wire.ProtoSocks5, Listen: "::", Port: 1080,
		SettingsJSON: "{}", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fwd, err := st.CreateForward(ctx, Forward{
		NodeID: node.ID, Name: "f1", Listen: "::", Port: 2000, Network: "tcp",
		Targets: []wire.ForwardTarget{{Addr: "1.1.1.1:80", Weight: 1}}, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().Unix()
	overflowVal := uint64(1) << 63 // would wrap negative in int64
	overLimit := MaxSingleTrafficDelta + 1

	applied, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 1, now,
		[]wire.TrafficItem{
			{UserID: usr.ID, InboundTag: "in1", Up: 100, Down: 200},
			{UserID: usr.ID, InboundTag: "in1", Up: overflowVal, Down: 10},
			{UserID: usr.ID, InboundTag: "in1", Up: 10, Down: overLimit},
		},
		[]wire.ForwardTraffic{
			{ForwardID: fwd.ID, Up: 50, Down: 60},
			{ForwardID: fwd.ID, Up: overflowVal, Down: 1},
		},
		nil, nil, nil, nil, 0, false, time.UTC, nil,
	)
	if err != nil || !applied {
		t.Fatalf("IngestTrafficReport: applied=%v err=%v", applied, err)
	}

	// Verify only valid items (100/200 + 50/60) were recorded
	var rx, tx int64
	if err := st.DB.QueryRowContext(ctx, `SELECT rx, tx FROM node_traffic_daily WHERE node_id = ?`, node.ID).Scan(&rx, &tx); err != nil {
		t.Fatal(err)
	}
	if rx != 150 || tx != 260 {
		t.Fatalf("expected node rx=150 tx=260, got rx=%d tx=%d", rx, tx)
	}

	// Verify saturatingAddInt64 never wraps negative
	if got := saturatingAddInt64(math.MaxInt64-10, 100); got != math.MaxInt64 {
		t.Fatalf("saturatingAddInt64 expected MaxInt64, got %d", got)
	}

	// Verify IngestRoutingStats drops over-limit OutboundTraffic & RuleHits
	if _, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 2, now, nil, nil, nil, []wire.OutboundTraffic{
		{Tag: "direct", Up: 300, Down: 400},
		{Tag: "direct", Up: overflowVal, Down: 1},
		{Tag: "out-1", Up: 1, Down: overLimit},
	}, []wire.RuleHit{
		{RuleID: 999, Count: overflowVal},
	}, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("IngestRoutingStats: %v", err)
	}
	var obUp, obDown int64
	if err := st.DB.QueryRowContext(ctx, `SELECT up, down FROM outbound_traffic_daily WHERE node_id = ? AND outbound_tag = 'direct'`, node.ID).Scan(&obUp, &obDown); err != nil {
		t.Fatal(err)
	}
	if obUp != 300 || obDown != 400 {
		t.Fatalf("expected outbound direct up=300 down=400, got up=%d down=%d", obUp, obDown)
	}
	var cnt int
	_ = st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbound_traffic_daily WHERE node_id = ? AND outbound_tag = 'out-1'`, node.ID).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("expected over-limit out-1 to be dropped, found %d rows", cnt)
	}
}
