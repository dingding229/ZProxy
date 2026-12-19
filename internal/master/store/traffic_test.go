package store_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestIngestTrafficDedupAndAggregation(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "127.0.0.1", TokenHash: "tok-hash"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Tag:          "socks-1",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         18100,
		SettingsJSON: `{"udp":false}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	loc := time.FixedZone("CST", 8*3600)
	ts := time.Date(2026, 12, 6, 15, 25, 0, 0, loc).Unix()

	// 第一次上报 seq=10
	applied, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 10, ts, []wire.TrafficItem{
		{UserID: 1, InboundTag: inb.Tag, Up: 1000, Down: 5000},
	}, nil, nil, nil, nil, nil, 0, false, loc, nil)
	if err != nil || !applied {
		t.Fatalf("ingest 1: applied=%v err=%v", applied, err)
	}

	// 重复上报 seq=10 -> 去重，不累加
	applied, _, _, _, _, err = st.IngestTrafficReportFullWithNet(ctx, node.ID, 10, ts, []wire.TrafficItem{
		{UserID: 1, InboundTag: inb.Tag, Up: 1000, Down: 5000},
	}, nil, nil, nil, nil, nil, 0, false, loc, nil)
	if err != nil || applied {
		t.Fatalf("duplicate seq should not apply: applied=%v err=%v", applied, err)
	}

	// 第二次上报 seq=11，同一小时内 -> 累加
	applied, _, _, _, _, err = st.IngestTrafficReportFullWithNet(ctx, node.ID, 11, ts+60, []wire.TrafficItem{
		{UserID: 1, InboundTag: inb.Tag, Up: 200, Down: 800},
	}, nil, nil, nil, nil, nil, 0, false, loc, nil)
	if err != nil || !applied {
		t.Fatalf("ingest 2: applied=%v err=%v", applied, err)
	}

	dayStart := store.DayStartUnix(ts, loc)
	monthStart := store.MonthStartUnix(ts, loc)
	today, month, err := st.UserTrafficTotals(ctx, dayStart, monthStart)
	if err != nil {
		t.Fatalf("UserTrafficTotals: %v", err)
	}
	if today[1].Up != 1200 || today[1].Down != 5800 || month[1].Down != 5800 {
		t.Fatalf("unexpected totals: today=%+v month=%+v", today[1], month[1])
	}

	hourStart := store.HourStartUnix(ts)
	pts, err := st.QueryTrafficSeries(ctx, 1, node.ID, 0, hourStart, hourStart+3600, "hour")
	if err != nil || len(pts) != 1 || pts[0].Up != 1200 || pts[0].Down != 5800 {
		t.Fatalf("unexpected hourly series: %+v err=%v", pts, err)
	}
}
