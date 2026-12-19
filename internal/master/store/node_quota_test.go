package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestQuotaPeriodBoundsMonthEnd(t *testing.T) {
	loc := time.UTC

	// reset_day=31, 非闰年 2026-03-15 -> [2026-02-28, 2026-03-31)
	s, e := QuotaPeriodBounds(time.Date(2026, 3, 15, 12, 0, 0, 0, loc), 31, loc)
	if !s.Equal(time.Date(2026, 2, 28, 0, 0, 0, 0, loc)) || !e.Equal(time.Date(2026, 3, 31, 0, 0, 0, 0, loc)) {
		t.Fatalf("2026-03-15 reset=31: got [%v, %v)", s, e)
	}

	// reset_day=31, 2026-03-31 -> [2026-03-31, 2026-04-30)
	s, e = QuotaPeriodBounds(time.Date(2026, 3, 31, 0, 0, 0, 0, loc), 31, loc)
	if !s.Equal(time.Date(2026, 3, 31, 0, 0, 0, 0, loc)) || !e.Equal(time.Date(2026, 4, 30, 0, 0, 0, 0, loc)) {
		t.Fatalf("2026-03-31 reset=31: got [%v, %v)", s, e)
	}

	// reset_day=31, 闰年 2028-03-01 -> [2028-02-29, 2028-03-31)
	s, e = QuotaPeriodBounds(time.Date(2028, 3, 1, 8, 0, 0, 0, loc), 31, loc)
	if !s.Equal(time.Date(2028, 2, 29, 0, 0, 0, 0, loc)) || !e.Equal(time.Date(2028, 3, 31, 0, 0, 0, 0, loc)) {
		t.Fatalf("2028-03-01 reset=31 (leap): got [%v, %v)", s, e)
	}

	// reset_day=15, 跨年 2026-01-10 -> [2025-12-15, 2026-01-15)
	s, e = QuotaPeriodBounds(time.Date(2026, 1, 10, 0, 0, 0, 0, loc), 15, loc)
	if !s.Equal(time.Date(2025, 12, 15, 0, 0, 0, 0, loc)) || !e.Equal(time.Date(2026, 1, 15, 0, 0, 0, 0, loc)) {
		t.Fatalf("2026-01-10 reset=15: got [%v, %v)", s, e)
	}
}

func TestRecordNodeNetCountersWrapAndNoDoubleCount(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "sq-node", Address: "1.2.3.4", TokenHash: "tokhash"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	t0 := time.Date(2026, 5, 10, 10, 0, 0, 0, time.UTC).Unix()

	// 1. 首次心跳：建立基线，不计开机以来的历史累计
	drx, dtx, err := st.RecordNodeNetCounters(ctx, node.ID, 5_000_000, 8_000_000, t0, time.UTC)
	if err != nil || drx != 0 || dtx != 0 {
		t.Fatalf("first heartbeat: drx=%d dtx=%d err=%v, want 0/0", drx, dtx, err)
	}

	// 2. 正常增量（即使中间丢了若干心跳，直接算差值）
	drx, dtx, err = st.RecordNodeNetCounters(ctx, node.ID, 5_001_500, 8_002_500, t0+30, time.UTC)
	if err != nil || drx != 1500 || dtx != 2500 {
		t.Fatalf("second heartbeat: drx=%d dtx=%d err=%v, want 1500/2500", drx, dtx, err)
	}

	// 3. 乱序/重复心跳不重复计
	drx, dtx, err = st.RecordNodeNetCounters(ctx, node.ID, 5_001_500, 8_002_500, t0+30, time.UTC)
	if err != nil || drx != 0 || dtx != 0 {
		t.Fatalf("dup heartbeat: drx=%d dtx=%d err=%v, want 0/0", drx, dtx, err)
	}
	drx, dtx, err = st.RecordNodeNetCounters(ctx, node.ID, 5_001_000, 8_002_000, t0+20, time.UTC)
	if err != nil || drx != 0 || dtx != 0 {
		t.Fatalf("out-of-order heartbeat: drx=%d dtx=%d err=%v, want 0/0", drx, dtx, err)
	}

	// 4. 机器重启/计数回绕（新值 < 旧值）：以新值为增量
	drx, dtx, err = st.RecordNodeNetCounters(ctx, node.ID, 700, 900, t0+60, time.UTC)
	if err != nil || drx != 700 || dtx != 900 {
		t.Fatalf("wrap-around heartbeat: drx=%d dtx=%d err=%v, want 700/900", drx, dtx, err)
	}

	// 5. 确认 IngestTrafficReport 在网卡计数已启用后不再重复累加 node_traffic_daily
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{NodeID: node.ID, Tag: "in1", Protocol: "socks5", Listen: "::", Port: 1080, SettingsJSON: "{}", Enabled: true}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	_ = inb
	usr, err := st.CreateUser(ctx, User{Name: "u1", SubToken: "st1", UUID: "uuid1", SSKey: "k1", AnyTLSPass: "p1", SocksUser: "su1", SocksPass: "sp1", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 1, t0+65, []wire.TrafficItem{{UserID: usr.ID, InboundTag: "in1", Up: 9999, Down: 9999}}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("IngestTrafficReport: %v", err)
	}

	var rx, tx int64
	if err := st.DB.QueryRowContext(ctx, `SELECT rx, tx FROM node_traffic_daily WHERE node_id = ?`, node.ID).Scan(&rx, &tx); err != nil {
		t.Fatalf("query node_traffic_daily: %v", err)
	}
	if rx != 2200 || tx != 3400 {
		t.Fatalf("node_traffic_daily = (%d, %d), want (2200, 3400)", rx, tx)
	}
}

func TestEvaluateNodeQuotaCalibrationRolloverAndForecast(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "sq-eval", Address: "1.2.3.4", TokenHash: "tokhash2"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	_, _, _, err = st.UpdateNodeConfigTxWithRegion(ctx, node.ID, node.Name, node.Address, node.RelayAddress, node.EgressIPs, node.CountryCode, node.Enabled, node.Sort, node.RouteSetID, NodeQuotaConfig{
		QuotaBytes:      10_000,
		QuotaResetDay:   15,
		QuotaMode:       QuotaModeBoth,
		QuotaCalibBytes: 3_000,
		QuotaAction:     QuotaActionDisableInbounds,
		RenewPrice:      "$5/mo",
	}, nil)
	if err != nil {
		t.Fatalf("UpdateNodeQuota: %v", err)
	}

	// 周期 1：2026-04-15 .. 2026-05-15，当前时间 2026-04-18
	tNow := time.Date(2026, 4, 18, 12, 0, 0, 0, time.UTC)
	// 初始化周期并写入 3 天流量（每天 2000 rx + 1000 tx = 3000，共 9000 + 校准 3000 = 12000 >= 10000）
	for i := 0; i < 3; i++ {
		day := time.Date(2026, 4, 16+i, 0, 0, 0, 0, time.UTC).Unix()
		if _, err := st.DB.ExecContext(ctx, `INSERT INTO node_traffic_daily (node_id, day, rx, tx) VALUES (?, ?, 2000, 1000)`, node.ID, day); err != nil {
			t.Fatalf("insert daily: %v", err)
		}
	}

	res, err := st.EvaluateNodeQuota(ctx, node.ID, tNow, time.UTC)
	if err != nil {
		t.Fatalf("EvaluateNodeQuota: %v", err)
	}
	if !res.Exceeded || !res.ConfigChanged {
		t.Fatalf("expected Exceeded=true ConfigChanged=true, got %+v", res)
	}

	// 检查 events 写入了 80/100/exceeded
	var evCount int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE node_id = ?`, node.ID).Scan(&evCount); err != nil {
		t.Fatalf("count events: %v", err)
	}
	if evCount < 3 {
		t.Fatalf("expected >=3 quota events, got %d", evCount)
	}

	// 检查 7 天预测（把额度先调高到 25000，已用 12000，4 天窗口日均 9000/4=2250，剩余 ~26.5 天 -> 必超额）
	_, _, _, err = st.UpdateNodeConfigTxWithRegion(ctx, node.ID, node.Name, node.Address, node.RelayAddress, node.EgressIPs, node.CountryCode, node.Enabled, node.Sort, node.RouteSetID, NodeQuotaConfig{
		QuotaBytes:      25_000,
		QuotaResetDay:   15,
		QuotaMode:       QuotaModeBoth,
		QuotaCalibBytes: 3_000,
		QuotaAction:     QuotaActionDisableInbounds,
	}, nil)
	if err != nil {
		t.Fatalf("raise quota: %v", err)
	}
	rep, err := st.GetNodeQuotaReport(ctx, node.ID, tNow, time.UTC)
	if err != nil {
		t.Fatalf("GetNodeQuotaReport: %v", err)
	}
	if rep.Current.UsedBytes != 12_000 {
		t.Fatalf("used_bytes = %d, want 12000", rep.Current.UsedBytes)
	}
	if !rep.Forecast.WillExceedBeforeReset || rep.Forecast.EstimatedExhaustedAt <= tNow.Unix() {
		t.Fatalf("expected forecast will exceed before reset, got %+v", rep.Forecast)
	}

	// 恢复超额额度为 10000 并重新触发超额，然后推进时钟到下个周期 2026-05-15 验证归档与自动恢复
	_, _, _, _ = st.UpdateNodeConfigTxWithRegion(ctx, node.ID, node.Name, node.Address, node.RelayAddress, node.EgressIPs, node.CountryCode, node.Enabled, node.Sort, node.RouteSetID, NodeQuotaConfig{
		QuotaBytes:      10_000,
		QuotaResetDay:   15,
		QuotaMode:       QuotaModeBoth,
		QuotaCalibBytes: 3_000,
		QuotaAction:     QuotaActionDisableInbounds,
	}, nil)
	_, _ = st.EvaluateNodeQuota(ctx, node.ID, tNow, time.UTC)

	nextPeriodNow := time.Date(2026, 5, 15, 0, 5, 0, 0, time.UTC)
	res2, err := st.EvaluateNodeQuota(ctx, node.ID, nextPeriodNow, time.UTC)
	if err != nil {
		t.Fatalf("EvaluateNodeQuota next period: %v", err)
	}
	if !res2.RolledOver || res2.Exceeded || !res2.ConfigChanged {
		t.Fatalf("expected RolledOver=true Exceeded=false ConfigChanged=true, got %+v", res2)
	}

	periods, err := st.ListNodeQuotaPeriods(ctx, node.ID, 10)
	if err != nil {
		t.Fatalf("ListNodeQuotaPeriods: %v", err)
	}
	if len(periods) != 1 || periods[0].UsedBytes != 12_000 || periods[0].CalibBytes != 3_000 {
		t.Fatalf("unexpected archived periods: %+v", periods)
	}
	afterNode, _ := st.GetNode(ctx, node.ID)
	if afterNode.QuotaCalibBytes != 0 || afterNode.QuotaExceeded {
		t.Fatalf("expected calib=0 and exceeded=false after rollover, got calib=%d exceeded=%v", afterNode.QuotaCalibBytes, afterNode.QuotaExceeded)
	}
}
