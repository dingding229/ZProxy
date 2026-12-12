package hub

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestR5_04_MixedFramePersistsLegacyUnknownAndAdvancesQueue 验证 R5-04（旧代码必败）：
// 1. 同一帧中混合「正常已授权条目 u1」「旧 00055 迁移起点未知条目 u2」「明确未授权越权条目 u3」：
//    - 旧代码整帧返回 indeterminate、不入账、不 ACK，导致队列永久阻塞直到 Agent 7 天过期丢弃；
//    - 新代码把 u2 持久化为 pending 待对账记录，u1 正常入账，u3 丢弃，同一事务推进 last_traffic_seq 并发出 ACK；
// 2. 瞬时数据库依赖失败仍返回 scopeIndeterminate（不入账、不落盘伪待对账、不 ACK，走退避重试）。
func TestR5_04_MixedFramePersistsLegacyUnknownAndAdvancesQueue(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "hub-r504.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-r504", "203.0.113.55", "tok-r504")
	if err != nil {
		t.Fatal(err)
	}
	u1, err := st.CreateUser(ctx, store.User{
		Name: "r504-u1", UUID: "11111111-1111-1111-1111-111111115501", SubToken: "tok-5501", SocksUser: "u5501", SocksPass: "p", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	u2, err := st.CreateUser(ctx, store.User{
		Name: "r504-u2", UUID: "11111111-1111-1111-1111-111111115502", SubToken: "tok-5502", SocksUser: "u5502", SocksPass: "p", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	u3, err := st.CreateUser(ctx, store.User{
		Name: "r504-u3", UUID: "11111111-1111-1111-1111-111111115503", SubToken: "tok-5503", SocksUser: "u5503", SocksPass: "p", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	inb, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node.ID, Name: "inb-r504", Tag: "inb-r504", Protocol: wire.ProtoSocks5, Port: 15501, Enabled: true, SettingsJSON: `{}`,
	}, []int64{u1.ID, u2.ID})
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Unix(1_760_000_000, 0)
	now := t0.Add(2 * time.Hour)
	nowFn := func() time.Time { return now }

	// 写入持久授权区间：
	// - u1：明确在 t0 授权（revision=2, granted_at=t0）
	// - u2：模拟 00055/00058 历史迁移行，已知最近下发时间 t0+1h（granted_at = -(t0+3600)），原始起点未知
	// - u3：从未下发过
	if _, err := st.DB.ExecContext(ctx, `
		INSERT INTO node_scope_user_intervals (node_id, inbound_tag, user_id, revision, granted_at, revoked_at) VALUES
		  (?, ?, ?, 2, ?, 0),
		  (?, ?, ?, 0, ?, 0)`,
		node.ID, inb.Tag, u1.ID, t0.Unix(),
		node.ID, inb.Tag, u2.ID, -(t0.Add(time.Hour).Unix()),
	); err != nil {
		t.Fatalf("seed scope intervals: %v", err)
	}

	h := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), WithNow(nowFn))
	sess := &session{
		hub:          h,
		nodeID:       node.ID,
		ctx:          ctx,
		sendCh:       make(chan []byte, 8),
		hasTrafficV2: true,
	}

	sampleAt := t0.Add(10 * time.Minute).Unix() // u1 明确放行；u2 早于 t0+1h-300s 永久缺证据；u3 明确拒绝
	rep := wire.TrafficReport{
		Seq:  10,
		Time: sampleAt,
		Items: []wire.TrafficItem{
			{UserID: u1.ID, InboundTag: inb.Tag, Up: 1000, Down: 2000},
			{UserID: u2.ID, InboundTag: inb.Tag, Up: 3000, Down: 4000},
			{UserID: u3.ID, InboundTag: inb.Tag, Up: 5000, Down: 6000},
		},
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	sess.handleTrafficReport(wire.Envelope{
		Type: wire.TypeTrafficReport,
		ID:   "env-r504-1",
		Data: raw,
	})

	// 1. 必须发出 TrafficAck(seq=10)，队列不得被 u2 卡死
	select {
	case msgBytes := <-sess.sendCh:
		var env wire.Envelope
		if err := json.Unmarshal(msgBytes, &env); err != nil {
			t.Fatalf("unmarshal sent frame: %v", err)
		}
		if env.Type != wire.TypeTrafficAck {
			t.Fatalf("expected traffic.ack, got %s", env.Type)
		}
		ack, err := wire.DecodeData[wire.TrafficAck](env)
		if err != nil || ack.Seq != 10 {
			t.Fatalf("unexpected ack: %+v err=%v", ack, err)
		}
	default:
		t.Fatalf("R5-04 violated: expected traffic.ack(seq=10) so queue advances, got none")
	}

	// 2. u1 正常入账，u2 和 u3 未直接写入 traffic_hourly
	checkTraffic := func(uid int64, wantUp, wantDown int64) {
		t.Helper()
		var gotUp, gotDown int64
		if err := st.DB.QueryRowContext(ctx,
			`SELECT COALESCE(SUM(up),0), COALESCE(SUM(down),0) FROM traffic_hourly WHERE user_id = ?`, uid,
		).Scan(&gotUp, &gotDown); err != nil {
			t.Fatalf("query traffic_hourly uid=%d: %v", uid, err)
		}
		if gotUp != wantUp || gotDown != wantDown {
			t.Fatalf("uid=%d traffic_hourly=(%d,%d), want (%d,%d)", uid, gotUp, gotDown, wantUp, wantDown)
		}
	}
	checkTraffic(u1.ID, 1000, 2000)
	checkTraffic(u2.ID, 0, 0)
	checkTraffic(u3.ID, 0, 0)

	// 3. u2 持久化为 pending 待对账记录，u3 不进入待对账
	recs, total, err := st.ListTrafficScopeReconciliations(ctx, store.TrafficScopeReconciliationFilter{
		Status: store.ReconciliationStatusPending,
		NodeID: node.ID,
	})
	if err != nil || total != 1 || len(recs) != 1 {
		t.Fatalf("expected 1 pending reconciliation for u2, got total=%d len=%d err=%v", total, len(recs), err)
	}
	if recs[0].UserID != u2.ID || recs[0].InboundTag != inb.Tag || recs[0].UpBytes != 3000 || recs[0].DownBytes != 4000 ||
		recs[0].Seq != 10 || recs[0].Reason != store.ReconciliationReasonLegacyUnknownGrantStart {
		t.Fatalf("unexpected reconciliation record: %+v", recs[0])
	}

	// 4. 瞬时依赖失败（关闭 DB 模拟）必须仍返回 indeterminate：不入账、不落盘、不 ACK
	_ = st.Close()
	h2 := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), WithNow(nowFn))
	rep2 := wire.TrafficReport{
		Seq:  11,
		Time: sampleAt,
		Items: []wire.TrafficItem{
			{UserID: u1.ID, InboundTag: inb.Tag, Up: 100, Down: 200},
		},
	}
	if recs2, ok := h2.filterTrafficReportForNodeWithReconciliations(ctx, node.ID, &rep2, false); ok || len(recs2) != 0 {
		t.Fatalf("transient DB failure must return (nil, false), got ok=%v recs=%d", ok, len(recs2))
	}
}
