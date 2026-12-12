package hub

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestH05_OversizedTrafficReportRejectedWithoutAck(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "n-h05", "127.0.0.1", "tok-h05")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{Name: "u-h05", SubToken: "sub-h05", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node.ID, Tag: "s1", Protocol: wire.ProtoSocks5, Listen: "0.0.0.0", Port: 1080, SettingsJSON: "{}", Enabled: true,
	}, []int64{user.ID}); err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	h := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer h.Close()

	items := make([]wire.TrafficItem, MaxTrafficItems+1)
	for i := range items {
		items[i] = wire.TrafficItem{UserID: user.ID, InboundTag: "s1", Up: 10, Down: 20}
	}
	rep := wire.TrafficReport{
		Seq:   9001,
		Time:  time.Now().Unix(),
		Items: items,
	}
	raw, err := wire.Encode(wire.TypeTrafficReport, "req-1", rep)
	if err != nil {
		t.Fatal(err)
	}
	env, err := wire.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}

	// 1. 新 Agent（CapTrafficV2）：拒收并返回 traffic.nack，绝不发 traffic.ack，绝不入账前缀
	sessV2 := newSession(h, node.ID, node.Name, "127.0.0.1", "", "", nil, time.Now())
	sessV2.hasTrafficV2 = true
	sessV2.handleTrafficReport(env)

	select {
	case msg := <-sessV2.sendCh:
		outEnv, err := wire.Decode(msg)
		if err != nil {
			t.Fatalf("decode reply: %v", err)
		}
		if outEnv.Type != wire.TypeTrafficNack {
			t.Fatalf("expected traffic.nack for oversized report, got %s", outEnv.Type)
		}
		nack, err := wire.DecodeData[wire.TrafficNack](outEnv)
		if err != nil {
			t.Fatal(err)
		}
		if nack.Seq != 9001 || nack.Reason != "batch_too_large" || nack.MaxItems != MaxTrafficItems {
			t.Fatalf("unexpected nack payload: %+v", nack)
		}
	case <-time.After(time.Second):
		t.Fatalf("expected traffic.nack reply")
	}

	var lastSeq int64
	if err := st.DB.QueryRowContext(ctx, `SELECT last_traffic_seq FROM nodes WHERE id = ?`, node.ID).Scan(&lastSeq); err != nil {
		t.Fatal(err)
	}
	if lastSeq != 0 {
		t.Fatalf("oversized report must not advance last_traffic_seq, got %d", lastSeq)
	}

	// 2. 旧 Agent（无 CapTrafficV2）：拒收并返回 error(traffic_batch_too_large)，绝不发 traffic.ack
	sessOld := newSession(h, node.ID, node.Name, "127.0.0.1", "", "", nil, time.Now())
	sessOld.hasTrafficV2 = false
	sessOld.handleTrafficReport(env)

	select {
	case msg := <-sessOld.sendCh:
		outEnv, err := wire.Decode(msg)
		if err != nil {
			t.Fatalf("decode reply: %v", err)
		}
		if outEnv.Type != wire.TypeError {
			t.Fatalf("expected error for legacy oversized report, got %s", outEnv.Type)
		}
		werr, err := wire.DecodeData[wire.Error](outEnv)
		if err != nil {
			t.Fatal(err)
		}
		if werr.Code != "traffic_batch_too_large" {
			t.Fatalf("unexpected error code: %+v", werr)
		}
	case <-time.After(time.Second):
		t.Fatalf("expected error reply for legacy agent")
	}
}

func TestM15_ClassifyReportTime(t *testing.T) {
	now := int64(1_750_000_000)

	// 未来时间 > 5m 必须钳位至 masterNow
	if got, cls := classifyReportTime(now+600, now); got != now || cls != reportTimeFuture {
		t.Fatalf("future time: got=(%d,%v) want=(%d,future)", got, cls, now)
	}
	// 6 天前的合法补报（<=7d，在 H13 8 天授权窗口内）必须保留原始时间桶
	within7d := now - 6*86400
	if got, cls := classifyReportTime(within7d, now); got != within7d || cls != reportTimeNormal {
		t.Fatalf("within 7d report: got=(%d,%v) want=(%d,normal)", got, cls, within7d)
	}
	// 超过 7 天的过旧补报保留原始时间写明细且标记 reportTimeTooOld（不扣当前活跃套餐，绝不静默改记到 now）
	tooOld := now - 8*86400
	if got, cls := classifyReportTime(tooOld, now); got != tooOld || cls != reportTimeTooOld {
		t.Fatalf("too old 8d report: got=(%d,%v) want=(%d,tooOld)", got, cls, tooOld)
	}
}
