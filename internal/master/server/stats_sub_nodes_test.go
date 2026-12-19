package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"zproxy/internal/master/store"
)

func TestHandleStatsSubNodesAndOverviewComparison(t *testing.T) {
	srv, st, cookie := newIPLCTestServer(t)
	ctx := context.Background()

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo HK", Address: "203.0.113.10", TokenHash: "tok-hk"})
	if err != nil {
		t.Fatalf("create landing: %v", err)
	}
	relay, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo JP", Address: "203.0.113.20", TokenHash: "tok-jp"})
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{Name: "demo-user", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: landing.ID, Tag: "vless-1", Name: "VLESS 1",
		Protocol: "vless", Listen: "0.0.0.0", Port: 20100, SettingsJSON: "{}", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	fwds, _, err := st.CreateRelayForwards(ctx, inb.ID, []store.RelayCreateItem{{
		NodeID: relay.ID, Name: "JP Relay", Port: 30100, Network: "tcp",
	}})
	if err != nil {
		t.Fatalf("create forward: %v", err)
	}
	fwd := fwds[0]

	// 隐藏直连订阅节点，写入今日流量验证「已隐藏但有用量时仍列出并标记 visible=false」
	subNodes, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		t.Fatalf("ListSubNodes: %v", err)
	}
	for _, sn := range subNodes {
		if sn.Kind == store.SubNodeKindDirect && sn.InboundID == inb.ID {
			vis := false
			if _, err := st.UpdateSubNode(ctx, sn.ID, &vis, nil, nil); err != nil {
				t.Fatalf("UpdateSubNode visible=false: %v", err)
			}
		}
	}

	loc := st.LoadTimezone(ctx)
	now := store.Now()
	todayStart := store.DayStartUnix(now, loc)
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO traffic_daily (user_id, inbound_id, day, up, down) VALUES (?, ?, ?, 5000, 9000)`,
		user.ID, inb.ID, todayStart,
	); err != nil {
		t.Fatalf("insert traffic_daily: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO forward_traffic_hourly (forward_id, hour_ts, up, down) VALUES (?, ?, 2000, 3000)`,
		fwd.ID, todayStart,
	); err != nil {
		t.Fatalf("insert forward_traffic_hourly: %v", err)
	}

	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 非法 range 返回 400
	if rr := get("/api/stats/sub-nodes?range=invalid"); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid range, got %d", rr.Code)
	}

	// 正常 range=today
	rr := get("/api/stats/sub-nodes?range=today")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/stats/sub-nodes status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Range        string                  `json:"range"`
		TotalUp      int64                   `json:"total_up"`
		TotalDown    int64                   `json:"total_down"`
		HasEstimated bool                    `json:"has_estimated"`
		Items        []subNodeTrafficItemDTO `json:"items"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.HasEstimated || len(resp.Items) != 2 {
		t.Fatalf("unexpected sub-nodes response: %+v", resp)
	}
	var foundHiddenDirect, foundRelay bool
	for _, it := range resp.Items {
		if it.Kind == store.SubNodeKindDirect {
			foundHiddenDirect = true
			if it.Visible {
				t.Fatalf("expected direct sub-node visible=false")
			}
			if it.Up != 3000 || it.Down != 6000 || !it.Estimated {
				t.Fatalf("unexpected direct stats: %+v", it)
			}
		} else if it.Kind == store.SubNodeKindRelay {
			foundRelay = true
			if it.Up != 2000 || it.Down != 3000 || it.Estimated {
				t.Fatalf("unexpected relay stats: %+v", it)
			}
		}
	}
	if !foundHiddenDirect || !foundRelay {
		t.Fatalf("missing expected direct/relay items: %+v", resp.Items)
	}

	// /api/stats/overview 仍保留原有字段并新增 today_peak_bps
	ovRR := get("/api/stats/overview")
	if ovRR.Code != http.StatusOK {
		t.Fatalf("GET /api/stats/overview status=%d", ovRR.Code)
	}
	var ov map[string]any
	if err := json.Unmarshal(ovRR.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if _, ok := ov["today_peak_bps"]; !ok {
		t.Fatalf("expected today_peak_bps in overview response: %+v", ov)
	}
	_ = time.Second
}
