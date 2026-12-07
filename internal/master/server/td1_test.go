package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestTD1TrafficDimensionAPIsAndRetentionSettings(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	ctx := context.Background()

	doJSON := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body string
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = string(b)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 准备节点、用户、入站、转发
	node, err := st.CreateNode(ctx, "td1-hk", "198.51.100.1", "td1-node-tok-hash")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	userA, err := st.CreateUser(ctx, store.User{
		Name: "td-alice", Enabled: true, SubToken: "td-sub-a", UUID: "aaaa1111-1111-1111-1111-111111111111",
		SSKey: "ss-a", AnyTLSPass: "any-a", SocksUser: "td-sa", SocksPass: "td-pa", SnellPSK: "td-pska",
	})
	if err != nil {
		t.Fatalf("create user A: %v", err)
	}
	inb, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node.ID, Tag: "td-socks", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18111, SettingsJSON: `{"udp":true}`, AllUsers: true, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	fwd, err := st.CreateForward(ctx, store.Forward{
		NodeID: node.ID, Name: "td-fwd", Listen: "::", Port: 18222,
		Network: "tcp", Targets: []wire.ForwardTarget{{Addr: "1.1.1.1:80", Weight: 1}},
		Balance: "roundrobin", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create forward: %v", err)
	}

	now := store.Now()
	loc := st.LoadTimezone(ctx)
	dayStart := store.DayStartUnix(now, loc)
	hourStart := store.HourStartUnix(now)

	// 写入代理、转发、出站、IP、峰值数据
	if applied, err := st.IngestTrafficReport(ctx, node.ID, 1, now,
		[]wire.TrafficItem{{UserID: userA.ID, InboundTag: inb.Tag, Up: 2000, Down: 8000, PeakUpBps: 1500, PeakDownBps: 6000}},
		[]wire.ForwardTraffic{{ForwardID: fwd.ID, Up: 500, Down: 1500}},
		nil, loc, nil,
	); err != nil || !applied {
		t.Fatalf("ingest traffic: applied=%v err=%v", applied, err)
	}
	if err := st.IngestRoutingStats(ctx, node.ID, now, []wire.OutboundTraffic{{Tag: "direct", Up: 2000, Down: 8000}}, nil, loc); err != nil {
		t.Fatalf("ingest routing stats: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `UPDATE node_traffic_daily SET rx = rx + 5000, tx = tx + 5000 WHERE node_id = ? AND day = ?`, node.ID, dayStart); err != nil {
		t.Fatalf("bump nic: %v", err)
	}
	if err := st.UpsertUserIPDaily(ctx, now, []wire.OnlineUser{{UserID: userA.ID, Conns: 3, IPs: []string{"198.51.100.77:12345"}}}, loc); err != nil {
		t.Fatalf("upsert ip: %v", err)
	}
	if err := st.IngestTrafficPeaks(ctx, node.ID, now, []wire.TrafficItem{{UserID: userA.ID, InboundTag: inb.Tag, PeakUpBps: 1500, PeakDownBps: 6000}}); err != nil {
		t.Fatalf("ingest peaks: %v", err)
	}
	if err := st.RecordNodePeakHourly(ctx, node.ID, hourStart, 12000, 24000); err != nil {
		t.Fatalf("record node peak: %v", err)
	}

	// 1. /api/traffic/servers
	rr := doJSON(http.MethodGet, fmt.Sprintf("/api/traffic/servers?range=this_month&node_id=%d", node.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/servers: %d %s", rr.Code, rr.Body.String())
	}
	var srvResp struct {
		Summary store.ServerTrafficTotals `json:"summary"`
		Servers []store.ServerTrafficItem `json:"servers"`
		Daily   []store.ServerTrafficDailyPoint `json:"daily"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &srvResp); err != nil {
		t.Fatalf("decode servers: %v", err)
	}
	if srvResp.Summary.ProxyTotal != 10000 || srvResp.Summary.ForwardTotal != 2000 || srvResp.Summary.Other != 10000 {
		t.Fatalf("unexpected server summary: %+v", srvResp.Summary)
	}
	if len(srvResp.Servers) != 1 || len(srvResp.Daily) != 1 {
		t.Fatalf("unexpected servers/daily count: %d / %d", len(srvResp.Servers), len(srvResp.Daily))
	}

	// 2. /api/traffic/users
	rr = doJSON(http.MethodGet, "/api/traffic/users?range=last_30d", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/users: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"user_name":"td-alice"`) || !strings.Contains(rr.Body.String(), `"total":10000`) {
		t.Fatalf("unexpected /api/traffic/users: %s", rr.Body.String())
	}

	// 3. /api/traffic/inbounds
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/traffic/inbounds?range=today&inbound_id=%d", inb.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/inbounds: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"inbound_tag":"td-socks"`) || !strings.Contains(rr.Body.String(), `"top_users"`) {
		t.Fatalf("unexpected /api/traffic/inbounds: %s", rr.Body.String())
	}

	// 4. /api/traffic/ips (ipgeo 不可用时优雅降级不报错)
	rr = doJSON(http.MethodGet, "/api/traffic/ips?range=last_30d&ip=198.51.100", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/ips: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"ip":"198.51.100.77"`) || !strings.Contains(rr.Body.String(), `"max_conns":3`) {
		t.Fatalf("unexpected /api/traffic/ips: %s", rr.Body.String())
	}

	// 5. /api/traffic/peaks
	rr = doJSON(http.MethodGet, "/api/traffic/peaks?range=last_7d", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/peaks: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"peak_down":6000`) || !strings.Contains(rr.Body.String(), `"peak_tx":24000`) {
		t.Fatalf("unexpected /api/traffic/peaks: %s", rr.Body.String())
	}

	// 6. /api/traffic/forwards
	rr = doJSON(http.MethodGet, "/api/traffic/forwards?range=last_30d", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/forwards: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"name":"td-fwd"`) || !strings.Contains(rr.Body.String(), `"total":2000`) {
		t.Fatalf("unexpected /api/traffic/forwards: %s", rr.Body.String())
	}

	// 7. /api/traffic/unattributed
	rr = doJSON(http.MethodGet, "/api/traffic/unattributed?range=last_30d", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/unattributed: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"other":10000`) {
		t.Fatalf("unexpected /api/traffic/unattributed: %s", rr.Body.String())
	}

	// 8. 参数校验：非法 range / from > to / 超大跨度
	if rr := doJSON(http.MethodGet, "/api/traffic/servers?range=bogus", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bogus range, got %d", rr.Code)
	}
	if rr := doJSON(http.MethodGet, fmt.Sprintf("/api/traffic/servers?from=%d&to=%d", now, now-100), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for from>to, got %d", rr.Code)
	}
	if rr := doJSON(http.MethodGet, fmt.Sprintf("/api/traffic/peaks?from=%d&to=%d", now-int64(100*24*time.Hour/time.Second), now), nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for peaks span > 91d, got %d", rr.Code)
	}

	// 9. 保留策略设置项读写与校验
	rr = doJSON(http.MethodGet, "/api/settings", nil)
	if rr.Code != http.StatusOK ||
		!strings.Contains(rr.Body.String(), `"traffic_hourly_keep_days":90`) ||
		!strings.Contains(rr.Body.String(), `"traffic_daily_keep_days":730`) ||
		!strings.Contains(rr.Body.String(), `"user_ip_daily_keep_days":180`) {
		t.Fatalf("GET /api/settings default retention: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPut, "/api/settings", map[string]any{
		"traffic_hourly_keep_days": 60,
		"traffic_daily_keep_days":  365,
		"user_ip_daily_keep_days":  120,
	})
	if rr.Code != http.StatusOK ||
		!strings.Contains(rr.Body.String(), `"traffic_hourly_keep_days":60`) ||
		!strings.Contains(rr.Body.String(), `"traffic_daily_keep_days":365`) ||
		!strings.Contains(rr.Body.String(), `"user_ip_daily_keep_days":120`) {
		t.Fatalf("PUT /api/settings retention: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doJSON(http.MethodPut, "/api/settings", map[string]any{"traffic_hourly_keep_days": 1}); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for traffic_hourly_keep_days=1, got %d", rr.Code)
	}
}
