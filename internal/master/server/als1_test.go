package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestALS1AccessStatsAndSettingsUsage(t *testing.T) {
	srv, st, h := newTestServer(t, nil)
	ctx := context.Background()
	cookie := loginForTest(t, srv, "admin", "adminpass")

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	createNode := func(name, addr string) (int64, string) {
		rr := doJSON(http.MethodPost, "/api/nodes", map[string]any{"name": name, "address": addr})
		if rr.Code != http.StatusCreated {
			t.Fatalf("create node %s: %d %s", name, rr.Code, rr.Body.String())
		}
		var out struct {
			Node struct {
				ID int64 `json:"id"`
			} `json:"node"`
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return out.Node.ID, out.Token
	}

	node1ID, node1Token := createNode("ALS-Node-1", "203.0.113.11")
	node2ID, _ := createNode("ALS-Node-Offline", "203.0.113.12")
	node3ID, node3Token := createNode("ALS-Node-Legacy", "203.0.113.13")

	// 标记 node2 拥有 CapAccessStats 但离线
	if err := st.UpdateNodeCapabilities(ctx, node2ID, []string{wire.CapAccessStats}); err != nil {
		t.Fatalf("UpdateNodeCapabilities node2: %v", err)
	}
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node1ID, Tag: "socks-als1", Name: "ALS1 | Socks5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 20801, SettingsJSON: `{"udp":false}`, AllUsers: true, AccessLog: true, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("CreateInbound node1: %v", err)
	}

	user, err := st.CreateUser(ctx, store.User{
		Name: "als1-user", UUID: "22222222-3333-4444-5555-666666666666", SubToken: "als1-tok", Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	wsCtx, wsCancel := context.WithCancel(ctx)
	defer wsCancel()

	// 连接 node1（支持 CapAccessStats，上报心跳占用与按天/按域名响应）
	conn1, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + node1Token}},
	})
	if err != nil {
		t.Fatalf("ws dial node1: %v", err)
	}
	defer conn1.Close(websocket.StatusNormalClosure, "done")

	hello1, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "0.0.11",
		ProtocolVersion: wire.ProtocolVersion,
		Capabilities:    []string{wire.CapAccessAudit, wire.CapAccessStats},
	})
	if err := conn1.Write(wsCtx, websocket.MessageText, hello1); err != nil {
		t.Fatalf("write hello1: %v", err)
	}

	ready1 := make(chan struct{})
	var lastDayTZOffset atomic.Int64
	go func() {
		signaled := false
		for {
			_, data, rerr := conn1.Read(wsCtx)
			if rerr != nil {
				return
			}
			env, derr := wire.Decode(data)
			if derr != nil {
				continue
			}
			if env.Type == wire.TypeWelcome && !signaled {
				signaled = true
				hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{
					Time:           time.Now().Unix(),
					AccessLogBytes: 4096,
					AccessLogDays:  3,
				})
				_ = conn1.Write(wsCtx, websocket.MessageText, hbBytes)
				close(ready1)
			}
			if env.Type == wire.TypeAccessLogQuery {
				q, _ := wire.DecodeData[wire.AccessLogQuery](env)
				var resp wire.AccessLogQueryResp
				switch q.GroupBy {
				case "day":
					lastDayTZOffset.Store(int64(q.TZOffset))
					resp.Days = []wire.AccessLogDayAgg{
						{Day: "2026-12-08", Count: 5, Up: 1000, Down: 2000, Domains: 2},
						{Day: "2026-12-09", Count: 10, Up: 2000, Down: 8000, Domains: 3},
					}
				case "domain":
					resp.Domains = []wire.AccessLogDomainAgg{
						{Domain: "alpha.com", Count: 12, Up: 500, Down: 500, First: 1700000000, Last: 1700000500},
						{Domain: "beta.org", Count: 3, Up: 2500, Down: 9500, First: 1700000100, Last: 1700000600},
					}
				}
				b, _ := wire.Encode(wire.TypeAccessLogQueryResp, env.ID, resp)
				_ = conn1.Write(wsCtx, websocket.MessageText, b)
			}
		}
	}()

	// 连接 node3（旧版 Agent，不含 CapAccessStats）
	conn3, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + node3Token}},
	})
	if err != nil {
		t.Fatalf("ws dial node3: %v", err)
	}
	defer conn3.Close(websocket.StatusNormalClosure, "done")
	hello3, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "0.0.10",
		ProtocolVersion: wire.ProtocolVersion,
		Capabilities:    []string{wire.CapAccessAudit},
	})
	if err := conn3.Write(wsCtx, websocket.MessageText, hello3); err != nil {
		t.Fatalf("write hello3: %v", err)
	}
	ready3 := make(chan struct{})
	go func() {
		signaled := false
		for {
			_, data, rerr := conn3.Read(wsCtx)
			if rerr != nil {
				return
			}
			env, derr := wire.Decode(data)
			if derr == nil && env.Type == wire.TypeWelcome && !signaled {
				signaled = true
				close(ready3)
			}
		}
	}()

	select {
	case <-ready1:
	case <-time.After(3 * time.Second):
		t.Fatalf("node1 handshake timeout")
	}
	select {
	case <-ready3:
	case <-time.After(3 * time.Second):
		t.Fatalf("node3 handshake timeout")
	}
	// 轮询等待 node1 心跳（含 AccessLogBytes）写入 hub
	waitForCond(t, 3*time.Second, "node1 heartbeat recorded in hub", func() bool {
		ns, ok := h.Status(node1ID)
		return ok && ns.Heartbeat != nil && ns.Heartbeat.AccessLogBytes == 4096
	})

	// 1. 验证 GET /api/access-stats（全部用户）
	rr := doJSON(http.MethodGet, "/api/access-stats", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/access-stats: %d %s", rr.Code, rr.Body.String())
	}
	var stats struct {
		Summary struct {
			Count   int64  `json:"count"`
			Up      uint64 `json:"up"`
			Down    uint64 `json:"down"`
			Domains int    `json:"domains"`
		} `json:"summary"`
		Daily               []wire.AccessLogDayAgg    `json:"daily"`
		TopDomainsByCount   []wire.AccessLogDomainAgg `json:"top_domains_by_count"`
		TopDomainsByTraffic []wire.AccessLogDomainAgg `json:"top_domains_by_traffic"`
		Nodes               []struct {
			NodeID int64 `json:"node_id"`
			Count  int64 `json:"count"`
		} `json:"nodes"`
		FailedNodes []struct {
			NodeID int64  `json:"node_id"`
			Reason string `json:"reason"`
		} `json:"failed_nodes"`
		UnsupportedNodes []struct {
			NodeID int64 `json:"node_id"`
		} `json:"unsupported_nodes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &stats); err != nil {
		t.Fatalf("decode access-stats: %v", err)
	}
	if stats.Summary.Count != 15 || stats.Summary.Up != 3000 || stats.Summary.Down != 10000 || stats.Summary.Domains != 2 {
		t.Fatalf("unexpected summary: %+v", stats.Summary)
	}
	if len(stats.Daily) != 2 || stats.Daily[0].Day != "2026-12-08" || stats.Daily[1].Day != "2026-12-09" {
		t.Fatalf("unexpected daily: %+v", stats.Daily)
	}
	if len(stats.TopDomainsByCount) != 2 || stats.TopDomainsByCount[0].Domain != "alpha.com" {
		t.Fatalf("unexpected top_domains_by_count: %+v", stats.TopDomainsByCount)
	}
	if len(stats.TopDomainsByTraffic) != 2 || stats.TopDomainsByTraffic[0].Domain != "beta.org" {
		t.Fatalf("unexpected top_domains_by_traffic: %+v", stats.TopDomainsByTraffic)
	}
	if len(stats.Nodes) != 1 || stats.Nodes[0].NodeID != node1ID || stats.Nodes[0].Count != 15 {
		t.Fatalf("unexpected nodes: %+v", stats.Nodes)
	}
	if len(stats.FailedNodes) != 1 || stats.FailedNodes[0].NodeID != node2ID || stats.FailedNodes[0].Reason != "offline" {
		t.Fatalf("unexpected failed_nodes: %+v", stats.FailedNodes)
	}
	if len(stats.UnsupportedNodes) != 1 || stats.UnsupportedNodes[0].NodeID != node3ID {
		t.Fatalf("unexpected unsupported_nodes: %+v", stats.UnsupportedNodes)
	}

	// 2. 验证按 user_id + tz_offset 查询并透传给 Agent
	rr = doJSON(http.MethodGet, "/api/access-stats?user_id="+strconv.FormatInt(user.ID, 10)+"&tz_offset=28800", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/access-stats?user_id=...&tz_offset=28800: %d %s", rr.Code, rr.Body.String())
	}
	if got := lastDayTZOffset.Load(); got != 28800 {
		t.Fatalf("expected tz_offset=28800 forwarded to agent, got %d", got)
	}

	// 2b. 验证非法 tz_offset 参数返回 400
	for _, bad := range []string{"50401", "-50401", "abc"} {
		rr = doJSON(http.MethodGet, "/api/access-stats?tz_offset="+bad, nil)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for tz_offset=%s, got %d %s", bad, rr.Code, rr.Body.String())
		}
	}

	// 3. 验证 GET /api/settings 返回全局访问日志总占用
	rr = doJSON(http.MethodGet, "/api/settings", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/settings: %d %s", rr.Code, rr.Body.String())
	}
	var settings struct {
		AccessLogTotalBytes     uint64 `json:"access_log_total_bytes"`
		AccessLogNodesReporting int    `json:"access_log_nodes_reporting"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &settings)
	if settings.AccessLogTotalBytes != 4096 || settings.AccessLogNodesReporting != 1 {
		t.Fatalf("unexpected settings access log totals: %+v", settings)
	}
}
