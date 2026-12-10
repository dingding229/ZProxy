package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestNF3UserAccessMultiNodeMergePartialCSVAndSettings(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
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

	// 1. Settings: access_log_keep_days validation + persistence + configbuild propagation
	rr := doJSON(http.MethodPut, "/api/settings", map[string]any{"access_log_keep_days": 0})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for keep_days=0, got %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPut, "/api/settings", map[string]any{"access_log_keep_days": 91})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for keep_days=91, got %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPut, "/api/settings", map[string]any{"access_log_keep_days": 14})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"access_log_keep_days":14`) {
		t.Fatalf("PUT access_log_keep_days=14 failed: %d %s", rr.Code, rr.Body.String())
	}

	// 2. Create 2 nodes (node1 online mock agent, node2 offline) + inbounds + user
	rr = doJSON(http.MethodPost, "/api/nodes", map[string]any{"name": "Node-1", "address": "203.0.113.10"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create node1: %d %s", rr.Code, rr.Body.String())
	}
	var n1Resp struct {
		Node  struct{ ID int64 `json:"id"` } `json:"node"`
		Token string                         `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &n1Resp)
	node1ID := n1Resp.Node.ID

	node2, err := st.CreateNode(ctx, "Node-2", "203.0.113.20", "hash-nf3-n2")
	if err != nil {
		t.Fatalf("CreateNode node2: %v", err)
	}

	// Verify configbuild picks up access_log_keep_days=14
	snap, err := configbuild.BuildForNode(ctx, st, node1ID)
	if err != nil || snap.Log.AccessLogKeepDays != 14 {
		t.Fatalf("expected configbuild AccessLogKeepDays=14, got %d (err=%v)", snap.Log.AccessLogKeepDays, err)
	}

	_, _ = st.CreateInbound(ctx, store.Inbound{
		NodeID: node1ID, Tag: "vless-1", Name: "Node-1 | VLESS", Protocol: wire.ProtoVLESS,
		Listen: "::", Port: 20443, SettingsJSON: `{"transport":{"type":"tcp"}}`, AllUsers: true, AccessLog: true, Enabled: true,
	}, nil)
	_, _ = st.CreateInbound(ctx, store.Inbound{
		NodeID: node2.ID, Tag: "snell-2", Name: "Node-2 | Snell", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 0, SettingsJSON: `{"version":6,"mode":"default","port_range_start":30000,"port_range_end":30005}`, AllUsers: true, AccessLog: true, Enabled: true,
	}, nil)

	user, err := st.CreateUser(ctx, store.User{
		Name: "nf3-user", UUID: "11111111-2222-3333-4444-555555555555", SubToken: "nf3-tok", Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// 3. Connect mock Agent for node1 over real httptest WS
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	wsCtx, wsCancel := context.WithCancel(ctx)
	defer wsCancel()
	conn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + n1Resp.Token}},
	})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion: "0.0.6", ProtocolVersion: wire.ProtocolVersion, Capabilities: []string{wire.CapRouting, wire.CapAccessAudit},
	})
	if err := conn.Write(wsCtx, websocket.MessageText, helloBytes); err != nil {
		t.Fatalf("write hello: %v", err)
	}

	// Serve accesslog.query RPCs on mock Agent
	agentReady := make(chan struct{})
	go func() {
		signaled := false
		for {
			_, data, rerr := conn.Read(wsCtx)
			if rerr != nil {
				return
			}
			env, derr := wire.Decode(data)
			if derr != nil {
				continue
			}
			if env.Type == wire.TypeWelcome && !signaled {
				signaled = true
				close(agentReady)
			}
			if env.Type == wire.TypeAccessLogQuery {
				q, _ := wire.DecodeData[wire.AccessLogQuery](env)
				var resp wire.AccessLogQueryResp
				if q.GroupBy == "domain" {
					resp.Domains = []wire.AccessLogDomainAgg{
						{Domain: "example.com", Count: 3, Up: 1024, Down: 4096, First: 1700000000, Last: 1700000300},
					}
				} else {
					resp.Entries = []wire.AccessLogEntry{
						{
							Time: 1700000300, Inbound: "vless-1", UserID: user.ID,
							Source: "198.51.100.5:55555", Destination: "www.example.com:443", DestIP: "93.184.216.34",
							Network: "tcp", Up: 512, Down: 2048, DurationMs: 120,
						},
					}
				}
				b, _ := wire.Encode(wire.TypeAccessLogQueryResp, env.ID, resp)
				_ = conn.Write(wsCtx, websocket.MessageText, b)
			}
		}
	}()

	select {
	case <-agentReady:
	case <-time.After(3 * time.Second):
		t.Fatalf("mock agent handshake timeout")
	}

	// 4. GET /api/users/{id}/access?group_by=domain -> merged domains + partial_nodes=[node2.ID]
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/users/%d/access?group_by=domain", user.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET access domain: %d %s", rr.Code, rr.Body.String())
	}
	var domResp struct {
		Domains      []wire.AccessLogDomainAgg `json:"domains"`
		PartialNodes []int64                   `json:"partial_nodes"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &domResp)
	if len(domResp.Domains) != 1 || domResp.Domains[0].Domain != "example.com" || domResp.Domains[0].Count != 3 {
		t.Fatalf("unexpected domains: %+v", domResp.Domains)
	}
	if len(domResp.PartialNodes) != 1 || domResp.PartialNodes[0] != node2.ID {
		t.Fatalf("expected partial_nodes=[%d], got %+v", node2.ID, domResp.PartialNodes)
	}

	// 5. GET /api/users/{id}/access?group_by=none -> entries with node_name & inbound_name
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/users/%d/access?group_by=none", user.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET access entries: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"node_name":"Node-1"`) ||
		!strings.Contains(rr.Body.String(), `"inbound_name":"Node-1 | VLESS"`) ||
		!strings.Contains(rr.Body.String(), `"dest_ip":"93.184.216.34"`) {
		t.Fatalf("missing expected entry fields: %s", rr.Body.String())
	}

	// 6. GET /api/users/{id}/access/export.csv -> CSV header + row
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/users/%d/access/export.csv", user.ID), nil)
	if rr.Code != http.StatusOK || !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("export csv failed: %d ct=%q body=%s", rr.Code, rr.Header().Get("Content-Type"), rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "www.example.com:443,93.184.216.34,tcp,512,2048,120") {
		t.Fatalf("unexpected csv content:\n%s", rr.Body.String())
	}
}

func TestACS1SingleNodeAccessEntriesFallbackSort(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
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

	rr := doJSON(http.MethodPost, "/api/nodes", map[string]any{"name": "SingleNode", "address": "203.0.113.30"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", rr.Code, rr.Body.String())
	}
	var nResp struct {
		Node  struct{ ID int64 `json:"id"` } `json:"node"`
		Token string                         `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &nResp)
	nodeID := nResp.Node.ID

	_, _ = st.CreateInbound(ctx, store.Inbound{
		NodeID: nodeID, Tag: "snell-1", Name: "SingleNode | Snell", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 0, SettingsJSON: `{"version":6,"mode":"default","port_range_start":30000,"port_range_end":30005}`, AllUsers: true, AccessLog: true, Enabled: true,
	}, nil)
	user, err := st.CreateUser(ctx, store.User{
		Name: "acs1-user", UUID: "22222222-2222-3333-4444-555555555555", SubToken: "acs1-tok", Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	wsCtx, wsCancel := context.WithCancel(ctx)
	defer wsCancel()
	conn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + nResp.Token}},
	})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion: "0.0.8", ProtocolVersion: wire.ProtocolVersion, Capabilities: []string{wire.CapAccessAudit},
	})
	if err := conn.Write(wsCtx, websocket.MessageText, helloBytes); err != nil {
		t.Fatalf("write hello: %v", err)
	}

	agentReady := make(chan struct{})
	go func() {
		signaled := false
		for {
			_, data, rerr := conn.Read(wsCtx)
			if rerr != nil {
				return
			}
			env, derr := wire.Decode(data)
			if derr != nil {
				continue
			}
			if env.Type == wire.TypeWelcome && !signaled {
				signaled = true
				close(agentReady)
			}
			if env.Type == wire.TypeAccessLogQuery {
				// 模拟旧版 Agent 返回乱序明细（含同秒多条）与分页游标
				resp := wire.AccessLogQueryResp{
					Entries: []wire.AccessLogEntry{
						{Time: 1796877563, Inbound: "snell-1", UserID: user.ID, Destination: "a.example.com:443", Network: "tcp"},
						{Time: 1796877451, Inbound: "snell-1", UserID: user.ID, Destination: "b.example.com:443", Network: "tcp"},
						{Time: 1796877483, Inbound: "snell-1", UserID: user.ID, Destination: "z.example.com:443", Network: "tcp"},
						{Time: 1796877499, Inbound: "snell-1", UserID: user.ID, Destination: "c.example.com:443", Network: "tcp"},
						{Time: 1796877483, Inbound: "snell-1", UserID: user.ID, Destination: "m.example.com:443", Network: "tcp"},
						{Time: 1796877450, Inbound: "snell-1", UserID: user.ID, Destination: "d.example.com:443", Network: "tcp"},
					},
					NextCursor: "1796877450:1",
				}
				b, _ := wire.Encode(wire.TypeAccessLogQueryResp, env.ID, resp)
				_ = conn.Write(wsCtx, websocket.MessageText, b)
			}
		}
	}()

	select {
	case <-agentReady:
	case <-time.After(3 * time.Second):
		t.Fatalf("mock agent handshake timeout")
	}

	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/users/%d/access?group_by=none&node_id=%d&limit=10", user.ID, nodeID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET single-node access: %d %s", rr.Code, rr.Body.String())
	}
	var got struct {
		Entries []struct {
			Time        int64  `json:"time"`
			Destination string `json:"destination"`
		} `json:"entries"`
		NextCursor string `json:"next_cursor"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal resp: %v", err)
	}
	if got.NextCursor != "1796877450:1" {
		t.Fatalf("next_cursor = %q, want %q", got.NextCursor, "1796877450:1")
	}
	wantTimes := []int64{1796877563, 1796877499, 1796877483, 1796877483, 1796877451, 1796877450}
	wantDests := []string{
		"a.example.com:443",
		"c.example.com:443",
		"m.example.com:443",
		"z.example.com:443",
		"b.example.com:443",
		"d.example.com:443",
	}
	if len(got.Entries) != len(wantTimes) {
		t.Fatalf("len(entries) = %d, want %d", len(got.Entries), len(wantTimes))
	}
	for i := range wantTimes {
		if got.Entries[i].Time != wantTimes[i] || got.Entries[i].Destination != wantDests[i] {
			t.Fatalf("entry[%d] = (%d, %q), want (%d, %q)", i, got.Entries[i].Time, got.Entries[i].Destination, wantTimes[i], wantDests[i])
		}
	}
}
