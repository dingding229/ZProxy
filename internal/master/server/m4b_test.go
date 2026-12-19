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

	"github.com/coder/websocket"

	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func loginForTest(t *testing.T, srv *server.Server, username, password string) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(
		fmt.Sprintf(`{"username":%q,"password":%q}`, username, password),
	))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login %s failed: %d %s", username, rr.Code, rr.Body.String())
	}
	for _, c := range rr.Result().Cookies() {
		if c.Value != "" {
			return c
		}
	}
	t.Fatalf("login %s returned no session cookie", username)
	return nil
}

func connectMockAgent(t *testing.T, tsURL, token string, onReq func(env wire.Envelope) (wire.Type, any, bool)) (*websocket.Conn, chan wire.Envelope) {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(tsURL, "http") + wire.AgentWSPath
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + token}},
	})
	if err != nil {
		t.Fatalf("dial agent ws: %v", err)
	}
	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		ProtocolVersion: wire.ProtocolVersion,
		AgentVersion:    "test-m4b",
	})
	if err := conn.Write(ctx, websocket.MessageText, helloBytes); err != nil {
		t.Fatalf("write hello: %v", err)
	}

	// 发送一次心跳，使节点进入在线状态并写入 metrics 环形缓冲
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{
		Time:       time.Now().Unix(),
		CPUPct:     12.5,
		MemUsed:    64 << 20,
		NetRxBps:   1024,
		NetTxBps:   2048,
		ProxyConns: 2,
	})
	if err := conn.Write(ctx, websocket.MessageText, hbBytes); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}

	received := make(chan wire.Envelope, 16)
	readCtx, readCancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		readCancel()
		_ = conn.Close(websocket.StatusNormalClosure, "test done")
	})

	go func() {
		for {
			_, data, err := conn.Read(readCtx)
			if err != nil {
				return
			}
			env, err := wire.Decode(data)
			if err != nil {
				continue
			}
			select {
			case received <- env:
			default:
			}
			if onReq != nil {
				if respType, respPayload, ok := onReq(env); ok {
					b, err := wire.Encode(respType, env.ID, respPayload)
					if err == nil {
						_ = conn.Write(readCtx, websocket.MessageText, b)
					}
				}
			}
		}
	}()

	return conn, received
}

func TestM4bOnlineUsersConnsMetricsAndResync(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	cookie := loginForTest(t, srv, "admin", "adminpass")

	// 创建 2 个节点（node1 在线且响应 conn.list，node2 离线）
	createNode := func(name string) (int64, string) {
		req := httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(`{"name":"`+name+`","address":"1.2.3.4"}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("create node %s: %d %s", name, rr.Code, rr.Body.String())
		}
		var out struct {
			Node  struct{ ID int64 `json:"id"` } `json:"node"`
			Token string                         `json:"token"`
		}
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		return out.Node.ID, out.Token
	}

	node1ID, node1Token := createNode("m4b-n1")
	node2ID, _ := createNode("m4b-n2")

	// 创建用户
	uReq := httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":"alice"}`))
	uReq.Header.Set("Content-Type", "application/json")
	uReq.AddCookie(cookie)
	uRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uRR, uReq)
	if uRR.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", uRR.Code, uRR.Body.String())
	}
	var userOut struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(uRR.Body.Bytes(), &userOut)

	// 在 node1 创建入站以授权用户（满足 H13 节点上报对象归属校验）
	inbReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", node1ID), strings.NewReader(
		`{"tag":"s5","name":"s5","protocol":"socks5","listen":"::","port":1080,"settings":{},"enabled":true}`,
	))
	inbReq.Header.Set("Content-Type", "application/json")
	inbReq.AddCookie(cookie)
	inbRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(inbRR, inbReq)
	if inbRR.Code != http.StatusCreated {
		t.Fatalf("create inbound on node1: %d %s", inbRR.Code, inbRR.Body.String())
	}
	mustBindAllSubNodesPlan(t, st, "p-m4b", userOut.ID)

	// 离线节点 resync 返回 409 node_offline
	resyncOff := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/resync", node2ID), strings.NewReader(`{}`))
	resyncOff.Header.Set("Content-Type", "application/json")
	resyncOff.AddCookie(cookie)
	resyncOffRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(resyncOffRR, resyncOff)
	if resyncOffRR.Code != http.StatusConflict || !strings.Contains(resyncOffRR.Body.String(), "node_offline") {
		t.Fatalf("expected 409 node_offline, got %d %s", resyncOffRR.Code, resyncOffRR.Body.String())
	}

	// 连接 node1 模拟 Agent
	conn1, recv1 := connectMockAgent(t, ts.URL, node1Token, func(env wire.Envelope) (wire.Type, any, bool) {
		if env.Type == wire.TypeConnList {
			return wire.TypeConnListResp, wire.ConnListResp{
				Conns: []wire.ConnInfo{
					{
						ID:          "c-1",
						InboundTag:  "s5",
						UserID:      userOut.ID,
						Network:     "tcp",
						Source:      "198.51.100.10:50000",
						Destination: "1.1.1.1:443",
						Up:          100,
						Down:        200,
						Start:       time.Now().Unix(),
					},
				},
			}, true
		}
		return "", nil, false
	})

	// 等待 welcome + initial config.apply
	deadline := time.After(3 * time.Second)
	gotApply := false
	for !gotApply {
		select {
		case env := <-recv1:
			if env.Type == wire.TypeConfigApply {
				gotApply = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for initial config.apply")
		}
	}

	// 上报一次 traffic.report（带 Online），验证 users.online / online_conns / last_active_at / online_nodes
	reportTime := time.Now().Unix()
	trBytes, _ := wire.Encode(wire.TypeTrafficReport, "", wire.TrafficReport{
		Seq:            1,
		Time:           reportTime,
		OnlineSnapshot: true,
		Online: []wire.OnlineUser{
			{UserID: userOut.ID, Conns: 2, IPs: []string{"198.51.100.10"}},
		},
	})
	if err := conn1.Write(context.Background(), websocket.MessageText, trBytes); err != nil {
		t.Fatalf("write traffic.report: %v", err)
	}
	// 等 traffic.ack
	deadline = time.After(3 * time.Second)
	gotAck := false
	for !gotAck {
		select {
		case env := <-recv1:
			if env.Type == wire.TypeTrafficAck {
				gotAck = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for traffic.ack")
		}
	}

	// 1. GET /api/users 检查 online / online_conns / last_active_at
	listUsersReq := httptest.NewRequest(http.MethodGet, "/api/users", nil)
	listUsersReq.AddCookie(cookie)
	listUsersRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listUsersRR, listUsersReq)
	if listUsersRR.Code != http.StatusOK {
		t.Fatalf("list users: %d", listUsersRR.Code)
	}
	var listUsersResp struct {
		Users []struct {
			ID           int64 `json:"id"`
			Online       bool  `json:"online"`
			OnlineConns  int   `json:"online_conns"`
			LastActiveAt int64 `json:"last_active_at"`
		} `json:"users"`
	}
	_ = json.Unmarshal(listUsersRR.Body.Bytes(), &listUsersResp)
	if len(listUsersResp.Users) != 1 || !listUsersResp.Users[0].Online || listUsersResp.Users[0].OnlineConns != 2 || listUsersResp.Users[0].LastActiveAt != reportTime {
		t.Fatalf("unexpected users list: %+v", listUsersResp.Users)
	}

	// 2. GET /api/users/{id} 检查 online_nodes
	getUserReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/users/%d", userOut.ID), nil)
	getUserReq.AddCookie(cookie)
	getUserRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getUserRR, getUserReq)
	if getUserRR.Code != http.StatusOK {
		t.Fatalf("get user: %d", getUserRR.Code)
	}
	var getUserResp struct {
		Online      bool `json:"online"`
		OnlineConns int  `json:"online_conns"`
		OnlineNodes []struct {
			NodeID int64    `json:"node_id"`
			Conns  int      `json:"conns"`
			IPs    []string `json:"ips"`
		} `json:"online_nodes"`
	}
	_ = json.Unmarshal(getUserRR.Body.Bytes(), &getUserResp)
	if !getUserResp.Online || len(getUserResp.OnlineNodes) != 1 || getUserResp.OnlineNodes[0].NodeID != node1ID || getUserResp.OnlineNodes[0].Conns != 2 {
		t.Fatalf("unexpected user detail: %+v", getUserResp)
	}

	// 3. GET /api/conns 跨节点汇总
	connsReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/conns?user_id=%d", userOut.ID), nil)
	connsReq.AddCookie(cookie)
	connsRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(connsRR, connsReq)
	if connsRR.Code != http.StatusOK {
		t.Fatalf("list conns: %d %s", connsRR.Code, connsRR.Body.String())
	}
	var connsResp struct {
		Conns []struct {
			NodeID int64  `json:"node_id"`
			ID     string `json:"id"`
		} `json:"conns"`
		PartialNodes []int64 `json:"partial_nodes"`
	}
	_ = json.Unmarshal(connsRR.Body.Bytes(), &connsResp)
	if len(connsResp.Conns) != 1 || connsResp.Conns[0].NodeID != node1ID || connsResp.Conns[0].ID != "c-1" || len(connsResp.PartialNodes) != 0 {
		t.Fatalf("unexpected /api/conns: %+v", connsResp)
	}

	// 指定离线节点 node2 查询 /api/conns 应在 partial_nodes 中返回
	connsOffReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/conns?node_id=%d", node2ID), nil)
	connsOffReq.AddCookie(cookie)
	connsOffRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(connsOffRR, connsOffReq)
	if connsOffRR.Code != http.StatusOK {
		t.Fatalf("list conns offline node: %d", connsOffRR.Code)
	}
	_ = json.Unmarshal(connsOffRR.Body.Bytes(), &connsResp)
	if len(connsResp.PartialNodes) != 1 || connsResp.PartialNodes[0] != node2ID {
		t.Fatalf("expected partial_nodes=[%d], got %+v", node2ID, connsResp.PartialNodes)
	}

	// 4. GET /api/nodes/{id}/metrics
	metricsReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/nodes/%d/metrics?minutes=30", node1ID), nil)
	metricsReq.AddCookie(cookie)
	metricsRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(metricsRR, metricsReq)
	if metricsRR.Code != http.StatusOK {
		t.Fatalf("metrics: %d %s", metricsRR.Code, metricsRR.Body.String())
	}
	var metricsResp struct {
		Points []struct {
			T          int64   `json:"t"`
			CPUPct     float64 `json:"cpu_pct"`
			ProxyConns int     `json:"proxy_conns"`
		} `json:"points"`
	}
	_ = json.Unmarshal(metricsRR.Body.Bytes(), &metricsResp)
	if len(metricsResp.Points) == 0 || metricsResp.Points[0].CPUPct != 12.5 {
		t.Fatalf("unexpected metrics: %+v", metricsResp)
	}

	// 5. POST /api/nodes/{id}/resync 在线节点成功并下发 config.apply
	resyncReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/resync", node1ID), strings.NewReader(`{}`))
	resyncReq.Header.Set("Content-Type", "application/json")
	resyncReq.AddCookie(cookie)
	resyncRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(resyncRR, resyncReq)
	if resyncRR.Code != http.StatusOK {
		t.Fatalf("resync online node: %d %s", resyncRR.Code, resyncRR.Body.String())
	}
	deadline = time.After(3 * time.Second)
	gotResyncApply := false
	for !gotResyncApply {
		select {
		case env := <-recv1:
			if env.Type == wire.TypeConfigApply {
				gotResyncApply = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for resync config.apply")
		}
	}

	// 确认 DB 中用户的 last_active_at 已更新
	uDB, err := st.GetUser(context.Background(), userOut.ID)
	if err != nil || uDB.LastActiveAt != reportTime {
		t.Fatalf("expected db last_active_at=%d, got %d err=%v", reportTime, uDB.LastActiveAt, err)
	}
}

func TestM4bTrafficGroupByAndCrossNodeInbounds(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	ctx := context.Background()

	// 创建 2 个节点、2 个入站（含 1 个 vless_reality）、2 个用户
	n1, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-a", Address: "1.1.1.1", TokenHash: "hash1"})
	n2, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-b", Address: "2.2.2.2", TokenHash: "hash2"})
	u1, _ := st.CreateUser(ctx, store.User{Name: "u1", Enabled: true, SubToken: "st1", UUID: "uuid1", SSKey: "k1", AnyTLSPass: "a1", SocksUser: "su1", SocksPass: "sp1", SnellPSK: "sn1"})
	u2, _ := st.CreateUser(ctx, store.User{Name: "u2", Enabled: true, SubToken: "st2", UUID: "uuid2", SSKey: "k2", AnyTLSPass: "a2", SocksUser: "su2", SocksPass: "sp2", SnellPSK: "sn2"})

	// 生成 reality keypair 并创建入站
	kpReq := httptest.NewRequest(http.MethodPost, "/api/inbounds/reality-keypair", strings.NewReader(`{}`))
	kpReq.Header.Set("Content-Type", "application/json")
	kpReq.AddCookie(cookie)
	kpRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(kpRR, kpReq)
	var kp struct {
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
	}
	_ = json.Unmarshal(kpRR.Body.Bytes(), &kp)

	inb1Req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", n1.ID), strings.NewReader(`{"tag":"s5-a","protocol":"socks5","port":1080,"settings":{"udp":true}}`))
	inb1Req.Header.Set("Content-Type", "application/json")
	inb1Req.AddCookie(cookie)
	inb1RR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(inb1RR, inb1Req)
	var inb1 struct{ ID int64 `json:"id"` }
	_ = json.Unmarshal(inb1RR.Body.Bytes(), &inb1)

	inb2Req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", n2.ID), strings.NewReader(
		`{"tag":"vr-b","protocol":"vless","port":443,"settings":{"decryption":"none","transport":{"type":"tcp"},"security":{"type":"reality","reality":{"dest":"www.microsoft.com:443","server_names":["www.microsoft.com"],"private_key":"`+kp.PrivateKey+`","short_ids":["a1b2"]}}}}`,
	))
	inb2Req.Header.Set("Content-Type", "application/json")
	inb2Req.AddCookie(cookie)
	inb2RR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(inb2RR, inb2Req)
	var inb2 struct{ ID int64 `json:"id"` }
	_ = json.Unmarshal(inb2RR.Body.Bytes(), &inb2)

	// GET /api/inbounds 跨节点查询：包含 node_name 和 public_key，不含 private_key
	allInbReq := httptest.NewRequest(http.MethodGet, "/api/inbounds", nil)
	allInbReq.AddCookie(cookie)
	allInbRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(allInbRR, allInbReq)
	if allInbRR.Code != http.StatusOK {
		t.Fatalf("GET /api/inbounds: %d %s", allInbRR.Code, allInbRR.Body.String())
	}
	body := allInbRR.Body.String()
	if strings.Contains(body, kp.PrivateKey) {
		t.Fatal("GET /api/inbounds must NOT leak private_key")
	}
	if !strings.Contains(body, kp.PublicKey) || !strings.Contains(body, "node-a") || !strings.Contains(body, "node-b") {
		t.Fatalf("GET /api/inbounds missing expected fields: %s", body)
	}

	// 按 protocol 筛选
	filtReq := httptest.NewRequest(http.MethodGet, "/api/inbounds?protocol=vless", nil)
	filtReq.AddCookie(cookie)
	filtRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(filtRR, filtReq)
	var filtResp struct {
		Inbounds []struct {
			ID       int64  `json:"id"`
			NodeName string `json:"node_name"`
			Protocol string `json:"protocol"`
		} `json:"inbounds"`
	}
	_ = json.Unmarshal(filtRR.Body.Bytes(), &filtResp)
	if len(filtResp.Inbounds) != 1 || filtResp.Inbounds[0].ID != inb2.ID || filtResp.Inbounds[0].NodeName != "node-b" {
		t.Fatalf("filtered inbounds mismatch: %+v", filtResp.Inbounds)
	}

	// 写入流量数据，测试 inbound_id 过滤和 group_by=user|node|inbound
	now := store.Now()
	loc := st.LoadTimezone(ctx)
	_, _, _, _, _, _ = st.IngestTrafficReportFullWithNet(ctx, n1.ID, 1, now, []wire.TrafficItem{
		{UserID: u1.ID, InboundTag: "s5-a", Up: 100, Down: 300},
		{UserID: u2.ID, InboundTag: "s5-a", Up: 500, Down: 1500},
	}, nil, nil, nil, nil, nil, 0, false, loc, nil)
	_, _, _, _, _, _ = st.IngestTrafficReportFullWithNet(ctx, n2.ID, 1, now, []wire.TrafficItem{
		{UserID: u1.ID, InboundTag: "vr-b", Up: 1000, Down: 2000},
	}, nil, nil, nil, nil, nil, 0, false, loc, nil)

	// 按 inbound_id 过滤（不分组）
	inbStatsReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/stats/traffic?inbound_id=%d&granularity=hour", inb2.ID), nil)
	inbStatsReq.AddCookie(cookie)
	inbStatsRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(inbStatsRR, inbStatsReq)
	if inbStatsRR.Code != http.StatusOK {
		t.Fatalf("stats by inbound_id: %d %s", inbStatsRR.Code, inbStatsRR.Body.String())
	}
	var plainResp struct {
		Points []struct {
			Up   int64 `json:"up"`
			Down int64 `json:"down"`
		} `json:"points"`
	}
	_ = json.Unmarshal(inbStatsRR.Body.Bytes(), &plainResp)
	if len(plainResp.Points) != 1 || plainResp.Points[0].Up != 1000 || plainResp.Points[0].Down != 2000 {
		t.Fatalf("unexpected inbound_id stats: %+v", plainResp.Points)
	}

	// group_by=user 降序：u1 总量 3400 > u2 总量 2000
	for _, gb := range []string{"user", "node", "inbound"} {
		gReq := httptest.NewRequest(http.MethodGet, "/api/stats/traffic?granularity=hour&group_by="+gb, nil)
		gReq.AddCookie(cookie)
		gRR := httptest.NewRecorder()
		srv.Handler().ServeHTTP(gRR, gReq)
		if gRR.Code != http.StatusOK {
			t.Fatalf("group_by=%s: %d %s", gb, gRR.Code, gRR.Body.String())
		}
		var gResp struct {
			GroupBy string `json:"group_by"`
			Series  []struct {
				Key    string `json:"key"`
				Label  string `json:"label"`
				Points []struct {
					T    int64 `json:"t"`
					Up   int64 `json:"up"`
					Down int64 `json:"down"`
				} `json:"points"`
			} `json:"series"`
		}
		_ = json.Unmarshal(gRR.Body.Bytes(), &gResp)
		if gResp.GroupBy != gb || len(gResp.Series) != 2 {
			t.Fatalf("group_by=%s unexpected series: %+v", gb, gResp)
		}
		if gb == "user" && gResp.Series[0].Label != "u1" {
			t.Fatalf("expected u1 first in group_by=user, got %+v", gResp.Series)
		}
	}
}

func TestM4bSettingsAndSessions(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)
	cookie1 := loginForTest(t, srv, "admin", "adminpass")
	cookie2 := loginForTest(t, srv, "admin", "adminpass")

	// 1. GET /api/settings 默认值
	getSetReq := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	getSetReq.AddCookie(cookie1)
	getSetRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getSetRR, getSetReq)
	if getSetRR.Code != http.StatusOK || !strings.Contains(getSetRR.Body.String(), "Asia/Shanghai") {
		t.Fatalf("GET /api/settings: %d %s", getSetRR.Code, getSetRR.Body.String())
	}

	// 2. PUT /api/settings 拒绝未知键、非法时区、非法 CIDR
	for _, badBody := range []string{
		`{"unknown_key":"x"}`,
		`{"timezone":"Mars/Olympus"}`,
		`{"trusted_proxies":["not-a-cidr"]}`,
		`{"panel_url":"ftp://example.com"}`,
	} {
		req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(badBody))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie1)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d %s", badBody, rr.Code, rr.Body.String())
		}
	}

	// 3. PUT /api/settings 合法更新，修改 trusted_proxies 热生效（restart_required=false）
	putReq := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(
		`{"panel_url":"https://panel.example.com/","sub_url":"https://sub.example.com","trusted_proxies":["10.0.0.0/8","127.0.0.1"],"timezone":"UTC"}`,
	))
	putReq.Header.Set("Content-Type", "application/json")
	putReq.AddCookie(cookie1)
	putRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(putRR, putReq)
	if putRR.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings: %d %s", putRR.Code, putRR.Body.String())
	}
	var setResp struct {
		PanelURL        string   `json:"panel_url"`
		SubURL          string   `json:"sub_url"`
		TrustedProxies  []string `json:"trusted_proxies"`
		Timezone        string   `json:"timezone"`
		RestartRequired bool     `json:"restart_required"`
	}
	_ = json.Unmarshal(putRR.Body.Bytes(), &setResp)
	if setResp.PanelURL != "https://panel.example.com" || setResp.Timezone != "UTC" || setResp.RestartRequired || len(setResp.TrustedProxies) != 2 {
		t.Fatalf("unexpected settings resp: %+v", setResp)
	}

	// 4. GET /api/auth/sessions 列出 2 个会话
	sessReq := httptest.NewRequest(http.MethodGet, "/api/auth/sessions", nil)
	sessReq.AddCookie(cookie1)
	sessRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sessRR, sessReq)
	if sessRR.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/sessions: %d %s", sessRR.Code, sessRR.Body.String())
	}
	var sessResp struct {
		Sessions []struct {
			ID      string `json:"id"`
			Current bool   `json:"current"`
		} `json:"sessions"`
	}
	_ = json.Unmarshal(sessRR.Body.Bytes(), &sessResp)
	if len(sessResp.Sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %+v", sessResp.Sessions)
	}
	var currentID, otherID string
	for _, s := range sessResp.Sessions {
		if s.Current {
			currentID = s.ID
		} else {
			otherID = s.ID
		}
	}

	// 5. 不能注销当前会话 -> 400
	delCurReq := httptest.NewRequest(http.MethodDelete, "/api/auth/sessions/"+currentID, strings.NewReader(`{}`))
	delCurReq.Header.Set("Content-Type", "application/json")
	delCurReq.AddCookie(cookie1)
	delCurRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(delCurRR, delCurReq)
	if delCurRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 revoking current session, got %d %s", delCurRR.Code, delCurRR.Body.String())
	}

	// 6. 注销另一个会话成功，且 cookie2 立即失效
	delOtherReq := httptest.NewRequest(http.MethodDelete, "/api/auth/sessions/"+otherID, strings.NewReader(`{}`))
	delOtherReq.Header.Set("Content-Type", "application/json")
	delOtherReq.AddCookie(cookie1)
	delOtherRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(delOtherRR, delOtherReq)
	if delOtherRR.Code != http.StatusOK {
		t.Fatalf("revoke other session: %d %s", delOtherRR.Code, delOtherRR.Body.String())
	}
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(cookie2)
	meRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(meRR, meReq)
	if meRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected revoked cookie2 to get 401, got %d", meRR.Code)
	}

	// 7. 再登录一个会话并用 revoke-others 全部注销
	cookie3 := loginForTest(t, srv, "admin", "adminpass")
	revAllReq := httptest.NewRequest(http.MethodPost, "/api/auth/sessions/revoke-others", strings.NewReader(`{}`))
	revAllReq.Header.Set("Content-Type", "application/json")
	revAllReq.AddCookie(cookie1)
	revAllRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(revAllRR, revAllReq)
	if revAllRR.Code != http.StatusOK {
		t.Fatalf("revoke-others: %d %s", revAllRR.Code, revAllRR.Body.String())
	}
	meReq3 := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq3.AddCookie(cookie3)
	meRR3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(meRR3, meReq3)
	if meRR3.Code != http.StatusUnauthorized {
		t.Fatalf("expected cookie3 revoked after revoke-others, got %d", meRR3.Code)
	}
}
