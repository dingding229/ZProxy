package hub_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	agentclient "zproxy/internal/agent/client"
	agentcfg "zproxy/internal/agent/config"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func openTestHub(t *testing.T, opts ...hub.Option) (*hub.Hub, *store.Store, store.Node, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	token, err := auth.RandomToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-1", Address: "1.2.3.4", TokenHash: auth.HashToken(token)})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log, opts...)
	t.Cleanup(func() { h.Close() })
	return h, st, node, token
}

func dialAndHandshake(t *testing.T, wsURL, token string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	headers := http.Header{"Authorization": []string{"Bearer " + token}}
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	b, err := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "test-1",
		ProtocolVersion: wire.ProtocolVersion,
		SysInfo:         wire.SysInfo{CPUCores: 2, MemTotal: 1024},
	})
	if err != nil {
		t.Fatalf("encode hello: %v", err)
	}
	if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	// 读取 welcome 和初始 config.apply
	for i := 0; i < 2; i++ {
		if _, _, err := conn.Read(ctx); err != nil {
			t.Fatalf("read handshake msg %d: %v", i, err)
		}
	}
	return conn
}

func TestHubKickOldSession(t *testing.T) {
	h, _, _, token := openTestHub(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeWS(w, r, "127.0.0.1")
	}))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	c1 := dialAndHandshake(t, wsURL, token)
	defer c1.CloseNow()

	c2 := dialAndHandshake(t, wsURL, token)
	defer c2.CloseNow()

	// 旧连接应被踢掉
	rctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, _, err := c1.Read(rctx); err == nil {
		t.Fatalf("expected old session c1 to be closed")
	}
}

func TestHubRequestPairingAndTimeout(t *testing.T) {
	h, _, node, token := openTestHub(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeWS(w, r, "127.0.0.1")
	}))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	conn := dialAndHandshake(t, wsURL, token)
	defer conn.CloseNow()

	// 启动回显协程处理第一个请求
	done := make(chan struct{})
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		env, err := wire.Decode(data)
		if err != nil {
			return
		}
		resp, _ := wire.Encode(wire.TypeConnListResp, env.ID, wire.ConnListResp{
			Conns: []wire.ConnInfo{{ID: "c-1", UserID: 42}},
		})
		_ = conn.Write(ctx, websocket.MessageText, resp)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	env, err := h.Request(ctx, node.ID, wire.TypeConnList, wire.ConnList{})
	if err != nil {
		t.Fatalf("Request failed: %v", err)
	}
	<-done
	resp, err := wire.DecodeData[wire.ConnListResp](env)
	if err != nil || len(resp.Conns) != 1 || resp.Conns[0].ID != "c-1" {
		t.Fatalf("unexpected response: %+v err=%v", resp, err)
	}

	// 第二个请求无人响应 -> 超时
	tctx, tcancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer tcancel()
	if _, err := h.Request(tctx, node.ID, wire.TypeConnList, wire.ConnList{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
}

func TestHubOnlineTimeoutWithClock(t *testing.T) {
	var mu sync.Mutex
	cur := time.Unix(1_700_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}

	h, _, node, token := openTestHub(t, hub.WithNow(now), hub.WithOnlineTimeout(45*time.Second))
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeWS(w, r, "127.0.0.1")
	}))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	conn := dialAndHandshake(t, wsURL, token)
	defer conn.CloseNow()

	// 尚未收到心跳 -> 离线
	if h.Online(node.ID) {
		t.Fatalf("expected offline before first heartbeat")
	}

	// 发送心跳
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{
		Time: cur.Unix(), MemTotal: 4096, MemUsed: 1024,
	})
	if err := conn.Write(context.Background(), websocket.MessageText, hbBytes); err != nil {
		t.Fatalf("write hb: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for !h.Online(node.ID) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !h.Online(node.ID) {
		t.Fatalf("expected online after heartbeat")
	}

	// 前进 44 秒仍在线
	advance(44 * time.Second)
	if !h.Online(node.ID) {
		t.Fatalf("expected still online at 44s")
	}

	// 前进到 46 秒 -> 超时离线
	advance(2 * time.Second)
	if h.Online(node.ID) {
		t.Fatalf("expected offline after 46s without heartbeat")
	}
}

func TestHubSendQueueFullDisconnects(t *testing.T) {
	// welcome 先入队，writeLoop 不一定在初始 config.apply 入队前获得调度。
	// 容纳完整握手，再由下面的业务帧触发队满断开。
	h, _, node, token := openTestHub(t, hub.WithSendQueueSize(2))
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeWS(w, r, "127.0.0.1")
	}))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	conn := dialAndHandshake(t, wsURL, token)
	defer conn.CloseNow()

	// 客户端不再读取，快速塞入大量消息使发送队列满
	payload := map[string]string{"pad": strings.Repeat("x", 64*1024)}
	var gotFull bool
	for i := 0; i < 200; i++ {
		err := h.Send(node.ID, wire.TypeError, payload)
		if errors.Is(err, hub.ErrSendQueueFull) {
			gotFull = true
			break
		}
		if err != nil {
			t.Fatalf("send before queue full: %v", err)
		}
	}
	if !gotFull {
		t.Fatalf("expected send queue full")
	}

	// 会话应被断开
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := h.Send(node.ID, wire.TypeError, wire.Error{Code: "x"}); errors.Is(err, hub.ErrNodeOffline) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected session to be disconnected after queue full")
}

func TestAgentClientFullHandshakeWithHub(t *testing.T) {
	h, st, node, token := openTestHub(t, hub.WithHeartbeatIntervalSec(1))
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+wire.AgentWSPath, func(w http.ResponseWriter, r *http.Request) {
		h.ServeWS(w, r, "127.0.0.1")
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	cfg := &agentcfg.Config{
		MasterURL: ts.URL,
		Token:     token,
		DataDir:   t.TempDir(),
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := agentclient.New(cfg, log,
		agentclient.WithBackoff(50*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond),
		agentclient.WithAgentVersion("test-agent"),
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- c.Run(ctx)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		stVal, ok := h.Status(node.ID)
		if ok && stVal.Online && stVal.Heartbeat != nil && stVal.ConfigResult != nil && stVal.ConfigResult.OK {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	stVal, ok := h.Status(node.ID)
	if !ok || !stVal.Online || stVal.Heartbeat == nil || stVal.ConfigResult == nil || !stVal.ConfigResult.OK {
		t.Fatalf("handshake/heartbeat/config.result did not complete: ok=%v status=%+v", ok, stVal)
	}

	// 检查数据库中的 agent_version 和 sysinfo
	dbNode, err := st.GetNode(context.Background(), node.ID)
	if err != nil {
		t.Fatalf("get node: %v", err)
	}
	if dbNode.AgentVersion != "test-agent" {
		t.Fatalf("AgentVersion = %q, want test-agent", dbNode.AgentVersion)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("client Run error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("client did not exit cleanly on cancel")
	}
}

func TestHubForgetClearsState(t *testing.T) {
	h, _, node, token := openTestHub(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeWS(w, r, "127.0.0.1")
	}))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	conn := dialAndHandshake(t, wsURL, token)
	defer conn.CloseNow()

	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{
		Time: time.Now().Unix(), MemTotal: 4096, MemUsed: 1024,
	})
	if err := conn.Write(context.Background(), websocket.MessageText, hbBytes); err != nil {
		t.Fatalf("write hb: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := h.Status(node.ID); ok && st.Online {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := h.Status(node.ID); !ok {
		t.Fatalf("expected Status ok=true before Forget")
	}

	h.Forget(node.ID)

	if _, ok := h.Status(node.ID); ok {
		t.Fatalf("expected Status ok=false after Forget")
	}
	if h.Online(node.ID) {
		t.Fatalf("expected Online=false after Forget")
	}
}

func TestHubOnlineUsersTimeoutAndMetricsRing(t *testing.T) {
	var mu sync.Mutex
	cur := time.Unix(1_700_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}

	h, st, node, token := openTestHub(t,
		hub.WithNow(now),
		hub.WithOnlineTimeout(120*time.Second),
		hub.WithOnlineUserTimeout(90*time.Second),
	)
	u, err := st.CreateUser(context.Background(), store.User{
		Name: "u7", Enabled: true, SubToken: "tok-u7", UUID: "77777777-7777-7777-7777-777777777777",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(context.Background(), store.Inbound{
		NodeID: node.ID, Tag: "s5", Name: "s5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	sns, _ := st.ListSubNodes(context.Background(), store.SubNodeFilter{InboundID: inb.ID})
	plan, err := st.CreatePlan(context.Background(), store.Plan{Name: "p-hub", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{sns[0].ID}})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(context.Background(), store.CreateUserPlanRequest{UserID: u.ID, PlanID: plan.ID}, nil); err != nil {
		t.Fatalf("bind plan: %v", err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeWS(w, r, "127.0.0.1")
	}))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	conn := dialAndHandshake(t, wsURL, token)
	defer conn.CloseNow()

	// 发送两次心跳，验证 metrics 环形缓冲
	hb1, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{
		Time: cur.Unix(), CPUPct: 12.5, MemUsed: 1024, NetRxBps: 100, NetTxBps: 200, ProxyConns: 2,
	})
	_ = conn.Write(context.Background(), websocket.MessageText, hb1)
	advance(15 * time.Second)
	hb2, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{
		Time: cur.Unix(), CPUPct: 25.0, MemUsed: 2048, NetRxBps: 300, NetTxBps: 400, ProxyConns: 3,
	})
	_ = conn.Write(context.Background(), websocket.MessageText, hb2)

	// 发送 traffic.report 携带在线用户
	rep, _ := wire.Encode(wire.TypeTrafficReport, "", wire.TrafficReport{
		Seq:            0,
		Time:           cur.Unix(),
		OnlineSnapshot: true,
		Online: []wire.OnlineUser{
			{UserID: u.ID, Conns: 2, IPs: []string{"1.1.1.1"}},
		},
	})
	_ = conn.Write(context.Background(), websocket.MessageText, rep)

	deadline := time.Now().Add(2 * time.Second)
	for (h.OnlineUserCount() != 1 || len(h.Metrics(node.ID, 60)) < 2) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if h.OnlineUserCount() != 1 {
		t.Fatalf("expected OnlineUserCount=1, got %d", h.OnlineUserCount())
	}
	nodes := h.UserOnlineNodes(u.ID)
	if len(nodes) != 1 || nodes[0].NodeID != node.ID || nodes[0].Conns != 2 {
		t.Fatalf("unexpected UserOnlineNodes: %+v", nodes)
	}
	metrics := h.Metrics(node.ID, 60)
	if len(metrics) != 2 || metrics[1].CPUPct != 25.0 || metrics[1].ProxyConns != 3 {
		t.Fatalf("unexpected metrics: %+v", metrics)
	}

	// 前进 91 秒（仍在节点 120s 心跳窗口内，但超过 90s 在线用户超时）-> 清除在线用户
	advance(91 * time.Second)
	if h.OnlineUserCount() != 0 {
		t.Fatalf("expected OnlineUserCount=0 after 91s, got %d", h.OnlineUserCount())
	}
}
