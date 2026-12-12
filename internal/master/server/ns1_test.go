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

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
	"zproxy/internal/wire"
)

func TestNS1EmptyAddressTokenEncAndHeartbeatAutoFill(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookies := loginTestAdmin(t, srv)

	// 1. 新建节点允许地址留空，且创建后 GET /api/nodes/{id} 直接返回真实 token 与安装命令（列表不返回 token）
	createReq := httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(`{"name":"ns1-auto-node","address":""}`))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("X-ZProxy-Request", "1")
	for _, c := range cookies {
		createReq.AddCookie(c)
	}
	createRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRR, createReq)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("create empty-address node failed: %d %s", createRR.Code, createRR.Body.String())
	}
	var created struct {
		Node struct {
			ID      int64  `json:"id"`
			Address string `json:"address"`
		} `json:"node"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(createRR.Body.Bytes(), &created); err != nil || created.Node.ID <= 0 || created.Token == "" {
		t.Fatalf("unexpected create response: %v %s", err, createRR.Body.String())
	}
	if created.Node.Address != "" {
		t.Fatalf("expected empty address, got %q", created.Node.Address)
	}

	// GET /api/nodes/{id} 返回明文 token 与真实安装命令
	getReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/nodes/%d", created.Node.ID), nil)
	for _, c := range cookies {
		getReq.AddCookie(c)
	}
	getRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRR, getReq)
	if getRR.Code != http.StatusOK {
		t.Fatalf("GET /api/nodes/%d: %d %s", created.Node.ID, getRR.Code, getRR.Body.String())
	}
	var detail struct {
		Token          string `json:"token"`
		InstallCommand string `json:"install_command"`
	}
	_ = json.Unmarshal(getRR.Body.Bytes(), &detail)
	if detail.Token != created.Token || !strings.Contains(detail.InstallCommand, created.Token) {
		t.Fatalf("expected detail token & install_command with real token, got %+v", detail)
	}

	// GET /api/nodes 列表不返回 token
	listReq := httptest.NewRequest(http.MethodGet, "/api/nodes", nil)
	for _, c := range cookies {
		listReq.AddCookie(c)
	}
	listRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRR, listReq)
	if listRR.Code != http.StatusOK || strings.Contains(listRR.Body.String(), created.Token) {
		t.Fatalf("list nodes must not leak token: %d %s", listRR.Code, listRR.Body.String())
	}

	// 2. 订阅构建对空地址节点安全跳过
	ctx := context.Background()
	nodeObj, err := st.GetNode(ctx, created.Node.ID)
	if err != nil {
		t.Fatalf("get node: %v", err)
	}
	u, err := st.CreateUser(ctx, store.User{
		Name:       "sub-test-user",
		Enabled:    true,
		SubToken:   "subtok",
		UUID:       "11111111-1111-4111-8111-111111111111",
		SSKey:      "sskey",
		AnyTLSPass: "anypass",
		SocksUser:  "su",
		SocksPass:  "sp",
		SnellPSK:   "psk",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	inb, err := st.CreateInbound(ctx, store.Inbound{
		NodeID:       created.Node.ID,
		Tag:          "socks-empty-addr",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         10800,
		SettingsJSON: "{}",
		AllUsers:     true,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	built, err := subscription.BuildNodesForUser(ctx, st, u, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser: %v", err)
	}
	if len(built) != 0 {
		t.Fatalf("expected empty-address node skipped in subscription, got %d nodes", len(built))
	}
	_ = nodeObj
	_ = inb

	// 3. 模拟老节点（token_enc 为空）连入 WS → 自动回填 token_enc，并通过心跳上报公网 IP 自动填入空 address
	legacyToken, _ := auth.RandomToken()
	legacyNode, err := st.CreateNode(ctx, "legacy-node", "", auth.HashToken(legacyToken))
	if err != nil {
		t.Fatalf("create legacy node: %v", err)
	}
	if legacyNode.TokenEnc != "" {
		t.Fatalf("expected empty token_enc for legacy node")
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/agent/ws"
	wsCtx, wsCancel := context.WithTimeout(ctx, 5*time.Second)
	defer wsCancel()
	conn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + legacyToken}},
	})
	if err != nil {
		t.Fatalf("dial agent ws: %v", err)
	}
	defer conn.CloseNow()

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "0.0.2",
		ProtocolVersion: wire.ProtocolVersion,
		Capabilities:    []string{wire.CapRouting, wire.CapSnell},
	})
	if err := conn.Write(wsCtx, websocket.MessageText, helloBytes); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	// 读取 welcome
	if _, _, err := conn.Read(wsCtx); err != nil {
		t.Fatalf("read welcome: %v", err)
	}

	// 发送携带 public_ipv4 / public_ipv6 的心跳
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{
		Time:       time.Now().Unix(),
		PublicIPv4: "203.0.113.55",
		PublicIPv6: "2001:db8::55",
	})
	if err := conn.Write(wsCtx, websocket.MessageText, hbBytes); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}

	// 等待主控处理心跳并写库
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		n, err := st.GetNode(ctx, legacyNode.ID)
		if err == nil && n.Address == "203.0.113.55" && n.ReportedIPv4 == "203.0.113.55" && n.ReportedIPv6 == "2001:db8::55" && n.TokenEnc != "" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	refreshed, err := st.GetNode(ctx, legacyNode.ID)
	if err != nil {
		t.Fatalf("get refreshed legacy node: %v", err)
	}
	if refreshed.TokenEnc == "" {
		t.Fatal("expected legacy node token_enc backfilled on connect")
	}
	if refreshed.Address != "203.0.113.55" || refreshed.ReportedIPv4 != "203.0.113.55" || refreshed.ReportedIPv6 != "2001:db8::55" {
		t.Fatalf("expected auto-filled address & reported IPs, got addr=%q v4=%q v6=%q", refreshed.Address, refreshed.ReportedIPv4, refreshed.ReportedIPv6)
	}

	// syncAgentBarrier 利用 session.readLoop 顺序处理消息的特性：发送空 TrafficReport 并等待对应 TrafficAck，
	// 确保此前写入的所有心跳（含 handleReportedPublicIPs 完整流程）均已处理完毕。
	syncAgentBarrier := func(seq uint64) {
		t.Helper()
		trBytes, _ := wire.Encode(wire.TypeTrafficReport, "", wire.TrafficReport{
			Seq:  seq,
			Time: time.Now().Unix(),
		})
		if err := conn.Write(wsCtx, websocket.MessageText, trBytes); err != nil {
			t.Fatalf("write barrier traffic.report seq=%d: %v", seq, err)
		}
		for {
			_, msg, err := conn.Read(wsCtx)
			if err != nil {
				t.Fatalf("read barrier traffic.ack seq=%d: %v", seq, err)
			}
			env, err := wire.Decode(msg)
			if err != nil {
				continue
			}
			if env.Type != wire.TypeTrafficAck {
				continue
			}
			ack, err := wire.DecodeData[wire.TrafficAck](env)
			if err == nil && ack.Seq == seq {
				return
			}
		}
	}

	// 再次发送不同 IPv4 的心跳：已有合法 address 时不覆盖，但更新 reported_ipv4
	hb2Bytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{
		Time:       time.Now().Unix(),
		PublicIPv4: "198.51.100.88",
		PublicIPv6: "2001:db8::55",
	})
	if err := conn.Write(wsCtx, websocket.MessageText, hb2Bytes); err != nil {
		t.Fatalf("write heartbeat 2: %v", err)
	}
	syncAgentBarrier(1)
	refreshed2, _ := st.GetNode(ctx, legacyNode.ID)
	if refreshed2.Address != "203.0.113.55" {
		t.Fatalf("existing valid address must not be overwritten, got %q", refreshed2.Address)
	}
	if refreshed2.ReportedIPv4 != "198.51.100.88" {
		t.Fatalf("expected reported_ipv4 updated to 198.51.100.88, got %q", refreshed2.ReportedIPv4)
	}

	// 验证值不变的后续心跳不再查库检查/重复自动填入：
	// 清空 DB 中 address 后发送相同 IP 心跳，address 应保持为空且 node.address_auto_fill 审计仍只有 1 条；
	// 随后发送变化的新 IP，才触发查库并重新自动填入（审计变为 2 条）。
	if err := st.AutoFillNodeAddress(ctx, legacyNode.ID, ""); err != nil {
		t.Fatalf("clear address: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := conn.Write(wsCtx, websocket.MessageText, hb2Bytes); err != nil {
			t.Fatalf("write unchanged heartbeat %d: %v", i, err)
		}
	}
	syncAgentBarrier(2)
	afterUnchanged, _ := st.GetNode(ctx, legacyNode.ID)
	if afterUnchanged.Address != "" {
		t.Fatalf("unchanged subsequent heartbeats must not re-query/auto-fill address, got %q", afterUnchanged.Address)
	}
	countAutoFillAudits := func() int {
		logs, err := st.ListAuditLogs(ctx, 50, 0)
		if err != nil {
			t.Fatalf("list audit logs: %v", err)
		}
		cnt := 0
		for _, l := range logs {
			if l.Action == "node.address_auto_fill" {
				cnt++
			}
		}
		return cnt
	}
	if got := countAutoFillAudits(); got != 1 {
		t.Fatalf("expected 1 auto-fill audit log after unchanged heartbeats, got %d", got)
	}

	// 发送变化后的新 IPv4，触发查库自动填入
	hb3Bytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{
		Time:       time.Now().Unix(),
		PublicIPv4: "198.51.100.99",
		PublicIPv6: "2001:db8::55",
	})
	if err := conn.Write(wsCtx, websocket.MessageText, hb3Bytes); err != nil {
		t.Fatalf("write changed heartbeat 3: %v", err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		n, err := st.GetNode(ctx, legacyNode.ID)
		if err == nil && n.Address == "198.51.100.99" && countAutoFillAudits() == 2 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	afterChanged, _ := st.GetNode(ctx, legacyNode.ID)
	if afterChanged.Address != "198.51.100.99" {
		t.Fatalf("expected changed IP to auto-fill empty address, got %q", afterChanged.Address)
	}
	if got := countAutoFillAudits(); got != 2 {
		t.Fatalf("expected 2 auto-fill audit logs after changed IP, got %d", got)
	}
}
