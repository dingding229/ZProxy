package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type pgMockAgent struct {
	t      *testing.T
	conn   *websocket.Conn
	ctx    context.Context
	cancel context.CancelFunc

	mu         sync.Mutex
	applies    []wire.PortGuardApply
	applyCh    chan wire.PortGuardApply
	autoActive bool
	scanResp   wire.PortGuardScanResp
}

func dialPGMockAgent(t *testing.T, wsURL, token string, caps []string) *pgMockAgent {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + token}},
	})
	if err != nil {
		cancel()
		t.Fatalf("dial ws: %v", err)
	}
	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "0.0.15",
		ProtocolVersion: wire.ProtocolVersion,
		Capabilities:    caps,
	})
	if err := conn.Write(ctx, websocket.MessageText, helloBytes); err != nil {
		_ = conn.CloseNow()
		cancel()
		t.Fatalf("write hello: %v", err)
	}
	// 读取 welcome
	_, raw, err := conn.Read(ctx)
	if err != nil {
		_ = conn.CloseNow()
		cancel()
		t.Fatalf("read welcome: %v", err)
	}
	env, err := wire.Decode(raw)
	if err != nil || env.Type != wire.TypeWelcome {
		_ = conn.CloseNow()
		cancel()
		t.Fatalf("expected welcome, got %v err=%v", env.Type, err)
	}
	// 发送心跳使 Hub.Status 判定在线（与真实 Agent 行为一致）
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{})
	if err := conn.Write(ctx, websocket.MessageText, hbBytes); err != nil {
		_ = conn.CloseNow()
		cancel()
		t.Fatalf("write heartbeat: %v", err)
	}

	a := &pgMockAgent{
		t:       t,
		conn:    conn,
		ctx:     ctx,
		cancel:  cancel,
		applyCh: make(chan wire.PortGuardApply, 16),
		scanResp: wire.PortGuardScanResp{
			Available: true,
			SSHPorts:  []int{22},
			Listeners: []wire.PortGuardListener{
				{Proto: "tcp", Port: 22, Process: "sshd", Kind: "ssh"},
				{Proto: "tcp", Port: 443, Process: "nginx", Kind: "other"},
			},
		},
	}
	go a.readLoop()
	t.Cleanup(func() { a.Close() })
	return a
}

func (a *pgMockAgent) readLoop() {
	for {
		_, raw, err := a.conn.Read(a.ctx)
		if err != nil {
			return
		}
		env, err := wire.Decode(raw)
		if err != nil {
			continue
		}
		switch env.Type {
		case wire.TypePortGuardScan:
			a.mu.Lock()
			resp := a.scanResp
			a.mu.Unlock()
			b, _ := wire.Encode(wire.TypePortGuardScanResp, env.ID, resp)
			_ = a.conn.Write(a.ctx, websocket.MessageText, b)
		case wire.TypePortGuardApply:
			ap, err := wire.DecodeData[wire.PortGuardApply](env)
			if err != nil {
				continue
			}
			a.mu.Lock()
			a.applies = append(a.applies, ap)
			auto := a.autoActive
			a.mu.Unlock()
			select {
			case a.applyCh <- ap:
			default:
			}
			if auto && ap.Confirmed && ap.Enabled {
				a.SendReport(wire.PortGuardReport{
					Time:           time.Now().Unix(),
					Revision:       ap.Revision,
					State:          store.PortGuardStateActive,
					ActiveRevision: ap.Revision,
					SSHPorts:       []int{22},
					Allowed: []wire.PortGuardAllowed{
						{Proto: "tcp", Port: 22, Source: "ssh", Label: "sshd"},
					},
				})
			}
		}
	}
}

func (a *pgMockAgent) SendReport(rep wire.PortGuardReport) {
	b, _ := wire.Encode(wire.TypePortGuardReport, "", rep)
	_ = a.conn.Write(a.ctx, websocket.MessageText, b)
}

func (a *pgMockAgent) SetAutoActive(v bool) {
	a.mu.Lock()
	a.autoActive = v
	a.mu.Unlock()
}

func (a *pgMockAgent) Close() {
	a.cancel()
	_ = a.conn.Close(websocket.StatusNormalClosure, "bye")
}

type captureAlertEmitter struct {
	mu     sync.Mutex
	events []alerts.Event
}

func (c *captureAlertEmitter) Emit(_ context.Context, ev alerts.Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func (c *captureAlertEmitter) HasState(state string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.events {
		if e.Type == alerts.EventPortGuardAlert && e.Fields["state"] == state {
			return true
		}
	}
	return false
}

func TestPortGuardValidation(t *testing.T) {
	// 合法输入（含单 IP 规范化为 /32、私网段与宽松前缀允许）
	cfg, err := validatePortGuardConfig(store.PortGuardConfig{
		Enabled: true,
		Ports: []wire.PortGuardPort{
			{Proto: "TCP", Port: 443, CIDRs: []string{"1.2.3.4", "10.0.0.0/8", "192.168.1.0/24", "16.0.0.0/4", "fc00::/7"}},
			{Proto: "udp", Port: 10000, End: 10010},
		},
		SSHPorts: []int{2222, 22, 22},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Ports) != 2 || cfg.Ports[0].Proto != "tcp" || cfg.Ports[0].CIDRs[0] != "1.2.3.4/32" || cfg.Ports[0].CIDRs[1] != "10.0.0.0/8" || cfg.Ports[0].CIDRs[2] != "16.0.0.0/4" {
		t.Fatalf("unexpected normalized ports: %+v", cfg.Ports)
	}
	if len(cfg.SSHPorts) != 2 || cfg.SSHPorts[0] != 22 || cfg.SSHPorts[1] != 2222 {
		t.Fatalf("unexpected normalized ssh_ports: %+v", cfg.SSHPorts)
	}

	// 非法协议/端口/范围/CIDR/全空白 CIDR/0.0.0.0/0/::/0/超 200 条
	badCases := []store.PortGuardConfig{
		{Enabled: true, Ports: []wire.PortGuardPort{{Proto: "icmp", Port: 80}}},
		{Enabled: true, Ports: []wire.PortGuardPort{{Proto: "tcp", Port: 0}}},
		{Enabled: true, Ports: []wire.PortGuardPort{{Proto: "tcp", Port: 100, End: 99}}},
		{Enabled: true, Ports: []wire.PortGuardPort{{Proto: "tcp", Port: 80, CIDRs: []string{"not-an-ip"}}}},
		{Enabled: true, Ports: []wire.PortGuardPort{{Proto: "tcp", Port: 80, CIDRs: []string{"", "   "}}}},
		{Enabled: true, Ports: []wire.PortGuardPort{{Proto: "tcp", Port: 80, CIDRs: []string{"0.0.0.0/0"}}}},
		{Enabled: true, Ports: []wire.PortGuardPort{{Proto: "tcp", Port: 80, CIDRs: []string{"::/0"}}}},
		{Enabled: true, SSHPorts: []int{70000}},
	}
	for i, bc := range badCases {
		if _, err := validatePortGuardConfig(bc); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
	tooMany := make([]wire.PortGuardPort, 201)
	for i := range tooMany {
		tooMany[i] = wire.PortGuardPort{Proto: "tcp", Port: 1000 + i}
	}
	if _, err := validatePortGuardConfig(store.PortGuardConfig{Enabled: true, Ports: tooMany}); err == nil {
		t.Fatalf("expected error for >200 ports")
	}
}

func TestPortGuardStateMachineAndREST(t *testing.T) {
	srv, st, _, cookie := newIPListTestEnv(t, "")
	srv.portGuard.confirmTimeout = 300 * time.Millisecond
	srv.portGuard.applyWaitTimeout = 50 * time.Millisecond
	ctx := context.Background()

	emitter := &captureAlertEmitter{}
	alerts.SetDefault(emitter)
	t.Cleanup(func() { alerts.SetDefault(nil) })

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath

	tok1 := "pg-node1-tok"
	n1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "pg-node-1", Address: "45.33.10.1", TokenHash: auth.HashToken(tok1)})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	idStr := strconv.FormatInt(n1.ID, 10)

	// 1. 节点离线时 scan / PUT 均返回 409
	rec := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/nodes/"+idStr+"/port-guard/scan", map[string]any{})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when offline, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. 连上 mock Agent（支持 port.guard.v1），上报初始 off -> 主控不主动下发
	agent := dialPGMockAgent(t, wsURL, tok1, nil)
	time.Sleep(80 * time.Millisecond)
	agent.SendReport(wire.PortGuardReport{
		Time:     time.Now().Unix(),
		Revision: 0,
		State:    store.PortGuardStateOff,
		SSHPorts: []int{22},
	})
	select {
	case ap := <-agent.applyCh:
		t.Fatalf("master must not send apply when off & agent reports off, got %+v", ap)
	case <-time.After(150 * time.Millisecond):
	}

	// 3. POST /scan
	rec = doAdminJSON(t, srv, cookie, http.MethodPost, "/api/nodes/"+idStr+"/port-guard/scan", map[string]any{})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"sshd"`) {
		t.Fatalf("scan failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. PUT 开启 -> 进入 pending，下发 confirmed=false
	rec = doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled":   true,
		"ports":     []map[string]any{{"proto": "tcp", "port": 443}},
		"ssh_ports": []int{22},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put port-guard failed: %d %s", rec.Code, rec.Body.String())
	}
	var pgResp portGuardGetResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &pgResp)
	if pgResp.Revision != 1 || pgResp.Status.State != store.PortGuardStatePending || pgResp.Status.DeadlineAt == 0 {
		t.Fatalf("unexpected PUT response: %+v", pgResp)
	}
	select {
	case ap := <-agent.applyCh:
		if ap.Revision != 1 || !ap.Enabled || ap.Confirmed || ap.ConfirmSec != 120 {
			t.Fatalf("unexpected apply: %+v", ap)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for apply")
	}

	// 5. pending 期间再次 PUT -> 409 pending
	rec2 := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": true,
		"ports":   []map[string]any{{"proto": "tcp", "port": 80}},
	})
	if rec2.Code != http.StatusConflict || !strings.Contains(rec2.Body.String(), `"pending"`) {
		t.Fatalf("expected 409 pending on second PUT, got %d: %s", rec2.Code, rec2.Body.String())
	}

	// 6. confirm 超时（Agent 不回报 active）-> 504
	recTO := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/nodes/"+idStr+"/port-guard/confirm", map[string]any{"revision": 1})
	if recTO.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 on confirm timeout, got %d: %s", recTO.Code, recTO.Body.String())
	}
	// 清空 channel 中的上一次 confirm apply
	select {
	case <-agent.applyCh:
	case <-time.After(100 * time.Millisecond):
	}

	// 7. confirm 成功（Agent 回报 state=active, revision=1）
	agent.SetAutoActive(true)
	recConf := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/nodes/"+idStr+"/port-guard/confirm", map[string]any{"revision": 1})
	if recConf.Code != http.StatusOK {
		t.Fatalf("confirm failed: %d %s", recConf.Code, recConf.Body.String())
	}
	// 消费本次 confirm 下发
	<-agent.applyCh
	_ = json.Unmarshal(recConf.Body.Bytes(), &pgResp)
	if pgResp.Status.State != store.PortGuardStateActive || pgResp.Status.ActiveRevision != 1 {
		t.Fatalf("expected active rev=1 after confirm, got %+v", pgResp)
	}

	// 节点列表与详情带 port_guard_state=active
	recNode := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/nodes/"+idStr, nil)
	if recNode.Code != http.StatusOK || !strings.Contains(recNode.Body.String(), `"port_guard_state":"active"`) {
		t.Fatalf("node detail missing port_guard_state: %d %s", recNode.Code, recNode.Body.String())
	}
	recNodes := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/nodes", nil)
	if recNodes.Code != http.StatusOK || !strings.Contains(recNodes.Body.String(), `"port_guard_state":"active"`) {
		t.Fatalf("node list missing port_guard_state: %d %s", recNodes.Code, recNodes.Body.String())
	}

	// 8. 丢弃统计上报 + ipgeo 丰富
	agent.SendReport(wire.PortGuardReport{
		Time:           time.Now().Unix(),
		Revision:       1,
		State:          store.PortGuardStateActive,
		ActiveRevision: 1,
		Drops: []wire.PortGuardDrop{
			{Proto: "tcp", Port: 3306, IP: "1.1.1.42", Count: 9, Time: time.Now().Unix()},
		},
	})
	waitForPGCond(t, 3*time.Second, "port-guard drops with ASN 13335", func() bool {
		recGet := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/nodes/"+idStr+"/port-guard", nil)
		_ = json.Unmarshal(recGet.Body.Bytes(), &pgResp)
		return len(pgResp.Drops) == 1 && pgResp.Drops[0].Port == 3306 && pgResp.Drops[0].Count == 9 && pgResp.Drops[0].ASN == 13335
	})

	// 9. 新草稿 pending 后被 Agent 报 reverted -> 草稿作废恢复旧已确认配置 + 告警
	agent.SetAutoActive(false)
	rec = doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": true,
		"ports":   []map[string]any{{"proto": "tcp", "port": 8443}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put rev2 failed: %d %s", rec.Code, rec.Body.String())
	}
	<-agent.applyCh
	agent.SendReport(wire.PortGuardReport{
		Time:           time.Now().Unix(),
		Revision:       2,
		State:          store.PortGuardStateReverted,
		ActiveRevision: 1,
		Reason:         "confirm timeout",
	})
	waitForPGCond(t, 3*time.Second, "reverted alert emitted", func() bool {
		return emitter.HasState(store.PortGuardStateReverted)
	})
	waitForPGCond(t, 3*time.Second, "draft invalidated back to confirmed port 443", func() bool {
		dbRec, _, _ := st.GetNodePortGuard(ctx, n1.ID)
		return len(dbRec.Config.Ports) == 1 && dbRec.Config.Ports[0].Port == 443
	})

	// 10. 再次 pending 后手动 rollback -> 发更大 revision 的旧已确认配置 confirmed=true
	rec = doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": true,
		"ports":   []map[string]any{{"proto": "tcp", "port": 9000}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put rev3 failed: %d %s", rec.Code, rec.Body.String())
	}
	<-agent.applyCh
	recRB := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/nodes/"+idStr+"/port-guard/rollback", map[string]any{"revision": 3})
	if recRB.Code != http.StatusOK {
		t.Fatalf("rollback failed: %d %s", recRB.Code, recRB.Body.String())
	}
	select {
	case ap := <-agent.applyCh:
		if ap.Revision != 4 || !ap.Confirmed || !ap.Enabled || len(ap.Ports) != 1 || ap.Ports[0].Port != 443 {
			t.Fatalf("unexpected rollback apply: %+v", ap)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for rollback apply")
	}

	// 11. 断开重连（有 confirmed 配置）-> 主控重发 confirmed=true
	agent.Close()
	time.Sleep(80 * time.Millisecond)
	agent2 := dialPGMockAgent(t, wsURL, tok1, nil)
	time.Sleep(80 * time.Millisecond)
	agent2.SendReport(wire.PortGuardReport{
		Time:     time.Now().Unix(),
		Revision: 0,
		State:    store.PortGuardStateOff,
	})
	select {
	case ap := <-agent2.applyCh:
		if ap.Revision != 4 || !ap.Confirmed || !ap.Enabled {
			t.Fatalf("expected confirmed resend on reconnect, got %+v", ap)
		}
	case <-time.After(time.Second):
		t.Fatalf("expected resend on reconnect")
	}

	// 12. 恢复旧备份场景：Agent 重连上报更大 revision=50 且 state=off -> 主控提高 revision 到 50，不自动重新收紧
	agent2.Close()
	time.Sleep(80 * time.Millisecond)
	srv.portGuard.OnDatabaseRestored(ctx)
	agent3 := dialPGMockAgent(t, wsURL, tok1, nil)
	time.Sleep(80 * time.Millisecond)
	agent3.SendReport(wire.PortGuardReport{
		Time:     time.Now().Unix(),
		Revision: 50,
		State:    store.PortGuardStateOff,
	})
	select {
	case ap := <-agent3.applyCh:
		t.Fatalf("must NOT auto re-tighten when agent revision > master revision, got %+v", ap)
	case <-time.After(200 * time.Millisecond):
	}
	waitForPGCond(t, 10*time.Second, "revision bumped to 50 and enabled=false", func() bool {
		dbAfterRestore, _, _ := st.GetNodePortGuard(ctx, n1.ID)
		return dbAfterRestore.Revision == 50 && !dbAfterRestore.Enabled && dbAfterRestore.ConfirmedRevision == 0
	})

	// 13. 未确认草稿重连后不自动重发
	rec = doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": true,
		"ports":   []map[string]any{{"proto": "tcp", "port": 443}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put draft rev51 failed: %d %s", rec.Code, rec.Body.String())
	}
	ap51 := <-agent3.applyCh
	if ap51.Revision != 51 || ap51.Confirmed {
		t.Fatalf("expected rev=51 confirmed=false, got %+v", ap51)
	}
	agent3.Close()
	time.Sleep(80 * time.Millisecond)
	agent4 := dialPGMockAgent(t, wsURL, tok1, nil)
	time.Sleep(80 * time.Millisecond)
	agent4.SendReport(wire.PortGuardReport{
		Time:     time.Now().Unix(),
		Revision: 50,
		State:    store.PortGuardStateOff,
	})
	select {
	case ap := <-agent4.applyCh:
		t.Fatalf("must NOT resend unconfirmed draft on reconnect, got %+v", ap)
	case <-time.After(200 * time.Millisecond):
	}

	// 14. off_local 上报 -> 触发告警并关闭
	agent4.SendReport(wire.PortGuardReport{
		Time:     time.Now().Unix(),
		Revision: 51,
		State:    store.PortGuardStateOffLocal,
		Reason:   "cli -portguard-off",
	})
	waitForPGCond(t, 10*time.Second, "off_local alert emitted", func() bool {
		return emitter.HasState(store.PortGuardStateOffLocal)
	})

	// 15. 节点删除级联清理 node_port_guard 与 node_port_guard_drops
	agent4.Close()
	if _, err := st.DeleteNodeWithAffected(ctx, n1.ID); err != nil {
		t.Fatalf("delete node: %v", err)
	}
	_, exists, _ := st.GetNodePortGuard(ctx, n1.ID)
	if exists {
		t.Fatalf("expected node_port_guard cascaded on node delete")
	}
	dropsLeft, _ := st.ListNodePortGuardDrops(ctx, n1.ID, 20)
	if len(dropsLeft) != 0 {
		t.Fatalf("expected node_port_guard_drops cascaded on node delete, got %d", len(dropsLeft))
	}
}

func TestPortGuardDropsPrune500(t *testing.T) {
	_, st, _, _ := newIPListTestEnv(t, "")
	ctx := context.Background()
	n, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "pg-prune-node", Address: "45.33.10.2", TokenHash: auth.HashToken("tok")})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	var batch []wire.PortGuardDrop
	now := store.Now()
	for i := 1; i <= 520; i++ {
		batch = append(batch, wire.PortGuardDrop{
			Proto: "tcp",
			Port:  1000 + i,
			IP:    "1.1.1.42",
			Count: 1,
			Time:  now + int64(i),
		})
	}
	if err := st.AddPortGuardDropsBatch(ctx, n.ID, batch); err != nil {
		t.Fatalf("add drops batch: %v", err)
	}
	var cnt int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_port_guard_drops WHERE node_id = ?`, n.ID).Scan(&cnt); err != nil {
		t.Fatalf("count drops: %v", err)
	}
	if cnt != 500 {
		t.Fatalf("expected drops pruned to 500, got %d", cnt)
	}
	top20, err := st.ListNodePortGuardDrops(ctx, n.ID, 20)
	if err != nil || len(top20) != 20 || top20[0].Port != 1520 {
		t.Fatalf("expected top20 starting at port 1520, got len=%d first=%+v err=%v", len(top20), top20[0], err)
	}
	_ = bytes.Buffer{}
}

func TestPortGuardReviewFixes(t *testing.T) {
	srv, st, _, cookie := newIPListTestEnv(t, "")
	srv.portGuard.confirmTimeout = 500 * time.Millisecond
	srv.portGuard.applyWaitTimeout = 50 * time.Millisecond
	ctx := context.Background()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath

	tok := "pg-review-tok"
	n, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "pg-review-node", Address: "45.33.10.9", TokenHash: auth.HashToken(tok)})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	idStr := strconv.FormatInt(n.ID, 10)

	agent := dialPGMockAgent(t, wsURL, tok, nil)
	time.Sleep(80 * time.Millisecond)
	agent.SendReport(wire.PortGuardReport{Time: time.Now().Unix(), Revision: 0, State: store.PortGuardStateOff})
	time.Sleep(60 * time.Millisecond)

	// #4: off 状态下 rollback -> 409
	recRBOff := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/nodes/"+idStr+"/port-guard/rollback", map[string]any{"revision": 1})
	if recRBOff.Code != http.StatusConflict {
		t.Fatalf("expected 409 rollback when off, got %d: %s", recRBOff.Code, recRBOff.Body.String())
	}

	// #7 & #8: PUT 开启 rev=1 -> pending, deadline_in > 0, effective=true
	rec := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": true,
		"ports":   []map[string]any{{"proto": "tcp", "port": 443}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put rev1 failed: %d %s", rec.Code, rec.Body.String())
	}
	<-agent.applyCh
	var pgResp portGuardGetResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &pgResp)
	if pgResp.Status.DeadlineIn <= 0 || !pgResp.Status.Effective {
		t.Fatalf("expected deadline_in>0 and effective=true while pending, got %+v", pgResp.Status)
	}

	// #1: 同一会话连续发送 pending 再 active，严格有序不颠倒
	agent.SendReport(wire.PortGuardReport{
		Time:       time.Now().Unix(),
		Revision:   1,
		State:      store.PortGuardStatePending,
		DeadlineIn: 90,
	})
	agent.SendReport(wire.PortGuardReport{
		Time:           time.Now().Unix(),
		Revision:       1,
		State:          store.PortGuardStateActive,
		ActiveRevision: 1,
	})
	waitForPGCond(t, 3*time.Second, "ordered pending->active result", func() bool {
		recGet := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/nodes/"+idStr+"/port-guard", nil)
		_ = json.Unmarshal(recGet.Body.Bytes(), &pgResp)
		return pgResp.Status.State == store.PortGuardStateActive && pgResp.Status.DeadlineIn == 0 && pgResp.Status.Effective
	})

	// #4: active 状态下 rollback -> 409
	recRBAct := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/nodes/"+idStr+"/port-guard/rollback", map[string]any{"revision": 1})
	if recRBAct.Code != http.StatusConflict {
		t.Fatalf("expected 409 rollback when active, got %d: %s", recRBAct.Code, recRBAct.Body.String())
	}

	// #2: PUT rev=2 (port 8443)，随后收到在途旧版本上报 rev=1 (reverted/active + drops)
	//     规则：只记 drops，不改 pending 状态与新草稿配置
	rec = doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": true,
		"ports":   []map[string]any{{"proto": "tcp", "port": 8443}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put rev2 failed: %d %s", rec.Code, rec.Body.String())
	}
	<-agent.applyCh
	agent.SendReport(wire.PortGuardReport{
		Time:           time.Now().Unix(),
		Revision:       1,
		State:          store.PortGuardStateReverted,
		ActiveRevision: 1,
		Drops:          []wire.PortGuardDrop{{Proto: "tcp", Port: 23, IP: "1.1.1.42", Count: 3, Time: time.Now().Unix()}},
	})
	waitForPGCond(t, 3*time.Second, "stale report drops recorded without clobbering rev=2", func() bool {
		recGet := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/nodes/"+idStr+"/port-guard", nil)
		_ = json.Unmarshal(recGet.Body.Bytes(), &pgResp)
		return len(pgResp.Drops) == 1 && pgResp.Drops[0].Port == 23
	})
	if pgResp.Status.State != store.PortGuardStatePending || pgResp.Revision != 2 || len(pgResp.Config.Ports) != 1 || pgResp.Config.Ports[0].Port != 8443 {
		t.Fatalf("stale in-flight report must not clobber pending draft rev=2, got %+v", pgResp)
	}

	// #2: 重连后的首次上报若版本仍低 (rev=1 < 2) -> 说明 rev=2 apply 未送达，草稿作废恢复已确认配置 (port 443)
	agent.Close()
	time.Sleep(80 * time.Millisecond)
	agent2 := dialPGMockAgent(t, wsURL, tok, nil)
	time.Sleep(80 * time.Millisecond)
	agent2.SendReport(wire.PortGuardReport{
		Time:           time.Now().Unix(),
		Revision:       1,
		State:          store.PortGuardStateActive,
		ActiveRevision: 1,
	})
	waitForPGCond(t, 3*time.Second, "reconnect with lower rev invalidates draft back to port 443", func() bool {
		recGet := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/nodes/"+idStr+"/port-guard", nil)
		_ = json.Unmarshal(recGet.Body.Bytes(), &pgResp)
		return pgResp.Status.State == store.PortGuardStateActive && len(pgResp.Config.Ports) == 1 && pgResp.Config.Ports[0].Port == 443
	})

	// #8: reverted 且 active_revision=1 -> effective=true
	rec = doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": true,
		"ports":   []map[string]any{{"proto": "tcp", "port": 9443}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put rev2b failed: %d %s", rec.Code, rec.Body.String())
	}
	apRev2 := <-agent2.applyCh
	agent2.SendReport(wire.PortGuardReport{
		Time:           time.Now().Unix(),
		Revision:       apRev2.Revision,
		State:          store.PortGuardStateReverted,
		ActiveRevision: 1,
	})
	waitForPGCond(t, 3*time.Second, "reverted with active_revision=1 effective=true", func() bool {
		recGet := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/nodes/"+idStr+"/port-guard", nil)
		_ = json.Unmarshal(recGet.Body.Bytes(), &pgResp)
		return pgResp.Status.State == store.PortGuardStateReverted && pgResp.Status.Effective
	})

	// #3: PUT enabled=false 后若断线未送达，Agent 重连报 active -> 主控补发关闭
	rec = doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": false,
		"ports":   []map[string]any{},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put disable failed: %d %s", rec.Code, rec.Body.String())
	}
	apClose := <-agent2.applyCh
	if apClose.Enabled || !apClose.Confirmed {
		t.Fatalf("expected close apply, got %+v", apClose)
	}
	// 模拟关闭指令未送达：Agent 断线重连后仍报 active rev=1
	agent2.Close()
	time.Sleep(80 * time.Millisecond)
	agent3 := dialPGMockAgent(t, wsURL, tok, nil)
	time.Sleep(80 * time.Millisecond)
	agent3.SendReport(wire.PortGuardReport{
		Time:           time.Now().Unix(),
		Revision:       1,
		State:          store.PortGuardStateActive,
		ActiveRevision: 1,
	})
	select {
	case ap := <-agent3.applyCh:
		if ap.Enabled || !ap.Confirmed || ap.Revision < apClose.Revision {
			t.Fatalf("expected close resend on reconnect, got %+v", ap)
		}
	case <-time.After(time.Second):
		t.Fatalf("expected master to resend close when agent is still active on reconnect")
	}
	agent3.SendReport(wire.PortGuardReport{Time: time.Now().Unix(), Revision: apClose.Revision, State: store.PortGuardStateOff})
	time.Sleep(80 * time.Millisecond)

	// #4: Agent 报 error 后重连不自动补发 confirmed
	rec = doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": true,
		"ports":   []map[string]any{{"proto": "tcp", "port": 443}},
	})
	apErr := <-agent3.applyCh
	agent3.SendReport(wire.PortGuardReport{Time: time.Now().Unix(), Revision: apErr.Revision, State: store.PortGuardStateActive, ActiveRevision: apErr.Revision})
	time.Sleep(60 * time.Millisecond)
	agent3.SendReport(wire.PortGuardReport{Time: time.Now().Unix(), Revision: apErr.Revision, State: store.PortGuardStateError, Reason: "nft failed"})
	time.Sleep(60 * time.Millisecond)
	agent3.Close()
	time.Sleep(80 * time.Millisecond)
	agent4 := dialPGMockAgent(t, wsURL, tok, nil)
	time.Sleep(80 * time.Millisecond)
	agent4.SendReport(wire.PortGuardReport{Time: time.Now().Unix(), Revision: 0, State: store.PortGuardStateOff})
	select {
	case ap := <-agent4.applyCh:
		t.Fatalf("must NOT auto-resend confirmed after agent reported error, got %+v", ap)
	case <-time.After(200 * time.Millisecond):
	}

	// #6: 恢复旧备份后 Agent 报 active 且版本更大 -> 必须给出明确提示 reason
	srv.portGuard.OnDatabaseRestored(ctx)
	agent4.SendReport(wire.PortGuardReport{
		Time:           time.Now().Unix(),
		Revision:       99,
		State:          store.PortGuardStateActive,
		ActiveRevision: 99,
	})
	waitForPGCond(t, 3*time.Second, "explicit mismatch reason on backup restore active", func() bool {
		recGet := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/nodes/"+idStr+"/port-guard", nil)
		_ = json.Unmarshal(recGet.Body.Bytes(), &pgResp)
		return pgResp.Status.State == store.PortGuardStateActive && pgResp.Status.Reason == "服务器实际生效的规则比主控记录新，请重新编辑保存"
	})

	// #10: 主控重启后 live 为空且 DB last_state=pending（且超时）-> 不得一直 409
	dbRec, _, _ := st.GetNodePortGuard(ctx, n.ID)
	dbRec.LastState = store.PortGuardStatePending
	dbRec.UpdatedAt = time.Now().Unix() - 300 // 超过 120s 确认窗口
	if err := st.SaveNodePortGuard(ctx, dbRec); err != nil {
		t.Fatalf("save pending db rec: %v", err)
	}
	srv.portGuard.OnDatabaseRestored(ctx) // 清空 live 模拟主控重启
	recGet := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/nodes/"+idStr+"/port-guard", nil)
	_ = json.Unmarshal(recGet.Body.Bytes(), &pgResp)
	if pgResp.Status.State != store.PortGuardStateReverted {
		t.Fatalf("expected expired pending with nil live to show reverted, got %+v", pgResp.Status)
	}
	recPutAfterRestart := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": true,
		"ports":   []map[string]any{{"proto": "tcp", "port": 443}},
	})
	if recPutAfterRestart.Code != http.StatusOK {
		t.Fatalf("PUT after master restart with expired DB pending must not 409, got %d: %s", recPutAfterRestart.Code, recPutAfterRestart.Body.String())
	}
	<-agent4.applyCh
}

func TestPortGuardPutSendFailureRestoresState(t *testing.T) {
	srv, st, _, cookie := newIPListTestEnv(t, "")
	ctx := context.Background()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath

	tok := "pg-sendfail-tok"
	n, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "pg-sendfail-node", Address: "45.33.10.10", TokenHash: auth.HashToken(tok)})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	idStr := strconv.FormatInt(n.ID, 10)

	// 建立连接但不消费读循环，写满发送队列以触发 hub.Send 失败（ErrSendQueueFull）
	cctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, _, err := websocket.Dial(cctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + tok}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.CloseNow()
	hbHello, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "0.0.18",
		ProtocolVersion: wire.ProtocolVersion,
		Capabilities:    nil,
	})
	_ = conn.Write(cctx, websocket.MessageText, hbHello)
	// 读取 welcome
	_, _, _ = conn.Read(cctx)
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{})
	_ = conn.Write(cctx, websocket.MessageText, hbBytes)
	time.Sleep(80 * time.Millisecond)

	// 灌满 sendCh（defaultSendQueueSize=64）并触发下一次 Send 失败
	// 先写入大消息阻塞 TCP 写缓冲，再填满 sendCh
	bigPad := strings.Repeat("a", 32*1024)
	for i := 0; i < 64; i++ {
		if err := srv.hub.Send(n.ID, wire.TypeError, wire.Error{Code: "pad", Message: bigPad}); err != nil {
			break
		}
	}

	// PUT 开启：若 Send 失败，DB 与 live 必须保持还原（未进入 pending）
	rec := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": true,
		"ports":   []map[string]any{{"proto": "tcp", "port": 443}},
	})
	if rec.Code == http.StatusConflict {
		dbRec, _, _ := st.GetNodePortGuard(ctx, n.ID)
		if dbRec.LastState == store.PortGuardStatePending || dbRec.Enabled {
			t.Fatalf("expected DB restored on send failure, got %+v", dbRec)
		}
		if live := srv.portGuard.getLiveCopy(n.ID); live != nil && live.State == store.PortGuardStatePending {
			t.Fatalf("expected live restored on send failure, got %+v", live)
		}
	}
}

func TestPortGuardOfflineDisableAndPureRelaxImmediate(t *testing.T) {
	t.Setenv("ZPROXY_PORTGUARD_CONFIRM_SEC", "15")

	srv, st, _, cookie := newIPListTestEnv(t, "")
	ctx := context.Background()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath

	tok := "pg-int-tok"
	n, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "pg-int-node", Address: "45.33.10.11", TokenHash: auth.HashToken(tok)})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	idStr := strconv.FormatInt(n.ID, 10)

	agent := dialPGMockAgent(t, wsURL, tok, nil)
	time.Sleep(80 * time.Millisecond)
	agent.SendReport(wire.PortGuardReport{Time: time.Now().Unix(), Revision: 0, State: store.PortGuardStateOff})
	time.Sleep(50 * time.Millisecond)

	// 1. ZPROXY_PORTGUARD_CONFIRM_SEC=15 生效
	rec := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": true,
		"ports":   []map[string]any{{"proto": "tcp", "port": 443}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put rev1 failed: %d %s", rec.Code, rec.Body.String())
	}
	ap1 := <-agent.applyCh
	if ap1.ConfirmSec != 15 {
		t.Fatalf("expected confirm_sec=15 from env, got %d", ap1.ConfirmSec)
	}
	agent.SendReport(wire.PortGuardReport{Time: time.Now().Unix(), Revision: 1, State: store.PortGuardStateActive, ActiveRevision: 1})
	time.Sleep(60 * time.Millisecond)

	// 2. 纯放宽时 Agent 立即回 active -> PUT HTTP 响应直接返回 active（不进倒计时）
	go func() {
		ap := <-agent.applyCh
		agent.SendReport(wire.PortGuardReport{
			Time:           time.Now().Unix(),
			Revision:       ap.Revision,
			State:          store.PortGuardStateActive,
			ActiveRevision: ap.Revision,
		})
	}()
	recRelax := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": true,
		"ports":   []map[string]any{{"proto": "tcp", "port": 443}, {"proto": "tcp", "port": 8080}},
	})
	if recRelax.Code != http.StatusOK {
		t.Fatalf("put relax failed: %d %s", recRelax.Code, recRelax.Body.String())
	}
	var pgResp portGuardGetResponse
	_ = json.Unmarshal(recRelax.Body.Bytes(), &pgResp)
	if pgResp.Status.State != store.PortGuardStateActive || !pgResp.Status.Effective {
		t.Fatalf("expected pure relaxation PUT to return state=active immediately, got %+v", pgResp.Status)
	}

	// 3. Agent 离线时允许 PUT enabled=false（200），重连后主控自动补发关闭指令
	agent.Close()
	time.Sleep(100 * time.Millisecond)
	recOff := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/nodes/"+idStr+"/port-guard", map[string]any{
		"enabled": false,
		"ports":   []map[string]any{},
	})
	if recOff.Code != http.StatusOK {
		t.Fatalf("expected 200 for offline disable, got %d: %s", recOff.Code, recOff.Body.String())
	}

	agent2 := dialPGMockAgent(t, wsURL, tok, nil)
	time.Sleep(80 * time.Millisecond)
	agent2.SendReport(wire.PortGuardReport{
		Time:           time.Now().Unix(),
		Revision:       2,
		State:          store.PortGuardStateActive,
		ActiveRevision: 2,
	})
	select {
	case ap := <-agent2.applyCh:
		if ap.Enabled || !ap.Confirmed || ap.Revision < 3 {
			t.Fatalf("expected reconnect close apply rev>=3 enabled=false, got %+v", ap)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("expected master to send close apply on reconnect after offline disable")
	}
}

func waitForPGCond(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
	}
}
