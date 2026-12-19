package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestP1ProbeTargetsSettingsConfigBuildAndQuery(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	ctx := context.Background()

	n1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-1", Address: "203.0.113.1", TokenHash: auth.HashToken("tok-1")})
	if err != nil {
		t.Fatalf("CreateNode 1: %v", err)
	}
	n2, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-2", Address: "203.0.113.2", TokenHash: auth.HashToken("tok-2")})
	if err != nil {
		t.Fatalf("CreateNode 2: %v", err)
	}

	doJSON := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body string
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = string(b)
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. REALITY 候选列表
	rr := doJSON(http.MethodGet, "/api/probe/reality-candidates", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET reality-candidates: %d %s", rr.Code, rr.Body.String())
	}
	var candResp struct {
		Source     string `json:"source"`
		UpdatedAt  string `json:"updated_at"`
		Candidates []struct {
			Target string `json:"target"`
			Domain string `json:"domain"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &candResp); err != nil {
		t.Fatalf("unmarshal candidates: %v", err)
	}
	if len(candResp.Candidates) < 25 || candResp.Source == "" || candResp.UpdatedAt == "" {
		t.Fatalf("unexpected candidates response: len=%d source=%q updated_at=%q", len(candResp.Candidates), candResp.Source, candResp.UpdatedAt)
	}

	// 2. 离线节点发起 REALITY 探测 -> 409 node_offline
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/probe/reality", n1.ID), map[string]any{
		"targets": []string{"www.microsoft.com"},
	})
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "node_offline") {
		t.Fatalf("expected 409 node_offline, got %d %s", rr.Code, rr.Body.String())
	}

	// 3. 创建 custom 目标与 node 目标（指向 node-2:8443）
	rr = doJSON(http.MethodPost, "/api/probe-targets", map[string]any{
		"name": "CF DNS",
		"kind": "custom",
		"addr": "1.1.1.1:443",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create custom target: %d %s", rr.Code, rr.Body.String())
	}
	var tCustom struct {
		ID   int64  `json:"id"`
		Addr string `json:"addr"`
		Port int    `json:"port"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &tCustom)
	if tCustom.Addr != "1.1.1.1:443" || tCustom.Port != 443 {
		t.Fatalf("unexpected custom target dto: %+v", tCustom)
	}

	rr = doJSON(http.MethodPost, "/api/probe-targets", map[string]any{
		"name":    "Node 2 TCP",
		"kind":    "node",
		"node_id": n2.ID,
		"port":    8443,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create node target: %d %s", rr.Code, rr.Body.String())
	}
	var tNode struct {
		ID       int64  `json:"id"`
		Addr     string `json:"addr"`
		NodeName string `json:"node_name"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &tNode)
	if tNode.Addr != "203.0.113.2:8443" || tNode.NodeName != "node-2" {
		t.Fatalf("unexpected node target dto: %+v", tNode)
	}

	// 4. 修改全局探测设置
	rr = doJSON(http.MethodPut, "/api/probe-settings", map[string]any{
		"interval_sec": 30,
		"count":        3,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("put probe-settings: %d %s", rr.Code, rr.Body.String())
	}

	// 检查非法设置被拒
	rr = doJSON(http.MethodPut, "/api/probe-settings", map[string]any{"interval_sec": 5})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for interval_sec=5, got %d", rr.Code)
	}

	// 5. 检查 configbuild：node-1 应包含两个目标，node-2 应跳过自己只包含 custom 目标，且 revision 已递增
	cfg1, err := configbuild.BuildForNode(ctx, st, n1.ID)
	if err != nil {
		t.Fatalf("BuildForNode n1: %v", err)
	}
	if cfg1.Revision < 3 || cfg1.Probes == nil || cfg1.Probes.IntervalSec != 30 || cfg1.Probes.Count != 3 || len(cfg1.Probes.Targets) != 2 {
		t.Fatalf("unexpected cfg1 probes: rev=%d probes=%+v", cfg1.Revision, cfg1.Probes)
	}

	cfg2, err := configbuild.BuildForNode(ctx, st, n2.ID)
	if err != nil {
		t.Fatalf("BuildForNode n2: %v", err)
	}
	if cfg2.Probes == nil || len(cfg2.Probes.Targets) != 1 || cfg2.Probes.Targets[0].ID != tCustom.ID {
		t.Fatalf("node-2 should skip self target, got %+v", cfg2.Probes)
	}

	// 6. 写入探测数据并查询曲线与矩阵
	now := store.Now()
	if err := st.InsertProbeResults(ctx, n1.ID, now-120, []wire.ProbeResult{
		{TargetID: tCustom.ID, Sent: 3, Lost: 0, MinMs: 5, AvgMs: 10, MaxMs: 15, JitterMs: 2},
		{TargetID: tNode.ID, Sent: 3, Lost: 3, Error: "timeout"},
	}); err != nil {
		t.Fatalf("InsertProbeResults: %v", err)
	}

	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d/probes?target_id=%d&from=%d&to=%d", n1.ID, tCustom.ID, now-300, now), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET node probes: %d %s", rr.Code, rr.Body.String())
	}
	var curveResp struct {
		Granularity string                 `json:"granularity"`
		Points      []store.ProbeResultRow `json:"points"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &curveResp)
	if curveResp.Granularity != "raw" || len(curveResp.Points) != 1 || curveResp.Points[0].AvgMs != 10 {
		t.Fatalf("unexpected curve resp: %+v", curveResp)
	}

	// 超过 2 天返回 hour 聚合
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d/probes?target_id=%d&from=%d&to=%d", n1.ID, tCustom.ID, now-3*86400, now), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET node probes agg: %d %s", rr.Code, rr.Body.String())
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &curveResp)
	if curveResp.Granularity != "hour" || len(curveResp.Points) != 1 {
		t.Fatalf("unexpected agg curve resp: %+v", curveResp)
	}

	// 矩阵接口
	rr = doJSON(http.MethodGet, "/api/probe-matrix", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET probe-matrix: %d %s", rr.Code, rr.Body.String())
	}
	var matrixResp struct {
		WindowSec int                     `json:"window_sec"`
		Nodes     []map[string]any        `json:"nodes"`
		Targets   []map[string]any        `json:"targets"`
		Cells     []store.ProbeMatrixCell `json:"cells"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &matrixResp)
	if matrixResp.WindowSec != 900 || len(matrixResp.Nodes) != 2 || len(matrixResp.Targets) != 2 || len(matrixResp.Cells) != 2 {
		t.Fatalf("unexpected matrix resp: %+v", matrixResp)
	}

	// 7. 删除目标
	rr = doJSON(http.MethodDelete, fmt.Sprintf("/api/probe-targets/%d", tNode.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE probe target: %d %s", rr.Code, rr.Body.String())
	}

	// 8. 审计日志
	logs, err := st.ListAuditLogs(ctx, 20, 0)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	actions := map[string]bool{}
	for _, l := range logs {
		actions[l.Action] = true
	}
	for _, want := range []string{"probe_target.create", "probe_settings.update", "probe_target.delete"} {
		if !actions[want] {
			t.Errorf("missing audit action %q in %v", want, actions)
		}
	}
}

func TestP1RealityProbeOnlineAndConcurrencyLimit(t *testing.T) {
	srv, st, h := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	ctx := context.Background()

	nodeTok := "agent-secret-token-p1"
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "online-node", Address: "127.0.0.1", TokenHash: auth.HashToken(nodeTok)})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 连接一个模拟 Agent，完成 hello/welcome/heartbeat，并在收到 probe.run 时阻塞直到放行
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	wsCtx, wsCancel := context.WithCancel(context.Background())
	defer wsCancel()

	conn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + nodeTok}},
	})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.CloseNow()

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "test",
		ProtocolVersion: wire.ProtocolVersion,
	})
	if err := conn.Write(wsCtx, websocket.MessageText, helloBytes); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Time: time.Now().Unix()})
	if err := conn.Write(wsCtx, websocket.MessageText, hbBytes); err != nil {
		t.Fatalf("write hb: %v", err)
	}

	// 等待节点上线
	deadline := time.Now().Add(3 * time.Second)
	for !h.Online(node.ID) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !h.Online(node.ID) {
		t.Fatal("node did not come online")
	}

	gotProbeRun := make(chan wire.Envelope, 1)
	releaseResp := make(chan struct{})
	go func() {
		for {
			_, data, err := conn.Read(wsCtx)
			if err != nil {
				return
			}
			env, err := wire.Decode(data)
			if err != nil {
				continue
			}
			if env.Type == wire.TypeProbeRun {
				gotProbeRun <- env
				<-releaseResp
				respBytes, _ := wire.Encode(wire.TypeProbeRunResp, env.ID, wire.ProbeRunResp{
					Kind: wire.ProbeKindRealityDest,
					Reality: []wire.RealityCheck{
						{Target: "www.microsoft.com:443", Suitable: true, TLS13: true, H2: true, X25519: true, CertMatch: true, LatencyMs: 42},
					},
				})
				_ = conn.Write(wsCtx, websocket.MessageText, respBytes)
			}
		}
	}()

	postProbe := func() *http.Response {
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/api/nodes/%d/probe/reality", ts.URL, node.ID),
			strings.NewReader(`{"targets":["www.microsoft.com"]}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post probe: %v", err)
		}
		return resp
	}

	var firstResp *http.Response
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		firstResp = postProbe()
	}()

	// 等第一个请求到达模拟 Agent，此时节点处于 probeInFlight 状态
	select {
	case <-gotProbeRun:
	case <-time.After(3 * time.Second):
		t.Fatal("mock agent did not receive probe.run")
	}

	// 并发发起第二个请求，应立即返回 429
	secondResp := postProbe()
	defer secondResp.Body.Close()
	if secondResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for concurrent probe on same node, got %d", secondResp.StatusCode)
	}

	// 放行第一个请求
	close(releaseResp)
	wg.Wait()
	defer firstResp.Body.Close()
	if firstResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for first probe, got %d", firstResp.StatusCode)
	}
	var out wire.ProbeRunResp
	if err := json.NewDecoder(firstResp.Body).Decode(&out); err != nil {
		t.Fatalf("decode first probe resp: %v", err)
	}
	if len(out.Reality) != 1 || !out.Reality[0].Suitable || out.Reality[0].LatencyMs != 42 {
		t.Fatalf("unexpected probe response: %+v", out)
	}
}
