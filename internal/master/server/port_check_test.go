package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/wire"
)

func portCheckReq(t *testing.T, srv *Server, method, path string, cookie *http.Cookie, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("X-ZProxy-Request", "1")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func connectMockPortCheckAgent(
	t *testing.T,
	ts *httptest.Server,
	nodeToken string,
	caps []string,
	onProbe func(req wire.ProbeRun) wire.ProbeRunResp,
	onScan func() wire.PortGuardScanResp,
) func() {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	ctx, cancel := context.WithCancel(context.Background())
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + nodeToken}},
	})
	if err != nil {
		cancel()
		t.Fatalf("dial agent ws: %v", err)
	}

	helloBytes, err := wire.Encode(wire.TypeHello, "", wire.Hello{
		ProtocolVersion: wire.ProtocolVersion,
		AgentVersion:    "1.0.4",
		Capabilities:    caps,
	})
	if err != nil {
		cancel()
		_ = conn.CloseNow()
		t.Fatalf("encode hello: %v", err)
	}
	if err := conn.Write(ctx, websocket.MessageText, helloBytes); err != nil {
		cancel()
		_ = conn.CloseNow()
		t.Fatalf("write hello: %v", err)
	}
	_, rawWelcome, err := conn.Read(ctx)
	if err != nil {
		cancel()
		_ = conn.CloseNow()
		t.Fatalf("read welcome: %v", err)
	}
	welcomeEnv, err := wire.Decode(rawWelcome)
	if err != nil || welcomeEnv.Type != wire.TypeWelcome {
		cancel()
		_ = conn.CloseNow()
		t.Fatalf("expected welcome, got %v err=%v", welcomeEnv.Type, err)
	}
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{})
	if err := conn.Write(ctx, websocket.MessageText, hbBytes); err != nil {
		cancel()
		_ = conn.CloseNow()
		t.Fatalf("write heartbeat: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_, msg, rerr := conn.Read(ctx)
			if rerr != nil {
				return
			}
			env, derr := wire.Decode(msg)
			if derr != nil {
				continue
			}
			switch env.Type {
			case wire.TypeProbeRun:
				req, err := wire.DecodeData[wire.ProbeRun](env)
				if err != nil {
					continue
				}
				if onProbe != nil {
					resp := onProbe(req)
					b, _ := wire.Encode(wire.TypeProbeRunResp, env.ID, resp)
					_ = conn.Write(ctx, websocket.MessageText, b)
				}
			case wire.TypePortGuardScan:
				if onScan != nil {
					resp := onScan()
					b, _ := wire.Encode(wire.TypePortGuardScanResp, env.ID, resp)
					_ = conn.Write(ctx, websocket.MessageText, b)
				}
			}
		}
	}()

	return func() {
		cancel()
		_ = conn.CloseNow()
		<-done
	}
}

func TestPortCheckLive_NewAgent_OldAgent_Offline_Swap_MultiNode_Enable(t *testing.T) {
	srv, _, cookie := setupInbSortTestServer(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	createNode := func(name, addr string) (int64, string) {
		w := portCheckReq(t, srv, http.MethodPost, "/api/nodes", cookie, map[string]any{
			"name":    name,
			"address": addr,
		})
		if w.Code != http.StatusCreated {
			t.Fatalf("create node %s failed: %d %s", name, w.Code, w.Body.String())
		}
		var out struct {
			Node  struct{ ID int64 `json:"id"` } `json:"node"`
			Token string                         `json:"token"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode create node: %v", err)
		}
		return out.Node.ID, out.Token
	}

	nodeNewID, tokNew := createNode("Demo HK New", "198.51.100.11")
	nodeOldID, tokOld := createNode("Demo JP Old", "198.51.100.12")
	nodeOffID, _ := createNode("Demo SG Off", "198.51.100.13")

	var newProbeCalls atomic.Int32
	closeNew := connectMockPortCheckAgent(t, ts, tokNew, []string{wire.CapPortCheck}, func(req wire.ProbeRun) wire.ProbeRunResp {
		newProbeCalls.Add(1)
		var conflicts []wire.PortConflict
		if req.PortCheck != nil {
			excluded := map[int]bool{}
			for _, ep := range req.PortCheck.ExcludePorts {
				excluded[ep] = true
			}
			for _, p := range req.PortCheck.Ports {
				if excluded[p] {
					continue
				}
				switch p {
				case 18443:
					conflicts = append(conflicts, wire.PortConflict{
						Port: 18443, Proto: "tcp", Reason: "in_use", Process: "nginx", Kind: "other",
					})
				case 18444:
					// 模拟同节点 A/B 交换端口：Agent/snell-server 自身占用（kind=zproxy）不应拦截
					conflicts = append(conflicts, wire.PortConflict{
						Port: 18444, Proto: "tcp", Reason: "in_use", Process: "zproxy-agent", Kind: "zproxy",
					})
				}
			}
		}
		return wire.ProbeRunResp{
			Kind:      wire.ProbeKindPortCheck,
			PortCheck: &wire.PortCheckResp{Conflicts: conflicts, Checked: 1},
		}
	}, nil)
	defer closeNew()

	closeOld := connectMockPortCheckAgent(t, ts, tokOld, []string{}, nil, func() wire.PortGuardScanResp {
		return wire.PortGuardScanResp{
			Available: false,
			Reason:    "nft_unavailable",
			Listeners: []wire.PortGuardListener{
				{Proto: "tcp", Port: 18555, Process: "caddy", Kind: "other"},
				{Proto: "tcp", Port: 18556, Process: "snell-server", Kind: "zproxy"},
			},
		}
	})
	defer closeOld()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.hub.Online(nodeNewID) && srv.hub.Online(nodeOldID) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !srv.hub.Online(nodeNewID) || !srv.hub.Online(nodeOldID) {
		t.Fatalf("expected mock agents online")
	}

	// 1. 新 Agent：占用端口 18443 创建入站应返回 409 port_in_use 且含 nginx，不落库
	w := portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeNewID), cookie, map[string]any{
		"name":     "Demo HK | Blocked",
		"protocol": wire.ProtoSocks5,
		"port":     18443,
		"enabled":  true,
		"settings": map[string]any{"udp": false},
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 for occupied port 18443, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "port_in_use") || !strings.Contains(w.Body.String(), "nginx") {
		t.Fatalf("expected port_in_use with nginx, got %s", w.Body.String())
	}

	// 2. 新 Agent：kind=zproxy（18444）不误报，允许保存
	w = portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeNewID), cookie, map[string]any{
		"name":     "Demo HK | SwapOK",
		"protocol": wire.ProtoSocks5,
		"port":     18444,
		"enabled":  true,
		"settings": map[string]any{"udp": false},
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 for zproxy-owned port 18444 (A/B swap), got %d: %s", w.Code, w.Body.String())
	}
	var createdInb struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &createdInb)

	// 3. 编辑入站但未改端口：不应触发 RPC
	beforeCalls := newProbeCalls.Load()
	w = portCheckReq(t, srv, http.MethodPut, fmt.Sprintf("/api/inbounds/%d", createdInb.ID), cookie, map[string]any{
		"name": "Demo HK | SwapOK Renamed",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on rename, got %d: %s", w.Code, w.Body.String())
	}
	if newProbeCalls.Load() != beforeCalls {
		t.Fatalf("expected no port_check RPC when port did not change")
	}

	// 4. 停用状态创建到 18443（被占）：不拦截；随后重新启用应被 409 port_in_use 拦截
	w = portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeNewID), cookie, map[string]any{
		"name":     "Demo HK | Disabled",
		"protocol": wire.ProtoSocks5,
		"port":     18443,
		"enabled":  false,
		"settings": map[string]any{"udp": false},
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 when creating disabled inbound on 18443, got %d: %s", w.Code, w.Body.String())
	}
	var disInb struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &disInb)

	w = portCheckReq(t, srv, http.MethodPut, fmt.Sprintf("/api/inbounds/%d", disInb.ID), cookie, map[string]any{
		"enabled": true,
	})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "port_in_use") {
		t.Fatalf("expected 409 port_in_use when re-enabling inbound on 18443, got %d: %s", w.Code, w.Body.String())
	}

	// 5. 旧 Agent：回退 port_guard.scan（即使 nft 不可用），18555 被 caddy 占用应 409
	w = portCheckReq(t, srv, http.MethodGet, fmt.Sprintf("/api/nodes/%d/check-port?network=tcp&port=18555", nodeOldID), cookie, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("check-port old agent failed: %d %s", w.Code, w.Body.String())
	}
	var chkOld map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &chkOld)
	if chkOld["available"] != false || chkOld["checked"] != "scan" {
		t.Fatalf("expected old agent scan conflict, got %+v", chkOld)
	}

	w = portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeOldID), cookie, map[string]any{
		"name":     "Demo JP | Blocked",
		"protocol": wire.ProtoSocks5,
		"port":     18555,
		"enabled":  true,
		"settings": map[string]any{"udp": false},
	})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "caddy") {
		t.Fatalf("expected 409 with caddy on old agent, got %d: %s", w.Code, w.Body.String())
	}

	// 6. 离线节点：允许保存并附 warning；random-port 返回 checked="none" + warning
	w = portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeOffID), cookie, map[string]any{
		"name":     "Demo SG | OfflineOK",
		"protocol": wire.ProtoSocks5,
		"port":     18600,
		"enabled":  true,
		"settings": map[string]any{"udp": false},
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 on offline node, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "离线") {
		t.Fatalf("expected offline warning on offline node create, got %s", w.Body.String())
	}
	var offInb struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &offInb)

	w = portCheckReq(t, srv, http.MethodGet, fmt.Sprintf("/api/nodes/%d/random-port?network=tcp", nodeOffID), cookie, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"checked":"none"`) {
		t.Fatalf("expected random-port on offline node to return checked=none, got %d: %s", w.Code, w.Body.String())
	}

	// 7. 多节点添加中转：两台节点均冲突时列出两台节点且整批不创建
	w = portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/inbounds/%d/relays", offInb.ID), cookie, map[string]any{
		"items": []map[string]any{
			{"node_id": nodeNewID, "port": 18443, "network": "tcp"},
			{"node_id": nodeOldID, "port": 18555, "network": "tcp"},
		},
	})
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 on multi-node relay conflict, got %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "Demo HK New") || !strings.Contains(body, "Demo JP Old") {
		t.Fatalf("expected both conflicting nodes in message, got %s", body)
	}
	w = portCheckReq(t, srv, http.MethodGet, "/api/forwards", cookie, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list forwards failed: %d %s", w.Code, w.Body.String())
	}
	var fwdResp struct {
		Forwards []map[string]any `json:"forwards"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &fwdResp)
	if len(fwdResp.Forwards) != 0 {
		t.Fatalf("expected 0 forwards created on batch conflict, got %d", len(fwdResp.Forwards))
	}
}
