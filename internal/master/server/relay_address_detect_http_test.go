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
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestDetectRelayAddressHandlerEndToEnd(t *testing.T) {
	ctx := context.Background()
	srv, st, h := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	postDetect := func(nodeID int64, body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/api/nodes/%d/relay-address/detect", ts.URL, nodeID), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST detect: %v", err)
		}
		return resp
	}

	landingTok := "tok-landing-detect"
	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "landing-test", Address: "203.0.113.10", TokenHash: auth.HashToken(landingTok)})
	if err != nil {
		t.Fatalf("create landing: %v", err)
	}
	localJSON, _ := json.Marshal([]wire.LocalAddr{{IP: "10.20.0.10", Iface: "eth1", Family: "ipv4", Scope: "private"}})
	_ = st.UpdateNodeLocalAddrs(ctx, landing.ID, string(localJSON))

	// 1. 落地节点离线 -> 409
	rOffline := postDetect(landing.ID, `{}`)
	rOffline.Body.Close()
	if rOffline.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for offline landing, got %d", rOffline.StatusCode)
	}

	connectMock := func(nodeID int64, tok string, caps []string, onProbe func(conn *websocket.Conn, env wire.Envelope)) (context.CancelFunc, *websocket.Conn) {
		wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
		wctx, wcancel := context.WithCancel(context.Background())
		c, _, err := websocket.Dial(wctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": []string{"Bearer " + tok}},
		})
		if err != nil {
			t.Fatalf("ws dial: %v", err)
		}
		hb, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
			AgentVersion:    "1.0.4",
			ProtocolVersion: wire.ProtocolVersion,
			Capabilities:    caps,
		})
		_ = c.Write(wctx, websocket.MessageText, hb)
		hb2, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Time: time.Now().Unix()})
		_ = c.Write(wctx, websocket.MessageText, hb2)
		deadline := time.Now().Add(3 * time.Second)
		for !h.Online(nodeID) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !h.Online(nodeID) {
			t.Fatalf("node %d did not come online", nodeID)
		}
		go func() {
			for {
				_, data, err := c.Read(wctx)
				if err != nil {
					return
				}
				env, err := wire.Decode(data)
				if err != nil {
					continue
				}
				if env.Type == wire.TypeProbeRun && onProbe != nil {
					onProbe(c, env)
				}
			}
		}()
		return wcancel, c
	}

	// 2. 落地节点旧版 Agent（无 CapRelayPathProbe）-> 409
	cancelOldLanding, cOldLanding := connectMock(landing.ID, landingTok, nil, nil)
	rOld := postDetect(landing.ID, `{}`)
	rOld.Body.Close()
	if rOld.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for old agent landing, got %d", rOld.StatusCode)
	}
	cancelOldLanding()
	_ = cOldLanding.CloseNow()
	deadline := time.Now().Add(3 * time.Second)
	for h.Online(landing.ID) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// 3. 落地节点（新版）+ 转发节点 1（新版，模拟阻塞以便测并发 409）+ 转发节点 2（旧版，不应收到 probe.run）
	relay1Tok := "tok-relay1-detect"
	relay1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "relay-new", Address: "198.51.100.1", TokenHash: auth.HashToken(relay1Tok)})
	if err != nil {
		t.Fatalf("create relay1: %v", err)
	}
	relay2Tok := "tok-relay2-detect"
	relay2, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "relay-old", Address: "198.51.100.2", TokenHash: auth.HashToken(relay2Tok)})
	if err != nil {
		t.Fatalf("create relay2: %v", err)
	}

	var observedNonceMu sync.Mutex
	observedNonce := ""
	dialEntered := make(chan struct{}, 1)
	releaseDial := make(chan struct{})
	var oldAgentGotProbeMu sync.Mutex
	oldAgentGotProbe := false

	cancelL, cL := connectMock(landing.ID, landingTok, []string{wire.CapRelayPathProbe}, func(conn *websocket.Conn, env wire.Envelope) {
		req, _ := wire.DecodeData[wire.ProbeRun](env)
		if req.Kind == wire.ProbeKindRelayListen && req.RelayListen != nil {
			observedNonceMu.Lock()
			observedNonce = req.RelayListen.Nonce
			observedNonceMu.Unlock()
			resp, _ := wire.Encode(wire.TypeProbeRunResp, env.ID, wire.ProbeRunResp{
				Kind:        wire.ProbeKindRelayListen,
				RelayListen: &wire.RelayListenResp{Port: 45123},
			})
			_ = conn.Write(context.Background(), websocket.MessageText, resp)
		}
	})
	defer cancelL()
	defer cL.CloseNow()

	cancelR1, cR1 := connectMock(relay1.ID, relay1Tok, []string{wire.CapRelayPathProbe}, func(conn *websocket.Conn, env wire.Envelope) {
		select {
		case dialEntered <- struct{}{}:
		default:
		}
		<-releaseDial
		resp, _ := wire.Encode(wire.TypeProbeRunResp, env.ID, wire.ProbeRunResp{
			Kind: wire.ProbeKindRelayDial,
			RelayDial: &wire.RelayDialResp{
				Results: []wire.RelayDialResult{
					{Address: "203.0.113.10", Status: wire.RelayProbeStatusVerified, LatencyMs: 35},
					{Address: "10.20.0.10", Status: wire.RelayProbeStatusVerified, LatencyMs: 4},
				},
			},
		})
		_ = conn.Write(context.Background(), websocket.MessageText, resp)
	})
	defer cancelR1()
	defer cR1.CloseNow()

	cancelR2, cR2 := connectMock(relay2.ID, relay2Tok, nil, func(conn *websocket.Conn, env wire.Envelope) {
		oldAgentGotProbeMu.Lock()
		oldAgentGotProbe = true
		oldAgentGotProbeMu.Unlock()
	})
	defer cancelR2()
	defer cR2.CloseNow()

	// 发起第一个检测请求（后台阻塞在 relay1）
	resp1Ch := make(chan *http.Response, 1)
	go func() {
		resp1Ch <- postDetect(landing.ID, `{}`)
	}()
	select {
	case <-dialEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("relay1 did not receive relay_dial")
	}

	// 同一节点并发第二个请求 -> 409 detect_in_progress
	rConcurrent := postDetect(landing.ID, `{}`)
	rConcurrent.Body.Close()
	if rConcurrent.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for concurrent detect, got %d", rConcurrent.StatusCode)
	}

	close(releaseDial)
	resp1 := <-resp1Ch
	defer resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp1.StatusCode)
	}
	var body struct {
		Sources []struct {
			NodeID int64  `json:"node_id"`
			Status string `json:"status"`
			Error  string `json:"error"`
		} `json:"sources"`
		Recommended *struct {
			Address    string `json:"address"`
			LeaveEmpty bool   `json:"leave_empty"`
		} `json:"recommended"`
	}
	if err := json.NewDecoder(resp1.Body).Decode(&body); err != nil {
		t.Fatalf("decode detect resp: %v", err)
	}
	oldAgentGotProbeMu.Lock()
	gotOld := oldAgentGotProbe
	oldAgentGotProbeMu.Unlock()
	if gotOld {
		t.Fatal("old agent without CapRelayPathProbe must NOT receive probe.run")
	}
	if body.Recommended == nil || body.Recommended.LeaveEmpty || body.Recommended.Address != "10.20.0.10" {
		t.Fatalf("expected recommendation 10.20.0.10, got %+v", body.Recommended)
	}
	foundUnsupported := false
	for _, src := range body.Sources {
		if src.NodeID == relay2.ID && src.Status == "unsupported" && strings.Contains(src.Error, "1.0.4") {
			foundUnsupported = true
		}
	}
	if !foundUnsupported {
		t.Fatalf("expected relay2 marked unsupported with 1.0.4 hint, got %+v", body.Sources)
	}

	// 校验审计日志已写入，且不含 nonce
	observedNonceMu.Lock()
	nonceVal := observedNonce
	observedNonceMu.Unlock()
	if len(nonceVal) < 32 {
		t.Fatalf("expected non-empty nonce, got %q", nonceVal)
	}
	logs, err := st.ListAuditLogs(ctx, 20, 0)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	foundAudit := false
	for _, al := range logs {
		if al.Action == "node.relay_address_detect" {
			foundAudit = true
		}
		if strings.Contains(al.DetailJSON, nonceVal) {
			t.Fatal("audit log detail must NOT contain nonce")
		}
	}
	if !foundAudit {
		t.Fatalf("expected audit log node.relay_address_detect in %+v", logs)
	}
}
