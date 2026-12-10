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

	"zproxy/internal/wire"
)

func TestDIAG1NodeDiagCapabilityOfflineRPCAndCache(t *testing.T) {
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

	// 1. Create node
	rr := doJSON(http.MethodPost, "/api/nodes", map[string]any{"name": "DiagNode", "address": "127.0.0.1"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", rr.Code, rr.Body.String())
	}
	var created struct {
		Node  struct{ ID int64 `json:"id"` } `json:"node"`
		Token string                         `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	nodeID := created.Node.ID

	// 2. Without diag.v1 capability -> 409 agent_upgrade_required
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/diag", nodeID), nil)
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), `"agent_upgrade_required"`) {
		t.Fatalf("expected 409 agent_upgrade_required, got %d %s", rr.Code, rr.Body.String())
	}

	// 3. Grant diag.v1 capability while offline -> 409 node_offline
	if err := st.UpdateNodeCapabilities(ctx, nodeID, []string{wire.CapDiag}); err != nil {
		t.Fatalf("UpdateNodeCapabilities: %v", err)
	}
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/diag", nodeID), nil)
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), `"node_offline"`) {
		t.Fatalf("expected 409 node_offline, got %d %s", rr.Code, rr.Body.String())
	}

	// 4. GET cached diag before first run -> cached=false, result=null
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d/diag", nodeID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"cached":false`) {
		t.Fatalf("expected cached=false, got %d %s", rr.Code, rr.Body.String())
	}

	// 5. Connect mock Agent declaring CapDiag over real WS
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	wsCtx, wsCancel := context.WithCancel(ctx)
	defer wsCancel()
	conn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + created.Token}},
	})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion: "0.0.11", ProtocolVersion: wire.ProtocolVersion, Capabilities: []string{wire.CapRouting, wire.CapDiag},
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
			if env.Type == wire.TypeDiagRun {
				resp := wire.DiagRunResp{
					Items: []wire.DiagItem{
						{ID: "env.agent_version", Category: "env", Name: "Agent 版本", Status: wire.DiagStatusOK, Detail: "Agent 0.0.11", DurationMs: 1},
						{ID: "env.uid", Category: "env", Name: "运行用户权限", Status: wire.DiagStatusWarn, Detail: "euid=1000", Hint: "建议使用 root", DurationMs: 1},
						{ID: "cert.expiry", Category: "cert", Name: "入站证书到期时间", Status: wire.DiagStatusSkip, Detail: "无证书入站", DurationMs: 1},
					},
				}
				b, _ := wire.Encode(wire.TypeDiagRunResp, env.ID, resp)
				_ = conn.Write(wsCtx, websocket.MessageText, b)
			}
		}
	}()

	select {
	case <-agentReady:
	case <-time.After(3 * time.Second):
		t.Fatalf("mock agent handshake timeout")
	}
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Time: time.Now().Unix()})
	if err := conn.Write(wsCtx, websocket.MessageText, hbBytes); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !h.Online(nodeID) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !h.Online(nodeID) {
		t.Fatalf("mock agent did not register online in hub")
	}

	// 6. POST /api/nodes/{id}/diag -> 200 with summary & items
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/diag", nodeID), map[string]any{})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST diag: %d %s", rr.Code, rr.Body.String())
	}
	var diagResp struct {
		NodeID    int64 `json:"node_id"`
		CheckedAt int64 `json:"checked_at"`
		Summary   struct {
			OK   int `json:"ok"`
			Warn int `json:"warn"`
			Fail int `json:"fail"`
			Skip int `json:"skip"`
		} `json:"summary"`
		Items []wire.DiagItem `json:"items"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &diagResp); err != nil {
		t.Fatalf("unmarshal diag resp: %v", err)
	}
	if diagResp.NodeID != nodeID || diagResp.CheckedAt <= 0 ||
		diagResp.Summary.OK != 1 || diagResp.Summary.Warn != 1 || diagResp.Summary.Fail != 0 || diagResp.Summary.Skip != 1 ||
		len(diagResp.Items) != 3 {
		t.Fatalf("unexpected diag response: %+v", diagResp)
	}

	// 7. GET /api/nodes/{id}/diag -> returns cached result
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d/diag", nodeID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"cached":true`) || !strings.Contains(rr.Body.String(), `"env.agent_version"`) {
		t.Fatalf("expected cached diag result, got %d %s", rr.Code, rr.Body.String())
	}

	// 8. Audit log recorded node.diag
	auditRR := doJSON(http.MethodGet, "/api/audit-logs?limit=10", nil)
	if auditRR.Code != http.StatusOK || !strings.Contains(auditRR.Body.String(), `"node.diag"`) {
		t.Fatalf("expected node.diag audit log, got %d %s", auditRR.Code, auditRR.Body.String())
	}
}
