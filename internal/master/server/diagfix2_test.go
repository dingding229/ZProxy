package server_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestDiagfix2C2_DiagnosticsRedactsPanelHostsInRedactedModeOnly(t *testing.T) {
	ctx := context.Background()
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	if err := st.SetSetting(ctx, "panel_url", "https://panel.demo.example.com"); err != nil {
		t.Fatalf("SetSetting panel_url: %v", err)
	}
	if err := st.SetSetting(ctx, "sub_url", "https://sub.demo.example.com"); err != nil {
		t.Fatalf("SetSetting sub_url: %v", err)
	}
	now := store.Now()
	if _, err := st.UpsertErrorLogs(ctx, []store.ErrorLogUpsert{{
		Source:      store.ErrorSourceAgent,
		Level:       "warn",
		Component:   "client",
		NodeID:      1,
		Message:     "websocket reconnect to wss://panel.demo.example.com/agent/ws failed",
		Detail:      `{"err":"dial tcp -\\u003e203.0.113.9:443 to https://sub.demo.example.com/s/tok"}`,
		Fingerprint: "fp-diagfix2-c2",
		Count:       1,
		FirstAt:     now,
		LastAt:      now,
	}}); err != nil {
		t.Fatalf("UpsertErrorLogs: %v", err)
	}

	fetchZip := func(mode string) map[string]string {
		req := httptest.NewRequest(http.MethodGet, "/api/system/diagnostics.zip?mode="+mode, nil)
		req.Host = "public.demo.example.com"
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("diagnostics mode=%s status=%d body=%s", mode, rr.Code, rr.Body.String())
		}
		zr, err := zip.NewReader(bytes.NewReader(rr.Body.Bytes()), int64(rr.Body.Len()))
		if err != nil {
			t.Fatalf("zip.NewReader: %v", err)
		}
		out := make(map[string]string, len(zr.File))
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open %s: %v", f.Name, err)
			}
			raw, _ := io.ReadAll(rc)
			_ = rc.Close()
			out[f.Name] = string(raw)
		}
		return out
	}

	redacted := fetchZip("redacted")
	errJSON := redacted["error_logs.json"]
	for _, secretHost := range []string{"panel.demo.example.com", "sub.demo.example.com", "public.demo.example.com", "203.0.113.9"} {
		if strings.Contains(errJSON, secretHost) || strings.Contains(redacted["settings.json"], secretHost) {
			t.Fatalf("mode=redacted leaked %q:\nerror_logs=%s\nsettings=%s", secretHost, errJSON, redacted["settings.json"])
		}
	}
	if !strings.Contains(errJSON, "wss://<panel-host>/agent/ws") {
		t.Fatalf("expected wss://<panel-host>/agent/ws in redacted error_logs.json, got:\n%s", errJSON)
	}

	full := fetchZip("full")
	if !strings.Contains(full["error_logs.json"], "wss://panel.demo.example.com/agent/ws") {
		t.Fatalf("mode=full should preserve panel host, got:\n%s", full["error_logs.json"])
	}
}

func TestDiagfix2A3_SnellNFTMissingFlagOnNodesAPI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srv, st, h := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	tok1, tok2 := "diagfix2-snell-1", "diagfix2-snell-2"
	n1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo HK", Address: "203.0.113.10", TokenHash: auth.HashToken(tok1)})
	if err != nil {
		t.Fatalf("CreateNode 1: %v", err)
	}
	n2, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo JP", Address: "203.0.113.11", TokenHash: auth.HashToken(tok2)})
	if err != nil {
		t.Fatalf("CreateNode 2: %v", err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: n1.ID, Tag: "demo-snell-1", Name: "Demo Snell", Protocol: wire.ProtoSnell,
		Listen: "0.0.0.0", Port: 31001, SettingsJSON: `{"version":5,"obfs":"off"}`, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath

	connectAndReport := func(tok string, cfgRes wire.ConfigResult) *websocket.Conn {
		c, _, derr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": []string{"Bearer " + tok}},
		})
		if derr != nil {
			t.Fatalf("dial %s: %v", tok, derr)
		}
		hb, _ := wire.Encode(wire.TypeHello, "", wire.Hello{AgentVersion: "1.0.2", ProtocolVersion: wire.ProtocolVersion})
		_ = c.Write(ctx, websocket.MessageText, hb)
		_, _, _ = c.Read(ctx) // Welcome
		beat, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Revision: 1})
		_ = c.Write(ctx, websocket.MessageText, beat)
		cr, _ := wire.Encode(wire.TypeConfigResult, "", cfgRes)
		_ = c.Write(ctx, websocket.MessageText, cr)
		return c
	}

	oldWarn := wire.ConfigResult{
		Revision: 1,
		OK:       true,
		Errors: []wire.InboundError{
			{Tag: "demo-snell-1", Error: `warning: snell traffic accounting unavailable: nft: nft binary not found: exec: "nft": executable file not found in $PATH`},
		},
	}
	c1 := connectAndReport(tok1, oldWarn)
	defer c1.Close(websocket.StatusNormalClosure, "done")
	c2 := connectAndReport(tok2, oldWarn)
	defer c2.Close(websocket.StatusNormalClosure, "done")

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st1, ok1 := h.Status(n1.ID)
		st2, ok2 := h.Status(n2.ID)
		if ok1 && ok2 && st1.Online && st2.Online && st1.ConfigResult != nil && st2.ConfigResult != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	checkFlags := func(want1, want2 bool) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/nodes", nil)
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/nodes status=%d body=%s", rr.Code, rr.Body.String())
		}
		var listResp struct {
			Nodes []struct {
				ID              int64 `json:"id"`
				SnellNFTMissing bool  `json:"snell_nft_missing"`
			} `json:"nodes"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		for _, n := range listResp.Nodes {
			if n.ID == n1.ID && n.SnellNFTMissing != want1 {
				t.Fatalf("node1 snell_nft_missing=%v, want %v", n.SnellNFTMissing, want1)
			}
			if n.ID == n2.ID && n.SnellNFTMissing != want2 {
				t.Fatalf("node2 snell_nft_missing=%v, want %v", n.SnellNFTMissing, want2)
			}
		}
	}

	checkFlags(true, false)

	// 恢复后上报无告警 ConfigResult -> snell_nft_missing 自动清除
	crOK, _ := wire.Encode(wire.TypeConfigResult, "", wire.ConfigResult{Revision: 1, OK: true})
	_ = c1.Write(ctx, websocket.MessageText, crOK)
	deadline2 := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline2) {
		if st1, ok := h.Status(n1.ID); ok && st1.ConfigResult != nil && len(st1.ConfigResult.Errors) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	checkFlags(false, false)
}

func TestDiagfix2B2_FanoutRPCClientCancelDoesNotWarnButTimeoutDoes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var logBuf syncBuf
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	st, err := store.Open(ctx, t.TempDir()+"/rpc_cancel.db")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pwHash, err := auth.HashPassword("adminpass")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := st.CreateAdmin(ctx, "admin", pwHash); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	cfg := &config.Config{Listen: "127.0.0.1:0", DataDir: t.TempDir(), SessionTTL: time.Hour}
	authSvc := auth.NewService(st, cfg, logger)
	h := hub.New(st, logger)
	t.Cleanup(func() { h.Close() })
	srv := server.New(cfg, st, authSvc, h, logger, server.WithConnListTimeout(150*time.Millisecond, 500*time.Millisecond))
	cookie := loginForTest(t, srv, "admin", "adminpass")

	tok := "diagfix2-slow-node"
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo Slow", Address: "198.51.100.31", TokenHash: auth.HashToken(tok)})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{Name: "demo-user", Enabled: true})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath

	c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + tok}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer c.Close(websocket.StatusNormalClosure, "done")
	hb, _ := wire.Encode(wire.TypeHello, "", wire.Hello{AgentVersion: "1.0.4", ProtocolVersion: wire.ProtocolVersion})
	_ = c.Write(ctx, websocket.MessageText, hb)
	_, _, _ = c.Read(ctx)
	beat, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Revision: 1})
	_ = c.Write(ctx, websocket.MessageText, beat)
	go func() {
		for {
			if _, _, rerr := c.Read(ctx); rerr != nil {
				return
			}
		}
	}()

	deadline := time.Now().Add(3 * time.Second)
	for !h.Online(node.ID) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !h.Online(node.ID) {
		t.Fatalf("node did not come online")
	}

	// 1. 客户端主动取消 /api/conns 与 /api/users/{id}/access -> 不得记录 WARN
	for _, path := range []string{"/api/conns", "/api/users/" + string(rune('0'+user.ID)) + "/access"} {
		reqCtx, reqCancel := context.WithCancel(ctx)
		req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(reqCtx)
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		go func() {
			time.Sleep(30 * time.Millisecond)
			reqCancel()
		}()
		srv.Handler().ServeHTTP(rr, req)
	}
	if strings.Contains(logBuf.String(), "conn.list rpc failed") || strings.Contains(logBuf.String(), "accesslog.query rpc failed") {
		t.Fatalf("client-canceled RPC must NOT log WARN, got:\n%s", logBuf.String())
	}

	// 2. 真正的超时（客户端未取消，等待 150ms 超时）-> 仍必须记录 WARN
	req := httptest.NewRequest(http.MethodGet, "/api/conns", nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/conns expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(logBuf.String(), "conn.list rpc failed") {
		t.Fatalf("real timeout must still log WARN, got:\n%s", logBuf.String())
	}
}

func TestDiagfix2_HasSnellNFTMissingWarningStrictMatching(t *testing.T) {
	cases := []struct {
		name string
		err  string
		want bool
	}{
		{
			name: "missing_nft_binary_new_agent",
			err:  `warning: snell traffic accounting unavailable: nft: nft binary not found: exec: "nft": executable file not found in $PATH`,
			want: true,
		},
		{
			name: "missing_nft_binary_audit_path",
			err:  `warning: snell audit nft sync failed: exec: "nft": executable file not found in $PATH`,
			want: true,
		},
		{
			name: "kernel_missing_table_no_such_file_must_not_match",
			err:  `warning: snell traffic accounting unavailable: nft: exit status 1 (Error: Could not process rule: No such file or directory)`,
			want: false,
		},
		{
			name: "kernel_missing_module_no_such_file_must_not_match",
			err:  `warning: snell audit nft sync failed: nft sync zproxy_audit: exit status 1 (No such file or directory)`,
			want: false,
		},
		{
			name: "generic_nft_unavailable_must_not_match",
			err:  `warning: snell audit nft sync failed: nft unavailable`,
			want: false,
		},
		{
			name: "permission_denied_must_not_match",
			err:  `warning: snell traffic accounting unavailable: nft: permission denied (requires CAP_NET_ADMIN)`,
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cr := &wire.ConfigResult{
				Revision: 1,
				OK:       true,
				Errors:   []wire.InboundError{{Tag: "demo-snell", Error: tc.err}},
			}
			if got := server.HasSnellNFTMissingWarning(cr); got != tc.want {
				t.Fatalf("HasSnellNFTMissingWarning(%q) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
