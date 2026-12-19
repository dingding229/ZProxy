package server_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	agentclient "zproxy/internal/agent/client"
	agentcfg "zproxy/internal/agent/config"
	"zproxy/internal/agent/logreport"
	"zproxy/internal/buildinfo"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestDiagfixA2_ConnListTimeoutReturnsPartialNodes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	srv, st, h := newTestServerWithOpts(t, nil, server.WithConnListTimeout(200*time.Millisecond, 1*time.Second))
	cookie := loginForTest(t, srv, "admin", "adminpass")

	tokFast := "diagfix-fast-node"
	tokSlow := "diagfix-slow-node"
	nFast, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "fast-node", Address: "198.51.100.21", TokenHash: auth.HashToken(tokFast)})
	if err != nil {
		t.Fatalf("CreateNode fast: %v", err)
	}
	nSlow, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "slow-node", Address: "198.51.100.22", TokenHash: auth.HashToken(tokSlow)})
	if err != nil {
		t.Fatalf("CreateNode slow: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath

	dialMock := func(rawTok string, delay time.Duration, connID string) *websocket.Conn {
		c, _, derr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": []string{"Bearer " + rawTok}},
		})
		if derr != nil {
			t.Fatalf("dial %s: %v", rawTok, derr)
		}
		hb, _ := wire.Encode(wire.TypeHello, "", wire.Hello{AgentVersion: "1.0.2", ProtocolVersion: wire.ProtocolVersion})
		_ = c.Write(ctx, websocket.MessageText, hb)
		_, _, _ = c.Read(ctx) // Welcome
		beat, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Revision: 1})
		_ = c.Write(ctx, websocket.MessageText, beat)
		go func() {
			for {
				_, raw, rerr := c.Read(ctx)
				if rerr != nil {
					return
				}
				env, derr := wire.Decode(raw)
				if derr != nil || env.Type != wire.TypeConnList {
					continue
				}
				if delay > 0 {
					time.Sleep(delay)
				}
				respBytes, _ := wire.Encode(wire.TypeConnListResp, env.ID, wire.ConnListResp{
					Conns: []wire.ConnInfo{{ID: connID, UserID: 1, InboundTag: "vless-1", Network: "tcp"}},
				})
				_ = c.Write(ctx, websocket.MessageText, respBytes)
			}
		}()
		return c
	}

	cFast := dialMock(tokFast, 0, "conn-fast-1")
	defer cFast.Close(websocket.StatusNormalClosure, "done")
	cSlow := dialMock(tokSlow, 500*time.Millisecond, "conn-slow-1")
	defer cSlow.Close(websocket.StatusNormalClosure, "done")

	deadline := time.Now().Add(3 * time.Second)
	for (!h.Online(nFast.ID) || !h.Online(nSlow.ID)) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !h.Online(nFast.ID) || !h.Online(nSlow.ID) {
		t.Fatalf("nodes did not become online: fast=%v slow=%v", h.Online(nFast.ID), h.Online(nSlow.ID))
	}

	req := httptest.NewRequest(http.MethodGet, "/api/conns", nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/conns: %d %s", rr.Code, rr.Body.String())
	}
	var got struct {
		Conns []struct {
			ID     string `json:"id"`
			NodeID int64  `json:"node_id"`
		} `json:"conns"`
		PartialNodes []int64 `json:"partial_nodes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode conns: %v", err)
	}
	if len(got.Conns) != 1 || got.Conns[0].ID != "conn-fast-1" {
		t.Fatalf("expected fast node conn only, got %+v", got.Conns)
	}
	if len(got.PartialNodes) != 1 || got.PartialNodes[0] != nSlow.ID {
		t.Fatalf("expected partial_nodes=[%d], got %v", nSlow.ID, got.PartialNodes)
	}
}

func TestDiagfixD_ErrorLogAutoResolveAndOldVersionTag(t *testing.T) {
	ctx := context.Background()
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	now := store.Now()
	staleAt := now - 8*86400
	freshAt := now - 1*86400

	_, err := st.UpsertErrorLogs(ctx, []store.ErrorLogUpsert{
		{
			Source:        store.ErrorSourceMaster,
			Level:         "error",
			Component:     "backup",
			Message:       "auto backup failed: admins table has no admin accounts",
			Fingerprint:   "fp-old-ver-stale",
			Count:         1,
			FirstAt:       staleAt,
			LastAt:        staleAt,
			MasterVersion: "1.0.0-old-test",
		},
		{
			Source:        store.ErrorSourceMaster,
			Level:         "warn",
			Component:     "hub",
			Message:       "fresh master warning",
			Fingerprint:   "fp-cur-ver-fresh",
			Count:         1,
			FirstAt:       freshAt,
			LastAt:        freshAt,
			MasterVersion: buildinfo.Version,
		},
	})
	if err != nil {
		t.Fatalf("UpsertErrorLogs: %v", err)
	}

	// 1. 列表接口应给旧版本主控问题打上 occurred_in_old_version 标记
	req := httptest.NewRequest(http.MethodGet, "/api/system/error-logs", nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/system/error-logs: %d %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Items []store.ErrorLog `json:"items"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode error-logs: %v", err)
	}
	byFP := map[string]store.ErrorLog{}
	for _, it := range listResp.Items {
		byFP[it.Fingerprint] = it
	}
	if byFP["fp-old-ver-stale"].OccurredInOldVersion != "1.0.0-old-test" {
		t.Fatalf("old master error occurred_in_old_version = %q, want 1.0.0-old-test", byFP["fp-old-ver-stale"].OccurredInOldVersion)
	}
	if byFP["fp-cur-ver-fresh"].OccurredInOldVersion != "" {
		t.Fatalf("current version error should not have occurred_in_old_version, got %q", byFP["fp-cur-ver-fresh"].OccurredInOldVersion)
	}

	// 2. 自动解决 7 天未再出现的问题
	if days := st.LoadErrorLogAutoResolveDays(ctx); days != store.DefaultErrorLogAutoResolveDays {
		t.Fatalf("default auto resolve days = %d, want %d", days, store.DefaultErrorLogAutoResolveDays)
	}
	resolvedCnt, err := st.OpsRepository().AutoResolveStaleErrorLogs(ctx, now-7*86400)
	if err != nil {
		t.Fatalf("AutoResolveStaleErrorLogs: %v", err)
	}
	if resolvedCnt != 1 {
		t.Fatalf("AutoResolveStaleErrorLogs resolved = %d, want 1", resolvedCnt)
	}
	itemsAfter, _, err := st.ListErrorLogs(ctx, store.ErrorLogFilter{Resolved: "unresolved"})
	if err != nil {
		t.Fatalf("ListErrorLogs unresolved: %v", err)
	}
	if len(itemsAfter) != 1 || itemsAfter[0].Fingerprint != "fp-cur-ver-fresh" {
		t.Fatalf("expected only fresh error to remain unresolved, got %+v", itemsAfter)
	}

	// 3. 设置接口支持读取/更新/关闭（0）error_logs_auto_resolve_days
	putSettings := func(body string) int {
		r := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if code := putSettings(`{"error_logs_auto_resolve_days": -1}`); code != http.StatusBadRequest {
		t.Fatalf("negative auto resolve days status = %d, want 400", code)
	}
	if code := putSettings(`{"error_logs_auto_resolve_days": 0}`); code != http.StatusOK {
		t.Fatalf("disable (0) auto resolve days status = %d, want 200", code)
	}
	if days := st.LoadErrorLogAutoResolveDays(ctx); days != 0 {
		t.Fatalf("after disable auto resolve days = %d, want 0", days)
	}
	if code := putSettings(`{"error_logs_auto_resolve_days": 14}`); code != http.StatusOK {
		t.Fatalf("set 14 auto resolve days status = %d, want 200", code)
	}
	if days := st.LoadErrorLogAutoResolveDays(ctx); days != 14 {
		t.Fatalf("after set 14 auto resolve days = %d, want 14", days)
	}
}

func TestDiagfixE_DiagnosticsZipRedactionModes(t *testing.T) {
	ctx := context.Background()
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	if _, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "gz-node", Address: "203.0.113.42", TokenHash: auth.HashToken("tok")}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if err := st.SetSetting(ctx, "admin_path", "/secret-panel-99"); err != nil {
		t.Fatalf("SetSetting admin_path: %v", err)
	}
	srv.OnDatabaseRestored(ctx)

	logDir := filepath.Join(t.TempDir(), "logs")
	_ = os.MkdirAll(logDir, 0o755)
	// 直接测 invalid mode -> 400
	badReq := httptest.NewRequest(http.MethodGet, "/secret-panel-99/api/system/diagnostics.zip?mode=bogus", nil)
	badReq.AddCookie(cookie)
	badRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRR, badReq)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("invalid mode status = %d, want 400", badRR.Code)
	}

	readZipFiles := func(modeQuery string) map[string]string {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/secret-panel-99/api/system/diagnostics.zip%s", modeQuery), nil)
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("diagnostics.zip(%s): status=%d body=%s", modeQuery, rr.Code, rr.Body.String())
		}
		zr, err := zip.NewReader(bytes.NewReader(rr.Body.Bytes()), int64(rr.Body.Len()))
		if err != nil {
			t.Fatalf("open zip(%s): %v", modeQuery, err)
		}
		files := make(map[string]string, len(zr.File))
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open %s: %v", f.Name, err)
			}
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			files[f.Name] = string(b)
		}
		return files
	}

	// 1. 默认（redacted）模式：IP 被脱敏为前缀，admin_path 被脱敏
	redactedFiles := readZipFiles("")
	if strings.Contains(redactedFiles["nodes.json"], "203.0.113.42") {
		t.Fatalf("default redacted mode leaked full IP in nodes.json: %s", redactedFiles["nodes.json"])
	}
	if !strings.Contains(redactedFiles["nodes.json"], "203.0.*.*") {
		t.Fatalf("default redacted mode should preserve IPv4 prefix 203.0.*.*, got: %s", redactedFiles["nodes.json"])
	}
	if strings.Contains(redactedFiles["settings.json"], "/secret-panel-99") {
		t.Fatalf("default redacted mode leaked admin_path in settings.json: %s", redactedFiles["settings.json"])
	}

	// 2. full 模式：保留完整 IP，但仍脱敏 admin_path
	fullFiles := readZipFiles("?mode=full")
	if !strings.Contains(fullFiles["nodes.json"], "203.0.113.42") {
		t.Fatalf("full mode should keep full IP in nodes.json, got: %s", fullFiles["nodes.json"])
	}
	if strings.Contains(fullFiles["settings.json"], "/secret-panel-99") {
		t.Fatalf("full mode must still redact admin_path in settings.json: %s", fullFiles["settings.json"])
	}
}

// TestDiagfixB_MasterRestartNoReconnectWarnInErrorLogs 模拟主控重启（优雅关闭 -> 重新监听），
// 验证真实 Agent 重连期间不向 logreport（运行问题库）写入断线/重连 warn。
func TestDiagfixB_MasterRestartNoReconnectWarnInErrorLogs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	srv, st, h := newTestServer(t, nil)
	rawTok := "diagfix-restart-node-token"
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "restart-node", Address: "198.51.100.31", TokenHash: auth.HashToken(rawTok)})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	agentCol := logreport.New(200)
	agentLog := slog.New(agentCol.Handler())
	ac := agentclient.New(
		&agentcfg.Config{
			MasterURL: ts.URL,
			Token:     rawTok,
			DataDir:   t.TempDir(),
		},
		agentLog,
		agentclient.WithBackoff(50*time.Millisecond, 200*time.Millisecond, time.Second),
		agentclient.WithLogReporter(agentCol),
	)

	agentCtx, agentCancel := context.WithCancel(ctx)
	agentDone := make(chan struct{})
	go func() {
		defer close(agentDone)
		_ = ac.Run(agentCtx)
	}()

	waitOnline := func(label string) {
		deadline := time.Now().Add(5 * time.Second)
		for !h.Online(node.ID) && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if !h.Online(node.ID) {
			t.Fatalf("%s: node did not become online", label)
		}
	}
	waitOnline("initial connect")

	// 模拟主控重启导致的断开与重连（短断重连 < 60s）
	h.Kick(node.ID)
	time.Sleep(250 * time.Millisecond)
	waitOnline("reconnect after master kick")

	agentCancel()
	<-agentDone

	// 检查 Agent logreport 中无断线/重连 warn
	pending, _ := agentCol.Drain()
	for _, entry := range pending {
		if strings.Contains(entry.Message, "master connection lost") || strings.Contains(entry.Message, "ws ping failed") {
			t.Fatalf("unexpected agent reconnect warn in logreport: %+v", entry)
		}
	}
}
