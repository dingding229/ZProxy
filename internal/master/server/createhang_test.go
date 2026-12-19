package server_test

import (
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func newCreateHangTestEnv(t *testing.T, geo *ipgeo.Service, opts ...server.Option) (*httptest.Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Listen = "127.0.0.1:0"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	hash, err := bcrypt.GenerateFromPassword([]byte("TestPass123!"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if _, err := st.CreateAdmin(context.Background(), "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	_, token, err := authSvc.Login(context.Background(), "admin", "TestPass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })

	allOpts := append([]server.Option{}, opts...)
	if geo != nil {
		allOpts = append(allOpts, server.WithIPGeo(geo))
	}
	srv := server.New(&cfg, st, authSvc, h, log, allOpts...)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, token
}

func doCreateNodeReq(t *testing.T, ts *httptest.Server, token string, payload map[string]any) (int, []byte, time.Duration) {
	t.Helper()
	b, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/nodes", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", ts.URL)
	req.Header.Set("X-ZProxy-Request", "1")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	start := time.Now()
	resp, err := ts.Client().Do(req)
	dur := time.Since(start)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body, dur
}

func TestCreateHang_AtomicSingleTxAndRollback(t *testing.T) {
	ts, st, token := newCreateHangTestEnv(t, nil)

	// 1. Create with quota patch succeeds in a single transaction with 1 config_history ("create") + 1 audit_log.
	status, body, _ := doCreateNodeReq(t, ts, token, map[string]any{
		"name":            "atomic-node",
		"address":         "203.0.113.10",
		"quota_bytes":     int64(50 << 30),
		"quota_reset_day": 15,
		"quota_mode":      "max",
		"quota_action":    "disable_inbounds",
	})
	if status != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", status, string(body))
	}

	nodes, err := st.ListNodes(context.Background())
	if err != nil || len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d err=%v", len(nodes), err)
	}
	n := nodes[0]
	if n.QuotaBytes != 50<<30 || n.QuotaResetDay != 15 || n.QuotaMode != store.QuotaModeMax || n.QuotaAction != store.QuotaActionDisableInbounds || n.QuotaPeriodStart == 0 {
		t.Fatalf("unexpected quota fields on created node: %+v", n)
	}

	var histCount int
	if err := st.DB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM config_history WHERE object_type = 'node' AND object_name = 'atomic-node'`).Scan(&histCount); err != nil {
		t.Fatalf("count config_history: %v", err)
	}
	if histCount != 1 {
		t.Fatalf("expected exactly 1 config_history entry for atomic create, got %d", histCount)
	}

	var auditCount int
	if err := st.DB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM audit_logs WHERE action = 'node.create' AND target = 'atomic-node'`).Scan(&auditCount); err != nil {
		t.Fatalf("count audit_logs: %v", err)
	}
	if auditCount != 1 {
		t.Fatalf("expected exactly 1 audit_logs entry for atomic create, got %d", auditCount)
	}

	// 2. Duplicate name returns 409 and rolls back cleanly without extra history or audit rows.
	dupStatus, _, _ := doCreateNodeReq(t, ts, token, map[string]any{
		"name":    "atomic-node",
		"address": "203.0.113.11",
	})
	if dupStatus != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate node name, got %d", dupStatus)
	}
	if err := st.DB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM config_history WHERE object_type = 'node'`).Scan(&histCount); err != nil || histCount != 1 {
		t.Fatalf("expected config_history unchanged (1), got %d err=%v", histCount, err)
	}
	if err := st.DB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM audit_logs WHERE action = 'node.create'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("expected audit_logs unchanged (1), got %d err=%v", auditCount, err)
	}
}

func TestCreateHang_IPGeoUnloadedDoesNotBlockCreateOrList(t *testing.T) {
	bundledDir := t.TempDir()
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(bundledDir, "dbip-asn-ipv4.csv"), []byte("1.1.1.0,1.1.1.255,13335,Cloudflare Inc\n"), 0o644); err != nil {
		t.Fatalf("write asn csv: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	geoSvc := ipgeo.Open(bundledDir, dataDir, log)
	t.Cleanup(func() { geoSvc.Close() })

	ts, _, token := newCreateHangTestEnv(t, geoSvc)

	if geoSvc.IsLoaded() {
		t.Fatalf("expected ipgeo not loaded before Warmup")
	}

	status, body, _ := doCreateNodeReq(t, ts, token, map[string]any{
		"name":    "ipgeo-nonblock-node",
		"address": "1.1.1.1",
	})
	if status != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", status, string(body))
	}
	if geoSvc.IsLoaded() {
		t.Fatalf("POST /api/nodes unexpectedly triggered synchronous ipgeo loading")
	}
	var createResp struct {
		Node struct {
			EffectiveCountryCode string `json:"effective_country_code"`
		} `json:"node"`
	}
	if err := json.Unmarshal(body, &createResp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if createResp.Node.EffectiveCountryCode != "" {
		t.Fatalf("expected empty effective_country_code while ipgeo unloaded, got %q", createResp.Node.EffectiveCountryCode)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/nodes", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("list nodes: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/nodes, got %d", resp.StatusCode)
	}
	if geoSvc.IsLoaded() {
		t.Fatalf("GET /api/nodes unexpectedly triggered synchronous ipgeo loading")
	}

	geoSvc.Warmup()
	if !geoSvc.IsLoaded() {
		t.Fatalf("expected ipgeo loaded after Warmup()")
	}
}

func TestCreateHang_ConcurrentCreateNodes(t *testing.T) {
	ts, st, token := newCreateHangTestEnv(t, nil)

	const uniqueWorkers = 8
	const dupWorkers = 5
	var wg sync.WaitGroup
	var uniqueOK atomic.Int32
	var dupOK atomic.Int32
	var dupConflict atomic.Int32
	var unexpectedErr atomic.Int32

	for i := 0; i < uniqueWorkers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			code, _, _ := doCreateNodeReq(t, ts, token, map[string]any{
				"name":            fmt.Sprintf("conc-node-%d", idx),
				"address":         fmt.Sprintf("198.51.100.%d", idx+1),
				"quota_bytes":     int64(10 << 30),
				"quota_reset_day": 1,
				"quota_mode":      "both",
				"quota_action":    "none",
			})
			if code == http.StatusCreated {
				uniqueOK.Add(1)
			} else {
				unexpectedErr.Add(1)
			}
		}(i)
	}

	for i := 0; i < dupWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _, _ := doCreateNodeReq(t, ts, token, map[string]any{
				"name":    "conc-dup-node",
				"address": "198.51.100.99",
			})
			switch code {
			case http.StatusCreated:
				dupOK.Add(1)
			case http.StatusConflict:
				dupConflict.Add(1)
			default:
				unexpectedErr.Add(1)
			}
		}()
	}

	wg.Wait()
	if unexpectedErr.Load() != 0 {
		t.Fatalf("got %d unexpected status codes during concurrent create", unexpectedErr.Load())
	}
	if uniqueOK.Load() != uniqueWorkers {
		t.Fatalf("expected %d unique creates to succeed, got %d", uniqueWorkers, uniqueOK.Load())
	}
	if dupOK.Load() != 1 || dupConflict.Load() != dupWorkers-1 {
		t.Fatalf("expected 1 success and %d conflicts for duplicate name, got ok=%d conflict=%d",
			dupWorkers-1, dupOK.Load(), dupConflict.Load())
	}

	nodes, err := st.ListNodes(context.Background())
	if err != nil {
		t.Fatalf("list nodes: %v", err)
	}
	if len(nodes) != uniqueWorkers+1 {
		t.Fatalf("expected %d total nodes, got %d", uniqueWorkers+1, len(nodes))
	}
}

func TestCreateHang_ConnsAggregate2sDefaultAndEnvOverride(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Do not pass WithConnListTimeout so we test the production 2s aggregate default & env override.
	t.Setenv("ZPROXY_CONN_LIST_TIMEOUT_SEC", "")
	srv, st, h := newTestServerWithOpts(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	tokFast := "ch-fast-node"
	tokSlow := "ch-slow-node"
	nFast, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "ch-fast-node", Address: "198.51.100.41", TokenHash: auth.HashToken(tokFast)})
	if err != nil {
		t.Fatalf("CreateNode fast: %v", err)
	}
	nSlow, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "ch-slow-node", Address: "198.51.100.42", TokenHash: auth.HashToken(tokSlow)})
	if err != nil {
		t.Fatalf("CreateNode slow: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath

	dialMock := func(rawTok string, slowDelay time.Duration, connID string) *websocket.Conn {
		c, _, derr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": []string{"Bearer " + rawTok}},
		})
		if derr != nil {
			t.Fatalf("dial %s: %v", rawTok, derr)
		}
		hb, _ := wire.Encode(wire.TypeHello, "", wire.Hello{AgentVersion: "1.0.2", ProtocolVersion: wire.ProtocolVersion})
		_ = c.Write(ctx, websocket.MessageText, hb)
		_, _, _ = c.Read(ctx)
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
				if slowDelay > 0 {
					select {
					case <-time.After(slowDelay):
					case <-ctx.Done():
						return
					}
				}
				respBytes, _ := wire.Encode(wire.TypeConnListResp, env.ID, wire.ConnListResp{
					Conns: []wire.ConnInfo{{ID: connID, UserID: 1, InboundTag: "vless-1", Network: "tcp"}},
				})
				_ = c.Write(ctx, websocket.MessageText, respBytes)
			}
		}()
		return c
	}

	cFast := dialMock(tokFast, 0, "conn-fast")
	defer cFast.Close(websocket.StatusNormalClosure, "done")
	cSlow := dialMock(tokSlow, 5*time.Second, "conn-slow")
	defer cSlow.Close(websocket.StatusNormalClosure, "done")

	deadline := time.Now().Add(3 * time.Second)
	for (!h.Online(nFast.ID) || !h.Online(nSlow.ID)) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !h.Online(nFast.ID) || !h.Online(nSlow.ID) {
		t.Fatalf("nodes did not come online: fast=%v slow=%v", h.Online(nFast.ID), h.Online(nSlow.ID))
	}

	// 1. Default aggregate timeout is 2s (well below slowDelay=5s and old 6s default).
	start := time.Now()
	req := httptest.NewRequest(http.MethodGet, "/api/conns", nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	dur := time.Since(start)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/conns: %d %s", rr.Code, rr.Body.String())
	}
	if dur >= 4*time.Second {
		t.Fatalf("expected aggregate /api/conns to return around 2s default, took %v", dur)
	}
	var got struct {
		Conns []struct {
			ID string `json:"id"`
		} `json:"conns"`
		PartialNodes []int64 `json:"partial_nodes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode conns: %v", err)
	}
	if len(got.Conns) != 1 || got.Conns[0].ID != "conn-fast" {
		t.Fatalf("expected fast node conn only, got %+v", got.Conns)
	}
	if len(got.PartialNodes) != 1 || got.PartialNodes[0] != nSlow.ID {
		t.Fatalf("expected partial_nodes=[%d], got %v", nSlow.ID, got.PartialNodes)
	}

	// 2. ZPROXY_CONN_LIST_TIMEOUT_SEC takes precedence when explicitly set.
	t.Setenv("ZPROXY_CONN_LIST_TIMEOUT_SEC", "1")
	startEnv := time.Now()
	reqEnv := httptest.NewRequest(http.MethodGet, "/api/conns", nil)
	reqEnv.AddCookie(cookie)
	rrEnv := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrEnv, reqEnv)
	durEnv := time.Since(startEnv)
	if rrEnv.Code != http.StatusOK {
		t.Fatalf("GET /api/conns (env=1s): %d %s", rrEnv.Code, rrEnv.Body.String())
	}
	if durEnv >= 1800*time.Millisecond {
		t.Fatalf("expected env ZPROXY_CONN_LIST_TIMEOUT_SEC=1 to cap aggregate wait near 1s, took %v", durEnv)
	}
}
