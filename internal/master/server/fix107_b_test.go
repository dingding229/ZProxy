package server_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestFix107_S01_And_S02_DiagnosticsPathAndCompleteIPv6Redaction(t *testing.T) {
	ctx := context.Background()
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	// 1. 构造含多种 IPv4/IPv6 形式（压缩、方括号+端口、CIDR、zone、IPv4-mapped、URL）与历史管理/门户路径的数据
	if _, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "ipv6-node", Address: "2001:db8:85a3::8a2e:370:7334", TokenHash: auth.HashToken("tok-v6")}); err != nil {
		t.Fatalf("CreateNode v6: %v", err)
	}
	if _, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "ipv4-node", Address: "198.51.100.77", TokenHash: auth.HashToken("tok-v4")}); err != nil {
		t.Fatalf("CreateNode v4: %v", err)
	}

	// 写入包含历史 admin_path、历史 portal_path 及多种 IPv6 写法的 error_logs 记录
	_, err := st.UpsertErrorLogs(ctx, []store.ErrorLogUpsert{{
		Source:      store.ErrorSourceMaster,
		Level:       "warn",
		Component:   "http",
		Message:     "historical request failed on /old-hidden-panel/api/conns from [2001:db8:1::9]:54321",
		Fingerprint: "fp-fix107-s01-s02",
		Count:       1,
		FirstAt:     store.Now(),
		LastAt:      store.Now(),
		Detail: strings.Join([]string{
			"old_admin=/old-hidden-panel/api/nodes",
			"old_portal=/old-hidden-portal/api/portal/me",
			"compressed=2001:db8:cafe::",
			"cidr_v6=2001:db8:abcd::1/64",
			"cidr_v4=203.0.113.42/24",
			"zone_v6=fe80::1234:5678%eth0",
			"mapped=::ffff:203.0.113.42",
			"url_v6=https://[2001:db8:2::3]:8443/callback",
			"loopback=127.0.0.1",
		}, " "),
	}})
	if err != nil {
		t.Fatalf("UpsertErrorLogs: %v", err)
	}

	// 修改当前 admin_path 为新路径，再导出诊断包（验证历史路径与当前路径都脱敏）
	if err := st.SetSetting(ctx, "admin_path", "/new-secret-panel"); err != nil {
		t.Fatalf("SetSetting admin_path: %v", err)
	}
	srv.OnDatabaseRestored(ctx)

	// 写入模拟主控日志文件（若 DataDir 可写，放一条含历史路径与 IPv6 的日志）
	if err := os.MkdirAll(filepath.Join(t.TempDir(), "logs"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	readAllZipEntries := func(modeQuery string) map[string]string {
		req := httptest.NewRequest(http.MethodGet, "/new-secret-panel/api/system/diagnostics.zip"+modeQuery, nil)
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
		entries := make(map[string]string, len(zr.File))
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open %s: %v", f.Name, err)
			}
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			entries[f.Name] = string(b)
		}
		return entries
	}

	forbiddenPaths := []string{"/old-hidden-panel", "/old-hidden-portal", "/new-secret-panel"}
	forbiddenIPs := []string{
		"2001:db8:85a3::8a2e:370:7334",
		"198.51.100.77",
		"2001:db8:1::9",
		"2001:db8:cafe::",
		"2001:db8:abcd::1",
		"203.0.113.42",
		"fe80::1234:5678",
		"2001:db8:2::3",
	}

	// 1. 默认 redacted 模式：检查 ZIP 内全部条目，不能包含任何历史/当前管理路径与完整 IPv4/IPv6
	redactedEntries := readAllZipEntries("")
	for name, content := range redactedEntries {
		for _, p := range forbiddenPaths {
			if strings.Contains(content, p) {
				t.Fatalf("redacted ZIP entry %s leaked path %q", name, p)
			}
		}
		for _, ip := range forbiddenIPs {
			if strings.Contains(content, ip) {
				t.Fatalf("redacted ZIP entry %s leaked full IP %q\ncontent=%s", name, ip, content)
			}
		}
	}
	// 确认回环地址 127.0.0.1 保留、占位符 /<admin> 与 /<portal> 存在
	if !strings.Contains(redactedEntries["error_logs.json"], "127.0.0.1") {
		t.Fatalf("redacted error_logs.json should preserve loopback 127.0.0.1")
	}
	if !strings.Contains(redactedEntries["error_logs.json"], "/<admin>/api/") || !strings.Contains(redactedEntries["error_logs.json"], "/<portal>/api/portal/") {
		t.Fatalf("redacted error_logs.json should normalize historical paths to /<admin> and /<portal>, got: %s", redactedEntries["error_logs.json"])
	}

	// 2. full 模式：允许完整 IP，但所有条目仍必须脱敏历史与当前管理/门户路径
	fullEntries := readAllZipEntries("?mode=full")
	for name, content := range fullEntries {
		for _, p := range forbiddenPaths {
			if strings.Contains(content, p) {
				t.Fatalf("full ZIP entry %s leaked path %q", name, p)
			}
		}
	}
	if !strings.Contains(fullEntries["nodes.json"], "2001:db8:85a3::8a2e:370:7334") {
		t.Fatalf("full mode should keep full IPv6 in nodes.json")
	}
}

func TestFix107_B11_B12_T07_ErrorLogsFilteredCountPreUpgradeAndRetentionCap(t *testing.T) {
	ctx := context.Background()
	srv, st, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")
	now := store.Now()

	// 插入 5 条 agent 未解决 + 2 条 agent 已解决 + 1 条 master 迁移前空版本记录
	upserts := make([]store.ErrorLogUpsert, 0, 8)
	for i := 1; i <= 7; i++ {
		upserts = append(upserts, store.ErrorLogUpsert{
			Source:      store.ErrorSourceAgent,
			NodeID:      1,
			Level:       "warn",
			Component:   "agent",
			Message:     fmt.Sprintf("agent issue %d", i),
			Fingerprint: fmt.Sprintf("fp-b11-agent-%d", i),
			Count:       1,
			FirstAt:     now - int64(i),
			LastAt:      now - int64(i),
		})
	}
	upserts = append(upserts, store.ErrorLogUpsert{
		Source:        store.ErrorSourceMaster,
		Level:         "error",
		Component:     "backup",
		Message:       "legacy pre-upgrade master error",
		Fingerprint:   "fp-b12-pre-upgrade",
		Count:         1,
		FirstAt:       now - 100,
		LastAt:        now - 100,
		MasterVersion: "", // 模拟迁移前历史记录
	})
	res, err := st.UpsertErrorLogs(ctx, upserts)
	if err != nil {
		t.Fatalf("UpsertErrorLogs: %v", err)
	}
	// 把前 2 条 agent 记录标记为已解决 -> 剩余 5 条 agent 未解决
	_ = st.ResolveErrorLog(ctx, res[0].ID, true)
	_ = st.ResolveErrorLog(ctx, res[1].ID, true)

	// B11：resolved=all 且 limit=2（小于总未解决数 5）时，filtered_unresolved 仍必须返回精确的 5
	req := httptest.NewRequest(http.MethodGet, "/api/system/error-logs?source=agent&node_id=1&resolved=all&limit=2", nil)
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET error-logs: %d %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Items              []store.ErrorLog `json:"items"`
		Total              int              `json:"total"`
		FilteredUnresolved int              `json:"filtered_unresolved"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode error-logs: %v", err)
	}
	if len(listResp.Items) != 2 || listResp.Total != 7 || listResp.FilteredUnresolved != 5 {
		t.Fatalf("got items=%d total=%d filtered_unresolved=%d, want 2/7/5", len(listResp.Items), listResp.Total, listResp.FilteredUnresolved)
	}

	// 批量解决后实际解决数必须与 filtered_unresolved（5）完全一致
	resolveReq := httptest.NewRequest(http.MethodPost, "/api/system/error-logs/resolve-all", strings.NewReader(`{"source":"agent","node_id":1}`))
	resolveReq.Header.Set("Content-Type", "application/json")
	resolveReq.AddCookie(cookie)
	resolveRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(resolveRR, resolveReq)
	if resolveRR.Code != http.StatusOK {
		t.Fatalf("resolve-all: %d %s", resolveRR.Code, resolveRR.Body.String())
	}
	var resolvedResp struct {
		ResolvedCount int64 `json:"resolved_count"`
	}
	_ = json.Unmarshal(resolveRR.Body.Bytes(), &resolvedResp)
	if resolvedResp.ResolvedCount != 5 {
		t.Fatalf("resolve-all resolved_count=%d, want 5", resolvedResp.ResolvedCount)
	}

	// B12：迁移前空 master_version 的主控问题应标记 occurred_in_old_version="pre_upgrade"
	mReq := httptest.NewRequest(http.MethodGet, "/api/system/error-logs?source=master", nil)
	mReq.AddCookie(cookie)
	mRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mRR, mReq)
	var mResp struct {
		Items []store.ErrorLog `json:"items"`
	}
	_ = json.Unmarshal(mRR.Body.Bytes(), &mResp)
	if len(mResp.Items) != 1 || mResp.Items[0].OccurredInOldVersion != "pre_upgrade" {
		t.Fatalf("pre-upgrade master error should have occurred_in_old_version='pre_upgrade', got %+v", mResp.Items)
	}

	// T07：error_logs_auto_resolve_days 不得超过保留天数（30 天）
	putSettings := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w
	}
	if w := putSettings(`{"error_logs_auto_resolve_days": 31}`); w.Code != http.StatusBadRequest {
		t.Fatalf("error_logs_auto_resolve_days=31 status=%d body=%s, want 400", w.Code, w.Body.String())
	}
	if w := putSettings(`{"error_logs_auto_resolve_days": 30}`); w.Code != http.StatusOK {
		t.Fatalf("error_logs_auto_resolve_days=30 status=%d body=%s, want 200", w.Code, w.Body.String())
	}
}

func TestFix107_T05_SSELogStreamStopsAfterAdminLogout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	srv, st, h := newTestServerWithOpts(t, nil, server.WithSSEAuthCheckInterval(50*time.Millisecond))
	cookie := loginForTest(t, srv, "admin", "adminpass")

	rawTok := "t05-sse-node-token"
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "t05-node", Address: "198.51.100.55", TokenHash: auth.HashToken(rawTok)})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + rawTok}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer wsConn.Close(websocket.StatusNormalClosure, "done")
	hello, _ := wire.Encode(wire.TypeHello, "", wire.Hello{AgentVersion: "1.0.2", ProtocolVersion: wire.ProtocolVersion})
	_ = wsConn.Write(ctx, websocket.MessageText, hello)
	_, _, _ = wsConn.Read(ctx) // Welcome
	beat, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Revision: 1})
	_ = wsConn.Write(ctx, websocket.MessageText, beat)
	go func() {
		for {
			if _, _, rerr := wsConn.Read(ctx); rerr != nil {
				return
			}
		}
	}()

	deadline := time.Now().Add(3 * time.Second)
	for !h.Online(node.ID) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !h.Online(node.ID) {
		t.Fatalf("node did not become online")
	}

	// 1. 建立实时日志 SSE 流
	sseReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/api/nodes/%d/logs?source=agent&lines=5", ts.URL, node.ID), nil)
	if err != nil {
		t.Fatalf("new sse req: %v", err)
	}
	sseReq.AddCookie(cookie)
	resp, err := ts.Client().Do(sseReq)
	if err != nil {
		t.Fatalf("open SSE: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d, want 200", resp.StatusCode)
	}
	reader := bufio.NewReader(resp.Body)
	firstLine, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(firstLine) != ": connected" {
		t.Fatalf("expected : connected, got %q err=%v", firstLine, err)
	}

	// 2. 管理员注销会话
	logoutReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/auth/logout", strings.NewReader(`{}`))
	logoutReq.Header.Set("Content-Type", "application/json")
	logoutReq.AddCookie(cookie)
	logoutResp, err := ts.Client().Do(logoutReq)
	if err != nil || logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("logout failed: resp=%v err=%v", logoutResp, err)
	}
	_ = logoutResp.Body.Close()

	// 3. SSE 流必须在下次周期复核时收到 session_expired 关闭事件并结束
	doneCh := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(reader)
		doneCh <- string(b)
	}()
	select {
	case rest := <-doneCh:
		if !strings.Contains(rest, "session_expired") {
			t.Fatalf("expected session_expired close event on SSE stream after logout, got: %q", rest)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("SSE stream did not terminate after admin logout")
	}
}
