package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func setupFXBTestServer(t *testing.T, logBuf *bytes.Buffer) (*Server, *store.Store, string) {
	t.Helper()
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dataDir, "fx-b.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var logger *slog.Logger
	if logBuf != nil {
		logger = slog.New(slog.NewTextHandler(logBuf, nil))
	} else {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	h := hub.New(st, logger)
	t.Cleanup(func() { h.Close() })

	cfg := config.Default()
	cfg.DataDir = dataDir
	authSvc := auth.NewService(st, &cfg, logger)
	adm, err := st.CreateAdmin(ctx, "admin", "$2a$04$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	rawTok, err := auth.RandomToken()
	if err != nil {
		t.Fatal(err)
	}
	now := store.Now()
	if err := st.CreateSession(ctx, store.Session{
		TokenHash: auth.HashToken(rawTok),
		AdminID:   adm.ID,
		CreatedAt: now,
		ExpiresAt: now + 3600,
	}); err != nil {
		t.Fatal(err)
	}

	srv := New(&cfg, st, authSvc, h, logger)
	t.Cleanup(func() {
		if srv.ipBlock != nil {
			srv.ipBlock.Stop()
		}
		if srv.ipList != nil {
			srv.ipList.Stop()
		}
		srv.stopDebugResetTimer()
	})
	return srv, st, rawTok
}

func doAdminReq(t *testing.T, srv *Server, method, path, adminTok string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = "127.0.0.1:12345"
	if body != nil || (method != http.MethodGet && method != http.MethodHead) {
		req.Header.Set("Content-Type", "application/json")
	}
	if adminTok != "" {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: adminTok})
	}
	rec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(rec, req)
	return rec
}

// TestFAB_H01_DeleteInboundNotifiesRoutingNodes 验证 FA-B-H01：
// 删除被其他节点 node 类型出站引用的入站时，必须在 DELETE 前收集受影响路由节点并递增其 revision。
func TestFAB_H01_DeleteInboundNotifiesRoutingNodes(t *testing.T) {
	srv, st, tok := setupFXBTestServer(t, nil)
	ctx := context.Background()

	nodeA, err := st.CreateNode(ctx, "node-a-routing", "203.0.113.1", "hash-a")
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := st.CreateNode(ctx, "node-b-landing", "203.0.113.2", "hash-b")
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, store.User{Name: "u1", UUID: "11111111-1111-1111-1111-111111111101", SubToken: "tok-h01", SSKey: "AAAAAAAAAAAAAAAAAAAAAA==", SocksUser: "u1", SocksPass: "p1", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	inbB, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: nodeB.ID, Name: "inb-b", Tag: "inb-b", Protocol: wire.ProtoSS2022, Port: 10801, Enabled: true, SettingsJSON: `{"method":"2022-blake3-aes-128-gcm","server_key":"BBBBBBBBBBBBBBBBBBBBBA=="}`,
	}, []int64{u.ID})
	if err != nil {
		t.Fatal(err)
	}
	out, err := st.CreateOutbound(ctx, store.Outbound{
		Name:            "to-node-b",
		Type:            wire.OutboundTypeNode,
		TargetInboundID: &inbB.ID,
		ViaUserID:       &u.ID,
		SettingsJSON:    `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	rs, _, err := st.CreateRouteSet(ctx, store.RouteSet{
		Name:            "rs-h01",
		DefaultOutbound: wire.OutboundTagDirect,
	}, []store.RouteRule{
		{Position: 1, Outbound: "out-" + strconv.FormatInt(out.ID, 10), ConditionsJSON: `{"domain_suffix":["example.com"]}`, Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateNodeCapabilities(ctx, nodeA.ID, []string{wire.CapRouting}); err != nil {
		t.Fatal(err)
	}
	if bindRec := doAdminReq(t, srv, http.MethodPut, "/api/nodes/"+strconv.FormatInt(nodeA.ID, 10), tok, map[string]any{
		"route_set_id": rs.ID,
	}); bindRec.Code != http.StatusOK {
		t.Fatalf("bind route set status=%d body=%s", bindRec.Code, bindRec.Body.String())
	}

	beforeA, err := st.GetNode(ctx, nodeA.ID)
	if err != nil {
		t.Fatal(err)
	}

	rec := doAdminReq(t, srv, http.MethodDelete, "/api/inbounds/"+strconv.FormatInt(inbB.ID, 10), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE inbound status=%d body=%s", rec.Code, rec.Body.String())
	}

	afterA, err := st.GetNode(ctx, nodeA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterA.Revision <= beforeA.Revision {
		t.Fatalf("FA-B-H01: expected routing node A revision to bump after inbound B delete (before=%d after=%d)", beforeA.Revision, afterA.Revision)
	}
}

// TestFAB_H02_DeleteNodeNotifiesRoutingNodes 验证 FA-B-H02：
// 删除被其他节点 node 类型出站引用的落地节点时，必须在删除前收集受影响路由节点并递增其 revision。
func TestFAB_H02_DeleteNodeNotifiesRoutingNodes(t *testing.T) {
	srv, st, tok := setupFXBTestServer(t, nil)
	ctx := context.Background()

	nodeA, err := st.CreateNode(ctx, "node-a-h02", "203.0.113.11", "hash-a2")
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := st.CreateNode(ctx, "node-b-h02", "203.0.113.12", "hash-b2")
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, store.User{Name: "u2", UUID: "11111111-1111-1111-1111-111111111102", SubToken: "tok-h02", SSKey: "AAAAAAAAAAAAAAAAAAAAAA==", SocksUser: "u2", SocksPass: "p2", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	inbB, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: nodeB.ID, Name: "inb-b2", Tag: "inb-b2", Protocol: wire.ProtoSS2022, Port: 10802, Enabled: true, SettingsJSON: `{"method":"2022-blake3-aes-128-gcm","server_key":"BBBBBBBBBBBBBBBBBBBBBA=="}`,
	}, []int64{u.ID})
	if err != nil {
		t.Fatal(err)
	}
	out, err := st.CreateOutbound(ctx, store.Outbound{
		Name:            "to-node-b2",
		Type:            wire.OutboundTypeNode,
		TargetInboundID: &inbB.ID,
		ViaUserID:       &u.ID,
		SettingsJSON:    `{}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	rs, _, err := st.CreateRouteSet(ctx, store.RouteSet{
		Name:            "rs-h02",
		DefaultOutbound: wire.OutboundTagDirect,
	}, []store.RouteRule{
		{Position: 1, Outbound: "out-" + strconv.FormatInt(out.ID, 10), ConditionsJSON: `{"domain_suffix":["example.org"]}`, Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateNodeCapabilities(ctx, nodeA.ID, []string{wire.CapRouting}); err != nil {
		t.Fatal(err)
	}
	if bindRec := doAdminReq(t, srv, http.MethodPut, "/api/nodes/"+strconv.FormatInt(nodeA.ID, 10), tok, map[string]any{
		"route_set_id": rs.ID,
	}); bindRec.Code != http.StatusOK {
		t.Fatalf("bind route set status=%d body=%s", bindRec.Code, bindRec.Body.String())
	}

	beforeA, err := st.GetNode(ctx, nodeA.ID)
	if err != nil {
		t.Fatal(err)
	}

	rec := doAdminReq(t, srv, http.MethodDelete, "/api/nodes/"+strconv.FormatInt(nodeB.ID, 10), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE node status=%d body=%s", rec.Code, rec.Body.String())
	}

	afterA, err := st.GetNode(ctx, nodeA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterA.Revision <= beforeA.Revision {
		t.Fatalf("FA-B-H02: expected routing node A revision to bump after target node B delete (before=%d after=%d)", beforeA.Revision, afterA.Revision)
	}
}

// TestFAB_H03_PlanAuthorizedUserIncludedInAccessQuery 验证 FA-B-H03：
// 仅通过套餐（user_plans JOIN plan_inbounds）授权的用户查询访问日志/统计时必须包含对应节点。
func TestFAB_H03_PlanAuthorizedUserIncludedInAccessQuery(t *testing.T) {
	srv, st, _ := setupFXBTestServer(t, nil)
	ctx := context.Background()

	node1, err := st.CreateNode(ctx, "node-plan-only", "203.0.113.31", "hash-p1")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateNodeCapabilities(ctx, node1.ID, []string{wire.CapAccessStats}); err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, store.User{Name: "plan-user", UUID: "11111111-1111-1111-1111-111111111103", SubToken: "tok-h03", SocksUser: "pu", SocksPass: "pp", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// 非 all_users 且不在 inbound_users 中，仅通过套餐绑定授权
	inb, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node1.ID, Name: "plan-inb", Tag: "plan-inb", Protocol: wire.ProtoSocks5, Port: 10803, Enabled: true, AllUsers: false, SettingsJSON: `{}`,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name:       "plan-h03",
		QuotaBytes: 1024 * 1024 * 1024,
		PeriodKind: store.PeriodMonthly,
		ResetDay:   1,
		CountMode:  store.CountModeBoth,
		Multiplier: 1.0,
		InboundIDs: []int64{inb.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u.ID, PlanID: plan.ID, StartsAt: store.Now(),
	}, time.UTC); err != nil {
		t.Fatal(err)
	}

	// 节点离线时，若被纳入目标节点集合，queryUserAccess / queryAccessStats 均应将其列为 partial/failed 节点（而非空集合忽略）
	accessResp, err := srv.queryUserAccess(ctx, u.ID, userAccessQueryParams{Limit: 50})
	if err != nil {
		t.Fatalf("queryUserAccess: %v", err)
	}
	foundInAccess := false
	for _, nid := range accessResp.PartialNodes {
		if nid == node1.ID {
			foundInAccess = true
		}
	}
	if !foundInAccess {
		t.Fatalf("FA-B-H03: expected plan-authorized node %d to be queried in user access, got partial=%+v", node1.ID, accessResp.PartialNodes)
	}

	statsResp, err := srv.queryAccessStats(ctx, u.ID, 0, 0, 0, 0)
	if err != nil {
		t.Fatalf("queryAccessStats: %v", err)
	}
	foundInStats := false
	for _, fn := range statsResp.FailedNodes {
		if fn.NodeID == node1.ID {
			foundInStats = true
		}
	}
	if !foundInStats {
		t.Fatalf("FA-B-H03: expected plan-authorized node %d to be queried in access stats, got failed=%+v", node1.ID, statsResp.FailedNodes)
	}
}

// TestFAB_M02_PortalAuthDeleteRespectsDBInstanceID 验证 FA-B-M02：
// DeleteUserSessionByHashForInstance 在 db_instance_id 不匹配时拒绝删除，防止恢复后误删新库有效会话。
func TestFAB_M02_PortalAuthDeleteRespectsDBInstanceID(t *testing.T) {
	_, st, _ := setupFXBTestServer(t, nil)
	ctx := context.Background()

	u, err := st.CreateUser(ctx, store.User{Name: "m02-u", UUID: "11111111-1111-1111-1111-111111111202", SubToken: "tok-m02", Enabled: true, LoginEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	hash := auth.HashToken("portal-session-token-m02")
	now := store.Now()
	if _, err := st.CreateUserSession(ctx, store.UserSession{
		TokenHash: hash, UserID: u.ID, IP: "127.0.0.1", CreatedAt: now, ExpiresAt: now + 3600, LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	// 错误的 db_instance_id 必须拒绝删除并保留原会话
	if err := st.DeleteUserSessionByHashForInstance(ctx, "wrong-db-instance-id", hash); err == nil {
		t.Fatal("expected ErrDBInstanceMismatch when db_instance_id does not match")
	}
	if _, err := st.GetUserSessionByHash(ctx, hash); err != nil {
		t.Fatalf("session should remain intact after instance mismatch, got err=%v", err)
	}

	// 正确的 db_instance_id 应成功删除
	if err := st.DeleteUserSessionByHashForInstance(ctx, st.CurrentDBInstanceID(), hash); err != nil {
		t.Fatalf("delete with matching instance id failed: %v", err)
	}
	if _, err := st.GetUserSessionByHash(ctx, hash); err == nil {
		t.Fatal("expected session deleted with matching instance id")
	}
}

// TestFAB_M07_UpdateUserDisableAppliesChangeBeforeOnlineIP 验证 FA-B-M07：
// 停用用户同时传在线 IP 限额参数时，先提交并下发节点变更与断连。
func TestFAB_M07_UpdateUserDisableAppliesChangeBeforeOnlineIP(t *testing.T) {
	srv, st, tok := setupFXBTestServer(t, nil)
	ctx := context.Background()

	node1, err := st.CreateNode(ctx, "node-m07", "203.0.113.70", "hash-m07")
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, store.User{Name: "m07-u", UUID: "11111111-1111-1111-1111-111111111707", SubToken: "tok-m07", SocksUser: "m07", SocksPass: "p", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node1.ID, Name: "inb-m07", Tag: "inb-m07", Protocol: wire.ProtoSocks5, Port: 10807, Enabled: true, AllUsers: true, SettingsJSON: `{}`,
	}, nil); err != nil {
		t.Fatal(err)
	}

	beforeNode, _ := st.GetNode(ctx, node1.ID)
	disabled := false
	maxIPs := 3
	rec := doAdminReq(t, srv, http.MethodPut, "/api/users/"+strconv.FormatInt(u.ID, 10), tok, map[string]any{
		"enabled":          disabled,
		"max_online_ips":   maxIPs,
		"online_ip_action": "reject",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT user status=%d body=%s", rec.Code, rec.Body.String())
	}
	afterNode, _ := st.GetNode(ctx, node1.ID)
	if afterNode.Revision <= beforeNode.Revision {
		t.Fatalf("expected node revision bumped on disable user (before=%d after=%d)", beforeNode.Revision, afterNode.Revision)
	}
}

// TestFAB_M08_DeleteUserPlanKillsActiveConns 验证 FA-B-M08：
// 删除用户有效套餐后，若用户在受影响节点上不再有有效入站，必须发送 TypeConnKill 断开活跃长连接。
func TestFAB_M08_DeleteUserPlanKillsActiveConns(t *testing.T) {
	srv, st, tok := setupFXBTestServer(t, nil)
	ctx := context.Background()

	node1, err := st.CreateNode(ctx, "node-m08", "203.0.113.80", "hash-m08")
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, store.User{Name: "m08-u", UUID: "11111111-1111-1111-1111-111111111808", SubToken: "tok-m08", SocksUser: "m08", SocksPass: "p", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	inb, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node1.ID, Name: "inb-m08", Tag: "inb-m08", Protocol: wire.ProtoSocks5, Port: 10808, Enabled: true, AllUsers: false, SettingsJSON: `{}`,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "plan-m08", QuotaBytes: 1024 * 1024, PeriodKind: store.PeriodMonthly, ResetDay: 1, CountMode: store.CountModeBoth, Multiplier: 1.0, InboundIDs: []int64{inb.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	up, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u.ID, PlanID: plan.ID, StartsAt: store.Now(),
	}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	// 验证删除前用户在该节点有活跃入站，删除后不再有活跃入站
	hasBefore, err := st.UserHasActiveInboundOnNode(ctx, u.ID, node1.ID)
	if err != nil || !hasBefore {
		t.Fatalf("expected active inbound before delete, got has=%v err=%v", hasBefore, err)
	}
	rec := doAdminReq(t, srv, http.MethodDelete, "/api/user-plans/"+strconv.FormatInt(up.ID, 10), tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE user-plan status=%d body=%s", rec.Code, rec.Body.String())
	}
	hasAfter, err := st.UserHasActiveInboundOnNode(ctx, u.ID, node1.ID)
	if err != nil {
		t.Fatal(err)
	}
	// 无任何套餐时回退无套餐模式（此入站 all_users=false 且 u 不在 inbound_users 中，故仍无权）
	if hasAfter {
		t.Fatal("expected user to have no active inbound on node1 after deleting only plan")
	}
}

// TestFAB_M09_SubSecurityReloadBumpsBanGen 验证 FA-B-M09：
// Reload() 必须递增 banGen，防止并发 ListActiveBans 旧快照回填覆盖新库。
func TestFAB_M09_SubSecurityReloadBumpsBanGen(t *testing.T) {
	srv, _, _ := setupFXBTestServer(t, nil)
	ctx := context.Background()

	srv.subSec.mu.RLock()
	genBefore := srv.subSec.banGen
	srv.subSec.mu.RUnlock()

	srv.subSec.Reload(ctx)

	srv.subSec.mu.RLock()
	genAfter := srv.subSec.banGen
	srv.subSec.mu.RUnlock()

	if genAfter <= genBefore {
		t.Fatalf("FA-B-M09: expected Reload to increment banGen (before=%d after=%d)", genBefore, genAfter)
	}
}

// TestFAB_M12_AdminPathRedactedInLogsAndDiagnostics 验证 FA-B-M12：
// 修改 admin_path 时日志与 diagnostics.zip 均不得出现隐藏后台路径明文。
func TestFAB_M12_AdminPathRedactedInLogsAndDiagnostics(t *testing.T) {
	var logBuf bytes.Buffer
	srv, _, tok := setupFXBTestServer(t, &logBuf)

	const secretAdminPath = "/secret-admin-gate-fxb"
	rec := doAdminReq(t, srv, http.MethodPut, "/api/settings", tok, map[string]any{
		"admin_path": secretAdminPath,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT settings admin_path status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(logBuf.String(), secretAdminPath) {
		t.Fatalf("FA-B-M12: admin_path leaked in master slog output:\n%s", logBuf.String())
	}

	// 即使 master.log 中意外残留了隐藏路径，diagnostics.zip 也必须脱敏
	logFile := filepath.Join(srv.cfg.DataDir, "logs", "master.log")
	if err := os.MkdirAll(filepath.Dir(logFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logFile, []byte("2026/12/12 INFO test line path="+secretAdminPath+"/nodes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv.cfg.Log.File = logFile

	diagRec := doAdminReq(t, srv, http.MethodGet, secretAdminPath+"/api/system/diagnostics.zip", tok, nil)
	if diagRec.Code != http.StatusOK {
		t.Fatalf("GET diagnostics.zip status=%d body=%s", diagRec.Code, diagRec.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(diagRec.Body.Bytes()), int64(diagRec.Body.Len()))
	if err != nil {
		t.Fatalf("open diagnostics zip: %v", err)
	}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		if strings.Contains(string(data), secretAdminPath) {
			t.Fatalf("FA-B-M12: admin_path leaked inside diagnostics.zip entry %s:\n%s", f.Name, string(data))
		}
	}
}

// TestFAB_M04_And_M16_Validation 验证 FA-B-M04（IPv6 XHTTP 分离主机）与 FA-B-M16（出站 node_id=0 归一化及不存在节点返 400）。
func TestFAB_M04_And_M16_Validation(t *testing.T) {
	// M04: IPv6 字面量与带括号 IPv6 均应通过 validateSplitHost
	if got, ok := validateSplitHost("2001:db8::1", true); !ok || got != "2001:db8::1" {
		t.Fatalf("FA-B-M04: expected bare IPv6 accepted, got %q ok=%v", got, ok)
	}
	if got, ok := validateSplitHost("[2001:db8::1]", true); !ok || got != "2001:db8::1" {
		t.Fatalf("FA-B-M04: expected bracketed IPv6 accepted, got %q ok=%v", got, ok)
	}
	if _, ok := validateSplitHost("example.com:443", true); ok {
		t.Fatal("FA-B-M04: domain with port colon must still be rejected")
	}

	// M16: POST /api/outbounds 传不存在的 node_id 必须返回 400 而非 500 外键冲突；传 node_id=0 归一化为全局出站
	srv, _, tok := setupFXBTestServer(t, nil)
	recBad := doAdminReq(t, srv, http.MethodPost, "/api/outbounds", tok, map[string]any{
		"name":     "bad-node-out",
		"type":     "socks5",
		"node_id":  999999,
		"settings": map[string]any{"server": "1.2.3.4", "port": 1080},
	})
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("FA-B-M16: expected 400 for nonexistent node_id, got %d body=%s", recBad.Code, recBad.Body.String())
	}
	recZero := doAdminReq(t, srv, http.MethodPost, "/api/outbounds", tok, map[string]any{
		"name":     "global-zero-out",
		"type":     "socks5",
		"node_id":  0,
		"settings": map[string]any{"server": "1.2.3.4", "port": 1080},
	})
	if recZero.Code != http.StatusCreated {
		t.Fatalf("FA-B-M16: expected 201 when node_id=0 normalized to nil, got %d body=%s", recZero.Code, recZero.Body.String())
	}
}

// TestFAB_M15_PortGuardDisableUnderLock 验证 FA-B-M15：
// 关闭端口防护时在持有 nodeLock 之后才判定在线态并尝试下发，节点离线时标记待重连关闭且不报错。
func TestFAB_M15_PortGuardDisableUnderLock(t *testing.T) {
	srv, st, tok := setupFXBTestServer(t, nil)
	ctx := context.Background()

	node1, err := st.CreateNode(ctx, "node-m15", "203.0.113.15", "hash-m15")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateNodeCapabilities(ctx, node1.ID, []string{wire.CapPortGuard}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveNodePortGuard(ctx, store.NodePortGuard{
		NodeID:    node1.ID,
		Enabled:   true,
		Revision:  10,
		LastState: "active",
	}); err != nil {
		t.Fatal(err)
	}

	rec := doAdminReq(t, srv, http.MethodPut, "/api/nodes/"+strconv.FormatInt(node1.ID, 10)+"/port-guard", tok, map[string]any{
		"enabled": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT port-guard disable status=%d body=%s", rec.Code, rec.Body.String())
	}
	saved, exists, err := st.GetNodePortGuard(ctx, node1.ID)
	if err != nil || !exists {
		t.Fatalf("GetNodePortGuard: exists=%v err=%v", exists, err)
	}
	if saved.Enabled || saved.LastState != "off" || !strings.Contains(saved.LastReason, "待重连") {
		t.Fatalf("expected disabled record with pending reconnect reason, got %+v", saved)
	}
}

// TestR4_M05_AccessControlThreeStateModel 验证 R4-M05：
// 节点访问控制模式区分「期望 / 能力 / 实际已应用」三态：在线且确认最新 revision 才报 strict/degraded，
// 离线、应用失败或版本落后均报 unknown。
func TestR4_M05_AccessControlThreeStateModel(t *testing.T) {
	desired, capable, applied, rev, degraded := computeNodeAccessControlState(
		wire.AccessControlModeStrict,
		[]string{wire.CapAccessControlStrict},
		5, 1700000000,
		hub.NodeStatus{Online: true, ConfigResult: &wire.ConfigResult{Revision: 5, OK: true}},
		true,
	)
	if desired != wire.AccessControlModeStrict || !capable || applied != wire.AccessControlModeStrict || rev != 5 || degraded {
		t.Fatalf("online confirmed modern: got desired=%q capable=%v applied=%q rev=%d degraded=%v", desired, capable, applied, rev, degraded)
	}

	// 应用失败 -> unknown
	_, _, appliedFail, _, _ := computeNodeAccessControlState(
		wire.AccessControlModeStrict,
		[]string{wire.CapAccessControlStrict},
		5, 1700000000,
		hub.NodeStatus{Online: true, ConfigResult: &wire.ConfigResult{Revision: 5, OK: false}},
		true,
	)
	if appliedFail != "unknown" {
		t.Fatalf("apply-failed node must report applied=unknown, got %q", appliedFail)
	}

	// 离线 -> unknown
	_, _, appliedOff, _, _ := computeNodeAccessControlState(
		wire.AccessControlModeStrict,
		[]string{wire.CapAccessControlStrict},
		5, 1700000000,
		hub.NodeStatus{Online: false},
		true,
	)
	if appliedOff != "unknown" {
		t.Fatalf("offline node must report applied=unknown, got %q", appliedOff)
	}

	// 在线且确认但无严格模式能力 -> degraded
	_, capLeg, appliedLeg, _, degLeg := computeNodeAccessControlState(
		wire.AccessControlModeStrict,
		[]string{wire.CapAccessStats},
		5, 1700000000,
		hub.NodeStatus{Online: true, ConfigResult: &wire.ConfigResult{Revision: 5, OK: true}},
		true,
	)
	if capLeg || appliedLeg != "degraded" || !degLeg {
		t.Fatalf("online confirmed legacy node: got capable=%v applied=%q degraded=%v", capLeg, appliedLeg, degLeg)
	}
}
