package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type ipBlockAlertCapture struct {
	mu     sync.Mutex
	events []alerts.Event
}

func (c *ipBlockAlertCapture) Emit(_ context.Context, ev alerts.Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func (c *ipBlockAlertCapture) snapshot() []alerts.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]alerts.Event, len(c.events))
	copy(out, c.events)
	return out
}

func doIPBlockJSONReq(t *testing.T, srv *server.Server, method, path string, cookie *http.Cookie, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	req.RemoteAddr = "203.0.113.50:12345"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestIPBlockPrefixNormalizationAndProtection(t *testing.T) {
	srv, st, _ := newTestServerWithOpts(t, nil, server.WithIPBlockDebounce(20*time.Millisecond))
	ctx := context.Background()

	// 创建节点并设置上报公网 IP
	node, err := st.CreateNodeWithRegion(ctx, "HK-Node", "198.51.100.20", "HK", auth.HashToken("tok-hk"), "")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	if err := st.UpdateNodeReportedIP(ctx, node.ID, "198.51.100.21", "2001:db8:1::1", store.Now()); err != nil {
		t.Fatalf("update reported ip: %v", err)
	}

	cookie := loginAdminAtPath(t, srv, "")

	// 配置白名单
	rec := doIPBlockJSONReq(t, srv, http.MethodPut, "/api/ip-blocks/settings", cookie, map[string]any{
		"auto_mode":      "off",
		"fail_threshold": 20,
		"scan_ports":     8,
		"window_min":     10,
		"ban_min":        60,
		"auto_scope":     "node",
		"known_ip_days":  30,
		"ipv6_prefix":    64,
		"whitelist":      []string{"203.0.113.0/24"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put settings: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 1. 全部命中保护地址（回环、覆盖回环的网段、节点上报 IP、白名单）-> 409 protected_ip
	rec = doIPBlockJSONReq(t, srv, http.MethodPost, "/api/ip-blocks", cookie, map[string]any{
		"prefixes": []string{"127.0.0.1", "127.0.0.0/8", "::1", "198.51.100.21", "198.51.100.0/24", "203.0.113.99"},
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("all protected: want 409, got %d (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"protected_ip"`) {
		t.Errorf("want protected_ip code in body: %s", rec.Body.String())
	}

	// 2. 过宽网段与非法格式 -> 400
	rec = doIPBlockJSONReq(t, srv, http.MethodPost, "/api/ip-blocks", cookie, map[string]any{
		"prefixes": []string{"0.0.0.0/0", "::/0", "1.0.0.0/7", "2001::/15", "not-an-ip"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid/broad prefixes: want 400, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. 部分成功 + 部分保护地址 -> 200，归一化 Unmap + Masked
	rec = doIPBlockJSONReq(t, srv, http.MethodPost, "/api/ip-blocks", cookie, map[string]any{
		"prefixes":     []string{"1.2.3.4", "::ffff:5.6.7.8", "8.8.8.99/24", "2001:db8:abcd::1/64", "127.0.0.1"},
		"remark":       "batch test",
		"duration_min": 0,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("partial create: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var resp struct {
		Items  []store.IPBlock `json:"items"`
		Errors []struct {
			Prefix string `json:"prefix"`
			Code   string `json:"code"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal create resp: %v", err)
	}
	if len(resp.Items) != 4 || len(resp.Errors) != 1 || resp.Errors[0].Code != "protected_ip" {
		t.Fatalf("unexpected partial result: items=%d errors=%+v", len(resp.Items), resp.Errors)
	}
	gotPrefixes := map[string]bool{}
	for _, it := range resp.Items {
		gotPrefixes[it.Prefix] = true
	}
	for _, want := range []string{"1.2.3.4/32", "5.6.7.8/32", "8.8.8.0/24", "2001:db8:abcd::/64"} {
		if !gotPrefixes[want] {
			t.Errorf("missing normalized prefix %s in %+v", want, gotPrefixes)
		}
	}
}

func TestIPBlockCRUDCascadeAndUnsupportedNodes(t *testing.T) {
	srv, st, _ := newTestServerWithOpts(t, nil, server.WithIPBlockDebounce(20*time.Millisecond))
	ctx := context.Background()

	n1, err := st.CreateNodeWithRegion(ctx, "Node-New", "198.51.100.1", "JP", auth.HashToken("tok-1"), "")
	if err != nil {
		t.Fatalf("create n1: %v", err)
	}
	if err := st.UpdateNodeCapabilities(ctx, n1.ID, []string{wire.CapIPBlock}); err != nil {
		t.Fatalf("update n1 capabilities: %v", err)
	}
	n2, err := st.CreateNodeWithRegion(ctx, "Node-Old", "198.51.100.2", "US", auth.HashToken("tok-2"), "")
	if err != nil {
		t.Fatalf("create n2: %v", err)
	}

	cookie := loginAdminAtPath(t, srv, "")

	// GET /api/ip-blocks/settings 必须包含 unsupported_nodes，且仅包含不支持 ip.block.v1 的节点
	rec := doIPBlockJSONReq(t, srv, http.MethodGet, "/api/ip-blocks/settings", cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get settings: %d %s", rec.Code, rec.Body.String())
	}
	var setResp struct {
		UnsupportedNodes []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"unsupported_nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &setResp); err != nil {
		t.Fatalf("unmarshal settings: %v", err)
	}
	if len(setResp.UnsupportedNodes) != 1 || setResp.UnsupportedNodes[0].ID != n2.ID {
		t.Fatalf("expected unsupported_nodes=[Node-Old], got %+v", setResp.UnsupportedNodes)
	}

	// 创建仅作用于 n2 的屏蔽条目
	rec = doIPBlockJSONReq(t, srv, http.MethodPost, "/api/ip-blocks", cookie, map[string]any{
		"prefixes": []string{"9.9.9.9"},
		"node_ids": []int64{n2.ID},
		"remark":   "only-n2",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create node-scoped block: %d %s", rec.Code, rec.Body.String())
	}
	var createResp struct {
		Items []store.IPBlock `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createResp)
	blkID := createResp.Items[0].ID
	if createResp.Items[0].AllNodes {
		t.Fatalf("expected all_nodes=false")
	}

	// 删除 n2 后，级联删除 ip_block_nodes，但该条目的 all_nodes 绝不能变成 true！
	if err := st.DeleteNode(ctx, n2.ID); err != nil {
		t.Fatalf("delete n2: %v", err)
	}
	afterDel, err := st.GetIPBlock(ctx, blkID)
	if err != nil {
		t.Fatalf("get ip block after node delete: %v", err)
	}
	if afterDel.AllNodes {
		t.Fatalf("deleting referenced node must NOT turn all_nodes into true")
	}
	if len(afterDel.NodeIDs) != 0 {
		t.Fatalf("expected empty node_ids after cascade delete, got %+v", afterDel.NodeIDs)
	}
	activeForN1, err := st.ListActiveIPBlocksForNode(ctx, n1.ID, store.Now())
	if err != nil {
		t.Fatalf("list active for n1: %v", err)
	}
	if len(activeForN1) != 0 {
		t.Fatalf("orphaned node-scoped block must not match n1, got %+v", activeForN1)
	}

	// PATCH 禁用并修改备注
	disabled := false
	newRemark := "updated"
	rec = doIPBlockJSONReq(t, srv, http.MethodPatch, "/api/ip-blocks/"+itoa64(blkID), cookie, map[string]any{
		"enabled": disabled,
		"remark":  newRemark,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch ip block: %d %s", rec.Code, rec.Body.String())
	}

	// GET status=disabled 筛选
	rec = doIPBlockJSONReq(t, srv, http.MethodGet, "/api/ip-blocks?status=disabled&q=updated", cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list disabled: %d %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Items []store.IPBlock `json:"items"`
		Total int             `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if listResp.Total != 1 || len(listResp.Items) != 1 || listResp.Items[0].ID != blkID {
		t.Fatalf("unexpected filtered list: %+v", listResp)
	}

	// batch-delete -> 204
	rec = doIPBlockJSONReq(t, srv, http.MethodPost, "/api/ip-blocks/batch-delete", cookie, map[string]any{
		"ids": []int64{blkID},
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("batch-delete: want 204, got %d", rec.Code)
	}

	// 校验审计日志记录了 create / update / delete / settings
	logs, err := st.ListAuditLogs(ctx, 50, 0)
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	actions := map[string]bool{}
	for _, l := range logs {
		actions[l.Action] = true
	}
	for _, want := range []string{"ip_block.create", "ip_block.update", "ip_block.delete"} {
		if !actions[want] {
			t.Errorf("missing audit action %s in %+v", want, actions)
		}
	}
}

func TestIPBlockPushCoalesceReportAndAutoBan(t *testing.T) {
	var nowSec atomic.Int64
	nowSec.Store(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).Unix())
	nowFn := func() time.Time { return time.Unix(nowSec.Load(), 0) }

	emitter := &ipBlockAlertCapture{}
	alerts.SetDefault(emitter)
	t.Cleanup(func() { alerts.SetDefault(nil) })

	srv, st, _ := newTestServerWithOpts(t, nil,
		server.WithIPBlockNow(nowFn),
		server.WithIPBlockDebounce(50*time.Millisecond),
	)
	ctx := context.Background()

	// 创建节点并记录初始 revision
	rawToken := "agent-tok-ib1"
	node, err := st.CreateNodeWithRegion(ctx, "Edge-JP", "198.51.100.30", "JP", auth.HashToken(rawToken), "")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	initRev := node.Revision

	// 启动测试 HTTP 服务并建立真实 Agent WebSocket 连接
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	conn, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + rawToken}},
	})
	if err != nil {
		t.Fatalf("dial agent ws: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	// 发送 Hello（声明 ip.block.v1）及首条心跳进入在线态
	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "1.0.0",
		ProtocolVersion: wire.ProtocolVersion,
		Capabilities:    []string{wire.CapIPBlock},
	})
	if err := conn.Write(ctx, websocket.MessageText, helloBytes); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{
		Time: time.Now().Unix(),
	})
	if err := conn.Write(ctx, websocket.MessageText, hbBytes); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}

	// 读取初始下发的 ip_block.apply
	applies := make(chan wire.IPBlockApply, 16)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			env, err := wire.Decode(data)
			if err != nil {
				continue
			}
			if env.Type == wire.TypeIPBlockApply {
				if ap, err := wire.DecodeData[wire.IPBlockApply](env); err == nil {
					applies <- ap
				}
			}
		}
	}()

	var firstApply wire.IPBlockApply
	select {
	case firstApply = <-applies:
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for initial ip_block.apply on agent online")
	}
	if firstApply.Revision <= 0 {
		t.Fatalf("expected positive revision, got %d", firstApply.Revision)
	}

	cookie := loginAdminAtPath(t, srv, "")

	// 1. 开启自动封禁并快速连续写入 3 条屏蔽，验证合并推送与 revision 单调递增
	rec := doIPBlockJSONReq(t, srv, http.MethodPut, "/api/ip-blocks/settings", cookie, map[string]any{
		"auto_mode":      "enforce",
		"fail_threshold": 5,
		"scan_ports":     3,
		"window_min":     10,
		"ban_min":        60,
		"auto_scope":     "node",
		"known_ip_days":  30,
		"ipv6_prefix":    64,
		"whitelist":      []string{"198.51.100.200/32"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable auto_ban: %d %s", rec.Code, rec.Body.String())
	}
	rec1 := doIPBlockJSONReq(t, srv, http.MethodPost, "/api/ip-blocks", cookie, map[string]any{"prefixes": []string{"1.1.1.1"}})
	rec2 := doIPBlockJSONReq(t, srv, http.MethodPost, "/api/ip-blocks", cookie, map[string]any{"prefixes": []string{"2.2.2.2"}})
	if rec1.Code != http.StatusOK || rec2.Code != http.StatusOK {
		t.Fatalf("create blocks failed: %d / %d", rec1.Code, rec2.Code)
	}
	var c1 struct {
		Items []store.IPBlock `json:"items"`
	}
	_ = json.Unmarshal(rec1.Body.Bytes(), &c1)
	manualBlockID := c1.Items[0].ID

	// 高负载下 3 次 HTTP 写入可能跨越去抖窗口产生 1–3 次推送，持续等待直至收到含 2 条规则且 AutoWatch=true 的推送，同时校验每次推送 revision 严格单调递增
	prevRev := firstApply.Revision
	var coalesced wire.IPBlockApply
	coalesceDeadline := time.After(15 * time.Second)
	for {
		select {
		case ap := <-applies:
			if ap.Revision <= prevRev {
				t.Fatalf("expected monotonic revision > %d, got %d", prevRev, ap.Revision)
			}
			prevRev = ap.Revision
			coalesced = ap
			if ap.AutoWatch && len(ap.Entries) == 2 {
				goto coalescedReady
			}
		case <-coalesceDeadline:
			t.Fatalf("timed out waiting for coalesced ip_block.apply with auto_watch=true and 2 entries (last: %+v)", coalesced)
		}
	}
coalescedReady:

	// 验证 nodes.revision 未被 bump
	reloadedNode, err := st.GetNode(ctx, node.ID)
	if err != nil {
		t.Fatalf("get node: %v", err)
	}
	if reloadedNode.Revision != initRev {
		t.Fatalf("ip_block push must NOT bump node config revision: want %d, got %d", initRev, reloadedNode.Revision)
	}

	// 2. Agent 上报 ip_block.report：包含命中计数 + 多种认证失败（私网、24h 内有 LastOK、已有手动条目、真正恶意公网 IP）
	repBytes, _ := wire.Encode(wire.TypeIPBlockReport, "", wire.IPBlockReport{
		Time: nowSec.Load(),
		Hits: []wire.IPBlockHit{
			{EntryID: manualBlockID, Count: 7, LastSeen: nowSec.Load()},
		},
		Failures: []wire.IPBlockAuthFails{
			{IP: "10.0.0.5", Count: 50, Ports: []int{443}},                              // 私网 -> 跳过
			{IP: "8.8.4.4", Count: 50, Ports: []int{443}, LastOK: nowSec.Load() - 3600}, // 24h 内成功过 -> 跳过
			{IP: "1.1.1.1", Count: 50, Ports: []int{443}},                               // 已有手动条目 -> 不覆盖
			{IP: "45.33.32.156", Count: 6, Ports: []int{443, 8443}},                     // 超过 fail_threshold(5) -> 自动封禁
			{IP: "45.33.32.157", Count: 3, Ports: []int{10001, 10002, 10003}},           // 超过 scan_ports(3) -> 自动封禁
		},
	})
	if err := conn.Write(ctx, websocket.MessageText, repBytes); err != nil {
		t.Fatalf("write ip_block.report: %v", err)
	}

	// 等待自动封禁触发的新推送（跳过之前残留的合并推送）
	var autoApply wire.IPBlockApply
	deadline := time.After(15 * time.Second)
	for {
		select {
		case ap := <-applies:
			if ap.Revision <= coalesced.Revision {
				t.Fatalf("revision must be monotonically increasing: prev=%d got=%d", coalesced.Revision, ap.Revision)
			}
			coalesced = ap
			if len(ap.Entries) == 4 {
				autoApply = ap
			}
		case <-deadline:
			t.Fatalf("timed out waiting for auto-ban ip_block.apply with 4 entries (last had %d: %+v)", len(coalesced.Entries), coalesced.Entries)
		}
		if len(autoApply.Entries) == 4 {
			break
		}
	}

	// 验证命中计数累加与手动条目未被覆盖
	b1, err := st.GetIPBlock(ctx, manualBlockID)
	if err != nil {
		t.Fatalf("get manual block: %v", err)
	}
	if b1.HitCount != 7 || b1.Source != store.IPBlockSourceManual {
		t.Fatalf("expected hit_count=7 and source=manual, got %+v", b1)
	}

	// 验证自动封禁条目、reason、events 与告警事件
	autoBlk, err := st.GetIPBlockByPrefix(ctx, "45.33.32.156/32")
	if err != nil {
		t.Fatalf("get auto block: %v", err)
	}
	if autoBlk.Source != store.IPBlockSourceAuto || autoBlk.AllNodes || !strings.Contains(autoBlk.Reason, "Edge-JP") {
		t.Fatalf("unexpected auto block: %+v", autoBlk)
	}
	if _, err := st.GetIPBlockByPrefix(ctx, "10.0.0.5/32"); err == nil {
		t.Fatalf("private IP 10.0.0.5 must not be auto-banned")
	}
	if _, err := st.GetIPBlockByPrefix(ctx, "8.8.4.4/32"); err == nil {
		t.Fatalf("IP with recent LastOK must not be auto-banned")
	}

	evs, _, err := st.ListEvents(ctx, store.EventFilter{Type: store.EventIPBlockAutoBan, Limit: 10})
	if err != nil || len(evs) < 2 {
		t.Fatalf("expected >=2 auto-ban events, got %d (err=%v)", len(evs), err)
	}
	emitted := emitter.snapshot()
	foundAlert := false
	for _, e := range emitted {
		if e.Type == alerts.EventIPBlockAutoBan {
			foundAlert = true
			break
		}
	}
	if !foundAlert {
		t.Fatalf("expected EventIPBlockAutoBan alert emitted")
	}

	// 3. 验证过期超过 30 天的 auto 条目清理（不删手动条目）
	oldExp := nowSec.Load() - 31*86400
	_, _, _, err = st.UpsertIPBlock(store.WithoutHistory(ctx), store.IPBlock{
		Prefix:    "45.33.32.200/32",
		Source:    store.IPBlockSourceAuto,
		AllNodes:  true,
		Enabled:   true,
		ExpiresAt: oldExp,
	}, false)
	if err != nil {
		t.Fatalf("insert old auto block: %v", err)
	}
	cleaned, err := st.CleanupExpiredAutoIPBlocks(ctx, nowSec.Load()-30*86400)
	if err != nil || cleaned != 1 {
		t.Fatalf("expected cleanup=1, got %d (err=%v)", cleaned, err)
	}
	if _, err := st.GetIPBlock(ctx, manualBlockID); err != nil {
		t.Fatalf("manual block should not be deleted by auto cleanup: %v", err)
	}

	_ = conn.Close(websocket.StatusNormalClosure, "bye")
	<-readDone
}

func itoa64(v int64) string {
	return json.Number(strings.TrimSpace(string(mustJSON(v)))).String()
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestIPBlockConcurrentPushMonotonicity(t *testing.T) {
	srv, st, _ := newTestServerWithOpts(t, nil, server.WithIPBlockDebounce(5*time.Millisecond))
	ctx := context.Background()

	rawToken := "agent-tok-concurrent"
	node, err := st.CreateNodeWithRegion(ctx, "Edge-Conc", "198.51.100.40", "JP", auth.HashToken(rawToken), "")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + rawToken}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "1.0.0",
		ProtocolVersion: wire.ProtocolVersion,
		Capabilities:    []string{wire.CapIPBlock},
	})
	_ = conn.Write(ctx, websocket.MessageText, helloBytes)
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Time: time.Now().Unix()})
	_ = conn.Write(ctx, websocket.MessageText, hbBytes)

	applies := make(chan wire.IPBlockApply, 128)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			env, err := wire.Decode(data)
			if err == nil && env.Type == wire.TypeIPBlockApply {
				if ap, derr := wire.DecodeData[wire.IPBlockApply](env); derr == nil {
					applies <- ap
				}
			}
		}
	}()

	select {
	case <-applies:
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for initial apply")
	}

	cookie := loginAdminAtPath(t, srv, "")

	// 并发写入只增不减的屏蔽条目，同时触发多次推送
	var wg sync.WaitGroup
	for i := 1; i <= 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ip := "45.33.33." + itoa64(int64(idx))
			rec := doIPBlockJSONReq(t, srv, http.MethodPost, "/api/ip-blocks", cookie, map[string]any{
				"prefixes": []string{ip},
				"node_ids": []int64{node.ID},
			})
			if rec.Code != http.StatusOK {
				t.Errorf("concurrent create %s: %d %s", ip, rec.Code, rec.Body.String())
			}
		}(i)
	}
	wg.Wait()

	var lastRev int64
	var lastCount int
	deadline := time.After(15 * time.Second)
	for {
		select {
		case ap := <-applies:
			if ap.Revision <= lastRev {
				t.Fatalf("non-monotonic revision: prev=%d got=%d", lastRev, ap.Revision)
			}
			if len(ap.Entries) < lastCount {
				t.Fatalf("stale snapshot with higher revision: prevCount=%d gotCount=%d rev=%d", lastCount, len(ap.Entries), ap.Revision)
			}
			lastRev = ap.Revision
			lastCount = len(ap.Entries)
			if lastCount == 12 {
				_ = conn.Close(websocket.StatusNormalClosure, "ok")
				<-readDone
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for 12 entries (got %d)", lastCount)
		}
	}
}

func TestIPBlockRevisionPersistenceClockRollbackAndRestore(t *testing.T) {
	var nowSec atomic.Int64
	baseTime := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC).Unix()
	nowSec.Store(baseTime)
	nowFn := func() time.Time { return time.Unix(nowSec.Load(), 0) }

	srv, st, _ := newTestServerWithOpts(t, nil,
		server.WithIPBlockNow(nowFn),
		server.WithIPBlockDebounce(10*time.Millisecond),
	)
	ctx := context.Background()

	rawToken := "agent-tok-rev"
	_, err := st.CreateNodeWithRegion(ctx, "Edge-Rev", "198.51.100.41", "JP", auth.HashToken(rawToken), "")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + rawToken}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "1.0.0",
		ProtocolVersion: wire.ProtocolVersion,
		Capabilities:    []string{wire.CapIPBlock},
	})
	_ = conn.Write(ctx, websocket.MessageText, helloBytes)
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Time: time.Now().Unix()})
	_ = conn.Write(ctx, websocket.MessageText, hbBytes)

	applies := make(chan wire.IPBlockApply, 16)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			env, err := wire.Decode(data)
			if err == nil && env.Type == wire.TypeIPBlockApply {
				if ap, derr := wire.DecodeData[wire.IPBlockApply](env); derr == nil {
					applies <- ap
				}
			}
		}
	}()

	var rev1 int64
	select {
	case ap := <-applies:
		rev1 = ap.Revision
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for rev1")
	}

	// 验证已持久化且未产生配置历史记录
	savedRev := st.LoadIPBlockRevision(ctx)
	if savedRev < rev1 {
		t.Fatalf("expected persisted revision >= %d, got %d", rev1, savedRev)
	}
	hist, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{ObjectType: "setting", Limit: 50})
	if err != nil {
		t.Fatalf("list config history: %v", err)
	}
	for _, h := range hist {
		if strings.Contains(string(h.AfterJSON), store.SettingIPBlockRevision) {
			t.Fatalf("ip_block_revision persistence must not create config_history entries")
		}
	}

	// 模拟时钟回拨 1 天 + 恢复旧备份（DB 中存了更小的 revision）
	nowSec.Store(baseTime - 86400)
	if err := st.SaveIPBlockRevision(ctx, 100); err != nil {
		t.Fatalf("simulate older db rev: %v", err)
	}
	srv.OnDatabaseRestored(ctx)

	select {
	case ap := <-applies:
		if ap.Revision <= rev1 {
			t.Fatalf("revision must remain strictly monotonic after clock rollback & old backup restore: prev=%d got=%d", rev1, ap.Revision)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for post-restore apply")
	}

	_ = conn.Close(websocket.StatusNormalClosure, "done")
	<-readDone
}

func TestIPBlockAutoBanSkipsOnlineIPAndUsesMasterTime(t *testing.T) {
	var nowSec atomic.Int64
	nowSec.Store(time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC).Unix())
	nowFn := func() time.Time { return time.Unix(nowSec.Load(), 0) }

	srv, st, h := newTestServerWithOpts(t, nil,
		server.WithIPBlockNow(nowFn),
		server.WithIPBlockDebounce(20*time.Millisecond),
	)
	ctx := context.Background()

	// 创建两个节点与一个用户：来源 IP 45.33.32.160 在节点 B 上在线
	tokA := "agent-tok-a"
	nodeA, err := st.CreateNodeWithRegion(ctx, "Node-A", "198.51.100.51", "JP", auth.HashToken(tokA), "")
	if err != nil {
		t.Fatalf("create node A: %v", err)
	}
	nodeB, err := st.CreateNodeWithRegion(ctx, "Node-B", "198.51.100.52", "US", auth.HashToken("agent-tok-b"), "")
	if err != nil {
		t.Fatalf("create node B: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{
		Name:     "active-user",
		UUID:     "uuid-1",
		SubToken: "sub-1",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: nodeB.ID, Tag: "s5-b", Name: "s5-b", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{}`, AllUsers: true, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create inbound on nodeB: %v", err)
	}
	// 在节点 B 上报该用户的活跃在线 IP 45.33.32.160
	h.RecordOnlineIPReport(ctx, nodeB.ID, wire.OnlineIPReport{
		Time: time.Now().Unix(),
		Users: []wire.OnlineIPUserReport{
			{UserID: user.ID, IPs: []string{"45.33.32.160"}},
		},
	})

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + tokA}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "1.0.0",
		ProtocolVersion: wire.ProtocolVersion,
		Capabilities:    []string{wire.CapIPBlock},
	})
	_ = conn.Write(ctx, websocket.MessageText, helloBytes)
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Time: time.Now().Unix()})
	_ = conn.Write(ctx, websocket.MessageText, hbBytes)

	applies := make(chan wire.IPBlockApply, 16)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			env, err := wire.Decode(data)
			if err == nil && env.Type == wire.TypeIPBlockApply {
				if ap, derr := wire.DecodeData[wire.IPBlockApply](env); derr == nil {
					applies <- ap
				}
			}
		}
	}()
	select {
	case <-applies:
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for initial apply")
	}

	cookie := loginAdminAtPath(t, srv, "")
	rec := doIPBlockJSONReq(t, srv, http.MethodPut, "/api/ip-blocks/settings", cookie, map[string]any{
		"auto_mode":      "enforce",
		"fail_threshold": 5,
		"scan_ports":     3,
		"window_min":     10,
		"ban_min":        60,
		"auto_scope":     "all",
		"known_ip_days":  30,
		"ipv6_prefix":    64,
		"whitelist":      []string{},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable auto_scope=all: %d %s", rec.Code, rec.Body.String())
	}

	// Agent A 上报：时钟慢 1 小时（now - 3600），包含节点 B 在线 IP（应跳过）和真正恶意 IP（应触发封禁）
	repBytes, _ := wire.Encode(wire.TypeIPBlockReport, "", wire.IPBlockReport{
		Time: nowSec.Load() - 3600,
		Failures: []wire.IPBlockAuthFails{
			{IP: "45.33.32.160", Count: 20, Ports: []int{443}}, // 在节点 B 在线 -> 跳过
			{IP: "45.33.32.161", Count: 6, Ports: []int{443}},  // Agent 时钟慢 1h，主控用接收时间仍应触发
		},
	})
	_ = conn.Write(ctx, websocket.MessageText, repBytes)

	deadline := time.After(15 * time.Second)
	for {
		if _, err := st.GetIPBlockByPrefix(ctx, "45.33.32.161/32"); err == nil {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("expected 45.33.32.161/32 to be auto-banned even when agent clock is 1h slow (nodeA=%d)", nodeA.ID)
		case <-time.After(30 * time.Millisecond):
		}
	}

	if _, err := st.GetIPBlockByPrefix(ctx, "45.33.32.160/32"); err == nil {
		t.Fatalf("online source IP 45.33.32.160 on node B must NOT be auto-banned")
	}

	_ = conn.Close(websocket.StatusNormalClosure, "done")
	<-readDone
}

func TestIPBlockPatchProtectedCheck(t *testing.T) {
	srv, _, _ := newTestServerWithOpts(t, nil, server.WithIPBlockDebounce(20*time.Millisecond))
	cookie := loginAdminAtPath(t, srv, "")

	// 先添加 9.9.9.9
	rec := doIPBlockJSONReq(t, srv, http.MethodPost, "/api/ip-blocks", cookie, map[string]any{
		"prefixes": []string{"9.9.9.9"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create 9.9.9.9: %d %s", rec.Code, rec.Body.String())
	}
	var cResp struct {
		Items []store.IPBlock `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cResp)
	blkID := cResp.Items[0].ID

	// 随后把 9.9.9.9/32 加入白名单
	rec = doIPBlockJSONReq(t, srv, http.MethodPut, "/api/ip-blocks/settings", cookie, map[string]any{
		"auto_mode":      "off",
		"fail_threshold": 20,
		"scan_ports":     8,
		"window_min":     10,
		"ban_min":        60,
		"auto_scope":     "node",
		"known_ip_days":  30,
		"ipv6_prefix":    64,
		"whitelist":      []string{"9.9.9.9/32"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("add whitelist: %d %s", rec.Code, rec.Body.String())
	}

	// 禁用冲突条目必须允许
	rec = doIPBlockJSONReq(t, srv, http.MethodPatch, "/api/ip-blocks/"+itoa64(blkID), cookie, map[string]any{
		"enabled": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("disable conflicting entry should succeed: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 重新启用冲突条目必须返回 409 protected_ip
	rec = doIPBlockJSONReq(t, srv, http.MethodPatch, "/api/ip-blocks/"+itoa64(blkID), cookie, map[string]any{
		"enabled": true,
	})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"protected_ip"`) {
		t.Fatalf("re-enabling protected entry: want 409 protected_ip, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestIPBlockV2SettingsAndLegacyCompat(t *testing.T) {
	srv, st, _ := newTestServerWithOpts(t, nil, server.WithIPBlockDebounce(20*time.Millisecond))
	ctx := context.Background()

	// 模拟旧库中的 auto_enabled: true -> 读取为 auto_mode: "enforce"，并补默认值 known_ip_days=30, ipv6_prefix=64
	if err := st.SetSetting(ctx, store.SettingIPBlockSettings, `{"auto_enabled":true,"fail_threshold":15,"scan_ports":5,"window_min":10,"ban_min":30,"auto_scope":"node","whitelist":[]}`); err != nil {
		t.Fatalf("seed legacy setting: %v", err)
	}
	loaded := st.LoadIPBlockSettings(ctx)
	if loaded.AutoMode != store.IPBlockAutoModeEnforce || loaded.KnownIPDays != 30 || loaded.IPv6Prefix != 64 {
		t.Fatalf("unexpected legacy load: %+v", loaded)
	}

	cookie := loginAdminAtPath(t, srv, "")
	// 非法参数被拒绝
	for _, bad := range []map[string]any{
		{"auto_mode": "invalid", "fail_threshold": 20, "scan_ports": 8, "window_min": 10, "ban_min": 60, "auto_scope": "node", "known_ip_days": 30, "ipv6_prefix": 64},
		{"auto_mode": "observe", "fail_threshold": 20, "scan_ports": 8, "window_min": 10, "ban_min": 60, "auto_scope": "node", "known_ip_days": 91, "ipv6_prefix": 64},
		{"auto_mode": "observe", "fail_threshold": 20, "scan_ports": 8, "window_min": 10, "ban_min": 60, "auto_scope": "node", "known_ip_days": 30, "ipv6_prefix": 48},
	} {
		rec := doIPBlockJSONReq(t, srv, http.MethodPut, "/api/ip-blocks/settings", cookie, bad)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("bad settings %+v: want 400, got %d (%s)", bad, rec.Code, rec.Body.String())
		}
	}

	// 合法设置（含 known_ip_days=0）保存成功
	rec := doIPBlockJSONReq(t, srv, http.MethodPut, "/api/ip-blocks/settings", cookie, map[string]any{
		"auto_mode":      "observe",
		"fail_threshold": 20,
		"scan_ports":     8,
		"window_min":     10,
		"ban_min":        60,
		"auto_scope":     "node",
		"known_ip_days":  0,
		"ipv6_prefix":    128,
		"whitelist":      []string{},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put valid v2 settings: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"auto_enabled"`) {
		t.Errorf("response should not contain legacy auto_enabled field: %s", rec.Body.String())
	}
}

func TestIPBlockV2ObserveKnownUserAndCandidatesAPI(t *testing.T) {
	var nowSec atomic.Int64
	nowSec.Store(time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC).Unix())
	nowFn := func() time.Time { return time.Unix(nowSec.Load(), 0) }

	emitter := &ipBlockAlertCapture{}
	alerts.SetDefault(emitter)
	t.Cleanup(func() { alerts.SetDefault(nil) })

	srv, st, h := newTestServerWithOpts(t, nil,
		server.WithIPBlockNow(nowFn),
		server.WithIPBlockDebounce(20*time.Millisecond),
	)
	ctx := context.Background()

	tok := "agent-tok-ib2-obs"
	node, err := st.CreateNodeWithRegion(ctx, "Edge-Obs", "198.51.100.60", "JP", auth.HashToken(tok), "")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{Name: "alice", UUID: "uuid-a", SubToken: "sub-a", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 通过在线 IP 上报写入 known_client_ips（45.33.32.170），并随后清理内存在线态以模拟用户已离线超过 24 小时
	h.RecordOnlineIPReport(ctx, node.ID, wire.OnlineIPReport{
		Time: nowSec.Load(),
		Users: []wire.OnlineIPUserReport{
			{UserID: user.ID, IPs: []string{"45.33.32.170"}},
		},
	})
	// 覆盖 known_client_ips 时间到 nowSec（因 hub 内部用 time.Now），确保落在 known_ip_days 窗口内
	if err := st.UpsertKnownClientIPsBatch(ctx, []store.KnownClientIPRecord{
		{IP: "45.33.32.170", UserID: user.ID, LastSeen: nowSec.Load() - 3*86400},
	}); err != nil {
		t.Fatalf("upsert known ip: %v", err)
	}
	// 清空 hub 内存在线态，确保接下来的保护完全来自 known_client_ips
	h.KickAll()

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + tok}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "1.0.0",
		ProtocolVersion: wire.ProtocolVersion,
		Capabilities:    []string{wire.CapIPBlock},
	})
	_ = conn.Write(ctx, websocket.MessageText, helloBytes)
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Time: time.Now().Unix()})
	_ = conn.Write(ctx, websocket.MessageText, hbBytes)

	applies := make(chan wire.IPBlockApply, 16)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			env, err := wire.Decode(data)
			if err == nil && env.Type == wire.TypeIPBlockApply {
				if ap, derr := wire.DecodeData[wire.IPBlockApply](env); derr == nil {
					applies <- ap
				}
			}
		}
	}()
	select {
	case <-applies:
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for initial apply")
	}

	cookie := loginAdminAtPath(t, srv, "")

	// 1. 开启 observe 模式：auto_watch 应为 true
	rec := doIPBlockJSONReq(t, srv, http.MethodPut, "/api/ip-blocks/settings", cookie, map[string]any{
		"auto_mode":      "observe",
		"fail_threshold": 5,
		"scan_ports":     3,
		"window_min":     10,
		"ban_min":        60,
		"auto_scope":     "node",
		"known_ip_days":  30,
		"ipv6_prefix":    64,
		"whitelist":      []string{},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("set observe mode: %d %s", rec.Code, rec.Body.String())
	}
	select {
	case ap := <-applies:
		if !ap.AutoWatch {
			t.Fatalf("observe mode must set auto_watch=true")
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for observe apply")
	}

	// 2. 上报未知 IP 45.33.32.171 与已知用户 IP 45.33.32.170 的失败
	for round := 0; round < 2; round++ {
		repBytes, _ := wire.Encode(wire.TypeIPBlockReport, "", wire.IPBlockReport{
			Time: nowSec.Load(),
			Failures: []wire.IPBlockAuthFails{
				{IP: "45.33.32.171", Count: 6, Ports: []int{443}},
				{IP: "45.33.32.170", Count: 6, Ports: []int{443}},
			},
		})
		_ = conn.Write(ctx, websocket.MessageText, repBytes)
		time.Sleep(150 * time.Millisecond)
	}

	// 等待候选入库且 trigger_count 合并累加为 2
	var candList struct {
		Items []store.IPBlockCandidate `json:"items"`
		Total int                      `json:"total"`
	}
	deadline := time.After(15 * time.Second)
	for {
		rec = doIPBlockJSONReq(t, srv, http.MethodGet, "/api/ip-blocks/candidates?page=1&page_size=20", cookie, nil)
		if rec.Code == http.StatusOK {
			_ = json.Unmarshal(rec.Body.Bytes(), &candList)
			if candList.Total == 2 && candList.Items[0].TriggerCount >= 2 {
				break
			}
		}
		select {
		case <-deadline:
			t.Fatalf("expected 2 merged candidates with trigger_count>=2, got %+v", candList)
		case <-time.After(30 * time.Millisecond):
		}
	}

	// 验证 observe 模式下两条均未写入 ip_blocks，且未发送告警
	if _, err := st.GetIPBlockByPrefix(ctx, "45.33.32.171/32"); err == nil {
		t.Fatalf("observe mode must NOT write ip_blocks")
	}
	if _, err := st.GetIPBlockByPrefix(ctx, "45.33.32.170/32"); err == nil {
		t.Fatalf("known user IP must NOT be auto-banned")
	}
	if len(emitter.snapshot()) != 0 {
		t.Fatalf("observe mode must NOT emit alerts, got %+v", emitter.snapshot())
	}

	byPrefix := map[string]store.IPBlockCandidate{}
	for _, c := range candList.Items {
		byPrefix[c.Prefix] = c
	}
	if byPrefix["45.33.32.171/32"].Verdict != store.CandidateVerdictWouldBlock {
		t.Fatalf("expected would_block for 45.33.32.171/32, got %+v", byPrefix["45.33.32.171/32"])
	}
	ku := byPrefix["45.33.32.170/32"]
	if ku.Verdict != store.CandidateVerdictKnownUser || len(ku.Users) != 1 || ku.Users[0].Name != "alice" {
		t.Fatalf("expected known_user with alice for 45.33.32.170/32, got %+v", ku)
	}

	// 3. 切到 enforce 模式：已知用户 IP 仍不封（仍记 known_user 候选），但手动添加已知用户 IP 必须成功
	rec = doIPBlockJSONReq(t, srv, http.MethodPut, "/api/ip-blocks/settings", cookie, map[string]any{
		"auto_mode":      "enforce",
		"fail_threshold": 5,
		"scan_ports":     3,
		"window_min":     10,
		"ban_min":        60,
		"auto_scope":     "node",
		"known_ip_days":  30,
		"ipv6_prefix":    64,
		"whitelist":      []string{},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("set enforce mode: %d %s", rec.Code, rec.Body.String())
	}
	repBytes, _ := wire.Encode(wire.TypeIPBlockReport, "", wire.IPBlockReport{
		Time: nowSec.Load(),
		Failures: []wire.IPBlockAuthFails{
			{IP: "45.33.32.170", Count: 10, Ports: []int{443}},
		},
	})
	_ = conn.Write(ctx, websocket.MessageText, repBytes)
	time.Sleep(200 * time.Millisecond)
	if _, err := st.GetIPBlockByPrefix(ctx, "45.33.32.170/32"); err == nil {
		t.Fatalf("known user IP must NOT be auto-banned in enforce mode")
	}

	// 手动屏蔽已知用户 IP 不受影响
	rec = doIPBlockJSONReq(t, srv, http.MethodPost, "/api/ip-blocks", cookie, map[string]any{
		"prefixes": []string{"45.33.32.170"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("manual block of known user IP should succeed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. DELETE 单条候选与清空候选（204 + 审计日志）
	rec = doIPBlockJSONReq(t, srv, http.MethodDelete, "/api/ip-blocks/candidates/"+itoa64(ku.ID), cookie, map[string]any{})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete candidate: want 204, got %d", rec.Code)
	}
	rec = doIPBlockJSONReq(t, srv, http.MethodDelete, "/api/ip-blocks/candidates", cookie, map[string]any{})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("clear candidates: want 204, got %d", rec.Code)
	}
	logs, _ := st.ListAuditLogs(ctx, 50, 0)
	acts := map[string]bool{}
	for _, l := range logs {
		acts[l.Action] = true
	}
	if !acts["ip_block.candidate_delete"] || !acts["ip_block.candidate_clear"] {
		t.Fatalf("missing candidate audit actions: %+v", acts)
	}

	_ = conn.Close(websocket.StatusNormalClosure, "done")
	<-readDone
}

func TestIPBlockV2IPv6Prefix64AndHitPackets(t *testing.T) {
	var nowSec atomic.Int64
	nowSec.Store(time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC).Unix())
	nowFn := func() time.Time { return time.Unix(nowSec.Load(), 0) }

	srv, st, h := newTestServerWithOpts(t, nil,
		server.WithIPBlockNow(nowFn),
		server.WithIPBlockDebounce(20*time.Millisecond),
	)
	ctx := context.Background()

	tok := "agent-tok-ib2-v6"
	node, err := st.CreateNodeWithRegion(ctx, "Edge-V6", "198.51.100.70", "JP", auth.HashToken(tok), "")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{Name: "bob", UUID: "uuid-b", SubToken: "sub-b", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: node.ID, Tag: "s5-v6", Name: "s5-v6", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 1080, SettingsJSON: `{}`, AllUsers: true, Enabled: true,
	}, nil); err != nil {
		t.Fatalf("create inbound on node: %v", err)
	}

	// 2001:db8:cafe:2::99 是 bob 的已知 IP；2001:db8:cafe:3::88 当前在线
	if err := st.UpsertKnownClientIPsBatch(ctx, []store.KnownClientIPRecord{
		{IP: "2001:db8:cafe:2::99", UserID: user.ID, LastSeen: nowSec.Load() - 86400},
	}); err != nil {
		t.Fatalf("seed known v6: %v", err)
	}
	h.RecordOnlineIPReport(ctx, node.ID, wire.OnlineIPReport{
		Time: time.Now().Unix(),
		Users: []wire.OnlineIPUserReport{
			{UserID: user.ID, IPs: []string{"2001:db8:cafe:3::88"}},
		},
	})

	cookie := loginAdminAtPath(t, srv, "")
	// 创建一条手动屏蔽用于验证 hit_count + hit_packets 累加
	rec := doIPBlockJSONReq(t, srv, http.MethodPost, "/api/ip-blocks", cookie, map[string]any{
		"prefixes": []string{"45.33.32.180"},
	})
	var cResp struct {
		Items []store.IPBlock `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cResp)
	blkID := cResp.Items[0].ID

	// 开启 enforce + ipv6_prefix=64
	rec = doIPBlockJSONReq(t, srv, http.MethodPut, "/api/ip-blocks/settings", cookie, map[string]any{
		"auto_mode":      "enforce",
		"fail_threshold": 5,
		"scan_ports":     3,
		"window_min":     10,
		"ban_min":        60,
		"auto_scope":     "node",
		"known_ip_days":  30,
		"ipv6_prefix":    64,
		"whitelist":      []string{},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable enforce v6 /64: %d %s", rec.Code, rec.Body.String())
	}

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + tok}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "1.0.0",
		ProtocolVersion: wire.ProtocolVersion,
		Capabilities:    []string{wire.CapIPBlock},
	})
	_ = conn.Write(ctx, websocket.MessageText, helloBytes)
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Time: time.Now().Unix()})
	_ = conn.Write(ctx, websocket.MessageText, hbBytes)

	// 上报命中（含 Packets）与多组 IPv6 认证失败：
	// - 2001:db8:cafe:1::10 (3次) + 2001:db8:cafe:1::20 (3次) -> 同 /64 聚合为 6 次 -> 自动封 2001:db8:cafe:1::/64
	// - 2001:db8:cafe:2::10 (6次) -> 同 /64 内 ::99 为已知用户 bob -> 不封，进 known_user 候选
	// - 2001:db8:cafe:3::10 (6次) -> 同 /64 内 ::88 当前在线 -> 跳过
	repBytes, _ := wire.Encode(wire.TypeIPBlockReport, "", wire.IPBlockReport{
		Time: nowSec.Load(),
		Hits: []wire.IPBlockHit{
			{EntryID: blkID, Count: 4, Packets: 55, LastSeen: nowSec.Load()},
		},
		Failures: []wire.IPBlockAuthFails{
			{IP: "2001:db8:cafe:1::10", Count: 3, Ports: []int{443}},
			{IP: "2001:db8:cafe:1::20", Count: 3, Ports: []int{443}},
			{IP: "2001:db8:cafe:2::10", Count: 6, Ports: []int{443}},
			{IP: "2001:db8:cafe:3::10", Count: 6, Ports: []int{443}},
		},
	})
	_ = conn.Write(ctx, websocket.MessageText, repBytes)

	deadline := time.After(15 * time.Second)
	var cands []store.IPBlockCandidate
	for {
		_, berr := st.GetIPBlockByPrefix(ctx, "2001:db8:cafe:1::/64")
		cands, _, _ = st.ListIPBlockCandidates(ctx, 1, 20)
		if berr == nil && len(cands) >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for 2001:db8:cafe:1::/64 block and cafe:2::/64 candidate (cands=%+v)", cands)
		case <-time.After(30 * time.Millisecond):
		}
	}

	// 验证 hit_count + hit_packets
	gotBlk, err := st.GetIPBlock(ctx, blkID)
	if err != nil || gotBlk.HitCount != 4 || gotBlk.HitPackets != 55 {
		t.Fatalf("expected hit_count=4 hit_packets=55, got %+v (err=%v)", gotBlk, err)
	}
	// 验证 cafe:2::/64 未封且进入 known_user 候选
	if _, err := st.GetIPBlockByPrefix(ctx, "2001:db8:cafe:2::/64"); err == nil {
		t.Fatalf("2001:db8:cafe:2::/64 has known user and must not be auto-banned")
	}
	if len(cands) != 1 || cands[0].Prefix != "2001:db8:cafe:2::/64" || cands[0].Verdict != store.CandidateVerdictKnownUser {
		t.Fatalf("expected known_user candidate for 2001:db8:cafe:2::/64, got %+v", cands)
	}
	// 验证 cafe:3::/64 因在线 IP 跳过
	if _, err := st.GetIPBlockByPrefix(ctx, "2001:db8:cafe:3::/64"); err == nil {
		t.Fatalf("2001:db8:cafe:3::/64 has online user and must not be auto-banned")
	}

	_ = conn.Close(websocket.StatusNormalClosure, "done")
}

func TestIPBlockV2KnownUserQueryErrorFailSafe(t *testing.T) {
	var nowSec atomic.Int64
	nowSec.Store(time.Date(2026, 8, 3, 12, 0, 0, 0, time.UTC).Unix())
	nowFn := func() time.Time { return time.Unix(nowSec.Load(), 0) }

	srv, st, _ := newTestServerWithOpts(t, nil,
		server.WithIPBlockNow(nowFn),
		server.WithIPBlockDebounce(20*time.Millisecond),
	)
	ctx := context.Background()

	tok := "agent-tok-ib2-err"
	if _, err := st.CreateNodeWithRegion(ctx, "Edge-Err", "198.51.100.75", "JP", auth.HashToken(tok), ""); err != nil {
		t.Fatalf("create node: %v", err)
	}

	cookie := loginAdminAtPath(t, srv, "")
	rec := doIPBlockJSONReq(t, srv, http.MethodPut, "/api/ip-blocks/settings", cookie, map[string]any{
		"auto_mode":      "enforce",
		"fail_threshold": 5,
		"scan_ports":     3,
		"window_min":     10,
		"ban_min":        60,
		"auto_scope":     "node",
		"known_ip_days":  30,
		"ipv6_prefix":    64,
		"whitelist":      []string{},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable enforce: %d %s", rec.Code, rec.Body.String())
	}

	// 删除 known_client_ips 表以模拟查询出错，验证 HandleReport 保守跳过不封禁
	if _, err := st.DB.ExecContext(ctx, `DROP TABLE known_client_ips`); err != nil {
		t.Fatalf("drop known_client_ips: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + tok}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		AgentVersion:    "1.0.0",
		ProtocolVersion: wire.ProtocolVersion,
		Capabilities:    []string{wire.CapIPBlock},
	})
	_ = conn.Write(ctx, websocket.MessageText, helloBytes)
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{Time: time.Now().Unix()})
	_ = conn.Write(ctx, websocket.MessageText, hbBytes)

	repBytes, _ := wire.Encode(wire.TypeIPBlockReport, "", wire.IPBlockReport{
		Time: nowSec.Load(),
		Failures: []wire.IPBlockAuthFails{
			{IP: "45.33.32.199", Count: 10, Ports: []int{443}},
		},
	})
	_ = conn.Write(ctx, websocket.MessageText, repBytes)
	time.Sleep(250 * time.Millisecond)

	if _, err := st.GetIPBlockByPrefix(ctx, "45.33.32.199/32"); err == nil {
		t.Fatalf("when FindKnownUsersForPrefix fails, auto-ban must fail-safe and skip blocking")
	}

	_ = conn.Close(websocket.StatusNormalClosure, "done")
}
