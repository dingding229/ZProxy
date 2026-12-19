package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestExtEntryAPIHistorySourceIPsAndStats(t *testing.T) {
	ctx := context.Background()
	srv, st, cookie := newIPLCTestServer(t)
	h := srv.hub

	doJSON := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 创建两台服务器：JP（落地）与 US（无关服务器）
	jp, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo JP", Address: "198.51.100.10", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create jp: %v", err)
	}
	us, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo US", Address: "198.51.100.40", TokenHash: "h2"})
	if err != nil {
		t.Fatalf("create us: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: jp.ID, Tag: "vless-jp", Name: "JP VLESS", Protocol: wire.ProtoVLESS,
		Listen: "::", Port: 443, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	// 1. POST 创建外部入口
	rr := doJSON(http.MethodPost, "/api/inbounds/"+strconv.FormatInt(inb.ID, 10)+"/ext-entries",
		`{"name":"Ext-NFT","host":"203.0.113.5","port":30001,"source_ips":"203.0.113.6","enabled":true,"remark":"test"}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create ext entry: status=%d body=%s", rr.Code, rr.Body.String())
	}
	var createResp struct {
		ExtEntry store.ExtEntry `json:"ext_entry"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode create resp: %v", err)
	}
	extID := createResp.ExtEntry.ID
	if extID <= 0 || createResp.ExtEntry.SubNodeID <= 0 {
		t.Fatalf("unexpected created ext entry: %+v", createResp.ExtEntry)
	}

	// 2. GET 入站外部入口列表
	rr = doJSON(http.MethodGet, "/api/inbounds/"+strconv.FormatInt(inb.ID, 10)+"/ext-entries", "")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "203.0.113.5") {
		t.Fatalf("list ext entries: status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 3. 来源 IP 排除：IP 封禁白名单、保护列表、订阅泄露本方 IP 集合均包含 host 与 source_ips
	allNodes, _ := st.ListNodes(ctx)
	extSrcs, err := st.ListEnabledExtEntrySourceIPs(ctx)
	if err != nil || len(extSrcs) != 1 || extSrcs[0].TargetNodeID != jp.ID {
		t.Fatalf("ListEnabledExtEntrySourceIPs: %+v err=%v", extSrcs, err)
	}
	allow := buildAllowList(st.LoadIPBlockSettings(ctx), allNodes, extSrcs...)
	hasHost, hasSrc := false, false
	for _, a := range allow {
		if strings.HasPrefix(a, "203.0.113.5/") {
			hasHost = true
		}
		if strings.HasPrefix(a, "203.0.113.6/") {
			hasSrc = true
		}
	}
	if !hasHost || !hasSrc {
		t.Fatalf("allowlist missing ext entry IPs: %v", allow)
	}
	det := newSubLeakDetector()
	nodeIPSet, err := det.buildNodeIPSet(ctx, st, nil)
	if err != nil {
		t.Fatalf("buildNodeIPSet: %v", err)
	}
	if _, ok := nodeIPSet["203.0.113.5"]; !ok {
		t.Fatalf("sub_leak nodeIPSet missing ext entry host 203.0.113.5")
	}
	if _, ok := nodeIPSet["203.0.113.6"]; !ok {
		t.Fatalf("sub_leak nodeIPSet missing ext entry source_ip 203.0.113.6")
	}

	// 在线 IP 统计：仅对目标服务器 JP 排除 203.0.113.5/203.0.113.6，对无关服务器 US 不排除
	usInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: us.ID, Tag: "vless-us", Name: "US VLESS", Protocol: wire.ProtoVLESS,
		Listen: "::", Port: 443, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create us inbound: %v", err)
	}
	allSNs, _ := st.ListSubNodes(ctx, store.SubNodeFilter{})
	var planSNIDs []int64
	for _, sn := range allSNs {
		if sn.InboundID == inb.ID || sn.InboundID == usInb.ID {
			planSNIDs = append(planSNIDs, sn.ID)
		}
	}
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "All", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1,
		SubNodeIDs: planSNIDs,
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	u, err := st.CreateUser(ctx, store.User{Name: "charlie", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u.ID, PlanID: plan.ID}, nil); err != nil {
		t.Fatalf("assign plan: %v", err)
	}
	h.InvalidateRelaySourceIPCache()
	h.RecordOnlineIPReport(ctx, jp.ID, wire.OnlineIPReport{
		Users: []wire.OnlineIPUserReport{{UserID: u.ID, IPs: []string{"203.0.113.5", "203.0.113.6", "192.0.2.99"}}},
	})
	jpIPs := h.ListUserOnlineIPs(ctx, u.ID)
	if len(jpIPs) != 1 || jpIPs[0].IP != "192.0.2.99" {
		t.Fatalf("expected JP to exclude 203.0.113.5/6 and keep only 192.0.2.99, got %+v", jpIPs)
	}
	h.RecordOnlineIPReport(ctx, us.ID, wire.OnlineIPReport{
		Users: []wire.OnlineIPUserReport{{UserID: u.ID, IPs: []string{"203.0.113.5"}}},
	})
	usIPs := h.ListUserOnlineIPs(ctx, u.ID)
	foundOnUS := false
	for _, item := range usIPs {
		if item.IP == "203.0.113.5" {
			foundOnUS = true
		}
	}
	if !foundOnUS {
		t.Fatalf("unrelated server US should NOT exclude JP's ext entry IP 203.0.113.5, got %+v", usIPs)
	}

	// 4. GET /api/stats/sub-nodes 返回 merged_target=direct 且不重复合计
	rr = doJSON(http.MethodGet, "/api/stats/sub-nodes?range=today", "")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"merged_target":"direct"`) {
		t.Fatalf("stats sub-nodes: status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 5. PUT 更新外部入口
	rr = doJSON(http.MethodPut, "/api/ext-entries/"+strconv.FormatInt(extID, 10),
		`{"name":"Ext-NFT-Updated","port":30009}`)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Ext-NFT-Updated") {
		t.Fatalf("update ext entry: status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 6. 配置历史回滚：先查 ext_entry 历史，回滚到初始版本（port=30001）
	rr = doJSON(http.MethodGet, "/api/config-history?object_type=ext_entry", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("list config-history: status=%d body=%s", rr.Code, rr.Body.String())
	}
	var histResp struct {
		Items []struct {
			ID     int64  `json:"id"`
			Action string `json:"action"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &histResp); err != nil {
		t.Fatalf("decode history: %v", err)
	}
	var updateHistID int64
	for _, it := range histResp.Items {
		if it.Action == store.HistoryActionUpdate {
			updateHistID = it.ID
		}
	}
	if updateHistID <= 0 {
		t.Fatalf("expected update history item for ext_entry, got %+v", histResp.Items)
	}
	rr = doJSON(http.MethodPost, "/api/config-history/"+strconv.FormatInt(updateHistID, 10)+"/rollback", `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("rollback ext_entry: status=%d body=%s", rr.Code, rr.Body.String())
	}
	afterRollback, err := st.GetExtEntry(ctx, extID)
	if err != nil || afterRollback.Port != 30001 || afterRollback.Name != "Ext-NFT" {
		t.Fatalf("expected port=30001 name=Ext-NFT after rollback, got %+v err=%v", afterRollback, err)
	}

	// 7. DELETE 删除外部入口 + 验证审计日志
	rr = doJSON(http.MethodDelete, "/api/ext-entries/"+strconv.FormatInt(extID, 10), "")
	if rr.Code != http.StatusOK {
		t.Fatalf("delete ext entry: status=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, "/api/audit-logs?action=ext_entry.delete", "")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "ext_entry.delete") {
		t.Fatalf("expected ext_entry.delete in audit logs, got status=%d body=%s", rr.Code, rr.Body.String())
	}
}
