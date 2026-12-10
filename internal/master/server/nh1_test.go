package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestNH1UpdateNodeSingleHistoryNoOpSkipAndRollback(t *testing.T) {
	geoSvc := ipgeo.NewStaticService(map[string]ipgeo.LookupResult{
		"45.76.100.10": {Country: "荷兰", CountryCode: "NL"},
	})
	srv, st := newTestServerWithIPGeo(t, geoSvc)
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

	// 1. Create node + grant routing.v1 capability + create route_set + create auto-named inbound
	rr := doJSON(http.MethodPost, "/api/nodes", map[string]any{
		"name":    "NH1-Node",
		"address": "45.76.100.10",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", rr.Code, rr.Body.String())
	}
	var createResp struct {
		Node struct {
			ID int64 `json:"id"`
		} `json:"node"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &createResp)
	nodeID := createResp.Node.ID

	if err := st.UpdateNodeCapabilities(ctx, nodeID, []string{wire.CapRouting}); err != nil {
		t.Fatalf("UpdateNodeCapabilities: %v", err)
	}
	rs, _, err := st.CreateRouteSet(ctx, store.RouteSet{Name: "nh1-rs"}, nil)
	if err != nil {
		t.Fatalf("CreateRouteSet: %v", err)
	}

	ibRR := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"protocol": wire.ProtoSocks5,
		"port":     1080,
		"settings": map[string]any{"udp": true},
	})
	if ibRR.Code != http.StatusCreated {
		t.Fatalf("create inbound: %d %s", ibRR.Code, ibRR.Body.String())
	}
	var ibResp struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	_ = json.Unmarshal(ibRR.Body.Bytes(), &ibResp)
	if ibResp.Name != "🇳🇱 NH1-Node | Socks5" {
		t.Fatalf("expected initial auto name with NL flag, got %q", ibResp.Name)
	}

	nodeHistBefore, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(nodeID, 10),
		Limit:      50,
	})
	if err != nil {
		t.Fatalf("ListConfigHistory node before: %v", err)
	}
	inbHistBefore, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{
		ObjectType: "inbound",
		ObjectID:   strconv.FormatInt(ibResp.ID, 10),
		Limit:      50,
	})
	if err != nil {
		t.Fatalf("ListConfigHistory inbound before: %v", err)
	}

	// 2. Single PUT changing country_code + quota + route_set_id simultaneously
	quotaBytes := int64(500 * 1024 * 1024 * 1024)
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/nodes/%d", nodeID), map[string]any{
		"name":            "NH1-Node",
		"address":         "45.76.100.10",
		"country_code":    "JP",
		"route_set_id":    rs.ID,
		"quota_bytes":     quotaBytes,
		"quota_reset_day": 15,
		"quota_mode":      store.QuotaModeMax,
		"quota_action":    store.QuotaActionNone,
		"renew_price":     "$5/mo",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT combined update: %d %s", rr.Code, rr.Body.String())
	}

	// Must produce EXACTLY 1 new node history entry with complete before/after snapshots
	nodeHistAfter, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(nodeID, 10),
		Limit:      50,
	})
	if err != nil {
		t.Fatalf("ListConfigHistory node after: %v", err)
	}
	if len(nodeHistAfter) != len(nodeHistBefore)+1 {
		t.Fatalf("expected exactly 1 new node history entry, got before=%d after=%d", len(nodeHistBefore), len(nodeHistAfter))
	}
	var beforeSnap, afterSnap store.NodeSnapshot
	_ = json.Unmarshal([]byte(nodeHistAfter[0].BeforeJSON), &beforeSnap)
	_ = json.Unmarshal([]byte(nodeHistAfter[0].AfterJSON), &afterSnap)
	if beforeSnap.CountryCode != "" || afterSnap.CountryCode != "JP" ||
		beforeSnap.RouteSetID != nil || afterSnap.RouteSetID == nil || *afterSnap.RouteSetID != rs.ID ||
		beforeSnap.QuotaBytes != 0 || afterSnap.QuotaBytes != quotaBytes ||
		afterSnap.QuotaResetDay != 15 || afterSnap.QuotaMode != store.QuotaModeMax ||
		afterSnap.RenewPrice != "$5/mo" {
		t.Fatalf("combined before/after snapshot mismatch:\nbefore=%+v\nafter=%+v", beforeSnap, afterSnap)
	}

	// Auto-renamed inbound also got 1 inbound history entry in the same tx
	gotInb, _ := st.GetInbound(ctx, ibResp.ID)
	if gotInb.Name != "🇯🇵 NH1-Node | Socks5" {
		t.Fatalf("expected auto-renamed inbound with JP flag, got %q", gotInb.Name)
	}
	inbHistAfter, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{
		ObjectType: "inbound",
		ObjectID:   strconv.FormatInt(ibResp.ID, 10),
		Limit:      50,
	})
	if err != nil {
		t.Fatalf("ListConfigHistory inbound after: %v", err)
	}
	if len(inbHistAfter) != len(inbHistBefore)+1 {
		t.Fatalf("expected 1 new inbound history entry, got before=%d after=%d", len(inbHistBefore), len(inbHistAfter))
	}

	// 3. No-op PUT with identical values -> 0 new node history entries and no revision bump
	nodeBeforeNoOp, _ := st.GetNode(ctx, nodeID)
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/nodes/%d", nodeID), map[string]any{
		"name":            "NH1-Node",
		"address":         "45.76.100.10",
		"country_code":    "JP",
		"route_set_id":    rs.ID,
		"quota_bytes":     quotaBytes,
		"quota_reset_day": 15,
		"quota_mode":      store.QuotaModeMax,
		"quota_action":    store.QuotaActionNone,
		"renew_price":     "$5/mo",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT no-op: %d %s", rr.Code, rr.Body.String())
	}
	nodeHistNoOp, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(nodeID, 10),
		Limit:      50,
	})
	if err != nil {
		t.Fatalf("ListConfigHistory node after no-op: %v", err)
	}
	if len(nodeHistNoOp) != len(nodeHistAfter) {
		t.Fatalf("expected 0 new node history entries on no-op PUT, got before=%d after=%d", len(nodeHistAfter), len(nodeHistNoOp))
	}
	nodeAfterNoOp, _ := st.GetNode(ctx, nodeID)
	if nodeAfterNoOp.Revision != nodeBeforeNoOp.Revision {
		t.Fatalf("expected no revision bump on no-op PUT: before=%d after=%d", nodeBeforeNoOp.Revision, nodeAfterNoOp.Revision)
	}

	// 4. V9D rollback of that combined update -> produces exactly 1 node rollback history entry and restores all fields + inbound name
	combinedHistID := nodeHistAfter[0].ID
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/config-history/%d/rollback", combinedHistID), map[string]any{"target": "before"})
	if rr.Code != http.StatusOK {
		t.Fatalf("rollback failed: %d %s", rr.Code, rr.Body.String())
	}
	nodeHistRollback, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(nodeID, 10),
		Limit:      50,
	})
	if err != nil {
		t.Fatalf("ListConfigHistory node after rollback: %v", err)
	}
	if len(nodeHistRollback) != len(nodeHistAfter)+1 {
		t.Fatalf("expected exactly 1 node history entry for rollback, got before=%d after=%d", len(nodeHistAfter), len(nodeHistRollback))
	}
	if nodeHistRollback[0].Action != store.HistoryActionRollback {
		t.Fatalf("expected action=rollback, got %q", nodeHistRollback[0].Action)
	}
	restoredNode, _ := st.GetNode(ctx, nodeID)
	if restoredNode.CountryCode != "" || restoredNode.RouteSetID != nil || restoredNode.QuotaBytes != 0 || restoredNode.RenewPrice != "" {
		t.Fatalf("node fields not restored after rollback: %+v", restoredNode)
	}
	restoredInb, _ := st.GetInbound(ctx, ibResp.ID)
	if restoredInb.Name != "🇳🇱 NH1-Node | Socks5" {
		t.Fatalf("inbound name not restored after rollback: got %q", restoredInb.Name)
	}
}
