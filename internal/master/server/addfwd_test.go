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

	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestCreateInboundAndChainedRelaysOptionalFields(t *testing.T) {
	srv, st, cookie := newIPLCTestServer(t)
	ctx := context.Background()

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "land-addfwd", Address: "198.51.100.10", TokenHash: "tok-land"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	relay1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "relay1-addfwd", Address: "203.0.113.10", TokenHash: "tok-r1"})
	if err != nil {
		t.Fatalf("CreateNode relay1: %v", err)
	}
	relay2, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "relay2-addfwd", Address: "203.0.113.20", TokenHash: "tok-r2"})
	if err != nil {
		t.Fatalf("CreateNode relay2: %v", err)
	}

	for _, n := range []store.Node{relay1, relay2} {
		if err := st.UpdateNodeCapabilities(ctx, n.ID, []string{wire.CapForwardSendThrough}); err != nil {
			t.Fatalf("UpdateNodeCapabilities %d: %v", n.ID, err)
		}
		if err := st.UpdateNodeLocalAddrs(ctx, n.ID, `[{"ip":"`+n.Address+`","iface":"eth0","family":"ipv4","scope":"public"}]`); err != nil {
			t.Fatalf("UpdateNodeLocalAddrs %d: %v", n.ID, err)
		}
	}

	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       landing.ID,
		Tag:          "inb-addfwd",
		Name:         "Landing",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         1080,
		SettingsJSON: `{}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	doJSON := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	type relaysResp struct {
		Relays []forwardDTO `json:"relays"`
	}

	// 1. POST /api/inbounds/{id}/relays omitting optional fields -> defaults (health_check=true, conn_log=false, enabled=true, remark="")
	nodeBefore, err := st.GetNode(ctx, relay1.ID)
	if err != nil {
		t.Fatalf("GetNode relay1: %v", err)
	}
	rr := doJSON(http.MethodPost, "/api/inbounds/"+strconv.FormatInt(inb.ID, 10)+"/relays",
		`{"items":[{"node_id":`+strconv.FormatInt(relay1.ID, 10)+`,"port":20001}]}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("inbound relay default: expected 201, got %d body=%s", rr.Code, rr.Body.String())
	}
	var resp1 relaysResp
	if err := json.Unmarshal(rr.Body.Bytes(), &resp1); err != nil || len(resp1.Relays) != 1 {
		t.Fatalf("decode resp1: err=%v len=%d", err, len(resp1.Relays))
	}
	f1, err := st.GetForward(ctx, resp1.Relays[0].ID)
	if err != nil {
		t.Fatalf("GetForward f1: %v", err)
	}
	if !f1.HealthCheck || f1.ConnLog || !f1.Enabled || f1.Remark != "" {
		t.Fatalf("f1 defaults mismatch: hc=%v conn_log=%v enabled=%v remark=%q", f1.HealthCheck, f1.ConnLog, f1.Enabled, f1.Remark)
	}
	nodeAfterEnabled, _ := st.GetNode(ctx, relay1.ID)
	if nodeAfterEnabled.Revision <= nodeBefore.Revision {
		t.Fatalf("expected relay1 revision bump on enabled relay, before=%d after=%d", nodeBefore.Revision, nodeAfterEnabled.Revision)
	}

	// 2. POST /api/inbounds/{id}/relays with explicit health_check=false, conn_log=true, enabled=false, remark
	rr = doJSON(http.MethodPost, "/api/inbounds/"+strconv.FormatInt(inb.ID, 10)+"/relays",
		`{"items":[{"node_id":`+strconv.FormatInt(relay1.ID, 10)+`,"port":20002,"public_port":30002,"listen":"203.0.113.10","send_through":"203.0.113.10","name":"  Custom Relay  ","network":"tcp+udp","health_check":false,"conn_log":true,"enabled":false,"remark":"  disabled relay remark  "}]}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("inbound relay custom: expected 201, got %d body=%s", rr.Code, rr.Body.String())
	}
	var resp2 relaysResp
	if err := json.Unmarshal(rr.Body.Bytes(), &resp2); err != nil || len(resp2.Relays) != 1 {
		t.Fatalf("decode resp2: err=%v len=%d", err, len(resp2.Relays))
	}
	f2, err := st.GetForward(ctx, resp2.Relays[0].ID)
	if err != nil {
		t.Fatalf("GetForward f2: %v", err)
	}
	if f2.Name != "Custom Relay" || f2.Listen != "203.0.113.10" || f2.SendThrough != "203.0.113.10" ||
		f2.PublicPort != 30002 || f2.Network != wire.ForwardNetTCPUDP ||
		f2.HealthCheck || !f2.ConnLog || f2.Enabled || f2.Remark != "disabled relay remark" {
		t.Fatalf("f2 custom fields mismatch: %+v", f2)
	}
	// Disabled relay must NOT bump node revision, must NOT appear in BuildNodeConfig, and must NOT be effective in subscriptions
	nodeAfterDisabled, _ := st.GetNode(ctx, relay1.ID)
	if nodeAfterDisabled.Revision != nodeAfterEnabled.Revision {
		t.Fatalf("expected relay1 revision unchanged when creating disabled relay, got %d vs %d", nodeAfterDisabled.Revision, nodeAfterEnabled.Revision)
	}
	cfg1, err := configbuild.BuildForNode(ctx, st, relay1.ID)
	if err != nil {
		t.Fatalf("BuildNodeConfig relay1: %v", err)
	}
	for _, fc := range cfg1.Forwards {
		if fc.ID == f2.ID {
			t.Fatalf("disabled forward f2 (%d) should not be pushed in BuildNodeConfig", f2.ID)
		}
	}
	relayMap, err := st.ListRelayEntriesForInbounds(ctx, []int64{inb.ID})
	if err != nil {
		t.Fatalf("ListRelayEntriesByInbounds: %v", err)
	}
	foundF1, foundF2 := false, false
	for _, entry := range relayMap[inb.ID] {
		if entry.ForwardID == f1.ID {
			foundF1 = true
			if !entry.EffectiveEnabled {
				t.Fatalf("expected f1 EffectiveEnabled=true in subscription entries")
			}
		}
		if entry.ForwardID == f2.ID {
			foundF2 = true
			if entry.EffectiveEnabled {
				t.Fatalf("expected f2 EffectiveEnabled=false in subscription entries")
			}
		}
	}
	if !foundF1 || !foundF2 {
		t.Fatalf("expected both f1 and f2 in relay entries, foundF1=%v foundF2=%v", foundF1, foundF2)
	}

	// 3. POST /api/forwards/{id}/relays (chained) omitting optional fields -> defaults
	node2Before, _ := st.GetNode(ctx, relay2.ID)
	rr = doJSON(http.MethodPost, "/api/forwards/"+strconv.FormatInt(f1.ID, 10)+"/relays",
		`{"items":[{"node_id":`+strconv.FormatInt(relay2.ID, 10)+`,"port":21001}]}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("chained relay default: expected 201, got %d body=%s", rr.Code, rr.Body.String())
	}
	var resp3 relaysResp
	if err := json.Unmarshal(rr.Body.Bytes(), &resp3); err != nil || len(resp3.Relays) != 1 {
		t.Fatalf("decode resp3: err=%v len=%d", err, len(resp3.Relays))
	}
	f3, err := st.GetForward(ctx, resp3.Relays[0].ID)
	if err != nil {
		t.Fatalf("GetForward f3: %v", err)
	}
	if !f3.HealthCheck || f3.ConnLog || !f3.Enabled || f3.Remark != "" {
		t.Fatalf("f3 defaults mismatch: hc=%v conn_log=%v enabled=%v remark=%q", f3.HealthCheck, f3.ConnLog, f3.Enabled, f3.Remark)
	}
	node2AfterEnabled, _ := st.GetNode(ctx, relay2.ID)
	if node2AfterEnabled.Revision <= node2Before.Revision {
		t.Fatalf("expected relay2 revision bump on enabled chained relay")
	}

	// 4. POST /api/forwards/{id}/relays (chained) with explicit health_check=false, conn_log=true, enabled=false, remark
	rr = doJSON(http.MethodPost, "/api/forwards/"+strconv.FormatInt(f1.ID, 10)+"/relays",
		`{"items":[{"node_id":`+strconv.FormatInt(relay2.ID, 10)+`,"port":21002,"public_port":31002,"listen":"203.0.113.20","send_through":"203.0.113.20","name":"Chained Off","health_check":false,"conn_log":true,"enabled":false,"remark":"  chained remark  "}]}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("chained relay custom: expected 201, got %d body=%s", rr.Code, rr.Body.String())
	}
	var resp4 relaysResp
	if err := json.Unmarshal(rr.Body.Bytes(), &resp4); err != nil || len(resp4.Relays) != 1 {
		t.Fatalf("decode resp4: err=%v len=%d", err, len(resp4.Relays))
	}
	f4, err := st.GetForward(ctx, resp4.Relays[0].ID)
	if err != nil {
		t.Fatalf("GetForward f4: %v", err)
	}
	if f4.Name != "Chained Off" || f4.Listen != "203.0.113.20" || f4.SendThrough != "203.0.113.20" ||
		f4.PublicPort != 31002 || f4.HealthCheck || !f4.ConnLog || f4.Enabled || f4.Remark != "chained remark" {
		t.Fatalf("f4 custom fields mismatch: %+v", f4)
	}
	node2AfterDisabled, _ := st.GetNode(ctx, relay2.ID)
	if node2AfterDisabled.Revision != node2AfterEnabled.Revision {
		t.Fatalf("expected relay2 revision unchanged when creating disabled chained relay, got %d vs %d", node2AfterDisabled.Revision, node2AfterEnabled.Revision)
	}
	cfg2, err := configbuild.BuildForNode(ctx, st, relay2.ID)
	if err != nil {
		t.Fatalf("BuildNodeConfig relay2: %v", err)
	}
	for _, fc := range cfg2.Forwards {
		if fc.ID == f4.ID {
			t.Fatalf("disabled chained forward f4 (%d) should not be pushed in BuildNodeConfig", f4.ID)
		}
	}

	// 5. 中文长名称按字符数（utf8.RuneCountInString）校验：50 个汉字（150 字节）允许创建和编辑，101 个汉字拒绝（400）
	zh50 := strings.Repeat("中", 50)
	zh101 := strings.Repeat("中", 101)

	rr = doJSON(http.MethodPost, "/api/inbounds/"+strconv.FormatInt(inb.ID, 10)+"/relays",
		`{"items":[{"node_id":`+strconv.FormatInt(relay1.ID, 10)+`,"port":20003,"name":"`+zh50+`"}]}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("inbound relay 50-char Chinese name: expected 201, got %d body=%s", rr.Code, rr.Body.String())
	}
	var respZh relaysResp
	if err := json.Unmarshal(rr.Body.Bytes(), &respZh); err != nil || len(respZh.Relays) != 1 || respZh.Relays[0].Name != zh50 {
		t.Fatalf("inbound relay 50-char Chinese name mismatch: err=%v resp=%+v", err, respZh)
	}
	// 编辑接口也应允许 50 个汉字、拒绝 101 个汉字
	rr = doJSON(http.MethodPut, "/api/forwards/"+strconv.FormatInt(respZh.Relays[0].ID, 10),
		`{"name":"`+zh50+`"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("update forward 50-char Chinese name: expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPut, "/api/forwards/"+strconv.FormatInt(respZh.Relays[0].ID, 10),
		`{"name":"`+zh101+`"}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("update forward 101-char Chinese name: expected 400, got %d body=%s", rr.Code, rr.Body.String())
	}

	rr = doJSON(http.MethodPost, "/api/inbounds/"+strconv.FormatInt(inb.ID, 10)+"/relays",
		`{"items":[{"node_id":`+strconv.FormatInt(relay1.ID, 10)+`,"port":20004,"name":"`+zh101+`"}]}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("inbound relay 101-char Chinese name: expected 400, got %d body=%s", rr.Code, rr.Body.String())
	}

	rr = doJSON(http.MethodPost, "/api/forwards/"+strconv.FormatInt(f1.ID, 10)+"/relays",
		`{"items":[{"node_id":`+strconv.FormatInt(relay2.ID, 10)+`,"port":21003,"name":"`+zh50+`"}]}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("chained relay 50-char Chinese name: expected 201, got %d body=%s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPost, "/api/forwards/"+strconv.FormatInt(f1.ID, 10)+"/relays",
		`{"items":[{"node_id":`+strconv.FormatInt(relay2.ID, 10)+`,"port":21004,"name":"`+zh101+`"}]}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("chained relay 101-char Chinese name: expected 400, got %d body=%s", rr.Code, rr.Body.String())
	}
}
