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

func TestForwardIPValidationWarningsAndCapabilityStatus(t *testing.T) {
	srv, st, cookie := newIPLCTestServer(t)
	ctx := context.Background()

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "land-fwdip", Address: "198.51.100.10", TokenHash: "tok-land"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	relayNew, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "relay-new", Address: "203.0.113.10", TokenHash: "tok-new"})
	if err != nil {
		t.Fatalf("CreateNode relayNew: %v", err)
	}
	relayOld, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "relay-old", Address: "203.0.113.20", TokenHash: "tok-old"})
	if err != nil {
		t.Fatalf("CreateNode relayOld: %v", err)
	}

	if err := st.UpdateNodeCapabilities(ctx, relayNew.ID, []string{wire.CapForwardSendThrough}); err != nil {
		t.Fatalf("UpdateNodeCapabilities new: %v", err)
	}
	if err := st.UpdateNodeLocalAddrs(ctx, relayNew.ID, `[{"ip":"203.0.113.10","iface":"eth0","family":"ipv4","scope":"public"},{"ip":"203.0.113.11","iface":"eth0","family":"ipv4","scope":"public"}]`); err != nil {
		t.Fatalf("UpdateNodeLocalAddrs new: %v", err)
	}
	if err := st.UpdateNodeLocalAddrs(ctx, relayOld.ID, `[{"ip":"203.0.113.20","iface":"eth0","family":"ipv4","scope":"public"}]`); err != nil {
		t.Fatalf("UpdateNodeLocalAddrs old: %v", err)
	}

	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       landing.ID,
		Tag:          "inb-fwdip",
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

	// 1. 非法 listen / send_through 被拒绝（400）
	badCases := []struct {
		name string
		body string
	}{
		{"invalid_listen", `{"node_id":` + strconv.FormatInt(relayNew.ID, 10) + `,"relay_inbound_id":` + strconv.FormatInt(inb.ID, 10) + `,"listen":"not-an-ip"}`},
		{"zone_listen", `{"node_id":` + strconv.FormatInt(relayNew.ID, 10) + `,"relay_inbound_id":` + strconv.FormatInt(inb.ID, 10) + `,"listen":"fe80::1%eth0"}`},
		{"multicast_listen", `{"node_id":` + strconv.FormatInt(relayNew.ID, 10) + `,"relay_inbound_id":` + strconv.FormatInt(inb.ID, 10) + `,"listen":"224.0.0.1"}`},
		{"broadcast_listen", `{"node_id":` + strconv.FormatInt(relayNew.ID, 10) + `,"relay_inbound_id":` + strconv.FormatInt(inb.ID, 10) + `,"listen":"255.255.255.255"}`},
		{"unspec_v4_send_through", `{"node_id":` + strconv.FormatInt(relayNew.ID, 10) + `,"relay_inbound_id":` + strconv.FormatInt(inb.ID, 10) + `,"send_through":"0.0.0.0"}`},
		{"unspec_v6_send_through", `{"node_id":` + strconv.FormatInt(relayNew.ID, 10) + `,"relay_inbound_id":` + strconv.FormatInt(inb.ID, 10) + `,"send_through":"::"}`},
		{"multicast_send_through", `{"node_id":` + strconv.FormatInt(relayNew.ID, 10) + `,"relay_inbound_id":` + strconv.FormatInt(inb.ID, 10) + `,"send_through":"224.0.0.1"}`},
		{"broadcast_send_through", `{"node_id":` + strconv.FormatInt(relayNew.ID, 10) + `,"relay_inbound_id":` + strconv.FormatInt(inb.ID, 10) + `,"send_through":"255.255.255.255"}`},
		{"zone_send_through", `{"node_id":` + strconv.FormatInt(relayNew.ID, 10) + `,"relay_inbound_id":` + strconv.FormatInt(inb.ID, 10) + `,"send_through":"fe80::1%eth0"}`},
	}
	for _, tc := range badCases {
		if rr := doJSON(http.MethodPost, "/api/forwards", tc.body); rr.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d body=%s", tc.name, rr.Code, rr.Body.String())
		}
	}

	// 2. 合法且在 local_addrs 中：201、无 warnings、send_through_status="applied"
	rr := doJSON(http.MethodPost, "/api/forwards",
		`{"node_id":`+strconv.FormatInt(relayNew.ID, 10)+`,"relay_inbound_id":`+strconv.FormatInt(inb.ID, 10)+`,"port":21001,"listen":"203.0.113.10","send_through":"203.0.113.11"}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create valid forward: status=%d body=%s", rr.Code, rr.Body.String())
	}
	var dto forwardDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode forwardDTO: %v", err)
	}
	if dto.Listen != "203.0.113.10" || dto.SendThrough != "203.0.113.11" || dto.SendThroughStatus != "applied" {
		t.Fatalf("unexpected created dto: %+v", dto)
	}
	if len(addrWarnings(dto.Warnings)) != 0 {
		t.Fatalf("expected no warnings for known local_addrs, got %v", addrWarnings(dto.Warnings))
	}

	// 3. 更新为不在 local_addrs 中的 IP：允许保存（200）并返回 warnings
	rrUpd := doJSON(http.MethodPut, "/api/forwards/"+strconv.FormatInt(dto.ID, 10),
		`{"listen":"203.0.113.98","send_through":"203.0.113.99"}`)
	if rrUpd.Code != http.StatusOK {
		t.Fatalf("update forward with unknown local ip: status=%d body=%s", rrUpd.Code, rrUpd.Body.String())
	}
	var updDTO forwardDTO
	if err := json.Unmarshal(rrUpd.Body.Bytes(), &updDTO); err != nil {
		t.Fatalf("decode updated dto: %v", err)
	}
	if updDTO.Listen != "203.0.113.98" || updDTO.SendThrough != "203.0.113.99" {
		t.Fatalf("unexpected updated listen/send_through: %+v", updDTO)
	}
	if len(addrWarnings(updDTO.Warnings)) != 2 {
		t.Fatalf("expected 2 warnings (listen + send_through), got %v", addrWarnings(updDTO.Warnings))
	}

	// 4. 旧 Agent（无 forward.send_through.v1）：send_through_status="stripped"
	rrOld := doJSON(http.MethodPost, "/api/inbounds/"+strconv.FormatInt(inb.ID, 10)+"/relays",
		`{"items":[{"node_id":`+strconv.FormatInt(relayOld.ID, 10)+`,"port":21002,"listen":"203.0.113.20","send_through":"203.0.113.21"}]}`)
	if rrOld.Code != http.StatusCreated {
		t.Fatalf("create old agent relay: status=%d body=%s", rrOld.Code, rrOld.Body.String())
	}
	var batchResp struct {
		Relays   []forwardDTO `json:"relays"`
		Warnings []string     `json:"warnings"`
	}
	if err := json.Unmarshal(rrOld.Body.Bytes(), &batchResp); err != nil {
		t.Fatalf("decode batch relay resp: %v", err)
	}
	if len(batchResp.Relays) != 1 || batchResp.Relays[0].SendThroughStatus != "stripped" {
		t.Fatalf("expected send_through_status=stripped for old agent, got %+v", batchResp.Relays)
	}
	if len(addrWarnings(batchResp.Warnings)) != 1 || !strings.Contains(addrWarnings(batchResp.Warnings)[0], "203.0.113.21") {
		t.Fatalf("expected warning for unknown send_through 203.0.113.21, got %v", addrWarnings(batchResp.Warnings))
	}

	// 5. 节点 egress_ips 保存时校验并去重排序
	rrNode := doJSON(http.MethodPut, "/api/nodes/"+strconv.FormatInt(relayNew.ID, 10),
		`{"egress_ips":"203.0.113.11, 2001:db8::2, 203.0.113.10, 203.0.113.11"}`)
	if rrNode.Code != http.StatusOK {
		t.Fatalf("update node egress_ips: status=%d body=%s", rrNode.Code, rrNode.Body.String())
	}
	gotNode, err := st.GetNode(ctx, relayNew.ID)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	wantEgress := "2001:db8::2,203.0.113.10,203.0.113.11"
	if gotNode.EgressIPs != wantEgress {
		t.Fatalf("egress_ips = %q, want %q", gotNode.EgressIPs, wantEgress)
	}
	if rrBadNode := doJSON(http.MethodPut, "/api/nodes/"+strconv.FormatInt(relayNew.ID, 10), `{"egress_ips":"255.255.255.255"}`); rrBadNode.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for broadcast egress_ip, got %d %s", rrBadNode.Code, rrBadNode.Body.String())
	}
}
