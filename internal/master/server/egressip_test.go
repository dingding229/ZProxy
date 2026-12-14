package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"zproxy/internal/wire"
)

func TestEgressIPMasterValidationAndNodeLocalAddrs(t *testing.T) {
	srv, st, cookie := newIPLCTestServer(t)
	ctx := context.Background()

	node, err := st.CreateNode(ctx, "egress-node", "203.0.113.10", "tok-egress")
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	addrsJSON := `[{"ip":"203.0.113.10","iface":"eth0","family":"ipv4","scope":"public"},{"ip":"2001:db8::10","iface":"eth0","family":"ipv6","scope":"public"}]`
	if err := st.UpdateNodeLocalAddrs(ctx, node.ID, addrsJSON); err != nil {
		t.Fatalf("UpdateNodeLocalAddrs: %v", err)
	}

	// 1. GET /api/nodes/{id} 返回 local_addrs
	getReq := httptest.NewRequest(http.MethodGet, "/api/nodes/"+strconv.FormatInt(node.ID, 10), nil)
	getReq.AddCookie(cookie)
	getRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRR, getReq)
	if getRR.Code != http.StatusOK {
		t.Fatalf("get node status=%d body=%s", getRR.Code, getRR.Body.String())
	}
	var dto nodeDTO
	if err := json.Unmarshal(getRR.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode nodeDTO: %v", err)
	}
	if len(dto.LocalAddrs) != 2 || dto.LocalAddrs[0].IP != "203.0.113.10" || dto.LocalAddrs[1].IP != "2001:db8::10" {
		t.Fatalf("unexpected local_addrs: %+v", dto.LocalAddrs)
	}

	postOutbound := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/outbounds", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 2. V4 字段填 IPv6 -> 400
	if rr := postOutbound(`{"name":"bad-v4","type":"direct","node_id":` + strconv.FormatInt(node.ID, 10) + `,"settings":{"send_through_v4":"2001:db8::1"}}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for IPv6 in send_through_v4, got %d %s", rr.Code, rr.Body.String())
	}
	// 3. V6 字段填 IPv4 -> 400
	if rr := postOutbound(`{"name":"bad-v6","type":"direct","node_id":` + strconv.FormatInt(node.ID, 10) + `,"settings":{"send_through_v6":"203.0.113.10"}}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for IPv4 in send_through_v6, got %d %s", rr.Code, rr.Body.String())
	}
	// 4. 合法双栈 direct -> 201
	rr := postOutbound(`{"name":"ok-dual","type":"direct","node_id":` + strconv.FormatInt(node.ID, 10) + `,"settings":{"send_through_v4":"203.0.113.10","send_through_v6":"2001:db8::10"}}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid dual direct, got %d %s", rr.Code, rr.Body.String())
	}
	var obResp outboundDTO
	if err := json.Unmarshal(rr.Body.Bytes(), &obResp); err != nil {
		t.Fatalf("decode outboundDTO: %v", err)
	}
	var ds wire.DirectOutboundSettings
	if err := json.Unmarshal(obResp.Settings, &ds); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if ds.SendThroughV4 != "203.0.113.10" || ds.SendThroughV6 != "2001:db8::10" {
		t.Fatalf("unexpected saved direct settings: %+v", ds)
	}

	// 5. 合法双栈 socks5 -> 201 且 MaskOutboundSettings 保留 send_through_v4/v6
	rr2 := postOutbound(`{"name":"ok-socks","type":"socks5","node_id":` + strconv.FormatInt(node.ID, 10) + `,"settings":{"server":"198.51.100.5","port":1080,"send_through_v4":"203.0.113.10","send_through_v6":"2001:db8::10"}}`)
	if rr2.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid dual socks5, got %d %s", rr2.Code, rr2.Body.String())
	}
	var sResp outboundDTO
	_ = json.Unmarshal(rr2.Body.Bytes(), &sResp)
	var ss wire.Socks5OutboundSettings
	_ = json.Unmarshal(sResp.Settings, &ss)
	if ss.SendThroughV4 != "203.0.113.10" || ss.SendThroughV6 != "2001:db8::10" {
		t.Fatalf("unexpected masked socks5 settings: %+v", ss)
	}
}
