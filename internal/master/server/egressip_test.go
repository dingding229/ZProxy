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

func TestEgressIPMasterValidationAndNodeLocalAddrs(t *testing.T) {
	srv, st, cookie := newIPLCTestServer(t)
	ctx := context.Background()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "egress-node", Address: "203.0.113.10", TokenHash: "tok-egress"})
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

func TestOutboundEgressDeliveryStatusAndPartialMergeAndDomainStrategy(t *testing.T) {
	srv, st, cookie := newIPLCTestServer(t)
	ctx := context.Background()

	// 创建旧版 Agent 节点（无 outbound.send_through_dual.v1 能力）与新版 Agent 节点
	oldNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "old-agent-node", Address: "10.0.0.10", TokenHash: "tok-old"})
	if err != nil {
		t.Fatalf("create oldNode: %v", err)
	}
	newNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "new-agent-node", Address: "10.0.0.11", TokenHash: "tok-new"})
	if err != nil {
		t.Fatalf("create newNode: %v", err)
	}
	if err := st.UpdateNodeCapabilities(ctx, newNode.ID, []string{wire.CapOutboundSendThroughDual}); err != nil {
		t.Fatalf("UpdateNodeCapabilities: %v", err)
	}

	reqJSON := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// B02：旧端 SOCKS5 标 stripped；旧端双栈 direct 标 degraded；新端标 applied
	rrOldSocks := reqJSON(http.MethodPost, "/api/outbounds",
		`{"name":"old-socks","type":"socks5","node_id":`+strconv.FormatInt(oldNode.ID, 10)+`,"settings":{"server":"198.51.100.5","port":1080,"udp":true,"username":"u1","password":"secret","send_through_v4":"203.0.113.10"}}`)
	if rrOldSocks.Code != http.StatusCreated {
		t.Fatalf("create old-socks: %d %s", rrOldSocks.Code, rrOldSocks.Body.String())
	}
	var oldSocksDTO outboundDTO
	_ = json.Unmarshal(rrOldSocks.Body.Bytes(), &oldSocksDTO)
	if oldSocksDTO.EgressDelivery == nil || oldSocksDTO.EgressDelivery.Status != "stripped" {
		t.Fatalf("expected old-agent socks5 egress_delivery=stripped, got %+v", oldSocksDTO.EgressDelivery)
	}

	rrOldDirect := reqJSON(http.MethodPost, "/api/outbounds",
		`{"name":"old-direct","type":"direct","node_id":`+strconv.FormatInt(oldNode.ID, 10)+`,"settings":{"send_through_v4":"203.0.113.10","send_through_v6":"2001:db8::10"}}`)
	if rrOldDirect.Code != http.StatusCreated {
		t.Fatalf("create old-direct: %d %s", rrOldDirect.Code, rrOldDirect.Body.String())
	}
	var oldDirectDTO outboundDTO
	_ = json.Unmarshal(rrOldDirect.Body.Bytes(), &oldDirectDTO)
	if oldDirectDTO.EgressDelivery == nil || oldDirectDTO.EgressDelivery.Status != "degraded" {
		t.Fatalf("expected old-agent dual direct egress_delivery=degraded, got %+v", oldDirectDTO.EgressDelivery)
	}

	rrNewSocks := reqJSON(http.MethodPost, "/api/outbounds",
		`{"name":"new-socks","type":"socks5","node_id":`+strconv.FormatInt(newNode.ID, 10)+`,"settings":{"server":"198.51.100.5","port":1080,"send_through_v4":"203.0.113.10"}}`)
	if rrNewSocks.Code != http.StatusCreated {
		t.Fatalf("create new-socks: %d %s", rrNewSocks.Code, rrNewSocks.Body.String())
	}
	var newSocksDTO outboundDTO
	_ = json.Unmarshal(rrNewSocks.Body.Bytes(), &newSocksDTO)
	if newSocksDTO.EgressDelivery == nil || newSocksDTO.EgressDelivery.Status != "applied" {
		t.Fatalf("expected new-agent socks5 egress_delivery=applied, got %+v", newSocksDTO.EgressDelivery)
	}

	// B04：编辑 SOCKS5 只改出口 IP（省略 udp 与 password），验证 udp=true 与密码保留
	rrUpdSocks := reqJSON(http.MethodPut, "/api/outbounds/"+strconv.FormatInt(oldSocksDTO.ID, 10),
		`{"settings":{"server":"198.51.100.5","port":1080,"username":"u1","send_through_v4":"203.0.113.20"}}`)
	if rrUpdSocks.Code != http.StatusOK {
		t.Fatalf("update old-socks: %d %s", rrUpdSocks.Code, rrUpdSocks.Body.String())
	}
	var updSocksDTO outboundDTO
	_ = json.Unmarshal(rrUpdSocks.Body.Bytes(), &updSocksDTO)
	var maskedSocks map[string]any
	_ = json.Unmarshal(updSocksDTO.Settings, &maskedSocks)
	if maskedSocks["udp"] != true || maskedSocks["has_password"] != true || maskedSocks["send_through_v4"] != "203.0.113.20" {
		t.Fatalf("expected socks5 udp=true & has_password=true preserved, got %+v", maskedSocks)
	}

	// B04：编辑 HTTP 只改出口 IP（省略 tls 与 server_name），验证 tls=true 与 server_name 保留
	rrHTTP := reqJSON(http.MethodPost, "/api/outbounds",
		`{"name":"http-sni","type":"http","node_id":`+strconv.FormatInt(newNode.ID, 10)+`,"settings":{"server":"proxy.example.com","port":443,"tls":true,"server_name":"sni.example.com","send_through_v4":"203.0.113.10"}}`)
	if rrHTTP.Code != http.StatusCreated {
		t.Fatalf("create http-sni: %d %s", rrHTTP.Code, rrHTTP.Body.String())
	}
	var httpDTO outboundDTO
	_ = json.Unmarshal(rrHTTP.Body.Bytes(), &httpDTO)

	rrUpdHTTP := reqJSON(http.MethodPut, "/api/outbounds/"+strconv.FormatInt(httpDTO.ID, 10),
		`{"settings":{"server":"proxy.example.com","port":443,"send_through_v4":"203.0.113.30"}}`)
	if rrUpdHTTP.Code != http.StatusOK {
		t.Fatalf("update http-sni: %d %s", rrUpdHTTP.Code, rrUpdHTTP.Body.String())
	}
	var updHTTPDTO outboundDTO
	_ = json.Unmarshal(rrUpdHTTP.Body.Bytes(), &updHTTPDTO)
	var maskedHTTP map[string]any
	_ = json.Unmarshal(updHTTPDTO.Settings, &maskedHTTP)
	if maskedHTTP["tls"] != true || maskedHTTP["server_name"] != "sni.example.com" || maskedHTTP["send_through_v4"] != "203.0.113.30" {
		t.Fatalf("expected http tls=true & server_name preserved, got %+v", maskedHTTP)
	}

	// B05：domain_strategy 校验与历史值兼容转换（UseIPv6 -> prefer_v6，非法值拒绝）
	rrBadDS := reqJSON(http.MethodPost, "/api/outbounds",
		`{"name":"bad-ds","type":"direct","settings":{"domain_strategy":"UnknownStrategy"}}`)
	if rrBadDS.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid domain_strategy, got %d %s", rrBadDS.Code, rrBadDS.Body.String())
	}

	rrLegacyDS := reqJSON(http.MethodPost, "/api/outbounds",
		`{"name":"legacy-ds","type":"direct","settings":{"domain_strategy":"UseIPv6"}}`)
	if rrLegacyDS.Code != http.StatusCreated {
		t.Fatalf("expected 201 for legacy UseIPv6, got %d %s", rrLegacyDS.Code, rrLegacyDS.Body.String())
	}
	var legacyDTO outboundDTO
	_ = json.Unmarshal(rrLegacyDS.Body.Bytes(), &legacyDTO)
	var directCfg wire.DirectOutboundSettings
	_ = json.Unmarshal(legacyDTO.Settings, &directCfg)
	if directCfg.DomainStrategy != wire.DomainStrategyPreferV6 {
		t.Fatalf("expected UseIPv6 normalized to prefer_v6, got %q", directCfg.DomainStrategy)
	}
}
