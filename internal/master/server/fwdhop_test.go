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

func TestRelayTargetHostValidationWarningsAndTargetRecalc(t *testing.T) {
	srv, st, cookie := newIPLCTestServer(t)
	ctx := context.Background()

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "land-hop", Address: "198.51.100.10", TokenHash: "tok-land"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	nodeB, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "mid-B", Address: "203.0.113.2", TokenHash: "tok-b"})
	if err != nil {
		t.Fatalf("CreateNode nodeB: %v", err)
	}
	nodeA, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "entry-A", Address: "203.0.113.100", TokenHash: "tok-a"})
	if err != nil {
		t.Fatalf("CreateNode nodeA: %v", err)
	}

	// 给节点 B 上报两个公网 local_addrs（203.0.113.1 与 203.0.113.2）
	if err := st.UpdateNodeLocalAddrs(ctx, nodeB.ID, `[{"ip":"203.0.113.1","iface":"eth0","family":"ipv4","scope":"public"},{"ip":"203.0.113.2","iface":"eth0","family":"ipv4","scope":"public"}]`); err != nil {
		t.Fatalf("UpdateNodeLocalAddrs B: %v", err)
	}

	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       landing.ID,
		Tag:          "inb-hop",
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

	// B 转发监听 ::（全部地址）
	fwdBList, _, err := st.CreateRelayForwards(ctx, inb.ID, []store.RelayCreateItem{{
		NodeID: nodeB.ID,
		Port:   20001,
		Listen: "::",
		Name:   "hop-B",
	}})
	if err != nil {
		t.Fatalf("CreateRelayForwards B: %v", err)
	}
	fwdB := fwdBList[0]

	doJSON := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. 不在上游 local_addrs / address / relay_address 的 IP -> 400
	if rr := doJSON(http.MethodPost, "/api/forwards",
		`{"node_id":`+strconv.FormatInt(nodeA.ID, 10)+`,"relay_forward_id":`+strconv.FormatInt(fwdB.ID, 10)+`,"port":21001,"relay_target_host":"203.0.113.99"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown relay_target_host, got %d body=%s", rr.Code, rr.Body.String())
	}

	// 2. 直连入站（无 relay_forward_id）传 relay_target_host -> 400
	if rr := doJSON(http.MethodPost, "/api/forwards",
		`{"node_id":`+strconv.FormatInt(nodeA.ID, 10)+`,"relay_inbound_id":`+strconv.FormatInt(inb.ID, 10)+`,"port":21002,"relay_target_host":"203.0.113.1"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for relay_target_host without relay_forward_id, got %d body=%s", rr.Code, rr.Body.String())
	}

	// 3. 合法（在 B 的 local_addrs 中）：201，targets 立即为 203.0.113.1:20001，无 warning
	rrCreate := doJSON(http.MethodPost, "/api/forwards",
		`{"node_id":`+strconv.FormatInt(nodeA.ID, 10)+`,"relay_forward_id":`+strconv.FormatInt(fwdB.ID, 10)+`,"port":21001,"relay_target_host":"203.0.113.1"}`)
	if rrCreate.Code != http.StatusCreated {
		t.Fatalf("create chained forward with valid relay_target_host: %d body=%s", rrCreate.Code, rrCreate.Body.String())
	}
	var dtoA forwardDTO
	if err := json.Unmarshal(rrCreate.Body.Bytes(), &dtoA); err != nil {
		t.Fatalf("decode dtoA: %v", err)
	}
	if dtoA.RelayTargetHost != "203.0.113.1" || len(dtoA.Targets) != 1 || dtoA.Targets[0].Addr != "203.0.113.1:20001" {
		t.Fatalf("unexpected dtoA: %+v", dtoA)
	}
	if len(addrWarnings(dtoA.Warnings)) != 0 {
		t.Fatalf("expected no warnings when upstream listen=::, got %v", addrWarnings(dtoA.Warnings))
	}

	// 4. 修改 B 的 listen 为具体 IP 203.0.113.2，然后更新 A 的 relay_target_host=203.0.113.1 -> 允许保存（200）且返回 warning
	fwdB.Listen = "203.0.113.2"
	if _, _, err := st.UpdateForwardWithCascade(ctx, fwdB, nil); err != nil {
		t.Fatalf("update B listen: %v", err)
	}
	rrMismatch := doJSON(http.MethodPut, "/api/forwards/"+strconv.FormatInt(dtoA.ID, 10),
		`{"relay_target_host":"203.0.113.1"}`)
	if rrMismatch.Code != http.StatusOK {
		t.Fatalf("update A with mismatched relay_target_host: %d body=%s", rrMismatch.Code, rrMismatch.Body.String())
	}
	var updA forwardDTO
	if err := json.Unmarshal(rrMismatch.Body.Bytes(), &updA); err != nil {
		t.Fatalf("decode updA: %v", err)
	}
	if updA.RelayTargetHost != "203.0.113.1" || len(updA.Targets) != 1 || updA.Targets[0].Addr != "203.0.113.1:20001" {
		t.Fatalf("unexpected updA: %+v", updA)
	}
	if len(addrWarnings(updA.Warnings)) == 0 || !strings.Contains(addrWarnings(updA.Warnings)[0], "203.0.113.2") {
		t.Fatalf("expected mismatch warning mentioning 203.0.113.2, got %v", addrWarnings(updA.Warnings))
	}

	// 5. 清空 A 的 relay_target_host（改为自动）-> targets 立即回落到 B 的 listen IP 203.0.113.2:20001，无 warning
	rrAuto := doJSON(http.MethodPut, "/api/forwards/"+strconv.FormatInt(dtoA.ID, 10),
		`{"relay_target_host":""}`)
	if rrAuto.Code != http.StatusOK {
		t.Fatalf("clear A relay_target_host: %d body=%s", rrAuto.Code, rrAuto.Body.String())
	}
	var autoA forwardDTO
	if err := json.Unmarshal(rrAuto.Body.Bytes(), &autoA); err != nil {
		t.Fatalf("decode autoA: %v", err)
	}
	if autoA.RelayTargetHost != "" || len(autoA.Targets) != 1 || autoA.Targets[0].Addr != "203.0.113.2:20001" {
		t.Fatalf("unexpected autoA: %+v", autoA)
	}
	if len(addrWarnings(autoA.Warnings)) != 0 {
		t.Fatalf("expected no warnings after clearing relay_target_host, got %v", addrWarnings(autoA.Warnings))
	}
}
