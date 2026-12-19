package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestNF2MultiHopValidationCascadeSubAndDelete(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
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

	// Create 6 nodes to test up to 5-hop limit and 6th-hop rejection.
	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "JP-Landing", Address: "203.0.113.10", TokenHash: "hash-nf2-l"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	nodeB, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "JP-Relay", Address: "198.51.100.20", TokenHash: "hash-nf2-b"})
	if err != nil {
		t.Fatalf("CreateNode nodeB: %v", err)
	}
	nodeA, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "HK", Address: "198.51.100.30", TokenHash: "hash-nf2-a"})
	if err != nil {
		t.Fatalf("CreateNode nodeA: %v", err)
	}
	nodeC, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "SG", Address: "198.51.100.40", TokenHash: "hash-nf2-c"})
	nodeD, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "US", Address: "198.51.100.50", TokenHash: "hash-nf2-d"})
	nodeE, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "DE", Address: "198.51.100.60", TokenHash: "hash-nf2-e"})
	nodeF, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "UK", Address: "198.51.100.70", TokenHash: "hash-nf2-f"})

	// Create a user with subscription token.
	u, err := st.CreateUser(ctx, store.User{
		Name:     "nf2user",
		UUID:     "11111111-2222-3333-4444-555555555555",
		SubToken: "nf2-sub-token",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	_ = u

	// Create landing inbound (Shadowsocks, supports tcp+udp).
	rr := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", landing.ID), map[string]any{
		"name":     "JP-Landing | SS",
		"protocol": wire.ProtoShadowsocks,
		"port":     20001,
		"settings": map[string]any{
			"method": "aes-128-gcm",
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create landing inbound: %d %s", rr.Code, rr.Body.String())
	}
	var inbResp struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &inbResp)

	// 1. Create hop B (nodeB -> landing inbound), network tcp_udp (normalized to tcp+udp).
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/inbounds/%d/relays", inbResp.ID), map[string]any{
		"items": []map[string]any{
			{"node_id": nodeB.ID, "port": 31001, "network": "tcp_udp"},
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create hop B: %d %s", rr.Code, rr.Body.String())
	}
	var hopBResp struct {
		Relays []struct {
			ID      int64  `json:"id"`
			Network string `json:"network"`
			Port    int    `json:"port"`
		} `json:"relays"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &hopBResp)
	if len(hopBResp.Relays) != 1 || hopBResp.Relays[0].Network != wire.ForwardNetTCPUDP {
		t.Fatalf("unexpected hop B: %+v", hopBResp)
	}
	hopBID := hopBResp.Relays[0].ID

	// 2. Port suggest for chained relay on nodeA.
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/forwards/%d/relays/port-suggest?node_ids=%d", hopBID, nodeA.ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("port-suggest: %d %s", rr.Code, rr.Body.String())
	}

	// 3. Adjacent same-node rejected (nodeB -> nodeB).
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/forwards/%d/relays", hopBID), map[string]any{
		"items": []map[string]any{
			{"node_id": nodeB.ID, "port": 31002},
		},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for adjacent same-node, got %d %s", rr.Code, rr.Body.String())
	}

	// 4. Create hop A (nodeA -> hop B) with default network ("tcp", subset of "tcp+udp").
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/forwards/%d/relays", hopBID), map[string]any{
		"items": []map[string]any{
			{"node_id": nodeA.ID, "port": 32001},
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create hop A: %d %s", rr.Code, rr.Body.String())
	}
	var hopAResp struct {
		Relays []struct {
			ID             int64  `json:"id"`
			RelayForwardID *int64 `json:"relay_forward_id"`
			Network        string `json:"network"`
			Targets        []struct {
				Addr string `json:"addr"`
			} `json:"targets"`
			Chain *struct {
				Hops []struct {
					ForwardID int64  `json:"forward_id"`
					NodeID    int64  `json:"node_id"`
					NodeName  string `json:"node_name"`
					Port      int    `json:"port"`
				} `json:"hops"`
				Inbound *struct {
					ID       int64  `json:"id"`
					NodeName string `json:"node_name"`
					Name     string `json:"name"`
				} `json:"inbound"`
			} `json:"chain"`
		} `json:"relays"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &hopAResp)
	if len(hopAResp.Relays) != 1 {
		t.Fatalf("expected 1 hop A, got %d", len(hopAResp.Relays))
	}
	hopA := hopAResp.Relays[0]
	if hopA.RelayForwardID == nil || *hopA.RelayForwardID != hopBID {
		t.Fatalf("expected relay_forward_id=%d, got %v", hopBID, hopA.RelayForwardID)
	}
	if hopA.Network != wire.ForwardNetTCP {
		t.Fatalf("expected default network tcp, got %q", hopA.Network)
	}
	if len(hopA.Targets) != 1 || hopA.Targets[0].Addr != "198.51.100.20:31001" {
		t.Fatalf("unexpected hop A targets: %+v", hopA.Targets)
	}
	if hopA.Chain == nil || len(hopA.Chain.Hops) != 2 || hopA.Chain.Inbound == nil {
		t.Fatalf("expected 2-hop chain with inbound, got %+v", hopA.Chain)
	}
	if hopA.Chain.Hops[0].NodeName != "HK" || hopA.Chain.Hops[1].NodeName != "JP-Relay" || hopA.Chain.Inbound.NodeName != "JP-Landing" {
		t.Fatalf("unexpected chain order: %+v", hopA.Chain)
	}

	// 5. Network subset violation: hop A is tcp, downstream C trying tcp_udp or udp must fail.
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/forwards/%d/relays", hopA.ID), map[string]any{
		"items": []map[string]any{
			{"node_id": nodeC.ID, "port": 33001, "network": "tcp_udp"},
		},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for network subset violation (tcp_udp over tcp), got %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/forwards/%d/relays", hopA.ID), map[string]any{
		"items": []map[string]any{
			{"node_id": nodeC.ID, "port": 33001, "network": "udp"},
		},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for network subset violation (udp over tcp), got %d %s", rr.Code, rr.Body.String())
	}

	// 6. Non-adjacent same-node allowed: nodeB -> hop A (on nodeA) -> hop B (on nodeB) -> landing.
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/forwards/%d/relays", hopA.ID), map[string]any{
		"items": []map[string]any{
			{"node_id": nodeB.ID, "port": 31099, "network": "tcp"},
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected non-adjacent same-node to succeed, got %d %s", rr.Code, rr.Body.String())
	}
	var nonAdjResp struct {
		Relays []struct {
			ID int64 `json:"id"`
		} `json:"relays"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &nonAdjResp)
	// Clean up this non-adjacent hop so we can test 5-hop limit cleanly.
	rr = doJSON(http.MethodDelete, fmt.Sprintf("/api/forwards/%d", nonAdjResp.Relays[0].ID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete non-adjacent hop: %d %s", rr.Code, rr.Body.String())
	}

	// 7. Cycle detection: PUT hop B to point to hop A must fail with 400.
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/forwards/%d", hopBID), map[string]any{
		"relay_forward_id": hopA.ID,
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for cycle, got %d %s", rr.Code, rr.Body.String())
	}

	// 8. 5-hop limit: B(1) <- A(2) <- C(3) <- D(4) <- E(5) OK; F(6) -> 400 forward_chain_too_long.
	createHop := func(upstreamID, nodeID int64, port int) (int64, *httptest.ResponseRecorder) {
		r := doJSON(http.MethodPost, fmt.Sprintf("/api/forwards/%d/relays", upstreamID), map[string]any{
			"items": []map[string]any{{"node_id": nodeID, "port": port, "network": "tcp"}},
		})
		if r.Code != http.StatusCreated {
			return 0, r
		}
		var out struct {
			Relays []struct {
				ID int64 `json:"id"`
			} `json:"relays"`
		}
		_ = json.Unmarshal(r.Body.Bytes(), &out)
		return out.Relays[0].ID, r
	}
	hopCID, rC := createHop(hopA.ID, nodeC.ID, 33001)
	if rC.Code != http.StatusCreated {
		t.Fatalf("create hop 3 (C): %d %s", rC.Code, rC.Body.String())
	}
	hopDID, rD := createHop(hopCID, nodeD.ID, 34001)
	if rD.Code != http.StatusCreated {
		t.Fatalf("create hop 4 (D): %d %s", rD.Code, rD.Body.String())
	}
	hopEID, rE := createHop(hopDID, nodeE.ID, 35001)
	if rE.Code != http.StatusCreated {
		t.Fatalf("create hop 5 (E): %d %s", rE.Code, rE.Body.String())
	}
	_, rF := createHop(hopEID, nodeF.ID, 36001)
	if rF.Code != http.StatusBadRequest || !strings.Contains(rF.Body.String(), "forward_chain_too_long") {
		t.Fatalf("expected 400 forward_chain_too_long for hop 6, got %d %s", rF.Code, rF.Body.String())
	}
	// Delete E, D, C to keep subscription assertion focused on A -> B -> Landing.
	for _, id := range []int64{hopEID, hopDID, hopCID} {
		r := doJSON(http.MethodDelete, fmt.Sprintf("/api/forwards/%d", id), nil)
		if r.Code != http.StatusOK {
			t.Fatalf("cleanup delete hop %d: %d %s", id, r.Code, r.Body.String())
		}
	}

	// 9. Cascade rebuild: change hop B's listen port 31001 -> 31555; hop A's targets must update and nodeA revision must bump.
	nodeABefore, _ := st.GetNode(ctx, nodeA.ID)
	rr = doJSON(http.MethodPut, fmt.Sprintf("/api/forwards/%d", hopBID), map[string]any{
		"port": 31555,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("update hop B port: %d %s", rr.Code, rr.Body.String())
	}
	nodeAAfter, _ := st.GetNode(ctx, nodeA.ID)
	if nodeAAfter.Revision <= nodeABefore.Revision {
		t.Fatalf("expected nodeA revision to bump on hop B port change: before=%d after=%d", nodeABefore.Revision, nodeAAfter.Revision)
	}
	gotA, err := st.GetForward(ctx, hopA.ID)
	if err != nil {
		t.Fatalf("GetForward hop A: %v", err)
	}
	if len(gotA.Targets) != 1 || gotA.Targets[0].Addr != "198.51.100.20:31555" {
		t.Fatalf("expected hop A target 198.51.100.20:31555 after cascade, got %+v", gotA.Targets)
	}

	// 10. Upstream disabled stops downstream from being pushed to Agent.
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/forwards/%d/disable", hopBID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("disable hop B: %d %s", rr.Code, rr.Body.String())
	}
	snapDisabled, err := configbuild.BuildForNode(ctx, st, nodeA.ID)
	if err != nil {
		t.Fatalf("BuildNodeConfig nodeA (disabled upstream): %v", err)
	}
	if len(snapDisabled.Forwards) != 0 {
		t.Fatalf("expected 0 forwards pushed to nodeA when upstream B is disabled, got %d", len(snapDisabled.Forwards))
	}
	// Re-enable hop B -> hop A resumes.
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/forwards/%d/enable", hopBID), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("re-enable hop B: %d %s", rr.Code, rr.Body.String())
	}
	snapEnabled, err := configbuild.BuildForNode(ctx, st, nodeA.ID)
	if err != nil {
		t.Fatalf("BuildNodeConfig nodeA (enabled upstream): %v", err)
	}
	if len(snapEnabled.Forwards) != 1 || snapEnabled.Forwards[0].Targets[0].Addr != "198.51.100.20:31555" {
		t.Fatalf("expected 1 forward with target 198.51.100.20:31555 on nodeA, got %+v", snapEnabled.Forwards)
	}

	// 11. Subscription outputs 3 entries: direct, via B, via A with "HK → JP-Relay → JP-Landing | SS".
	usersList, _ := st.ListUsers(ctx)
	var uIDs []int64
	for _, u := range usersList {
		uIDs = append(uIDs, u.ID)
	}
	mustBindAllSubNodesPlan(t, st, "p-nf2-1", uIDs...)
	subReq := httptest.NewRequest(http.MethodGet, "/sub/nf2-sub-token?target=clash", nil)
	subRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(subRR, subReq)
	if subRR.Code != http.StatusOK {
		t.Fatalf("GET /sub clash: %d %s", subRR.Code, subRR.Body.String())
	}
	var clash struct {
		Proxies []struct {
			Name   string `yaml:"name"`
			Server string `yaml:"server"`
			Port   int    `yaml:"port"`
		} `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(subRR.Body.Bytes(), &clash); err != nil {
		t.Fatalf("unmarshal clash yaml: %v", err)
	}
	if len(clash.Proxies) != 3 {
		t.Fatalf("expected 3 proxies (direct, via B, via A), got %d: %+v", len(clash.Proxies), clash.Proxies)
	}
	byName := make(map[string]struct {
		Server string
		Port   int
	})
	for _, p := range clash.Proxies {
		byName[p.Name] = struct {
			Server string
			Port   int
		}{Server: p.Server, Port: p.Port}
	}
	if p, ok := byName["JP-Landing | Shadowsocks"]; !ok || p.Server != "203.0.113.10" || p.Port != 20001 {
		t.Fatalf("missing/wrong direct proxy: %+v", byName)
	}
	if p, ok := byName["JP-Relay -> JP-Landing | Shadowsocks"]; !ok || p.Server != "198.51.100.20" || p.Port != 31555 {
		t.Fatalf("missing/wrong 1-hop proxy: %+v", byName)
	}
	if p, ok := byName["HK -> JP-Landing | Shadowsocks"]; !ok || p.Server != "198.51.100.30" || p.Port != 32001 {
		t.Fatalf("missing/wrong 2-hop proxy: %+v", byName)
	}

	// 12. DELETE hop B while hop A depends on it -> 409 forward_in_use with downstreams.
	rr = doJSON(http.MethodDelete, fmt.Sprintf("/api/forwards/%d", hopBID), nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 forward_in_use, got %d %s", rr.Code, rr.Body.String())
	}
	var errResp struct {
		Error struct {
			Code    string `json:"code"`
			Details struct {
				Downstreams []struct {
					ID       int64  `json:"id"`
					NodeName string `json:"node_name"`
				} `json:"downstreams"`
			} `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("unmarshal 409 body: %v", err)
	}
	if errResp.Error.Code != "forward_in_use" || len(errResp.Error.Details.Downstreams) != 1 || errResp.Error.Details.Downstreams[0].ID != hopA.ID {
		t.Fatalf("unexpected 409 payload: %+v", errResp)
	}

	// 13. API endpoints include chain & relay_forward_id: GET /api/forwards/{id}, GET /api/inbounds/{id}, GET /api/nodes/{id}.
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/forwards/%d", hopA.ID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"relay_forward_id"`) || !strings.Contains(rr.Body.String(), `"chain"`) {
		t.Fatalf("GET /api/forwards/{id} missing chain/relay_forward_id: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/inbounds/%d", inbResp.ID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"chain"`) {
		t.Fatalf("GET /api/inbounds/{id} missing chain: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d", nodeA.ID), nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"chain"`) {
		t.Fatalf("GET /api/nodes/{id} missing chain: %d %s", rr.Code, rr.Body.String())
	}

	// 14. Deleting landing inbound cascades the entire chain (B and A both deleted, nodeA & nodeB revisions bumped).
	nodeBRevBefore, _ := st.GetNode(ctx, nodeB.ID)
	nodeARevBefore, _ := st.GetNode(ctx, nodeA.ID)
	rr = doJSON(http.MethodDelete, fmt.Sprintf("/api/inbounds/%d", inbResp.ID), nil)
	if rr.Code != http.StatusOK && rr.Code != http.StatusNoContent {
		t.Fatalf("delete landing inbound: %d %s", rr.Code, rr.Body.String())
	}
	if _, err := st.GetForward(ctx, hopBID); err == nil {
		t.Fatalf("expected hop B to be cascade deleted")
	}
	if _, err := st.GetForward(ctx, hopA.ID); err == nil {
		t.Fatalf("expected hop A to be cascade deleted")
	}
	nodeBRevAfter, _ := st.GetNode(ctx, nodeB.ID)
	nodeARevAfter, _ := st.GetNode(ctx, nodeA.ID)
	if nodeBRevAfter.Revision <= nodeBRevBefore.Revision || nodeARevAfter.Revision <= nodeARevBefore.Revision {
		t.Fatalf("expected nodeA and nodeB revisions to bump on landing inbound delete")
	}
}

func TestNF2MultiHopPortRangeExpansion(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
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

	landing, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "JP", Address: "203.0.113.11", TokenHash: "hash-nf2-r-l"})
	nodeB, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "RelayB", Address: "198.51.100.21", TokenHash: "hash-nf2-r-b"})
	nodeA, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "RelayA", Address: "198.51.100.31", TokenHash: "hash-nf2-r-a"})

	_, err := st.CreateUser(ctx, store.User{
		Name:     "rangeuser",
		UUID:     "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		SubToken: "nf2-range-token",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Create Snell port-range inbound (30000..30004, span=5).
	rr := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", landing.ID), map[string]any{
		"name":     "JP | Snell",
		"protocol": wire.ProtoSnell,
		"port":     0,
		"settings": map[string]any{
			"version":          6,
			"mode":             "default",
			"port_range_start": 30000,
			"port_range_end":   30004,
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create snell range inbound: %d %s", rr.Code, rr.Body.String())
	}
	var inb struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &inb)

	// Hop B on nodeB: 40000..40004 (span=5).
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/inbounds/%d/relays", inb.ID), map[string]any{
		"items": []map[string]any{{"node_id": nodeB.ID, "port": 40000, "network": "tcp"}},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create range hop B: %d %s", rr.Code, rr.Body.String())
	}
	var hopBResp struct {
		Relays []struct {
			ID      int64 `json:"id"`
			Port    int   `json:"port"`
			PortEnd int   `json:"port_end"`
		} `json:"relays"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &hopBResp)
	if len(hopBResp.Relays) != 1 || hopBResp.Relays[0].Port != 40000 || hopBResp.Relays[0].PortEnd != 40004 {
		t.Fatalf("expected hop B 40000..40004, got %+v", hopBResp)
	}

	// Hop A on nodeA -> hop B: 50000..50004 (span=5).
	rr = doJSON(http.MethodPost, fmt.Sprintf("/api/forwards/%d/relays", hopBResp.Relays[0].ID), map[string]any{
		"items": []map[string]any{{"node_id": nodeA.ID, "port": 50000, "network": "tcp"}},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create range hop A: %d %s", rr.Code, rr.Body.String())
	}
	var hopAResp struct {
		Relays []struct {
			ID      int64 `json:"id"`
			Port    int   `json:"port"`
			PortEnd int   `json:"port_end"`
		} `json:"relays"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &hopAResp)
	if len(hopAResp.Relays) != 1 || hopAResp.Relays[0].Port != 50000 || hopAResp.Relays[0].PortEnd != 50004 {
		t.Fatalf("expected hop A 50000..50004, got %+v", hopAResp)
	}

	// BuildNodeConfig for nodeA should expand offset for rangeuser: 50000+offset -> 198.51.100.21 : 40000+offset.
	usersList2, _ := st.ListUsers(ctx)
	var uIDs2 []int64
	for _, u := range usersList2 {
		uIDs2 = append(uIDs2, u.ID)
	}
	mustBindAllSubNodesPlan(t, st, "p-nf2-2", uIDs2...)
	snapA, err := configbuild.BuildForNode(ctx, st, nodeA.ID)
	if err != nil {
		t.Fatalf("BuildNodeConfig nodeA: %v", err)
	}
	if len(snapA.Forwards) != 1 {
		t.Fatalf("expected 1 expanded forward on nodeA for 1 active user, got %d: %+v", len(snapA.Forwards), snapA.Forwards)
	}
	fwA := snapA.Forwards[0]
	offset := fwA.Port - 50000
	if offset < 0 || offset >= 5 {
		t.Fatalf("unexpected expanded listen port %d", fwA.Port)
	}
	wantAddr := fmt.Sprintf("198.51.100.21:%d", 40000+offset)
	if len(fwA.Targets) != 1 || fwA.Targets[0].Addr != wantAddr {
		t.Fatalf("expected target %s, got %+v", wantAddr, fwA.Targets)
	}
}
