package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestSourceInfrastructure(t *testing.T) {
	nodes := []store.Node{{ID: 1, Name: "Demo HK", Address: "192.0.2.1", RelayAddress: "192.0.2.2", ReportedIPv4: "192.0.2.3", EgressIPs: "192.0.2.4"}}
	idx := indexSources(nodes, []store.Forward{{NodeID: 1, SendThrough: "192.0.2.5"}}, []store.Outbound{{NodeID: &nodes[0].ID, SettingsJSON: `{"send_through_v4":"192.0.2.8"}`}}, []store.ExtEntry{{Host: "example.com", Name: "Demo IX", SourceIPs: "198.51.100.2,192.0.2.1"}}, map[int64]hub.SessionAddrSnapshot{1: {ReportedV4: "192.0.2.6", RemoteIP: "192.0.2.7"}}, map[string][]netip.Addr{"example.com": {netip.MustParseAddr("198.51.100.1")}})
	for _, addr := range []string{"192.0.2.1:4000", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8"} {
		if v := idx.classify(addr); v.SourceKind != "relay_server" || v.SourceNodeID != 1 || v.SourceName != "Demo HK" {
			t.Fatalf("%s: %+v", addr, v)
		}
	}
	for _, ip := range []string{"198.51.100.1:1234", "198.51.100.2"} {
		if v := idx.classify(ip); v.SourceKind != "ext_entry" || v.SourceName != "Demo IX" {
			t.Fatal(v)
		}
	}
	if ips := idx.visitors([]string{"198.51.100.1", "192.0.2.5", "203.0.113.10"}); len(ips) != 1 || ips[0] != "203.0.113.10" {
		t.Fatal(ips)
	}
	if ips := idx.onlineVisitors([]hub.UserOnlineIPEntry{{IP: "192.0.2.2"}, {IP: "198.51.100.2"}}); len(ips) != 0 {
		t.Fatal(ips)
	}
}

func TestSourceBlockProtection(t *testing.T) {
	s, st, cookie := newIPLCTestServer(t)
	var calls atomic.Int32
	s.topology.dnsLookup = func(context.Context, string) ([]netip.Addr, error) {
		calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("192.0.2.15")}, nil
	}
	n, err := st.CreateNodeAtomic(t.Context(), store.CreateNodeAtomicParams{Name: "Demo HK", Address: "example.com", TokenHash: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.CreateOutbound(t.Context(), store.Outbound{Name: "Demo GZ", Type: "direct", NodeID: &n.ID, SettingsJSON: `{"send_through_v4":"198.51.100.16"}`}); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.15", "198.51.100.16", "198.51.100.0/24"} {
		r := httptest.NewRequest(http.MethodPost, "/api/ip-blocks", strings.NewReader(`{"prefixes":["`+ip+`"]}`))
		r.AddCookie(cookie)
		r.Header.Set("X-ZProxy-Request", "1")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 409 || !strings.Contains(w.Body.String(), "protected_ip") {
			t.Fatalf("block %s: %d", ip, w.Code)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("DNS lookup count %d", calls.Load())
	}
}

func TestSourceTopologyMissingForward(t *testing.T) {
	in := topologyBuildInput{Nodes: []store.Node{{ID: 1, Name: "Demo HK", Address: "192.0.2.1"}, {ID: 2, Name: "Demo GZ", Address: "192.0.2.2"}}, ConnSnap: &topologyConnSnapshot{ConnsByNode: map[int64][]topologyConnSample{2: {{NodeID: 2, Conn: wire.ConnInfo{ID: "snell-demo", Source: "192.0.2.1:4000", UserID: 7, InboundTag: "demo"}}}}}, GeoLookup: func(string) (string, string, string) { t.Error("looked up relay as visitor"); return "", "", "" }}
	result := buildTopologySources(in, buildTopologyGraph(in))
	if len(result.Users) != 1 || len(result.Users[0].Sources) != 1 || result.Users[0].Sources[0].IP != nil || result.Users[0].Sources[0].Kind != "unknown_relay" {
		t.Fatal("server misclassified as visitor")
	}
}
