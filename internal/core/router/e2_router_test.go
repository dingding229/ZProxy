package router

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	xraygeo "github.com/xtls/xray-core/common/geodata"

	"zproxy/internal/core"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

type stubDialer struct {
	mu      sync.Mutex
	dialed  []core.Destination
	handler func(dst core.Destination) (net.Conn, error)
}

func (s *stubDialer) DialTCP(_ context.Context, dst core.Destination) (net.Conn, error) {
	s.mu.Lock()
	s.dialed = append(s.dialed, dst)
	h := s.handler
	s.mu.Unlock()
	if h != nil {
		return h(dst)
	}
	c1, c2 := net.Pipe()
	go func() {
		_, _ = io.Copy(c2, c2)
		_ = c2.Close()
	}()
	return c1, nil
}

func (s *stubDialer) ListenPacket(_ context.Context) (net.PacketConn, error) {
	return nil, errors.New("udp not supported")
}

func (s *stubDialer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.dialed)
}

func TestCompiledRouting_AllConditionsAndOrOrder(t *testing.T) {
	tmp := t.TempDir()
	gsPath := filepath.Join(tmp, "geosite.dat")
	giPath := filepath.Join(tmp, "geoip.dat")

	gsBytes := EncodeGeoSiteDat(map[string][]*xraygeo.Domain{
		"test": {
			{
				Type:  xraygeo.Domain_Domain,
				Value: "geo-only.example",
				Attribute: []*xraygeo.Domain_Attribute{
					{Key: "ads"},
				},
			},
			{
				Type:  xraygeo.Domain_Domain,
				Value: "geo-plain.example",
			},
		},
		"unused_huge": {
			{Type: xraygeo.Domain_Domain, Value: "ignored.example"},
		},
	})
	if err := os.WriteFile(gsPath, gsBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	giBytes := EncodeGeoIPDat(map[string][]netip.Prefix{
		"cn": {netip.MustParsePrefix("114.114.114.0/24")},
	})
	if err := os.WriteFile(giPath, giBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	spec := &wire.RoutingSpec{
		DomainStrategy:  wire.RouteDomainIPIfNonMatch,
		DefaultOutbound: wire.OutboundTagDirect,
		Sniffing:        wire.SniffingSpec{Enabled: true},
		Rules: []wire.RoutingRule{
			// 1: AND(domain_suffix, ports) -> out-1
			{
				ID:           1,
				OutboundTag:  "out-1",
				DomainSuffix: []string{"openai.com", "chatgpt.com"},
				Ports:        "443,8000-8100",
			},
			// 2: domain_full OR domain_keyword OR domain_regexp
			{
				ID:            2,
				OutboundTag:   "out-2",
				DomainFull:    []string{"exact.test"},
				DomainKeyword: []string{"kwmatch"},
				DomainRegexp:  []string{`^api-[0-9]+\.demo\.test$`},
			},
			// 3: geosite with @attr
			{
				ID:          3,
				OutboundTag: wire.OutboundTagBlock,
				GeoSite:     []string{"test@ads"},
			},
			// 4: geoip + network
			{
				ID:          4,
				OutboundTag: "out-cn",
				GeoIP:       []string{"cn"},
				Network:     "tcp",
			},
			// 5: ip_cidr
			{
				ID:          5,
				OutboundTag: wire.OutboundTagBlock,
				IPCIDR:      []string{"10.0.0.0/8", "fc00::/7"},
			},
			// 6: protocols + inbound_tags + user_ids
			{
				ID:          6,
				OutboundTag: "out-user",
				Protocols:   []string{wire.SniffBitTorrent},
				InboundTags: []string{"vless-1"},
				UserIDs:     []int64{42},
			},
		},
	}

	sites, err := LoadGeoSiteSelective(gsPath, []string{"test@ads"})
	if err != nil {
		t.Fatalf("LoadGeoSiteSelective: %v", err)
	}
	ips, err := LoadGeoIPSelective(giPath, []string{"cn"})
	if err != nil {
		t.Fatalf("LoadGeoIPSelective: %v", err)
	}
	cr, err := CompileRouting(spec, &GeoDataSet{Sites: sites, IPs: ips}, nil)
	if err != nil {
		t.Fatalf("CompileRouting: %v", err)
	}
	cr.lookupFn = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "cn-host.test" {
			return []netip.Addr{netip.MustParseAddr("114.114.114.114")}, nil
		}
		return nil, nil
	}

	tests := []struct {
		name   string
		in     MatchInput
		wantOB string
		wantID int64
	}{
		{
			name:   "AND satisfied (suffix + port in range)",
			in:     MatchInput{Destination: core.Destination{Host: "api.openai.com", Port: 8050}, Network: "tcp"},
			wantOB: "out-1",
			wantID: 1,
		},
		{
			name:   "AND failed (suffix ok, port mismatch -> default)",
			in:     MatchInput{Destination: core.Destination{Host: "api.openai.com", Port: 80}, Network: "tcp"},
			wantOB: wire.OutboundTagDirect,
			wantID: 0,
		},
		{
			name:   "domain_full",
			in:     MatchInput{Destination: core.Destination{Host: "exact.test", Port: 443}, Network: "tcp"},
			wantOB: "out-2",
			wantID: 2,
		},
		{
			name:   "domain_keyword",
			in:     MatchInput{Destination: core.Destination{Host: "foo-kwmatch-bar.org", Port: 443}, Network: "tcp"},
			wantOB: "out-2",
			wantID: 2,
		},
		{
			name:   "domain_regexp",
			in:     MatchInput{Destination: core.Destination{Host: "api-99.demo.test", Port: 443}, Network: "tcp"},
			wantOB: "out-2",
			wantID: 2,
		},
		{
			name:   "geosite with attr matches",
			in:     MatchInput{Destination: core.Destination{Host: "sub.geo-only.example", Port: 443}, Network: "tcp"},
			wantOB: wire.OutboundTagBlock,
			wantID: 3,
		},
		{
			name:   "geosite without attr does not match test@ads",
			in:     MatchInput{Destination: core.Destination{Host: "geo-plain.example", Port: 443}, Network: "tcp"},
			wantOB: wire.OutboundTagDirect,
			wantID: 0,
		},
		{
			name:   "ip_if_non_match resolves domain and hits geoip:cn",
			in:     MatchInput{Destination: core.Destination{Host: "cn-host.test", Port: 443}, Network: "tcp"},
			wantOB: "out-cn",
			wantID: 4,
		},
		{
			name:   "geoip:cn skipped when network is udp",
			in:     MatchInput{Destination: core.Destination{Host: "114.114.114.114", Port: 53}, Network: "udp"},
			wantOB: wire.OutboundTagDirect,
			wantID: 0,
		},
		{
			name:   "ipv4 cidr match",
			in:     MatchInput{Destination: core.Destination{Host: "10.1.2.3", Port: 80}, Network: "tcp"},
			wantOB: wire.OutboundTagBlock,
			wantID: 5,
		},
		{
			name:   "ipv6 cidr match",
			in:     MatchInput{Destination: core.Destination{Host: "fd00::1", Port: 80}, Network: "tcp"},
			wantOB: wire.OutboundTagBlock,
			wantID: 5,
		},
		{
			name:   "protocol + inbound_tag + user_id",
			in:     MatchInput{SniffedProto: wire.SniffBitTorrent, Inbound: "vless-1", UserID: 42, Network: "tcp", Destination: core.Destination{Host: "1.1.1.1", Port: 6881}},
			wantOB: "out-user",
			wantID: 6,
		},
		{
			name:   "default fallback",
			in:     MatchInput{Destination: core.Destination{Host: "unmatched.example", Port: 443}, Network: "tcp"},
			wantOB: wire.OutboundTagDirect,
			wantID: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ob, id := cr.Match(context.Background(), tc.in)
			if ob != tc.wantOB || id != tc.wantID {
				t.Fatalf("Match(%+v) = (%q, %d), want (%q, %d)", tc.in, ob, id, tc.wantOB, tc.wantID)
			}
		})
	}
}

func TestStreamingProtoWire_OnlyParsesReferencedCategories(t *testing.T) {
	tmp := t.TempDir()
	gsPath := filepath.Join(tmp, "geosite.dat")
	giPath := filepath.Join(tmp, "geoip.dat")

	entries := make(map[string][]*xraygeo.Domain, 100)
	entries["target"] = []*xraygeo.Domain{
		{Type: xraygeo.Domain_Domain, Value: "hit.example.com"},
	}
	for i := 0; i < 99; i++ {
		doms := make([]*xraygeo.Domain, 200)
		for j := range doms {
			doms[j] = &xraygeo.Domain{Type: xraygeo.Domain_Domain, Value: "noise-domain-padding-entry.example.org"}
		}
		entries["noise-"+string(rune('a'+i%26))+string(rune('0'+i/26))] = doms
	}
	if err := os.WriteFile(gsPath, EncodeGeoSiteDat(entries), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadGeoSiteSelective(gsPath, []string{"target"})
	if err != nil {
		t.Fatalf("LoadGeoSiteSelective: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("expected only 1 category loaded, got %d", len(loaded))
	}
	if len(loaded["target"]) != 1 || loaded["target"][0].Value != "hit.example.com" {
		t.Fatalf("unexpected target domains: %+v", loaded["target"])
	}

	ipEntries := make(map[string][]netip.Prefix, 50)
	ipEntries["private"] = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	for i := 0; i < 49; i++ {
		cidrs := make([]netip.Prefix, 100)
		for j := range cidrs {
			cidrs[j] = netip.PrefixFrom(netip.AddrFrom4([4]byte{1, byte(i + 1), byte(j), 0}), 24)
		}
		ipEntries["other-"+string(rune('a'+i%26))+string(rune('0'+i/26))] = cidrs
	}
	if err := os.WriteFile(giPath, EncodeGeoIPDat(ipEntries), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedIP, err := LoadGeoIPSelective(giPath, []string{"private"})
	if err != nil {
		t.Fatalf("LoadGeoIPSelective: %v", err)
	}
	if len(loadedIP) != 1 || len(loadedIP["private"]) != 1 {
		t.Fatalf("expected only 1 geoip category loaded, got %+v", loadedIP)
	}
}

func buildTLSClientHello(sni string) []byte {
	c1, c2 := net.Pipe()
	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		tmp := make([]byte, 4096)
		n, _ := c2.Read(tmp)
		buf.Write(tmp[:n])
		_ = c2.Close()
	}()
	tc := tls.Client(c1, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
	_ = tc.Handshake()
	_ = c1.Close()
	<-done
	return buf.Bytes()
}

type stubResolver struct {
	m map[string]core.Outbound
}

func (sr stubResolver) Acquire(tag string) (core.Outbound, func(), bool) {
	ob, ok := sr.m[tag]
	return ob, func() {}, ok
}

func TestSniffer_TLS_HTTP_BT_AndPrefixReplayNoDataLoss(t *testing.T) {
	sniPayload := append(buildTLSClientHello("sni.example.test"), []byte("TRAILING-BYTES-12345")...)
	var received bytes.Buffer
	var recvDone sync.WaitGroup
	recvDone.Add(1)

	out1 := &stubDialer{
		handler: func(dst core.Destination) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer recvDone.Done()
				defer c2.Close()
				buf := make([]byte, len(sniPayload))
				_, _ = io.ReadFull(c2, buf)
				received.Write(buf)
			}()
			return c1, nil
		},
	}
	directOut := &stubDialer{}

	r := New(directOut, tracker.New(), stats.New(), nil)
	r.SetOutboundResolver(stubResolver{m: map[string]core.Outbound{
		"out-1":               out1,
		wire.OutboundTagDirect: directOut,
	}})
	cr, err := CompileRouting(&wire.RoutingSpec{
		DefaultOutbound: wire.OutboundTagDirect,
		Sniffing:        wire.SniffingSpec{Enabled: true, TimeoutMs: 300},
		Rules: []wire.RoutingRule{
			{ID: 10, OutboundTag: "out-1", DomainSuffix: []string{"example.test"}},
			{ID: 11, OutboundTag: wire.OutboundTagBlock, Protocols: []string{wire.SniffBitTorrent}},
		},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.SetCompiledRouter(cr)

	clientConn, serverConn := net.Pipe()
	go func() {
		_, _ = clientConn.Write(sniPayload)
		_ = clientConn.Close()
	}()

	r.HandleTCP(context.Background(), core.Metadata{
		Inbound:     "in1",
		UserID:      1,
		Destination: core.Destination{Addr: netip.MustParseAddr("1.2.3.4"), Port: 443},
	}, serverConn)

	if out1.count() != 1 || directOut.count() != 0 {
		t.Fatalf("expected out1=1 direct=0, got out1=%d direct=%d", out1.count(), directOut.count())
	}
	recvDone.Wait()
	if !bytes.Equal(received.Bytes(), sniPayload) {
		t.Fatalf("prefix replay mismatch: got %d bytes, want %d bytes", received.Len(), len(sniPayload))
	}

	// HTTP Host sniffing
	httpPayload := []byte("GET /index.html HTTP/1.1\r\nHost: http.example.test:80\r\n\r\n")
	c1, s1 := net.Pipe()
	go func() {
		_, _ = c1.Write(httpPayload)
		_ = c1.Close()
	}()
	prefix, proto, domain := PeekAndSniffTCP(s1, 200*time.Millisecond)
	_ = s1.Close()
	if proto != wire.SniffHTTP || domain != "http.example.test" {
		t.Fatalf("HTTP sniff got proto=%q domain=%q", proto, domain)
	}
	if !bytes.Equal(prefix, httpPayload) {
		t.Fatalf("HTTP prefix mismatch")
	}

	// BitTorrent handshake sniffing + block rule
	btPayload := append([]byte{19}, []byte("BitTorrent protocol")...)
	btPayload = append(btPayload, make([]byte, 48)...)
	c2, s2 := net.Pipe()
	go func() {
		_, _ = c2.Write(btPayload)
		_ = c2.Close()
	}()
	r.HandleTCP(context.Background(), core.Metadata{
		Inbound:     "in1",
		UserID:      1,
		Destination: core.Destination{Addr: netip.MustParseAddr("5.6.7.8"), Port: 6881},
	}, s2)
	if directOut.count() != 0 {
		t.Fatalf("BT should have been blocked, but directOut dialed %d times", directOut.count())
	}

	obs, hits := r.SnapshotRoutingStats()
	if len(obs) == 0 {
		t.Fatalf("expected non-empty outbound traffic stats")
	}
	hitMap := make(map[int64]uint64)
	for _, h := range hits {
		hitMap[h.RuleID] = h.Count
	}
	if hitMap[10] != 1 || hitMap[11] != 1 {
		t.Fatalf("unexpected rule hits: %+v", hitMap)
	}
}

func TestQ1_M8_RouterConnLimits(t *testing.T) {
	r := New(&stubDialer{}, tracker.New(), stats.New(), nil)
	r.SetConnLimits(3, 2) // global=3, per-user=2 (TCP & UDP separately)

	// Hold 2 TCP slots for user 1
	rel1, ok := r.tryAcquireSlot(false, 1)
	if !ok {
		t.Fatal("user 1 TCP #1 should succeed")
	}
	rel2, ok := r.tryAcquireSlot(false, 1)
	if !ok {
		t.Fatal("user 1 TCP #2 should succeed")
	}
	// 3rd TCP for user 1 -> exceeds per-user limit (2)
	if _, ok := r.tryAcquireSlot(false, 1); ok {
		t.Fatal("user 1 TCP #3 should be rejected")
	}
	// User 2 TCP #1 -> succeeds (global=3)
	rel3, ok := r.tryAcquireSlot(false, 2)
	if !ok {
		t.Fatal("user 2 TCP #1 should succeed")
	}
	// User 3 TCP #1 -> exceeds global limit (3)
	if _, ok := r.tryAcquireSlot(false, 3); ok {
		t.Fatal("user 3 TCP #1 should be rejected by global limit")
	}

	// UDP is counted separately: user 1 UDP #1 and #2 must still succeed!
	uRel1, ok := r.tryAcquireSlot(true, 1)
	if !ok {
		t.Fatal("user 1 UDP #1 should succeed independently of TCP")
	}
	uRel2, ok := r.tryAcquireSlot(true, 1)
	if !ok {
		t.Fatal("user 1 UDP #2 should succeed")
	}
	if _, ok := r.tryAcquireSlot(true, 1); ok {
		t.Fatal("user 1 UDP #3 should be rejected")
	}

	rejTCP, rejUDP := r.RejectedCounts()
	if rejTCP != 2 || rejUDP != 1 {
		t.Fatalf("expected rejected (tcp=2, udp=1), got (%d, %d)", rejTCP, rejUDP)
	}

	// Releasing a slot allows a new connection
	rel1()
	rel1() // idempotent
	rel4, ok := r.tryAcquireSlot(false, 1)
	if !ok {
		t.Fatal("user 1 TCP should succeed after release")
	}
	rel2()
	rel3()
	rel4()
	uRel1()
	uRel2()
}
