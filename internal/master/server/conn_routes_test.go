package server

import (
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestConnUIRoutes(t *testing.T) {
	nodes := []store.Node{{ID: 1, Name: "Demo HK", ReportedIPv4: "203.0.113.1"}, {ID: 2, Address: "203.0.113.2"}, {ID: 3, Address: "203.0.113.3"}}
	fid, iid := int64(20), int64(30)
	fs := []store.Forward{{ID: 10, Enabled: true, NodeID: 1, RelayForwardID: &fid, Targets: []wire.ForwardTarget{{Addr: "203.0.113.2:9000"}}}, {ID: 20, Enabled: true, NodeID: 2, Port: 9000, RelayInboundID: &iid, Targets: []wire.ForwardTarget{{Addr: "203.0.113.3:9100"}}}}
	ins := []store.Inbound{{ID: 30, NodeID: 3, Port: 9100, Tag: "demo", Enabled: true}}
	a := aggregatedConnDTO{NodeID: 1, connEnrichment: connEnrichment{IsForward: true, ForwardID: 10}, ConnInfo: wire.ConnInfo{ID: "a", InboundTag: "fwd-10", Source: "198.51.100.1:2000", Destination: "203.0.113.2:9000", UpstreamLocal: "198.51.100.9:3000", Start: 1, Network: "tcp"}}
	b := aggregatedConnDTO{NodeID: 2, connEnrichment: connEnrichment{IsForward: true, ForwardID: 20}, ConnInfo: wire.ConnInfo{ID: "b", InboundTag: "fwd-20", Source: "203.0.113.1:3000", Destination: "203.0.113.3:9100", UpstreamLocal: "203.0.113.2:4000", Start: 2, Network: "tcp"}}
	c := aggregatedConnDTO{NodeID: 3, ConnInfo: wire.ConnInfo{ID: "c", InboundTag: "demo", Source: "203.0.113.2:4000", Destination: "example.com:443", UserID: 77, Network: "tcp", Start: 3, Up: 123, Down: 234}}
	g := buildConnRoutes(fs, nodes, ins)
	result := g.merge([]aggregatedConnDTO{c, a, b})
	if len(result) != 1 {
		t.Fatal("two-hop NAT")
	}
	v := result[0]
	if v.ID != "c" || v.UserID != 77 || v.Source != a.Source || v.Start != 1 || v.Up != 123 || v.Down != 234 || v.Destination != c.Destination || len(v.Via) != 2 || v.Via[0].ID != "a" || v.Via[1].ID != "b" || !v.onNode(1) || !v.onNode(2) || !v.onNode(3) || v.onNode(4) {
		t.Fatal("incorrect path")
	}
	for _, id := range []int64{1, 2, 3} {
		if len(g.related(id)) != 3 {
			t.Fatal("node scope", id)
		}
	}
	if len(g.related(4)) != 1 {
		t.Fatal("unrelated node")
	}
	if got := g.merge([]aggregatedConnDTO{b, c}); len(got) != 1 || len(got[0].Via) != 1 {
		t.Fatal("single hop")
	}
	if len(g.merge([]aggregatedConnDTO{a, b})) != 2 {
		t.Fatal("offline landing")
	}
	for _, change := range []func(*aggregatedConnDTO, *aggregatedConnDTO){
		func(x, y *aggregatedConnDTO) { x.UpstreamLocal = "" },
		func(x, y *aggregatedConnDTO) { y.Source = "198.51.100.88:4000" },
		func(x, y *aggregatedConnDTO) { y.Source = "203.0.113.2:4001" },
		func(x, y *aggregatedConnDTO) { y.Network = "udp" },
		func(x, y *aggregatedConnDTO) { y.InboundTag = "other" },
		func(x, y *aggregatedConnDTO) { x.Destination = "203.0.113.3:9101" },
		func(x, y *aggregatedConnDTO) { y.NodeID = 1 },
	} {
		x, y := b, c
		change(&x, &y)
		if len(g.merge([]aggregatedConnDTO{x, y})) != 2 {
			t.Error("false match")
		}
	}
	d := c
	d.ID = "d"
	if len(g.merge([]aggregatedConnDTO{b, c, d})) != 3 {
		t.Fatal("ambiguous destination")
	}
	d = b
	d.ID = "other"
	if len(g.merge([]aggregatedConnDTO{b, d, c})) != 3 {
		t.Fatal("ambiguous source")
	}
	if got := g.merge([]aggregatedConnDTO{b, d, c}); got[0].MergeReason != "ambiguous" || got[1].MergeReason != "ambiguous" {
		t.Fatal("missing reverse conflict hint")
	}
	legacy := b
	legacy.UpstreamLocal = ""
	if got := g.merge([]aggregatedConnDTO{legacy, c}); got[0].MergeReason != "legacy" {
		t.Fatal("missing upgrade hint")
	}
	v6 := c
	v6.Source = "[2001:db8::5]:4000"
	fs[1].SendThrough = "2001:db8::5"
	if len(buildConnRoutes(fs, nodes, ins).merge([]aggregatedConnDTO{b, v6})) != 1 {
		t.Fatal("bound IPv6")
	}
	b.Network = "udp"
	c.Network = "udp"
	if len(g.merge([]aggregatedConnDTO{b, c})) != 1 {
		t.Fatal("UDP")
	}
	fs[1].RelayInboundID = nil
	fs[1].Targets = append([]wire.ForwardTarget{{Addr: "example.com:8000"}}, fs[1].Targets...)
	if len(buildConnRoutes(fs, nodes, ins).merge([]aggregatedConnDTO{b, c})) != 1 {
		t.Fatal("selected second target")
	}
	fs[1].RelayInboundID = &iid
	fs[1].PortSpan = 10
	ins[0].Protocol = wire.ProtoSnell
	ins[0].SettingsJSON = `{"port_range_start":9100,"port_range_end":9109}`
	ins[0].UserPorts = []store.UserPort{{UserID: 77, Port: 9104}}
	g = buildConnRoutes(fs, nodes, ins)
	b.InboundTag = "fwd-20-4"
	b.Destination = "203.0.113.3:9104"
	if len(g.merge([]aggregatedConnDTO{b, c})) != 1 {
		t.Fatal("offset")
	}
	c.UserID = 78
	if len(g.merge([]aggregatedConnDTO{b, c})) != 2 {
		t.Fatal("unknown port")
	}
}

func TestConnUIMappedTargets(t *testing.T) {
	for _, tc := range []struct {
		name, target, protocol                string
		manual, dedicated, expanded, conflict bool
		user                                  int64
		want                                  bool
	}{
		{name: "relay public port", target: "203.0.113.2:9200", want: true},
		{name: "range public port plus offset", target: "203.0.113.2:9204", protocol: wire.ProtoSnell, expanded: true, want: true},
		{name: "range wrong user", target: "203.0.113.2:9204", protocol: wire.ProtoSnell, expanded: true, user: 78},
		{name: "explicit single Snell target", target: "203.0.113.2:9204", protocol: wire.ProtoSnell, want: true},
		{name: "manual Snell user public port", target: "203.0.113.2:9204", protocol: wire.ProtoSnell, manual: true, want: true},
		{name: "manual Snell unallocated port", target: "203.0.113.2:9203", protocol: wire.ProtoSnell, manual: true},
		{name: "manual Snell wrong user", target: "203.0.113.2:9204", protocol: wire.ProtoSnell, manual: true, user: 78},
		{name: "manual Snell unknown user", target: "203.0.113.2:9204", protocol: wire.ProtoSnell, manual: true, user: 79},
		{name: "manual SS2022 dedicated port", target: "198.51.100.2:9104", protocol: wire.ProtoSS2022, manual: true, dedicated: true, want: true},
		{name: "manual public despite dedicated", target: "203.0.113.2:9200", manual: true, dedicated: true, want: true},
		{name: "manual detected IPv4", target: "203.0.113.3:9200", manual: true, dedicated: true, want: true},
		{name: "manual detected IPv6", target: "[2001:db8::2]:9204", protocol: wire.ProtoSnell, manual: true, dedicated: true, want: true},
		{name: "public host wrong listen port", target: "203.0.113.2:9100", manual: true, dedicated: true},
		{name: "dedicated host wrong public port", target: "198.51.100.2:9200", manual: true, dedicated: true},
		{name: "shared address and port", target: "203.0.113.2:9200", manual: true, conflict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes := []store.Node{{ID: 1}, {ID: 2, Address: "203.0.113.2", ReportedIPv4: "203.0.113.2", ReportedIPv6: "2001:db8::2"}}
			if tc.dedicated {
				nodes[1].RelayAddress = "198.51.100.2"
				nodes[1].ReportedIPv4 = "203.0.113.3"
			}
			in := store.Inbound{ID: 30, NodeID: 2, Tag: "demo", Enabled: true, Port: 9100, PublicPort: 9200, Protocol: tc.protocol}
			if tc.protocol != "" {
				in.SettingsJSON = `{"method":"2022-blake3-chacha20-poly1305","port_range_start":9100,"port_range_end":9109}`
				in.UserPorts = []store.UserPort{{UserID: 77, Port: 9104}, {UserID: 78, Port: 9105}}
			}
			ins := []store.Inbound{in}
			if tc.conflict {
				nodes = append(nodes, store.Node{ID: 3, Address: nodes[1].Address, ReportedIPv4: nodes[1].Address})
				other := in
				other.ID, other.NodeID = 31, 3
				ins = append(ins, other)
			}
			f := store.Forward{ID: 10, NodeID: 1, Enabled: true, Targets: []wire.ForwardTarget{{Addr: tc.target}}}
			if !tc.manual {
				f.RelayInboundID = &in.ID
			}
			tag := "fwd-10"
			if tc.expanded {
				tag, f.PortSpan, f.Targets[0].Addr = "fwd-10-4", 10, "203.0.113.2:9200"
			}
			g := buildConnRoutes([]store.Forward{f}, nodes, ins)
			relay := aggregatedConnDTO{NodeID: 1, connEnrichment: connEnrichment{IsForward: true, ForwardID: 10},
				ConnInfo: wire.ConnInfo{ID: "a", Network: "tcp", InboundTag: tag, Source: "198.51.100.1:3000", UpstreamLocal: "203.0.113.1:4000", Destination: tc.target}}
			land := aggregatedConnDTO{NodeID: 2, ConnInfo: wire.ConnInfo{ID: "b", Network: "tcp", InboundTag: in.Tag, UserID: 77, Source: relay.UpstreamLocal}}
			if tc.user != 0 {
				land.UserID = tc.user
			}
			got := g.merge([]aggregatedConnDTO{relay, land})
			if (len(got) == 1) != tc.want {
				t.Fatalf("%s: got %d rows, want merged=%v", tc.target, len(got), tc.want)
			}
			if tc.want && (!g.related(1)[2] || !g.related(2)[1] || !got[0].onNode(1) || !got[0].onNode(2) || got[0].Source != relay.Source) {
				t.Fatal("missing related server or merged source")
			}
			if tc.conflict && len(g.related(1)) != 1 {
				t.Fatal("ambiguous listener must not expand server scope")
			}
		})
	}
}

func TestConnUINextForwardPublicPort(t *testing.T) {
	nodes := []store.Node{{ID: 1}, {ID: 2, Address: "203.0.113.2"}, {ID: 3, Address: "203.0.113.3"}}
	in := store.Inbound{ID: 30, NodeID: 3, Port: 9100, PublicPort: 9200, Tag: "demo", Enabled: true}
	next := store.Forward{ID: 20, NodeID: 2, Port: 8100, PublicPort: 8200, Enabled: true, RelayInboundID: &in.ID, Targets: []wire.ForwardTarget{{Addr: "203.0.113.3:9200"}}}
	first := store.Forward{ID: 10, NodeID: 1, Enabled: true, RelayForwardID: &next.ID, Targets: []wire.ForwardTarget{{Addr: "203.0.113.2:8200"}}}
	g := buildConnRoutes([]store.Forward{first, next}, nodes, []store.Inbound{in})
	rows := []aggregatedConnDTO{
		{NodeID: 1, ConnInfo: wire.ConnInfo{ID: "a", Network: "tcp", InboundTag: "fwd-10", Source: "198.51.100.1:3000", UpstreamLocal: "203.0.113.1:4000", Destination: first.Targets[0].Addr}},
		{NodeID: 2, ConnInfo: wire.ConnInfo{ID: "b", Network: "tcp", InboundTag: "fwd-20", Source: "203.0.113.1:4000", UpstreamLocal: "203.0.113.2:5000", Destination: next.Targets[0].Addr}},
		{NodeID: 3, ConnInfo: wire.ConnInfo{ID: "c", Network: "tcp", InboundTag: in.Tag, Source: "203.0.113.2:5000", UserID: 77}},
	}
	for i, row := range rows {
		rows[i].connEnrichment = enrichConn(row.NodeID, row.ConnInfo, g.forwards, g.userByOffset)
	}
	if got := g.merge(rows); len(got) != 1 || len(got[0].Via) != 2 || !got[0].onNode(2) || len(g.related(2)) != 3 {
		t.Fatal("public ports on next forward and landing did not preserve both hops")
	}
}
