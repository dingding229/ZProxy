package server

import (
	"encoding/json"
	"strings"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestSnellTargetScopes(t *testing.T) {
	caps := `["snell.live_targets.v1"]`
	key := connTargetKey{2, "demo", 7}
	c := wire.ConnInfo{ID: "snell-a", UserID: 7, InboundTag: "demo", Network: "tcp", Source: "192.0.2.1:4000"}
	target := wire.ConnTarget{InboundTag: "demo", UserID: 7, Network: "tcp", Destination: "203.0.113.2:443"}
	resp := wire.ConnListResp{Conns: []wire.ConnInfo{c}}
	if v := targetViews(2, caps, resp)[key]; v.TargetScope != "conn" || len(v.Targets) != 0 {
		t.Fatal("capable agent without targets")
	}
	resp.Targets = []wire.ConnTarget{target, {InboundTag: "other", UserID: 7}, {InboundTag: "demo", UserID: 8}}
	if len(targetViews(2, `["snell.v1"]`, resp)) != 0 {
		t.Fatal("legacy agent")
	}
	view := targetViews(2, caps, resp)[key]
	if view.TargetScope != "conn" || len(view.Targets) != 1 || view.Targets[0] != target {
		t.Fatal("single visitor")
	}
	in := store.Inbound{ID: 30, Tag: "demo", Port: 9000, NodeID: 2, Enabled: true}
	f := store.Forward{ID: 10, NodeID: 1, Enabled: true, RelayInboundID: &in.ID, Targets: []wire.ForwardTarget{{Addr: "198.51.100.2:9000"}}}
	g := buildConnRoutes([]store.Forward{f}, []store.Node{{ID: 1}, {ID: 2, Address: "198.51.100.2"}}, []store.Inbound{in})
	relay := aggregatedConnDTO{NodeID: 1, connEnrichment: connEnrichment{IsForward: true, ForwardID: 10}, ConnInfo: wire.ConnInfo{ID: "a", Network: "tcp", InboundTag: "fwd-10", UpstreamLocal: c.Source, Destination: f.Targets[0].Addr, Source: "192.0.2.5:5000"}}
	merged := g.merge([]aggregatedConnDTO{relay, {NodeID: 2, ConnInfo: c, connTargetView: view}})
	if len(merged) != 1 || !merged[0].onNode(1) || merged[0].NodeID != 2 || len(merged[0].Targets) != 1 || merged[0].Targets[0] != target {
		t.Fatal("landing scope after relay merge")
	}
	other := c
	other.ID = "snell-b"
	resp.Conns = append(resp.Conns, other)
	resp.TargetsTruncated = true
	view = targetViews(2, caps, resp)[key]
	if view.TargetScope != "user" || !view.TargetsTruncated || len(view.Targets) != 0 {
		t.Fatal("multiple visitors must never carry targets")
	}
	merged = g.merge([]aggregatedConnDTO{relay, {NodeID: 2, ConnInfo: c, connTargetView: view}})
	raw, err := json.Marshal(merged)
	if err != nil || strings.Contains(string(raw), target.Destination) {
		t.Fatal("shared target leaked to filtered row")
	}
	result := map[string]any{}
	addTargetGroups(result, []connTargetView{view, view})
	groups := result["target_groups"].([]*connTargetGroup)
	if len(groups) != 1 || groups[0].connTargetKey != key || len(groups[0].Targets) != 1 || groups[0].Targets[0] != target {
		t.Fatal("group summary")
	}
}
