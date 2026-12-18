package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

type sourceInfo struct {
	SourceKind   string `json:"source_kind,omitempty"`
	SourceNodeID int64  `json:"source_node_id,omitempty"`
	SourceName   string `json:"source_name,omitempty"`
}

type sourceIndex map[netip.Addr]sourceInfo

func (idx sourceIndex) classify(raw string) sourceInfo {
	if ip, ok := hub.ParseIPHost(raw); ok {
		if v, known := idx[ip]; known {
			return v
		}
	}
	return sourceInfo{SourceKind: "visitor"}
}

func (idx sourceIndex) add(ip netip.Addr, src sourceInfo) {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() {
		return
	}
	if old, ok := idx[ip]; ok {
		if old == src || old.SourceKind == "relay_server" && src.SourceKind == "ext_entry" {
			return
		}
		if old.SourceKind == src.SourceKind {
			src = sourceInfo{SourceKind: old.SourceKind, SourceName: "（多个地址归属）"}
		}
	}
	idx[ip] = src
}

func sourceHosts(nodes []store.Node, entries []store.ExtEntry) []store.ExtEntry {
	// Reuse the topology DNS singleflight and bounded first lookup. Even when
	// source_ips is supplied, the public host itself must not be blockable.
	hosts := make([]store.ExtEntry, 0, len(nodes)*2+len(entries))
	for _, n := range nodes {
		hosts = append(hosts, store.ExtEntry{Host: n.Address}, store.ExtEntry{Host: n.RelayAddress})
	}
	for _, e := range entries {
		hosts = append(hosts, store.ExtEntry{Host: e.Host})
	}
	return hosts
}

func outboundSources(outbounds []store.Outbound) map[int64][]string {
	out := map[int64][]string{}
	for _, ob := range outbounds {
		var bind struct {
			Single string `json:"send_through"`
			V4     string `json:"send_through_v4"`
			V6     string `json:"send_through_v6"`
		}
		if json.Unmarshal([]byte(ob.SettingsJSON), &bind) != nil {
			continue
		}
		var id int64
		if ob.NodeID != nil {
			id = *ob.NodeID
		}
		for _, ip := range []string{bind.Single, bind.V4, bind.V6} {
			if ip != "" {
				out[id] = append(out[id], ip)
			}
		}
	}
	return out
}

func indexSources(nodes []store.Node, forwards []store.Forward, outbounds []store.Outbound, external []store.ExtEntry, sessions map[int64]hub.SessionAddrSnapshot, dns map[string][]netip.Addr) sourceIndex {
	idx := sourceIndex{}
	addHost := func(host string, src sourceInfo) {
		if ip, ok := hub.ParseIPHost(host); ok {
			idx.add(ip, src)
			return
		}
		for _, ip := range dns[strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")] {
			idx.add(ip, src)
		}
	}
	binds := outboundSources(outbounds)
	for _, f := range forwards {
		if f.SendThrough != "" {
			binds[f.NodeID] = append(binds[f.NodeID], f.SendThrough)
		}
	}
	for _, n := range nodes {
		src := sourceInfo{"relay_server", n.ID, n.Name}
		session := sessions[n.ID]
		for _, ip := range hub.CollectNodeSourceIPs(n, &session, binds[n.ID], false) {
			idx.add(ip, src)
		}
		addHost(n.Address, src)
		addHost(n.RelayAddress, src)
	}
	for _, ip := range binds[0] {
		addHost(ip, sourceInfo{SourceKind: "relay_server", SourceName: "（共享出口）"})
	}
	for _, e := range external {
		src := sourceInfo{SourceKind: "ext_entry", SourceName: e.Name}
		addHost(e.Host, src)
		for _, ip := range store.ParseEgressIPs(e.SourceIPs) {
			addHost(ip, src)
		}
	}
	return idx
}

func (s *Server) sourceIndex(ctx context.Context, nodes []store.Node) (sourceIndex, error) {
	var err error
	if nodes == nil {
		nodes, err = s.store.ListNodes(ctx)
		if err != nil {
			return nil, fmt.Errorf("source servers: %w", err)
		}
	}
	forwards, err := s.store.ListForwardsByFilter(ctx, 0)
	if err != nil {
		return nil, fmt.Errorf("source forwards: %w", err)
	}
	return s.sourceIndexWithForwards(ctx, nodes, forwards)
}

func (s *Server) sourceIndexWithForwards(ctx context.Context, nodes []store.Node, forwards []store.Forward) (sourceIndex, error) {
	outbounds, err := s.store.ListOutbounds(ctx)
	if err != nil {
		return nil, fmt.Errorf("source outbounds: %w", err)
	}
	entries, err := s.store.ListExtEntryRows(ctx)
	if err != nil {
		return nil, fmt.Errorf("source entries: %w", err)
	}
	dns := s.ensureTopologyManager().resolveExtHostsForTopology(ctx, s.baseCtx, sourceHosts(nodes, entries))
	return indexSources(nodes, forwards, outbounds, entries, s.hub.SnapshotSessionAddrs(), dns), nil
}

func (idx sourceIndex) visitors(ips []string) []string {
	out := ips[:0]
	for _, ip := range ips {
		if idx.classify(ip).SourceKind == "visitor" {
			out = append(out, ip)
		}
	}
	return out
}

func (idx sourceIndex) onlineVisitors(entries []hub.UserOnlineIPEntry) []hub.UserOnlineIPEntry {
	out := entries[:0]
	for _, e := range entries {
		if idx.classify(e.IP).SourceKind == "visitor" {
			out = append(out, e)
		}
	}
	return out
}

func (idx sourceIndex) protected() []protectedPrefix {
	out := make([]protectedPrefix, 0, len(idx))
	for a, src := range idx {
		label := "中转服务器"
		if src.SourceKind == "ext_entry" {
			label = "外部入口"
		}
		out = append(out, protectedPrefix{prefix: netip.PrefixFrom(a, a.BitLen()), label: label + " " + src.SourceName})
	}
	return out
}

func (s *Server) relayDNS(ctx context.Context, nodes []store.Node, entries []store.ExtEntrySourceIPs) map[string][]netip.Addr {
	hosts := sourceHosts(nodes, nil)
	for _, e := range entries {
		hosts = append(hosts, store.ExtEntry{Host: e.Host})
	}
	return s.ensureTopologyManager().resolveExtHostsForTopology(ctx, s.baseCtx, hosts)
}
