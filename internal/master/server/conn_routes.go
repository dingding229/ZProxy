package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"zproxy/internal/master/store"
)

// via 仅含被折叠的中转；落地连接仍使用原有顶层字段。
type connHop struct {
	NodeID      int64  `json:"node_id"`
	ID          string `json:"id"`
	NodeName    string `json:"node_name"`
	ForwardID   int64  `json:"forward_id"`
	ForwardName string `json:"forward_name"`
	Draining    bool   `json:"draining,omitempty"`
}

type connEndpoint struct {
	node    int64
	tag     string
	forward int64
	inbound int64
	port    int
	span    int
}

type connRoutes struct {
	sources  sourceIndex
	nodes    map[int64]store.Node
	forwards map[int64]store.Forward
	targets  map[int64]map[string]connEndpoint
	ports    map[[2]int64]int
	users    map[[2]int64]int64
	ranged   map[int64]bool
}

func connAddr(host string, port int) string {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	return net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port))
}

func (s *Server) loadConnRoutes(ctx context.Context) (*connRoutes, error) {
	fs, err := s.store.ListForwardsByFilter(ctx, 0)
	if err != nil {
		return nil, err
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	idx, err := s.sourceIndexWithForwards(ctx, nodes, fs)
	if err != nil {
		return nil, err
	}
	if len(fs) == 0 {
		g := buildConnRoutes(nil, nodes, nil)
		g.sources = idx
		return g, nil
	}
	ins, err := s.store.ListAllInbounds(ctx, 0, "")
	if err != nil {
		return nil, err
	}
	g := buildConnRoutes(fs, nodes, ins)
	g.sources = idx
	return g, nil
}

func buildConnRoutes(fs []store.Forward, nodes []store.Node, ins []store.Inbound) *connRoutes {
	g := &connRoutes{
		nodes: map[int64]store.Node{}, forwards: map[int64]store.Forward{},
		targets: map[int64]map[string]connEndpoint{}, ports: map[[2]int64]int{}, users: map[[2]int64]int64{},
		ranged: map[int64]bool{},
	}
	for _, n := range nodes {
		g.nodes[n.ID] = n
	}
	// 普通负载均衡没有 relay ID。仅允许配置中唯一、完整匹配的目标地址，不解析 DNS 或按端口猜测。
	listeners := map[string]connEndpoint{}
	add := func(addr string, e connEndpoint) {
		if prev, ok := listeners[addr]; ok && prev != e {
			listeners[addr] = connEndpoint{}
			return
		}
		listeners[addr] = e
	}
	// 公网入口使用映射端口，专用地址使用监听端口。相同端点的别名由 add 去重。
	addListener := func(e connEndpoint, publicPort int) {
		n := g.nodes[e.node]
		if publicPort <= 0 {
			publicPort = e.port
		}
		for _, host := range []string{n.Address, n.ReportedIPv4, n.ReportedIPv6} {
			if strings.TrimSpace(host) != "" {
				add(connAddr(host, publicPort), e)
			}
		}
		if strings.TrimSpace(n.RelayAddress) != "" {
			add(connAddr(n.RelayAddress, e.port), e)
		}
	}
	inByID := map[int64]store.Inbound{}
	for _, in := range ins {
		inByID[in.ID] = in
		port, _, span, isRange := store.RelayInboundPortRange(in)
		if !in.Enabled || port <= 0 {
			continue
		}
		g.ranged[in.ID] = isRange
		ep := connEndpoint{in.NodeID, in.Tag, 0, in.ID, port, span}
		if !isRange {
			addListener(ep, in.PublicPort)
		}
		for _, u := range in.UserPorts {
			g.ports[[2]int64{in.ID, u.UserID}] = u.Port
			g.users[[2]int64{in.ID, int64(u.Port - port)}] = u.UserID
			if isRange && u.Port >= port && u.Port-port < span {
				publicPort := in.PublicPort
				if publicPort > 0 {
					publicPort += u.Port - port
				}
				addListener(connEndpoint{in.NodeID, in.Tag, 0, in.ID, u.Port, 1}, publicPort)
			}
		}
	}
	for _, f := range fs {
		g.forwards[f.ID] = f
		if f.Enabled && f.PortSpan <= 1 {
			h, p := store.RelayForwardTargetHostPort(g.nodes[f.NodeID], f, "")
			ep := connEndpoint{f.NodeID, fmt.Sprintf("fwd-%d", f.ID), f.ID, 0, f.Port, 1}
			addListener(ep, f.PublicPort)
			// 保留转发绑定具体监听 IP 时的直连端点。
			add(connAddr(h, p), ep)
		}
	}
	for _, f := range fs {
		if !f.Enabled {
			continue
		}
		targets := map[string]connEndpoint{}
		var ep connEndpoint
		var host string
		var port int
		switch {
		case f.RelayForwardID != nil:
			next, ok := g.forwards[*f.RelayForwardID]
			if !ok || !next.Enabled {
				continue
			}
			host, port = store.RelayForwardTargetHostPort(g.nodes[next.NodeID], next, f.RelayTargetHost)
			ep = connEndpoint{next.NodeID, fmt.Sprintf("fwd-%d", next.ID), next.ID, 0, next.Port, max(1, next.PortSpan)}
		case f.RelayInboundID != nil:
			in, ok := inByID[*f.RelayInboundID]
			if !ok || !in.Enabled {
				continue
			}
			start, _, span, _ := store.RelayInboundPortRange(in)
			host, port = store.RelayTargetHostPort(g.nodes[in.NodeID], start, in.PublicPort)
			ep = connEndpoint{in.NodeID, in.Tag, 0, in.ID, start, span}
		}
		if f.PortSpan > 1 && ep.node != 0 {
			// 与 expandRangeRelayForward 一致，运行时以配置起始端口 + offset 展开。
			targets[connAddr(host, port)] = ep
		} else {
			for _, t := range f.Targets {
				h, p := splitHostPortSafe(t.Addr)
				if h == "" || p <= 0 {
					continue
				}
				key := connAddr(h, p)
				if g.ranged[ep.inbound] {
					// 单端口规则必须命中该入站已分配的用户端口，不能把偏移当成范围起点。
					if e := listeners[key]; e.inbound == ep.inbound {
						targets[key] = e
					}
				} else if ep.node != 0 {
					if key == connAddr(host, port) {
						targets[key] = ep
					}
				} else if e := listeners[key]; e.node != 0 {
					targets[key] = e
				}
			}
		}
		if len(targets) > 0 {
			g.targets[f.ID] = targets
		}
	}
	return g
}

// 只沿同一条规则的前驱、后继扩展；不因中转机上另一条无关规则而遍历整个节点图。
func (g *connRoutes) related(id int64) map[int64]bool {
	nodes := map[int64]bool{id: true}
	if g == nil {
		return nodes
	}
	parents := map[int64][]int64{}
	landingPeers := map[int64][]int64{}
	var todo []int64
	for fid, ts := range g.targets {
		if g.forwards[fid].NodeID == id {
			todo = append(todo, fid)
		}
		for _, e := range ts {
			if e.node == id {
				todo = append(todo, fid)
			}
			if e.forward != 0 {
				parents[e.forward] = append(parents[e.forward], fid)
			} else {
				landingPeers[e.inbound] = append(landingPeers[e.inbound], g.forwards[fid].NodeID)
			}
		}
	}
	seen := map[int64]bool{}
	for len(todo) > 0 {
		fid := todo[0]
		todo = todo[1:]
		if seen[fid] {
			continue
		}
		seen[fid] = true
		nodes[g.forwards[fid].NodeID] = true
		todo = append(todo, parents[fid]...)
		for _, e := range g.targets[fid] {
			nodes[e.node] = true
			if e.forward != 0 {
				todo = append(todo, e.forward)
			} else {
				// 同一入站的其他转发也可能声明相同源端口；筛选不能消除反向歧义。
				for _, peer := range landingPeers[e.inbound] {
					nodes[peer] = true
				}
				delete(landingPeers, e.inbound)
			}
		}
	}
	return nodes
}

type connEndpointKey struct {
	node         int64
	tag, network string
	port         uint16
}

func (g *connRoutes) userByOffset(inbound int64, offset int) int64 {
	return g.users[[2]int64{inbound, int64(offset)}]
}

func (g *connRoutes) merge(rows []aggregatedConnDTO) []aggregatedConnDTO {
	if g == nil {
		return rows
	}
	index := make(map[connEndpointKey][]int, len(rows))
	for i, c := range rows {
		src, err := netip.ParseAddrPort(c.Source)
		if err != nil || src.Port() == 0 {
			continue
		}
		key := connEndpointKey{c.NodeID, c.InboundTag, c.Network, src.Port()}
		index[key] = append(index[key], i)
	}
	// 两方向都必须唯一。即使某一转发行自身存在歧义，也计入其候选的反向冲突。
	pred := map[int]int{}
	claims := map[int]int{}
	for i := range rows {
		c := &rows[i]
		if !c.IsForward {
			continue
		}
		c.MergeReason = "unmatched"
		if c.UpstreamLocal == "" {
			c.MergeReason = "legacy"
			continue
		}
		local, err := netip.ParseAddrPort(c.UpstreamLocal)
		if err != nil || local.Port() == 0 {
			continue
		}
		f, ok := g.forwards[c.ForwardID]
		if !ok || f.NodeID != c.NodeID || !f.Enabled || (c.Network != "tcp" && c.Network != "udp") {
			continue
		}
		_, off, ranged, valid := parseForwardConnTag(c.InboundTag)
		if !valid || ranged != (f.PortSpan > 1) || off >= max(1, f.PortSpan) {
			continue
		}
		h, p := splitHostPortSafe(c.Destination)
		if h == "" || p <= off {
			continue
		}
		e, ok := g.targets[f.ID][connAddr(h, p-off)]
		if !ok || off >= e.span {
			continue
		}
		tag := e.tag
		if e.forward != 0 && e.span > 1 {
			tag += "-" + strconv.Itoa(off)
		}
		n := g.nodes[c.NodeID]
		match, count := -1, 0
		for _, j := range index[connEndpointKey{e.node, tag, c.Network, local.Port()}] {
			d := rows[j]
			if j == i || (e.forward != 0) != d.IsForward || e.forward != d.ForwardID {
				continue
			}
			if e.inbound != 0 {
				assigned, has := g.ports[[2]int64{e.inbound, d.UserID}]
				// g.targets 已验证外部目标地址，用户端口属于本机监听空间。
				if (has && assigned != e.port+off) || (!has && g.ranged[e.inbound]) {
					continue
				}
			}
			src, _ := netip.ParseAddrPort(d.Source)
			ip := src.Addr().Unmap()
			if ip.IsUnspecified() {
				continue
			}
			known := ip == local.Addr().Unmap()
			for _, raw := range []string{n.Address, n.RelayAddress, n.ReportedIPv4, n.ReportedIPv6, f.SendThrough} {
				if addr, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil && addr.Unmap() == ip {
					known = true
					break
				}
			}
			if known {
				match = j
				count++
				if previous, ok := pred[j]; ok {
					rows[previous].MergeReason = "ambiguous"
				}
				claims[j]++
			}
		}
		if count == 1 {
			if claims[match] > 1 {
				c.MergeReason = "ambiguous"
			}
			pred[match] = i
		} else if count > 1 {
			c.MergeReason = "ambiguous"
		}
	}
	// 从落地向前回溯，绝不把没有落地的转发片段或环显示为代理连接。
	used := map[int]bool{}
	for i := range rows {
		dest := &rows[i]
		if dest.IsForward {
			continue
		}
		j := i
		for claims[j] == 1 {
			k, ok := pred[j]
			if !ok || used[k] {
				break
			}
			f := rows[k]
			used[k] = true
			dest.Source, dest.Start = f.Source, f.Start
			dest.Via = append(dest.Via, connHop{f.NodeID, f.ID, g.nodes[f.NodeID].Name, f.ForwardID, f.ForwardName, f.Draining})
			dest.Draining = dest.Draining || f.Draining
			j = k
		}
		for a, b := 0, len(dest.Via)-1; a < b; a, b = a+1, b-1 {
			dest.Via[a], dest.Via[b] = dest.Via[b], dest.Via[a]
		}
	}
	out := rows[:0]
	for i, c := range rows {
		if !used[i] {
			out = append(out, c)
		}
	}
	return out
}

func (c aggregatedConnDTO) onNode(id int64) bool {
	if id == 0 || c.NodeID == id {
		return true
	}
	for _, h := range c.Via {
		if h.NodeID == id {
			return true
		}
	}
	return false
}
