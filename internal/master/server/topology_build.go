package server

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	// 健康检查过期阈值：Agent 健康检查周期 10s、心跳上报周期 15s，超过 3 个周期（45s）视为过期并按 unknown 处理。
	topologyHealthStaleSec = 45
	// 与 ProbeMatrixPage.tsx 保持一致的线路质量阈值：丢包 >= 5% 或平均延迟 >= 200ms 判为 degraded；全丢包判为 down。
	topologyDegradedLatencyMs = 200.0
	topologyDegradedLossPct   = 5.0
	topologyMaxDestinations   = 50
	topologyMaxLinkConns      = 10
)

type topologyBuildInput struct {
	NowUnix           int64
	Nodes             []store.Node
	NodeCountry       map[int64]string
	NodeStatuses      map[int64]hub.NodeStatus
	SessionAddrs      map[int64]hub.SessionAddrSnapshot
	Inbounds          []store.Inbound
	Forwards          []store.Forward
	Chains            map[int64]store.ForwardChain
	Outbounds         []store.Outbound
	RouteSetOutbounds map[int64][]string
	SubNodes          []store.SubNode
	SubNodeUsers      map[int64][]store.UserIDName
	UserNames         map[int64]string
	UserPorts         []store.InboundUserPort
	RecentConnLogs    []store.ForwardConnLog
	ProbeTargets      []store.ProbeTarget
	ProbeMatrix       []store.ProbeMatrixCell
	ProbeSettings     store.ProbeSettings
	ExtEntries        []store.ExtEntry
	ExtResolvedIPs    map[string][]netip.Addr // domain(lower) -> resolved IPs (non-blocking cache)
	ConnSnap          *topologyConnSnapshot
	ManualProbes      map[string]topologyManualProbe
	GeoLookup         func(ip string) (cc, region, isp string)
}

type topologyBuiltGraph struct {
	Response                  topologyResponseDTO
	LinkByID                  map[string]topologyLinkDTO
	LinkTargetProbeMatch      map[string]int64 // linkID -> exact matched probe_target_id
	LinkSubNodes              map[string][]topologyLinkSubNodeDTO
	LinkUsers                 map[string][]topologyLinkUserDTO
	LinkForwardID             map[string]int64
	LinkOutboundID            map[string]int64
	LinkRawTargets            map[string][]string
	LinkProbeTargets          map[string][]string
	LinkNoAssignedPorts       map[string]bool
	NodeByID                  map[int64]store.Node
	InboundByID               map[int64]store.Inbound
	InboundByNodeTag          map[int64]map[string]store.Inbound
	ForwardByID               map[int64]store.Forward
	ExtEntryByID              map[int64]store.ExtEntry
	DirectSubNodeByInb        map[int64]int64
	RelaySubNodeByFwd         map[int64]int64
	ExtSubNodeByExtID         map[int64]int64
	RelayIPsToServer          map[int64]map[netip.Addr][]int64 // targetServerID -> ip -> []sourceRelayServerID
	GlobalServerPublicIPs     map[netip.Addr]bool              // 全部服务器显式/公网 IP 与外部入口 IP（用于判定第一跳来源是否为自有服务器）
	ExtEntriesByTargetIP      map[int64]map[netip.Addr][]store.ExtEntry
	ExtEntriesByInboundIP     map[int64]map[netip.Addr][]store.ExtEntry
	ExtEntriesByForwardIP     map[int64]map[netip.Addr][]store.ExtEntry
	ChainOutboundSourceIPs    map[int64]map[int64]map[netip.Addr]bool
	RelayChainsByInb          map[int64][]relayChainCandidate
	UpstreamRelayServersByFwd map[int64]map[int64]bool
	LiveForwardConnsByNodeFwd map[int64]map[int64][]topologyConnSample
	PerUserPortByInbUser      map[int64]map[int64]int
	PerUserPortToUserByInb    map[int64]map[int]int64
	RecentLogsByFwdDstPort    map[int64]map[int][]store.ForwardConnLog
}

type relayChainCandidate struct {
	FirstForwardID int64
	FirstServerID  int64
	LastForwardID  int64
	LastServerID   int64
	Hops           []store.ChainHop
	LinkIDs        []string
	SubNodeID      int64
}

type linkConnAgg struct {
	Conns   int
	UpBps   int64
	DownBps int64
	HasRate bool
}

type topologyProbeMatchEntry struct {
	TargetID int64
	Cell     store.ProbeMatrixCell
}

func normalizeLinkNetwork(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tcp":
		return "tcp"
	case "udp":
		return "udp"
	case "tcp+udp", "tcp_udp":
		return "tcp_udp"
	default:
		return "tcp_udp"
	}
}

func canonicalHostPort(host string, port int) string {
	h := strings.TrimSpace(host)
	if h == "" || port <= 0 {
		return ""
	}
	raw := net.JoinHostPort(strings.Trim(h, "[]"), strconv.Itoa(port))
	c, err := store.CanonicalProbeAddr(raw)
	if err != nil {
		return strings.ToLower(raw)
	}
	return c
}

func splitHostPortSafe(addr string) (string, int) {
	s := strings.TrimSpace(addr)
	if s == "" {
		return "", 0
	}
	h, pStr, err := net.SplitHostPort(s)
	if err != nil {
		return strings.Trim(s, "[]"), 0
	}
	p, _ := strconv.Atoi(pStr)
	return h, p
}

func parseIPFromAddr(raw string) (netip.Addr, string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, "", false
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	} else {
		host = strings.Trim(s, "[]")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		u := addr.Unmap()
		return u, u.String(), true
	}
	return netip.Addr{}, "", false
}

func probeErrorChinese(code string) string {
	switch code {
	case "timeout":
		return "连接超时"
	case "refused":
		return "目标拒绝连接"
	case "dns":
		return "域名解析失败"
	case "unreachable":
		return "目标网络不可达"
	case "connect":
		return "连接建立失败"
	case "source_offline":
		return "上游服务器离线"
	case "partial_failure":
		return "部分目标不可达"
	case "high_latency":
		return "链路延迟偏高"
	case "packet_loss":
		return "链路存在丢包"
	case "disabled":
		return "规则已停用"
	case "source_disabled":
		return "上游服务器已停用"
	case "needs_reentry":
		return "需要重新选择目标"
	case "no_assigned_ports":
		return "暂无可检测端口"
	case "ext_no_agent":
		return "外部服务器没有 Agent，无法检测"
	case "no_probe":
		return "未开启健康检查且无匹配的 TCPing 探测"
	case "health_stale":
		return "健康检查结果已过期"
	default:
		if code == "" {
			return ""
		}
		return "链路探测失败"
	}
}

func buildTopologyGraph(in topologyBuildInput) *topologyBuiltGraph {
	nowUnix := in.NowUnix
	if nowUnix <= 0 {
		nowUnix = store.Now()
	}
	snap := in.ConnSnap
	if snap == nil {
		snap = emptyConnSnapshot(time.Now())
	}

	g := &topologyBuiltGraph{
		LinkByID:                  make(map[string]topologyLinkDTO, len(in.Forwards)+len(in.Outbounds)),
		LinkTargetProbeMatch:      make(map[string]int64),
		LinkSubNodes:              make(map[string][]topologyLinkSubNodeDTO),
		LinkUsers:                 make(map[string][]topologyLinkUserDTO),
		LinkForwardID:             make(map[string]int64, len(in.Forwards)),
		LinkOutboundID:            make(map[string]int64, len(in.Outbounds)),
		LinkRawTargets:            make(map[string][]string, len(in.Forwards)+len(in.Outbounds)),
		LinkProbeTargets:          make(map[string][]string, len(in.Forwards)+len(in.Outbounds)),
		LinkNoAssignedPorts:       make(map[string]bool),
		NodeByID:                  make(map[int64]store.Node, len(in.Nodes)),
		InboundByID:               make(map[int64]store.Inbound, len(in.Inbounds)),
		InboundByNodeTag:          make(map[int64]map[string]store.Inbound, len(in.Nodes)),
		ForwardByID:               make(map[int64]store.Forward, len(in.Forwards)),
		ExtEntryByID:              make(map[int64]store.ExtEntry, len(in.ExtEntries)),
		DirectSubNodeByInb:        make(map[int64]int64, len(in.SubNodes)),
		RelaySubNodeByFwd:         make(map[int64]int64, len(in.SubNodes)),
		ExtSubNodeByExtID:         make(map[int64]int64, len(in.ExtEntries)),
		RelayIPsToServer:          make(map[int64]map[netip.Addr][]int64),
		GlobalServerPublicIPs:     make(map[netip.Addr]bool),
		ExtEntriesByTargetIP:      make(map[int64]map[netip.Addr][]store.ExtEntry),
		ExtEntriesByInboundIP:     make(map[int64]map[netip.Addr][]store.ExtEntry),
		ExtEntriesByForwardIP:     make(map[int64]map[netip.Addr][]store.ExtEntry),
		ChainOutboundSourceIPs:    make(map[int64]map[int64]map[netip.Addr]bool),
		RelayChainsByInb:          make(map[int64][]relayChainCandidate),
		UpstreamRelayServersByFwd: make(map[int64]map[int64]bool),
		LiveForwardConnsByNodeFwd: make(map[int64]map[int64][]topologyConnSample),
		PerUserPortByInbUser:      make(map[int64]map[int64]int),
		PerUserPortToUserByInb:    make(map[int64]map[int]int64),
		RecentLogsByFwdDstPort:    make(map[int64]map[int][]store.ForwardConnLog),
	}

	subNodeVisible := make(map[int64]bool, len(in.SubNodes))
	for _, n := range in.Nodes {
		g.NodeByID[n.ID] = n
	}
	for _, ib := range in.Inbounds {
		g.InboundByID[ib.ID] = ib
		if g.InboundByNodeTag[ib.NodeID] == nil {
			g.InboundByNodeTag[ib.NodeID] = make(map[string]store.Inbound)
		}
		g.InboundByNodeTag[ib.NodeID][ib.Tag] = ib
	}
	for _, f := range in.Forwards {
		g.ForwardByID[f.ID] = f
	}
	for _, ee := range in.ExtEntries {
		g.ExtEntryByID[ee.ID] = ee
	}
	for _, sn := range in.SubNodes {
		subNodeVisible[sn.ID] = sn.Visible
		switch sn.Kind {
		case store.SubNodeKindDirect:
			g.DirectSubNodeByInb[sn.InboundID] = sn.ID
		case store.SubNodeKindExternal:
			if sn.ExtEntryID != nil && *sn.ExtEntryID > 0 {
				g.ExtSubNodeByExtID[*sn.ExtEntryID] = sn.ID
			}
		default:
			if sn.ForwardID != nil && *sn.ForwardID > 0 {
				g.RelaySubNodeByFwd[*sn.ForwardID] = sn.ID
			}
		}
	}
	for _, up := range in.UserPorts {
		if g.PerUserPortByInbUser[up.InboundID] == nil {
			g.PerUserPortByInbUser[up.InboundID] = make(map[int64]int)
		}
		g.PerUserPortByInbUser[up.InboundID][up.UserID] = up.Port
		if g.PerUserPortToUserByInb[up.InboundID] == nil {
			g.PerUserPortToUserByInb[up.InboundID] = make(map[int]int64)
		}
		g.PerUserPortToUserByInb[up.InboundID][up.Port] = up.UserID
	}
	// RecentConnLogs 已按 (forward_id, target, source) 去重并按 ts DESC 排序，全部保留供多 IP 展示
	for _, lg := range in.RecentConnLogs {
		_, dstPort := splitHostPortSafe(lg.Target)
		if dstPort <= 0 {
			continue
		}
		if g.RecentLogsByFwdDstPort[lg.ForwardID] == nil {
			g.RecentLogsByFwdDstPort[lg.ForwardID] = make(map[int][]store.ForwardConnLog)
		}
		g.RecentLogsByFwdDstPort[lg.ForwardID][dstPort] = append(g.RecentLogsByFwdDstPort[lg.ForwardID][dstPort], lg)
	}

	// 预先计算路由方案到节点的反向映射（供链式出站去重和链路构建共用）
	nodesByOutboundTag := make(map[string][]int64)
	for _, n := range in.Nodes {
		if n.RouteSetID == nil || *n.RouteSetID <= 0 {
			continue
		}
		for _, tag := range in.RouteSetOutbounds[*n.RouteSetID] {
			nodesByOutboundTag[tag] = append(nodesByOutboundTag[tag], n.ID)
		}
	}

	// 0. 按 hub 统一规则构建服务器已知 IP 索引与链式出站去重表（Item 2 & Item 3）
	indexTopologyServerIPs(g, in, nodesByOutboundTag)

	// 1. 单次扫描所有实时连接：统计每台服务器的连接数、每条转发链路的连接与差值速率、落地总连接与总速率（绝不重复计数）
	serverLiveConns := make(map[int64]int, len(in.Nodes))
	fwdConnStats := make(map[int64]*linkConnAgg, len(in.Forwards))
	var (
		landingTotalConns int
		landingTotalBps   int64
		landingHasRate    bool
	)
	for nid, samples := range snap.ConnsByNode {
		serverLiveConns[nid] = len(samples)
		for _, sample := range samples {
			c := sample.Conn
			if fid, _, _, isFwd := parseForwardConnTag(c.InboundTag); isFwd {
				if g.LiveForwardConnsByNodeFwd[nid] == nil {
					g.LiveForwardConnsByNodeFwd[nid] = make(map[int64][]topologyConnSample)
				}
				g.LiveForwardConnsByNodeFwd[nid][fid] = append(g.LiveForwardConnsByNodeFwd[nid][fid], sample)

				agg := fwdConnStats[fid]
				if agg == nil {
					agg = &linkConnAgg{}
					fwdConnStats[fid] = agg
				}
				agg.Conns++
				if sample.Rate != nil {
					agg.UpBps += sample.Rate.UpBps
					agg.DownBps += sample.Rate.DownBps
					agg.HasRate = true
				}
				continue
			}
			// 链式出站在目标入站上的服务器间转接连接不计入总连接与落地速率，避免与起点服务器重复计数
			if c.UserID > 0 && !g.isChainOutboundInterServerConn(nid, c) {
				landingTotalConns++
				if sample.Rate != nil {
					landingTotalBps += sample.Rate.UpBps + sample.Rate.DownBps
					landingHasRate = true
				}
			}
		}
	}

	// 2. 构建 TCPing 精确索引：(node_id, canonical_target_addr) -> (target_id, cell)
	probeTargetCanon := make(map[int64]string, len(in.ProbeTargets))
	for _, pt := range in.ProbeTargets {
		if !pt.Enabled {
			continue
		}
		if canon, err := store.CanonicalProbeAddr(pt.Addr); err == nil {
			probeTargetCanon[pt.ID] = canon
		}
	}
	type nodeAddrKey struct {
		NodeID int64
		Canon  string
	}
	probeIndex := make(map[nodeAddrKey]topologyProbeMatchEntry, len(in.ProbeMatrix))
	probeInterval := in.ProbeSettings.IntervalSec
	if probeInterval <= 0 {
		probeInterval = store.DefaultProbeIntervalSec
	}
	probeStaleSec := int64(probeInterval * 3)
	if probeStaleSec < 180 {
		probeStaleSec = 180
	}
	for _, cell := range in.ProbeMatrix {
		canon, ok := probeTargetCanon[cell.TargetID]
		if !ok || canon == "" {
			continue
		}
		if cell.Sent <= 0 || nowUnix-cell.LastTS > probeStaleSec {
			continue
		}
		key := nodeAddrKey{NodeID: cell.NodeID, Canon: canon}
		if prev, exists := probeIndex[key]; !exists || cell.LastTS > prev.Cell.LastTS {
			probeIndex[key] = topologyProbeMatchEntry{TargetID: cell.TargetID, Cell: cell}
		}
	}

	// 3. 构建订阅节点路径（paths），并反推出每条链路关联的 sub_node_ids 与用户集合
	linkSubNodeSet := make(map[string]map[int64]struct{})
	linkSubNodeList := make(map[string][]topologyLinkSubNodeDTO)
	addLinkSubNode := func(linkID string, sn store.SubNode) {
		if linkSubNodeSet[linkID] == nil {
			linkSubNodeSet[linkID] = make(map[int64]struct{})
		}
		if _, dup := linkSubNodeSet[linkID][sn.ID]; dup {
			return
		}
		linkSubNodeSet[linkID][sn.ID] = struct{}{}
		name := sn.DisplayName
		if name == "" {
			name = sn.Name
		}
		if name == "" {
			name = fmt.Sprintf("sub-%d", sn.ID)
		}
		linkSubNodeList[linkID] = append(linkSubNodeList[linkID], topologyLinkSubNodeDTO{
			ID:      sn.ID,
			Name:    name,
			Kind:    sn.Kind,
			Visible: sn.Visible,
		})
	}

	paths := make([]topologyPathDTO, 0, len(in.SubNodes))
	for _, sn := range in.SubNodes {
		name := sn.DisplayName
		if name == "" {
			name = sn.Name
		}
		if name == "" {
			name = fmt.Sprintf("sub-%d", sn.ID)
		}
		p := topologyPathDTO{
			SubNodeID: sn.ID,
			Name:      name,
			Kind:      sn.Kind,
			Hops:      make([]topologyPathHopDTO, 0, 2),
		}
		if sn.Kind == store.SubNodeKindDirect {
			p.Hops = append(p.Hops, topologyPathHopDTO{
				ServerID: int64Ptr(sn.LandingNodeID),
				Port:     intPtr(sn.InboundPort),
			})
			paths = append(paths, p)
			continue
		}

		if sn.Kind == store.SubNodeKindExternal {
			// 外部入口订阅节点：第一跳为外部入口，后面接目标中转完整多跳或直接接落地；
			// 绝不重复加入 RelayChainsByInb，以免把原本唯一的中转路径变成 ambiguous。
			if sn.ExtEntryID != nil && *sn.ExtEntryID > 0 {
				extID := *sn.ExtEntryID
				extLid := fmt.Sprintf("ext:%d", extID)
				addLinkSubNode(extLid, sn)
				if ext, ok := g.ExtEntryByID[extID]; ok {
					p.Hops = append(p.Hops, topologyPathHopDTO{
						ExtEntryID: int64Ptr(ext.ID),
						LinkID:     stringPtr(extLid),
						Port:       intPtr(ext.Port),
					})
					if ext.ForwardID != nil && *ext.ForwardID > 0 {
						hops := ext.Chain
						if len(hops) == 0 {
							if ch, cok := in.Chains[*ext.ForwardID]; cok {
								hops = ch.Hops
							}
						}
						if len(hops) > 0 {
							for _, hop := range hops {
								lid := fmt.Sprintf("fwd:%d", hop.ForwardID)
								addLinkSubNode(lid, sn)
								p.Hops = append(p.Hops, topologyPathHopDTO{
									ServerID: int64Ptr(hop.NodeID),
									LinkID:   stringPtr(lid),
									Port:     intPtr(hop.Port),
								})
							}
						} else if f, fok := g.ForwardByID[*ext.ForwardID]; fok {
							lid := fmt.Sprintf("fwd:%d", f.ID)
							addLinkSubNode(lid, sn)
							p.Hops = append(p.Hops, topologyPathHopDTO{
								ServerID: int64Ptr(f.NodeID),
								LinkID:   stringPtr(lid),
								Port:     intPtr(f.Port),
							})
						}
					}
					landingSrvID := ext.LandingNodeID
					if landingSrvID <= 0 {
						landingSrvID = sn.LandingNodeID
					}
					landingPort := ext.LandingInboundPort
					if ext.UserID != nil && *ext.UserID > 0 && ext.UserPort > 0 {
						landingPort = ext.UserPort
					}
					if landingPort <= 0 {
						landingPort = sn.InboundPort
					}
					if landingSrvID > 0 {
						p.Hops = append(p.Hops, topologyPathHopDTO{
							ServerID: int64Ptr(landingSrvID),
							Port:     intPtr(landingPort),
						})
					}
				} else {
					p.Hops = append(p.Hops, topologyPathHopDTO{
						ExtEntryID: int64Ptr(extID),
						LinkID:     stringPtr(extLid),
						Port:       intPtr(sn.ExtEntryPort),
					})
					if sn.LandingNodeID > 0 {
						p.Hops = append(p.Hops, topologyPathHopDTO{
							ServerID: int64Ptr(sn.LandingNodeID),
							Port:     intPtr(sn.InboundPort),
						})
					}
				}
			}
			paths = append(paths, p)
			continue
		}

		// 中转订阅节点：沿 ForwardChain.Hops 逐跳构建（防环保护）
		if sn.ForwardID != nil && *sn.ForwardID > 0 {
			fwdID := *sn.ForwardID
			if ch, ok := in.Chains[fwdID]; ok && len(ch.Hops) > 0 {
				var chainLinkIDs []string
				var lastFwdID, lastSrvID int64
				for _, hop := range ch.Hops {
					lid := fmt.Sprintf("fwd:%d", hop.ForwardID)
					addLinkSubNode(lid, sn)
					chainLinkIDs = append(chainLinkIDs, lid)
					lastFwdID = hop.ForwardID
					lastSrvID = hop.NodeID
					p.Hops = append(p.Hops, topologyPathHopDTO{
						ServerID: int64Ptr(hop.NodeID),
						LinkID:   stringPtr(lid),
						Port:     intPtr(hop.Port),
					})
				}
				// 最后一跳为落地服务器
				landingSrvID := ch.LandingNode.ID
				if landingSrvID <= 0 {
					landingSrvID = sn.LandingNodeID
				}
				landingPort := ch.LandingInbound.Port
				if landingPort <= 0 {
					landingPort = sn.InboundPort
				}
				p.Hops = append(p.Hops, topologyPathHopDTO{
					ServerID: int64Ptr(landingSrvID),
					Port:     intPtr(landingPort),
				})
				if ch.LandingInbound.ID > 0 && len(ch.Hops) > 0 && isRelayChainActive(ch, g.NodeByID, g.InboundByID, g.ForwardByID, in.NodeStatuses) {
					hopsCopy := make([]store.ChainHop, len(ch.Hops))
					copy(hopsCopy, ch.Hops)
					g.RelayChainsByInb[ch.LandingInbound.ID] = append(g.RelayChainsByInb[ch.LandingInbound.ID], relayChainCandidate{
						FirstForwardID: ch.Hops[0].ForwardID,
						FirstServerID:  ch.Hops[0].NodeID,
						LastForwardID:  lastFwdID,
						LastServerID:   lastSrvID,
						Hops:           hopsCopy,
						LinkIDs:        chainLinkIDs,
						SubNodeID:      sn.ID,
					})
				}
			} else if f, ok := g.ForwardByID[fwdID]; ok {
				// 兜底：链路解析缺失（如目标已被删除或存在环）时仍安全输出单跳，不报错
				lid := fmt.Sprintf("fwd:%d", f.ID)
				addLinkSubNode(lid, sn)
				p.Hops = append(p.Hops, topologyPathHopDTO{
					ServerID: int64Ptr(f.NodeID),
					LinkID:   stringPtr(lid),
					Port:     intPtr(f.Port),
				})
				if sn.LandingNodeID > 0 {
					p.Hops = append(p.Hops, topologyPathHopDTO{
						ServerID: int64Ptr(sn.LandingNodeID),
						Port:     intPtr(sn.InboundPort),
					})
				}
			}
		}
		paths = append(paths, p)
	}

	// 4. 构建全部链路（forwards + chain outbounds）
	links := make([]topologyLinkDTO, 0, len(in.Forwards)+len(in.Outbounds))

	for _, f := range in.Forwards {
		lid := fmt.Sprintf("fwd:%d", f.ID)
		kind := "forward"
		if f.RelayInboundID != nil || f.RelayForwardID != nil {
			kind = "relay"
		}
		toDTO, rawTargets := resolveForwardLinkTarget(f, g.NodeByID, g.InboundByID, g.ForwardByID)

		var balance *string
		if len(f.Targets) > 1 {
			b := "round_robin"
			firstW := f.Targets[0].Weight
			for _, t := range f.Targets[1:] {
				if t.Weight != firstW {
					b = "weighted"
					break
				}
			}
			balance = &b
		}

		fromNode, hasFromNode := g.NodeByID[f.NodeID]
		fromEnabled := !hasFromNode || fromNode.Enabled
		fromOnline := isNodeOnline(in.NodeStatuses, f.NodeID)
		link := topologyLinkDTO{
			ID:         lid,
			Kind:       kind,
			Name:       f.Name,
			Enabled:    f.Enabled,
			From:       topologyLinkFromDTO{ServerID: int64Ptr(f.NodeID), Port: intPtr(f.Port)},
			To:         toDTO,
			Network:    normalizeLinkNetwork(f.Network),
			Balance:    balance,
			ListenIP:   optStringPtr(strings.TrimSpace(f.Listen)),
			EgressIP:   optStringPtr(strings.TrimSpace(f.SendThrough)),
			Targets:    []topologyLinkTargetDTO{},
			SubNodeIDs: []int64{},
		}

		// 连接数与实时速率（严格来自 conn.list 差值；首次或节点超时/离线为 null）
		if fromOnline && !snap.PartialSet[f.NodeID] {
			if agg := fwdConnStats[f.ID]; agg != nil {
				link.Connections = intPtr(agg.Conns)
				if agg.HasRate {
					link.UpBps = int64Ptr(agg.UpBps)
					link.DownBps = int64Ptr(agg.DownBps)
				}
			} else {
				link.Connections = intPtr(0)
				if snap.NodeHasPrevDelta[f.NodeID] {
					link.UpBps = int64Ptr(0)
					link.DownBps = int64Ptr(0)
				}
			}
		}

		// 关联订阅节点与用户
		if sns := linkSubNodeList[lid]; len(sns) > 0 {
			g.LinkSubNodes[lid] = sns
			snIDs := make([]int64, 0, len(sns))
			userMap := make(map[int64]string)
			for _, sn := range sns {
				snIDs = append(snIDs, sn.ID)
				for _, u := range in.SubNodeUsers[sn.ID] {
					userMap[u.ID] = u.Name
				}
			}
			link.SubNodeIDs = snIDs
			link.UserCount = len(userMap)
			users := make([]topologyLinkUserDTO, 0, len(userMap))
			for uid, uname := range userMap {
				users = append(users, topologyLinkUserDTO{UserID: uid, Username: uname})
			}
			sort.Slice(users, func(i, j int) bool { return users[i].UserID < users[j].UserID })
			g.LinkUsers[lid] = users
		}

		// 端口段中转（port_span > 1）解析实际已分配用户端口，避免检测占位起始端口误报中断（Item 8）
		probeTargets := rawTargets
		noAssignedPorts := false
		var allocatedTargetPorts map[int]bool
		if f.PortSpan > 1 && (f.RelayInboundID != nil || f.RelayForwardID != nil) {
			allocTargets, portSet, hasAlloc := resolvePortRangeForwardProbeTargets(f, toDTO, rawTargets, g)
			if !hasAlloc {
				noAssignedPorts = true
				probeTargets = nil
				g.LinkNoAssignedPorts[lid] = true
			} else {
				probeTargets = allocTargets
				allocatedTargetPorts = portSet
			}
		}

		// 状态与指标判定：合并该转发 ID 的全部健康检查条目（端口段展开后会按用户端口分别上报同 ForwardID）
		var healthTargets []wire.TargetHealth
		if !noAssignedPorts {
			if st, ok := in.NodeStatuses[f.NodeID]; ok && st.Heartbeat != nil {
				for _, fh := range st.Heartbeat.ForwardHealth {
					if fh.ForwardID != f.ID {
						continue
					}
					for _, th := range fh.Targets {
						if len(allocatedTargetPorts) > 0 {
							_, tp := splitHostPortSafe(th.Addr)
							if tp > 0 && !allocatedTargetPorts[tp] {
								continue
							}
						}
						healthTargets = append(healthTargets, th)
					}
				}
			}
		}
		var matchedProbe *topologyProbeMatchEntry
		if !noAssignedPorts {
			if len(allocatedTargetPorts) > 0 {
				// 端口段中转只匹配已分配用户端口的 TCPing，绝不按占位起始端口误判 down
				for _, ptAddr := range probeTargets {
					h, p := splitHostPortSafe(ptAddr)
					if h == "" || p <= 0 {
						continue
					}
					if canon := canonicalHostPort(h, p); canon != "" {
						if pm, ok := probeIndex[nodeAddrKey{NodeID: f.NodeID, Canon: canon}]; ok {
							pmCopy := pm
							matchedProbe = &pmCopy
							g.LinkTargetProbeMatch[lid] = pm.TargetID
							break
						}
					}
				}
			} else if toDTO.Host != "" && toDTO.Port != nil && *toDTO.Port > 0 {
				if canon := canonicalHostPort(toDTO.Host, *toDTO.Port); canon != "" {
					if pm, ok := probeIndex[nodeAddrKey{NodeID: f.NodeID, Canon: canon}]; ok {
						pmCopy := pm
						matchedProbe = &pmCopy
						g.LinkTargetProbeMatch[lid] = pm.TargetID
					}
				}
			}
		}
		var manual *topologyManualProbe
		if mp, ok := in.ManualProbes[lid]; ok && manualProbeMatches(mp, probeTargets, link.EgressIP) {
			mpCopy := mp
			manual = &mpCopy
		}

		evaluateLinkHealthAndStatus(
			&link,
			fromEnabled,
			fromOnline,
			false,
			noAssignedPorts,
			f.HealthCheck,
			healthTargets,
			rawTargets,
			matchedProbe,
			manual,
			nowUnix,
		)

		g.LinkForwardID[lid] = f.ID
		g.LinkRawTargets[lid] = rawTargets
		g.LinkProbeTargets[lid] = probeTargets
		g.LinkByID[lid] = link
		links = append(links, link)
	}

	// 4b. 链式出站（type == "node"）
	for _, ob := range in.Outbounds {
		if ob.Type != "node" {
			continue
		}
		var targetHost string
		var targetPort *int
		var targetSrvID *int64
		var targetInbID *int64
		var rawTargets []string
		netKind := "tcp_udp"

		if ob.TargetInboundID != nil && *ob.TargetInboundID > 0 {
			tid := *ob.TargetInboundID
			targetInbID = &tid
			if inb, ok := g.InboundByID[tid]; ok {
				targetSrvID = int64Ptr(inb.NodeID)
				if tgtNode, nok := g.NodeByID[inb.NodeID]; nok {
					// 与 configbuild.expandNodeOutboundSettings 严格一致：使用 targetNode.Address + EffectivePublicPort()，不用 relay_address
					targetHost = strings.TrimSpace(tgtNode.Address)
					if p := inb.EffectivePublicPort(); p > 0 {
						targetPort = intPtr(p)
					}
				}
				if targetHost != "" && targetPort != nil && *targetPort > 0 {
					rawTargets = []string{net.JoinHostPort(strings.Trim(targetHost, "[]"), strconv.Itoa(*targetPort))}
				}
				if inb.Protocol == wire.ProtoHysteria2 {
					netKind = "udp"
				}
			}
		}

		// 确定起点服务器列表：绑定单服务器优先；否则看引用该出站的路由方案绑定服务器
		var srcNodeIDs []*int64
		if ob.NodeID != nil && *ob.NodeID > 0 {
			srcNodeIDs = []*int64{int64Ptr(*ob.NodeID)}
		} else if refs := nodesByOutboundTag[ob.Tag()]; len(refs) > 0 {
			for _, rid := range refs {
				srcNodeIDs = append(srcNodeIDs, int64Ptr(rid))
			}
		} else {
			srcNodeIDs = []*int64{nil}
		}

		for idx, fromID := range srcNodeIDs {
			lid := fmt.Sprintf("out:%d", ob.ID)
			if len(srcNodeIDs) > 1 && fromID != nil {
				lid = fmt.Sprintf("out:%d:%d", ob.ID, *fromID)
			}
			_ = idx
			fromEnabled := true
			if fromID != nil {
				if fn, ok := g.NodeByID[*fromID]; ok {
					fromEnabled = fn.Enabled
				}
			}
			fromOnline := fromID != nil && isNodeOnline(in.NodeStatuses, *fromID)
			obName := ob.Name
			link := topologyLinkDTO{
				ID:      lid,
				Kind:    "chain_outbound",
				Name:    ob.Name,
				Enabled: !ob.NeedsReentry,
				From: topologyLinkFromDTO{
					ServerID:     fromID,
					OutboundName: &obName,
				},
				To: topologyLinkToDTO{
					ServerID:  targetSrvID,
					Host:      targetHost,
					Port:      targetPort,
					InboundID: targetInbID,
				},
				Network:    netKind,
				Targets:    []topologyLinkTargetDTO{},
				SubNodeIDs: []int64{},
			}

			var matchedProbe *topologyProbeMatchEntry
			if fromID != nil && targetHost != "" && targetPort != nil && *targetPort > 0 {
				if canon := canonicalHostPort(targetHost, *targetPort); canon != "" {
					if pm, ok := probeIndex[nodeAddrKey{NodeID: *fromID, Canon: canon}]; ok {
						pmCopy := pm
						matchedProbe = &pmCopy
						g.LinkTargetProbeMatch[lid] = pm.TargetID
					}
				}
			}
			var manual *topologyManualProbe
			if mp, ok := in.ManualProbes[lid]; ok && manualProbeMatches(mp, rawTargets, link.EgressIP) {
				mpCopy := mp
				manual = &mpCopy
			}

			evaluateLinkHealthAndStatus(
				&link,
				fromEnabled,
				fromOnline,
				ob.NeedsReentry,
				false,
				false,
				nil,
				rawTargets,
				matchedProbe,
				manual,
				nowUnix,
			)

			g.LinkOutboundID[lid] = ob.ID
			g.LinkRawTargets[lid] = rawTargets
			g.LinkProbeTargets[lid] = rawTargets
			g.LinkByID[lid] = link
			links = append(links, link)
		}
	}

	// 4c. 外部入口链路（kind == "ext_entry"，id == "ext:<id>"）
	extEntriesDTO := make([]topologyExtEntryDTO, 0, len(in.ExtEntries))
	for _, ee := range in.ExtEntries {
		var targetLinkID *string
		if ee.ForwardID != nil && *ee.ForwardID > 0 {
			targetLinkID = stringPtr(fmt.Sprintf("fwd:%d", *ee.ForwardID))
		}
		extEntriesDTO = append(extEntriesDTO, topologyExtEntryDTO{
			ID:             ee.ID,
			Name:           ee.Name,
			Host:           ee.Host,
			Port:           ee.Port,
			TargetServerID: ee.TargetNodeID,
			TargetLinkID:   targetLinkID,
			TargetPort:     ee.TargetListenPort,
		})

		lid := fmt.Sprintf("ext:%d", ee.ID)
		var toSrvID *int64
		if ee.TargetNodeID > 0 {
			toSrvID = int64Ptr(ee.TargetNodeID)
		}
		targetHost := strings.TrimSpace(ee.TargetNodeRelayAddress)
		if targetHost == "" {
			targetHost = strings.TrimSpace(ee.TargetNodeAddress)
		}
		if targetHost == "" && ee.TargetNodeID > 0 {
			if tn, ok := g.NodeByID[ee.TargetNodeID]; ok {
				targetHost = strings.TrimSpace(tn.RelayAddress)
				if targetHost == "" {
					targetHost = strings.TrimSpace(tn.Address)
				}
			}
		}
		var toPort *int
		if ee.TargetListenPort > 0 {
			toPort = intPtr(ee.TargetListenPort)
		}
		var toInbID, toFwdID *int64
		if ee.InboundID != nil && *ee.InboundID > 0 {
			v := *ee.InboundID
			toInbID = &v
		}
		if ee.ForwardID != nil && *ee.ForwardID > 0 {
			v := *ee.ForwardID
			toFwdID = &v
		}
		var rawTargets []string
		if targetHost != "" && toPort != nil && *toPort > 0 {
			rawTargets = []string{net.JoinHostPort(strings.Trim(targetHost, "[]"), strconv.Itoa(*toPort))}
		}

		status := "unknown"
		reason := "ext_no_agent"
		if !ee.EffectiveEnabled {
			status = "disabled"
			reason = "disabled"
		}

		link := topologyLinkDTO{
			ID:      lid,
			Kind:    "ext_entry",
			Name:    ee.Name,
			Enabled: ee.EffectiveEnabled,
			From: topologyLinkFromDTO{
				ExtEntryID: int64Ptr(ee.ID),
				Port:       intPtr(ee.Port),
			},
			To: topologyLinkToDTO{
				ServerID:  toSrvID,
				Host:      targetHost,
				Port:      toPort,
				InboundID: toInbID,
				ForwardID: toFwdID,
			},
			Network:    normalizeLinkNetwork(ee.TargetNetwork),
			Status:     status,
			Reason:     stringPtr(reason),
			ReasonText: stringPtr(probeErrorChinese(reason)),
			Targets:    buildUnknownTargets(rawTargets),
			SubNodeIDs: []int64{},
		}

		if sns := linkSubNodeList[lid]; len(sns) > 0 {
			g.LinkSubNodes[lid] = sns
			snIDs := make([]int64, 0, len(sns))
			userMap := make(map[int64]string)
			for _, sn := range sns {
				snIDs = append(snIDs, sn.ID)
				for _, u := range in.SubNodeUsers[sn.ID] {
					if ee.UserID != nil && *ee.UserID > 0 && u.ID != *ee.UserID {
						continue
					}
					userMap[u.ID] = u.Name
				}
			}
			link.SubNodeIDs = snIDs
			link.UserCount = len(userMap)
			users := make([]topologyLinkUserDTO, 0, len(userMap))
			for uid, uname := range userMap {
				users = append(users, topologyLinkUserDTO{UserID: uid, Username: uname})
			}
			sort.Slice(users, func(i, j int) bool { return users[i].UserID < users[j].UserID })
			g.LinkUsers[lid] = users
		}

		g.LinkRawTargets[lid] = rawTargets
		g.LinkByID[lid] = link
		links = append(links, link)
	}

	// 5. 计算服务器角色与拓扑深度（防环 BFS）
	roles, depths := computeServerRolesAndDepths(in.Nodes, links)

	servers := make([]topologyServerDTO, 0, len(in.Nodes))
	var serversOnline int
	for _, n := range in.Nodes {
		st, hasSt := in.NodeStatuses[n.ID]
		online := hasSt && st.Online
		if online {
			serversOnline++
		}
		var cpuPct, memPct *float64
		var upBps, downBps *int64
		var conns *int
		if online && st.Heartbeat != nil {
			hb := st.Heartbeat
			cpuPct = float64Ptr(round2Float(hb.CPUPct))
			if hb.MemTotal > 0 {
				memPct = float64Ptr(round2Float(float64(hb.MemUsed) * 100.0 / float64(hb.MemTotal)))
			}
			upBps = int64Ptr(int64(hb.NetTxBps))
			downBps = int64Ptr(int64(hb.NetRxBps))
		}
		if online && !snap.PartialSet[n.ID] {
			conns = intPtr(serverLiveConns[n.ID])
		}

		alerts := make([]topologyAlertDTO, 0)
		if !online && n.Enabled {
			alerts = append(alerts, topologyAlertDTO{Code: "offline", Text: "服务器离线"})
		}
		if n.QuotaExceeded {
			alerts = append(alerts, topologyAlertDTO{Code: "quota_exceeded", Text: "服务器流量额度已用尽"})
		} else if n.QuotaWarned80 {
			alerts = append(alerts, topologyAlertDTO{Code: "quota_80", Text: "服务器流量额度已达 80%"})
		}
		if online && hasSt && st.ConfigResult != nil && !st.ConfigResult.OK && len(st.ConfigResult.Errors) > 0 {
			alerts = append(alerts, topologyAlertDTO{Code: "config_error", Text: fmt.Sprintf("存在 %d 项配置生效异常", len(st.ConfigResult.Errors))})
		}

		servers = append(servers, topologyServerDTO{
			ID:           n.ID,
			Name:         n.Name,
			CountryCode:  in.NodeCountry[n.ID],
			Address:      n.Address,
			Online:       online,
			LastSeen:     n.LastSeenAt,
			AgentVersion: n.AgentVersion,
			CPUPercent:   cpuPct,
			MemPercent:   memPct,
			UpBps:        upBps,
			DownBps:      downBps,
			Connections:  conns,
			Role:         roles[n.ID],
			Depth:        depths[n.ID],
			Alerts:       alerts,
			CanProbe:     online && store.NodeHasCapability(n.CapabilitiesJSON, wire.CapTCPDialProbe),
		})
	}

	// 6. 汇总摘要
	var (
		linksOK, linksDeg, linksDown, linksUnk int
		affectedSubNodes                       = make(map[int64]struct{})
	)
	for _, lk := range links {
		switch lk.Status {
		case "ok":
			linksOK++
		case "degraded":
			linksDeg++
			for _, snID := range lk.SubNodeIDs {
				if subNodeVisible[snID] {
					affectedSubNodes[snID] = struct{}{}
				}
			}
		case "down":
			linksDown++
			for _, snID := range lk.SubNodeIDs {
				if subNodeVisible[snID] {
					affectedSubNodes[snID] = struct{}{}
				}
			}
		case "unknown":
			// 外部入口没有 Agent 永远无法检测，不计入 summary.links_unknown
			if lk.Kind != "ext_entry" {
				linksUnk++
			}
		}
	}

	var landingBpsPtr *int64
	if landingHasRate {
		landingBpsPtr = int64Ptr(landingTotalBps)
	} else if landingTotalConns == 0 && snap.HasPrevDelta && len(snap.PartialNodes) == 0 {
		landingBpsPtr = int64Ptr(0)
	}

	partials := snap.PartialNodes
	if partials == nil {
		partials = []topologyPartialNodeDTO{}
	}

	g.Response = topologyResponseDTO{
		CollectedAt:  snap.CollectedAt.Unix(),
		Stale:        snap.Stale,
		PartialNodes: partials,
		Servers:      servers,
		Links:        links,
		Paths:        paths,
		ExtEntries:   extEntriesDTO,
		Summary: topologySummaryDTO{
			ServersOnline:    serversOnline,
			ServersTotal:     len(servers),
			LinksOK:          linksOK,
			LinksDegraded:    linksDeg,
			LinksDown:        linksDown,
			LinksUnknown:     linksUnk,
			AffectedSubNodes: len(affectedSubNodes),
			LandingBps:       landingBpsPtr,
			Connections:      landingTotalConns,
		},
	}
	return g
}

func resolveForwardLinkTarget(
	f store.Forward,
	nodeByID map[int64]store.Node,
	inbByID map[int64]store.Inbound,
	fwdByID map[int64]store.Forward,
) (topologyLinkToDTO, []string) {
	// 优先采用 f.Targets（转发规则已级联更新、Agent 实际使用的目标地址）
	rawFromTargets := make([]string, 0, len(f.Targets))
	for _, t := range f.Targets {
		addr := strings.TrimSpace(t.Addr)
		if addr != "" {
			rawFromTargets = append(rawFromTargets, addr)
		}
	}

	if f.RelayForwardID != nil && *f.RelayForwardID > 0 {
		tfID := *f.RelayForwardID
		to := topologyLinkToDTO{ForwardID: &tfID}
		tf, hasTF := fwdByID[tfID]
		if hasTF {
			to.ServerID = int64Ptr(tf.NodeID)
		}
		if len(rawFromTargets) > 0 {
			h, p := splitHostPortSafe(rawFromTargets[0])
			to.Host = h
			if p > 0 {
				to.Port = intPtr(p)
			}
			return to, rawFromTargets
		}
		if hasTF {
			if tn, nok := nodeByID[tf.NodeID]; nok {
				host, port := store.RelayForwardTargetHostPort(tn, tf, f.RelayTargetHost)
				to.Host = host
				if port > 0 {
					to.Port = intPtr(port)
				}
				if host != "" && port > 0 {
					return to, []string{net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))}
				}
			}
		}
		return to, nil
	}

	if f.RelayInboundID != nil && *f.RelayInboundID > 0 {
		tiID := *f.RelayInboundID
		to := topologyLinkToDTO{InboundID: &tiID}
		inb, hasInb := inbByID[tiID]
		if hasInb {
			to.ServerID = int64Ptr(inb.NodeID)
		}
		if len(rawFromTargets) > 0 {
			h, p := splitHostPortSafe(rawFromTargets[0])
			to.Host = h
			if p > 0 {
				to.Port = intPtr(p)
			}
			return to, rawFromTargets
		}
		if hasInb {
			listenPort := inb.Port
			if s, _, ok := store.InboundPortRange(inb.Protocol, inb.SettingsJSON); ok && s > 0 {
				listenPort = s
			}
			var host string
			var port int
			if rh := strings.TrimSpace(f.RelayTargetHost); rh != "" {
				host = strings.Trim(rh, "[]")
				port = listenPort
			} else if tn, nok := nodeByID[inb.NodeID]; nok {
				host, port = store.RelayTargetHostPort(tn, listenPort, inb.PublicPort)
			}
			to.Host = host
			if port > 0 {
				to.Port = intPtr(port)
			}
			if host != "" && port > 0 {
				return to, []string{net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))}
			}
		}
		return to, nil
	}

	// 普通端口转发
	var to topologyLinkToDTO
	if len(rawFromTargets) > 0 {
		h, p := splitHostPortSafe(rawFromTargets[0])
		to.Host = h
		if p > 0 {
			to.Port = intPtr(p)
		}
	}
	return to, rawFromTargets
}

// resolvePortRangeForwardProbeTargets 为端口段中转（port_span > 1）计算实际已分配的用户端口检测目标。
// 返回：用于主动探测的地址列表（首个已分配用户端口）、全部已分配目标端口集合（过滤健康检查/TCPing）、以及是否存在已分配端口。
func resolvePortRangeForwardProbeTargets(
	f store.Forward,
	toDTO topologyLinkToDTO,
	rawTargets []string,
	g *topologyBuiltGraph,
) ([]string, map[int]bool, bool) {
	landingInbID := resolveForwardLandingInboundID(f, g.ForwardByID)
	if landingInbID <= 0 {
		return nil, nil, false
	}
	landingInb, ok := g.InboundByID[landingInbID]
	if !ok {
		return nil, nil, false
	}
	rangeStart, rangeEnd, isRange := store.InboundPortRange(landingInb.Protocol, landingInb.SettingsJSON)
	if !isRange || rangeStart <= 0 {
		return nil, nil, false
	}
	portToUser := g.PerUserPortToUserByInb[landingInbID]
	if len(portToUser) == 0 {
		return nil, nil, false
	}

	targetHost := strings.TrimSpace(toDTO.Host)
	targetPortBase := 0
	if toDTO.Port != nil && *toDTO.Port > 0 {
		targetPortBase = *toDTO.Port
	}
	if (targetHost == "" || targetPortBase <= 0) && len(rawTargets) > 0 {
		h, p := splitHostPortSafe(rawTargets[0])
		if targetHost == "" {
			targetHost = h
		}
		if targetPortBase <= 0 {
			targetPortBase = p
		}
	}
	if targetHost == "" || targetPortBase <= 0 {
		return nil, nil, false
	}

	offsets := make([]int, 0, len(portToUser))
	seenOff := make(map[int]bool, len(portToUser))
	for port := range portToUser {
		if port < rangeStart || port > rangeEnd {
			continue
		}
		off := port - rangeStart
		if off < 0 || off >= f.PortSpan || seenOff[off] {
			continue
		}
		seenOff[off] = true
		offsets = append(offsets, off)
	}
	if len(offsets) == 0 {
		return nil, nil, false
	}
	sort.Ints(offsets)

	portSet := make(map[int]bool, len(offsets))
	for _, off := range offsets {
		portSet[targetPortBase+off] = true
	}
	probeAddr := net.JoinHostPort(strings.Trim(targetHost, "[]"), strconv.Itoa(targetPortBase+offsets[0]))
	return []string{probeAddr}, portSet, true
}

func normalizeProbeTargetAddrs(targets []string) []string {
	if len(targets) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(targets))
	out := make([]string, 0, len(targets))
	for _, raw := range targets {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if canon, err := store.CanonicalProbeAddr(s); err == nil {
			s = canon
		} else {
			s = strings.ToLower(s)
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func manualProbeMatches(mp topologyManualProbe, curTargets []string, egressIP *string) bool {
	curSendThrough := ""
	if egressIP != nil {
		curSendThrough = strings.TrimSpace(*egressIP)
	}
	if strings.TrimSpace(mp.SendThrough) != curSendThrough {
		return false
	}
	curNorm := normalizeProbeTargetAddrs(curTargets)
	if len(curNorm) == 0 || len(mp.TargetAddrs) != len(curNorm) {
		return false
	}
	for i := range curNorm {
		if mp.TargetAddrs[i] != curNorm[i] {
			return false
		}
	}
	return true
}

func isRelayChainActive(
	ch store.ForwardChain,
	nodeByID map[int64]store.Node,
	inbByID map[int64]store.Inbound,
	fwdByID map[int64]store.Forward,
	statuses map[int64]hub.NodeStatus,
) bool {
	if ch.LandingInbound.ID <= 0 || len(ch.Hops) == 0 {
		return false
	}
	if inb, ok := inbByID[ch.LandingInbound.ID]; !ok || !inb.Enabled {
		return false
	}
	landingNodeID := ch.LandingNode.ID
	if landingNodeID <= 0 {
		landingNodeID = ch.LandingInbound.NodeID
	}
	if ln, ok := nodeByID[landingNodeID]; !ok || !ln.Enabled || !isNodeOnline(statuses, landingNodeID) {
		return false
	}
	for _, hop := range ch.Hops {
		f, ok := fwdByID[hop.ForwardID]
		if !ok || !f.Enabled {
			return false
		}
		n, ok := nodeByID[hop.NodeID]
		if !ok || !n.Enabled || !isNodeOnline(statuses, hop.NodeID) {
			return false
		}
	}
	return true
}

func evaluateLinkHealthAndStatus(
	link *topologyLinkDTO,
	fromEnabled bool,
	fromOnline bool,
	needsReentry bool,
	noAssignedPorts bool,
	healthEnabled bool,
	healthTargets []wire.TargetHealth,
	rawTargets []string,
	matchedProbe *topologyProbeMatchEntry,
	manual *topologyManualProbe,
	nowUnix int64,
) {
	// 1. 起点服务器已停用 → disabled（不是 down）
	if !fromEnabled {
		link.Status = "disabled"
		link.Reason = stringPtr("source_disabled")
		link.ReasonText = stringPtr(probeErrorChinese("source_disabled"))
		link.Targets = buildUnknownTargets(rawTargets)
		return
	}

	// 2. 链式出站需要重新选择目标 → unknown（不是 disabled）
	if needsReentry {
		link.Status = "unknown"
		link.Reason = stringPtr("needs_reentry")
		link.ReasonText = stringPtr(probeErrorChinese("needs_reentry"))
		link.Targets = buildUnknownTargets(rawTargets)
		return
	}

	// 3. 规则本身已停用 → disabled
	if !link.Enabled {
		link.Status = "disabled"
		link.Reason = stringPtr("disabled")
		link.ReasonText = stringPtr(probeErrorChinese("disabled"))
		link.Targets = buildUnknownTargets(rawTargets)
		return
	}

	// 4. 起点服务器离线 → down
	if !fromOnline {
		link.Status = "down"
		link.Reason = stringPtr("source_offline")
		link.ReasonText = stringPtr(probeErrorChinese("source_offline"))
		link.Targets = buildUnknownTargets(rawTargets)
		return
	}

	// 5. 优先使用新鲜且目标/源IP一致的手动立即检测结果（metric_source = "manual"，区分于 TCPing "probe"）
	var latestHealthTS int64
	if healthEnabled && len(healthTargets) > 0 {
		for _, th := range healthTargets {
			if th.CheckedAt > latestHealthTS {
				latestHealthTS = th.CheckedAt
			}
		}
	}
	if manual != nil && manual.CheckedAt > latestHealthTS && (matchedProbe == nil || manual.CheckedAt >= matchedProbe.Cell.LastTS) {
		link.Status = manual.Status
		link.Reason = manual.Reason
		link.ReasonText = manual.ReasonText
		link.LatencyMs = manual.LatencyMs
		link.LossPercent = manual.LossPercent
		link.JitterMs = manual.JitterMs
		link.MetricSource = stringPtr("manual")
		link.CheckedAt = int64Ptr(manual.CheckedAt)
		link.Targets = append([]topologyLinkTargetDTO(nil), manual.Targets...)
		return
	}

	// 6. 端口段中转尚无任何已分配用户端口 → unknown，不依据占位端口误判 down
	if noAssignedPorts {
		link.Status = "unknown"
		link.Reason = stringPtr("no_assigned_ports")
		link.ReasonText = stringPtr(probeErrorChinese("no_assigned_ports"))
		link.Targets = buildUnknownTargets(rawTargets)
		return
	}

	// 4. 转发规则自带的健康检查（且未超过 3 个周期过期）
	if healthEnabled && len(healthTargets) > 0 {
		fresh := nowUnix-latestHealthTS <= topologyHealthStaleSec
		if fresh {
			var (
				okCnt    int
				failCnt  int
				latSum   float64
				firstErr string
			)
			targets := make([]topologyLinkTargetDTO, 0, len(healthTargets))
			for _, th := range healthTargets {
				var errPtr *string
				if th.Error != "" {
					e := th.Error
					errPtr = &e
					if firstErr == "" {
						firstErr = e
					}
				}
				var latPtr *float64
				if th.OK {
					okCnt++
					lat := float64(th.LatencyMs)
					latSum += lat
					latPtr = &lat
				} else {
					failCnt++
				}
				okVal := th.OK
				tsVal := th.CheckedAt
				targets = append(targets, topologyLinkTargetDTO{
					Addr:      th.Addr,
					OK:        &okVal,
					Error:     errPtr,
					LatencyMs: latPtr,
					CheckedAt: &tsVal,
				})
			}
			link.Targets = targets
			link.MetricSource = stringPtr("health")
			link.CheckedAt = int64Ptr(latestHealthTS)
			total := okCnt + failCnt
			if total > 0 {
				loss := round2Float(float64(failCnt) * 100.0 / float64(total))
				link.LossPercent = &loss
			}
			if okCnt > 0 {
				avg := round2Float(latSum / float64(okCnt))
				link.LatencyMs = &avg
			}

			switch {
			case okCnt == 0 && failCnt > 0:
				link.Status = "down"
				if firstErr == "" {
					firstErr = "connect"
				}
				link.Reason = stringPtr(firstErr)
				link.ReasonText = stringPtr(probeErrorChinese(firstErr))
			case failCnt > 0:
				link.Status = "degraded"
				link.Reason = stringPtr("partial_failure")
				link.ReasonText = stringPtr(probeErrorChinese("partial_failure"))
			case link.LatencyMs != nil && *link.LatencyMs >= topologyDegradedLatencyMs:
				link.Status = "degraded"
				link.Reason = stringPtr("high_latency")
				link.ReasonText = stringPtr(probeErrorChinese("high_latency"))
			default:
				link.Status = "ok"
			}
			return
		}
		// 健康检查结果已过期 → 回退看 TCPing，若也没有则按 unknown
		if matchedProbe == nil {
			link.Status = "unknown"
			link.Reason = stringPtr("health_stale")
			link.ReasonText = stringPtr(probeErrorChinese("health_stale"))
			link.CheckedAt = int64Ptr(latestHealthTS)
			link.Targets = buildUnknownTargets(rawTargets)
			return
		}
	}

	// 5. 精确匹配的 TCPing 周期探测
	if matchedProbe != nil {
		cell := matchedProbe.Cell
		link.MetricSource = stringPtr("probe")
		link.CheckedAt = int64Ptr(cell.LastTS)
		loss := round2Float(cell.LossPct)
		link.LossPercent = &loss
		if cell.Sent > cell.Lost {
			avg := round2Float(cell.AvgMs)
			jit := round2Float(cell.JitterMs)
			link.LatencyMs = &avg
			link.JitterMs = &jit
		}

		allFailed := cell.LossPct >= 100 || cell.Sent == cell.Lost
		okVal := !allFailed
		var errPtr *string
		if cell.Error != "" {
			e := cell.Error
			errPtr = &e
		}
		tsVal := cell.LastTS
		addr := ""
		if len(rawTargets) > 0 {
			addr = rawTargets[0]
		} else if link.To.Host != "" && link.To.Port != nil {
			addr = net.JoinHostPort(strings.Trim(link.To.Host, "[]"), strconv.Itoa(*link.To.Port))
		}
		link.Targets = []topologyLinkTargetDTO{{
			Addr:      addr,
			OK:        &okVal,
			Error:     errPtr,
			LatencyMs: link.LatencyMs,
			CheckedAt: &tsVal,
		}}

		switch {
		case allFailed:
			link.Status = "down"
			reason := cell.Error
			if reason == "" {
				reason = "timeout"
			}
			link.Reason = stringPtr(reason)
			link.ReasonText = stringPtr(probeErrorChinese(reason))
		case cell.LossPct >= topologyDegradedLossPct:
			link.Status = "degraded"
			link.Reason = stringPtr("packet_loss")
			link.ReasonText = stringPtr(probeErrorChinese("packet_loss"))
		case cell.AvgMs >= topologyDegradedLatencyMs:
			link.Status = "degraded"
			link.Reason = stringPtr("high_latency")
			link.ReasonText = stringPtr(probeErrorChinese("high_latency"))
		default:
			link.Status = "ok"
		}
		return
	}

	// 6. 既没有健康检查也没有 TCPing → unknown（绝不显示正常）
	link.Status = "unknown"
	link.Reason = stringPtr("no_probe")
	link.ReasonText = stringPtr(probeErrorChinese("no_probe"))
	link.Targets = buildUnknownTargets(rawTargets)
}

func buildUnknownTargets(rawTargets []string) []topologyLinkTargetDTO {
	if len(rawTargets) == 0 {
		return []topologyLinkTargetDTO{}
	}
	out := make([]topologyLinkTargetDTO, 0, len(rawTargets))
	for _, addr := range rawTargets {
		out = append(out, topologyLinkTargetDTO{Addr: addr})
	}
	return out
}

func computeServerRolesAndDepths(nodes []store.Node, links []topologyLinkDTO) (map[int64]string, map[int64]int) {
	hasIn := make(map[int64]bool, len(nodes))
	hasOut := make(map[int64]bool, len(nodes))
	adj := make(map[int64][]int64, len(nodes))
	inDeg := make(map[int64]int, len(nodes))
	for _, n := range nodes {
		inDeg[n.ID] = 0
	}

	seenEdge := make(map[[2]int64]bool)
	for _, lk := range links {
		if lk.Kind == "ext_entry" {
			continue
		}
		if lk.From.ServerID != nil {
			fromID := *lk.From.ServerID
			if lk.To.ServerID != nil && *lk.To.ServerID != fromID {
				toID := *lk.To.ServerID
				hasOut[fromID] = true
				hasIn[toID] = true
				e := [2]int64{fromID, toID}
				if !seenEdge[e] {
					seenEdge[e] = true
					adj[fromID] = append(adj[fromID], toID)
					inDeg[toID]++
				}
			} else if lk.Kind == "forward" {
				hasOut[fromID] = true
			}
		}
	}

	roles := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		switch {
		case hasOut[n.ID] && hasIn[n.ID]:
			roles[n.ID] = "relay"
		case hasOut[n.ID]:
			roles[n.ID] = "entry"
		case hasIn[n.ID]:
			roles[n.ID] = "landing"
		default:
			roles[n.ID] = "standalone"
		}
	}

	// Kahn 拓扑分层 + 环安全兜底：保证即使存在循环引用也不会死循环
	depths := make(map[int64]int, len(nodes))
	queue := make([]int64, 0, len(nodes))
	for _, n := range nodes {
		if inDeg[n.ID] == 0 {
			queue = append(queue, n.ID)
		}
	}
	maxDepth := len(nodes)
	visited := make(map[int64]bool, len(nodes))
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		visited[u] = true
		for _, v := range adj[u] {
			if nextD := depths[u] + 1; nextD > depths[v] && nextD <= maxDepth {
				depths[v] = nextD
			}
			inDeg[v]--
			if inDeg[v] == 0 {
				queue = append(queue, v)
			}
		}
	}
	// 处于环中的节点未被 Kahn 访问，按最小深度 0/1 兜底，绝不死循环
	for _, n := range nodes {
		if !visited[n.ID] && depths[n.ID] == 0 && hasIn[n.ID] {
			depths[n.ID] = 1
		}
	}
	return roles, depths
}

// indexTopologyServerIPs 按 hub 统一规则建立：
//  1. RelayIPsToServer[targetServerID][ip] = []sourceServerID（仅纳入有启用转发指向 targetServerID 的服务器；
//     本机网卡私网/链路本地地址仅在该转发经私网目标指向 targetServerID 时才纳入，避免多台服务器共有 172.17.0.1 误判）。
//  2. GlobalServerPublicIPs（全部服务器显式/公网 IP 与外部入口 IP，用于过滤第一跳中的自有服务器/外部入口 IP）。
//  3. ChainOutboundSourceIPs[targetInboundID][viaUserID][srcIP]（用于精确排除链式出站目标入站上的服务器间转接连接）。
func indexTopologyServerIPs(g *topologyBuiltGraph, in topologyBuildInput, nodesByOutboundTag map[string][]int64) {
	sessionAddrs := in.SessionAddrs
	sessFor := func(nodeID int64) *hub.SessionAddrSnapshot {
		if ss, ok := sessionAddrs[nodeID]; ok {
			return &ss
		}
		if st, ok := in.NodeStatuses[nodeID]; ok && st.RemoteIP != "" {
			ss := hub.SessionAddrSnapshot{RemoteIP: st.RemoteIP}
			return &ss
		}
		return nil
	}

	addRelayIP := func(targetNodeID, srcNodeID int64, addr netip.Addr) {
		if targetNodeID <= 0 || srcNodeID <= 0 || targetNodeID == srcNodeID {
			return
		}
		byIP := g.RelayIPsToServer[targetNodeID]
		if byIP == nil {
			byIP = make(map[netip.Addr][]int64)
			g.RelayIPsToServer[targetNodeID] = byIP
		}
		for _, existing := range byIP[addr] {
			if existing == srcNodeID {
				return
			}
		}
		byIP[addr] = append(byIP[addr], srcNodeID)
	}

	// 按服务器汇总所有启用转发的 SendThrough（供 GlobalServerPublicIPs 使用）
	sendThroughsByNode := make(map[int64][]string)
	for _, f := range in.Forwards {
		if !f.Enabled {
			continue
		}
		if st := strings.TrimSpace(f.SendThrough); st != "" {
			sendThroughsByNode[f.NodeID] = append(sendThroughsByNode[f.NodeID], st)
		}

		var targetNodeID int64
		if f.RelayForwardID != nil && *f.RelayForwardID > 0 {
			if tf, ok := g.ForwardByID[*f.RelayForwardID]; ok {
				targetNodeID = tf.NodeID
				if g.UpstreamRelayServersByFwd[tf.ID] == nil {
					g.UpstreamRelayServersByFwd[tf.ID] = make(map[int64]bool)
				}
				if srcNode, sok := g.NodeByID[f.NodeID]; !sok || srcNode.Enabled {
					g.UpstreamRelayServersByFwd[tf.ID][f.NodeID] = true
				}
			}
		} else if f.RelayInboundID != nil && *f.RelayInboundID > 0 {
			if inb, ok := g.InboundByID[*f.RelayInboundID]; ok {
				targetNodeID = inb.NodeID
			} else if f.RelayLandingNodeID > 0 {
				targetNodeID = f.RelayLandingNodeID
			}
		}
		if targetNodeID <= 0 || f.NodeID <= 0 || f.NodeID == targetNodeID {
			continue
		}
		srcNode, ok := g.NodeByID[f.NodeID]
		if !ok {
			continue
		}
		var targetNodePtr *store.Node
		if tn, tok := g.NodeByID[targetNodeID]; tok {
			targetNodePtr = &tn
		}
		allowPrivate := hub.ForwardUsesPrivateTarget(f, targetNodePtr)
		for _, a := range hub.CollectNodeSourceIPs(srcNode, sessFor(srcNode.ID), []string{f.SendThrough}, allowPrivate) {
			addRelayIP(targetNodeID, srcNode.ID, a)
		}
	}

	// 全局自有服务器显式/公网 IP + 外部入口 IP（不无条件纳入私网 LocalAddrs）
	for _, n := range in.Nodes {
		for _, a := range hub.CollectNodeSourceIPs(n, sessFor(n.ID), sendThroughsByNode[n.ID], false) {
			g.GlobalServerPublicIPs[a] = true
		}
	}
	// 外部入口来源 IP 索引（含已停用入口：停用后外部服务器 nftables 仍可能继续转发，该 IP 依旧是外部服务器而非访客）
	appendExtUnique := func(m map[int64]map[netip.Addr][]store.ExtEntry, key int64, addr netip.Addr, ee store.ExtEntry) {
		if key <= 0 {
			return
		}
		byIP := m[key]
		if byIP == nil {
			byIP = make(map[netip.Addr][]store.ExtEntry)
			m[key] = byIP
		}
		for _, ex := range byIP[addr] {
			if ex.ID == ee.ID {
				return
			}
		}
		byIP[addr] = append(byIP[addr], ee)
	}
	for _, ext := range in.ExtEntries {
		if ext.TargetNodeID <= 0 {
			continue
		}
		var extAddrs []netip.Addr
		seenExtAddr := make(map[netip.Addr]struct{})
		addExtAddr := func(a netip.Addr) {
			a = a.Unmap()
			if !a.IsValid() || a.Zone() != "" || a.IsLoopback() || a.IsUnspecified() {
				return
			}
			if _, dup := seenExtAddr[a]; dup {
				return
			}
			seenExtAddr[a] = struct{}{}
			extAddrs = append(extAddrs, a)
		}
		for _, ipStr := range store.ParseEgressIPs(ext.SourceIPs) {
			if a, ok := hub.ParseIPHost(ipStr); ok {
				addExtAddr(a)
			}
		}
		if a, ok := hub.ParseIPHost(ext.Host); ok {
			addExtAddr(a)
		} else if strings.TrimSpace(ext.SourceIPs) == "" && len(in.ExtResolvedIPs) > 0 {
			domain := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(ext.Host, ".")))
			for _, a := range in.ExtResolvedIPs[domain] {
				addExtAddr(a)
			}
		}
		for _, a := range extAddrs {
			g.GlobalServerPublicIPs[a] = true
			appendExtUnique(g.ExtEntriesByTargetIP, ext.TargetNodeID, a, ext)
			if ext.InboundID != nil && *ext.InboundID > 0 {
				appendExtUnique(g.ExtEntriesByInboundIP, *ext.InboundID, a, ext)
			}
			if ext.ForwardID != nil && *ext.ForwardID > 0 {
				appendExtUnique(g.ExtEntriesByForwardIP, *ext.ForwardID, a, ext)
			}
		}
	}

	// 链式出站（type == "node"）的服务器间转接连接去重表：targetInboundID -> viaUserID -> set[srcIP]
	for _, ob := range in.Outbounds {
		if ob.Type != "node" || ob.TargetInboundID == nil || *ob.TargetInboundID <= 0 || ob.ViaUserID == nil || *ob.ViaUserID <= 0 {
			continue
		}
		inb, ok := g.InboundByID[*ob.TargetInboundID]
		if !ok {
			continue
		}
		tgtNode, hasTgt := g.NodeByID[inb.NodeID]
		allowPrivate := false
		if hasTgt {
			if a, aok := hub.ParseIPHost(tgtNode.Address); aok && hub.IsPrivateOrLinkLocalAddr(a) {
				allowPrivate = true
			}
		}

		var srcIDs []int64
		if ob.NodeID != nil && *ob.NodeID > 0 {
			srcIDs = []int64{*ob.NodeID}
		} else {
			srcIDs = nodesByOutboundTag[ob.Tag()]
		}
		for _, sid := range srcIDs {
			if sid <= 0 || sid == inb.NodeID {
				continue
			}
			srcNode, sok := g.NodeByID[sid]
			if !sok {
				continue
			}
			ips := hub.CollectNodeSourceIPs(srcNode, sessFor(sid), nil, allowPrivate)
			if len(ips) == 0 {
				continue
			}
			byUser := g.ChainOutboundSourceIPs[inb.ID]
			if byUser == nil {
				byUser = make(map[int64]map[netip.Addr]bool)
				g.ChainOutboundSourceIPs[inb.ID] = byUser
			}
			ipSet := byUser[*ob.ViaUserID]
			if ipSet == nil {
				ipSet = make(map[netip.Addr]bool, len(ips))
				byUser[*ob.ViaUserID] = ipSet
			}
			for _, a := range ips {
				ipSet[a] = true
			}
		}
	}
}

func (g *topologyBuiltGraph) isChainOutboundInterServerConn(nodeID int64, c wire.ConnInfo) bool {
	if c.UserID <= 0 || len(g.ChainOutboundSourceIPs) == 0 {
		return false
	}
	inb, ok := g.InboundByNodeTag[nodeID][c.InboundTag]
	if !ok {
		return false
	}
	byUser := g.ChainOutboundSourceIPs[inb.ID]
	if len(byUser) == 0 {
		return false
	}
	ipSet := byUser[c.UserID]
	if len(ipSet) == 0 {
		return false
	}
	srcAddr, _, ok := parseIPFromAddr(c.Source)
	if !ok {
		return false
	}
	return ipSet[srcAddr]
}

func (g *topologyBuiltGraph) isOwnServerOrExtEntryIP(nodeID int64, addr netip.Addr) bool {
	if g.GlobalServerPublicIPs[addr] {
		return true
	}
	if byIP := g.RelayIPsToServer[nodeID]; byIP != nil && len(byIP[addr]) > 0 {
		return true
	}
	return false
}

// eliminateRelayCandidates 基于各跳实时连接来源事实逐跳排除不可能的候选路径（绝不猜测）：
// - 任一相关服务器处于 partial_nodes 时不做排除；
// - 若某跳 fwd-<id> 实时连接来源全部为上游中转服务器 IP，则不可能从该服务器直接进入（排除以该跳为起点的更短候选）；
// - 若某候选声称经上游跳 prevHop 进入 curHop，但 curHop 有实时连接且无任何连接来自 prevHop，则不可能经过 prevHop（排除该更长候选）；
// - 两种来源并存时两者均保留（最终仍为 ambiguous）。
func eliminateRelayCandidates(
	candidates []relayChainCandidate,
	inb store.Inbound,
	userID int64,
	g *topologyBuiltGraph,
	snap *topologyConnSnapshot,
) []relayChainCandidate {
	if len(candidates) <= 1 {
		return candidates
	}
	rangeStart := inboundPortRangeStart(inb)
	userOffset := -1
	if rangeStart > 0 {
		if up := g.PerUserPortByInbUser[inb.ID][userID]; up >= rangeStart {
			userOffset = up - rangeStart
		}
	}

	matchingLiveConns := func(nodeID, fwdID int64) []topologyConnSample {
		all := g.LiveForwardConnsByNodeFwd[nodeID][fwdID]
		if len(all) == 0 || userOffset < 0 {
			return all
		}
		var filtered []topologyConnSample
		for _, sample := range all {
			_, off, hasOff, ok := parseForwardConnTag(sample.Conn.InboundTag)
			if !ok {
				continue
			}
			if !hasOff || off == userOffset {
				filtered = append(filtered, sample)
			}
		}
		return filtered
	}

	addrMatchesServer := func(targetNodeID int64, addr netip.Addr, serverID int64) bool {
		for _, sid := range g.RelayIPsToServer[targetNodeID][addr] {
			if sid == serverID {
				return true
			}
		}
		return false
	}

	addrMatchesAnyUpstream := func(targetNodeID, fwdID int64, addr netip.Addr) bool {
		upSet := g.UpstreamRelayServersByFwd[fwdID]
		if len(upSet) == 0 {
			return false
		}
		for _, sid := range g.RelayIPsToServer[targetNodeID][addr] {
			if upSet[sid] {
				return true
			}
		}
		return false
	}

	kept := make([]relayChainCandidate, 0, len(candidates))
	for _, cand := range candidates {
		possible := true
		for i := len(cand.Hops) - 1; i >= 0; i-- {
			cur := cand.Hops[i]
			if snap.PartialSet[cur.NodeID] {
				// 相关服务器 partial，不做进一步排除
				break
			}
			liveConns := matchingLiveConns(cur.NodeID, cur.ForwardID)
			if len(liveConns) == 0 {
				continue
			}
			if i > 0 {
				prev := cand.Hops[i-1]
				hasFromPrev := false
				for _, sc := range liveConns {
					if a, _, ok := parseIPFromAddr(sc.Conn.Source); ok && addrMatchesServer(cur.NodeID, a, prev.NodeID) {
						hasFromPrev = true
						break
					}
				}
				if !hasFromPrev {
					possible = false
					break
				}
			} else {
				// i == 0：候选声称流量直接从 cur 进入；若 cur 有上游转发且当前所有实时连接都来自上游中转服务器，则不可能直接进入
				if len(g.UpstreamRelayServersByFwd[cur.ForwardID]) > 0 {
					allFromUpstream := true
					for _, sc := range liveConns {
						a, _, ok := parseIPFromAddr(sc.Conn.Source)
						if !ok || !addrMatchesAnyUpstream(cur.NodeID, cur.ForwardID, a) {
							allFromUpstream = false
							break
						}
					}
					if allFromUpstream {
						possible = false
						break
					}
				}
			}
		}
		if possible {
			kept = append(kept, cand)
		}
	}
	if len(kept) == 0 {
		return candidates
	}
	return kept
}

// resolveForwardTargetBasePort 返回转发规则指向下一跳的起始目标端口（供第一跳日志 target 端口换算 offset）。
func resolveForwardTargetBasePort(f store.Forward, g *topologyBuiltGraph) int {
	toDTO, rawTargets := resolveForwardLinkTarget(f, g.NodeByID, g.InboundByID, g.ForwardByID)
	if toDTO.Port != nil && *toDTO.Port > 0 {
		return *toDTO.Port
	}
	if len(rawTargets) > 0 {
		_, p := splitHostPortSafe(rawTargets[0])
		return p
	}
	return 0
}

func isNodeOnline(statuses map[int64]hub.NodeStatus, nodeID int64) bool {
	st, ok := statuses[nodeID]
	return ok && st.Online
}

func round2Float(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*100) / 100
}

// filterExtEntriesForUser 过滤出允许归属给 userID 的外部入口：
// 绑定单个用户的入口只能归属给该用户；未绑定用户的整段入口可归属给任意用户。
func filterExtEntriesForUser(exts []store.ExtEntry, userID int64) []store.ExtEntry {
	if len(exts) == 0 {
		return nil
	}
	var out []store.ExtEntry
	for _, e := range exts {
		if e.UserID != nil && *e.UserID > 0 && *e.UserID != userID {
			continue
		}
		out = append(out, e)
	}
	return out
}

// preferEnabledExtEntries 在同一 IP 同时匹配启用与停用的外部入口时优先仅保留启用入口，避免不必要的 ambiguous；
// 若全部为已停用入口则全部保留，确保停用入口的流量仍识别为 hidden_ext 而非访客 IP。
func preferEnabledExtEntries(exts []store.ExtEntry) []store.ExtEntry {
	if len(exts) <= 1 {
		return exts
	}
	var enabled []store.ExtEntry
	for _, e := range exts {
		if e.EffectiveEnabled {
			enabled = append(enabled, e)
		}
	}
	if len(enabled) > 0 {
		return enabled
	}
	return exts
}

// buildTopologySources 基于落地连接聚合访客来源与用户路径归属（同一连接绝不重复计数，合计 = 落地连接总数）。
func buildTopologySources(in topologyBuildInput, g *topologyBuiltGraph) topologySourcesResponseDTO {
	snap := in.ConnSnap
	if snap == nil {
		snap = emptyConnSnapshot(time.Now())
	}

	type routeKey struct {
		FirstServerID   int64
		LandingServerID int64
		LinkKey         string
		Ambiguous       bool
	}
	type routeAcc struct {
		FirstServerID   int64
		LandingServerID int64
		LinkIDs         []string
		Ambiguous       bool
		Conns           int
		Bps             int64
		HasRate         bool
	}
	type sourceKey struct {
		Kind string
		IP   string
	}
	type sourceAcc struct {
		Kind       string
		IP         string
		Conns      int
		Bps        int64
		HasRate    bool
		FirstStart int64
		LastSeenAt int64
		SubNodes   map[int64]struct{}
	}
	type userAcc struct {
		UserID      int64
		Username    string
		Conns       int
		Bps         int64
		HasRate     bool
		HasDirect   bool
		HasRelay    bool
		HasExtEntry bool
		Sources     map[sourceKey]*sourceAcc
		Routes      map[routeKey]*routeAcc
	}

	usersMap := make(map[int64]*userAcc)
	getUser := func(uid int64) *userAcc {
		ua := usersMap[uid]
		if ua == nil {
			uname := in.UserNames[uid]
			if uname == "" {
				uname = fmt.Sprintf("user-%d", uid)
			}
			ua = &userAcc{
				UserID:   uid,
				Username: uname,
				Sources:  make(map[sourceKey]*sourceAcc),
				Routes:   make(map[routeKey]*routeAcc),
			}
			usersMap[uid] = ua
		}
		return ua
	}

	var (
		totalConns int
		totalBps   int64
		hasAnyRate bool
	)

	type userCandKey struct {
		UserID         int64
		FirstForwardID int64
		SubNodeID      int64
	}
	// 记录每个 (user, firstHop, subNode) 是否已通过第一跳 live 或 recent 解释，避免多条落地连接重复累加第一跳连接数
	resolvedUserCand := make(map[userCandKey]bool)
	explainedUserCand := make(map[userCandKey]bool)
	recentExtOnlyUserCand := make(map[userCandKey]bool)

	// 只遍历落地代理连接（UserID > 0、非 fwd-* 且非链式出站服务器间转接），确保同一连接绝不重复计数
	for landingNodeID, samples := range snap.ConnsByNode {
		inbMap := g.InboundByNodeTag[landingNodeID]
		for _, sample := range samples {
			c := sample.Conn
			if c.UserID <= 0 {
				continue
			}
			if _, _, _, isFwd := parseForwardConnTag(c.InboundTag); isFwd {
				continue
			}
			if g.isChainOutboundInterServerConn(landingNodeID, c) {
				continue
			}

			totalConns++
			var connBps int64
			var connHasRate bool
			if sample.Rate != nil {
				connBps = sample.Rate.UpBps + sample.Rate.DownBps
				connHasRate = true
				totalBps += connBps
				hasAnyRate = true
			}

			ua := getUser(c.UserID)
			ua.Conns++
			if connHasRate {
				ua.Bps += connBps
				ua.HasRate = true
			}

			inb, hasInb := inbMap[c.InboundTag]
			srcAddr, srcIPStr, hasSrcIP := parseIPFromAddr(c.Source)

			// 按 hub 统一规则检查来源 IP 是否属于指向本落地节点的已知中转服务器
			var matchedRelayServers []int64
			if hasSrcIP {
				if byIP := g.RelayIPsToServer[landingNodeID]; byIP != nil {
					for _, sid := range byIP[srcAddr] {
						if sid != landingNodeID {
							matchedRelayServers = append(matchedRelayServers, sid)
						}
					}
				}
			}

			if len(matchedRelayServers) == 0 {
				// 检查来源 IP 是否属于指向本落地入站（或服务器）的任何外部入口（中转判定已优先于本分支）。
				// 只要命中该目标的外部入口，绝不能把外部服务器 IP 当成普通访客 IP 输出；
				// 若没有可归属给当前用户的入口，仍记 hidden_ext，但不关联具体入口、链路和订阅节点。
				var rawExts []store.ExtEntry
				if hasSrcIP {
					if hasInb {
						rawExts = g.ExtEntriesByInboundIP[inb.ID][srcAddr]
					} else {
						for _, ee := range g.ExtEntriesByTargetIP[landingNodeID][srcAddr] {
							if ee.InboundID != nil && *ee.InboundID > 0 {
								rawExts = append(rawExts, ee)
							}
						}
					}
				}
				if len(rawExts) > 0 {
					matchedExts := preferEnabledExtEntries(filterExtEntriesForUser(rawExts, c.UserID))
					ua.HasExtEntry = true
					var (
						extLinkIDs []string
						extAmbig   bool
						extSubNode int64
					)
					if len(matchedExts) == 1 {
						extLinkIDs = []string{fmt.Sprintf("ext:%d", matchedExts[0].ID)}
						extAmbig = false
						extSubNode = matchedExts[0].SubNodeID
						if extSubNode <= 0 {
							extSubNode = g.ExtSubNodeByExtID[matchedExts[0].ID]
						}
					} else {
						extLinkIDs = []string{}
						extAmbig = true
					}
					rk := routeKey{
						FirstServerID:   landingNodeID,
						LandingServerID: landingNodeID,
						LinkKey:         strings.Join(extLinkIDs, ","),
						Ambiguous:       extAmbig,
					}
					ra := ua.Routes[rk]
					if ra == nil {
						ra = &routeAcc{
							FirstServerID:   landingNodeID,
							LandingServerID: landingNodeID,
							LinkIDs:         extLinkIDs,
							Ambiguous:       extAmbig,
						}
						ua.Routes[rk] = ra
					}
					ra.Conns++
					if connHasRate {
						ra.Bps += connBps
						ra.HasRate = true
					}

					sk := sourceKey{Kind: "hidden_ext", IP: ""}
					sa := ua.Sources[sk]
					if sa == nil {
						sa = &sourceAcc{Kind: "hidden_ext", SubNodes: make(map[int64]struct{})}
						ua.Sources[sk] = sa
					}
					sa.Conns++
					if connHasRate {
						sa.Bps += connBps
						sa.HasRate = true
					}
					if c.Start > 0 && (sa.FirstStart == 0 || c.Start < sa.FirstStart) {
						sa.FirstStart = c.Start
					}
					if extSubNode > 0 {
						sa.SubNodes[extSubNode] = struct{}{}
					}
					continue
				}

				// 普通直连落地
				ua.HasDirect = true
				rk := routeKey{
					FirstServerID:   landingNodeID,
					LandingServerID: landingNodeID,
					LinkKey:         "",
					Ambiguous:       false,
				}
				ra := ua.Routes[rk]
				if ra == nil {
					ra = &routeAcc{
						FirstServerID:   landingNodeID,
						LandingServerID: landingNodeID,
						LinkIDs:         []string{},
					}
					ua.Routes[rk] = ra
				}
				ra.Conns++
				if connHasRate {
					ra.Bps += connBps
					ra.HasRate = true
				}

				sk := sourceKey{Kind: "live", IP: srcIPStr}
				sa := ua.Sources[sk]
				if sa == nil {
					sa = &sourceAcc{Kind: "live", IP: srcIPStr, SubNodes: make(map[int64]struct{})}
					ua.Sources[sk] = sa
				}
				sa.Conns++
				if connHasRate {
					sa.Bps += connBps
					sa.HasRate = true
				}
				if c.Start > 0 && (sa.FirstStart == 0 || c.Start < sa.FirstStart) {
					sa.FirstStart = c.Start
				}
				if hasInb {
					if snID := g.DirectSubNodeByInb[inb.ID]; snID > 0 {
						sa.SubNodes[snID] = struct{}{}
					}
				}
				continue
			}

			// 经中转服务器进入落地
			matchedServerSet := make(map[int64]bool, len(matchedRelayServers))
			for _, sid := range matchedRelayServers {
				matchedServerSet[sid] = true
			}

			var candidates []relayChainCandidate
			if hasInb {
				for _, cand := range g.RelayChainsByInb[inb.ID] {
					if matchedServerSet[cand.LastServerID] {
						candidates = append(candidates, cand)
					}
				}
				if len(candidates) > 1 {
					candidates = eliminateRelayCandidates(candidates, inb, c.UserID, g, snap)
				}
			}

			var (
				firstSrvID int64
				linkIDs    []string
				ambiguous  bool
				uniqueCand *relayChainCandidate
			)
			if len(candidates) == 1 {
				uniqueCand = &candidates[0]
				firstSrvID = uniqueCand.FirstServerID
				linkIDs = uniqueCand.LinkIDs
				ambiguous = false
			} else {
				// ambiguous 时 first_server_id 为已确认的最后一跳中转服务器
				firstSrvID = matchedRelayServers[0]
				linkIDs = []string{}
				ambiguous = true
			}

			// 检查第一跳是否经由外部入口进入（端口段按 offset 精确判断；共用端口需第一跳全部实时连接均来自外部入口）
			var (
				isPortRangeInb    bool
				rangeStart        int
				portToUser        map[int]int64
				userPort          int
				viaExtAll         bool
				viaExtUniqueEntry *store.ExtEntry
				viaExtAmbig       bool
			)
			if uniqueCand != nil && hasInb {
				rangeStart = inboundPortRangeStart(inb)
				portToUser = g.PerUserPortToUserByInb[inb.ID]
				userPort = g.PerUserPortByInbUser[inb.ID][c.UserID]
				isPortRangeInb = rangeStart > 0 && userPort >= rangeStart && len(portToUser) > 0

				if !snap.PartialSet[uniqueCand.FirstServerID] && len(g.ExtEntriesByForwardIP[uniqueCand.FirstForwardID]) > 0 {
					var relevantConns []topologyConnSample
					for _, fc := range g.LiveForwardConnsByNodeFwd[uniqueCand.FirstServerID][uniqueCand.FirstForwardID] {
						if isPortRangeInb {
							_, off, hasOff, ok := parseForwardConnTag(fc.Conn.InboundTag)
							if !ok || !hasOff || resolveUserIDByForwardOffset(rangeStart, portToUser, off) != c.UserID {
								continue
							}
						}
						relevantConns = append(relevantConns, fc)
					}
					if len(relevantConns) > 0 {
						allExt := true
						hasUnattributableExt := false
						matchedExtByID := make(map[int64]store.ExtEntry)
						for _, fc := range relevantConns {
							fcAddr, _, ok := parseIPFromAddr(fc.Conn.Source)
							if !ok {
								allExt = false
								break
							}
							// 若该 IP 同时是我们的中转服务器，以中转判定优先
							if len(g.RelayIPsToServer[uniqueCand.FirstServerID][fcAddr]) > 0 {
								allExt = false
								break
							}
							rawExts := g.ExtEntriesByForwardIP[uniqueCand.FirstForwardID][fcAddr]
							if len(rawExts) == 0 {
								allExt = false
								break
							}
							exts := preferEnabledExtEntries(filterExtEntriesForUser(rawExts, c.UserID))
							if len(exts) == 0 {
								hasUnattributableExt = true
								continue
							}
							for _, ee := range exts {
								matchedExtByID[ee.ID] = ee
							}
						}
						if allExt {
							viaExtAll = true
							if !hasUnattributableExt && len(matchedExtByID) > 0 {
								matchedList := make([]store.ExtEntry, 0, len(matchedExtByID))
								for _, ee := range matchedExtByID {
									matchedList = append(matchedList, ee)
								}
								matchedList = preferEnabledExtEntries(matchedList)
								if len(matchedList) == 1 {
									eeCopy := matchedList[0]
									viaExtUniqueEntry = &eeCopy
								} else {
									viaExtAmbig = true
								}
							} else {
								viaExtAmbig = true
							}
						}
					}
				}
			}

			if viaExtAll {
				ua.HasExtEntry = true
				if viaExtUniqueEntry != nil {
					extLinks := make([]string, 0, len(linkIDs)+1)
					extLinks = append(extLinks, fmt.Sprintf("ext:%d", viaExtUniqueEntry.ID))
					extLinks = append(extLinks, linkIDs...)
					linkIDs = extLinks
				} else if viaExtAmbig {
					ambiguous = true
				}
			} else {
				ua.HasRelay = true
			}

			lkKey := strings.Join(linkIDs, ",")
			rk := routeKey{
				FirstServerID:   firstSrvID,
				LandingServerID: landingNodeID,
				LinkKey:         lkKey,
				Ambiguous:       ambiguous,
			}
			ra := ua.Routes[rk]
			if ra == nil {
				copiedLinks := make([]string, len(linkIDs))
				copy(copiedLinks, linkIDs)
				ra = &routeAcc{
					FirstServerID:   firstSrvID,
					LandingServerID: landingNodeID,
					LinkIDs:         copiedLinks,
					Ambiguous:       ambiguous,
				}
				ua.Routes[rk] = ra
			}
			ra.Conns++
			if connHasRate {
				ra.Bps += connBps
				ra.HasRate = true
			}

			// 经中转且第一跳全部来自外部入口：直接记为 hidden_ext（ip=null，绝不把外部服务器 IP 当访客 IP 显示）
			if viaExtAll {
				sk := sourceKey{Kind: "hidden_ext", IP: ""}
				sa := ua.Sources[sk]
				if sa == nil {
					sa = &sourceAcc{Kind: "hidden_ext", SubNodes: make(map[int64]struct{})}
					ua.Sources[sk] = sa
				}
				sa.Conns++
				if connHasRate {
					sa.Bps += connBps
					sa.HasRate = true
				}
				if c.Start > 0 && (sa.FirstStart == 0 || c.Start < sa.FirstStart) {
					sa.FirstStart = c.Start
				}
				if viaExtUniqueEntry != nil {
					snID := viaExtUniqueEntry.SubNodeID
					if snID <= 0 {
						snID = g.ExtSubNodeByExtID[viaExtUniqueEntry.ID]
					}
					if snID > 0 {
						sa.SubNodes[snID] = struct{}{}
					}
				}
				continue
			}

			// 仅当落地入站为每用户独占端口（user_ports）且唯一确定中转链时，
			// 从「第一跳」反查真实访客 IP（优先第一跳实时连接 kind=live，其次第一跳日志 kind=recent）；
			// 绝不查最后一跳日志（多跳时其 source 为上一跳服务器 IP），共用端口一律 unknown_relay。
			if uniqueCand != nil && isPortRangeInb {
				uck := userCandKey{
					UserID:         c.UserID,
					FirstForwardID: uniqueCand.FirstForwardID,
					SubNodeID:      uniqueCand.SubNodeID,
				}
				if !resolvedUserCand[uck] {
					resolvedUserCand[uck] = true
					explained := false

					// 优先：第一跳服务器 conn.list 中 fwd-<FirstForwardID>-<offset> 的实时连接
					hasFirstHopLive := false
					if !snap.PartialSet[uniqueCand.FirstServerID] {
						var (
							liveVisitorCnt   int
							liveExtCnt       int
							liveOwnServerCnt int
						)
						for _, fc := range g.LiveForwardConnsByNodeFwd[uniqueCand.FirstServerID][uniqueCand.FirstForwardID] {
							_, off, hasOff, ok := parseForwardConnTag(fc.Conn.InboundTag)
							if !ok || !hasOff {
								continue
							}
							if resolveUserIDByForwardOffset(rangeStart, portToUser, off) != c.UserID {
								continue
							}
							hasFirstHopLive = true
							fcAddr, fcIP, hasIP := parseIPFromAddr(fc.Conn.Source)
							// 外部入口 IP（且非自有中转服务器）→ 始终记为 hidden_ext，绝不按访客 IP 输出；
							// 仅当存在唯一可归属给当前用户的入口时才关联对应订阅节点。
							if hasIP && len(g.RelayIPsToServer[uniqueCand.FirstServerID][fcAddr]) == 0 {
								if rawExts := g.ExtEntriesByForwardIP[uniqueCand.FirstForwardID][fcAddr]; len(rawExts) > 0 {
									exts := preferEnabledExtEntries(filterExtEntriesForUser(rawExts, c.UserID))
									liveExtCnt++
									ua.HasExtEntry = true
									sk := sourceKey{Kind: "hidden_ext", IP: ""}
									sa := ua.Sources[sk]
									if sa == nil {
										sa = &sourceAcc{Kind: "hidden_ext", SubNodes: make(map[int64]struct{})}
										ua.Sources[sk] = sa
									}
									sa.Conns++
									if fc.Rate != nil {
										sa.Bps += fc.Rate.UpBps + fc.Rate.DownBps
										sa.HasRate = true
									}
									if fc.Conn.Start > 0 && (sa.FirstStart == 0 || fc.Conn.Start < sa.FirstStart) {
										sa.FirstStart = fc.Conn.Start
									}
									if len(exts) == 1 {
										snID := exts[0].SubNodeID
										if snID <= 0 {
											snID = g.ExtSubNodeByExtID[exts[0].ID]
										}
										if snID > 0 {
											sa.SubNodes[snID] = struct{}{}
										}
									}
									continue
								}
							}
							if !hasIP || fcIP == "" || g.isOwnServerOrExtEntryIP(uniqueCand.FirstServerID, fcAddr) {
								liveOwnServerCnt++
								sk := sourceKey{Kind: "unknown_relay", IP: ""}
								sa := ua.Sources[sk]
								if sa == nil {
									sa = &sourceAcc{Kind: "unknown_relay", SubNodes: make(map[int64]struct{})}
									ua.Sources[sk] = sa
								}
								sa.Conns++
								if fc.Rate != nil {
									sa.Bps += fc.Rate.UpBps + fc.Rate.DownBps
									sa.HasRate = true
								}
								if fc.Conn.Start > 0 && (sa.FirstStart == 0 || fc.Conn.Start < sa.FirstStart) {
									sa.FirstStart = fc.Conn.Start
								}
								if uniqueCand.SubNodeID > 0 {
									sa.SubNodes[uniqueCand.SubNodeID] = struct{}{}
								}
								continue
							}
							liveVisitorCnt++
							sk := sourceKey{Kind: "live", IP: fcIP}
							sa := ua.Sources[sk]
							if sa == nil {
								sa = &sourceAcc{Kind: "live", IP: fcIP, SubNodes: make(map[int64]struct{})}
								ua.Sources[sk] = sa
							}
							sa.Conns++
							if fc.Rate != nil {
								sa.Bps += fc.Rate.UpBps + fc.Rate.DownBps
								sa.HasRate = true
							}
							if fc.Conn.Start > 0 && (sa.FirstStart == 0 || fc.Conn.Start < sa.FirstStart) {
								sa.FirstStart = fc.Conn.Start
							}
							if uniqueCand.SubNodeID > 0 {
								sa.SubNodes[uniqueCand.SubNodeID] = struct{}{}
							}
						}
						if liveVisitorCnt > 0 || liveExtCnt > 0 || liveOwnServerCnt > 0 {
							explained = true
						}
					}

					// 其次（第一跳没有返回实时数据或无匹配 live 连接）：查第一跳 forward_conn_logs
					// 日志 target 端口是下一跳起始端口 + offset，先换算 offset 再对应用户端口；列出该用户近期多个 IP。
					if !explained && !hasFirstHopLive {
						if firstFwd, fok := g.ForwardByID[uniqueCand.FirstForwardID]; fok {
							nextStartPort := resolveForwardTargetBasePort(firstFwd, g)
							userOffset := userPort - rangeStart
							if nextStartPort > 0 && userOffset >= 0 && (firstFwd.PortSpan <= 1 || userOffset < firstFwd.PortSpan) {
								expectedDstPort := nextStartPort + userOffset
								if resolveUserIDByForwardOffset(rangeStart, portToUser, expectedDstPort-nextStartPort) == c.UserID {
									var recentVisitorCnt, recentExtCnt int
									for _, ev := range g.RecentLogsByFwdDstPort[uniqueCand.FirstForwardID][expectedDstPort] {
										lgAddr, realIP, ok := parseIPFromAddr(ev.Source)
										if !ok || realIP == "" {
											continue
										}
										// 命中指向第一跳的外部入口 IP（且非自有中转服务器）→ hidden_ext，不把外部服务器 IP 当访客 IP，
										// 且仅在唯一可归属给当前用户时才关联订阅节点。
										if len(g.RelayIPsToServer[uniqueCand.FirstServerID][lgAddr]) == 0 {
											if rawExts := g.ExtEntriesByForwardIP[uniqueCand.FirstForwardID][lgAddr]; len(rawExts) > 0 {
												recentExtCnt++
												ua.HasExtEntry = true
												exts := preferEnabledExtEntries(filterExtEntriesForUser(rawExts, c.UserID))
												sk := sourceKey{Kind: "hidden_ext", IP: ""}
												sa := ua.Sources[sk]
												if sa == nil {
													sa = &sourceAcc{Kind: "hidden_ext", SubNodes: make(map[int64]struct{})}
													ua.Sources[sk] = sa
												}
												if len(exts) == 1 {
													snID := exts[0].SubNodeID
													if snID <= 0 {
														snID = g.ExtSubNodeByExtID[exts[0].ID]
													}
													if snID > 0 {
														sa.SubNodes[snID] = struct{}{}
													}
												}
												continue
											}
										}
										if g.isOwnServerOrExtEntryIP(uniqueCand.FirstServerID, lgAddr) {
											continue
										}
										recentVisitorCnt++
										sk := sourceKey{Kind: "recent", IP: realIP}
										sa := ua.Sources[sk]
										if sa == nil {
											sa = &sourceAcc{Kind: "recent", IP: realIP, LastSeenAt: ev.Ts, SubNodes: make(map[int64]struct{})}
											ua.Sources[sk] = sa
										} else if ev.Ts > sa.LastSeenAt {
											sa.LastSeenAt = ev.Ts
										}
										if uniqueCand.SubNodeID > 0 {
											sa.SubNodes[uniqueCand.SubNodeID] = struct{}{}
										}
									}
									if recentVisitorCnt > 0 || recentExtCnt > 0 {
										explained = true
										if recentExtCnt > 0 && recentVisitorCnt == 0 {
											recentExtOnlyUserCand[uck] = true
										}
									}
								}
							}
						}
					}
					explainedUserCand[uck] = explained
				}
				if explainedUserCand[uck] {
					if recentExtOnlyUserCand[uck] {
						if sa := ua.Sources[sourceKey{Kind: "hidden_ext", IP: ""}]; sa != nil {
							sa.Conns++
							if connHasRate {
								sa.Bps += connBps
								sa.HasRate = true
							}
							if c.Start > 0 && (sa.FirstStart == 0 || c.Start < sa.FirstStart) {
								sa.FirstStart = c.Start
							}
						}
					}
					continue
				}
			}

			sk := sourceKey{Kind: "unknown_relay", IP: ""}
			sa := ua.Sources[sk]
			if sa == nil {
				sa = &sourceAcc{Kind: "unknown_relay", SubNodes: make(map[int64]struct{})}
				ua.Sources[sk] = sa
			}
			sa.Conns++
			if connHasRate {
				sa.Bps += connBps
				sa.HasRate = true
			}
			if c.Start > 0 && (sa.FirstStart == 0 || c.Start < sa.FirstStart) {
				sa.FirstStart = c.Start
			}
			if uniqueCand != nil && uniqueCand.SubNodeID > 0 {
				sa.SubNodes[uniqueCand.SubNodeID] = struct{}{}
			}
		}
	}

	// Geo 缓存，避免对同一来源 IP 重复查询
	type geoInfo struct {
		cc, region, isp string
	}
	geoCache := make(map[string]geoInfo)
	lookupGeo := func(ip string) geoInfo {
		if ip == "" || in.GeoLookup == nil {
			return geoInfo{}
		}
		if v, ok := geoCache[ip]; ok {
			return v
		}
		cc, region, isp := in.GeoLookup(ip)
		v := geoInfo{cc: cc, region: region, isp: isp}
		geoCache[ip] = v
		return v
	}

	users := make([]topologyUserSourcesDTO, 0, len(usersMap))
	for _, ua := range usersMap {
		viaModes := 0
		if ua.HasDirect {
			viaModes++
		}
		if ua.HasRelay {
			viaModes++
		}
		if ua.HasExtEntry {
			viaModes++
		}
		via := "direct"
		switch {
		case viaModes > 1:
			via = "mixed"
		case ua.HasExtEntry:
			via = "ext_entry"
		case ua.HasRelay:
			via = "relay"
		}

		sources := make([]topologyUserSourceDTO, 0, len(ua.Sources))
		for _, sa := range ua.Sources {
			snIDs := make([]int64, 0, len(sa.SubNodes))
			for id := range sa.SubNodes {
				snIDs = append(snIDs, id)
			}
			sort.Slice(snIDs, func(i, j int) bool { return snIDs[i] < snIDs[j] })

			dto := topologyUserSourceDTO{
				Kind:       sa.Kind,
				SubNodeIDs: snIDs,
			}
			if sa.IP != "" {
				ipCopy := sa.IP
				dto.IP = &ipCopy
				gi := lookupGeo(sa.IP)
				dto.CountryCode = gi.cc
				dto.Region = gi.region
				dto.ISP = gi.isp
			}
			if sa.Kind == "recent" {
				// recent 来自中转 ConnEvent 历史反查，不编造实时连接数与速率
				if sa.LastSeenAt > 0 {
					dto.LastSeenAt = int64Ptr(sa.LastSeenAt)
				}
			} else if sa.Kind != "hidden_ext" || sa.Conns > 0 {
				dto.Connections = intPtr(sa.Conns)
				if sa.HasRate {
					dto.Bps = int64Ptr(sa.Bps)
				}
				if sa.FirstStart > 0 {
					dto.FirstStart = int64Ptr(sa.FirstStart)
				}
			}
			sources = append(sources, dto)
		}
		sort.Slice(sources, func(i, j int) bool {
			ci, cj := 0, 0
			if sources[i].Connections != nil {
				ci = *sources[i].Connections
			}
			if sources[j].Connections != nil {
				cj = *sources[j].Connections
			}
			if ci != cj {
				return ci > cj
			}
			return sources[i].Kind < sources[j].Kind
		})

		routes := make([]topologyUserRouteDTO, 0, len(ua.Routes))
		for _, ra := range ua.Routes {
			var bps *int64
			if ra.HasRate {
				bps = int64Ptr(ra.Bps)
			}
			routes = append(routes, topologyUserRouteDTO{
				FirstServerID:   ra.FirstServerID,
				LandingServerID: ra.LandingServerID,
				LinkIDs:         ra.LinkIDs,
				Ambiguous:       ra.Ambiguous,
				Connections:     ra.Conns,
				Bps:             bps,
			})
		}
		sort.Slice(routes, func(i, j int) bool {
			if routes[i].Connections != routes[j].Connections {
				return routes[i].Connections > routes[j].Connections
			}
			return routes[i].LandingServerID < routes[j].LandingServerID
		})

		var uBps *int64
		if ua.HasRate {
			uBps = int64Ptr(ua.Bps)
		}
		users = append(users, topologyUserSourcesDTO{
			UserID:      ua.UserID,
			Username:    ua.Username,
			Connections: ua.Conns,
			Bps:         uBps,
			Via:         via,
			Sources:     sources,
			Routes:      routes,
		})
	}
	sort.Slice(users, func(i, j int) bool {
		if users[i].Connections != users[j].Connections {
			return users[i].Connections > users[j].Connections
		}
		return users[i].UserID < users[j].UserID
	})

	var totalBpsPtr *int64
	if hasAnyRate {
		totalBpsPtr = int64Ptr(totalBps)
	} else if totalConns == 0 && snap.HasPrevDelta && len(snap.PartialNodes) == 0 {
		totalBpsPtr = int64Ptr(0)
	}
	partials := snap.PartialNodes
	if partials == nil {
		partials = []topologyPartialNodeDTO{}
	}

	return topologySourcesResponseDTO{
		CollectedAt:      snap.CollectedAt.Unix(),
		PartialNodes:     partials,
		TotalConnections: totalConns,
		TotalBps:         totalBpsPtr,
		Users:            users,
	}
}

// buildTopologyDestinations 基于落地连接聚合目的服务 Top 50 + other（绝不重复计数，排除链式出站服务器间转接连接）。
func buildTopologyDestinations(in topologyBuildInput, g *topologyBuiltGraph) topologyDestinationsResponseDTO {
	snap := in.ConnSnap
	if snap == nil {
		snap = emptyConnSnapshot(time.Now())
	}

	type destAcc struct {
		Host       string
		Conns      int
		Bps        int64
		HasRate    bool
		LandingSet map[int64]struct{}
	}
	byHost := make(map[string]*destAcc)
	var (
		otherConns   int
		otherBps     int64
		otherHasRate bool
	)

	for landingNodeID, samples := range snap.ConnsByNode {
		for _, sample := range samples {
			c := sample.Conn
			if c.UserID <= 0 {
				continue
			}
			if _, _, _, isFwd := parseForwardConnTag(c.InboundTag); isFwd {
				continue
			}
			if g != nil && g.isChainOutboundInterServerConn(landingNodeID, c) {
				continue
			}

			host, _ := splitHostPortSafe(c.Destination)
			host = strings.ToLower(strings.TrimSpace(host))
			if host == "" {
				otherConns++
				if sample.Rate != nil {
					otherBps += sample.Rate.UpBps + sample.Rate.DownBps
					otherHasRate = true
				}
				continue
			}

			acc := byHost[host]
			if acc == nil {
				acc = &destAcc{
					Host:       host,
					LandingSet: make(map[int64]struct{}),
				}
				byHost[host] = acc
			}
			acc.Conns++
			acc.LandingSet[landingNodeID] = struct{}{}
			if sample.Rate != nil {
				acc.Bps += sample.Rate.UpBps + sample.Rate.DownBps
				acc.HasRate = true
			}
		}
	}

	all := make([]*destAcc, 0, len(byHost))
	for _, acc := range byHost {
		all = append(all, acc)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Conns != all[j].Conns {
			return all[i].Conns > all[j].Conns
		}
		if all[i].Bps != all[j].Bps {
			return all[i].Bps > all[j].Bps
		}
		return all[i].Host < all[j].Host
	})

	limit := len(all)
	if limit > topologyMaxDestinations {
		limit = topologyMaxDestinations
	}
	items := make([]topologyDestinationItemDTO, 0, limit)
	for i := 0; i < limit; i++ {
		acc := all[i]
		srvIDs := make([]int64, 0, len(acc.LandingSet))
		for sid := range acc.LandingSet {
			srvIDs = append(srvIDs, sid)
		}
		sort.Slice(srvIDs, func(a, b int) bool { return srvIDs[a] < srvIDs[b] })
		var bps *int64
		if acc.HasRate {
			bps = int64Ptr(acc.Bps)
		}
		items = append(items, topologyDestinationItemDTO{
			Host:             acc.Host,
			Connections:      acc.Conns,
			Bps:              bps,
			LandingServerIDs: srvIDs,
		})
	}
	for i := limit; i < len(all); i++ {
		acc := all[i]
		otherConns += acc.Conns
		if acc.HasRate {
			otherBps += acc.Bps
			otherHasRate = true
		}
	}

	var otherBpsPtr *int64
	if otherHasRate {
		otherBpsPtr = int64Ptr(otherBps)
	} else if otherConns == 0 && snap.HasPrevDelta && len(snap.PartialNodes) == 0 {
		otherBpsPtr = int64Ptr(0)
	}
	partials := snap.PartialNodes
	if partials == nil {
		partials = []topologyPartialNodeDTO{}
	}

	return topologyDestinationsResponseDTO{
		CollectedAt:  snap.CollectedAt.Unix(),
		PartialNodes: partials,
		Items:        items,
		Other: topologyDestinationOtherDTO{
			Connections: otherConns,
			Bps:         otherBpsPtr,
		},
	}
}
