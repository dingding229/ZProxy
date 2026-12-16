package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	relayDetectTotalTimeout    = 25 * time.Second
	relayDetectListenTimeout   = 5 * time.Second
	relayDetectListenTTLSec    = 22
	relayDetectDialTimeout     = 16 * time.Second
	relayDetectSingleTimeoutMs = 3000
	relayDetectMaxCandidates   = 16
	relayDetectMaxSources      = 16
	relayDetectMaxExtraAddrs   = 3
	relayDetectMaxFallbacks    = 2
)

var relayDetectCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

type relayAddressDetectReq struct {
	FromNodeIDs    []int64  `json:"from_node_ids,omitempty"`
	ExtraAddresses []string `json:"extra_addresses,omitempty"`
}

type relayDetectSourceInfo struct {
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
	Status   string `json:"status"` // ok | offline | unsupported | timeout | error
	Error    string `json:"error,omitempty"`
}

type relayDetectSourceResult struct {
	NodeID    int64  `json:"node_id"`
	NodeName  string `json:"node_name"`
	Status    string `json:"status"` // verified | reachable | unreachable | mismatch | offline | unsupported
	LatencyMs int    `json:"latency_ms,omitempty"`
	Error     string `json:"error,omitempty"`
}

type relayDetectCandidateResp struct {
	Address                 string                    `json:"address"`
	Label                   string                    `json:"label"`
	SourceKind              string                    `json:"source_kind"` // address | relay_address | reported_ipv4 | reported_ipv6 | local_addr | extra
	Scope                   string                    `json:"scope"`       // public | private
	IsPublicDefault         bool                      `json:"is_public_default,omitempty"`
	Status                  string                    `json:"status"` // verified | partial | reachable | mismatch | unreachable
	VerifiedViaBusinessPort bool                      `json:"verified_via_business_port,omitempty"`
	MinLatencyMs            int                       `json:"min_latency_ms,omitempty"`
	MaxLatencyMs            int                       `json:"max_latency_ms,omitempty"`
	VerifiedCount           int                       `json:"verified_count"`
	TotalSources            int                       `json:"total_sources"`
	UnreachableNodes        []string                  `json:"unreachable_nodes,omitempty"`
	Recommended             bool                      `json:"recommended,omitempty"`
	Results                 []relayDetectSourceResult `json:"results"`
}

type relayDetectRecommendation struct {
	Address    string `json:"address"`
	LeaveEmpty bool   `json:"leave_empty"`
	Reason     string `json:"reason"`
}

type relayAddressDetectResp struct {
	NodeID            int64                      `json:"node_id"`
	NodeName          string                     `json:"node_name"`
	DefaultPublicAddr string                     `json:"default_public_addr,omitempty"`
	SourceMode        string                     `json:"source_mode"` // relays | online_nodes | custom
	Sources           []relayDetectSourceInfo    `json:"sources"`
	Candidates        []relayDetectCandidateResp `json:"candidates"`
	Recommended       *relayDetectRecommendation `json:"recommended"`
}

func (s *Server) tryAcquireRelayDetect(nodeID int64) bool {
	s.relayDetectMu.Lock()
	defer s.relayDetectMu.Unlock()
	if s.relayDetectInFlight == nil {
		s.relayDetectInFlight = make(map[int64]bool)
	}
	if s.relayDetectInFlight[nodeID] {
		return false
	}
	s.relayDetectInFlight[nodeID] = true
	return true
}

func (s *Server) releaseRelayDetect(nodeID int64) {
	s.relayDetectMu.Lock()
	delete(s.relayDetectInFlight, nodeID)
	s.relayDetectMu.Unlock()
}

func isExcludedRelayCandidateIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsUnspecified() || a.IsMulticast()
}

func isPrivateRelayCandidateIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || relayDetectCGNATPrefix.Contains(a)
}

// isContainerBridgeIface 判断网卡名是否属于本机容器网桥/虚拟桥（其他机器无法借此连通，默认跳过）。
func isContainerBridgeIface(iface string) bool {
	s := strings.ToLower(strings.TrimSpace(iface))
	if s == "" {
		return false
	}
	for _, pfx := range []string{"docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "kube-ipvs", "podman"} {
		if strings.HasPrefix(s, pfx) {
			return true
		}
	}
	return false
}

// isOverlayVPNIface 判断是否为跨机可互通的隧道/组网网卡（Tailscale / WireGuard / ZeroTier），应保留。
func isOverlayVPNIface(iface string) bool {
	s := strings.ToLower(strings.TrimSpace(iface))
	for _, pfx := range []string{"tailscale", "wg", "wireguard", "zt"} {
		if strings.HasPrefix(s, pfx) {
			return true
		}
	}
	return false
}

// isLowPriorityVirtualIface 判断是否为低优先级虚拟网卡（如 tun/tap/dummy，排在物理私网网卡之后）。
func isLowPriorityVirtualIface(iface string) bool {
	s := strings.ToLower(strings.TrimSpace(iface))
	if s == "" || isOverlayVPNIface(s) {
		return false
	}
	for _, pfx := range []string{"tun", "tap", "utun", "dummy"} {
		if strings.HasPrefix(s, pfx) {
			return true
		}
	}
	return false
}

type relayCandidateSpec struct {
	Address            string
	Label              string
	SourceKind         string
	Scope              string
	IsPublicDefault    bool
	SelfReportedPublic bool // 公网地址且由本节点自己上报（reported 公网 IP 或公网网卡地址）
	priority           int  // 0=手填, 1=公网/当前中转, 2=私网物理/VPN网卡, 3=私网虚拟网卡
}

func collectRelayDetectCandidates(node store.Node, extraAddrs []string) ([]relayCandidateSpec, string) {
	defaultPublic := strings.TrimSpace(node.Address)
	if defaultPublic == "" {
		defaultPublic = strings.TrimSpace(node.ReportedIPv4)
	}
	if defaultPublic == "" {
		defaultPublic = strings.TrimSpace(node.ReportedIPv6)
	}
	if a, err := netip.ParseAddr(strings.Trim(defaultPublic, "[]")); err == nil && a.Zone() == "" {
		defaultPublic = a.Unmap().String()
	}

	out := make([]relayCandidateSpec, 0, 16)
	idxByAddr := make(map[string]int)

	add := func(raw, label, kind string, isPubDefault, selfReported bool, prio int) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		scope := "public"
		if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
			if a.Zone() != "" {
				return
			}
			a = a.Unmap()
			if isExcludedRelayCandidateIP(a) {
				return
			}
			s = a.String()
			if isPrivateRelayCandidateIP(a) {
				scope = "private"
			}
		} else if !isValidNodeAddress(s) {
			return
		}
		selfPub := selfReported && scope == "public"
		key := strings.ToLower(s)
		if idx, exists := idxByAddr[key]; exists {
			if isPubDefault {
				out[idx].IsPublicDefault = true
			}
			if selfPub {
				out[idx].SelfReportedPublic = true
			}
			if prio < out[idx].priority {
				out[idx].priority = prio
			}
			if kind == "local_addr" && label != "" && !strings.Contains(out[idx].Label, label) {
				out[idx].Label = out[idx].Label + " · " + label
			}
			return
		}
		idxByAddr[key] = len(out)
		out = append(out, relayCandidateSpec{
			Address:            s,
			Label:              label,
			SourceKind:         kind,
			Scope:              scope,
			IsPublicDefault:    isPubDefault || (defaultPublic != "" && strings.EqualFold(s, defaultPublic)),
			SelfReportedPublic: selfPub,
			priority:           prio,
		})
	}

	// 优先级：0=手填 > 1=公网/当前中转 > 2=私网物理/VPN网卡 > 3=私网虚拟网卡
	for _, extra := range extraAddrs {
		add(extra, "手填", "extra", false, false, 0)
	}
	add(node.Address, "公网地址", "address", strings.TrimSpace(node.Address) != "", false, 1)
	add(node.RelayAddress, "当前中转地址", "relay_address", false, false, 1)
	add(node.ReportedIPv4, "公网 IPv4", "reported_ipv4", false, true, 1)
	add(node.ReportedIPv6, "公网 IPv6", "reported_ipv6", false, true, 1)

	if node.LocalAddrsJSON != "" && node.LocalAddrsJSON != "[]" {
		var localAddrs []wire.LocalAddr
		if json.Unmarshal([]byte(node.LocalAddrsJSON), &localAddrs) == nil {
			for _, la := range localAddrs {
				iface := strings.TrimSpace(la.Iface)
				if isContainerBridgeIface(iface) {
					continue
				}
				lbl := iface
				if lbl == "" {
					lbl = "本机网卡"
				}
				prio := 2
				if a, err := netip.ParseAddr(strings.Trim(la.IP, "[]")); err == nil && !isPrivateRelayCandidateIP(a.Unmap()) {
					prio = 1
				} else if isLowPriorityVirtualIface(iface) {
					prio = 3
				}
				add(la.IP, lbl, "local_addr", false, true, prio)
			}
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		return out[i].priority < out[j].priority
	})
	if len(out) > relayDetectMaxCandidates {
		out = out[:relayDetectMaxCandidates]
	}
	return out, defaultPublic
}

// findDirectPrevHopRelayNodeIDs 返回「下一跳节点是 targetNodeID」的全部启用转发所在节点 ID 集合。
// 支持多跳链路（A -> B -> 落地）：识别 B 时只返回 A，识别落地时只返回 B（不把隔了一跳的 A 算进来）。
func findDirectPrevHopRelayNodeIDs(targetNodeID int64, forwards []store.Forward) map[int64]bool {
	fwdByID := make(map[int64]store.Forward, len(forwards))
	for _, f := range forwards {
		fwdByID[f.ID] = f
	}
	out := make(map[int64]bool)
	for _, f := range forwards {
		if !f.Enabled || f.NodeID <= 0 || f.NodeID == targetNodeID {
			continue
		}
		if f.RelayForwardID != nil && *f.RelayForwardID > 0 {
			if nextFwd, ok := fwdByID[*f.RelayForwardID]; ok && nextFwd.Enabled && nextFwd.NodeID == targetNodeID {
				out[f.NodeID] = true
			}
			continue
		}
		if f.RelayInboundID != nil && *f.RelayInboundID > 0 && f.RelayLandingNodeID == targetNodeID {
			out[f.NodeID] = true
		}
	}
	return out
}

// collectRelayFallbackPorts 收集落地节点上最多 2 个可用业务 TCP 端口作为回退端口（优先不同来源）：
// 1) 普通已启用 TCP 入站端口；2) Snell / SS2022 端口范围入站的已分配用户端口；3) 本节点上已启用的 TCP 转发端口。
func collectRelayFallbackPorts(ctx context.Context, st *store.Store, nodeID int64, allForwards []store.Forward) []int {
	var regularInbPorts []int
	var rangeUserPorts []int
	var forwardPorts []int

	if inbs, err := st.ListInboundsByNode(ctx, nodeID); err == nil {
		var rangeInbIDs []int64
		for _, inb := range inbs {
			if !inb.Enabled {
				continue
			}
			if inb.Port >= 1 && inb.Port <= 65535 && inb.Protocol != wire.ProtoHysteria2 && inb.Protocol != wire.ProtoSnell {
				regularInbPorts = append(regularInbPorts, inb.Port)
			} else if inb.Port == 0 && (inb.Protocol == wire.ProtoSnell || inb.Protocol == wire.ProtoSS2022) {
				rangeInbIDs = append(rangeInbIDs, inb.ID)
			}
		}
		if len(rangeInbIDs) > 0 {
			if upByInb, err := st.ListUserPortsByNode(ctx, nodeID); err == nil {
				for _, inbID := range rangeInbIDs {
					var ports []int
					for _, p := range upByInb[inbID] {
						if p >= 1 && p <= 65535 {
							ports = append(ports, p)
						}
					}
					sort.Ints(ports)
					rangeUserPorts = append(rangeUserPorts, ports...)
				}
			}
		}
	}

	for _, f := range allForwards {
		if f.NodeID == nodeID && f.Enabled && f.Port >= 1 && f.Port <= 65535 && strings.ToLower(strings.TrimSpace(f.Network)) != "udp" {
			forwardPorts = append(forwardPorts, f.Port)
		}
	}

	seen := make(map[int]bool)
	result := make([]int, 0, relayDetectMaxFallbacks)
	addFirst := func(list []int) {
		for _, p := range list {
			if len(result) >= relayDetectMaxFallbacks {
				return
			}
			if !seen[p] {
				seen[p] = true
				result = append(result, p)
				return
			}
		}
	}
	// 第一轮：优先从不同来源各取 1 个
	addFirst(regularInbPorts)
	addFirst(rangeUserPorts)
	addFirst(forwardPorts)
	// 第二轮：不足 2 个时从各来源补齐
	for _, list := range [][]int{regularInbPorts, rangeUserPorts, forwardPorts} {
		for _, p := range list {
			if len(result) >= relayDetectMaxFallbacks {
				return result
			}
			if !seen[p] {
				seen[p] = true
				result = append(result, p)
			}
		}
	}
	return result
}

func (s *Server) handleDetectRelayAddress(w http.ResponseWriter, r *http.Request) {
	admin, _, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "未登录")
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "无效的服务器 ID")
		return
	}

	var req relayAddressDetectReq
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "bad_request", "请求参数格式错误")
			return
		}
	}

	extraAddrs := make([]string, 0, len(req.ExtraAddresses))
	for _, raw := range req.ExtraAddresses {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		if len(extraAddrs) >= relayDetectMaxExtraAddrs {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("手填候选地址最多 %d 个", relayDetectMaxExtraAddrs))
			return
		}
		if !isValidNodeAddress(addr) {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("手填地址格式无效：%s", addr))
			return
		}
		if a, err := netip.ParseAddr(strings.Trim(addr, "[]")); err == nil && isExcludedRelayCandidateIP(a) {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("不允许使用回环、链路本地、未指定或组播地址：%s", addr))
			return
		}
		extraAddrs = append(extraAddrs, addr)
	}

	node, err := s.store.GetNode(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "服务器不存在")
		return
	}
	if err != nil {
		s.serverError(w, r, "handleDetectRelayAddress:getNode", err, "node_id", id)
		return
	}

	if !s.hub.Online(id) {
		writeError(w, http.StatusConflict, "node_offline", "落地服务器当前离线，无法执行中转地址自动识别")
		return
	}
	if !store.NodeHasCapability(node.CapabilitiesJSON, wire.CapRelayPathProbe) {
		writeError(w, http.StatusConflict, "agent_upgrade_required", "落地服务器需升级到 Agent 1.0.4 后才能使用中转地址自动识别")
		return
	}

	allNodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		s.serverError(w, r, "handleDetectRelayAddress:listNodes", err, "node_id", id)
		return
	}
	nodeByID := make(map[int64]store.Node, len(allNodes))
	for _, n := range allNodes {
		nodeByID[n.ID] = n
	}

	allForwards, err := s.store.ListForwardsByFilter(r.Context(), 0)
	if err != nil {
		s.serverError(w, r, "handleDetectRelayAddress:listForwards", err, "node_id", id)
		return
	}
	relayNodeSet := findDirectPrevHopRelayNodeIDs(id, allForwards)

	var selectedNodes []store.Node
	sourceMode := "online_nodes"
	hasExistingRelays := false

	if len(req.FromNodeIDs) > 0 {
		sourceMode = "custom"
		seen := make(map[int64]bool)
		for _, sid := range req.FromNodeIDs {
			if sid <= 0 || sid == id || seen[sid] {
				continue
			}
			seen[sid] = true
			if n, ok := nodeByID[sid]; ok {
				selectedNodes = append(selectedNodes, n)
				if len(selectedNodes) >= relayDetectMaxSources {
					break
				}
			}
		}
	} else if len(relayNodeSet) > 0 {
		sourceMode = "relays"
		hasExistingRelays = true
		for _, n := range allNodes {
			if relayNodeSet[n.ID] {
				selectedNodes = append(selectedNodes, n)
				if len(selectedNodes) >= relayDetectMaxSources {
					break
				}
			}
		}
	} else {
		for _, n := range allNodes {
			if n.ID == id || !s.hub.Online(n.ID) {
				continue
			}
			selectedNodes = append(selectedNodes, n)
			if len(selectedNodes) >= relayDetectMaxSources {
				break
			}
		}
	}

	if len(selectedNodes) == 0 {
		writeError(w, http.StatusConflict, "no_available_sources", "没有可用的其他在线服务器发起连通性测试")
		return
	}

	var capableSources []store.Node
	sourceInfos := make([]relayDetectSourceInfo, 0, len(selectedNodes))
	sourceIdx := make(map[int64]int, len(selectedNodes))
	hasUnsupported := false

	for _, sn := range selectedNodes {
		info := relayDetectSourceInfo{NodeID: sn.ID, NodeName: sn.Name}
		switch {
		case !s.hub.Online(sn.ID):
			info.Status = "offline"
			info.Error = "服务器离线"
		case !store.NodeHasCapability(sn.CapabilitiesJSON, wire.CapRelayPathProbe):
			info.Status = "unsupported"
			info.Error = "需升级到 Agent 1.0.4"
			hasUnsupported = true
		default:
			info.Status = "ok"
			capableSources = append(capableSources, sn)
		}
		sourceIdx[sn.ID] = len(sourceInfos)
		sourceInfos = append(sourceInfos, info)
	}

	if len(capableSources) == 0 {
		if hasUnsupported {
			writeError(w, http.StatusConflict, "no_capable_sources", "来源服务器均需升级到 Agent 1.0.4 后才能执行中转地址自动识别")
			return
		}
		writeError(w, http.StatusConflict, "no_available_sources", "没有在线的来源服务器可用于测试，请检查转发服务器在线状态")
		return
	}

	candidates, defaultPublicAddr := collectRelayDetectCandidates(node, extraAddrs)
	if len(candidates) == 0 {
		writeError(w, http.StatusConflict, "no_candidates", "当前服务器没有可测试的候选地址，请先手填地址再试")
		return
	}

	if !s.tryAcquireRelayDetect(id) {
		writeError(w, http.StatusConflict, "detect_in_progress", "该服务器正在执行中转地址检测，请稍后再试")
		return
	}
	defer s.releaseRelayDetect(id)

	fallbackPorts := collectRelayFallbackPorts(r.Context(), s.store, id, allForwards)

	// 生成一次性随机 nonce（严禁写入日志或审计）
	var nonceRaw [32]byte
	if _, err := rand.Read(nonceRaw[:]); err != nil {
		s.serverError(w, r, "handleDetectRelayAddress:rand", err, "node_id", id)
		return
	}
	nonceHex := hex.EncodeToString(nonceRaw[:])

	totalCtx, totalCancel := context.WithTimeout(r.Context(), relayDetectTotalTimeout)
	defer totalCancel()

	// 1. 通知落地节点启动临时监听，先拿到监听端口再由主控发起转发节点探测
	listenCtx, listenCancel := context.WithTimeout(totalCtx, relayDetectListenTimeout)
	listenEnv, err := s.hub.Request(listenCtx, id, wire.TypeProbeRun, wire.ProbeRun{
		Kind: wire.ProbeKindRelayListen,
		RelayListen: &wire.RelayListenReq{
			Nonce:  nonceHex,
			TTLSec: relayDetectListenTTLSec,
		},
	})
	listenCancel()
	if err != nil {
		if errors.Is(err, hub.ErrNodeOffline) {
			writeError(w, http.StatusConflict, "node_offline", "落地服务器已离线，无法完成检测")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusGatewayTimeout, "timeout", "等待落地服务器启动临时探测监听超时")
			return
		}
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "listen_failed", "落地服务器启动临时探测监听失败", "handleDetectRelayAddress:listen", err, "node_id", id)
		return
	}
	if listenEnv.Type == wire.TypeError {
		e, _ := wire.DecodeData[wire.Error](listenEnv)
		msg := e.Message
		if msg == "" {
			msg = "落地服务器拒绝启动探测监听"
		}
		writeError(w, http.StatusBadGateway, "agent_error", msg)
		return
	}
	listenResp, err := wire.DecodeData[wire.ProbeRunResp](listenEnv)
	if err != nil || listenResp.RelayListen == nil {
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "bad_agent_response", "落地服务器返回了无效的监听响应", "handleDetectRelayAddress:decodeListen", err, "node_id", id)
		return
	}
	if listenResp.RelayListen.Error == "busy" {
		writeError(w, http.StatusConflict, "detect_in_progress", "落地服务器正在执行另一项路径探测，请稍后再试")
		return
	}
	if listenResp.RelayListen.Error != "" || listenResp.RelayListen.Port <= 0 {
		writeError(w, http.StatusBadGateway, "listen_failed", "落地服务器未能打开临时探测端口")
		return
	}
	listenPort := listenResp.RelayListen.Port

	// 2. 并发向所有具备能力的来源节点下发 relay_dial；单个来源超时只影响自己
	candAddrs := make([]string, len(candidates))
	for i, c := range candidates {
		candAddrs[i] = c.Address
	}

	outcomes := make([]relayDialOutcome, len(capableSources))
	var wg sync.WaitGroup
	for i, sn := range capableSources {
		wg.Add(1)
		go func(idx int, src store.Node) {
			defer wg.Done()
			dctx, dcancel := context.WithTimeout(totalCtx, relayDetectDialTimeout)
			defer dcancel()

			env, reqErr := s.hub.Request(dctx, src.ID, wire.TypeProbeRun, wire.ProbeRun{
				Kind: wire.ProbeKindRelayDial,
				RelayDial: &wire.RelayDialReq{
					Candidates:    candAddrs,
					Port:          listenPort,
					Nonce:         nonceHex,
					FallbackPorts: fallbackPorts,
					TimeoutMs:     relayDetectSingleTimeoutMs,
				},
			})
			if reqErr != nil {
				st := "error"
				errCode := "unreachable"
				if errors.Is(reqErr, hub.ErrNodeOffline) {
					st = "offline"
					errCode = "服务器离线"
				} else if errors.Is(reqErr, context.DeadlineExceeded) {
					st = "timeout"
					errCode = "timeout"
				}
				outcomes[idx] = relayDialOutcome{sourceID: src.ID, status: st, errMsg: errCode}
				return
			}
			if env.Type == wire.TypeError {
				outcomes[idx] = relayDialOutcome{sourceID: src.ID, status: "error", errMsg: "unreachable"}
				return
			}
			resp, decErr := wire.DecodeData[wire.ProbeRunResp](env)
			if decErr != nil || resp.RelayDial == nil || resp.RelayDial.Error != "" {
				outcomes[idx] = relayDialOutcome{sourceID: src.ID, status: "error", errMsg: "unreachable"}
				return
			}
			m := make(map[string]wire.RelayDialResult, len(resp.RelayDial.Results))
			for _, item := range resp.RelayDial.Results {
				m[strings.ToLower(strings.TrimSpace(item.Address))] = item
			}
			outcomes[idx] = relayDialOutcome{sourceID: src.ID, status: "ok", byAddr: m}
		}(i, sn)
	}
	wg.Wait()

	outcomeByID := make(map[int64]relayDialOutcome, len(outcomes))
	respondedCount := 0
	for _, oc := range outcomes {
		outcomeByID[oc.sourceID] = oc
		if idx, ok := sourceIdx[oc.sourceID]; ok {
			sourceInfos[idx].Status = oc.status
			if oc.status != "ok" {
				sourceInfos[idx].Error = oc.errMsg
			}
		}
		if oc.status == "ok" {
			respondedCount++
		}
	}

	// 3. 汇总各候选地址结果与推荐结论
	candResps, rec := buildRelayDetectSummary(candidates, sourceInfos, outcomeByID, hasExistingRelays, respondedCount)

	recSummary := "none"
	if rec != nil {
		if rec.LeaveEmpty {
			recSummary = "leave_empty"
		} else {
			recSummary = rec.Address
		}
	}
	s.audit(r.Context(), admin.Username, "node.relay_address_detect", node.Name, map[string]any{
		"node_id":          id,
		"source_mode":      sourceMode,
		"sources_count":    len(selectedNodes),
		"candidates_count": len(candidates),
		"recommended":      recSummary,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, relayAddressDetectResp{
		NodeID:            id,
		NodeName:          node.Name,
		DefaultPublicAddr: defaultPublicAddr,
		SourceMode:        sourceMode,
		Sources:           sourceInfos,
		Candidates:        candResps,
		Recommended:       rec,
	})
}

type relayDialOutcome struct {
	sourceID int64
	status   string // ok | timeout | offline | error
	errMsg   string
	byAddr   map[string]wire.RelayDialResult
}

func relayStatusRank(st string) int {
	switch st {
	case "verified":
		return 0
	case "partial":
		return 1
	case "reachable":
		return 2
	case "mismatch":
		return 3
	default:
		return 4
	}
}

func buildRelayDetectSummary(
	candidates []relayCandidateSpec,
	sources []relayDetectSourceInfo,
	outcomeByID map[int64]relayDialOutcome,
	hasExistingRelays bool,
	respondedCount int,
) ([]relayDetectCandidateResp, *relayDetectRecommendation) {
	requiredCount := respondedCount
	if hasExistingRelays {
		requiredCount = len(sources)
	}

	out := make([]relayDetectCandidateResp, 0, len(candidates))
	for _, c := range candidates {
		addrKey := strings.ToLower(strings.TrimSpace(c.Address))
		results := make([]relayDetectSourceResult, 0, len(sources))
		verifiedCount := 0
		businessPortCount := 0
		reachableCount := 0
		mismatchCount := 0
		var unreachableNodes []string
		minVer, maxVer := -1, -1
		minReach, maxReach := -1, -1

		for _, src := range sources {
			var sr relayDetectSourceResult
			sr.NodeID = src.NodeID
			sr.NodeName = src.NodeName

			switch src.Status {
			case "offline":
				sr.Status = "offline"
				sr.Error = "服务器离线"
			case "unsupported":
				sr.Status = "unsupported"
				sr.Error = "需升级到 Agent 1.0.4"
			case "ok":
				oc := outcomeByID[src.NodeID]
				if dr, ok := oc.byAddr[addrKey]; ok {
					sr.Status = dr.Status
					sr.LatencyMs = dr.LatencyMs
					sr.Error = dr.Error
				} else {
					sr.Status = wire.RelayProbeStatusUnreachable
					sr.Error = "unreachable"
				}
			default:
				sr.Status = wire.RelayProbeStatusUnreachable
				sr.Error = src.Error
				if sr.Error == "" {
					sr.Error = "unreachable"
				}
			}

			switch sr.Status {
			case wire.RelayProbeStatusVerified:
				verifiedCount++
				if minVer < 0 || sr.LatencyMs < minVer {
					minVer = sr.LatencyMs
				}
				if sr.LatencyMs > maxVer {
					maxVer = sr.LatencyMs
				}
			case wire.RelayProbeStatusReachable:
				if c.SelfReportedPublic {
					// 公网地址且由本节点自己上报，业务回退端口可连通即视为已确认，可参与推荐。
					verifiedCount++
					businessPortCount++
					if minVer < 0 || sr.LatencyMs < minVer {
						minVer = sr.LatencyMs
					}
					if sr.LatencyMs > maxVer {
						maxVer = sr.LatencyMs
					}
				} else {
					reachableCount++
					unreachableNodes = append(unreachableNodes, src.NodeName)
					if minReach < 0 || sr.LatencyMs < minReach {
						minReach = sr.LatencyMs
					}
					if sr.LatencyMs > maxReach {
						maxReach = sr.LatencyMs
					}
				}
			case wire.RelayProbeStatusMismatch:
				mismatchCount++
				unreachableNodes = append(unreachableNodes, src.NodeName)
			default:
				unreachableNodes = append(unreachableNodes, src.NodeName)
			}
			results = append(results, sr)
		}

		status := "unreachable"
		minLat, maxLat := 0, 0
		verifiedViaBiz := false
		switch {
		case requiredCount > 0 && verifiedCount >= requiredCount && mismatchCount == 0:
			status = "verified"
			minLat, maxLat = minVer, maxVer
			verifiedViaBiz = businessPortCount > 0
		case verifiedCount > 0:
			status = "partial"
			minLat, maxLat = minVer, maxVer
			verifiedViaBiz = businessPortCount > 0
		case mismatchCount > 0:
			status = "mismatch"
		case reachableCount > 0:
			status = "reachable"
			minLat, maxLat = minReach, maxReach
		}

		out = append(out, relayDetectCandidateResp{
			Address:                 c.Address,
			Label:                   c.Label,
			SourceKind:              c.SourceKind,
			Scope:                   c.Scope,
			IsPublicDefault:         c.IsPublicDefault,
			Status:                  status,
			VerifiedViaBusinessPort: verifiedViaBiz,
			MinLatencyMs:            minLat,
			MaxLatencyMs:            maxLat,
			VerifiedCount:           verifiedCount,
			TotalSources:            len(sources),
			UnreachableNodes:        unreachableNodes,
			Results:                 results,
		})
	}

	// 推荐规则：
	// 1. 只推荐 status == "verified"（已通过全部必需来源校验，或公网自报地址通过业务端口确认）。
	// 2. 多个满足时取最大延迟最低者。
	// 3. 若留空所用的公网地址同样 verified，且候选延迟没有低 20% 且至少低 3ms，则推荐「留空即可」。
	pubIdx := -1
	bestOtherIdx := -1
	for i := range out {
		if out[i].IsPublicDefault && pubIdx < 0 {
			pubIdx = i
		}
		if out[i].Status != "verified" || out[i].IsPublicDefault {
			continue
		}
		if bestOtherIdx < 0 ||
			out[i].MaxLatencyMs < out[bestOtherIdx].MaxLatencyMs ||
			(out[i].MaxLatencyMs == out[bestOtherIdx].MaxLatencyMs && out[i].Scope == "private" && out[bestOtherIdx].Scope != "private") ||
			(out[i].MaxLatencyMs == out[bestOtherIdx].MaxLatencyMs && out[i].Scope == out[bestOtherIdx].Scope && out[i].MinLatencyMs < out[bestOtherIdx].MinLatencyMs) {
			bestOtherIdx = i
		}
	}

	var rec *relayDetectRecommendation
	if pubIdx >= 0 && out[pubIdx].Status == "verified" {
		pubLat := out[pubIdx].MaxLatencyMs
		if bestOtherIdx >= 0 {
			otherLat := out[bestOtherIdx].MaxLatencyMs
			if pubLat-otherLat >= 3 && otherLat*5 <= pubLat*4 {
				out[bestOtherIdx].Recommended = true
				rec = &relayDetectRecommendation{
					Address:    out[bestOtherIdx].Address,
					LeaveEmpty: false,
					Reason:     fmt.Sprintf("全部服务器验证通过，最大延迟 %d ms（比公网地址 %d ms 低 %d ms）", otherLat, pubLat, pubLat-otherLat),
				}
			}
		}
		if rec == nil {
			out[pubIdx].Recommended = true
			rec = &relayDetectRecommendation{
				Address:    "",
				LeaveEmpty: true,
				Reason:     "当前公网地址已是最佳，留空即可",
			}
		}
	} else if bestOtherIdx >= 0 {
		out[bestOtherIdx].Recommended = true
		rec = &relayDetectRecommendation{
			Address:    out[bestOtherIdx].Address,
			LeaveEmpty: false,
			Reason:     fmt.Sprintf("全部服务器验证通过，最大延迟 %d ms", out[bestOtherIdx].MaxLatencyMs),
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Recommended != out[j].Recommended {
			return out[i].Recommended
		}
		ri, rj := relayStatusRank(out[i].Status), relayStatusRank(out[j].Status)
		if ri != rj {
			return ri < rj
		}
		if out[i].MaxLatencyMs != out[j].MaxLatencyMs {
			return out[i].MaxLatencyMs < out[j].MaxLatencyMs
		}
		return false
	})

	return out, rec
}
