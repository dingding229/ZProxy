package server

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"

	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
)

const maxInboundNameRunes = 64

// validateInboundName 校验手动传入的入站显示名称（允许 emoji、空格、| 等字符，去首尾空白后不超过 64 个字符）。
func validateInboundName(raw string) (string, string) {
	name := strings.TrimSpace(raw)
	if utf8.RuneCountInString(name) > maxInboundNameRunes {
		return "", fmt.Sprintf("name must be at most %d characters", maxInboundNameRunes)
	}
	return name, ""
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	rs := []rune(s)
	return string(rs[:max])
}

// nodeFlagEmoji 查询节点公网地址对应的国旗 emoji：
// 优先节点配置的 Address（若为合法 IP），其次 ReportedIPv4，再次 ReportedIPv6；
// 若 ipgeo 不可用、为私网或无国家码则返回空字符串。
func nodeFlagEmoji(geo *ipgeo.Service, node store.Node) string {
	if geo == nil {
		return ""
	}
	candidates := []string{
		strings.TrimSpace(node.Address),
		strings.TrimSpace(node.ReportedIPv4),
		strings.TrimSpace(node.ReportedIPv6),
	}
	for _, raw := range candidates {
		if raw == "" {
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if ipgeo.IsPrivateIP(addr) {
			continue
		}
		resMap, err := geo.LookupBatch([]string{addr.String()})
		if err != nil {
			return ""
		}
		res, ok := resMap[addr.String()]
		if !ok || res.Private {
			continue
		}
		code := res.CountryCode
		if code == "" {
			code = ipgeo.ResolveCountryCode(res.Country, res.Region)
		}
		if flag := ipgeo.CountryFlagEmoji(code); flag != "" {
			return flag
		}
	}
	return ""
}

// formatAutoInboundName 按规则「<国旗> <节点名称> | <协议显示名>」拼装入站默认名称（无国旗时不留前导空格）。
func formatAutoInboundName(flag, nodeName, protoLabel string) string {
	nodeName = strings.TrimSpace(nodeName)
	protoLabel = strings.TrimSpace(protoLabel)
	base := nodeName + " | " + protoLabel
	if nodeName == "" {
		base = protoLabel
	} else if protoLabel == "" {
		base = nodeName
	}
	if flag != "" {
		base = flag + " " + base
	}
	return truncateRunes(strings.TrimSpace(base), maxInboundNameRunes)
}

func pickUniqueAutoInboundName(base string, used map[string]bool) string {
	base = truncateRunes(strings.TrimSpace(base), maxInboundNameRunes)
	if !used[base] {
		return base
	}
	for i := 2; i < 10000; i++ {
		suffix := fmt.Sprintf(" %d", i)
		suffixRunes := utf8.RuneCountInString(suffix)
		cand := truncateRunes(base, maxInboundNameRunes-suffixRunes) + suffix
		if !used[cand] {
			return cand
		}
	}
	return base
}

func (s *Server) allocateAutoInboundName(
	ctx context.Context,
	node store.Node,
	protocol, settingsJSON string,
	excludeInboundID int64,
) string {
	used := make(map[string]bool)
	if existing, err := s.store.ListInboundsByNode(ctx, node.ID); err == nil {
		for _, ib := range existing {
			if excludeInboundID > 0 && ib.ID == excludeInboundID {
				continue
			}
			if n := strings.TrimSpace(ib.Name); n != "" {
				used[n] = true
			}
		}
	}
	flag := nodeFlagEmoji(s.ipgeo, node)
	protoLabel := subscription.ProtocolDisplayName(protocol, settingsJSON)
	base := formatAutoInboundName(flag, node.Name, protoLabel)
	return pickUniqueAutoInboundName(base, used)
}

// BackfillAllInboundNames 为库中所有 name 为空的存量入站幂等补全自动名称（不覆盖已有名称）。
func (s *Server) BackfillAllInboundNames(ctx context.Context) {
	s.backfillInboundNames(ctx, 0)
}

// BackfillInboundNamesForNode 为指定节点上 name 为空的入站幂等补全自动名称（节点首次上报公网 IP 后触发）。
func (s *Server) BackfillInboundNamesForNode(ctx context.Context, nodeID int64) {
	if nodeID <= 0 {
		return
	}
	s.backfillInboundNames(ctx, nodeID)
}

func ipgeoAvailable(geo *ipgeo.Service) bool {
	return geo != nil && geo.Info().Available
}

func nodeHasQueryablePublicIP(node store.Node) bool {
	candidates := []string{
		strings.TrimSpace(node.Address),
		strings.TrimSpace(node.ReportedIPv4),
		strings.TrimSpace(node.ReportedIPv6),
	}
	for _, raw := range candidates {
		if raw == "" {
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		if !ipgeo.IsPrivateIP(addr.Unmap()) {
			return true
		}
	}
	return false
}

func (s *Server) backfillInboundNames(ctx context.Context, nodeID int64) {
	if s.store == nil || !ipgeoAvailable(s.ipgeo) {
		return
	}
	emptyInbs, err := s.store.ListInboundsWithEmptyName(ctx, nodeID)
	if err != nil || len(emptyInbs) == 0 {
		return
	}

	// 按节点分组，避免重复查节点与已占用名称表
	byNode := make(map[int64][]store.Inbound)
	var nodeOrder []int64
	for _, ib := range emptyInbs {
		if _, ok := byNode[ib.NodeID]; !ok {
			nodeOrder = append(nodeOrder, ib.NodeID)
		}
		byNode[ib.NodeID] = append(byNode[ib.NodeID], ib)
	}

	for _, nid := range nodeOrder {
		node, err := s.store.GetNode(ctx, nid)
		if err != nil || !nodeHasQueryablePublicIP(node) {
			continue
		}
		allOnNode, err := s.store.ListInboundsByNode(ctx, nid)
		if err != nil {
			continue
		}
		used := make(map[string]bool, len(allOnNode))
		for _, ib := range allOnNode {
			if n := strings.TrimSpace(ib.Name); n != "" {
				used[n] = true
			}
		}
		flag := nodeFlagEmoji(s.ipgeo, node)
		for _, ib := range byNode[nid] {
			protoLabel := subscription.ProtocolDisplayName(ib.Protocol, ib.SettingsJSON)
			base := formatAutoInboundName(flag, node.Name, protoLabel)
			name := pickUniqueAutoInboundName(base, used)
			if updated, err := s.store.SetInboundNameIfEmpty(ctx, ib.ID, name); err == nil && updated {
				used[name] = true
			}
		}
	}
}
