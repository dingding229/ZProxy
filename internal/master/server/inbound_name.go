package server

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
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

// validateNodeCountryCode 校验并规范化节点手动地区码：空串表示自动，否则须为两位 ISO 3166-1 alpha-2 代码（存大写）。
func validateNodeCountryCode(raw string) (string, string) {
	code := strings.ToUpper(strings.TrimSpace(raw))
	if code == "" {
		return "", ""
	}
	if ipgeo.CountryFlagEmoji(code) == "" {
		return "", "country_code must be empty or a 2-letter ISO 3166-1 alpha-2 code"
	}
	return code, ""
}

// nodeEffectiveCountryCode 返回节点生效的两位大写国家/地区码：
// 复用 subscription.EffectiveNodeCountryCode（手动优先，否则按 Address → ReportedIPv4 → ReportedIPv6 查询 ipgeo）。
func nodeEffectiveCountryCode(geo *ipgeo.Service, node store.Node) string {
	// IP 库尚在后台预热时不在请求路径同步加载，仅使用手动地区。
	if geo != nil && !geo.IsLoaded() {
		geo = nil
	}
	return subscription.EffectiveNodeCountryCode(geo, node)
}

// nodeFlagEmoji 返回节点生效地区对应的国旗 emoji（手动地区优先，其次 IP 归属地）。
func nodeFlagEmoji(geo *ipgeo.Service, node store.Node) string {
	return ipgeo.CountryFlagEmoji(nodeEffectiveCountryCode(geo, node))
}

func isRegionalIndicator(r rune) bool {
	return r >= 0x1F1E6 && r <= 0x1F1FF
}

// stripLeadingFlagEmoji 去掉名称开头任意两位区域指示符国旗 emoji 及紧随其后的空白。
func stripLeadingFlagEmoji(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	rs := []rune(trimmed)
	if len(rs) >= 2 && isRegionalIndicator(rs[0]) && isRegionalIndicator(rs[1]) {
		return strings.TrimSpace(string(rs[2:])), true
	}
	return trimmed, false
}

func matchesAutoInboundBase(name, base string) bool {
	return matchesAutoInboundBaseWithMax(name, base, maxInboundNameRunes)
}

func matchesAutoInboundBaseWithMax(name, base string, maxRunes int) bool {
	name = strings.TrimSpace(name)
	base = truncateRunes(strings.TrimSpace(base), maxRunes)
	if name == "" || base == "" {
		return false
	}
	if name == base {
		return true
	}
	idx := strings.LastIndexByte(name, ' ')
	if idx <= 0 || idx == len(name)-1 {
		return false
	}
	numStr := name[idx+1:]
	n, err := strconv.Atoi(numStr)
	if err != nil || n < 2 || strconv.Itoa(n) != numStr {
		return false
	}
	suffix := " " + numStr
	suffixRunes := utf8.RuneCountInString(suffix)
	expectedPrefix := truncateRunes(base, maxRunes-suffixRunes)
	return name[:idx] == expectedPrefix
}

// isAutoInboundName 判断入站当前名称是否符合自动生成格式：
// 空串或去掉开头任意国旗 emoji 后等于「节点名 | 协议」或带「 N」序号（N>=2），视为自动名；其余视为自定义入站名。
func isAutoInboundName(curName, nodeName, protoLabel string) bool {
	curName = strings.TrimSpace(curName)
	if curName == "" {
		return true
	}
	stripped, hadFlag := stripLeadingFlagEmoji(curName)
	noFlagBase := formatAutoInboundName("", nodeName, protoLabel)
	if matchesAutoInboundBase(stripped, noFlagBase) {
		return true
	}
	// 带国旗（2 rune 国旗 + 1 空格 = 3 rune）且被截断到 64 字符的边界情况
	if hadFlag && matchesAutoInboundBaseWithMax(stripped, noFlagBase, maxInboundNameRunes-3) {
		return true
	}
	return false
}

// planAutoInboundRenames 在节点地区或名称变更时，找出该节点下仍为自动格式的入站并重新生成唯一名称（自定义名称不动）。
func (s *Server) planAutoInboundRenames(oldNode, newNode store.Node, inbounds []store.Inbound) []store.InboundNameUpdate {
	oldFlag := nodeFlagEmoji(s.ipgeo, oldNode)
	newFlag := nodeFlagEmoji(s.ipgeo, newNode)
	if oldFlag == newFlag && strings.TrimSpace(oldNode.Name) == strings.TrimSpace(newNode.Name) {
		return nil
	}

	isAuto := make(map[int64]bool, len(inbounds))
	used := make(map[string]bool, len(inbounds))
	for _, ib := range inbounds {
		curName := strings.TrimSpace(ib.Name)
		if curName == "" {
			continue
		}
		protoLabel := subscription.ProtocolDisplayName(ib.Protocol, ib.SettingsJSON)
		matched := matchesAutoInboundBase(curName, formatAutoInboundName("", oldNode.Name, protoLabel))
		if !matched && oldFlag != "" {
			matched = matchesAutoInboundBase(curName, formatAutoInboundName(oldFlag, oldNode.Name, protoLabel))
		}
		if matched {
			isAuto[ib.ID] = true
		} else {
			used[curName] = true
		}
	}

	var updates []store.InboundNameUpdate
	for _, ib := range inbounds {
		if !isAuto[ib.ID] {
			continue
		}
		protoLabel := subscription.ProtocolDisplayName(ib.Protocol, ib.SettingsJSON)
		newBase := formatAutoInboundName(newFlag, newNode.Name, protoLabel)
		newName := pickUniqueAutoInboundName(newBase, used)
		used[newName] = true
		if newName != ib.Name {
			updates = append(updates, store.InboundNameUpdate{
				InboundID: ib.ID,
				NewName:   newName,
			})
		}
	}
	return updates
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
	if s.store == nil {
		return
	}
	emptyInbs, err := s.store.ListInboundsWithEmptyName(ctx, nodeID)
	if err != nil || len(emptyInbs) == 0 {
		return
	}

	geoOK := ipgeoAvailable(s.ipgeo)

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
		if err != nil {
			continue
		}
		hasManualRegion := ipgeo.CountryFlagEmoji(node.CountryCode) != ""
		if !hasManualRegion && (!geoOK || !nodeHasQueryablePublicIP(node)) {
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
