package subscription

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"

	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// ExpandInput 是纯函数 ExpandNodes 的输入（不含任何 SQL）。
type ExpandInput struct {
	User            store.User
	Nodes           map[int64]store.Node
	Inbounds        []store.Inbound
	Relays          map[int64][]store.RelayEntry
	ExtEntries      map[int64][]store.ExtEntrySub
	UserPorts       map[int64]int                    // inbound_id -> port
	Certs           map[int64]store.Certificate      // cert_id -> cert
	XHTTPSplits     map[int64]store.XHTTPSplitDetail // inbound_id -> #12 split detail
	SubNodes        []store.SubNode                  // 非 nil 时严格按该订阅节点集合过滤（仅 visible=true）并按 sort ASC, id ASC 排序
	DirectTemplate  string
	RelayTemplate   string
	CountryResolver NodeCountryResolver // 可选：解析节点生效国家码（手动优先，否则 IP 库）；nil 时仅用手动 country_code
	Log             *slog.Logger
}

// protoParser 定义单个协议如何从入站展开出基础 Node。
type protoParser func(inb store.Inbound, u store.User, landingNode store.Node, userPorts map[int64]int, certs map[int64]store.Certificate, log *slog.Logger) (Node, bool)

var protoParsers = map[string]protoParser{
	wire.ProtoSocks5:      parseSocks5Node,
	wire.ProtoSS2022:      parseSS2022Node,
	wire.ProtoShadowsocks: parseShadowsocksNode,
	wire.ProtoVLESS:       parseVLESSNode,
	wire.ProtoTrojan:      parseTrojanNode,
	wire.ProtoVMess:       parseVMessNode,
	wire.ProtoAnyTLS:      parseAnyTLSNode,
	wire.ProtoHysteria2:   parseHysteria2Node,
	wire.ProtoSnell:       parseSnellNode,
}

// BuildNodesForUser 从 store 批量读取订阅所需数据（无 N+1）并展开为中间 Node 列表。
func BuildNodesForUser(ctx context.Context, st *store.Store, user store.User, log *slog.Logger) ([]Node, error) {
	return BuildNodesForUserWithResolver(ctx, st, user, log, nil)
}

// BuildNodesForUserWithResolver 与 BuildNodesForUser 相同，并注入节点生效地区解析器，确保 {flag} 占位符在自动地区模式下也能解析国旗。
func BuildNodesForUserWithResolver(ctx context.Context, st *store.Store, user store.User, log *slog.Logger, resolver NodeCountryResolver) ([]Node, error) {
	nodes, err := st.ListEnabledNodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("subscription: list enabled nodes: %w", err)
	}
	nodeMap := make(map[int64]store.Node, len(nodes))
	for _, n := range nodes {
		nodeMap[n.ID] = n
	}

	subNodes, err := st.ListVisibleSubNodesForUser(ctx, user.ID)
	if err != nil {
		return nil, fmt.Errorf("subscription: list visible sub_nodes: %w", err)
	}

	inbounds, err := st.ListEnabledInboundsForUser(ctx, user.ID)
	if err != nil {
		return nil, fmt.Errorf("subscription: list enabled inbounds: %w", err)
	}

	var expanded []Node
	if len(inbounds) > 0 && len(subNodes) > 0 {
		inboundIDs := make([]int64, 0, len(inbounds))
		certIDs := make([]int64, 0)
		for _, inb := range inbounds {
			inboundIDs = append(inboundIDs, inb.ID)
			if inb.CertID > 0 {
				certIDs = append(certIDs, inb.CertID)
			}
		}

		relays, err := st.ListRelayEntriesForInbounds(ctx, inboundIDs)
		if err != nil {
			return nil, fmt.Errorf("subscription: list relay entries: %w", err)
		}

		extEntries, err := st.ListExtEntriesForInbounds(ctx, inboundIDs)
		if err != nil {
			return nil, fmt.Errorf("subscription: list ext entries: %w", err)
		}

		userPorts, err := st.ListUserPortsByUser(ctx, user.ID)
		if err != nil {
			return nil, fmt.Errorf("subscription: list user ports: %w", err)
		}

		certs, err := st.ListCertificatesByIDs(ctx, certIDs)
		if err != nil {
			return nil, fmt.Errorf("subscription: list certificates: %w", err)
		}

		xhttpSplits, err := st.ListXHTTPSplitDetails(ctx, inboundIDs)
		if err != nil {
			return nil, fmt.Errorf("subscription: list xhttp splits: %w", err)
		}

		directTmpl, err := st.GetSetting(ctx, SettingNameTemplateDirect)
		if err != nil {
			return nil, fmt.Errorf("subscription: get direct template: %w", err)
		}
		relayTmpl, err := st.GetSetting(ctx, SettingNameTemplateRelay)
		if err != nil {
			return nil, fmt.Errorf("subscription: get relay template: %w", err)
		}

		expanded = ExpandNodes(ExpandInput{
			User:            user,
			Nodes:           nodeMap,
			Inbounds:        inbounds,
			Relays:          relays,
			ExtEntries:      extEntries,
			UserPorts:       userPorts,
			Certs:           certs,
			XHTTPSplits:     xhttpSplits,
			SubNodes:        subNodes,
			DirectTemplate:  directTmpl,
			RelayTemplate:   relayTmpl,
			CountryResolver: resolver,
			Log:             log,
		})
	}

	if showRaw, err := st.GetSetting(ctx, SettingShowPlanInfo); err == nil && strings.EqualFold(strings.TrimSpace(showRaw), "true") {
		loc := st.LoadTimezone(ctx)
		userPlans, err := st.ListUserPlans(ctx, user.ID, store.Now(), loc)
		if err != nil {
			if log != nil {
				log.Warn("subscription: list user plans for info nodes failed", "user_id", user.ID, "err", err)
			}
		} else {
			info := SummarizeUserPlans(userPlans)
			expanded = append(expanded, BuildPlanInfoNodes(info, loc)...)
		}
	}

	return expanded, nil
}

// ExpandNodes 将「用户 × 启用入站 × 入口（直连 / 中转）」展开为排序并去重命名后的 Node 列表。
func ExpandNodes(in ExpandInput) []Node {
	if !in.User.Enabled {
		return nil
	}

	directTmpl := strings.TrimSpace(in.DirectTemplate)
	if directTmpl == "" {
		directTmpl = DefaultNameTemplateDirect
	}
	relayTmpl := strings.TrimSpace(in.RelayTemplate)
	if relayTmpl == "" {
		relayTmpl = DefaultNameTemplateRelay
	}

	subEntries := in.User.SubEntries
	if !store.ValidSubEntries(subEntries) {
		subEntries = store.SubEntriesBoth
	}
	wantDirect := subEntries == store.SubEntriesDirect || subEntries == store.SubEntriesBoth
	wantRelay := subEntries == store.SubEntriesRelay || subEntries == store.SubEntriesBoth

	filterSubNodes := in.SubNodes != nil
	var directSN map[int64]store.SubNode
	var relaySN map[int64]store.SubNode
	var extSN map[int64]store.SubNode
	if filterSubNodes {
		directSN = make(map[int64]store.SubNode)
		relaySN = make(map[int64]store.SubNode)
		extSN = make(map[int64]store.SubNode)
		for _, sn := range in.SubNodes {
			if !sn.Visible {
				continue
			}
			if sn.Kind == store.SubNodeKindDirect {
				directSN[sn.InboundID] = sn
			} else if sn.Kind == store.SubNodeKindRelay && sn.ForwardID != nil {
				relaySN[*sn.ForwardID] = sn
			} else if sn.Kind == store.SubNodeKindExternal && sn.ExtEntryID != nil {
				extSN[*sn.ExtEntryID] = sn
			}
		}
	}

	type rankedNode struct {
		node        Node
		forwardID   int64
		extEntryID  int64
		subNodeSort int
		subNodeID   int64
	}
	var ranked []rankedNode

	for _, inb := range in.Inbounds {
		if !inb.Enabled {
			continue
		}
		landingNode, ok := in.Nodes[inb.NodeID]
		if !ok || !landingNode.Enabled {
			continue
		}
		parser, ok := protoParsers[inb.Protocol]
		if !ok {
			continue
		}
		base, ok := parser(inb, in.User, landingNode, in.UserPorts, in.Certs, in.Log)
		if !ok {
			continue
		}
		// #12 XHTTP 上下行分离：若该入站绑定了下行 REALITY 入站，组装上下行参数；
		// 若关联的下行 REALITY 入站已停用或无效，跳过该节点避免输出不可用配置。
		var splitDownloadNodeAddr string
		if sp, hasSplit := in.XHTTPSplits[inb.ID]; hasSplit {
			if !applyXHTTPSplit(&base, sp, landingNode.Address, in.Log) {
				continue
			}
			if strings.TrimSpace(sp.Split.DownloadHost) == "" {
				splitDownloadNodeAddr = strings.TrimSpace(sp.DownloadNodeAddress)
			}
		}
		base.LandingNode = landingNode.Name
		base.LandingFlag = ipgeo.CountryFlagEmoji(resolveNodeCountryCode(in.CountryResolver, landingNode))
		base.EntryNode = landingNode.Name
		base.NodeID = landingNode.ID
		base.NodeSort = landingNode.Sort
		base.InboundID = inb.ID
		base.InboundTag = inb.Tag
		base.InboundName = strings.TrimSpace(inb.Name)
		if base.InboundName == "" {
			if landingNode.Name != "" && base.ProtoLabel != "" {
				base.InboundName = landingNode.Name + " | " + base.ProtoLabel
			} else if inb.Tag != "" {
				base.InboundName = inb.Tag
			}
		}
		base.Protocol = inb.Protocol

		if wantDirect && base.Server != "" && base.Port > 0 {
			var sn store.SubNode
			okDirect := true
			if filterSubNodes {
				sn, okDirect = directSN[inb.ID]
			}
			if okDirect {
				direct := base
				direct.Entry = EntryDirect
				direct.OrderKey = fmt.Sprintf("zp:d:%d", inb.ID)
				direct.Name = renderSubNodeName(sn.Name, directTmpl, direct)
				ranked = append(ranked, rankedNode{node: direct, subNodeSort: sn.Sort, subNodeID: sn.ID})
			}
		}

		if wantRelay {
			rangeStart, rangeEnd, isRange := store.InboundPortRange(inb.Protocol, inb.SettingsJSON)
			for _, re := range in.Relays[inb.ID] {
				entryPort := re.EffectivePublicPort()
				if !re.EffectiveEnabled || re.RelayNodeAddress == "" || entryPort <= 0 {
					continue
				}
				var sn store.SubNode
				if filterSubNodes {
					var okRelay bool
					sn, okRelay = relaySN[re.ForwardID]
					if !okRelay {
						continue
					}
				}
				relayPort := entryPort
				if isRange {
					pU := in.UserPorts[inb.ID]
					if pU < rangeStart || pU > rangeEnd {
						continue
					}
					offset := pU - rangeStart
					if re.PortSpan > 0 && offset >= re.PortSpan {
						continue
					}
					relayPort = entryPort + offset
				}
				relay := base
				relay.Entry = EntryRelay
				relay.OrderKey = fmt.Sprintf("zp:r:%d:%d", inb.ID, re.ForwardID)
				relay.RelayNode = re.RelayNodeName
				relay.EntryNode = resolveRelayEntryNodeName(re, in.Nodes)
				relay.Server = re.RelayNodeAddress
				relay.Port = relayPort
				sanitizeRelayNode(&relay, landingNode.Address, splitDownloadNodeAddr, re.RelayNodeAddress)
				// Hysteria2 经中转时不下发端口跳跃参数
				if relay.Protocol == wire.ProtoHysteria2 && relay.PortHopping != "" {
					relay.PortHopping = ""
					if relay.Obfs == "salamander" {
						relay.Combo = ComboHysteria2Salamander
					} else {
						relay.Combo = ComboHysteria2
					}
				}
				relay.Name = renderSubNodeName(sn.Name, relayTmpl, relay)
				ranked = append(ranked, rankedNode{node: relay, forwardID: re.ForwardID, subNodeSort: sn.Sort, subNodeID: sn.ID})
			}

			for _, ee := range in.ExtEntries[inb.ID] {
				if !ee.EffectiveEnabled || ee.Host == "" || ee.Port <= 0 {
					continue
				}
				var sn store.SubNode
				if filterSubNodes {
					var okExt bool
					sn, okExt = extSN[ee.ID]
					if !okExt {
						continue
					}
				}
				extPort := ee.Port
				if ee.UserID != nil && *ee.UserID > 0 {
					// 绑定单个用户的外部入口：只输出给该用户，端口直接为 ee.Port，不加偏移；
					// 若落地入站已改为非端口段协议或该用户当前未分配端口/超出转发跨度，则不输出。
					if *ee.UserID != in.User.ID || !isRange {
						continue
					}
					pU := in.UserPorts[inb.ID]
					if pU < rangeStart || pU > rangeEnd {
						continue
					}
					offset := pU - rangeStart
					if ee.ForwardID != nil && ee.PortSpan > 0 && offset >= ee.PortSpan {
						continue
					}
				} else if isRange {
					pU := in.UserPorts[inb.ID]
					if pU < rangeStart || pU > rangeEnd {
						continue
					}
					offset := pU - rangeStart
					if ee.PortSpan > 0 && offset >= ee.PortSpan {
						continue
					}
					extPort = ee.Port + offset
					if extPort < 1 || extPort > 65535 {
						continue
					}
				}
				ext := base
				ext.Entry = EntryExternal
				ext.OrderKey = fmt.Sprintf("zp:x:%d:%d", inb.ID, ee.ID)
				ext.RelayNode = ee.Name
				ext.EntryNode = ee.Name
				ext.Server = ee.Host
				ext.Port = extPort
				stripAddrs := make([]string, 0, len(ee.StripAddrs)+2)
				if landingNode.Address != "" {
					stripAddrs = append(stripAddrs, landingNode.Address)
				}
				if landingNode.RelayAddress != "" {
					stripAddrs = append(stripAddrs, landingNode.RelayAddress)
				}
				stripAddrs = append(stripAddrs, ee.StripAddrs...)
				sanitizeExternalEntryNode(&ext, stripAddrs, ee.Host)
				// Hysteria2 经外部入口时不下发端口跳跃参数
				if ext.Protocol == wire.ProtoHysteria2 && ext.PortHopping != "" {
					ext.PortHopping = ""
					if ext.Obfs == "salamander" {
						ext.Combo = ComboHysteria2Salamander
					} else {
						ext.Combo = ComboHysteria2
					}
				}
				ext.Name = renderSubNodeName(sn.Name, relayTmpl, ext)
				ranked = append(ranked, rankedNode{node: ext, extEntryID: ee.ID, subNodeSort: sn.Sort, subNodeID: sn.ID})
			}
		}
	}

	if filterSubNodes {
		// 按订阅节点 sort ASC, id ASC 排序
		sort.SliceStable(ranked, func(i, j int) bool {
			a, b := ranked[i], ranked[j]
			if a.subNodeSort != b.subNodeSort {
				return a.subNodeSort < b.subNodeSort
			}
			return a.subNodeID < b.subNodeID
		})
	} else {
		// 默认排序：按节点 sort（相同按 node_id），同节点内直连在前、中转在后，再按入站 id，最后按 forward id。
		sort.SliceStable(ranked, func(i, j int) bool {
			a, b := ranked[i], ranked[j]
			if a.node.NodeSort != b.node.NodeSort {
				return a.node.NodeSort < b.node.NodeSort
			}
			if a.node.NodeID != b.node.NodeID {
				return a.node.NodeID < b.node.NodeID
			}
			if a.node.Entry != b.node.Entry {
				rank := func(e string) int {
					switch e {
					case EntryDirect:
						return 0
					case EntryRelay:
						return 1
					default:
						return 2
					}
				}
				return rank(a.node.Entry) < rank(b.node.Entry)
			}
			if a.node.InboundID != b.node.InboundID {
				return a.node.InboundID < b.node.InboundID
			}
			if a.forwardID != b.forwardID {
				return a.forwardID < b.forwardID
			}
			return a.extEntryID < b.extEntryID
		})
	}

	// 重名处理：追加 " #2"、" #3"...
	usedNames := make(map[string]int, len(ranked))
	out := make([]Node, 0, len(ranked))
	for _, r := range ranked {
		n := r.node
		baseName := n.Name
		if baseName == "" {
			baseName = n.LandingNode
		}
		if count, exists := usedNames[baseName]; !exists {
			usedNames[baseName] = 1
			n.Name = baseName
		} else {
			next := count + 1
			cand := fmt.Sprintf("%s #%d", baseName, next)
			for usedNames[cand] > 0 {
				next++
				cand = fmt.Sprintf("%s #%d", baseName, next)
			}
			usedNames[baseName] = next
			usedNames[cand] = 1
			n.Name = cand
		}
		out = append(out, n)
	}
	return out
}

// ApplyUserSubOrder 在名称去重与外部节点合并之后，按用户自定义的 (item_key -> position) 映射重排节点：
// - 未保存自定义排序（orderMap 为空）时直接返回原切片；
// - 信息节点（InfoOnly）不参与排序，保持在原有末尾位置；
// - 有记录的节点按 position 升序稳定排列，未记录的新节点按既有默认顺序（沿用 ext_merge_position）追加到末尾；
// - 已不存在的历史键自动忽略。
func ApplyUserSubOrder(nodes []Node, orderMap map[string]int) []Node {
	if len(orderMap) == 0 || len(nodes) == 0 {
		return nodes
	}
	type indexedNode struct {
		node Node
		pos  int
		idx  int
	}
	ordered := make([]indexedNode, 0, len(nodes))
	unordered := make([]Node, 0, len(nodes))
	infoNodes := make([]Node, 0)

	for i, n := range nodes {
		if n.InfoOnly {
			infoNodes = append(infoNodes, n)
			continue
		}
		if n.OrderKey != "" {
			if pos, ok := orderMap[n.OrderKey]; ok {
				ordered = append(ordered, indexedNode{node: n, pos: pos, idx: i})
				continue
			}
		}
		matchedLegacy := false
		for _, lk := range n.LegacyOrderKeys {
			if pos, ok := orderMap[lk]; ok {
				ordered = append(ordered, indexedNode{node: n, pos: pos, idx: i})
				matchedLegacy = true
				break
			}
		}
		if matchedLegacy {
			continue
		}
		unordered = append(unordered, n)
	}

	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].pos != ordered[j].pos {
			return ordered[i].pos < ordered[j].pos
		}
		return ordered[i].idx < ordered[j].idx
	})

	res := make([]Node, 0, len(nodes))
	for _, it := range ordered {
		res = append(res, it.node)
	}
	res = append(res, unordered...)
	res = append(res, infoNodes...)
	return res
}

func resolveRelayEntryNodeName(re store.RelayEntry, nodes map[int64]store.Node) string {
	if s := strings.TrimSpace(re.EntryNodeName); s != "" {
		return s
	}
	if n, ok := nodes[re.RelayNodeID]; ok {
		if s := strings.TrimSpace(n.Name); s != "" {
			return s
		}
	}
	return firstRelayHopName(re.RelayNodeName)
}

func firstRelayHopName(relayName string) string {
	s := strings.TrimSpace(relayName)
	for _, sep := range []string{" → ", " -> ", "→", "->"} {
		if idx := strings.Index(s, sep); idx >= 0 {
			return strings.TrimSpace(s[:idx])
		}
	}
	return s
}

func collapseSpaces(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for _, r := range strings.TrimSpace(s) {
		if r == ' ' || r == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteRune(r)
	}
	return b.String()
}

func renderSubNodeName(customName, fallbackTmpl string, n Node) string {
	if custom := strings.TrimSpace(customName); custom != "" {
		if rendered := renderNodeName(custom, n); rendered != "" {
			return rendered
		}
	}
	return renderNodeName(fallbackTmpl, n)
}

// RenderSubNodeNames 按当前全局模板渲染单个 SubNode 的默认名称（defaultName）与最终展示名称（displayName）。
// displayName 优先使用自定义名（支持相同占位符），渲染结果与订阅输出保持一致。
func RenderSubNodeNames(sn store.SubNode, directTmpl, relayTmpl string) (defaultName, displayName string) {
	return RenderSubNodeNamesWithResolver(sn, directTmpl, relayTmpl, nil)
}

// RenderSubNodeNamesWithResolver 与 RenderSubNodeNames 相同，并注入节点生效地区解析器以统一 {flag} 口径。
func RenderSubNodeNamesWithResolver(sn store.SubNode, directTmpl, relayTmpl string, resolver NodeCountryResolver) (defaultName, displayName string) {
	dTmpl := strings.TrimSpace(directTmpl)
	if dTmpl == "" {
		dTmpl = DefaultNameTemplateDirect
	}
	rTmpl := strings.TrimSpace(relayTmpl)
	if rTmpl == "" {
		rTmpl = DefaultNameTemplateRelay
	}

	protoLabel := ProtocolDisplayName(sn.InboundProtocol, sn.InboundSettings)
	inboundName := strings.TrimSpace(sn.InboundName)
	if inboundName == "" {
		if sn.LandingNodeName != "" && protoLabel != "" {
			inboundName = sn.LandingNodeName + " | " + protoLabel
		} else if sn.InboundTag != "" {
			inboundName = sn.InboundTag
		}
	}

	landingNode := store.Node{
		ID:           sn.LandingNodeID,
		Name:         sn.LandingNodeName,
		CountryCode:  sn.LandingNodeCountryCode,
		Address:      sn.LandingNodeAddress,
		ReportedIPv4: sn.LandingNodeReportedIPv4,
		ReportedIPv6: sn.LandingNodeReportedIPv6,
	}

	n := Node{
		Entry:       EntryDirect,
		LandingNode: sn.LandingNodeName,
		LandingFlag: ipgeo.CountryFlagEmoji(resolveNodeCountryCode(resolver, landingNode)),
		EntryNode:   sn.LandingNodeName,
		NodeID:      sn.LandingNodeID,
		InboundID:   sn.InboundID,
		InboundTag:  sn.InboundTag,
		InboundName: inboundName,
		Protocol:    sn.InboundProtocol,
		ProtoLabel:  protoLabel,
		Port:        sn.InboundPort,
	}
	if sn.UserPort > 0 {
		n.Port = sn.UserPort
	}
	tmpl := dTmpl
	if sn.Kind == store.SubNodeKindRelay {
		n.Entry = EntryRelay
		n.RelayNode = sn.RelayNodeName
		n.EntryNode = sn.RelayNodeName
		if sn.MappedPort > 0 {
			n.Port = sn.MappedPort
		} else if sn.ForwardPort > 0 {
			n.Port = sn.ForwardPort
		}
		tmpl = rTmpl
	} else if sn.Kind == store.SubNodeKindExternal {
		n.Entry = EntryExternal
		n.RelayNode = sn.ExtEntryName
		n.EntryNode = sn.ExtEntryName
		if sn.ExtEntryUserID != nil && *sn.ExtEntryUserID > 0 && sn.ExtEntryPort > 0 {
			n.Port = sn.ExtEntryPort
		} else if sn.MappedPort > 0 {
			n.Port = sn.MappedPort
		} else if sn.ExtEntryPort > 0 {
			n.Port = sn.ExtEntryPort
		}
		tmpl = rTmpl
	}
	defaultName = renderNodeName(tmpl, n)
	displayName = renderSubNodeName(sn.Name, tmpl, n)
	return defaultName, displayName
}

// RenderSubNodeDefaultName 按当前全局模板渲染单个 SubNode 的默认展示名称（供管理界面显示与占位）。
func RenderSubNodeDefaultName(sn store.SubNode, directTmpl, relayTmpl string) string {
	defaultName, _ := RenderSubNodeNames(sn, directTmpl, relayTmpl)
	return defaultName
}

func renderNodeName(tmpl string, n Node) string {
	name := n.InboundName
	if name == "" {
		name = n.InboundTag
	}
	// #12 XHTTP 上下行分离：若模板使用 {name} 且未使用 {protocol}，入站名不含分离标识时追加 " · XHTTP 分离"。
	if (n.XHTTPSplit != nil || n.Combo == ComboVLESSXHTTPSplit) &&
		name != "" &&
		!strings.Contains(name, "分离") &&
		!strings.Contains(tmpl, "{protocol}") {
		name += " · XHTTP 分离"
	}
	entry := strings.TrimSpace(n.EntryNode)
	if entry == "" {
		if n.Entry == EntryRelay || strings.TrimSpace(n.RelayNode) != "" {
			entry = firstRelayHopName(n.RelayNode)
		} else {
			entry = strings.TrimSpace(n.LandingNode)
		}
	}
	r := strings.NewReplacer(
		"{flag}", strings.TrimSpace(n.LandingFlag),
		"{entry}", entry,
		"{landing}", strings.TrimSpace(n.LandingNode),
		"{name}", name,
		"{node}", n.LandingNode,
		"{relay}", n.RelayNode,
		"{protocol}", n.ProtoLabel,
		"{inbound}", n.InboundTag,
		"{port}", strconv.Itoa(n.Port),
	)
	return collapseSpaces(r.Replace(tmpl))
}

// Render 按目标格式过滤节点并渲染订阅内容。
func Render(target Target, nodes []Node) RenderResult {
	eff, fallback := ResolveEffectiveTarget(target)

	preview := make([]PreviewNode, 0, len(nodes))
	included := make([]Node, 0, len(nodes))
	includedIdx := make([]int, 0, len(nodes))
	for i, n := range nodes {
		ok, reason := CheckNodeSupport(eff, n)
		preview = append(preview, PreviewNode{
			Name:      n.Name,
			Entry:     n.Entry,
			RelayNode: n.RelayNode,
			Protocol:  n.Protocol,
			Included:  ok,
			Reason:    reason,
		})
		if ok {
			included = append(included, n)
			includedIdx = append(includedIdx, i)
		}
	}

	res := RenderResult{
		RequestedTarget: target,
		EffectiveTarget: eff,
		Fallback:        fallback,
		Nodes:           preview,
	}

	var links []string
	switch eff {
	case TargetClash, TargetMihomo, TargetStash:
		res.ContentType = "text/yaml; charset=utf-8"
		res.FileExt = ".yaml"
		res.Content, links = renderClashWithLinks(eff, included)
	case TargetSingBox:
		res.ContentType = "application/json; charset=utf-8"
		res.FileExt = ".json"
		res.Content = renderSingBox(eff, included)
	case TargetSurge:
		res.ContentType = "text/plain; charset=utf-8"
		res.FileExt = ".conf"
		res.Content, links = renderSurgeWithLinks(included)
	case TargetQX:
		res.ContentType = "text/plain; charset=utf-8"
		res.FileExt = ".txt"
		res.Content, links = renderQuanXWithLinks(included)
	case TargetLoon:
		res.ContentType = "text/plain; charset=utf-8"
		res.FileExt = ".conf"
		res.Content, links = renderLoonWithLinks(included)
	case TargetEgern:
		res.ContentType = "text/yaml; charset=utf-8"
		res.FileExt = ".yaml"
		res.Content = renderEgern(included)
	default:
		// uri / v2ray / shadowrocket
		res.ContentType = "text/plain; charset=utf-8"
		res.FileExt = ".txt"
		res.Content, links = renderURIWithLinks(eff, included)
	}
	for j, link := range links {
		if link != "" {
			res.Nodes[includedIdx[j]].Link = link
		}
	}
	return res
}

// ---------- 证书 / TLS / REALITY 辅助 ----------

type tlsMeta struct {
	SNI                string
	ExplicitServerName string
	SelfSigned         bool
	PinSHA256          string // 小写 64 字符 hex（证书 DER 的 SHA-256）
	PubKeySHA256       string // Base64（证书 SPKI 公钥的 SHA-256，sing-box certificate_public_key_sha256）
	CertPEM            string // 自签证书规范 PEM
}

func resolveTLSMeta(inb store.Inbound, certPEM string, fallbackHost string, certs map[int64]store.Certificate) tlsMeta {
	var meta tlsMeta
	explicitSN := store.ExtractTLSServerNameFromSettings(inb.Protocol, inb.SettingsJSON)
	if explicitSN != "" {
		meta.ExplicitServerName = explicitSN
		meta.SNI = explicitSN
	}

	var certDomains []string

	// 1. E4 证书库引用优先
	if inb.CertID > 0 {
		if c, ok := certs[inb.CertID]; ok {
			certDomains = append(certDomains, c.Domains...)
			if c.Source == "selfsigned" {
				meta.SelfSigned = true
			}
			if c.FingerprintSHA256 != "" {
				meta.PinSHA256 = strings.ToLower(strings.ReplaceAll(c.FingerprintSHA256, ":", ""))
			}
			if c.CertPEM != "" {
				certPEM = c.CertPEM
			}
		}
	}

	// 2. 解析 PEM 证书补充域名 / 自签判定 / 指纹
	if certPEM != "" {
		if x509Cert := parseFirstCert(certPEM); x509Cert != nil {
			if len(certDomains) == 0 {
				certDomains = append(certDomains, x509Cert.DNSNames...)
				if len(certDomains) == 0 && x509Cert.Subject.CommonName != "" && net.ParseIP(x509Cert.Subject.CommonName) == nil {
					certDomains = append(certDomains, x509Cert.Subject.CommonName)
				}
			}
			if !meta.SelfSigned && isSelfSignedCert(x509Cert) {
				meta.SelfSigned = true
			}
			if meta.PinSHA256 == "" {
				sum := sha256.Sum256(x509Cert.Raw)
				meta.PinSHA256 = hex.EncodeToString(sum[:])
			}
			if meta.SelfSigned {
				if len(x509Cert.RawSubjectPublicKeyInfo) > 0 {
					spkiSum := sha256.Sum256(x509Cert.RawSubjectPublicKeyInfo)
					meta.PubKeySHA256 = base64.StdEncoding.EncodeToString(spkiSum[:])
				}
				meta.CertPEM = strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{
					Type:  "CERTIFICATE",
					Bytes: x509Cert.Raw,
				})))
			}
		}
	}

	// 3. 未显式填写节点域名时：若节点地址本身是被证书覆盖的合法域名，优先使用节点地址；否则回退证书首选域名或节点地址。
	if meta.SNI == "" {
		if fallbackHost != "" && store.CertCoversDomain(certDomains, fallbackHost) {
			meta.SNI = store.NormalizeTLSDomain(fallbackHost)
		} else if picked := pickCertDomain(certDomains); picked != "" {
			meta.SNI = picked
		} else {
			meta.SNI = fallbackHost
		}
	}
	return meta
}

func applyTLSMeta(n *Node, meta tlsMeta, inbID int64, protocol string, log *slog.Logger) {
	n.SNI = meta.SNI
	if meta.ExplicitServerName != "" {
		n.ExplicitServerName = meta.ExplicitServerName
		n.Server = meta.ExplicitServerName
		if n.Transport == "ws" && strings.TrimSpace(n.WSHost) == "" {
			n.WSHost = meta.ExplicitServerName
		}
		if n.Transport == "xhttp" && strings.TrimSpace(n.XHTTPHost) == "" {
			n.XHTTPHost = meta.ExplicitServerName
		}
	}
	if meta.SelfSigned {
		n.Insecure = true
		n.PinSHA256 = meta.PinSHA256
		n.PubKeySHA256 = meta.PubKeySHA256
		n.CertPEM = meta.CertPEM
		if log != nil {
			log.Debug("subscription: self-signed TLS certificate detected, emitting certificate pinning",
				"inbound_id", inbID, "protocol", protocol)
		}
	}
}

func pickCertDomain(domains []string) string {
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d != "" && !strings.HasPrefix(d, "*.") && net.ParseIP(d) == nil {
			return d
		}
	}
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if strings.HasPrefix(d, "*.") {
			return strings.TrimPrefix(d, "*.")
		}
	}
	return ""
}

func parseFirstCert(certPEM string) *x509.Certificate {
	rest := []byte(certPEM)
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			return c
		}
	}
	return nil
}

func isSelfSignedCert(c *x509.Certificate) bool {
	if c == nil {
		return false
	}
	if !bytes.Equal(c.RawIssuer, c.RawSubject) {
		return false
	}
	return c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func deriveRealityPublicKey(privateKeyB64 string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(privateKeyB64))
	if err != nil {
		return "", err
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

func applyRealitySettings(n *Node, r *wire.RealitySettings) bool {
	if r == nil || r.PrivateKey == "" {
		return false
	}
	pub, err := deriveRealityPublicKey(r.PrivateKey)
	if err != nil {
		return false
	}
	n.Security = "reality"
	n.PublicKey = pub
	if len(r.ShortIDs) > 0 {
		n.ShortID = r.ShortIDs[0]
	}
	if len(r.ServerNames) > 0 {
		n.SNI = r.ServerNames[0]
	} else if r.Dest != "" {
		if h, _, err := net.SplitHostPort(r.Dest); err == nil {
			n.SNI = h
		} else {
			n.SNI = r.Dest
		}
	}
	n.Fingerprint = "chrome"
	n.SpiderX = "/"
	return true
}

func formatHostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// sanitizeRelayNode 清除中转节点中所有可能泄露落地机地址（IP 或域名）的字段，
// 包括由落地地址回退生成的 SNI、WS/XHTTP Host、XHTTP Split 下载地址及 ShadowTLS SNI。
func sanitizeRelayNode(n *Node, landingAddr, splitDownloadNodeAddr, relayAddr string) {
	landingAddr = strings.TrimSpace(landingAddr)
	splitDownloadNodeAddr = strings.TrimSpace(splitDownloadNodeAddr)
	relayAddr = strings.TrimSpace(relayAddr)
	if landingAddr == "" && splitDownloadNodeAddr == "" {
		return
	}

	matchesLanding := func(v string) bool {
		v = strings.TrimSpace(v)
		if v == "" {
			return false
		}
		host := v
		if h, _, err := net.SplitHostPort(v); err == nil {
			host = h
		}
		if landingAddr != "" && (strings.EqualFold(v, landingAddr) || strings.EqualFold(host, landingAddr)) {
			return true
		}
		if splitDownloadNodeAddr != "" && (strings.EqualFold(v, splitDownloadNodeAddr) || strings.EqualFold(host, splitDownloadNodeAddr)) {
			return true
		}
		return false
	}

	// TLS SNI / HTTP Host 优先改用中转域名；若中转入口为纯 IP，则省略 SNI/Host 避免发送 IP SNI。
	relayHostForSNI := ""
	if relayAddr != "" && net.ParseIP(relayAddr) == nil {
		relayHostForSNI = relayAddr
	}

	isExplicitSN := func(v string) bool {
		return n.ExplicitServerName != "" && strings.EqualFold(strings.TrimSpace(v), n.ExplicitServerName)
	}

	if matchesLanding(n.SNI) && !isExplicitSN(n.SNI) {
		n.SNI = relayHostForSNI
	}
	if matchesLanding(n.WSHost) && !isExplicitSN(n.WSHost) {
		n.WSHost = relayHostForSNI
	}
	if matchesLanding(n.XHTTPHost) && !isExplicitSN(n.XHTTPHost) {
		n.XHTTPHost = relayHostForSNI
	}
	if n.XHTTPSplit != nil {
		dl := *n.XHTTPSplit
		if matchesLanding(dl.Address) {
			dl.Address = relayAddr
		}
		if matchesLanding(dl.SNI) {
			dl.SNI = relayHostForSNI
		}
		if matchesLanding(dl.Host) {
			dl.Host = relayHostForSNI
		}
		n.XHTTPSplit = &dl
	}
	if n.ShadowTLS != nil {
		st := *n.ShadowTLS
		if matchesLanding(st.SNI) {
			st.SNI = relayHostForSNI
		}
		n.ShadowTLS = &st
	}
}

// sanitizeExternalEntryNode 按中转规则改写外部入口节点中指向落地服务器或中转服务器地址的 SNI/Host 字段：
// - 显式设置的「服务器域名」（ExplicitServerName）予以保留；
// - REALITY 的 SNI 保持不变；
// - XHTTP 上下行分离（XHTTPSplit）的下行地址保持直连原地址，绝不改写为外部 host。
func sanitizeExternalEntryNode(n *Node, stripAddrs []string, extHost string) {
	extHost = strings.TrimSpace(extHost)
	cleanStrip := make([]string, 0, len(stripAddrs))
	for _, a := range stripAddrs {
		if s := strings.TrimSpace(a); s != "" {
			cleanStrip = append(cleanStrip, s)
		}
	}
	if len(cleanStrip) == 0 {
		return
	}

	matchesStrip := func(v string) bool {
		v = strings.TrimSpace(v)
		if v == "" {
			return false
		}
		host := v
		if h, _, err := net.SplitHostPort(v); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		for _, s := range cleanStrip {
			sc := strings.Trim(s, "[]")
			if strings.EqualFold(v, sc) || strings.EqualFold(host, sc) {
				return true
			}
		}
		return false
	}

	extHostForSNI := ""
	if extHost != "" && net.ParseIP(strings.Trim(extHost, "[]")) == nil {
		extHostForSNI = extHost
	}

	isExplicitSN := func(v string) bool {
		return n.ExplicitServerName != "" && strings.EqualFold(strings.TrimSpace(v), n.ExplicitServerName)
	}

	if n.Security != "reality" && matchesStrip(n.SNI) && !isExplicitSN(n.SNI) {
		n.SNI = extHostForSNI
	}
	if matchesStrip(n.WSHost) && !isExplicitSN(n.WSHost) {
		n.WSHost = extHostForSNI
	}
	if matchesStrip(n.XHTTPHost) && !isExplicitSN(n.XHTTPHost) {
		n.XHTTPHost = extHostForSNI
	}
	if n.ShadowTLS != nil {
		st := *n.ShadowTLS
		if matchesStrip(st.SNI) {
			st.SNI = extHostForSNI
		}
		n.ShadowTLS = &st
	}
}

// allocateUniqueTag 在单个客户端配置渲染中保证节点名称/出站 tag 不与内置保留字或已有项冲突（大小写不敏感）。
func allocateUniqueTag(raw, fallback, sep string, used map[string]bool, reserved map[string]bool) string {
	base := strings.TrimSpace(raw)
	if base == "" {
		base = fallback
	}
	lower := strings.ToLower(base)
	if !used[lower] && !reserved[lower] {
		used[lower] = true
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s%s%d", base, sep, i)
		cl := strings.ToLower(cand)
		if !used[cl] && !reserved[cl] {
			used[cl] = true
			return cand
		}
	}
}
