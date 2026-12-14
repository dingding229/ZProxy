package configbuild

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"golang.org/x/crypto/curve25519"

	"zproxy/internal/master/routing"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

var (
	ErrOutboundLoop         = errors.New("configbuild: outbound loop detected")
	ErrOutboundNeedsReentry = errors.New("configbuild: outbound credentials need re-entry")
)

// OutboundDecryptor 解密数据库中出站 settings 的敏感字段。
type OutboundDecryptor interface {
	DecryptOutboundSettings(typ string, stored string) (json.RawMessage, error)
}

// BuildRoutingForNode 展开节点关联的路由方案、出站与 geo 数据。
// 若节点未绑定 route_set，返回全 nil。
func BuildRoutingForNode(
	ctx context.Context,
	st *store.Store,
	node store.Node,
	decryptor OutboundDecryptor,
) ([]wire.OutboundItem, *wire.RoutingSpec, *wire.GeoDataSpec, error) {
	if node.RouteSetID == nil || *node.RouteSetID <= 0 {
		return nil, nil, nil, nil
	}
	supportsDual := store.NodeHasCapability(node.CapabilitiesJSON, wire.CapOutboundSendThroughDual)
	return expandRouteSetForNode(ctx, st, node.ID, *node.RouteSetID, supportsDual, decryptor)
}

// ValidateNodeRouteSet 校验将 routeSetID 绑定到 nodeID 时是否存在环、跨节点绑定的出站或失效凭据。
func ValidateNodeRouteSet(ctx context.Context, st *store.Store, nodeID, routeSetID int64) error {
	_, _, _, err := expandRouteSetForNode(ctx, st, nodeID, routeSetID, true, nil)
	return err
}

func expandRouteSetForNode(
	ctx context.Context,
	st *store.Store,
	nodeID int64,
	routeSetID int64,
	supportsDualSendThrough bool,
	decryptor OutboundDecryptor,
) ([]wire.OutboundItem, *wire.RoutingSpec, *wire.GeoDataSpec, error) {
	rs, err := st.GetRouteSet(ctx, routeSetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, nil, nil
		}
		return nil, nil, nil, fmt.Errorf("configbuild: get route_set %d: %w", routeSetID, err)
	}
	rules, err := st.ListRouteRules(ctx, routeSetID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("configbuild: list route_rules %d: %w", routeSetID, err)
	}

	var sniffing wire.SniffingSpec
	if rs.SniffingJSON != "" && rs.SniffingJSON != "{}" {
		_ = json.Unmarshal([]byte(rs.SniffingJSON), &sniffing)
	}
	defOut := rs.DefaultOutbound
	if defOut == "" {
		defOut = wire.OutboundTagDirect
	}

	routingSpec := &wire.RoutingSpec{
		DefaultOutbound: defOut,
		DomainStrategy:  rs.DomainStrategy,
		Sniffing:        sniffing,
		Rules:           make([]wire.RoutingRule, 0, len(rules)),
	}

	refOutIDs := make(map[int64]bool)
	if oid, ok := store.ParseOutboundTagID(defOut); ok {
		refOutIDs[oid] = true
	}

	needGeoSite := false
	needGeoIP := false

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		var cond wire.RoutingRule
		if r.ConditionsJSON != "" && r.ConditionsJSON != "{}" {
			if err := json.Unmarshal([]byte(r.ConditionsJSON), &cond); err != nil {
				return nil, nil, nil, fmt.Errorf("configbuild: decode rule %d conditions: %w", r.ID, err)
			}
		}
		cond.ID = r.ID
		cond.OutboundTag = r.Outbound
		if cond.OutboundTag == "" {
			cond.OutboundTag = wire.OutboundTagDirect
		}
		if oid, ok := store.ParseOutboundTagID(cond.OutboundTag); ok {
			refOutIDs[oid] = true
		}
		if len(cond.GeoSite) > 0 {
			needGeoSite = true
		}
		if len(cond.GeoIP) > 0 {
			needGeoIP = true
		}
		routingSpec.Rules = append(routingSpec.Rules, cond)
	}

	// 展开引用到的所有自定义出站；不可用出站（跨节点绑定或全局 WARP 未就绪）标记为 unavailable 并在本节点跳过对应规则
	sortedIDs := make([]int64, 0, len(refOutIDs))
	for id := range refOutIDs {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Slice(sortedIDs, func(i, j int) bool { return sortedIDs[i] < sortedIDs[j] })

	var outboundsMap map[int64]store.Outbound
	if len(sortedIDs) > 0 {
		allObs, err := st.ListOutbounds(ctx)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("configbuild: list outbounds: %w", err)
		}
		outboundsMap = make(map[int64]store.Outbound, len(allObs))
		for _, ob := range allObs {
			outboundsMap[ob.ID] = ob
		}
	}

	var outItems []wire.OutboundItem
	unavailableTags := make(map[string]bool)
	for _, oid := range sortedIDs {
		ob, ok := outboundsMap[oid]
		if !ok {
			return nil, nil, nil, fmt.Errorf("configbuild: get outbound %d: %w", oid, store.ErrNotFound)
		}
		if ob.NodeID != nil && *ob.NodeID != nodeID {
			unavailableTags[ob.Tag()] = true
			continue
		}
		if ob.NeedsReentry {
			return nil, nil, nil, fmt.Errorf("%w: outbound %q", ErrOutboundNeedsReentry, ob.Name)
		}

		var settings json.RawMessage
		if ob.Type == wire.OutboundTypeNode {
			// 环检测（含直接自环与多跳环）
			if err := checkOutboundLoop(ctx, st, nodeID, ob, map[int64]bool{nodeID: true}, outboundsMap); err != nil {
				return nil, nil, nil, err
			}
			settings, err = expandNodeOutboundSettings(ctx, st, ob)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("configbuild: expand node outbound %d: %w", ob.ID, err)
			}
		} else if ob.Type == wire.OutboundTypeWireGuard && ob.NodeID == nil {
			// 每节点自动注册 WARP 模式：查本节点账户，未就绪则跳过（不报错）
			wa, werr := st.GetWarpAccount(ctx, ob.ID, nodeID)
			if werr != nil || wa.Status != store.WarpStatusReady || wa.SettingsEnc == "" {
				unavailableTags[ob.Tag()] = true
				continue
			}
			if decryptor != nil {
				settings, err = decryptor.DecryptOutboundSettings(ob.Type, wa.SettingsEnc)
				if err != nil {
					unavailableTags[ob.Tag()] = true
					continue
				}
			} else {
				settings = json.RawMessage(wa.SettingsEnc)
			}
		} else {
			if decryptor != nil {
				settings, err = decryptor.DecryptOutboundSettings(ob.Type, ob.SettingsJSON)
				if err != nil {
					return nil, nil, nil, fmt.Errorf("configbuild: decrypt outbound %d: %w", ob.ID, err)
				}
			} else {
				settings = json.RawMessage(ob.SettingsJSON)
			}
		}

		settings = normalizeOutboundDomainStrategyForDelivery(ob.Type, settings)
		settings = adaptOutboundSendThroughForCapability(ob.Type, settings, supportsDualSendThrough)

		outItems = append(outItems, wire.OutboundItem{
			Tag:      ob.Tag(),
			Type:     ob.Type,
			Settings: settings,
		})
	}

	// 过滤掉指向不可用出站的规则，并在 default_outbound 不可用时回退 direct
	if len(unavailableTags) > 0 {
		filtered := make([]wire.RoutingRule, 0, len(routingSpec.Rules))
		needGeoSite = false
		needGeoIP = false
		for _, r := range routingSpec.Rules {
			if unavailableTags[r.OutboundTag] {
				continue
			}
			if len(r.GeoSite) > 0 {
				needGeoSite = true
			}
			if len(r.GeoIP) > 0 {
				needGeoIP = true
			}
			filtered = append(filtered, r)
		}
		routingSpec.Rules = filtered
		if unavailableTags[routingSpec.DefaultOutbound] {
			routingSpec.DefaultOutbound = wire.OutboundTagDirect
		}
	}

	// 按需附带 GeoDataSpec
	var geoSpec *wire.GeoDataSpec
	if needGeoSite || needGeoIP {
		gs := &wire.GeoDataSpec{}
		if needGeoSite {
			if rec, err := st.GetGeoData(ctx, "geosite"); err == nil && rec.SHA256 != "" {
				gs.GeoSite = &wire.GeoFile{
					SHA256: rec.SHA256,
					Size:   rec.Size,
					URL:    fmt.Sprintf("/dl/geodata/geosite-%s.dat", rec.SHA256),
				}
			}
		}
		if needGeoIP {
			if rec, err := st.GetGeoData(ctx, "geoip"); err == nil && rec.SHA256 != "" {
				gs.GeoIP = &wire.GeoFile{
					SHA256: rec.SHA256,
					Size:   rec.Size,
					URL:    fmt.Sprintf("/dl/geodata/geoip-%s.dat", rec.SHA256),
				}
			}
		}
		if gs.GeoSite != nil || gs.GeoIP != nil {
			geoSpec = gs
		}
	}

	return outItems, routingSpec, geoSpec, nil
}

// normalizeOutboundDomainStrategyForDelivery 在配置下发前将历史 domain_strategy（AsIs/UseIPv4/UseIPv6）转换为内核枚举（B05）。
func normalizeOutboundDomainStrategyForDelivery(typ string, raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	switch typ {
	case wire.OutboundTypeDirect:
		var cfg wire.DirectOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil || cfg.DomainStrategy == "" {
			return raw
		}
		norm := routing.NormalizeDomainStrategyCompat(cfg.DomainStrategy)
		if norm == cfg.DomainStrategy {
			return raw
		}
		cfg.DomainStrategy = norm
		if b, err := json.Marshal(cfg); err == nil {
			return b
		}
		return raw
	case wire.OutboundTypeWireGuard:
		var cfg wire.WireGuardOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil || cfg.DomainStrategy == "" {
			return raw
		}
		norm := routing.NormalizeDomainStrategyCompat(cfg.DomainStrategy)
		if norm == cfg.DomainStrategy {
			return raw
		}
		cfg.DomainStrategy = norm
		if b, err := json.Marshal(cfg); err == nil {
			return b
		}
		return raw
	default:
		return raw
	}
}

// adaptOutboundSendThroughForCapability 按目标节点是否声明 CapOutboundSendThroughDual 调整出站源地址下发（EGRESSIP）：
// - 不支持双栈的老 Agent：direct 降级为单个 SendThrough（IPv4 优先，否则 IPv6），socks5/http 剥离 send_through_v4/v6；
// - 支持双栈的新 Agent：保留 SendThroughV4/SendThroughV6 原样下发。
func adaptOutboundSendThroughForCapability(typ string, raw json.RawMessage, supportsDual bool) json.RawMessage {
	if supportsDual || len(raw) == 0 {
		return raw
	}
	switch typ {
	case wire.OutboundTypeDirect:
		var cfg wire.DirectOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return raw
		}
		if cfg.SendThroughV4 == "" && cfg.SendThroughV6 == "" {
			return raw
		}
		var v4, v6 string
		if s := strings.TrimSpace(cfg.SendThrough); s != "" {
			if a, err := netip.ParseAddr(s); err == nil && a.IsValid() && a.Zone() == "" {
				u := a.Unmap()
				if u.Is4() {
					v4 = u.String()
				} else {
					v6 = u.String()
				}
			}
		}
		if s := strings.TrimSpace(cfg.SendThroughV4); s != "" {
			v4 = s
		}
		if s := strings.TrimSpace(cfg.SendThroughV6); s != "" {
			v6 = s
		}
		if v4 != "" {
			cfg.SendThrough = v4
		} else if v6 != "" {
			cfg.SendThrough = v6
		}
		cfg.SendThroughV4 = ""
		cfg.SendThroughV6 = ""
		if b, err := json.Marshal(cfg); err == nil {
			return b
		}
		return raw

	case wire.OutboundTypeSocks5:
		var cfg wire.Socks5OutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil || (cfg.SendThroughV4 == "" && cfg.SendThroughV6 == "") {
			return raw
		}
		cfg.SendThroughV4 = ""
		cfg.SendThroughV6 = ""
		if b, err := json.Marshal(cfg); err == nil {
			return b
		}
		return raw

	case wire.OutboundTypeHTTP:
		var cfg wire.HTTPOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil || (cfg.SendThroughV4 == "" && cfg.SendThroughV6 == "") {
			return raw
		}
		cfg.SendThroughV4 = ""
		cfg.SendThroughV6 = ""
		if b, err := json.Marshal(cfg); err == nil {
			return b
		}
		return raw

	default:
		return raw
	}
}

func checkOutboundLoop(ctx context.Context, st *store.Store, srcNodeID int64, ob store.Outbound, visited map[int64]bool, outboundsMap map[int64]store.Outbound) error {
	if ob.TargetInboundID == nil || *ob.TargetInboundID <= 0 {
		return fmt.Errorf("node outbound %q missing target_inbound_id", ob.Name)
	}
	inb, err := st.GetInbound(ctx, *ob.TargetInboundID)
	if err != nil {
		return fmt.Errorf("node outbound %q target inbound %d: %w", ob.Name, *ob.TargetInboundID, err)
	}
	if inb.NodeID == srcNodeID || visited[inb.NodeID] {
		return fmt.Errorf("%w: node %d -> outbound %q -> node %d", ErrOutboundLoop, srcNodeID, ob.Name, inb.NodeID)
	}
	targetNode, err := st.GetNode(ctx, inb.NodeID)
	if err != nil || targetNode.RouteSetID == nil || *targetNode.RouteSetID <= 0 {
		return nil
	}

	// 递归检查下游节点的路由方案中是否存在指向已访问节点的 node 出站
	nextVisited := make(map[int64]bool, len(visited)+1)
	for k, v := range visited {
		nextVisited[k] = v
	}
	nextVisited[inb.NodeID] = true

	rs, err := st.GetRouteSet(ctx, *targetNode.RouteSetID)
	if err != nil {
		return nil
	}
	rules, err := st.ListRouteRules(ctx, rs.ID)
	if err != nil {
		return nil
	}
	refIDs := make(map[int64]bool)
	if oid, ok := store.ParseOutboundTagID(rs.DefaultOutbound); ok {
		refIDs[oid] = true
	}
	for _, r := range rules {
		if r.Enabled {
			if oid, ok := store.ParseOutboundTagID(r.Outbound); ok {
				refIDs[oid] = true
			}
		}
	}
	for oid := range refIDs {
		childOb, ok := outboundsMap[oid]
		if !ok || childOb.Type != wire.OutboundTypeNode {
			continue
		}
		if err := checkOutboundLoop(ctx, st, inb.NodeID, childOb, nextVisited, outboundsMap); err != nil {
			return err
		}
	}
	return nil
}

func expandNodeOutboundSettings(ctx context.Context, st *store.Store, ob store.Outbound) (json.RawMessage, error) {
	if ob.TargetInboundID == nil || *ob.TargetInboundID <= 0 {
		return nil, errors.New("target_inbound_id is required")
	}
	if ob.ViaUserID == nil || *ob.ViaUserID <= 0 {
		return nil, errors.New("via_user_id is required")
	}
	inb, err := st.GetInbound(ctx, *ob.TargetInboundID)
	if err != nil {
		return nil, fmt.Errorf("get target inbound %d: %w", *ob.TargetInboundID, err)
	}
	targetNode, err := st.GetNode(ctx, inb.NodeID)
	if err != nil {
		return nil, fmt.Errorf("get target node %d: %w", inb.NodeID, err)
	}
	if strings.TrimSpace(targetNode.Address) == "" {
		return nil, fmt.Errorf("target node %d has empty address", inb.NodeID)
	}
	viaUser, err := st.GetUser(ctx, *ob.ViaUserID)
	if err != nil {
		return nil, fmt.Errorf("get via user %d: %w", *ob.ViaUserID, err)
	}

	out := wire.NodeOutboundSettings{
		Protocol: inb.Protocol,
		Server:   targetNode.Address,
		Port:     inb.EffectivePublicPort(),
	}

	defaultTLSServer := targetNode.Address
	if customSN := store.ExtractTLSServerNameFromSettings(inb.Protocol, inb.SettingsJSON); customSN != "" {
		defaultTLSServer = customSN
	}

	switch inb.Protocol {
	case wire.ProtoVLESS:
		var s wire.VLESSSettings
		if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil {
			return nil, fmt.Errorf("decode vless inbound settings: %w", err)
		}
		out.UUID = viaUser.UUID
		out.Flow = s.Flow
		out.Transport = s.Transport
		sec, err := toClientSecurity(s.Security, defaultTLSServer)
		if err != nil {
			return nil, err
		}
		out.Security = sec

	case wire.ProtoTrojan:
		var s wire.TrojanSettings
		if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil {
			return nil, fmt.Errorf("decode trojan inbound settings: %w", err)
		}
		out.Password = viaUser.UUID
		out.Transport = s.Transport
		sec, err := toClientSecurity(s.Security, defaultTLSServer)
		if err != nil {
			return nil, err
		}
		out.Security = sec

	case wire.ProtoVMess:
		var s wire.VMessSettings
		if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil {
			return nil, fmt.Errorf("decode vmess inbound settings: %w", err)
		}
		out.UUID = viaUser.UUID
		out.Transport = s.Transport
		sec, err := toClientSecurity(s.Security, defaultTLSServer)
		if err != nil {
			return nil, err
		}
		out.Security = sec

	case wire.ProtoShadowsocks:
		var s wire.ShadowsocksSettings
		if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil {
			return nil, fmt.Errorf("decode shadowsocks inbound settings: %w", err)
		}
		out.Method = s.Method
		out.Password = viaUser.SSKey

	case wire.ProtoSS2022:
		var s wire.SS2022Settings
		if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil {
			return nil, fmt.Errorf("decode ss2022 inbound settings: %w", err)
		}
		if s.Method == "2022-blake3-chacha20-poly1305" {
			return nil, errors.New("ss2022 chacha20 is not supported as node outbound")
		}
		userKey, err := DeriveSS2022UserKey(viaUser.SSKey, s.Method)
		if err != nil {
			return nil, err
		}
		out.Method = s.Method
		out.Password = s.ServerKey + ":" + userKey

	default:
		return nil, fmt.Errorf("protocol %q is not supported as node outbound", inb.Protocol)
	}

	b, err := json.Marshal(out)
	return b, err
}

func toClientSecurity(sec wire.SecuritySettings, defaultServer string) (wire.ClientSecurity, error) {
	cs := wire.ClientSecurity{
		Type: sec.Type,
	}
	if cs.Type == "" {
		cs.Type = "none"
	}
	switch cs.Type {
	case "none":
		return cs, nil
	case "tls":
		cs.ServerName = defaultServer
		cs.ALPN = append([]string(nil), sec.ALPN...)
		cs.Fingerprint = "chrome"
		if pin := selfSignedCertSHA256Hex(sec.CertPEM); pin != "" {
			cs.PinnedCertSHA256 = pin
		}
		return cs, nil
	case "reality":
		if sec.Reality == nil {
			return cs, errors.New("missing reality settings on target inbound")
		}
		priv, err := base64.RawURLEncoding.DecodeString(sec.Reality.PrivateKey)
		if err != nil || len(priv) != 32 {
			return cs, errors.New("invalid reality private_key on target inbound")
		}
		pub, err := curve25519.X25519(priv, curve25519.Basepoint)
		if err != nil {
			return cs, fmt.Errorf("derive reality public key: %w", err)
		}
		cs.PublicKey = base64.RawURLEncoding.EncodeToString(pub)
		if len(sec.Reality.ServerNames) > 0 {
			cs.ServerName = sec.Reality.ServerNames[0]
		}
		if len(sec.Reality.ShortIDs) > 0 {
			cs.ShortID = sec.Reality.ShortIDs[0]
		}
		cs.Fingerprint = "chrome"
		return cs, nil
	default:
		return cs, fmt.Errorf("unsupported security type %q", cs.Type)
	}
}

// selfSignedCertSHA256Hex 检查 PEM 证书的叶子证书是否为自签；若是则返回其 DER 的 SHA-256 hex。
func selfSignedCertSHA256Hex(certPEM string) string {
	if certPEM == "" {
		return ""
	}
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignatureFrom(cert) != nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}
