package subscription

import (
	"net/netip"
	"strings"
	"sync"

	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/store"
)

// NodeCountryResolver 解析节点生效的两位大写 ISO 3166-1 alpha-2 国家/地区码。
// 手动设置的 country_code 优先；否则用 IP 库识别（Address → ReportedIPv4 → ReportedIPv6）；查不到或 IP 库不可用返回空串。
type NodeCountryResolver func(node store.Node) string

// EffectiveNodeCountryCode 返回节点生效的两位大写国家/地区码：
// 优先使用管理员手动设置的 node.CountryCode（不依赖 ipgeo）；
// 否则按 Address → ReportedIPv4 → ReportedIPv6 查询 ipgeo；查不到或 ipgeo 不可用返回空串。
func EffectiveNodeCountryCode(geo *ipgeo.Service, node store.Node) string {
	if manual := strings.ToUpper(strings.TrimSpace(node.CountryCode)); manual != "" {
		if ipgeo.CountryFlagEmoji(manual) != "" {
			return manual
		}
	}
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
		code := strings.ToUpper(strings.TrimSpace(res.CountryCode))
		if code == "" {
			code = ipgeo.ResolveCountryCode(res.Country, res.Region)
		}
		if ipgeo.CountryFlagEmoji(code) != "" {
			return code
		}
	}
	return ""
}

// NewCachedNodeCountryResolver 返回带单次请求内按节点缓存的解析器，避免对同一节点重复查 IP 库。
func NewCachedNodeCountryResolver(geo *ipgeo.Service) NodeCountryResolver {
	var mu sync.Mutex
	byID := make(map[int64]string)
	byKey := make(map[string]string)

	return func(node store.Node) string {
		// 手动设置的地区码直接返回，无需查 IP 库也不受缓存键冲突影响。
		if manual := strings.ToUpper(strings.TrimSpace(node.CountryCode)); manual != "" {
			if ipgeo.CountryFlagEmoji(manual) != "" {
				return manual
			}
		}
		if geo == nil {
			return ""
		}

		mu.Lock()
		if node.ID > 0 {
			if cached, ok := byID[node.ID]; ok {
				mu.Unlock()
				return cached
			}
		} else {
			key := node.Address + "\x00" + node.ReportedIPv4 + "\x00" + node.ReportedIPv6
			if cached, ok := byKey[key]; ok {
				mu.Unlock()
				return cached
			}
		}
		mu.Unlock()

		code := EffectiveNodeCountryCode(geo, node)

		mu.Lock()
		if node.ID > 0 {
			byID[node.ID] = code
		} else {
			key := node.Address + "\x00" + node.ReportedIPv4 + "\x00" + node.ReportedIPv6
			byKey[key] = code
		}
		mu.Unlock()
		return code
	}
}

func resolveNodeCountryCode(resolver NodeCountryResolver, node store.Node) string {
	if resolver != nil {
		return resolver(node)
	}
	return EffectiveNodeCountryCode(nil, node)
}
