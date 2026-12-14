package routing

import (
	"fmt"
	"strings"

	"zproxy/internal/wire"
)

// NormalizeDomainStrategy 校验并规范化出站 domain_strategy（B05）：
// 统一使用 wire/内核枚举（""、ipv4_only、ipv6_only、prefer_v4、prefer_v6），
// 同时兼容转换历史前端遗留值（AsIs -> ""、UseIPv4 -> prefer_v4、UseIPv6 -> prefer_v6）。
func NormalizeDomainStrategy(raw string) (string, error) {
	switch strings.TrimSpace(raw) {
	case "", "AsIs", "as_is":
		return wire.DomainStrategyAsIs, nil
	case wire.DomainStrategyIPv4Only:
		return wire.DomainStrategyIPv4Only, nil
	case wire.DomainStrategyIPv6Only:
		return wire.DomainStrategyIPv6Only, nil
	case wire.DomainStrategyPreferV4, "UseIPv4":
		return wire.DomainStrategyPreferV4, nil
	case wire.DomainStrategyPreferV6, "UseIPv6":
		return wire.DomainStrategyPreferV6, nil
	default:
		return "", fmt.Errorf("invalid domain_strategy %q: must be one of ipv4_only, ipv6_only, prefer_v4, prefer_v6", raw)
	}
}

// NormalizeDomainStrategyCompat 对历史已落库值做尽力兼容转换，未知值原样返回。
func NormalizeDomainStrategyCompat(raw string) string {
	norm, err := NormalizeDomainStrategy(raw)
	if err != nil {
		return strings.TrimSpace(raw)
	}
	return norm
}
