package routing

import (
	"fmt"
	"strings"

	"zproxy/internal/wire"
)

func normalizeDomainStrategy(raw string) (string, error) {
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

func normalizeDomainStrategyCompat(raw string) string {
	norm, err := NormalizeDomainStrategy(raw)
	if err != nil {
		return strings.TrimSpace(raw)
	}
	return norm
}
