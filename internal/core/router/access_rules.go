package router

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"zproxy/internal/wire"
)

type accessPortRange struct {
	start uint16
	end   uint16
}

type compiledAccessRule struct {
	spec     wire.AccessRuleSpec
	users    map[int64]bool
	pattern  string // lowercased / trimmed
	prefix   netip.Prefix
	hasPfx   bool
	ports    []accessPortRange
}

// CompiledAccessRules 是预编译好的 V9C 访问控制规则表（只读不可变，通过 atomic.Pointer 热替换）。
type CompiledAccessRules struct {
	revision   int64
	rules      []compiledAccessRule
	needSniff  bool
}

// CompileAccessRules 将主控下发的 AccessRulesApply 编译为高效匹配表。
func CompileAccessRules(apply wire.AccessRulesApply) *CompiledAccessRules {
	if len(apply.Rules) == 0 {
		return nil
	}
	out := &CompiledAccessRules{
		revision: apply.Revision,
		rules:    make([]compiledAccessRule, 0, len(apply.Rules)),
	}
	for _, sp := range apply.Rules {
		cr := compiledAccessRule{
			spec:    sp,
			pattern: strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sp.Pattern)), "."),
		}
		if !sp.AllUsers {
			cr.users = make(map[int64]bool, len(sp.UserIDs))
			for _, uid := range sp.UserIDs {
				cr.users[uid] = true
			}
		}
		switch sp.MatchType {
		case wire.AccessRuleMatchDomain, wire.AccessRuleMatchDomainSuffix, wire.AccessRuleMatchDomainKeyword:
			if cr.pattern == "" {
				continue
			}
			out.needSniff = true
		case wire.AccessRuleMatchProtocol:
			if cr.pattern == "" {
				continue
			}
			out.needSniff = true
		case wire.AccessRuleMatchIPCIDR:
			pfx, err := parseAccessIPCIDR(sp.Pattern)
			if err != nil {
				continue
			}
			cr.prefix = pfx
			cr.hasPfx = true
		case wire.AccessRuleMatchPort:
			prs, err := ParseAccessPortRanges(sp.Pattern)
			if err != nil || len(prs) == 0 {
				continue
			}
			cr.ports = prs
		default:
			continue
		}
		out.rules = append(out.rules, cr)
	}
	if len(out.rules) == 0 {
		return nil
	}
	return out
}

func parseAccessIPCIDR(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid ip_cidr %q", raw)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// ParseAccessPortRanges 解析端口表达式（如 "25,465,587" 或 "6881-6889"）。
func ParseAccessPortRanges(raw string) ([]accessPortRange, error) {
	var out []accessPortRange
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx := strings.IndexByte(part, '-'); idx >= 0 {
			a, err1 := strconv.Atoi(strings.TrimSpace(part[:idx]))
			b, err2 := strconv.Atoi(strings.TrimSpace(part[idx+1:]))
			if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			out = append(out, accessPortRange{start: uint16(a), end: uint16(b)})
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", part)
			}
			out = append(out, accessPortRange{start: uint16(p), end: uint16(p)})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty port expression")
	}
	return out, nil
}

func (c *CompiledAccessRules) NeedsSniff() bool {
	return c != nil && c.needSniff
}

// Match 按优先级顺序匹配第一条命中该用户的规则。
func (c *CompiledAccessRules) Match(userID int64, domain, ipStr string, port uint16, sniffedProto string) (wire.AccessRuleSpec, bool) {
	if c == nil || len(c.rules) == 0 {
		return wire.AccessRuleSpec{}, false
	}
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	proto := strings.ToLower(strings.TrimSpace(sniffedProto))
	var addr netip.Addr
	var hasAddr bool
	if ipStr != "" {
		if a, err := netip.ParseAddr(strings.TrimSpace(ipStr)); err == nil {
			addr = a.Unmap()
			hasAddr = true
		}
	} else if dom != "" {
		if a, err := netip.ParseAddr(dom); err == nil {
			addr = a.Unmap()
			hasAddr = true
			dom = ""
		}
	}

	for i := range c.rules {
		r := &c.rules[i]
		if !r.spec.AllUsers && (userID <= 0 || !r.users[userID]) {
			continue
		}
		if r.matches(dom, addr, hasAddr, port, proto) {
			return r.spec, true
		}
	}
	return wire.AccessRuleSpec{}, false
}

func (r *compiledAccessRule) matches(dom string, addr netip.Addr, hasAddr bool, port uint16, proto string) bool {
	switch r.spec.MatchType {
	case wire.AccessRuleMatchDomain:
		return dom != "" && dom == r.pattern
	case wire.AccessRuleMatchDomainSuffix:
		return dom != "" && (dom == r.pattern || strings.HasSuffix(dom, "."+r.pattern))
	case wire.AccessRuleMatchDomainKeyword:
		return dom != "" && strings.Contains(dom, r.pattern)
	case wire.AccessRuleMatchIPCIDR:
		return r.hasPfx && hasAddr && r.prefix.Contains(addr)
	case wire.AccessRuleMatchPort:
		if port == 0 {
			return false
		}
		for _, pr := range r.ports {
			if port >= pr.start && port <= pr.end {
				return true
			}
		}
		return false
	case wire.AccessRuleMatchProtocol:
		return proto != "" && proto == r.pattern
	default:
		return false
	}
}

// MatchSingleAccessRule 供主控「测试匹配」接口复用完全一致的匹配语义。
func MatchSingleAccessRule(spec wire.AccessRuleSpec, host, ipStr string, port uint16, proto string) bool {
	compiled := CompileAccessRules(wire.AccessRulesApply{
		Rules: []wire.AccessRuleSpec{{
			ID:        spec.ID,
			Name:      spec.Name,
			MatchType: spec.MatchType,
			Pattern:   spec.Pattern,
			Action:    spec.Action,
			Priority:  spec.Priority,
			AllUsers:  true,
		}},
	})
	if compiled == nil {
		return false
	}
	_, ok := compiled.Match(0, host, ipStr, port, proto)
	return ok
}
