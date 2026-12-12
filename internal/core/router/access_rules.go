package router

import (
	"fmt"
	"net/netip"
	"strings"

	"zproxy/internal/wire"
)

type accessPortRange = portRange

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
	revision        int64
	rules           []compiledAccessRule
	needDomainSniff bool
	needProtoSniff  bool
	hasIPCIDR       bool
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
			out.needDomainSniff = true
		case wire.AccessRuleMatchProtocol:
			if cr.pattern == "" {
				continue
			}
			out.needProtoSniff = true
		case wire.AccessRuleMatchIPCIDR:
			pfx, err := parseAccessIPCIDR(sp.Pattern)
			if err != nil {
				continue
			}
			cr.prefix = pfx
			cr.hasPfx = true
			out.hasIPCIDR = true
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
	out, err := parsePortRangeList(raw)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty port expression")
	}
	return out, nil
}

func (c *CompiledAccessRules) NeedsSniff() bool {
	return c != nil && (c.needDomainSniff || c.needProtoSniff)
}

// NeedsSniffForDest 判断针对当前目标（是否为 IP）是否需要执行首包嗅探（C-02）：
// 协议规则始终需要嗅探；存在域名规则时仅在目标为 IP（无原始域名）时嗅探，
// 原始目标已是域名时直接用原始域名匹配，避免与 SOCKS5 延迟应答（M25）冲突及拖慢服务端先发协议。
func (c *CompiledAccessRules) NeedsSniffForDest(isIP bool) bool {
	if c == nil {
		return false
	}
	return c.needProtoSniff || (isIP && c.needDomainSniff)
}

// HasIPCIDR 返回规则表中是否存在任意 ip_cidr 规则；为 false 时解析后 IP 复查零开销（M17）。
func (c *CompiledAccessRules) HasIPCIDR() bool {
	return c != nil && c.hasIPCIDR
}

// MatchIPCIDR 仅针对 ip_cidr 类型规则做解析后目标 IP 复查（M17）。
func (c *CompiledAccessRules) MatchIPCIDR(userID int64, ipStr string) (wire.AccessRuleSpec, bool) {
	if c == nil || !c.hasIPCIDR || ipStr == "" {
		return wire.AccessRuleSpec{}, false
	}
	a, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return wire.AccessRuleSpec{}, false
	}
	addr := a.Unmap()
	for i := range c.rules {
		r := &c.rules[i]
		if r.spec.MatchType != wire.AccessRuleMatchIPCIDR || !r.hasPfx {
			continue
		}
		if !r.spec.AllUsers && (userID <= 0 || !r.users[userID]) {
			continue
		}
		if r.prefix.Contains(addr) {
			return r.spec, true
		}
	}
	return wire.AccessRuleSpec{}, false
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
			if port >= pr.lo && port <= pr.hi {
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
