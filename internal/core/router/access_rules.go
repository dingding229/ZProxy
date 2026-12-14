package router

import (
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"strings"

	"zproxy/internal/wire"
)

const MaxAccessDomainRegexLen = 2048

// CompileAccessDomainRegex 校验并编译 domain_regex（Go RE2，不区分大小写）。
func CompileAccessDomainRegex(pattern string) (*regexp.Regexp, error) {
	trimmed := strings.TrimSpace(pattern)
	if trimmed == "" {
		return nil, fmt.Errorf("正则表达式不能为空")
	}
	if len(trimmed) > MaxAccessDomainRegexLen {
		return nil, fmt.Errorf("正则表达式长度不能超过 %d 个字符", MaxAccessDomainRegexLen)
	}
	re, err := regexp.Compile("(?i)" + trimmed)
	if err != nil {
		return nil, fmt.Errorf("无效的正则表达式（Go RE2 语法）：%w", err)
	}
	return re, nil
}

type accessPortRange = portRange

type compiledAccessRule struct {
	spec    wire.AccessRuleSpec
	users   map[int64]bool
	pattern string // lowercased / trimmed
	re      *regexp.Regexp
	prefix  netip.Prefix
	hasPfx  bool
	ports   []accessPortRange
}

// CompiledAccessRules 是预编译好的 V9C 访问控制规则表（只读不可变，通过 atomic.Pointer 热替换）。
type CompiledAccessRules struct {
	revision        int64
	rules           []compiledAccessRule
	needDomainSniff bool
	needProtoSniff  bool
	hasIPCIDR       bool
	hasGlobalIPCIDR bool
	ipCIDRUsers     map[int64]bool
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
		case wire.AccessRuleMatchDomainRegex:
			re, err := CompileAccessDomainRegex(sp.Pattern)
			if err != nil {
				slog.Warn("skipping invalid domain_regex access rule", "rule_id", sp.ID, "rule_name", sp.Name, "err", err)
				continue
			}
			cr.re = re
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
			if sp.AllUsers {
				out.hasGlobalIPCIDR = true
			} else if len(sp.UserIDs) > 0 {
				if out.ipCIDRUsers == nil {
					out.ipCIDRUsers = make(map[int64]bool, len(sp.UserIDs))
				}
				for _, uid := range sp.UserIDs {
					out.ipCIDRUsers[uid] = true
				}
			}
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
		p = p.Masked()
		if p.Addr().Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			return netip.PrefixFrom(p.Addr().Unmap(), bits).Masked(), nil
		}
		return p, nil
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

// HasProtocolRules 返回规则表中是否存在显式协议访问规则（R2-11：端口启发式不得覆盖显式协议规则）。
func (c *CompiledAccessRules) HasProtocolRules() bool {
	return c != nil && c.needProtoSniff
}

// NeedsSniffForDest 判断在默认严格模式下针对当前目标（是否为 IP）是否需要执行首包嗅探（M26）。
func (c *CompiledAccessRules) NeedsSniffForDest(isIP bool) bool {
	return c.NeedsSniffForDestMode(isIP, true)
}

// NeedsSniffForDestMode 按访问控制模式判断是否需要首包嗅探（R2-11）：
//   - 协议规则始终需要嗅探；
//   - 严格模式（strict=true）：只要存在域名规则，无论目标是 IP 还是域名都执行嗅探核验应用层身份（M26）；
//   - 远端 DNS 兼容模式（strict=false）：域名规则仅在目标为 IP 时嗅探。
func (c *CompiledAccessRules) NeedsSniffForDestMode(isIP bool, strict bool) bool {
	if c == nil {
		return false
	}
	if strict {
		return c.needProtoSniff || c.needDomainSniff
	}
	return c.needProtoSniff || (isIP && c.needDomainSniff)
}

// HasIPCIDR 返回规则表中是否存在任意 ip_cidr 规则；为 false 时解析后 IP 复查零开销（M17）。
func (c *CompiledAccessRules) HasIPCIDR() bool {
	return c != nil && c.hasIPCIDR
}

// HasIPCIDRForUser 返回针对指定用户是否存在适用的 ip_cidr 规则（全局或定向到该用户），
// 避免其他无 ip_cidr 规则的用户被强迫本地解析域名（CORE-06）。
func (c *CompiledAccessRules) HasIPCIDRForUser(userID int64) bool {
	if c == nil || !c.hasIPCIDR {
		return false
	}
	if c.hasGlobalIPCIDR {
		return true
	}
	return userID > 0 && c.ipCIDRUsers[userID]
}

// MatchPreSniffBlock 在首包嗅探前对已知的原始目标（域名/IP/端口）做安全的前置阻断判定（CORE-07）：
// 仅当在命中该 block 规则之前不存在针对该用户的更高优先级 protocol=allow 规则时才返回命中，
// 防止跳过高优先级协议放行规则导致误拦截。
func (c *CompiledAccessRules) MatchPreSniffBlock(userID int64, domain, ipStr string, port uint16) (wire.AccessRuleSpec, bool) {
	if c == nil || len(c.rules) == 0 {
		return wire.AccessRuleSpec{}, false
	}
	dom, addr, hasAddr := normalizeAccessMatchInput(domain, ipStr)
	for i := range c.rules {
		r := &c.rules[i]
		if !r.spec.AllUsers && (userID <= 0 || !r.users[userID]) {
			continue
		}
		if r.spec.MatchType == wire.AccessRuleMatchProtocol {
			if r.spec.Action != wire.AccessRuleActionBlock {
				// 存在更高优先级的协议非阻断（如 log/allow）规则，必须等嗅探出协议后再按统一优先级判定。
				return wire.AccessRuleSpec{}, false
			}
			continue
		}
		if dom == "" && (r.spec.MatchType == wire.AccessRuleMatchDomain ||
			r.spec.MatchType == wire.AccessRuleMatchDomainSuffix ||
			r.spec.MatchType == wire.AccessRuleMatchDomainKeyword ||
			r.spec.MatchType == wire.AccessRuleMatchDomainRegex) {
			if r.spec.Action != wire.AccessRuleActionBlock {
				// FA-G-01：原始目标为 IP 时，嗅探后可能获得 SNI/Host 命中更高优先级的非阻断域名规则，
				// 因此不得提前按低优先级 port/ip_cidr 规则前置阻断。
				return wire.AccessRuleSpec{}, false
			}
			continue
		}
		if r.matches(dom, addr, hasAddr, port, "") {
			if r.spec.Action == wire.AccessRuleActionBlock {
				return r.spec, true
			}
			return wire.AccessRuleSpec{}, false
		}
	}
	return wire.AccessRuleSpec{}, false
}

func normalizeAccessMatchInput(domain, ipStr string) (dom string, addr netip.Addr, hasAddr bool) {
	dom = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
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
	return dom, addr, hasAddr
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
	dom, addr, hasAddr := normalizeAccessMatchInput(domain, ipStr)
	proto := strings.ToLower(strings.TrimSpace(sniffedProto))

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
	case wire.AccessRuleMatchDomainRegex:
		return dom != "" && r.re != nil && r.re.MatchString(dom)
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
