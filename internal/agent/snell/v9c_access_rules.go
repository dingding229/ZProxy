package snell

import (
	"context"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/agent/accesslog"
	"zproxy/internal/core/router"
	"zproxy/internal/wire"
)

// ApplyAccessRules 将主控下发的 V9C 访问控制规则同步到 Snell 审计控制器（DNS NXDOMAIN + nft IP/端口拦截）。
func (m *Manager) ApplyAccessRules(ctx context.Context, apply wire.AccessRulesApply) {
	if m.audit != nil {
		m.audit.SetAccessRules(ctx, apply)
	}
}

// SetOnAccessRuleHit 注册 Snell 访问规则命中回调。
func (m *Manager) SetOnAccessRuleHit(fn func(wire.AccessRuleHit)) {
	if m.audit != nil {
		m.audit.SetOnRuleHit(fn)
	}
}

func (c *AuditController) SetOnRuleHit(fn func(wire.AccessRuleHit)) {
	if fn != nil {
		c.onRuleHit.Store(&fn)
	} else {
		c.onRuleHit.Store(nil)
	}
}

func (c *AuditController) emitHit(hit wire.AccessRuleHit) {
	if fn := c.onRuleHit.Load(); fn != nil && *fn != nil {
		(*fn)(hit)
	}
}

func (c *AuditController) SetAccessRules(ctx context.Context, apply wire.AccessRulesApply) {
	c.accessRules.Store(router.CompileAccessRules(apply))
	c.nftMu.Lock()
	defer c.nftMu.Unlock()

	c.mu.Lock()
	c.rawRules = apply
	hasActive := len(c.bindings) > 0 && !c.closed
	var nftRules []auditNFTRule
	if hasActive {
		nftRules = c.buildAuditNFTRulesLocked()
	}
	c.mu.Unlock()
	if hasActive {
		if err := syncAuditNFT(ctx, nftRules); err != nil {
			c.log.Warn("snell audit nft sync on access rules failed", "err", err)
		}
	}
}

func (c *AuditController) buildDNSHooks(b auditUserBinding) userDNSHooks {
	return userDNSHooks{
		domainCheck: func(qname string) (wire.AccessRuleSpec, bool) {
			ar := c.accessRules.Load()
			if ar == nil {
				return wire.AccessRuleSpec{}, false
			}
			rule, hit := ar.Match(b.UserID, qname, "", 0, "")
			if !hit {
				return wire.AccessRuleSpec{}, false
			}
			switch rule.MatchType {
			case wire.AccessRuleMatchDomain, wire.AccessRuleMatchDomainSuffix, wire.AccessRuleMatchDomainKeyword:
				return rule, true
			default:
				return wire.AccessRuleSpec{}, false
			}
		},
		onBlock: func(qname string, rule wire.AccessRuleSpec) {
			now := time.Now()
			c.mu.Lock()
			al := c.accessLog
			c.mu.Unlock()
			if al != nil {
				al.LogRecord(accesslog.Record{
					Time:        now.Format(time.RFC3339),
					Inbound:     b.Tag,
					UserID:      b.UserID,
					Destination: qname,
					Network:     "dns",
					RuleID:      rule.ID,
					Action:      wire.AccessRuleActionBlock,
				})
			}
			c.emitHit(wire.AccessRuleHit{
				RuleID:      rule.ID,
				RuleName:    rule.Name,
				UserID:      b.UserID,
				Inbound:     b.Tag,
				Destination: qname,
				Action:      wire.AccessRuleActionBlock,
				Time:        now.Unix(),
			})
		},
		onLogHit: func(qname string, rule wire.AccessRuleSpec) {
			c.emitHit(wire.AccessRuleHit{
				RuleID:      rule.ID,
				RuleName:    rule.Name,
				UserID:      b.UserID,
				Inbound:     b.Tag,
				Destination: qname,
				Action:      wire.AccessRuleActionLog,
				Time:        time.Now().Unix(),
			})
		},
	}
}

func ruleAppliesToUser(r wire.AccessRuleSpec, userID int64) bool {
	if r.AllUsers {
		return true
	}
	for _, id := range r.UserIDs {
		if id == userID {
			return true
		}
	}
	return false
}

// sanitizeNFTPortSpec 严格校验单个 nft 端口或区间（1..65535 或 start-end），作为纵深防御防止脚本注入。
func sanitizeNFTPortSpec(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, err1 := strconv.Atoi(strings.TrimSpace(lo))
		b, err2 := strconv.Atoi(strings.TrimSpace(hi))
		if err1 != nil || err2 != nil || a < 1 || a > 65535 || b < 1 || b > 65535 || a > b {
			return "", false
		}
		if a == b {
			return strconv.Itoa(a), true
		}
		return strconv.Itoa(a) + "-" + strconv.Itoa(b), true
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return "", false
	}
	return strconv.Itoa(p), true
}

func dedupSortedStrings(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func (c *AuditController) buildAuditNFTRulesLocked() []auditNFTRule {
	out := make([]auditNFTRule, 0, len(c.bindings))
	for slot, b := range c.bindings {
		fbPort := 0
		if p := c.dnsProxies[slot]; p != nil {
			fbPort = p.FallbackPort()
		}
		var v4CIDRs, v6CIDRs, ports []string
		for _, r := range c.rawRules.Rules {
			if r.Action != wire.AccessRuleActionBlock || !ruleAppliesToUser(r, b.UserID) {
				continue
			}
			switch r.MatchType {
			case wire.AccessRuleMatchIPCIDR:
				s := strings.TrimSpace(r.Pattern)
				if pfx, err := netip.ParsePrefix(s); err == nil {
					if pfx.Addr().Unmap().Is4() {
						v4CIDRs = append(v4CIDRs, pfx.Masked().String())
					} else {
						v6CIDRs = append(v6CIDRs, pfx.Masked().String())
					}
				} else if a, err := netip.ParseAddr(s); err == nil {
					a = a.Unmap()
					if a.Is4() {
						v4CIDRs = append(v4CIDRs, a.String())
					} else {
						v6CIDRs = append(v6CIDRs, a.String())
					}
				}
			case wire.AccessRuleMatchPort:
				for _, part := range strings.Split(r.Pattern, ",") {
					if clean, ok := sanitizeNFTPortSpec(part); ok {
						ports = append(ports, clean)
					}
				}
			}
		}
		out = append(out, auditNFTRule{
			UID:          b.Slot.UID,
			CTMark:       b.Slot.CTMark,
			DNSIP:        b.Slot.DNSIP,
			FallbackPort: fbPort,
			BlockCIDRsV4: dedupSortedStrings(v4CIDRs),
			BlockCIDRsV6: dedupSortedStrings(v6CIDRs),
			BlockPorts:   dedupSortedStrings(ports),
		})
	}
	return out
}
