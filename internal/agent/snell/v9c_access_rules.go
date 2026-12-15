package snell

import (
	"context"
	"fmt"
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
		if err := m.audit.SetAccessRules(ctx, apply); err != nil {
			m.log.Warn("apply snell access rules failed", "err", err)
		}
	}
}

// SniffStatus 返回当前 Snell 透明协议识别的支持能力与运行状态（N11）。
func (m *Manager) SniffStatus() *wire.SnellSniffStatus {
	if m == nil || m.audit == nil {
		return nil
	}
	return m.audit.SniffStatus()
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

func (c *AuditController) SetAccessRules(ctx context.Context, apply wire.AccessRulesApply) error {
	c.nftMu.Lock()
	defer c.nftMu.Unlock()

	compiled := router.CompileAccessRules(apply)

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	hasActive := len(c.bindings) > 0
	if !hasActive {
		c.rawRules = apply
		c.accessRules.Store(compiled)
		c.policyGen.Add(1)
		c.mu.Unlock()
		return nil
	}

	needAny := false
	for _, b := range c.bindings {
		if userNeedsProtocolSniff(apply, b.UserID) {
			needAny = true
			break
		}
	}

	curSniffer := c.sniffer
	var newSniffer *snellSniffer
	var targetPorts auditNFTSniffConfig
	var degradeReason string

	if needAny {
		if curSniffer != nil {
			targetPorts = curSniffer.Ports()
			degradeReason = curSniffer.UDPDegradeReason()
		} else {
			if !c.sniffProbed {
				c.sniffCapOK, c.sniffUDPOK = ProbeSnellSniffCapabilities(c.log)
				c.sniffProbed = true
			}
			if c.sniffCapOK {
				sn, deg, err := startSnellSniffer(c, c.sniffUDPOK, c.dataDir, c.log)
				if err != nil {
					msg := "snell protocol sniffer start failed: " + err.Error()
					c.log.Warn(msg)
					degradeReason = msg
				} else {
					newSniffer = sn
					targetPorts = sn.Ports()
					degradeReason = deg
				}
			}
		}
	}

	nftRules := c.buildAuditNFTRulesWithLocked(c.bindings, c.dnsProxies, apply, targetPorts)
	c.mu.Unlock()

	// N02：先提交 nft，失败时保留上一份完整可用状态并回滚本次新建的 sniffer
	if err := syncAuditNFT(ctx, nftRules, targetPorts); err != nil {
		c.log.Warn("snell audit nft sync on access rules failed; preserving previous state", "err", err)
		if newSniffer != nil {
			newSniffer.Close(ctx, true)
		}
		c.mu.Lock()
		c.sniffLastErr = "nft sync failed: " + err.Error()
		c.mu.Unlock()
		return err
	}

	var stopOld *snellSniffer
	c.mu.Lock()
	c.hadAuditNFT = true
	c.rawRules = apply
	c.accessRules.Store(compiled)
	c.policyGen.Add(1)
	if needAny {
		if newSniffer != nil {
			c.sniffer = newSniffer
		}
		c.sniffLastErr = degradeReason
	} else {
		stopOld = c.sniffer
		c.sniffer = nil
		c.sniffLastErr = ""
	}
	c.mu.Unlock()

	// N02：仅在 nft 确认不再重定向后才关闭旧监听与清理精确路由
	if stopOld != nil {
		stopOld.Close(ctx, true)
	}
	return nil
}

func (c *AuditController) bindingByUID(uid uint32) (auditUserBinding, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, b := range c.bindings {
		if b.Slot.UID == uid {
			return b, true
		}
	}
	return auditUserBinding{}, false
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
			case wire.AccessRuleMatchDomain, wire.AccessRuleMatchDomainSuffix, wire.AccessRuleMatchDomainKeyword, wire.AccessRuleMatchDomainRegex:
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
					Source:      c.resolveSource(b.Tag, b.UserID, now),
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

func (c *AuditController) buildAuditNFTRulesWithLocked(
	bindings map[uint32]auditUserBinding,
	proxies map[uint32]*UserDNSProxy,
	rawRules wire.AccessRulesApply,
	portsCfg auditNFTSniffConfig,
) []auditNFTRule {
	out := make([]auditNFTRule, 0, len(bindings))
	for slot, b := range bindings {
		fbPort := 0
		if p := proxies[slot]; p != nil {
			fbPort = p.FallbackPort()
		}
		var v4CIDRs, v6CIDRs, ports []string
		for _, r := range rawRules.Rules {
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
		needSniff := userNeedsProtocolSniff(rawRules, b.UserID)
		out = append(out, auditNFTRule{
			UID:          b.Slot.UID,
			CTMark:       b.Slot.CTMark,
			DNSIP:        b.Slot.DNSIP,
			FallbackPort: fbPort,
			BlockCIDRsV4: mergeOverlappingCIDRs(v4CIDRs),
			BlockCIDRsV6: mergeOverlappingCIDRs(v6CIDRs),
			BlockPorts:   mergeOverlappingPorts(ports),
			SniffTCP:     needSniff && portsCfg.hasTCP(),
			SniffUDP:     needSniff && portsCfg.hasUDP(),
		})
	}
	return out
}

// mergeOverlappingCIDRs 去除被更宽前缀覆盖的子前缀与重复项，避免 nftables 匿名集合报 conflicting intervals。
func mergeOverlappingCIDRs(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	prefixes := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if p, err := netip.ParsePrefix(s); err == nil {
			a := p.Addr().Unmap()
			bits := p.Bits()
			if p.Addr().Is4In6() {
				bits -= 96
				if bits < 0 {
					bits = 0
				}
			}
			prefixes = append(prefixes, netip.PrefixFrom(a, bits).Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if prefixes[i].Bits() != prefixes[j].Bits() {
			return prefixes[i].Bits() < prefixes[j].Bits()
		}
		return prefixes[i].Addr().Less(prefixes[j].Addr())
	})
	kept := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		covered := false
		for _, k := range kept {
			if k.Bits() <= p.Bits() && k.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			kept = append(kept, p)
		}
	}
	out := make([]string, 0, len(kept))
	for _, k := range kept {
		if k.IsSingleIP() {
			out = append(out, k.Addr().String())
		} else {
			out = append(out, k.String())
		}
	}
	return out
}

// mergeOverlappingPorts 合并重叠或相邻的端口与端口段，避免 nftables 匿名集合报 conflicting intervals。
func mergeOverlappingPorts(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	type portRange struct{ start, end int }
	ranges := make([]portRange, 0, len(raw))
	for _, s := range raw {
		clean, ok := sanitizeNFTPortSpec(s)
		if !ok {
			continue
		}
		if idx := strings.IndexByte(clean, '-'); idx >= 0 {
			a, err1 := strconv.Atoi(clean[:idx])
			b, err2 := strconv.Atoi(clean[idx+1:])
			if err1 == nil && err2 == nil && a > 0 && b >= a {
				ranges = append(ranges, portRange{start: a, end: b})
			}
		} else if p, err := strconv.Atoi(clean); err == nil && p > 0 {
			ranges = append(ranges, portRange{start: p, end: p})
		}
	}
	if len(ranges) == 0 {
		return nil
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start != ranges[j].start {
			return ranges[i].start < ranges[j].start
		}
		return ranges[i].end < ranges[j].end
	})
	merged := []portRange{ranges[0]}
	for _, r := range ranges[1:] {
		last := &merged[len(merged)-1]
		if r.start <= last.end+1 {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			merged = append(merged, r)
		}
	}
	out := make([]string, 0, len(merged))
	for _, r := range merged {
		if r.start == r.end {
			out = append(out, strconv.Itoa(r.start))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", r.start, r.end))
		}
	}
	return out
}
