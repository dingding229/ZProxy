package subscription

import "strings"

// AllTargets 返回 GET /api/subscription/targets 的完整目标清单。
func AllTargets() []TargetInfo {
	return []TargetInfo{
		{Name: string(TargetURI), DisplayName: "通用 URI (Base64)", Implemented: true},
		{Name: string(TargetV2Ray), DisplayName: "v2rayN / v2rayNG", Implemented: true},
		{Name: string(TargetShadowrocket), DisplayName: "Shadowrocket", Implemented: true},
		{Name: string(TargetClash), DisplayName: "Clash Meta / mihomo", Implemented: true},
		{Name: string(TargetMihomo), DisplayName: "mihomo", Implemented: true},
		{Name: string(TargetStash), DisplayName: "Stash", Implemented: true},
		{Name: string(TargetMeowX), DisplayName: "MeowX", Implemented: true},
		{Name: string(TargetSingBox), DisplayName: "sing-box", Implemented: true},
		{Name: string(TargetHiddify), DisplayName: "Hiddify", Implemented: true},
		{Name: string(TargetSurge), DisplayName: "Surge 6", Implemented: true},
		{Name: string(TargetQX), DisplayName: "Quantumult X", Implemented: false},
		{Name: string(TargetLoon), DisplayName: "Loon", Implemented: false},
		{Name: string(TargetEgern), DisplayName: "Egern", Implemented: false},
	}
}

// ParseTarget 将查询参数解析为规范化的 Target（不区分大小写）。
func ParseTarget(raw string) (Target, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "uri", "base64":
		return TargetURI, true
	case "v2ray", "v2rayn", "v2rayng", "xray":
		return TargetV2Ray, true
	case "shadowrocket":
		return TargetShadowrocket, true
	case "clash", "clashmeta", "clash.meta":
		return TargetClash, true
	case "mihomo":
		return TargetMihomo, true
	case "stash":
		return TargetStash, true
	case "meowx", "meowc":
		return TargetMeowX, true
	case "singbox", "sing-box":
		return TargetSingBox, true
	case "hiddify":
		return TargetHiddify, true
	case "surge":
		return TargetSurge, true
	case "qx", "quanx", "quantumult", "quantumultx", "quantumult-x":
		return TargetQX, true
	case "loon":
		return TargetLoon, true
	case "egern":
		return TargetEgern, true
	default:
		return "", false
	}
}

// DetectTarget 按 docs/design/client-matrix.md §2.2 的严格顺序识别目标客户端。
// 优先级：?target= > ?flag= > User-Agent 规则（专有到通用）> 兜底 uri。
func DetectTarget(queryTarget, queryFlag, userAgent string) Target {
	if queryTarget != "" {
		if t, ok := ParseTarget(queryTarget); ok {
			return t
		}
	}
	if queryFlag != "" {
		if t, ok := ParseTarget(queryFlag); ok {
			return t
		}
	}

	ua := strings.ToLower(userAgent)
	if t, ok := matchProxyClientUA(ua); ok {
		return t
	}
	return TargetURI
}

// IsProxyClientUA 判断 User-Agent 是否能被识别为已知代理客户端（复用 M7 的 UA 识别规则）。
// 浏览器、聊天软件预览、curl、空 UA 等返回 false。
func IsProxyClientUA(userAgent string) bool {
	_, ok := matchProxyClientUA(strings.ToLower(userAgent))
	return ok
}

func matchProxyClientUA(ua string) (Target, bool) {
	switch {
	case strings.Contains(ua, "meowx") || strings.Contains(ua, "meowc"):
		return TargetMeowX, true
	case strings.Contains(ua, "stash"):
		return TargetStash, true
	case strings.Contains(ua, "hiddify"):
		return TargetHiddify, true
	case strings.Contains(ua, "surge"):
		return TargetSurge, true
	case strings.Contains(ua, "quantumult"):
		return TargetQX, true
	case strings.Contains(ua, "loon"):
		return TargetLoon, true
	case strings.Contains(ua, "egern"):
		return TargetEgern, true
	case strings.Contains(ua, "shadowrocket"):
		return TargetShadowrocket, true
	case strings.Contains(ua, "sing-box") ||
		hasUAToken(ua, "sfi") ||
		hasUAToken(ua, "sfa") ||
		hasUAToken(ua, "sfm"):
		return TargetSingBox, true
	case strings.Contains(ua, "v2rayn") || strings.Contains(ua, "v2rayng"):
		return TargetURI, true
	case strings.Contains(ua, "clash") || strings.Contains(ua, "mihomo") || strings.Contains(ua, "flclash"):
		return TargetClash, true
	default:
		return "", false
	}
}

// hasUAToken 匹配独立的 UA 产品标识（如 "sfi/1.10"、"sfa 1.9"），避免误命中包含子串的普通词（如 "safari"、"satisfi..."）。
func hasUAToken(lowerUA, token string) bool {
	idx := 0
	for {
		pos := strings.Index(lowerUA[idx:], token)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(token)
		leftOK := start == 0 || !isAlphaNum(lowerUA[start-1])
		rightOK := end == len(lowerUA) || !isAlphaNum(lowerUA[end])
		if leftOK && rightOK {
			return true
		}
		idx = start + 1
	}
}

func isAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// ResolveEffectiveTarget 将未实现的 target（qx/loon/egern）回退为 uri，并返回 fallback 标识。
func ResolveEffectiveTarget(t Target) (effective Target, fallback string) {
	switch t {
	case TargetQX, TargetLoon, TargetEgern:
		return TargetURI, string(TargetURI)
	case "":
		return TargetURI, ""
	default:
		return t, ""
	}
}
