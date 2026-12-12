package logx

import (
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
)

var sensitiveKeySubstrings = []string{
	"token",
	"password",
	"passwd",
	"secret",
	"psk",
	"private_key",
	"privatekey",
	"authorization",
	"cookie",
	"uuid",
	"api_key",
	"apikey",
	"x-amz-signature",
	"signature",
	"sig",
	"key",
}

// 预扫描敏感词提示（全小写，零分配子串匹配用）。
var sensitiveScanHints = []string{
	"token",
	"pass",
	"secret",
	"psk",
	"private",
	"auth",
	"cookie",
	"uuid",
	"key",
	"sig",
}

var (
	rePEMPrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reAnyURL        = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>\]\)]+`)
	reURLCred       = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@:]+):([^/\s@]+)@`)
	reTelegramBot   = regexp.MustCompile(`(?i)(/bot)\d+:[A-Za-z0-9_-]{8,}`)
	reBearer        = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	reBasicAuth     = regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9._~+/=-]{6,}`)
	reCookieHeader  = regexp.MustCompile(`(?i)\b((?:set-)?cookie)\s*([=:])\s*([^\r\n]+)`)
	reSubPath       = regexp.MustCompile(`(/(?:sub|s)/)([^/\s?"'&#]+)`)
	reJSONSensitive = regexp.MustCompile(`(?i)("[^"]*(?:token|password|passwd|secret|psk|private_key|privatekey|authorization|cookie|uuid|api_key|apikey|x-amz-signature|signature)[^"]*"\s*:\s*")([^"]*)(")`)
	reKVSensitive   = regexp.MustCompile(`(?i)\b([A-Za-z0-9_.-]*(?:token|password|passwd|secret|psk|private_key|privatekey|authorization|cookie|uuid|api_key|apikey|x-amz-signature|signature|sig|key))\s*([=:])\s*([^\s&;,\"'\]\)\}]+)`)
	reUUID          = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
)

// IsSensitiveKey 判断属性键名是否包含敏感词。
func IsSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	for _, sub := range sensitiveKeySubstrings {
		if sub == "sig" || sub == "key" {
			// 短词按完整段匹配，避免误伤 "monkey" / "design" / "signal"
			if k == sub || strings.HasSuffix(k, "_"+sub) || strings.HasSuffix(k, "-"+sub) || strings.HasPrefix(k, sub+"_") || strings.HasPrefix(k, sub+"-") {
				return true
			}
			continue
		}
		if strings.Contains(k, sub) {
			return true
		}
	}
	return false
}

// containsFoldASCII 零分配不区分大小写 ASCII 子串查找（needle 必须已为小写）。
func containsFoldASCII(s, needle string) bool {
	nLen := len(needle)
	if nLen == 0 {
		return true
	}
	sLen := len(s)
	if sLen < nLen {
		return false
	}
	first := needle[0]
	limit := sLen - nLen
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		match := true
		for j := 1; j < nLen; j++ {
			sc := s[i+j]
			if sc >= 'A' && sc <= 'Z' {
				sc += 'a' - 'A'
			}
			if sc != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// hasUUIDShape 零分配检测字符串中是否存在 8-4-4-4-12 UUID 形态。
func hasUUIDShape(s string) bool {
	n := len(s)
	if n < 36 {
		return false
	}
	for i := 8; i <= n-28; i++ {
		if s[i] != '-' || s[i+5] != '-' || s[i+10] != '-' || s[i+15] != '-' {
			continue
		}
		// 抽查首尾若干字符为 hex，再交由正则精确替换
		if isHexByte(s[i-8]) && isHexByte(s[i-1]) && isHexByte(s[i+1]) && isHexByte(s[i+16]) && isHexByte(s[i+27]) {
			return true
		}
	}
	return false
}

func hasSensitiveHint(s string) bool {
	for _, h := range sensitiveScanHints {
		if containsFoldASCII(s, h) {
			return true
		}
	}
	return false
}

const (
	trigColon  uint8 = 1 << iota
	trigEq
	trigAt
	trigSlash
	trigQuote
	trigHyphen
	trigB
)

var redactTriggerLUT = func() [256]uint8 {
	var t [256]uint8
	t[':'] = trigColon
	t['='] = trigEq
	t['@'] = trigAt
	t['/'] = trigSlash
	t['"'] = trigQuote
	t['-'] = trigHyphen
	t['b'] = trigB
	t['B'] = trigB
	return t
}()

// RedactString 对日志字符串、URL、错误文本中的敏感信息进行脱敏。
// 采用零分配单遍查表预扫描快路径：不含任何触发特征的普通字符串直接原样返回，不跑正则、不分配内存。
func RedactString(s string) string {
	n := len(s)
	if n == 0 {
		return s
	}

	var mask uint8
	for i := 0; i < n; i++ {
		mask |= redactTriggerLUT[s[i]]
	}
	if mask == 0 {
		return s
	}

	hasColon := mask&trigColon != 0
	hasEq := mask&trigEq != 0
	hasAt := mask&trigAt != 0
	hasSlash := mask&trigSlash != 0
	hasQuote := mask&trigQuote != 0
	hasHyphen := mask&trigHyphen != 0
	hasBearer := mask&trigB != 0 && containsFoldASCII(s, "bearer ")
	hasBasic := mask&trigB != 0 && containsFoldASCII(s, "basic ")

	// 普通消息只含少量连字符（如 "jp-tokyo-01"）且无其他触发符时快速退出
	if !hasColon && !hasEq && !hasSlash && !hasBearer && !hasBasic {
		if !hasHyphen || strings.Count(s, "-") < 4 {
			return s
		}
	}

	out := s
	if hasHyphen && strings.Contains(out, "-----BEGIN") {
		out = rePEMPrivateKey.ReplaceAllString(out, "***")
	}
	if hasAt && hasColon && hasSlash && strings.Contains(out, "://") {
		out = reURLCred.ReplaceAllString(out, "${1}***:***@")
	}
	if hasColon && hasSlash && containsFoldASCII(out, "/bot") {
		out = reTelegramBot.ReplaceAllString(out, "${1}***")
	}
	if hasBearer {
		out = reBearer.ReplaceAllString(out, "Bearer ***")
	}
	if hasBasic {
		out = reBasicAuth.ReplaceAllString(out, "Basic ***")
	}
	if hasSlash && (strings.Contains(out, "/sub/") || strings.Contains(out, "/s/")) {
		out = reSubPath.ReplaceAllString(out, "${1}***")
	}
	if (hasColon || hasEq) && hasSensitiveHint(out) {
		if containsFoldASCII(out, "cookie") {
			out = reCookieHeader.ReplaceAllString(out, "${1}${2}***")
		}
		if hasQuote && hasColon {
			out = reJSONSensitive.ReplaceAllString(out, "${1}***${3}")
		}
		out = reKVSensitive.ReplaceAllStringFunc(out, func(m string) string {
			sub := reKVSensitive.FindStringSubmatch(m)
			if len(sub) != 4 {
				return m
			}
			key, sep, val := sub[1], sub[2], sub[3]
			if strings.HasPrefix(val, "//") || val == "***" {
				return m
			}
			// 短词 key/sig 防止误伤普通英文单词（如 "monkey:1"）
			lk := strings.ToLower(key)
			if strings.HasSuffix(lk, "sig") && lk != "sig" && !strings.HasSuffix(lk, "_sig") && !strings.HasSuffix(lk, "-sig") {
				return m
			}
			if strings.HasSuffix(lk, "key") && lk != "key" && !strings.HasSuffix(lk, "_key") && !strings.HasSuffix(lk, "-key") && !strings.HasSuffix(lk, "apikey") && !strings.HasSuffix(lk, "privatekey") {
				return m
			}
			return key + sep + "***"
		})
	}
	if hasHyphen && hasUUIDShape(out) {
		out = reUUID.ReplaceAllString(out, "***")
	}
	return out
}

// StripURLSecrets 去除文本中所有 URL 的内嵌认证信息与全部查询参数（R4-L02）。
func StripURLSecrets(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return reAnyURL.ReplaceAllStringFunc(s, func(raw string) string {
		// 保留尾部标点（如 Go 错误文本中的 ": "）
		trimmed := strings.TrimRight(raw, ":,;.")
		suffix := raw[len(trimmed):]
		u, err := url.Parse(trimmed)
		if err != nil {
			out := reURLCred.ReplaceAllString(trimmed, "${1}***:***@")
			if qIdx := strings.IndexByte(out, '?'); qIdx >= 0 {
				out = out[:qIdx] + "?redacted"
			}
			return out + suffix
		}
		changed := false
		if u.User != nil {
			u.User = nil
			changed = true
		}
		if u.RawQuery != "" {
			u.RawQuery = "redacted"
			changed = true
		}
		if u.Fragment != "" && (strings.Contains(u.Fragment, "=") || hasSensitiveHint(u.Fragment)) {
			u.Fragment = ""
			changed = true
		}
		if !changed {
			return raw
		}
		return u.String() + suffix
	})
}

// SanitizeError 在错误产生或持久化前统一去除 URL 认证/查询串、脱敏敏感凭据、限长并附加分类码（R4-L02）。
func SanitizeError(category, raw string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = 512
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = RedactString(StripURLSecrets(s))
	if cat := strings.TrimSpace(category); cat != "" {
		prefix := "[" + cat + "] "
		if !strings.HasPrefix(s, "["+cat+"]") {
			s = prefix + s
		}
	}
	return TruncateUTF8(s, maxBytes)
}

// RedactURLQuery 对 URL 查询串中的敏感参数脱敏。
func RedactURLQuery(raw string) string {
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, "&")
	for i, part := range parts {
		if part == "" {
			continue
		}
		k, v, hasEq := strings.Cut(part, "=")
		decodedKey, err := url.QueryUnescape(k)
		if err != nil {
			decodedKey = k
		}
		if IsSensitiveKey(decodedKey) && hasEq && v != "" {
			parts[i] = k + "=***"
		}
	}
	return strings.Join(parts, "&")
}

// ReplaceAttr 是 logx 统一的 slog ReplaceAttr 脱敏钩子。
func ReplaceAttr(_ []string, a slog.Attr) slog.Attr {
	if IsSensitiveKey(a.Key) {
		return slog.String(a.Key, "***")
	}
	switch a.Value.Kind() {
	case slog.KindString:
		v := a.Value.String()
		if r := RedactString(v); r != v {
			return slog.String(a.Key, r)
		}
	case slog.KindAny:
		val := a.Value.Any()
		if val == nil {
			return a
		}
		return redactAnyAttr(a.Key, val, a)
	}
	return a
}

func redactAnyAttr(key string, val any, orig slog.Attr) slog.Attr {
	switch v := val.(type) {
	case error:
		if v == nil {
			return orig
		}
		return slog.String(key, RedactString(v.Error()))
	case url.URL:
		s := v.String()
		if r := RedactString(s); r != s {
			return slog.String(key, r)
		}
		return orig
	case *url.URL:
		if v == nil {
			return orig
		}
		s := v.String()
		if r := RedactString(s); r != s {
			return slog.String(key, r)
		}
		return orig
	case []byte:
		s := string(v)
		if r := RedactString(s); r != s {
			return slog.String(key, r)
		}
		return orig
	case []string:
		var cp []string
		for i, item := range v {
			r := RedactString(item)
			if r != item {
				if cp == nil {
					cp = make([]string, len(v))
					copy(cp, v)
				}
				cp[i] = r
			}
		}
		if cp != nil {
			return slog.Any(key, cp)
		}
		return orig
	case map[string]string:
		var cp map[string]string
		for k, item := range v {
			var r string
			if IsSensitiveKey(k) {
				r = "***"
			} else {
				r = RedactString(item)
			}
			if r != item {
				if cp == nil {
					cp = make(map[string]string, len(v))
					for k2, v2 := range v {
						cp[k2] = v2
					}
				}
				cp[k] = r
			}
		}
		if cp != nil {
			return slog.Any(key, cp)
		}
		return orig
	case map[string]any:
		cp := make(map[string]any, len(v))
		changed := false
		for k, item := range v {
			if IsSensitiveKey(k) {
				cp[k] = "***"
				changed = true
				continue
			}
			sub := redactAnyAttr(k, item, slog.Any(k, item))
			if sub.Value.Kind() == slog.KindString {
				s := sub.Value.String()
				cp[k] = s
				if origStr, ok := item.(string); !ok || origStr != s {
					changed = true
				}
			} else {
				cp[k] = item
			}
		}
		if changed {
			return slog.Any(key, cp)
		}
		return orig
	case string:
		if r := RedactString(v); r != v {
			return slog.String(key, r)
		}
		return orig
	case fmt.Stringer:
		s := v.String()
		if r := RedactString(s); r != s {
			return slog.String(key, r)
		}
		return orig
	default:
		s := fmt.Sprint(v)
		if r := RedactString(s); r != s {
			return slog.String(key, r)
		}
		return orig
	}
}
