package extsub

import (
	"context"
	"fmt"
	"iter"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"zproxy/internal/master/subscription"
	"zproxy/internal/wire"
)

type surgeTypeClass int

const (
	surgeTypeUnknown surgeTypeClass = iota
	surgeTypeSupported
	surgeTypeBuiltin
	surgeTypeUnsupported
)

type surgeTypeMeta struct {
	class   surgeTypeClass
	canon   string // 规范化后的协议键
	display string // 缺省名称使用的协议展示名
}

// surgeLoonTypes 是 Surge/Loon 类型识别与解析共用的唯一清单。
var surgeLoonTypes = map[string]surgeTypeMeta{
	// 已支持协议及常见别名
	"ss":              {surgeTypeSupported, "ss", "SS"},
	"shadowsocks":     {surgeTypeSupported, "ss", "SS"},
	"ss2022":          {surgeTypeSupported, "ss", "SS2022"},
	"shadowsocks2022": {surgeTypeSupported, "ss", "SS2022"},
	"vmess":           {surgeTypeSupported, "vmess", "VMess"},
	"vless":           {surgeTypeSupported, "vless", "VLESS"},
	"trojan":          {surgeTypeSupported, "trojan", "Trojan"},
	"snell":           {surgeTypeSupported, "snell", "Snell"},
	"hysteria2":       {surgeTypeSupported, "hysteria2", "Hysteria2"},
	"hy2":             {surgeTypeSupported, "hysteria2", "Hysteria2"},
	"anytls":          {surgeTypeSupported, "anytls", "AnyTLS"},
	"socks5":          {surgeTypeSupported, "socks5", "SOCKS5"},
	"socks":           {surgeTypeSupported, "socks5", "SOCKS5"},
	"socks5-tls":      {surgeTypeSupported, "socks5-tls", "SOCKS5-TLS"},
	"http":            {surgeTypeSupported, "http", "HTTP"},
	"https":           {surgeTypeSupported, "https", "HTTPS"},

	// 内置策略（静默忽略，不计入跳过）
	"direct":         {surgeTypeBuiltin, "direct", ""},
	"reject":         {surgeTypeBuiltin, "reject", ""},
	"reject-tinygif": {surgeTypeBuiltin, "reject", ""},
	"reject-drop":    {surgeTypeBuiltin, "reject", ""},
	"reject-no-drop": {surgeTypeBuiltin, "reject", ""},

	// 已知但暂不支持的代理协议（计入跳过并说明原因）
	"tuic":         {surgeTypeUnsupported, "tuic", "TUIC"},
	"wireguard":    {surgeTypeUnsupported, "wireguard", "WireGuard"},
	"wg":           {surgeTypeUnsupported, "wireguard", "WireGuard"},
	"ssh":          {surgeTypeUnsupported, "ssh", "SSH"},
	"shadowsocksr": {surgeTypeUnsupported, "ssr", "SSR"},
	"ssr":          {surgeTypeUnsupported, "ssr", "SSR"},
	"hysteria":     {surgeTypeUnsupported, "hysteria", "Hysteria"},
	"hy":           {surgeTypeUnsupported, "hysteria", "Hysteria"},
	"juicity":      {surgeTypeUnsupported, "juicity", "Juicity"},
	"mieru":        {surgeTypeUnsupported, "mieru", "Mieru"},
	"naive":        {surgeTypeUnsupported, "naive", "Naive"},
	"brook":        {surgeTypeUnsupported, "brook", "Brook"},
	"masque":       {surgeTypeUnsupported, "masque", "MASQUE"},
	"custom":       {surgeTypeUnsupported, "custom", "Custom"},
	"external":     {surgeTypeUnsupported, "external", "External"},
}

func lookupSurgeType(raw string) (surgeTypeMeta, bool) {
	k := strings.ToLower(strings.TrimSpace(unquoteSurgeVal(raw)))
	m, ok := surgeLoonTypes[k]
	return m, ok
}

// cleanProxyLine 仅清理行级不可见控制符（CRLF、BOM、零宽字符、NBSP），绝不对值做全角转半角以免改动密码。
func cleanProxyLine(raw string) string {
	raw = strings.TrimRight(raw, "\r")
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch r {
		case '\ufeff', '\u200b', '\u200c', '\u200d', '\u2060':
			continue
		case '\u00a0':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func isCommentLine(line string) bool {
	return line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//")
}

func isURILine(line string) bool {
	idx := strings.Index(line, "://")
	if idx <= 0 {
		return false
	}
	scheme := line[:idx]
	for i, r := range scheme {
		if i == 0 {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
				return false
			}
		} else {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '+' || r == '-' || r == '.') {
				return false
			}
		}
	}
	return true
}

const (
	maxProxyLineBytes = 8 << 10
	maxSurgeEquals    = 64
)

// 按需切行，避免大量空行产生整张切片；索引与手动来源的原文位置一致。
func proxyLines(ctx context.Context, text string) iter.Seq2[int, string] {
	return func(yield func(int, string) bool) {
		idx := 0
		for line := range strings.SplitSeq(text, "\n") {
			if ctx.Err() != nil || !yield(idx, strings.TrimSuffix(line, "\r")) {
				return
			}
			idx++
		}
	}
}

func longProxyLine(lineNo int) SkippedNode {
	return SkippedNode{Line: lineNo, Reason: formatLineReason(lineNo, "节点行超过 8 KiB")}
}

func hasSurgeProxySection(ctx context.Context, text string) bool {
	for _, raw := range proxyLines(ctx, text) {
		if len(raw) > maxProxyLineBytes {
			continue
		}
		if strings.EqualFold(cleanProxyLine(raw), "[Proxy]") {
			return true
		}
	}
	return false
}

// looksLikePlainProxyText 快速判断文本是否已包含明显可读的代理行（URI 或 Surge/Loon 行），避免误把明文送去 Base64 解码。
func looksLikePlainProxyText(ctx context.Context, text string) bool {
	checked := 0
	for _, raw := range proxyLines(ctx, text) {
		if len(raw) > maxProxyLineBytes {
			continue
		}
		line := cleanProxyLine(raw)
		if isCommentLine(line) {
			continue
		}
		if isURILine(line) {
			return true
		}
		if _, _, ok := splitSurgeLine(line); ok {
			return true
		}
		checked++
		if checked >= 32 {
			break
		}
	}
	return false
}

// looksLikeSubPayload 判断 Base64 解码后的文本是否为有效的订阅内容（JSON/YAML/Proxy 段/URI/Surge 行）。
func looksLikeSubPayload(ctx context.Context, decoded string) bool {
	if !utf8.ValidString(decoded) {
		return false
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(decoded, "\xef\xbb\xbf"))
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "{") || looksLikeClashYAML(trimmed) || hasSurgeProxySection(ctx, trimmed) {
		return true
	}
	if strings.Contains(trimmed, "://") {
		return true
	}
	return looksLikePlainProxyText(ctx, trimmed)
}

func normalizeServerHost(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		return strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func unquoteSurgeVal(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// splitSurgeTokens 在引号外按 ASCII 逗号 ',' 或全角逗号 '，' 拆分参数，保留引号内与密码中的原始字符不变。
func splitSurgeTokens(s string) []string {
	var out []string
	inQuotes := false
	start := 0
	for i, r := range s {
		if r == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (r == ',' || r == '，') {
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + utf8.RuneLen(r)
		}
	}
	out = append(out, strings.TrimSpace(s[start:]))
	// 丢弃行尾逗号产生的空项
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return out
}

// firstCommaToken 提取 s 中引号外的第一个逗号（',' 或 '，'）之前的词元。
func firstCommaToken(s string) (tok string, hasComma bool) {
	inQuotes := false
	for i, r := range s {
		if r == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (r == ',' || r == '，') {
			return strings.TrimSpace(s[:i]), true
		}
	}
	return strings.TrimSpace(s), false
}

func isValidProtocolIdent(s string) bool {
	if len(s) == 0 || len(s) > 24 {
		return false
	}
	for i, r := range s {
		if i == 0 && !unicode.IsLetter(r) {
			return false
		}
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// splitSurgeLine 从已知协议类型位置反向/匹配切分「名称 = 协议, 地址, 端口, ...」，
// 兼容：名称含 '='、全角 '＝'/'，'、引号包住的名称、省略名称（'= snell, ...' 或 'snell, ...'）。
func splitSurgeLine(line string) (namePart, rhsPart string, ok bool) {
	if len(line) > maxProxyLineBytes {
		return "", "", false
	}
	// 1. 先检查无名称裸行（如 "snell, 203.0.113.9, 50004, psk=..."）
	if firstTok, hasComma := firstCommaToken(line); hasComma {
		if _, known := lookupSurgeType(firstTok); known {
			return "", line, true
		}
	}

	// 2. 收集引号外所有 '=' 或 '＝' 的字节位置与宽度
	type eqPos struct {
		idx int
		w   int
	}
	var eqs []eqPos
	inQuotes := false
	for i, r := range line {
		if r == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (r == '=' || r == '＝') {
			if len(eqs) == maxSurgeEquals {
				return "", "", false
			}
			eqs = append(eqs, eqPos{idx: i, w: utf8.RuneLen(r)})
		}
	}
	if len(eqs) == 0 {
		return "", "", false
	}

	// 3a. 优先从右往左匹配「已知协议类型 + 有效端口」的等号（既解决名称含 '='，又避免 obfs=http, ... 被误判为 http 协议）
	for i := len(eqs) - 1; i >= 0; i-- {
		ep := eqs[i]
		rhs := strings.TrimSpace(line[ep.idx+ep.w:])
		if rhs == "" {
			continue
		}
		firstTok, hasComma := firstCommaToken(rhs)
		if m, known := lookupSurgeType(firstTok); known {
			if m.class == surgeTypeBuiltin && !hasComma {
				return strings.TrimSpace(line[:ep.idx]), rhs, true
			}
			if hasComma {
				toks := splitSurgeTokens(rhs)
				if len(toks) >= 3 {
					if p, err := strconv.Atoi(unquoteSurgeVal(toks[2])); err == nil && p >= 1 && p <= 65535 {
						return strings.TrimSpace(line[:ep.idx]), rhs, true
					}
				}
			}
		}
	}

	// 3b. 次优匹配：右侧首个词元为已知协议且含逗号（例如缺端口/端口非法的残缺行），排除已知参数键（如 obfs=http）
	for i := 0; i < len(eqs); i++ {
		ep := eqs[i]
		rhs := strings.TrimSpace(line[ep.idx+ep.w:])
		if rhs == "" {
			continue
		}
		firstTok, hasComma := firstCommaToken(rhs)
		if m, known := lookupSurgeType(firstTok); known {
			if m.class == surgeTypeBuiltin || hasComma {
				return strings.TrimSpace(line[:ep.idx]), rhs, true
			}
		}
	}

	// 4. 兜底：若右侧形如 "<proto>, <host>, <port>..."（未知协议），取最后一个满足该形态的等号
	for i := len(eqs) - 1; i >= 0; i-- {
		ep := eqs[i]
		rhs := strings.TrimSpace(line[ep.idx+ep.w:])
		toks := splitSurgeTokens(rhs)
		if len(toks) >= 3 && isValidProtocolIdent(unquoteSurgeVal(toks[0])) {
			if p, err := strconv.Atoi(unquoteSurgeVal(toks[2])); err == nil && p >= 1 && p <= 65535 {
				return strings.TrimSpace(line[:ep.idx]), rhs, true
			}
		}
	}
	return "", "", false
}

// cutSurgeKV 按首个引号外 '=' 或 '＝' 拆分 key 与 value；保留 value 原始字符（不转换全角）。
func cutSurgeKV(tok string) (key, val string, ok bool) {
	inQuotes := false
	for i, r := range tok {
		if r == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (r == '=' || r == '＝') {
			k := strings.ToLower(strings.TrimSpace(tok[:i]))
			if knownSurgeLoonKeys[k] {
				return k, unquoteSurgeVal(tok[i+utf8.RuneLen(r):]), true
			}
			return "", "", false
		}
	}
	return "", "", false
}

func formatLineReason(lineNo int, msg string) string {
	if lineNo > 0 {
		return fmt.Sprintf("第 %d 行：%s", lineNo, msg)
	}
	return msg
}

func parseMixedLinesDetailed(ctx context.Context, text string, onlyProxySection bool) ParseResult {
	out := ParsedBundle{Nodes: []subscription.Node{}, Skipped: []SkippedNode{}}
	inProxy := !onlyProxySection
	activeLines := 0
	malformedCount := 0
	unsupportedCount := 0
	unrecognizedCount := 0

	addSkipped := func(sn SkippedNode) {
		if len(out.Skipped) < MaxSkippedNodes {
			out.Skipped = append(out.Skipped, sn)
		}
	}

	for idx, rawLine := range proxyLines(ctx, text) {
		if len(rawLine) > maxProxyLineBytes {
			if inProxy {
				activeLines++
				malformedCount++
				addSkipped(longProxyLine(idx + 1))
			}
			continue
		}
		lineNo := idx + 1
		line := cleanProxyLine(rawLine)
		if isCommentLine(line) {
			continue
		}
		if onlyProxySection && strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inProxy = strings.EqualFold(line, "[Proxy]")
			continue
		}
		if !inProxy {
			continue
		}

		activeLines++
		if isURILine(line) {
			node, sk, kind := parseSingleURILine(line, lineNo)
			switch kind {
			case lineResultNode:
				out.Nodes = append(out.Nodes, node)
				out.positions = append(out.positions, idx)
			case lineResultUnsupported:
				unsupportedCount++
				addSkipped(sk)
			case lineResultMalformed:
				malformedCount++
				addSkipped(sk)
			}
		} else {
			node, sk, kind := parseSingleSurgeLine(line, lineNo)
			switch kind {
			case lineResultIgnore:
				activeLines--
			case lineResultNode:
				out.Nodes = append(out.Nodes, node)
				out.positions = append(out.positions, idx)
			case lineResultUnsupported:
				unsupportedCount++
				addSkipped(sk)
			case lineResultMalformed:
				malformedCount++
				addSkipped(sk)
			case lineResultUnrecognized:
				unrecognizedCount++
				addSkipped(sk)
			}
		}

		if len(out.Nodes) >= MaxRawParsedNodes {
			break
		}
	}

	capBundleBudgets(&out)
	if activeLines == 0 {
		return ParseResult{Status: ParseEmptySource, Bundle: out}
	}
	if len(out.Nodes) > 0 {
		return ParseResult{Status: ParseOK, Bundle: out}
	}
	// 全部为已知但暂不支持的协议时沿用 ParseOK（与既有测试一致，节点数 0 + 跳过列表非空）
	if unsupportedCount > 0 && malformedCount == 0 && unrecognizedCount == 0 {
		return ParseResult{Status: ParseOK, Bundle: out}
	}
	firstErr := "未能识别任何有效节点"
	if len(out.Skipped) > 0 && out.Skipped[0].Reason != "" {
		firstErr = out.Skipped[0].Reason
	}
	if unrecognizedCount > 0 && malformedCount == 0 && unsupportedCount == 0 {
		return ParseResult{Status: ParseUnrecognized, Bundle: out, Error: firstErr}
	}
	return ParseResult{Status: ParseMalformed, Bundle: out, Error: firstErr}
}

type singleLineResult int

const (
	lineResultIgnore singleLineResult = iota
	lineResultNode
	lineResultUnsupported
	lineResultMalformed
	lineResultUnrecognized
)

func parseSingleURILine(line string, lineNo int) (subscription.Node, SkippedNode, singleLineResult) {
	idx := strings.Index(line, "://")
	scheme := strings.ToLower(strings.TrimSpace(line[:idx]))
	frag := fragmentOf(line)
	switch scheme {
	case "ss":
		if n, ok := parseSSURI(line); ok {
			return n, SkippedNode{}, lineResultNode
		}
		return subscription.Node{}, SkippedNode{Line: lineNo, Name: frag, Type: "ss", Reason: formatLineReason(lineNo, "无效的 Shadowsocks 链接")}, lineResultMalformed
	case "vmess":
		if n, skipReason, ok := parseVMessURI(line); ok {
			return n, SkippedNode{}, lineResultNode
		} else if skipReason != "" {
			return subscription.Node{}, SkippedNode{Line: lineNo, Name: frag, Type: "vmess", Reason: formatLineReason(lineNo, skipReason)}, lineResultUnsupported
		}
		return subscription.Node{}, SkippedNode{Line: lineNo, Name: frag, Type: "vmess", Reason: formatLineReason(lineNo, "无效的 VMess 链接")}, lineResultMalformed
	case "vless":
		if n, ok := parseVLESSURI(line); ok {
			return n, SkippedNode{}, lineResultNode
		}
		return subscription.Node{}, SkippedNode{Line: lineNo, Name: frag, Type: "vless", Reason: formatLineReason(lineNo, "无效的 VLESS 链接")}, lineResultMalformed
	case "trojan":
		if n, ok := parseTrojanURI(line); ok {
			return n, SkippedNode{}, lineResultNode
		}
		return subscription.Node{}, SkippedNode{Line: lineNo, Name: frag, Type: "trojan", Reason: formatLineReason(lineNo, "无效的 Trojan 链接")}, lineResultMalformed
	case "hysteria2", "hy2":
		if n, ok := parseHysteria2URI(line); ok {
			return n, SkippedNode{}, lineResultNode
		}
		return subscription.Node{}, SkippedNode{Line: lineNo, Name: frag, Type: "hysteria2", Reason: formatLineReason(lineNo, "无效的 Hysteria2 链接")}, lineResultMalformed
	case "anytls":
		if n, ok := parseAnyTLSURI(line); ok {
			return n, SkippedNode{}, lineResultNode
		}
		return subscription.Node{}, SkippedNode{Line: lineNo, Name: frag, Type: "anytls", Reason: formatLineReason(lineNo, "无效的 AnyTLS 链接")}, lineResultMalformed
	case "socks5", "socks":
		if n, ok := parseSocks5URI(line); ok {
			return n, SkippedNode{}, lineResultNode
		}
		return subscription.Node{}, SkippedNode{Line: lineNo, Name: frag, Type: "socks5", Reason: formatLineReason(lineNo, "无效的 Socks5 链接")}, lineResultMalformed
	case "http", "https":
		if n, ok := parseHTTPURI(line); ok {
			return n, SkippedNode{}, lineResultNode
		}
		return subscription.Node{}, SkippedNode{Line: lineNo, Name: frag, Type: scheme, Reason: formatLineReason(lineNo, "无效的 HTTP/HTTPS 链接")}, lineResultMalformed
	default:
		u, _ := url.Parse(line)
		host, port := "", 0
		if u != nil {
			host = u.Hostname()
			port, _ = strconv.Atoi(u.Port())
		}
		return subscription.Node{}, SkippedNode{
			Line:   lineNo,
			Name:   frag,
			Type:   scheme,
			Server: host,
			Port:   port,
			Reason: formatLineReason(lineNo, fmt.Sprintf("不支持的协议: %s", scheme)),
		}, lineResultUnsupported
	}
}

func parseSingleSurgeLine(line string, lineNo int) (subscription.Node, SkippedNode, singleLineResult) {
	namePart, rhs, ok := splitSurgeLine(line)
	if !ok {
		return subscription.Node{}, SkippedNode{
			Line:   lineNo,
			Reason: formatLineReason(lineNo, "无法识别的节点格式"),
		}, lineResultUnrecognized
	}

	parts := splitSurgeTokens(rhs)
	if len(parts) < 1 {
		return subscription.Node{}, SkippedNode{
			Line:   lineNo,
			Reason: formatLineReason(lineNo, "无法识别的节点格式"),
		}, lineResultUnrecognized
	}

	rawTyp := strings.ToLower(strings.TrimSpace(unquoteSurgeVal(parts[0])))
	meta, known := lookupSurgeType(rawTyp)
	if known && meta.class == surgeTypeBuiltin {
		return subscription.Node{}, SkippedNode{}, lineResultIgnore
	}

	name := strings.TrimSpace(unquoteSurgeVal(namePart))
	if !known || meta.class == surgeTypeUnsupported {
		server, port := "", 0
		if len(parts) >= 2 {
			server = unquoteSurgeVal(parts[1])
		}
		if len(parts) >= 3 {
			port, _ = strconv.Atoi(unquoteSurgeVal(parts[2]))
		}
		return subscription.Node{}, SkippedNode{
			Line:   lineNo,
			Name:   name,
			Type:   rawTyp,
			Server: server,
			Port:   port,
			Reason: formatLineReason(lineNo, fmt.Sprintf("不支持的协议: %s", rawTyp)),
		}, lineResultUnsupported
	}

	if len(parts) < 3 {
		return subscription.Node{}, SkippedNode{
			Line:   lineNo,
			Name:   name,
			Type:   meta.canon,
			Reason: formatLineReason(lineNo, "缺少服务器地址或端口"),
		}, lineResultMalformed
	}

	server := normalizeServerHost(unquoteSurgeVal(parts[1]))
	port, err := strconv.Atoi(strings.TrimSpace(unquoteSurgeVal(parts[2])))
	if server == "" || err != nil || port <= 0 || port > 65535 {
		return subscription.Node{}, SkippedNode{
			Line:   lineNo,
			Name:   name,
			Type:   meta.canon,
			Server: server,
			Reason: formatLineReason(lineNo, "服务器地址或端口无效"),
		}, lineResultMalformed
	}

	if name == "" {
		name = fmt.Sprintf("%s %s:%d", meta.display, server, port)
	}

	kv := make(map[string]string)
	var positional []string
	for _, tok := range parts[3:] {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if k, v, isKV := cutSurgeKV(tok); isKV {
			kv[k] = v
		} else {
			positional = append(positional, unquoteSurgeVal(tok))
		}
	}

	udp := parseBoolStr(kv["udp-relay"]) || parseBoolStr(kv["udp"])
	sni := kv["sni"]
	if sni == "" {
		sni = kv["tls-name"]
	}

	switch meta.canon {
	case "ss":
		method := kv["encrypt-method"]
		if method == "" {
			method = kv["cipher"]
		}
		if method == "" && len(positional) >= 1 {
			method = positional[0]
		}
		pass := kv["password"]
		if pass == "" && len(positional) >= 2 {
			pass = positional[1]
		}
		if method == "" || pass == "" {
			return subscription.Node{}, SkippedNode{
				Line:   lineNo,
				Name:   name,
				Type:   "ss",
				Server: server,
				Port:   port,
				Reason: formatLineReason(lineNo, "Shadowsocks 缺少加密方式或密码"),
			}, lineResultMalformed
		}
		var plugin, pluginOpts string
		if obfs := strings.ToLower(strings.TrimSpace(kv["obfs"])); obfs == "http" || obfs == "tls" {
			plugin = "obfs-local"
			pluginOpts = "obfs=" + obfs
			if oh := strings.TrimSpace(kv["obfs-host"]); oh != "" {
				pluginOpts += ";obfs-host=" + oh
			}
		}
		n := buildSSNode(name, server, port, method, pass, plugin, pluginOpts, udp)
		n.ShadowTLS = parseSurgeShadowTLS(kv, sni)
		return n, SkippedNode{}, lineResultNode

	case "vmess":
		uuid := kv["username"]
		if uuid == "" {
			uuid = kv["uuid"]
		}
		if uuid == "" {
			if len(positional) >= 2 {
				uuid = positional[1]
			} else if len(positional) == 1 {
				uuid = positional[0]
			}
		}
		if uuid == "" {
			return subscription.Node{}, SkippedNode{
				Line:   lineNo,
				Name:   name,
				Type:   "vmess",
				Server: server,
				Port:   port,
				Reason: formatLineReason(lineNo, "VMess 缺少 UUID"),
			}, lineResultMalformed
		}
		tr := "tcp"
		if rawTr := strings.ToLower(strings.TrimSpace(kv["transport"])); rawTr != "" {
			if rawTr != "tcp" && rawTr != "ws" {
				return subscription.Node{}, SkippedNode{
					Line:   lineNo,
					Name:   name,
					Type:   "vmess",
					Server: server,
					Port:   port,
					Reason: formatLineReason(lineNo, fmt.Sprintf("暂不支持 VMess %s 传输方式", rawTr)),
				}, lineResultUnsupported
			}
			tr = rawTr
		} else if parseBoolStr(kv["ws"]) {
			tr = "ws"
		}
		sec := "none"
		if parseBoolStr(kv["tls"]) || parseBoolStr(kv["over-tls"]) {
			sec = "tls"
		}
		wsPath := kv["path"]
		if wsPath == "" {
			wsPath = kv["ws-path"]
		}
		wsHost := kv["host"]
		if wsHost == "" && kv["ws-headers"] != "" {
			wsHost = extractHostFromWSHeaders(kv["ws-headers"])
		}
		return buildVMessNode(name, server, port, uuid, tr, sec, wsHost, wsPath, sni, "", nil, parseBoolStr(kv["skip-cert-verify"]), udp), SkippedNode{}, lineResultNode

	case "vless":
		uuid := kv["uuid"]
		if uuid == "" {
			uuid = kv["username"]
		}
		if uuid == "" && len(positional) >= 1 {
			uuid = positional[0]
		}
		if uuid == "" {
			return subscription.Node{}, SkippedNode{
				Line:   lineNo,
				Name:   name,
				Type:   "vless",
				Server: server,
				Port:   port,
				Reason: formatLineReason(lineNo, "VLESS 缺少 UUID"),
			}, lineResultMalformed
		}
		tr := strings.ToLower(strings.TrimSpace(kv["transport"]))
		if tr == "" {
			if parseBoolStr(kv["ws"]) {
				tr = "ws"
			} else {
				tr = "tcp"
			}
		}
		switch tr {
		case "tcp", "ws", "grpc":
		default:
			return subscription.Node{}, SkippedNode{
				Line:   lineNo,
				Name:   name,
				Type:   "vless",
				Server: server,
				Port:   port,
				Reason: formatLineReason(lineNo, fmt.Sprintf("暂不支持 VLESS %s 传输方式", tr)),
			}, lineResultUnsupported
		}
		sec := "none"
		pbk := strings.TrimSpace(kv["public-key"])
		if pbk != "" {
			sec = "reality"
		} else if parseBoolStr(kv["over-tls"]) || parseBoolStr(kv["tls"]) {
			sec = "tls"
		}
		wsPath := kv["path"]
		if wsPath == "" {
			wsPath = kv["ws-path"]
		}
		wsHost := kv["host"]
		if wsHost == "" && kv["ws-headers"] != "" {
			wsHost = extractHostFromWSHeaders(kv["ws-headers"])
		}
		n := subscription.Node{
			Name:            name,
			Source:          subscription.SourceExternal,
			Entry:           subscription.EntryDirect,
			Protocol:        wire.ProtoVLESS,
			Server:          server,
			Port:            port,
			UDP:             udp,
			UUID:            uuid,
			Flow:            strings.TrimSpace(kv["flow"]),
			Transport:       tr,
			WSPath:          wsPath,
			WSHost:          wsHost,
			GRPCServiceName: strings.TrimSpace(kv["service-name"]),
			Security:        sec,
			SNI:             sni,
			Fingerprint:     strings.TrimSpace(kv["client-fingerprint"]),
			PublicKey:       pbk,
			ShortID:         strings.TrimSpace(kv["short-id"]),
			SpiderX:         strings.TrimSpace(kv["spider-x"]),
			Insecure:        parseBoolStr(kv["skip-cert-verify"]),
		}
		n.Combo = inferVLESSCombo(n)
		return n, SkippedNode{}, lineResultNode

	case "trojan":
		pass := kv["password"]
		if pass == "" && len(positional) >= 1 {
			pass = positional[0]
		}
		if pass == "" {
			return subscription.Node{}, SkippedNode{
				Line:   lineNo,
				Name:   name,
				Type:   "trojan",
				Server: server,
				Port:   port,
				Reason: formatLineReason(lineNo, "Trojan 缺少密码"),
			}, lineResultMalformed
		}
		n := subscription.Node{
			Name:      name,
			Source:    subscription.SourceExternal,
			Entry:     subscription.EntryDirect,
			Protocol:  wire.ProtoTrojan,
			Combo:     subscription.ComboTrojanTCPTLS,
			Server:    server,
			Port:      port,
			UDP:       udp,
			Password:  pass,
			Transport: "tcp",
			Security:  "tls",
			SNI:       sni,
			Insecure:  parseBoolStr(kv["skip-cert-verify"]),
		}
		return n, SkippedNode{}, lineResultNode

	case "snell":
		psk := kv["psk"]
		if psk == "" {
			return subscription.Node{}, SkippedNode{
				Line:   lineNo,
				Name:   name,
				Type:   "snell",
				Server: server,
				Port:   port,
				Reason: formatLineReason(lineNo, "Snell 缺少必要字段 psk"),
			}, lineResultMalformed
		}
		ver := 4
		if rawVer := strings.TrimSpace(kv["version"]); rawVer != "" {
			v, verr := strconv.Atoi(rawVer)
			if verr != nil || v < 4 || v > 6 {
				return subscription.Node{}, SkippedNode{
					Line:   lineNo,
					Name:   name,
					Type:   "snell",
					Server: server,
					Port:   port,
					Reason: formatLineReason(lineNo, fmt.Sprintf("不支持的 Snell 版本 (%s)，仅支持 v4–v6", rawVer)),
				}, lineResultUnsupported
			}
			ver = v
		}
		// Snell 在 Surge 中默认启用 UDP，仅当显式指定 udp-relay=false / udp=false 时关闭
		snellUDP := true
		if rawUDP, ok := kv["udp-relay"]; ok {
			snellUDP = parseBoolStr(rawUDP)
		} else if rawUDP, ok := kv["udp"]; ok {
			snellUDP = parseBoolStr(rawUDP)
		}
		obfs := strings.ToLower(strings.TrimSpace(kv["obfs"]))
		if obfs == "" || ver == 6 {
			obfs = "off"
		}
		obfsHost := ""
		if ver != 6 && obfs != "off" {
			obfsHost = strings.TrimSpace(kv["obfs-host"])
		}
		mode := strings.ToLower(strings.TrimSpace(kv["mode"]))
		if ver == 6 && mode == "" {
			mode = "default"
		} else if ver != 6 {
			mode = ""
		}
		var reusePtr *bool
		if rawReuse, ok := kv["reuse"]; ok {
			r := parseBoolStr(rawReuse)
			reusePtr = &r
		}
		n := buildSnellNode(name, server, port, psk, ver, obfs, snellUDP)
		n.SnellObfsHost = obfsHost
		n.SnellMode = mode
		n.SnellReuse = reusePtr
		n.ShadowTLS = parseSurgeShadowTLS(kv, sni)
		return n, SkippedNode{}, lineResultNode

	case "hysteria2":
		pass := kv["password"]
		if pass == "" && len(positional) >= 1 {
			pass = positional[0]
		}
		if pass == "" {
			return subscription.Node{}, SkippedNode{
				Line:   lineNo,
				Name:   name,
				Type:   "hysteria2",
				Server: server,
				Port:   port,
				Reason: formatLineReason(lineNo, "Hysteria2 缺少密码"),
			}, lineResultMalformed
		}
		obfs := strings.ToLower(strings.TrimSpace(kv["obfs"]))
		obfsPass := kv["obfs-password"]
		portHop := strings.TrimSpace(kv["port-hopping"])
		if portHop == "" {
			portHop = strings.TrimSpace(kv["ports"])
		}
		combo := subscription.ComboHysteria2
		if obfs == "salamander" {
			combo = subscription.ComboHysteria2Salamander
		} else if portHop != "" {
			combo = subscription.ComboHysteria2PortHopping
		}
		upMbps, _ := strconv.Atoi(strings.TrimSpace(kv["up-mbps"]))
		downMbps, _ := strconv.Atoi(strings.TrimSpace(kv["down-mbps"]))
		if downMbps == 0 {
			downMbps, _ = strconv.Atoi(strings.TrimSpace(kv["download-bandwidth"]))
		}
		return subscription.Node{
			Name:         name,
			Source:       subscription.SourceExternal,
			Entry:        subscription.EntryDirect,
			Protocol:     wire.ProtoHysteria2,
			Combo:        combo,
			Server:       server,
			Port:         port,
			UDP:          true,
			Password:     pass,
			Security:     "tls",
			SNI:          sni,
			Obfs:         obfs,
			ObfsPassword: obfsPass,
			PortHopping:  portHop,
			UpMbps:       upMbps,
			DownMbps:     downMbps,
			Insecure:     parseBoolStr(kv["skip-cert-verify"]),
		}, SkippedNode{}, lineResultNode

	case "anytls":
		pass := kv["password"]
		if pass == "" && len(positional) >= 1 {
			pass = positional[0]
		}
		if pass == "" {
			return subscription.Node{}, SkippedNode{
				Line:   lineNo,
				Name:   name,
				Type:   "anytls",
				Server: server,
				Port:   port,
				Reason: formatLineReason(lineNo, "AnyTLS 缺少密码"),
			}, lineResultMalformed
		}
		var alpn []string
		if rawALPN := strings.TrimSpace(kv["alpn"]); rawALPN != "" {
			for _, seg := range strings.Split(rawALPN, "/") {
				if seg = strings.TrimSpace(seg); seg != "" {
					alpn = append(alpn, seg)
				}
			}
		}
		return subscription.Node{
			Name:        name,
			Source:      subscription.SourceExternal,
			Entry:       subscription.EntryDirect,
			Protocol:    wire.ProtoAnyTLS,
			Combo:       subscription.ComboAnyTLSTLS,
			Server:      server,
			Port:        port,
			UDP:         udp,
			Password:    pass,
			Security:    "tls",
			SNI:         sni,
			ALPN:        alpn,
			Fingerprint: strings.TrimSpace(kv["client-fingerprint"]),
			Insecure:    parseBoolStr(kv["skip-cert-verify"]),
		}, SkippedNode{}, lineResultNode

	case "socks5", "socks5-tls":
		user := kv["username"]
		pass := kv["password"]
		if user == "" && len(positional) >= 1 {
			user = positional[0]
		}
		if pass == "" && len(positional) >= 2 {
			pass = positional[1]
		}
		sec := ""
		if meta.canon == "socks5-tls" {
			sec = "tls"
		}
		return subscription.Node{
			Name:     name,
			Source:   subscription.SourceExternal,
			Entry:    subscription.EntryDirect,
			Protocol: wire.ProtoSocks5,
			Combo:    subscription.ComboSocks5,
			Server:   server,
			Port:     port,
			UDP:      udp,
			Username: user,
			Password: pass,
			Security: sec,
			SNI:      sni,
			Insecure: parseBoolStr(kv["skip-cert-verify"]),
		}, SkippedNode{}, lineResultNode

	case "http", "https":
		user := kv["username"]
		pass := kv["password"]
		if user == "" && len(positional) >= 1 {
			user = positional[0]
		}
		if pass == "" && len(positional) >= 2 {
			pass = positional[1]
		}
		combo := subscription.ComboHTTP
		sec := "none"
		if meta.canon == "https" {
			combo = subscription.ComboHTTPS
			sec = "tls"
		}
		return subscription.Node{
			Name:     name,
			Source:   subscription.SourceExternal,
			Entry:    subscription.EntryDirect,
			Protocol: subscription.ProtoHTTP,
			Combo:    combo,
			Server:   server,
			Port:     port,
			Username: user,
			Password: pass,
			Security: sec,
			SNI:      sni,
			Insecure: parseBoolStr(kv["skip-cert-verify"]),
		}, SkippedNode{}, lineResultNode
	}

	return subscription.Node{}, SkippedNode{
		Line:   lineNo,
		Name:   name,
		Type:   rawTyp,
		Server: server,
		Port:   port,
		Reason: formatLineReason(lineNo, fmt.Sprintf("不支持的协议: %s", rawTyp)),
	}, lineResultUnsupported
}

func extractHostFromWSHeaders(raw string) string {
	for _, seg := range strings.Split(raw, "|") {
		if hk, hv, ok := strings.Cut(seg, ":"); ok && strings.EqualFold(strings.TrimSpace(hk), "host") {
			return strings.TrimSpace(hv)
		}
	}
	return ""
}

func parseSurgeShadowTLS(kv map[string]string, fallbackSNI string) *subscription.ShadowTLSNode {
	pass := kv["shadow-tls-password"]
	if pass == "" {
		return nil
	}
	ver := 3
	if rawVer := strings.TrimSpace(kv["shadow-tls-version"]); rawVer != "" {
		if v, err := strconv.Atoi(rawVer); err == nil && v >= 1 && v <= 3 {
			ver = v
		}
	}
	stlsSNI := strings.TrimSpace(kv["shadow-tls-sni"])
	if stlsSNI == "" {
		stlsSNI = fallbackSNI
	}
	return &subscription.ShadowTLSNode{
		Version:  ver,
		Password: pass,
		SNI:      stlsSNI,
	}
}
