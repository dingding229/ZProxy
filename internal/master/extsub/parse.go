package extsub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"zproxy/internal/master/subscription"
	"zproxy/internal/wire"
)

// ParseContent 兼容旧调用，直接返回解析出的节点包。
func ParseContent(raw []byte) ParsedBundle {
	return ParseContentDetailed(raw).Bundle
}

// ParseContentDetailed 自动识别输入格式并区分解析状态（C07）：
// ParseOK / ParseEmptySource / ParseUnrecognized / ParseMalformed。
func ParseContentDetailed(raw []byte) ParseResult {
	return parseContentDetailedDepth(context.Background(), raw, 0)
}

// 取消时不向调用方返回部分节点，避免覆盖完整缓存或改写手动来源。
func parseContentContext(ctx context.Context, raw []byte) (ParseResult, error) {
	if err := ctx.Err(); err != nil {
		return ParseResult{}, err
	}
	parsed := parseContentDetailedDepth(ctx, raw, 0)
	if err := ctx.Err(); err != nil {
		return ParseResult{}, err
	}
	return parsed, nil
}

func parseContentDetailedDepth(ctx context.Context, raw []byte, depth int) ParseResult {
	empty := ParsedBundle{Nodes: []subscription.Node{}, Skipped: []SkippedNode{}}
	text := strings.TrimSpace(strings.TrimPrefix(string(raw), "\xef\xbb\xbf"))
	if text == "" {
		return ParseResult{Status: ParseEmptySource, Bundle: empty}
	}

	// 检测 HTML / 维护页 / 登录页（避免 HTTP 200 网页覆盖有效缓存）
	lowerHead := strings.ToLower(text[:min(512, len(text))])
	if strings.HasPrefix(lowerHead, "<!doctype html") ||
		strings.HasPrefix(lowerHead, "<html") ||
		strings.Contains(lowerHead, "<head>") ||
		strings.Contains(lowerHead, "<title>") ||
		strings.Contains(lowerHead, "<body") {
		return ParseResult{Status: ParseUnrecognized, Bundle: empty, Error: "上游返回了网页或维护页，未能识别为订阅内容"}
	}

	// 1. sing-box JSON
	if strings.HasPrefix(text, "{") {
		return parseSingBoxJSONDetailed(ctx, []byte(text))
	}

	// 2. Clash / Mihomo YAML（包含 proxies: 或裸 YAML proxy 列表）
	if looksLikeClashYAML(text) {
		return parseClashYAMLDetailed(ctx, []byte(text))
	}

	// 3. Surge / Loon 完整配置（含 [Proxy] 段时只取该段）
	if hasSurgeProxySection(ctx, text) {
		return parseMixedLinesDetailed(ctx, text, true)
	}

	// 4. Base64 订阅内容（解码后支持 URI、Surge/Loon 行、Clash YAML、sing-box JSON）
	if depth == 0 && !strings.Contains(text, "://") && !looksLikePlainProxyText(ctx, text) && ctx.Err() == nil {
		if decoded, ok := decodeBase64Flexible(text); ok && looksLikeSubPayload(ctx, decoded) {
			return parseContentDetailedDepth(ctx, []byte(decoded), depth+1)
		}
	}

	// 5. 纯文本逐行混合解析（URI 行 + Surge/Loon 行 + 注释/空行任意混合）
	return parseMixedLinesDetailed(ctx, text, false)
}

func capBundleBudgets(b *ParsedBundle) {
	if len(b.Nodes) > MaxRawParsedNodes {
		b.Nodes = b.Nodes[:MaxRawParsedNodes]
	}
	if len(b.Skipped) > MaxSkippedNodes {
		b.Skipped = b.Skipped[:MaxSkippedNodes]
	}
}

func decodeBase64Flexible(s string) (string, bool) {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if clean == "" {
		return "", false
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(clean); err == nil && len(b) > 0 {
			return string(b), true
		}
	}
	return "", false
}

// ---------- URI 列表解析 ----------

func parseURIListDetailed(text string) ParseResult {
	out := ParsedBundle{Nodes: []subscription.Node{}, Skipped: []SkippedNode{}}
	uriLines := 0
	failedKnown := 0
	unsupportedCount := 0
	addSkipped := func(sn SkippedNode) {
		if len(out.Skipped) < MaxSkippedNodes {
			out.Skipped = append(out.Skipped, sn)
		}
	}
	for idx, line := range proxyLines(context.Background(), text) {
		if len(line) > maxProxyLineBytes {
			uriLines++
			failedKnown++
			addSkipped(longProxyLine(idx + 1))
			continue
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		idx := strings.Index(line, "://")
		if idx <= 0 {
			continue
		}
		uriLines++
		scheme := strings.ToLower(strings.TrimSpace(line[:idx]))
		switch scheme {
		case "ss":
			if n, ok := parseSSURI(line); ok {
				out.Nodes = append(out.Nodes, n)
			} else {
				failedKnown++
				addSkipped(SkippedNode{Name: fragmentOf(line), Type: "ss", Reason: "无效的 Shadowsocks 链接"})
			}
		case "vmess":
			if n, skipReason, ok := parseVMessURI(line); ok {
				out.Nodes = append(out.Nodes, n)
			} else {
				reason := skipReason
				if reason == "" {
					failedKnown++
					reason = "无效的 VMess 链接"
				} else {
					unsupportedCount++
				}
				addSkipped(SkippedNode{Name: fragmentOf(line), Type: "vmess", Reason: reason})
			}
		case "vless":
			if n, ok := parseVLESSURI(line); ok {
				out.Nodes = append(out.Nodes, n)
			} else {
				failedKnown++
				addSkipped(SkippedNode{Name: fragmentOf(line), Type: "vless", Reason: "无效的 VLESS 链接"})
			}
		case "trojan":
			if n, ok := parseTrojanURI(line); ok {
				out.Nodes = append(out.Nodes, n)
			} else {
				failedKnown++
				addSkipped(SkippedNode{Name: fragmentOf(line), Type: "trojan", Reason: "无效的 Trojan 链接"})
			}
		case "hysteria2", "hy2":
			if n, ok := parseHysteria2URI(line); ok {
				out.Nodes = append(out.Nodes, n)
			} else {
				failedKnown++
				addSkipped(SkippedNode{Name: fragmentOf(line), Type: "hysteria2", Reason: "无效的 Hysteria2 链接"})
			}
		case "anytls":
			if n, ok := parseAnyTLSURI(line); ok {
				out.Nodes = append(out.Nodes, n)
			} else {
				failedKnown++
				addSkipped(SkippedNode{Name: fragmentOf(line), Type: "anytls", Reason: "无效的 AnyTLS 链接"})
			}
		case "socks5", "socks":
			if n, ok := parseSocks5URI(line); ok {
				out.Nodes = append(out.Nodes, n)
			} else {
				failedKnown++
				addSkipped(SkippedNode{Name: fragmentOf(line), Type: "socks5", Reason: "无效的 Socks5 链接"})
			}
		case "http", "https":
			if n, ok := parseHTTPURI(line); ok {
				out.Nodes = append(out.Nodes, n)
			} else {
				failedKnown++
				addSkipped(SkippedNode{Name: fragmentOf(line), Type: scheme, Reason: "无效的 HTTP/HTTPS 链接"})
			}
		default:
			unsupportedCount++
			u, _ := url.Parse(line)
			host, port := "", 0
			if u != nil {
				host = u.Hostname()
				port, _ = strconv.Atoi(u.Port())
			}
			addSkipped(SkippedNode{
				Name:   fragmentOf(line),
				Type:   scheme,
				Server: host,
				Port:   port,
				Reason: fmt.Sprintf("不支持的协议: %s", scheme),
			})
		}
		if len(out.Nodes) >= MaxRawParsedNodes {
			break
		}
	}
	capBundleBudgets(&out)
	if uriLines == 0 {
		return ParseResult{Status: ParseEmptySource, Bundle: out}
	}
	if len(out.Nodes) == 0 && failedKnown > 0 && unsupportedCount == 0 {
		return ParseResult{Status: ParseMalformed, Bundle: out, Error: "订阅中全部节点链接解析失败"}
	}
	if len(out.Nodes) == 0 && len(out.Skipped) == 0 {
		return ParseResult{Status: ParseMalformed, Bundle: out, Error: "URI 列表内容格式错误，未解析出任何节点"}
	}
	return ParseResult{Status: ParseOK, Bundle: out}
}

func fragmentOf(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		frag := raw[i+1:]
		if unesc, err := url.PathUnescape(frag); err == nil {
			return strings.TrimSpace(unesc)
		}
		return strings.TrimSpace(frag)
	}
	return ""
}

func parseSSURI(raw string) (subscription.Node, bool) {
	rest := strings.TrimPrefix(raw, "ss://")
	name := ""
	if hash := strings.IndexByte(rest, '#'); hash >= 0 {
		name, _ = url.PathUnescape(rest[hash+1:])
		rest = rest[:hash]
	}
	var plugin, pluginOpts string
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		q, _ := url.ParseQuery(rest[qIdx+1:])
		if p := strings.TrimSpace(q.Get("plugin")); p != "" {
			if semi := strings.IndexByte(p, ';'); semi >= 0 {
				plugin = p[:semi]
				pluginOpts = p[semi+1:]
			} else {
				plugin = p
			}
		}
		rest = rest[:qIdx]
	}

	var method, password, host string
	var port int

	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		// SIP002: userinfo@host:port（支持 Base64 userinfo 或百分号编码的 method:password，并兼容尾部斜杠 /?plugin=，C11/D10）
		userPart := rest[:at]
		hostPort := strings.TrimSuffix(rest[at+1:], "/")
		wasBase64 := false
		if !strings.Contains(userPart, ":") {
			if dec, ok := decodeBase64Flexible(userPart); ok && strings.Contains(dec, ":") {
				userPart = dec
				wasBase64 = true
			} else if unesc, err := url.PathUnescape(userPart); err == nil && strings.Contains(unesc, ":") {
				userPart = unesc
				wasBase64 = true // 已完成百分号解码，避免重复解码
			}
		}
		colon := strings.IndexByte(userPart, ':')
		if colon <= 0 {
			return subscription.Node{}, false
		}
		method = strings.TrimSpace(userPart[:colon])
		password = userPart[colon+1:]
		if !wasBase64 {
			if unesc, err := url.PathUnescape(method); err == nil {
				method = strings.TrimSpace(unesc)
			}
			if unesc, err := url.PathUnescape(password); err == nil {
				password = unesc
			}
		}
		h, p, ok := splitHostPortInt(hostPort)
		if !ok {
			return subscription.Node{}, false
		}
		host, port = h, p
	} else {
		// Legacy: ss://base64(method:password@host:port)
		dec, ok := decodeBase64Flexible(rest)
		if !ok {
			return subscription.Node{}, false
		}
		at := strings.LastIndexByte(dec, '@')
		if at <= 0 {
			return subscription.Node{}, false
		}
		cred := dec[:at]
		hostPort := dec[at+1:]
		colon := strings.IndexByte(cred, ':')
		if colon <= 0 {
			return subscription.Node{}, false
		}
		method = strings.TrimSpace(cred[:colon])
		password = cred[colon+1:]
		h, p, ok := splitHostPortInt(hostPort)
		if !ok {
			return subscription.Node{}, false
		}
		host, port = h, p
	}

	return buildSSNode(name, host, port, method, password, plugin, pluginOpts, true), true
}

func buildSSNode(name, host string, port int, method, password, plugin, pluginOpts string, udp bool) subscription.Node {
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("%s:%d", host, port)
	}
	n := subscription.Node{
		Name:       strings.TrimSpace(name),
		Source:     subscription.SourceExternal,
		Entry:      subscription.EntryDirect,
		Server:     host,
		Port:       port,
		UDP:        udp,
		Method:     method,
		Password:   password,
		Plugin:     plugin,
		PluginOpts: pluginOpts,
	}
	lm := strings.ToLower(method)
	if strings.HasPrefix(lm, "2022-blake3-") {
		n.Protocol = wire.ProtoSS2022
		if strings.Contains(lm, "chacha20") {
			n.Combo = subscription.ComboSS2022ChaCha20
			n.UserKey = password
		} else {
			n.Combo = subscription.ComboSS2022AES
			if parts := strings.SplitN(password, ":", 2); len(parts) == 2 {
				n.ServerKey = parts[0]
				n.UserKey = parts[1]
			} else {
				n.UserKey = password
			}
		}
	} else {
		n.Protocol = wire.ProtoShadowsocks
		n.Combo = subscription.ComboShadowsocksAEAD
	}
	return n
}

func parseVMessURI(raw string) (subscription.Node, string, bool) {
	payload := strings.TrimSpace(strings.TrimPrefix(raw, "vmess://"))
	dec, ok := decodeBase64Flexible(payload)
	if !ok {
		return subscription.Node{}, "", false
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(dec), &doc); err != nil {
		return subscription.Node{}, "", false
	}
	host := strVal(doc["add"])
	port := intVal(doc["port"])
	uuid := strVal(doc["id"])
	if host == "" || port <= 0 || port > 65535 || uuid == "" {
		return subscription.Node{}, "", false
	}
	name := strVal(doc["ps"])
	if name == "" {
		name = fmt.Sprintf("%s:%d", host, port)
	}
	netType := strings.ToLower(strVal(doc["net"]))
	if netType == "" || netType == "none" {
		netType = "tcp"
	}
	if netType != "tcp" && netType != "ws" {
		return subscription.Node{}, fmt.Sprintf("暂不支持 VMess %s 传输方式", netType), false
	}
	tlsFlag := strings.ToLower(strVal(doc["tls"]))
	sec := "none"
	if tlsFlag == "tls" || tlsFlag == "1" || tlsFlag == "true" {
		sec = "tls"
	}
	wsHost := strVal(doc["host"])
	wsPath := strVal(doc["path"])
	sni := strVal(doc["sni"])
	if sni == "" && sec == "tls" {
		sni = wsHost
	}
	var alpn []string
	if rawALPN := strVal(doc["alpn"]); rawALPN != "" {
		for _, a := range strings.Split(rawALPN, ",") {
			if a = strings.TrimSpace(a); a != "" {
				alpn = append(alpn, a)
			}
		}
	}
	return buildVMessNode(name, host, port, uuid, netType, sec, wsHost, wsPath, sni, strVal(doc["fp"]), alpn, false, true), "", true
}

func buildVMessNode(name, host string, port int, uuid, transport, security, wsHost, wsPath, sni, fp string, alpn []string, insecure, udp bool) subscription.Node {
	if transport != "ws" {
		transport = "tcp"
	}
	var combo subscription.ProtoCombo
	switch {
	case transport == "ws" && security == "tls":
		combo = subscription.ComboVMessWSTLS
	case transport == "ws":
		combo = subscription.ComboVMessWSNone
	case security == "tls":
		combo = subscription.ComboVMessTCPTLS
	default:
		combo = subscription.ComboVMessTCPNone
	}
	return subscription.Node{
		Name:        strings.TrimSpace(name),
		Source:      subscription.SourceExternal,
		Entry:       subscription.EntryDirect,
		Protocol:    wire.ProtoVMess,
		Combo:       combo,
		Server:      host,
		Port:        port,
		UDP:         udp,
		UUID:        uuid,
		Transport:   transport,
		WSHost:      wsHost,
		WSPath:      wsPath,
		Security:    security,
		SNI:         sni,
		Fingerprint: fp,
		ALPN:        alpn,
		Insecure:    insecure,
	}
}

func parseVLESSURI(raw string) (subscription.Node, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return subscription.Node{}, false
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if host == "" || err != nil || port <= 0 || port > 65535 {
		return subscription.Node{}, false
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	if uuid == "" {
		return subscription.Node{}, false
	}
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("%s:%d", host, port)
	}
	q := u.Query()
	transport := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if transport == "" || transport == "raw" {
		transport = "tcp"
	}
	if transport == "splithttp" {
		transport = "xhttp"
	}
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "" {
		sec = "none"
	}
	flow := strings.TrimSpace(q.Get("flow"))
	enc := strings.TrimSpace(q.Get("encryption"))
	if strings.EqualFold(enc, "none") {
		enc = ""
	}
	sni := strings.TrimSpace(q.Get("sni"))
	fp := strings.TrimSpace(q.Get("fp"))
	pbk := strings.TrimSpace(q.Get("pbk"))
	sid := strings.TrimSpace(q.Get("sid"))
	spx := strings.TrimSpace(q.Get("spx"))
	var alpn []string
	if a := q.Get("alpn"); a != "" {
		for _, item := range strings.Split(a, ",") {
			if item = strings.TrimSpace(item); item != "" {
				alpn = append(alpn, item)
			}
		}
	}
	insecure := parseBoolStr(q.Get("allowInsecure")) || parseBoolStr(q.Get("insecure"))
	n := subscription.Node{
		Name:        strings.TrimSpace(name),
		Source:      subscription.SourceExternal,
		Entry:       subscription.EntryDirect,
		Protocol:    wire.ProtoVLESS,
		Server:      host,
		Port:        port,
		UDP:         true,
		UUID:        uuid,
		Transport:   transport,
		Security:    sec,
		Flow:        flow,
		Encryption:  enc,
		SNI:         sni,
		Fingerprint: fp,
		PublicKey:   pbk,
		ShortID:     sid,
		SpiderX:     spx,
		ALPN:        alpn,
		Insecure:    insecure,
	}
	switch transport {
	case "ws":
		n.WSPath = q.Get("path")
		n.WSHost = q.Get("host")
	case "grpc":
		n.GRPCServiceName = q.Get("serviceName")
	case "xhttp":
		n.XHTTPPath = q.Get("path")
		n.XHTTPHost = q.Get("host")
		n.XHTTPMode = q.Get("mode")
		n.XHTTPExtra = q.Get("extra")
	}
	n.Combo = inferVLESSCombo(n)
	return n, true
}

func inferVLESSCombo(n subscription.Node) subscription.ProtoCombo {
	hasVision := strings.Contains(strings.ToLower(n.Flow), "vision")
	hasEnc := n.Encryption != "" && !strings.EqualFold(n.Encryption, "none")
	switch n.Transport {
	case "ws":
		if n.Security == "tls" {
			return subscription.ComboVLESSWSTLS
		}
		return subscription.ComboVLESSWSNone
	case "grpc":
		if n.Security == "reality" {
			return subscription.ComboVLESSGRPCReality
		}
		return subscription.ComboVLESSGRPCTLS
	case "xhttp":
		switch {
		case hasEnc:
			return subscription.ComboVLESSXHTTPENC
		case n.Security == "reality":
			return subscription.ComboVLESSXHTTPReality
		case n.Security == "tls":
			return subscription.ComboVLESSXHTTPTLS
		default:
			return subscription.ComboVLESSXHTTPNone
		}
	default:
		switch {
		case hasEnc:
			return subscription.ComboVLESSTCPENC
		case n.Security == "reality" && hasVision:
			return subscription.ComboVLESSTCPRealityVis
		case n.Security == "reality":
			return subscription.ComboVLESSTCPReality
		case n.Security == "tls" && hasVision:
			return subscription.ComboVLESSTCPTLSVision
		case n.Security == "tls":
			return subscription.ComboVLESSTCPTLS
		default:
			return subscription.ComboVLESSTCPNone
		}
	}
}

func parseTrojanURI(raw string) (subscription.Node, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return subscription.Node{}, false
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if host == "" || err != nil || port <= 0 || port > 65535 {
		return subscription.Node{}, false
	}
	pass := ""
	if u.User != nil {
		pass = u.User.Username()
	}
	if pass == "" {
		return subscription.Node{}, false
	}
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("%s:%d", host, port)
	}
	q := u.Query()
	transport := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if transport == "" {
		transport = "tcp"
	}
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "" {
		sec = "tls"
	}
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = strings.TrimSpace(q.Get("peer"))
	}
	var alpn []string
	if a := q.Get("alpn"); a != "" {
		for _, item := range strings.Split(a, ",") {
			if item = strings.TrimSpace(item); item != "" {
				alpn = append(alpn, item)
			}
		}
	}
	n := subscription.Node{
		Name:            strings.TrimSpace(name),
		Source:          subscription.SourceExternal,
		Entry:           subscription.EntryDirect,
		Protocol:        wire.ProtoTrojan,
		Server:          host,
		Port:            port,
		UDP:             true,
		Password:        pass,
		Transport:       transport,
		WSPath:          q.Get("path"),
		WSHost:          q.Get("host"),
		GRPCServiceName: q.Get("serviceName"),
		Security:        sec,
		SNI:             sni,
		Fingerprint:     strings.TrimSpace(q.Get("fp")),
		PublicKey:       strings.TrimSpace(q.Get("pbk")),
		ShortID:         strings.TrimSpace(q.Get("sid")),
		ALPN:            alpn,
		Insecure:        parseBoolStr(q.Get("allowInsecure")) || parseBoolStr(q.Get("insecure")),
	}
	n.Combo = inferTrojanCombo(n)
	return n, true
}

func inferTrojanCombo(n subscription.Node) subscription.ProtoCombo {
	if n.Transport == "grpc" {
		if n.Security == "reality" {
			return subscription.ComboTrojanGRPCReality
		}
		return subscription.ComboTrojanGRPCTLS
	}
	if n.Security == "reality" {
		return subscription.ComboTrojanTCPReality
	}
	return subscription.ComboTrojanTCPTLS
}

func parseHysteria2URI(raw string) (subscription.Node, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return subscription.Node{}, false
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if host == "" || err != nil || port <= 0 || port > 65535 {
		return subscription.Node{}, false
	}
	pass := ""
	if u.User != nil {
		if p, ok := u.User.Password(); ok {
			pass = u.User.Username() + ":" + p
		} else {
			pass = u.User.Username()
		}
	}
	if pass == "" {
		return subscription.Node{}, false
	}
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("%s:%d", host, port)
	}
	q := u.Query()
	obfs := strings.TrimSpace(q.Get("obfs"))
	obfsPass := strings.TrimSpace(q.Get("obfs-password"))
	mport := strings.TrimSpace(q.Get("mport"))
	up, _ := strconv.Atoi(strings.TrimSpace(q.Get("upmbps")))
	down, _ := strconv.Atoi(strings.TrimSpace(q.Get("downmbps")))
	combo := subscription.ComboHysteria2
	if obfs == "salamander" {
		combo = subscription.ComboHysteria2Salamander
	} else if mport != "" {
		combo = subscription.ComboHysteria2PortHopping
	}
	return subscription.Node{
		Name:         strings.TrimSpace(name),
		Source:       subscription.SourceExternal,
		Entry:        subscription.EntryDirect,
		Protocol:     wire.ProtoHysteria2,
		Combo:        combo,
		Server:       host,
		Port:         port,
		UDP:          true,
		Password:     pass,
		Security:     "tls",
		SNI:          strings.TrimSpace(q.Get("sni")),
		Obfs:         obfs,
		ObfsPassword: obfsPass,
		PortHopping:  mport,
		UpMbps:       up,
		DownMbps:     down,
		Insecure:     parseBoolStr(q.Get("insecure")) || parseBoolStr(q.Get("allowInsecure")),
	}, true
}

func parseAnyTLSURI(raw string) (subscription.Node, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return subscription.Node{}, false
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if host == "" || err != nil || port <= 0 || port > 65535 {
		return subscription.Node{}, false
	}
	pass := ""
	if u.User != nil {
		pass = u.User.Username()
	}
	if pass == "" {
		return subscription.Node{}, false
	}
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("%s:%d", host, port)
	}
	q := u.Query()
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "" {
		sec = "tls"
	}
	combo := subscription.ComboAnyTLSTLS
	if sec == "reality" {
		combo = subscription.ComboAnyTLSReality
	}
	var alpn []string
	if a := q.Get("alpn"); a != "" {
		for _, item := range strings.Split(a, ",") {
			if item = strings.TrimSpace(item); item != "" {
				alpn = append(alpn, item)
			}
		}
	}
	return subscription.Node{
		Name:        strings.TrimSpace(name),
		Source:      subscription.SourceExternal,
		Entry:       subscription.EntryDirect,
		Protocol:    wire.ProtoAnyTLS,
		Combo:       combo,
		Server:      host,
		Port:        port,
		UDP:         true,
		Password:    pass,
		Security:    sec,
		SNI:         strings.TrimSpace(q.Get("sni")),
		Fingerprint: strings.TrimSpace(q.Get("fp")),
		PublicKey:   strings.TrimSpace(q.Get("pbk")),
		ShortID:     strings.TrimSpace(q.Get("sid")),
		ALPN:        alpn,
		Insecure:    parseBoolStr(q.Get("insecure")) || parseBoolStr(q.Get("allowInsecure")),
	}, true
}

func parseSocks5URI(raw string) (subscription.Node, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return subscription.Node{}, false
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if host == "" || err != nil || port <= 0 || port > 65535 {
		return subscription.Node{}, false
	}
	var user, pass string
	if u.User != nil {
		if p, ok := u.User.Password(); ok {
			user = u.User.Username()
			pass = p
		} else if rawU := u.User.Username(); rawU != "" {
			if dec, ok := decodeBase64Flexible(rawU); ok && strings.Contains(dec, ":") {
				parts := strings.SplitN(dec, ":", 2)
				user, pass = parts[0], parts[1]
			} else {
				user = rawU
			}
		}
	}
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("%s:%d", host, port)
	}
	return subscription.Node{
		Name:     strings.TrimSpace(name),
		Source:   subscription.SourceExternal,
		Entry:    subscription.EntryDirect,
		Protocol: wire.ProtoSocks5,
		Combo:    subscription.ComboSocks5,
		Server:   host,
		Port:     port,
		UDP:      true,
		Username: user,
		Password: pass,
	}, true
}

func parseHTTPURI(raw string) (subscription.Node, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return subscription.Node{}, false
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if host == "" || err != nil || port <= 0 || port > 65535 {
		return subscription.Node{}, false
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("%s:%d", host, port)
	}
	isTLS := strings.EqualFold(u.Scheme, "https")
	combo := subscription.ComboHTTP
	sec := "none"
	if isTLS {
		combo = subscription.ComboHTTPS
		sec = "tls"
	}
	q := u.Query()
	return subscription.Node{
		Name:     strings.TrimSpace(name),
		Source:   subscription.SourceExternal,
		Entry:    subscription.EntryDirect,
		Protocol: subscription.ProtoHTTP,
		Combo:    combo,
		Server:   host,
		Port:     port,
		Username: user,
		Password: pass,
		Security: sec,
		SNI:      strings.TrimSpace(q.Get("sni")),
		Insecure: parseBoolStr(q.Get("insecure")) || parseBoolStr(q.Get("allowInsecure")),
	}, true
}

// ---------- Clash / Mihomo YAML 解析 ----------

func looksLikeClashYAML(text string) bool {
	return strings.Contains(text, "\nproxies:") ||
		strings.HasPrefix(text, "proxies:") ||
		(strings.HasPrefix(text, "-") && strings.Contains(text, "type:") && strings.Contains(text, "server:"))
}

func parseClashYAMLDetailed(ctx context.Context, data []byte) ParseResult {
	empty := ParsedBundle{Nodes: []subscription.Node{}, Skipped: []SkippedNode{}}
	// D07：单次 yaml.Node 解析，仅对前 MaxRawParsedNodes+MaxSkippedNodes 条目解码为 map，避免二次反序列化全量对象
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return ParseResult{Status: ParseMalformed, Bundle: empty, Error: "YAML 格式解析失败"}
	}
	docNode := &root
	if docNode.Kind == yaml.DocumentNode && len(docNode.Content) > 0 {
		docNode = docNode.Content[0]
	}

	var proxyNodes []*yaml.Node
	hasProxiesKey := false
	switch docNode.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(docNode.Content); i += 2 {
			if docNode.Content[i].Value == "proxies" {
				hasProxiesKey = true
				val := docNode.Content[i+1]
				if val.Kind == yaml.SequenceNode {
					proxyNodes = val.Content
				} else if val.Kind != 0 && val.Tag != "!!null" {
					return ParseResult{Status: ParseMalformed, Bundle: empty, Error: "YAML proxies 字段格式错误"}
				}
				break
			}
		}
	case yaml.SequenceNode:
		proxyNodes = docNode.Content
	default:
		return ParseResult{Status: ParseUnrecognized, Bundle: empty, Error: "YAML 内容不包含有效的 proxies 节点"}
	}

	if len(proxyNodes) == 0 {
		if hasProxiesKey {
			return ParseResult{Status: ParseEmptySource, Bundle: empty}
		}
		return ParseResult{Status: ParseUnrecognized, Bundle: empty, Error: "YAML 内容不包含有效的 proxies 节点"}
	}

	out := ParsedBundle{Nodes: []subscription.Node{}, Skipped: []SkippedNode{}}
	failedKnown := 0
	unsupportedCount := 0
	maxDecode := MaxRawParsedNodes + MaxSkippedNodes
	for idx, pn := range proxyNodes {
		if ctx.Err() != nil {
			return ParseResult{}
		}
		if idx >= maxDecode || len(out.Nodes) >= MaxRawParsedNodes {
			break
		}
		var p map[string]any
		if err := pn.Decode(&p); err != nil || p == nil {
			failedKnown++
			continue
		}
		typ := strings.ToLower(strVal(p["type"]))
		name := strVal(p["name"])
		server := normalizeServerHost(strVal(p["server"]))
		port := intVal(p["port"])
		if typ == "" || server == "" || port <= 0 || port > 65535 {
			failedKnown++
			continue
		}
		if name == "" {
			name = fmt.Sprintf("%s:%d", server, port)
		}
		udp := true
		if _, has := p["udp"]; has {
			udp = boolVal(p["udp"])
		}
		prevNodes := len(out.Nodes)
		prevSkipped := len(out.Skipped)
		switch typ {
		case "ss":
			method := strVal(p["cipher"])
			pass := strVal(p["password"])
			if method == "" || pass == "" {
				failedKnown++
				continue
			}
			plugin := strVal(p["plugin"])
			pluginOpts, okOpts := formatClashPluginOpts(plugin, p["plugin-opts"])
			if !okOpts {
				unsupportedCount++
				if len(out.Skipped) < MaxSkippedNodes {
					out.Skipped = append(out.Skipped, SkippedNode{
						Name: name, Type: "ss", Server: server, Port: port,
						Reason: fmt.Sprintf("Shadowsocks 插件（%s）包含无法无损转换的复杂参数", plugin),
					})
				}
				continue
			}
			out.Nodes = append(out.Nodes, buildSSNode(name, server, port, method, pass, plugin, pluginOpts, udp))
		case "vmess":
			uuid := strVal(p["uuid"])
			if uuid == "" {
				failedKnown++
				continue
			}
			netType := strings.ToLower(strVal(p["network"]))
			if netType == "" || netType == "none" {
				netType = "tcp"
			}
			if netType != "tcp" && netType != "ws" {
				unsupportedCount++
				if len(out.Skipped) < MaxSkippedNodes {
					out.Skipped = append(out.Skipped, SkippedNode{
						Name: name, Type: "vmess", Server: server, Port: port,
						Reason: fmt.Sprintf("暂不支持 VMess %s 传输方式", netType),
					})
				}
				continue
			}
			sec := "none"
			if boolVal(p["tls"]) {
				sec = "tls"
			}
			wsOpts, _ := p["ws-opts"].(map[string]any)
			wsPath := strVal(wsOpts["path"])
			wsHost := ""
			if hdrs, ok := wsOpts["headers"].(map[string]any); ok {
				wsHost = strVal(hdrs["Host"])
				if wsHost == "" {
					wsHost = strVal(hdrs["host"])
				}
			}
			sni := strVal(p["servername"])
			if sni == "" {
				sni = strVal(p["sni"])
			}
			out.Nodes = append(out.Nodes, buildVMessNode(name, server, port, uuid, netType, sec, wsHost, wsPath, sni, strVal(p["client-fingerprint"]), strSliceVal(p["alpn"]), boolVal(p["skip-cert-verify"]), udp))
		case "vless":
			uuid := strVal(p["uuid"])
			if uuid == "" {
				continue
			}
			netType := strings.ToLower(strVal(p["network"]))
			if netType == "" {
				netType = "tcp"
			}
			sec := "none"
			if boolVal(p["tls"]) {
				sec = "tls"
			}
			var pbk, sid string
			if ro, ok := p["reality-opts"].(map[string]any); ok {
				sec = "reality"
				pbk = strVal(ro["public-key"])
				sid = strVal(ro["short-id"])
			}
			sni := strVal(p["servername"])
			if sni == "" {
				sni = strVal(p["sni"])
			}
			n := subscription.Node{
				Name:        name,
				Source:      subscription.SourceExternal,
				Entry:       subscription.EntryDirect,
				Protocol:    wire.ProtoVLESS,
				Server:      server,
				Port:        port,
				UDP:         udp,
				UUID:        uuid,
				Transport:   netType,
				Security:    sec,
				Flow:        strVal(p["flow"]),
				SNI:         sni,
				Fingerprint: strVal(p["client-fingerprint"]),
				PublicKey:   pbk,
				ShortID:     sid,
				ALPN:        strSliceVal(p["alpn"]),
				Insecure:    boolVal(p["skip-cert-verify"]),
			}
			if wsOpts, ok := p["ws-opts"].(map[string]any); ok {
				n.WSPath = strVal(wsOpts["path"])
				if hdrs, ok := wsOpts["headers"].(map[string]any); ok {
					n.WSHost = strVal(hdrs["Host"])
				}
			}
			if grpcOpts, ok := p["grpc-opts"].(map[string]any); ok {
				n.GRPCServiceName = strVal(grpcOpts["grpc-service-name"])
			}
			n.Combo = inferVLESSCombo(n)
			out.Nodes = append(out.Nodes, n)
		case "trojan":
			pass := strVal(p["password"])
			if pass == "" {
				continue
			}
			netType := strings.ToLower(strVal(p["network"]))
			if netType == "" {
				netType = "tcp"
			}
			sec := "tls"
			var pbk, sid string
			if ro, ok := p["reality-opts"].(map[string]any); ok {
				sec = "reality"
				pbk = strVal(ro["public-key"])
				sid = strVal(ro["short-id"])
			}
			sni := strVal(p["sni"])
			if sni == "" {
				sni = strVal(p["servername"])
			}
			n := subscription.Node{
				Name:        name,
				Source:      subscription.SourceExternal,
				Entry:       subscription.EntryDirect,
				Protocol:    wire.ProtoTrojan,
				Server:      server,
				Port:        port,
				UDP:         udp,
				Password:    pass,
				Transport:   netType,
				Security:    sec,
				SNI:         sni,
				Fingerprint: strVal(p["client-fingerprint"]),
				PublicKey:   pbk,
				ShortID:     sid,
				ALPN:        strSliceVal(p["alpn"]),
				Insecure:    boolVal(p["skip-cert-verify"]),
			}
			if grpcOpts, ok := p["grpc-opts"].(map[string]any); ok {
				n.GRPCServiceName = strVal(grpcOpts["grpc-service-name"])
			}
			n.Combo = inferTrojanCombo(n)
			out.Nodes = append(out.Nodes, n)
		case "hysteria2":
			pass := strVal(p["password"])
			if pass == "" {
				continue
			}
			obfs := strVal(p["obfs"])
			obfsPass := strVal(p["obfs-password"])
			ports := strVal(p["ports"])
			combo := subscription.ComboHysteria2
			if obfs == "salamander" {
				combo = subscription.ComboHysteria2Salamander
			} else if ports != "" {
				combo = subscription.ComboHysteria2PortHopping
			}
			out.Nodes = append(out.Nodes, subscription.Node{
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
				SNI:          strVal(p["sni"]),
				Obfs:         obfs,
				ObfsPassword: obfsPass,
				PortHopping:  ports,
				Insecure:     boolVal(p["skip-cert-verify"]),
			})
		case "anytls":
			pass := strVal(p["password"])
			if pass == "" {
				continue
			}
			out.Nodes = append(out.Nodes, subscription.Node{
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
				SNI:         strVal(p["sni"]),
				Fingerprint: strVal(p["client-fingerprint"]),
				ALPN:        strSliceVal(p["alpn"]),
				Insecure:    boolVal(p["skip-cert-verify"]),
			})
		case "snell":
			psk := strVal(p["psk"])
			if psk == "" {
				continue
			}
			ver := intVal(p["version"])
			if ver < 4 || ver > 6 {
				ver = 4
			}
			obfsMode := "off"
			if oo, ok := p["obfs-opts"].(map[string]any); ok {
				if m := strings.ToLower(strVal(oo["mode"])); m != "" {
					obfsMode = m
				}
			}
			snellUDP := true
			if rawUDP, hasUDP := p["udp"]; hasUDP {
				snellUDP = boolVal(rawUDP)
			}
			out.Nodes = append(out.Nodes, buildSnellNode(name, server, port, psk, ver, obfsMode, snellUDP))
		case "socks5":
			out.Nodes = append(out.Nodes, subscription.Node{
				Name:     name,
				Source:   subscription.SourceExternal,
				Entry:    subscription.EntryDirect,
				Protocol: wire.ProtoSocks5,
				Combo:    subscription.ComboSocks5,
				Server:   server,
				Port:     port,
				UDP:      udp,
				Username: strVal(p["username"]),
				Password: strVal(p["password"]),
			})
		case "http":
			isTLS := boolVal(p["tls"])
			combo := subscription.ComboHTTP
			sec := "none"
			if isTLS {
				combo = subscription.ComboHTTPS
				sec = "tls"
			}
			out.Nodes = append(out.Nodes, subscription.Node{
				Name:     name,
				Source:   subscription.SourceExternal,
				Entry:    subscription.EntryDirect,
				Protocol: subscription.ProtoHTTP,
				Combo:    combo,
				Server:   server,
				Port:     port,
				Username: strVal(p["username"]),
				Password: strVal(p["password"]),
				Security: sec,
				SNI:      strVal(p["sni"]),
				Insecure: boolVal(p["skip-cert-verify"]),
			})
		default:
			unsupportedCount++
			if len(out.Skipped) < MaxSkippedNodes {
				out.Skipped = append(out.Skipped, SkippedNode{
					Name:   name,
					Type:   typ,
					Server: server,
					Port:   port,
					Reason: fmt.Sprintf("不支持的协议: %s", typ),
				})
			}
		}
		if len(out.Nodes) > prevNodes {
			out.positions = append(out.positions, idx)
		}
		if len(out.Nodes) == prevNodes && len(out.Skipped) == prevSkipped {
			failedKnown++
		}
	}
	capBundleBudgets(&out)
	if len(out.Nodes) == 0 && unsupportedCount == 0 && len(proxyNodes) > 0 {
		return ParseResult{Status: ParseMalformed, Bundle: out, Error: "YAML proxies 中全部节点缺少必要字段或格式无效"}
	}
	if len(out.Nodes) == 0 && len(out.Skipped) == 0 {
		return ParseResult{Status: ParseMalformed, Bundle: out, Error: "YAML proxies 中未解析出有效节点"}
	}
	return ParseResult{Status: ParseOK, Bundle: out}
}

func formatClashPluginOpts(plugin string, raw any) (string, bool) {
	if raw == nil {
		return "", true
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return "", false
	}
	if len(m) == 0 {
		return "", true
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	isObfs := strings.Contains(strings.ToLower(plugin), "obfs")
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		val := m[k]
		if val == nil {
			continue
		}
		var v string
		switch x := val.(type) {
		case bool:
			if x {
				v = "true"
			} else {
				v = "false"
			}
		case string, int, int64, float64:
			v = strVal(x)
		default:
			// 嵌套 map/slice 无法无损编码为 SIP003 k=v; 串（D10）
			return "", false
		}
		if v == "" {
			continue
		}
		outKey := k
		if isObfs {
			switch k {
			case "mode":
				outKey = "obfs"
			case "host":
				outKey = "obfs-host"
			}
		}
		parts = append(parts, outKey+"="+v)
	}
	return strings.Join(parts, ";"), true
}

func buildSnellNode(name, server string, port int, psk string, ver int, obfs string, udp bool) subscription.Node {
	combo := subscription.ComboSnellV4
	switch ver {
	case 5:
		combo = subscription.ComboSnellV5
	case 6:
		combo = subscription.ComboSnellV6
	}
	return subscription.Node{
		Name:         strings.TrimSpace(name),
		Source:       subscription.SourceExternal,
		Entry:        subscription.EntryDirect,
		Protocol:     wire.ProtoSnell,
		Combo:        combo,
		Server:       normalizeServerHost(server),
		Port:         port,
		UDP:          udp,
		SnellUDPOff:  !udp,
		SnellPSK:     psk,
		SnellVersion: ver,
		SnellObfs:    obfs,
	}
}

// ---------- sing-box JSON 解析 ----------

func parseSingBoxJSONDetailed(ctx context.Context, data []byte) ParseResult {
	empty := ParsedBundle{Nodes: []subscription.Node{}, Skipped: []SkippedNode{}}
	// D07：按 json.RawMessage 延迟解码，避免对超大 outbounds 整体二次反序列化
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return ParseResult{Status: ParseMalformed, Bundle: empty, Error: "JSON 格式解析失败"}
	}
	rawOutbounds, hasOutbounds := rawMap["outbounds"]
	if !hasOutbounds {
		return ParseResult{Status: ParseUnrecognized, Bundle: empty, Error: "JSON 内容不包含 outbounds 字段"}
	}
	var outboundMsgs []json.RawMessage
	if err := json.Unmarshal(rawOutbounds, &outboundMsgs); err != nil {
		return ParseResult{Status: ParseMalformed, Bundle: empty, Error: "JSON outbounds 字段格式错误"}
	}
	if len(outboundMsgs) == 0 {
		return ParseResult{Status: ParseEmptySource, Bundle: empty}
	}

	out := ParsedBundle{Nodes: []subscription.Node{}, Skipped: []SkippedNode{}}
	failedKnown := 0
	unsupportedCount := 0
	nonBuiltIn := 0
	maxDecode := MaxRawParsedNodes + MaxSkippedNodes
	for idx, msg := range outboundMsgs {
		if ctx.Err() != nil {
			return ParseResult{}
		}
		if nonBuiltIn >= maxDecode || len(out.Nodes) >= MaxRawParsedNodes {
			break
		}
		var ob map[string]any
		if err := json.Unmarshal(msg, &ob); err != nil || ob == nil {
			nonBuiltIn++
			failedKnown++
			continue
		}
		typ := strings.ToLower(strVal(ob["type"]))
		switch typ {
		case "direct", "block", "dns", "selector", "urltest":
			continue
		}
		nonBuiltIn++
		if typ == "" {
			failedKnown++
			continue
		}
		name := strVal(ob["tag"])
		server := normalizeServerHost(strVal(ob["server"]))
		port := intVal(ob["server_port"])
		if server == "" || port <= 0 || port > 65535 {
			failedKnown++
			continue
		}
		if name == "" {
			name = fmt.Sprintf("%s:%d", server, port)
		}
		prevNodes := len(out.Nodes)
		prevSkipped := len(out.Skipped)
		tlsObj, _ := ob["tls"].(map[string]any)
		tlsEnabled := boolVal(tlsObj["enabled"])
		sni := strVal(tlsObj["server_name"])
		insecure := boolVal(tlsObj["insecure"])
		alpn := strSliceVal(tlsObj["alpn"])
		fp := ""
		if utls, ok := tlsObj["utls"].(map[string]any); ok {
			fp = strVal(utls["fingerprint"])
		}
		var pbk, sid string
		sec := "none"
		if tlsEnabled {
			sec = "tls"
			if ro, ok := tlsObj["reality"].(map[string]any); ok && boolVal(ro["enabled"]) {
				sec = "reality"
				pbk = strVal(ro["public_key"])
				sid = strVal(ro["short_id"])
			}
		}
		trObj, _ := ob["transport"].(map[string]any)
		trType := strings.ToLower(strVal(trObj["type"]))
		if trType == "" || trType == "none" {
			trType = "tcp"
		}

		switch typ {
		case "shadowsocks":
			method := strVal(ob["method"])
			pass := strVal(ob["password"])
			if method == "" || pass == "" {
				continue
			}
			out.Nodes = append(out.Nodes, buildSSNode(name, server, port, method, pass, strVal(ob["plugin"]), strVal(ob["plugin_opts"]), true))
		case "vmess":
			uuid := strVal(ob["uuid"])
			if uuid == "" {
				continue
			}
			if trType != "tcp" && trType != "ws" {
				unsupportedCount++
				if len(out.Skipped) < MaxSkippedNodes {
					out.Skipped = append(out.Skipped, SkippedNode{
						Name: name, Type: "vmess", Server: server, Port: port,
						Reason: fmt.Sprintf("暂不支持 VMess %s 传输方式", trType),
					})
				}
				continue
			}
			wsHost := ""
			if hdrs, ok := trObj["headers"].(map[string]any); ok {
				wsHost = strVal(hdrs["Host"])
			}
			out.Nodes = append(out.Nodes, buildVMessNode(name, server, port, uuid, trType, sec, wsHost, strVal(trObj["path"]), sni, fp, alpn, insecure, true))
		case "vless":
			uuid := strVal(ob["uuid"])
			if uuid == "" {
				continue
			}
			n := subscription.Node{
				Name:            name,
				Source:          subscription.SourceExternal,
				Entry:           subscription.EntryDirect,
				Protocol:        wire.ProtoVLESS,
				Server:          server,
				Port:            port,
				UDP:             true,
				UUID:            uuid,
				Transport:       trType,
				WSPath:          strVal(trObj["path"]),
				GRPCServiceName: strVal(trObj["service_name"]),
				Security:        sec,
				Flow:            strVal(ob["flow"]),
				SNI:             sni,
				Fingerprint:     fp,
				PublicKey:       pbk,
				ShortID:         sid,
				ALPN:            alpn,
				Insecure:        insecure,
			}
			if hdrs, ok := trObj["headers"].(map[string]any); ok {
				n.WSHost = strVal(hdrs["Host"])
			}
			n.Combo = inferVLESSCombo(n)
			out.Nodes = append(out.Nodes, n)
		case "trojan":
			pass := strVal(ob["password"])
			if pass == "" {
				continue
			}
			if sec == "none" {
				sec = "tls"
			}
			n := subscription.Node{
				Name:            name,
				Source:          subscription.SourceExternal,
				Entry:           subscription.EntryDirect,
				Protocol:        wire.ProtoTrojan,
				Server:          server,
				Port:            port,
				UDP:             true,
				Password:        pass,
				Transport:       trType,
				GRPCServiceName: strVal(trObj["service_name"]),
				Security:        sec,
				SNI:             sni,
				Fingerprint:     fp,
				PublicKey:       pbk,
				ShortID:         sid,
				ALPN:            alpn,
				Insecure:        insecure,
			}
			n.Combo = inferTrojanCombo(n)
			out.Nodes = append(out.Nodes, n)
		case "hysteria2":
			pass := strVal(ob["password"])
			if pass == "" {
				continue
			}
			var obfs, obfsPass string
			if oo, ok := ob["obfs"].(map[string]any); ok {
				obfs = strVal(oo["type"])
				obfsPass = strVal(oo["password"])
			}
			combo := subscription.ComboHysteria2
			if obfs == "salamander" {
				combo = subscription.ComboHysteria2Salamander
			}
			out.Nodes = append(out.Nodes, subscription.Node{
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
				UpMbps:       intVal(ob["up_mbps"]),
				DownMbps:     intVal(ob["down_mbps"]),
				Insecure:     insecure,
			})
		case "anytls":
			pass := strVal(ob["password"])
			if pass == "" {
				continue
			}
			out.Nodes = append(out.Nodes, subscription.Node{
				Name:        name,
				Source:      subscription.SourceExternal,
				Entry:       subscription.EntryDirect,
				Protocol:    wire.ProtoAnyTLS,
				Combo:       subscription.ComboAnyTLSTLS,
				Server:      server,
				Port:        port,
				UDP:         true,
				Password:    pass,
				Security:    "tls",
				SNI:         sni,
				Fingerprint: fp,
				ALPN:        alpn,
				Insecure:    insecure,
			})
		case "snell":
			psk := strVal(ob["psk"])
			if psk == "" {
				continue
			}
			ver := intVal(ob["version"])
			if ver < 4 || ver > 6 {
				ver = 4
			}
			snellUDP := true
			if rawUDP, hasUDP := ob["udp"]; hasUDP {
				snellUDP = boolVal(rawUDP)
			} else if strings.EqualFold(strVal(ob["network"]), "tcp") {
				snellUDP = false
			}
			out.Nodes = append(out.Nodes, buildSnellNode(name, server, port, psk, ver, "off", snellUDP))
		case "socks":
			out.Nodes = append(out.Nodes, subscription.Node{
				Name:     name,
				Source:   subscription.SourceExternal,
				Entry:    subscription.EntryDirect,
				Protocol: wire.ProtoSocks5,
				Combo:    subscription.ComboSocks5,
				Server:   server,
				Port:     port,
				UDP:      true,
				Username: strVal(ob["username"]),
				Password: strVal(ob["password"]),
			})
		case "http":
			combo := subscription.ComboHTTP
			if tlsEnabled {
				combo = subscription.ComboHTTPS
			}
			out.Nodes = append(out.Nodes, subscription.Node{
				Name:     name,
				Source:   subscription.SourceExternal,
				Entry:    subscription.EntryDirect,
				Protocol: subscription.ProtoHTTP,
				Combo:    combo,
				Server:   server,
				Port:     port,
				Username: strVal(ob["username"]),
				Password: strVal(ob["password"]),
				Security: sec,
				SNI:      sni,
				Insecure: insecure,
			})
		default:
			unsupportedCount++
			if len(out.Skipped) < MaxSkippedNodes {
				out.Skipped = append(out.Skipped, SkippedNode{
					Name:   name,
					Type:   typ,
					Server: server,
					Port:   port,
					Reason: fmt.Sprintf("不支持的协议: %s", typ),
				})
			}
		}
		if len(out.Nodes) > prevNodes {
			out.positions = append(out.positions, idx)
		}
		if len(out.Nodes) == prevNodes && len(out.Skipped) == prevSkipped {
			failedKnown++
		}
	}
	capBundleBudgets(&out)
	if len(out.Nodes) == 0 && unsupportedCount == 0 && nonBuiltIn > 0 {
		return ParseResult{Status: ParseMalformed, Bundle: out, Error: "sing-box outbounds 中全部节点缺少必要字段或格式无效"}
	}
	if len(out.Nodes) == 0 && len(out.Skipped) == 0 {
		return ParseResult{Status: ParseEmptySource, Bundle: out}
	}
	return ParseResult{Status: ParseOK, Bundle: out}
}

// ---------- Surge / Loon [Proxy] 解析 ----------

var knownSurgeLoonKeys = map[string]bool{
	"encrypt-method":      true,
	"password":            true,
	"username":            true,
	"uuid":                true,
	"psk":                 true,
	"version":             true,
	"obfs":                true,
	"obfs-host":           true,
	"obfs-password":       true,
	"udp":                 true,
	"udp-relay":           true,
	"tls":                 true,
	"sni":                 true,
	"skip-cert-verify":    true,
	"ws":                  true,
	"ws-path":             true,
	"ws-headers":          true,
	"transport":           true,
	"path":                true,
	"host":                true,
	"over-tls":            true,
	"tls-name":            true,
	"alterid":             true,
	"vmess-aead":          true,
	"cipher":              true,
	"tfo":                 true,
	"fast-open":           true,
	"block-quic":          true,
	"ecn":                 true,
	"reuse":               true,
	"download-bandwidth":  true,
	"alpn":                true,
	"client-fingerprint":  true,
	"mode":                true,
	"ports":               true,
	"port-hopping":        true,
	"up-mbps":             true,
	"down-mbps":           true,
	"shadow-tls-password": true,
	"shadow-tls-sni":      true,
	"shadow-tls-version":  true,
	"flow":                true,
	"public-key":          true,
	"short-id":            true,
	"spider-x":            true,
	"service-name":        true,
}

func looksLikeSurgeProxy(text string) bool {
	if hasSurgeProxySection(context.Background(), text) {
		return true
	}
	for line := range strings.SplitSeq(text, "\n") {
		if len(line) > maxProxyLineBytes {
			continue
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return false
		}
		rhs := strings.TrimSpace(line[eq+1:])
		first := strings.ToLower(strings.TrimSpace(strings.SplitN(rhs, ",", 2)[0]))
		switch first {
		case "ss", "shadowsocks", "vmess", "trojan", "snell", "hysteria2", "socks5", "http", "https":
			return true
		}
		return false
	}
	return false
}

func parseSurgeProxyDetailed(text string) ParseResult {
	hasSection := hasSurgeProxySection(context.Background(), text)
	inProxy := !hasSection
	out := ParsedBundle{Nodes: []subscription.Node{}, Skipped: []SkippedNode{}}
	parsedAny := false
	failedKnown := 0
	unsupportedCount := 0

	for idx, rawLine := range proxyLines(context.Background(), text) {
		if len(rawLine) > maxProxyLineBytes {
			if inProxy {
				failedKnown++
				if len(out.Skipped) < MaxSkippedNodes {
					out.Skipped = append(out.Skipped, longProxyLine(idx+1))
				}
			}
			continue
		}
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inProxy = strings.EqualFold(line, "[Proxy]")
			continue
		}
		if !inProxy {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:eq])
		parts := strings.Split(line[eq+1:], ",")
		if len(parts) < 1 {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(parts[0]))
		if typ == "direct" || typ == "reject" || typ == "reject-tinygif" {
			continue
		}
		if len(parts) < 3 {
			failedKnown++
			continue
		}
		server := strings.TrimSpace(parts[1])
		port, err := strconv.Atoi(strings.TrimSpace(parts[2]))
		if server == "" || err != nil || port <= 0 || port > 65535 {
			failedKnown++
			continue
		}
		parsedAny = true
		kv := make(map[string]string)
		var positional []string
		for _, tok := range parts[3:] {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			// C14：仅当等号前为已知关键字时按 key=value 解析，防止含 Base64 填充 "=" 的位置密码被误判
			if k, v, ok := strings.Cut(tok, "="); ok && knownSurgeLoonKeys[strings.ToLower(strings.TrimSpace(k))] {
				kv[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
			} else {
				positional = append(positional, strings.Trim(tok, `"`))
			}
		}
		// C14：同时兼容 Surge 的 udp-relay=true 与 Loon 的 udp=true
		udp := parseBoolStr(kv["udp-relay"]) || parseBoolStr(kv["udp"])
		prevNodes := len(out.Nodes)
		prevSkipped := len(out.Skipped)
		switch typ {
		case "ss", "shadowsocks":
			method := kv["encrypt-method"]
			if method == "" && len(positional) >= 1 {
				method = positional[0]
			}
			pass := kv["password"]
			if pass == "" && len(positional) >= 2 {
				pass = positional[1]
			}
			if method == "" || pass == "" {
				failedKnown++
				continue
			}
			out.Nodes = append(out.Nodes, buildSSNode(name, server, port, method, pass, "", "", udp))
		case "vmess":
			// D11：兼容 Surge（username/uuid, ws=true, ws-path, ws-headers, tls=true）
			// 与 Loon（位置参数 cipher+uuid, transport=ws|tcp, path, host, over-tls=true, sni/tls-name）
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
				failedKnown++
				continue
			}
			tr := "tcp"
			if rawTr := strings.ToLower(strings.TrimSpace(kv["transport"])); rawTr != "" {
				if rawTr != "tcp" && rawTr != "ws" {
					unsupportedCount++
					if len(out.Skipped) < MaxSkippedNodes {
						out.Skipped = append(out.Skipped, SkippedNode{
							Name: name, Type: "vmess", Server: server, Port: port,
							Reason: fmt.Sprintf("暂不支持 VMess %s 传输方式", rawTr),
						})
					}
					continue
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
				// Surge ws-headers 形如 "Host:cdn.example.com"
				for _, seg := range strings.Split(kv["ws-headers"], "|") {
					if hk, hv, ok := strings.Cut(seg, ":"); ok && strings.EqualFold(strings.TrimSpace(hk), "host") {
						wsHost = strings.TrimSpace(hv)
						break
					}
				}
			}
			sni := kv["sni"]
			if sni == "" {
				sni = kv["tls-name"]
			}
			out.Nodes = append(out.Nodes, buildVMessNode(name, server, port, uuid, tr, sec, wsHost, wsPath, sni, "", nil, parseBoolStr(kv["skip-cert-verify"]), udp))
		case "trojan":
			pass := kv["password"]
			if pass == "" && len(positional) >= 1 {
				pass = positional[0]
			}
			if pass == "" {
				continue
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
				SNI:       kv["sni"],
				Insecure:  parseBoolStr(kv["skip-cert-verify"]),
			}
			out.Nodes = append(out.Nodes, n)
		case "snell":
			psk := kv["psk"]
			if psk == "" {
				continue
			}
			ver, _ := strconv.Atoi(kv["version"])
			if ver < 4 || ver > 6 {
				ver = 4
			}
			obfs := kv["obfs"]
			if obfs == "" {
				obfs = "off"
			}
			out.Nodes = append(out.Nodes, buildSnellNode(name, server, port, psk, ver, obfs, udp))
		case "hysteria2":
			pass := kv["password"]
			if pass == "" && len(positional) >= 1 {
				pass = positional[0]
			}
			if pass == "" {
				continue
			}
			obfs := kv["obfs"]
			obfsPass := kv["obfs-password"]
			combo := subscription.ComboHysteria2
			if obfs == "salamander" {
				combo = subscription.ComboHysteria2Salamander
			}
			out.Nodes = append(out.Nodes, subscription.Node{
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
				SNI:          kv["sni"],
				Obfs:         obfs,
				ObfsPassword: obfsPass,
				Insecure:     parseBoolStr(kv["skip-cert-verify"]),
			})
		case "socks5":
			user := kv["username"]
			pass := kv["password"]
			if user == "" && len(positional) >= 1 {
				user = positional[0]
			}
			if pass == "" && len(positional) >= 2 {
				pass = positional[1]
			}
			out.Nodes = append(out.Nodes, subscription.Node{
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
			})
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
			if typ == "https" {
				combo = subscription.ComboHTTPS
				sec = "tls"
			}
			out.Nodes = append(out.Nodes, subscription.Node{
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
				SNI:      kv["sni"],
				Insecure: parseBoolStr(kv["skip-cert-verify"]),
			})
		default:
			unsupportedCount++
			if len(out.Skipped) < MaxSkippedNodes {
				out.Skipped = append(out.Skipped, SkippedNode{
					Name:   name,
					Type:   typ,
					Server: server,
					Port:   port,
					Reason: fmt.Sprintf("不支持的协议: %s", typ),
				})
			}
		}
		if len(out.Nodes) == prevNodes && len(out.Skipped) == prevSkipped {
			failedKnown++
		}
		if len(out.Nodes) >= MaxRawParsedNodes {
			break
		}
	}
	capBundleBudgets(&out)
	if len(out.Nodes) == 0 && unsupportedCount == 0 && (parsedAny || failedKnown > 0) {
		return ParseResult{Status: ParseMalformed, Bundle: out, Error: "Surge/Loon 配置中全部节点缺少必要字段或格式无效"}
	}
	if !parsedAny {
		if hasSection {
			return ParseResult{Status: ParseEmptySource, Bundle: out}
		}
		return ParseResult{Status: ParseMalformed, Bundle: out, Error: "Surge/Loon 代理行格式错误"}
	}
	return ParseResult{Status: ParseOK, Bundle: out}
}

// ---------- 辅助转换函数 ----------

func splitHostPortInt(hp string) (string, int, bool) {
	hp = strings.TrimSpace(hp)
	if hp == "" {
		return "", 0, false
	}
	// IPv6 [::1]:443
	if strings.HasPrefix(hp, "[") {
		end := strings.IndexByte(hp, ']')
		if end <= 1 || end+2 > len(hp) || hp[end+1] != ':' {
			return "", 0, false
		}
		p, err := strconv.Atoi(hp[end+2:])
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, false
		}
		return hp[1:end], p, true
	}
	colon := strings.LastIndexByte(hp, ':')
	if colon <= 0 {
		return "", 0, false
	}
	p, err := strconv.Atoi(hp[colon+1:])
	if err != nil || p <= 0 || p > 65535 {
		return "", 0, false
	}
	return hp[:colon], p, true
}

func strVal(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatInt(int64(x), 10)
	default:
		return ""
	}
}

func intVal(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func boolVal(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return parseBoolStr(x)
	case int:
		return x != 0
	case float64:
		return x != 0
	default:
		return false
	}
}

func parseBoolStr(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func strSliceVal(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s := strVal(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if x == "" {
			return nil
		}
		var out []string
		for _, part := range strings.Split(x, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return out
	default:
		return nil
	}
}
