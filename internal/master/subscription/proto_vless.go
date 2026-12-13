package subscription

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/logx"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

var subWarnRL = logx.NewRateLimiter(10*time.Minute, 256)

func warnSubInbound(log *slog.Logger, inboundID int64, reason, msg string, attrs ...any) {
	if log == nil {
		return
	}
	if ok, sup := subWarnRL.Allow(reason + ":" + strconv.FormatInt(inboundID, 10)); ok {
		if sup > 0 {
			attrs = append(attrs, "suppressed", sup)
		}
		log.Warn(msg, attrs...)
	}
}

func parseVLESSNode(inb store.Inbound, u store.User, landingNode store.Node, _ map[int64]int, certs map[int64]store.Certificate, log *slog.Logger) (Node, bool) {
	var s wire.VLESSSettings
	if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil {
		return Node{}, false
	}

	transport := s.Transport.Type
	if transport == "" {
		transport = "tcp"
	}

	secType := s.Security.Type
	if secType == "" {
		secType = "none"
	}

	var clientEnc string
	if dec := strings.TrimSpace(s.Decryption); dec != "" && dec != "none" {
		derived, err := DeriveVLESSEncryption(dec)
		if err != nil {
			warnSubInbound(log, inb.ID, "vless_decryption", "subscription: invalid vless decryption, skipping inbound",
				"inbound_id", inb.ID, "err", err)
			return Node{}, false
		}
		clientEnc = derived
	}

	n := Node{
		ProtoLabel: ProtocolDisplayName(inb.Protocol, inb.SettingsJSON),
		Server:     landingNode.Address,
		Port:       inb.EffectivePublicPort(),
		UDP:        s.UDP,
		UUID:       u.UUID,
		Flow:       s.Flow,
		Encryption: clientEnc,
		Transport:  transport,
		Security:   secType,
	}

	switch transport {
	case "ws":
		n.WSPath = s.Transport.Path
		if n.WSPath == "" {
			n.WSPath = "/"
		}
		n.WSHost = s.Transport.Host
	case "grpc":
		n.GRPCServiceName = s.Transport.ServiceName
	case "xhttp":
		n.XHTTPPath = s.Transport.Path
		if n.XHTTPPath == "" {
			n.XHTTPPath = "/"
		}
		n.XHTTPHost = s.Transport.Host
		n.XHTTPMode = s.Transport.Mode
		if n.XHTTPMode == "" {
			n.XHTTPMode = "auto"
		}
		switch n.XHTTPMode {
		case "auto", "packet-up", "stream-up", "stream-one":
		default:
			warnSubInbound(log, inb.ID, "xhttp_mode", "subscription: unsupported xhttp mode, skipping inbound",
				"inbound_id", inb.ID, "mode", n.XHTTPMode)
			return Node{}, false
		}
		if compactExtra, ok := normalizeXHTTPExtra(s.Transport.Extra); ok {
			n.XHTTPExtra = compactExtra
		}
	}

	switch secType {
	case "reality":
		if !applyRealitySettings(&n, s.Security.Reality) {
			return Node{}, false
		}
	case "tls":
		meta := resolveTLSMeta(inb, s.Security.CertPEM, landingNode.Address, certs)
		n.SNI = meta.SNI
		n.ALPN = append([]string(nil), s.Security.ALPN...)
		if meta.SelfSigned {
			n.Insecure = true
			n.PinSHA256 = meta.PinSHA256
			n.PubKeySHA256 = meta.PubKeySHA256
			n.CertPEM = meta.CertPEM
			if log != nil {
				log.Debug("subscription: self-signed TLS certificate detected, emitting certificate pinning",
					"inbound_id", inb.ID, "protocol", inb.Protocol)
			}
		}
	}

	n.Combo = classifyVLESSCombo(transport, secType, s.Flow, clientEnc != "")
	return n, true
}

func classifyVLESSCombo(transport, secType, flow string, hasEncryption bool) ProtoCombo {
	hasVision := flow == "xtls-rprx-vision"
	switch transport {
	case "tcp":
		if hasEncryption {
			return ComboVLESSTCPENC
		}
		switch secType {
		case "tls":
			if hasVision {
				return ComboVLESSTCPTLSVision
			}
			return ComboVLESSTCPTLS
		case "reality":
			if hasVision {
				return ComboVLESSTCPRealityVis
			}
			return ComboVLESSTCPReality
		default:
			return ComboVLESSTCPNone
		}
	case "ws":
		if secType == "tls" {
			return ComboVLESSWSTLS
		}
		return ComboVLESSWSNone
	case "grpc":
		if secType == "reality" {
			return ComboVLESSGRPCReality
		}
		return ComboVLESSGRPCTLS
	case "xhttp":
		if hasEncryption {
			return ComboVLESSXHTTPENC
		}
		switch secType {
		case "reality":
			return ComboVLESSXHTTPReality
		case "tls":
			return ComboVLESSXHTTPTLS
		default:
			return ComboVLESSXHTTPNone
		}
	default:
		return ComboVLESSTCPNone
	}
}

// DeriveVLESSEncryption 校验服务端 VLESS decryption 串并派生客户端订阅用的 encryption 串。
func DeriveVLESSEncryption(decryption string) (string, error) {
	decryption = strings.TrimSpace(decryption)
	s := strings.Split(decryption, ".")
	if len(s) < 4 || s[0] != "mlkem768x25519plus" {
		return "", fmt.Errorf("invalid vless decryption format: must start with mlkem768x25519plus")
	}
	switch s[1] {
	case "native", "xorpub", "random":
	default:
		return "", fmt.Errorf("unsupported vless decryption mode %q", s[1])
	}
	t := strings.SplitN(strings.TrimSuffix(s[2], "s"), "-", 2)
	if _, err := strconv.Atoi(t[0]); err != nil {
		return "", fmt.Errorf("invalid vless decryption ticket duration %q", s[2])
	}
	if len(t) == 2 {
		if _, err := strconv.Atoi(t[1]); err != nil {
			return "", fmt.Errorf("invalid vless decryption ticket range %q", s[2])
		}
	}

	clientParts := []string{"mlkem768x25519plus", s[1], "0rtt"}
	keyCount := 0
	for _, seg := range s[3:] {
		if len(seg) < 20 {
			if keyCount > 0 {
				return "", fmt.Errorf("invalid vless decryption: padding segment after key")
			}
			clientParts = append(clientParts, seg)
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(seg)
		if err != nil {
			return "", fmt.Errorf("invalid vless decryption key base64url: %w", err)
		}
		switch len(raw) {
		case 32:
			priv, err := ecdh.X25519().NewPrivateKey(raw)
			if err != nil {
				return "", fmt.Errorf("invalid x25519 vless decryption key: %w", err)
			}
			clientParts = append(clientParts, base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()))
			keyCount++
		case 64:
			dk, err := mlkem.NewDecapsulationKey768(raw)
			if err != nil {
				return "", fmt.Errorf("invalid mlkem768 vless decryption key: %w", err)
			}
			clientParts = append(clientParts, base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes()))
			keyCount++
		default:
			return "", fmt.Errorf("invalid vless decryption key length %d (must be 32 or 64 bytes)", len(raw))
		}
	}
	if keyCount == 0 {
		return "", fmt.Errorf("vless decryption must contain at least one key")
	}
	return strings.Join(clientParts, "."), nil
}

// normalizeXHTTPExtra 校验并压缩 XHTTP extra JSON 对象，排除空对象与 #12 的 downloadSettings。
func normalizeXHTTPExtra(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return "", false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || len(obj) == 0 {
		return "", false
	}
	for k := range obj {
		if strings.EqualFold(k, "downloadSettings") || strings.EqualFold(k, "acceptProxyProtocol") {
			delete(obj, k)
		}
	}
	if len(obj) == 0 {
		return "", false
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return "", false
	}
	return string(b), true
}

// applyXHTTPSplit 将 #12 XHTTP 上下行分离元数据应用到基础 VLESS XHTTP 节点：
// 上行走 cdn_host:cdn_port (TLS + XHTTP)，下行走 download_host(或节点地址) + 绑定的 REALITY 入站参数。
func applyXHTTPSplit(n *Node, sp store.XHTTPSplitDetail, fallbackNodeAddr string, log *slog.Logger) bool {
	if n.Transport != "xhttp" {
		return false
	}
	if !sp.DownloadInbound.Enabled || sp.DownloadInbound.Port <= 0 {
		warnSubInbound(log, sp.Split.InboundID, "xhttp_split_disabled", "subscription: xhttp split download inbound disabled or invalid, skipping",
			"inbound_id", sp.Split.InboundID, "download_inbound_id", sp.Split.DownloadInboundID)
		return false
	}
	var dlSettings wire.VLESSSettings
	if err := json.Unmarshal([]byte(sp.DownloadInbound.SettingsJSON), &dlSettings); err != nil || dlSettings.Security.Reality == nil {
		warnSubInbound(log, sp.Split.InboundID, "xhttp_split_reality", "subscription: invalid xhttp split download reality settings, skipping",
			"inbound_id", sp.Split.InboundID, "download_inbound_id", sp.Split.DownloadInboundID)
		return false
	}
	pubKey := sp.DownloadPublicKey
	if pubKey == "" {
		var err error
		pubKey, err = deriveRealityPublicKey(dlSettings.Security.Reality.PrivateKey)
		if err != nil || pubKey == "" {
			return false
		}
	}

	cdnHost := strings.TrimSpace(sp.Split.CDNHost)
	if cdnHost == "" {
		return false
	}
	cdnPort := sp.Split.CDNPort
	if cdnPort <= 0 {
		cdnPort = 443
	}

	dlAddr := strings.TrimSpace(sp.Split.DownloadHost)
	if dlAddr == "" {
		dlAddr = strings.TrimSpace(sp.DownloadNodeAddress)
	}
	if dlAddr == "" {
		dlAddr = fallbackNodeAddr
	}
	if dlAddr == "" {
		return false
	}

	dlSNI := ""
	if len(dlSettings.Security.Reality.ServerNames) > 0 {
		dlSNI = dlSettings.Security.Reality.ServerNames[0]
	} else if dlSettings.Security.Reality.Dest != "" {
		if h, _, err := net.SplitHostPort(dlSettings.Security.Reality.Dest); err == nil {
			dlSNI = h
		} else {
			dlSNI = dlSettings.Security.Reality.Dest
		}
	}
	dlShortID := ""
	if len(dlSettings.Security.Reality.ShortIDs) > 0 {
		dlShortID = dlSettings.Security.Reality.ShortIDs[0]
	}

	path := n.XHTTPPath
	if path == "" {
		path = "/"
	}
	mode := n.XHTTPMode
	if mode == "" {
		mode = "auto"
	}

	// 上行（主通道）指向 CDN / Nginx HTTPS 入口；清除源站自签证书固定字段，避免连接 CDN 时 TLS 固定校验失败。
	n.Server = cdnHost
	n.Port = cdnPort
	n.Security = "tls"
	n.SNI = cdnHost
	n.Insecure = false
	n.PinSHA256 = ""
	n.PubKeySHA256 = ""
	n.CertPEM = ""
	if len(n.ALPN) == 0 {
		n.ALPN = []string{"h2"}
	}
	if n.XHTTPHost == "" {
		n.XHTTPHost = cdnHost
	}
	n.Fingerprint = "chrome"
	n.Combo = ComboVLESSXHTTPSplit
	n.ProtoLabel = "VLESS XHTTP 分离"
	n.XHTTPSplit = &XHTTPSplitDownload{
		Address:     dlAddr,
		Port:        sp.DownloadInbound.EffectivePublicPort(),
		SNI:         dlSNI,
		PublicKey:   pubKey,
		ShortID:     dlShortID,
		Fingerprint: "chrome",
		SpiderX:     "/",
		Path:        path,
		Host:        dlSNI,
		Mode:        mode,
	}
	return true
}

// buildXHTTPURIExtra 合并用户 extra 与 #12 downloadSettings，返回紧凑 JSON 字符串。
func buildXHTTPURIExtra(n Node) string {
	if n.XHTTPSplit == nil {
		return n.XHTTPExtra
	}
	obj := make(map[string]any)
	if n.XHTTPExtra != "" {
		_ = json.Unmarshal([]byte(n.XHTTPExtra), &obj)
	}
	dl := n.XHTTPSplit
	fp := dl.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	spx := dl.SpiderX
	if spx == "" {
		spx = "/"
	}
	dlPath := dl.Path
	if dlPath == "" {
		dlPath = n.XHTTPPath
	}
	if dlPath == "" {
		dlPath = "/"
	}
	dlMode := dl.Mode
	if dlMode == "" {
		dlMode = n.XHTTPMode
	}
	if dlMode == "" {
		dlMode = "auto"
	}
	xhttpSettings := map[string]any{
		"path": dlPath,
		"mode": dlMode,
	}
	if dl.Host != "" {
		xhttpSettings["host"] = dl.Host
	}
	realitySettings := map[string]any{
		"fingerprint": fp,
		"serverName":  dl.SNI,
		"publicKey":   dl.PublicKey,
		"shortId":     dl.ShortID,
		"spiderX":     spx,
	}
	obj["downloadSettings"] = map[string]any{
		"address":         dl.Address,
		"port":            dl.Port,
		"network":         "xhttp",
		"security":        "reality",
		"realitySettings": realitySettings,
		"xhttpSettings":   xhttpSettings,
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return n.XHTTPExtra
	}
	return string(b)
}

func renderVLESSURI(target Target, n Node) (string, bool) {
	enc := n.Encryption
	if enc == "" {
		enc = "none"
	}
	params := []queryParam{
		{key: "encryption", val: enc},
		{key: "security", val: n.Security},
		{key: "type", val: n.Transport},
	}
	if n.Flow != "" {
		params = append(params, queryParam{key: "flow", val: n.Flow})
	}
	if n.Security == "tls" || n.Security == "reality" {
		params = append(params, queryParam{key: "sni", val: n.SNI})
		if len(n.ALPN) > 0 {
			params = append(params, queryParam{key: "alpn", val: strings.Join(n.ALPN, ",")})
		}
	}
	if n.Security == "tls" && n.Insecure {
		if target != TargetShadowrocket && n.PinSHA256 != "" {
			params = append(params, queryParam{key: "pcs", val: n.PinSHA256})
		} else {
			params = append(params, queryParam{key: "allowInsecure", val: "1"})
		}
	}
	if n.Security == "reality" {
		params = append(params,
			queryParam{key: "fp", val: n.Fingerprint},
			queryParam{key: "pbk", val: n.PublicKey},
			queryParam{key: "sid", val: n.ShortID},
			queryParam{key: "spx", val: n.SpiderX},
		)
	}
	switch n.Transport {
	case "ws":
		params = append(params, queryParam{key: "path", val: n.WSPath})
		if n.WSHost != "" {
			params = append(params, queryParam{key: "host", val: n.WSHost})
		}
	case "grpc":
		params = append(params,
			queryParam{key: "serviceName", val: n.GRPCServiceName},
			queryParam{key: "mode", val: "gun"},
		)
	case "xhttp":
		path := n.XHTTPPath
		if path == "" {
			path = "/"
		}
		mode := n.XHTTPMode
		if mode == "" {
			mode = "auto"
		}
		params = append(params,
			queryParam{key: "path", val: path},
			queryParam{key: "mode", val: mode},
		)
		if n.XHTTPHost != "" {
			params = append(params, queryParam{key: "host", val: n.XHTTPHost})
		}
		if extra := buildXHTTPURIExtra(n); extra != "" {
			params = append(params, queryParam{key: "extra", val: extra})
		}
	}
	q := encodeQuerySorted(params)
	return fmt.Sprintf("vless://%s@%s?%s#%s", n.UUID, formatHostPort(n.Server, n.Port), q, encodeFragment(n.Name)), true
}

func renderVLESSClash(_ Target, n Node) (map[string]any, bool) {
	m := map[string]any{
		"name":    n.Name,
		"type":    "vless",
		"server":  n.Server,
		"port":    n.Port,
		"uuid":    n.UUID,
		"udp":     n.UDP,
		"network": n.Transport,
	}
	if n.Flow != "" {
		m["flow"] = n.Flow
	}
	if n.Encryption != "" && n.Encryption != "none" {
		m["encryption"] = n.Encryption
	}
	if n.Security == "tls" || n.Security == "reality" {
		m["tls"] = true
		if n.SNI != "" {
			m["servername"] = n.SNI
		}
		if len(n.ALPN) > 0 {
			m["alpn"] = n.ALPN
		}
		if n.Fingerprint != "" && n.Security == "tls" {
			m["client-fingerprint"] = n.Fingerprint
		}
	}
	if n.Security == "tls" && n.Insecure {
		if n.PinSHA256 != "" {
			m["fingerprint"] = n.PinSHA256
		} else {
			m["skip-cert-verify"] = true
		}
	}
	if n.Security == "reality" {
		m["client-fingerprint"] = n.Fingerprint
		ropts := map[string]any{
			"public-key": n.PublicKey,
		}
		if n.ShortID != "" {
			ropts["short-id"] = n.ShortID
		}
		m["reality-opts"] = ropts
	}
	switch n.Transport {
	case "ws":
		wopts := map[string]any{"path": n.WSPath}
		if n.WSHost != "" {
			wopts["headers"] = map[string]any{"Host": n.WSHost}
		}
		m["ws-opts"] = wopts
	case "grpc":
		m["grpc-opts"] = map[string]any{"grpc-service-name": n.GRPCServiceName}
	case "xhttp":
		path := n.XHTTPPath
		if path == "" {
			path = "/"
		}
		mode := n.XHTTPMode
		if mode == "" {
			mode = "auto"
		}
		xopts := map[string]any{
			"path": path,
			"mode": mode,
		}
		if n.XHTTPHost != "" {
			xopts["host"] = n.XHTTPHost
		}
		applyClashXHTTPExtra(xopts, n.XHTTPExtra)
		if dl := n.XHTTPSplit; dl != nil {
			dlPath := dl.Path
			if dlPath == "" {
				dlPath = path
			}
			dlFP := dl.Fingerprint
			if dlFP == "" {
				dlFP = "chrome"
			}
			ropts := map[string]any{
				"public-key": dl.PublicKey,
			}
			if dl.ShortID != "" {
				ropts["short-id"] = dl.ShortID
			}
			dlCfg := map[string]any{
				"server":             dl.Address,
				"port":               dl.Port,
				"tls":                true,
				"servername":         dl.SNI,
				"client-fingerprint": dlFP,
				"reality-opts":       ropts,
				"path":               dlPath,
			}
			if dl.Host != "" {
				dlCfg["host"] = dl.Host
			}
			xopts["download-settings"] = dlCfg
		}
		m["xhttp-opts"] = xopts
	}
	return m, true
}

// applyClashXHTTPExtra 将 XHTTP extra 中 mihomo xhttp-opts 支持的常用字段映射为 kebab-case。
func applyClashXHTTPExtra(xopts map[string]any, extraJSON string) {
	if extraJSON == "" {
		return
	}
	var ex map[string]any
	if err := json.Unmarshal([]byte(extraJSON), &ex); err != nil {
		return
	}
	keyMap := map[string]string{
		"headers":              "headers",
		"xPaddingBytes":        "x-padding-bytes",
		"noGRPCHeader":         "no-grpc-header",
		"scMaxEachPostBytes":   "sc-max-each-post-bytes",
		"scMinPostsIntervalMs": "sc-min-posts-interval-ms",
		"scMaxBufferedPosts":   "sc-max-buffered-posts",
	}
	for src, dst := range keyMap {
		if v, ok := ex[src]; ok && v != nil {
			xopts[dst] = v
		}
	}
}

func renderVLESSSingBox(_ Target, n Node) (map[string]any, bool) {
	ob := map[string]any{
		"type":        "vless",
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
		"uuid":        n.UUID,
	}
	if n.Flow != "" {
		ob["flow"] = n.Flow
	}
	if n.Security == "tls" || n.Security == "reality" {
		ob["tls"] = buildSingBoxTLS(n)
	}
	if tr := buildSingBoxTransport(n); tr != nil {
		ob["transport"] = tr
	}
	return ob, true
}

func renderVLESSSurge(n Node) (string, bool) {
	parts := []string{
		"vless",
		n.Server,
		fmt.Sprintf("%d", n.Port),
		"username=" + n.UUID,
	}
	if n.Flow != "" {
		parts = append(parts, "flow="+n.Flow)
	}
	if n.Encryption != "" && n.Encryption != "none" {
		parts = append(parts, "encryption="+n.Encryption)
	}
	if n.Security == "tls" {
		parts = append(parts, "tls=true")
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		if n.Insecure {
			if n.PinSHA256 != "" {
				parts = append(parts, "server-cert-fingerprint-sha256="+n.PinSHA256)
			} else {
				parts = append(parts, "skip-cert-verify=true")
			}
		}
	} else if n.Security == "reality" {
		parts = append(parts, "tls=true")
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		parts = append(parts, "reality-public-key="+n.PublicKey)
		if n.ShortID != "" {
			parts = append(parts, "reality-short-id="+n.ShortID)
		}
	}
	switch n.Transport {
	case "ws":
		parts = append(parts, "ws=true", "ws-path="+n.WSPath)
		if n.WSHost != "" {
			parts = append(parts, "ws-headers=Host:"+n.WSHost)
		}
	case "grpc":
		parts = append(parts, "grpc=true", "grpc-service-name="+n.GRPCServiceName)
	case "xhttp":
		path := n.XHTTPPath
		if path == "" {
			path = "/"
		}
		mode := n.XHTTPMode
		if mode == "" {
			mode = "auto"
		}
		parts = append(parts, "xhttp=true", "xhttp-path="+path, "xhttp-mode="+mode)
		if n.XHTTPHost != "" {
			parts = append(parts, "xhttp-host="+n.XHTTPHost)
		}
	}
	if n.UDP {
		parts = append(parts, "udp-relay=true")
	}
	return strings.Join(parts, ", "), true
}
