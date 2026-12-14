package subscription

import (
	"bytes"

	"gopkg.in/yaml.v3"

	"zproxy/internal/wire"
)

type egernRenderer func(n Node, name string) (map[string]any, bool)

var egernRenderers = map[string]egernRenderer{
	wire.ProtoSocks5:      renderSocks5Egern,
	ProtoHTTP:             renderHTTPEgern,
	wire.ProtoSS2022:      renderSS2022Egern,
	wire.ProtoShadowsocks: renderShadowsocksEgern,
	wire.ProtoVLESS:       renderVLESSEgern,
	wire.ProtoTrojan:      renderTrojanEgern,
	wire.ProtoVMess:       renderVMessEgern,
	wire.ProtoAnyTLS:      renderAnyTLSEgern,
	wire.ProtoHysteria2:   renderHysteria2Egern,
	wire.ProtoSnell:       renderSnellEgern,
}

type egernConfig struct {
	Proxies []map[string]any `yaml:"proxies"`
}

var egernReservedNames = map[string]bool{
	"direct": true,
	"reject": true,
	"proxy":  true,
}

// renderEgern 按 Egern YAML proxies 列表格式渲染订阅。
// 参考官方文档：https://egernapp.com/docs/configuration/proxies
func renderEgern(nodes []Node) string {
	proxies := make([]map[string]any, 0, len(nodes))
	usedNames := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		if n.InfoOnly {
			name := allocateUniqueTag(n.Name, "Node", " #", usedNames, egernReservedNames)
			proxies = append(proxies, map[string]any{
				"shadowsocks": map[string]any{
					"name":      name,
					"server":    infoNodeServer,
					"port":      infoNodePort,
					"method":    infoNodeMethod,
					"password":  infoNodePassword,
					"udp_relay": false,
				},
			})
			continue
		}
		fn, ok := egernRenderers[n.Protocol]
		if !ok {
			continue
		}
		name := allocateUniqueTag(n.Name, "Node", " #", usedNames, egernReservedNames)
		if item, ok := fn(n, name); ok && len(item) > 0 {
			proxies = append(proxies, item)
		}
	}

	cfg := egernConfig{Proxies: proxies}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	_ = enc.Encode(cfg)
	_ = enc.Close()
	return buf.String()
}

func renderShadowsocksEgern(n Node, name string) (map[string]any, bool) {
	method := n.Method
	// Egern 官方文档中 ChaCha20-IETF-Poly1305 的 method 取值为 chacha20-poly1305
	if method == "chacha20-ietf-poly1305" {
		method = "chacha20-poly1305"
	}
	m := map[string]any{
		"name":      name,
		"server":    n.Server,
		"port":      n.Port,
		"method":    method,
		"password":  n.Password,
		"udp_relay": n.UDP,
	}
	if n.ShadowTLS != nil {
		m["shadow_tls"] = map[string]any{
			"password": n.ShadowTLS.Password,
			"sni":      n.ShadowTLS.SNI,
		}
	}
	return map[string]any{"shadowsocks": m}, true
}

func renderSS2022Egern(n Node, name string) (map[string]any, bool) {
	return renderShadowsocksEgern(n, name)
}

func renderSnellEgern(n Node, name string) (map[string]any, bool) {
	if (n.SnellVersion != 4 && n.SnellVersion != 5) || n.ShadowTLS != nil {
		return nil, false
	}
	m := map[string]any{
		"name":      name,
		"server":    n.Server,
		"port":      n.Port,
		"psk":       n.SnellPSK,
		"version":   n.SnellVersion,
		"udp_relay": n.UDP,
	}
	if n.SnellObfs == "http" || n.SnellObfs == "tls" {
		m["obfs"] = n.SnellObfs
	}
	return map[string]any{"snell": m}, true
}

func renderTrojanEgern(n Node, name string) (map[string]any, bool) {
	if n.Transport == "grpc" {
		return nil, false
	}
	m := map[string]any{
		"name":      name,
		"server":    n.Server,
		"port":      n.Port,
		"password":  n.Password,
		"udp_relay": n.UDP,
	}
	if n.SNI != "" {
		m["sni"] = n.SNI
	}
	if n.Security == "reality" {
		m["reality"] = buildEgernReality(n)
	} else {
		applyEgernTLSVerify(m, n, false)
	}
	return map[string]any{"trojan": m}, true
}

func renderAnyTLSEgern(n Node, name string) (map[string]any, bool) {
	m := map[string]any{
		"name":      name,
		"server":    n.Server,
		"port":      n.Port,
		"password":  n.Password,
		"udp_relay": n.UDP,
	}
	if n.SNI != "" {
		m["sni"] = n.SNI
	}
	if n.Security == "reality" {
		m["reality"] = buildEgernReality(n)
	} else {
		// Egern AnyTLS 省略 skip_tls_verify 时默认为 true，故正常 TLS 显式写 false
		applyEgernTLSVerify(m, n, true)
	}
	return map[string]any{"anytls": m}, true
}

func renderHysteria2Egern(n Node, name string) (map[string]any, bool) {
	m := map[string]any{
		"name":   name,
		"server": n.Server,
		"port":   n.Port,
		"auth":   n.Password,
	}
	if n.SNI != "" {
		m["sni"] = n.SNI
	}
	if n.Obfs == "salamander" && n.ObfsPassword != "" {
		m["obfs"] = "salamander"
		m["obfs_password"] = n.ObfsPassword
	}
	if n.PortHopping != "" {
		m["port_hopping"] = n.PortHopping
		m["port_hopping_interval"] = 30
	}
	if n.UpMbps > 0 {
		m["bandwidth"] = n.UpMbps
	}
	applyEgernTLSVerify(m, n, false)
	return map[string]any{"hysteria2": m}, true
}

func renderSocks5Egern(n Node, name string) (map[string]any, bool) {
	m := map[string]any{
		"name":      name,
		"server":    n.Server,
		"port":      n.Port,
		"udp_relay": n.UDP,
	}
	if n.Username != "" {
		m["username"] = n.Username
	}
	if n.Password != "" {
		m["password"] = n.Password
	}
	return map[string]any{"socks5": m}, true
}

func renderVMessEgern(n Node, name string) (map[string]any, bool) {
	m := map[string]any{
		"name":      name,
		"server":    n.Server,
		"port":      n.Port,
		"user_id":   n.UUID,
		"security":  "aes-128-gcm",
		"legacy":    false,
		"udp_relay": n.UDP,
	}
	if tr := buildEgernTransport(n); tr != nil {
		m["transport"] = tr
	}
	return map[string]any{"vmess": m}, true
}

func renderVLESSEgern(n Node, name string) (map[string]any, bool) {
	if (n.Encryption != "" && n.Encryption != "none") ||
		n.Transport == "xhttp" ||
		n.XHTTPSplit != nil {
		return nil, false
	}
	m := map[string]any{
		"name":      name,
		"server":    n.Server,
		"port":      n.Port,
		"user_id":   n.UUID,
		"udp_relay": n.UDP,
	}
	if n.Flow != "" {
		m["flow"] = n.Flow
	}
	if tr := buildEgernTransport(n); tr != nil {
		m["transport"] = tr
	}
	return map[string]any{"vless": m}, true
}

func buildEgernTransport(n Node) map[string]any {
	switch n.Transport {
	case "ws":
		ws := map[string]any{}
		if n.WSPath != "" {
			ws["path"] = n.WSPath
		}
		if n.WSHost != "" {
			ws["headers"] = map[string]string{"Host": n.WSHost}
		}
		if n.Security == "tls" {
			if n.SNI != "" {
				ws["sni"] = n.SNI
			}
			applyEgernTLSVerify(ws, n, false)
			return map[string]any{"wss": ws}
		}
		return map[string]any{"ws": ws}
	case "grpc":
		grpc := map[string]any{}
		if n.GRPCServiceName != "" {
			grpc["service_name"] = n.GRPCServiceName
		}
		if n.SNI != "" {
			grpc["sni"] = n.SNI
		}
		if n.Security == "reality" {
			grpc["reality"] = buildEgernReality(n)
		} else {
			applyEgernTLSVerify(grpc, n, false)
		}
		return map[string]any{"grpc": grpc}
	default: // tcp
		switch n.Security {
		case "reality":
			tls := map[string]any{
				"reality": buildEgernReality(n),
			}
			if n.SNI != "" {
				tls["sni"] = n.SNI
			}
			return map[string]any{"tls": tls}
		case "tls":
			tls := map[string]any{}
			if n.SNI != "" {
				tls["sni"] = n.SNI
			}
			applyEgernTLSVerify(tls, n, false)
			return map[string]any{"tls": tls}
		default:
			return nil
		}
	}
}

func buildEgernReality(n Node) map[string]any {
	r := map[string]any{
		"public_key": n.PublicKey,
	}
	if n.ShortID != "" {
		r["short_id"] = n.ShortID
	}
	return r
}

func applyEgernTLSVerify(m map[string]any, n Node, explicitFalse bool) {
	if n.Insecure {
		if n.PinSHA256 != "" {
			m["fingerprint_sha256"] = n.PinSHA256
			if explicitFalse {
				m["skip_tls_verify"] = false
			}
		} else {
			m["skip_tls_verify"] = true
		}
		return
	}
	if explicitFalse {
		m["skip_tls_verify"] = false
	}
}
