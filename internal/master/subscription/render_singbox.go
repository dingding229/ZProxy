package subscription

import (
	"encoding/json"

	"zproxy/internal/wire"
)

type singboxRenderer func(target Target, n Node) (map[string]any, bool)

var singboxRenderers = map[string]singboxRenderer{
	wire.ProtoSocks5:      renderSocks5SingBox,
	wire.ProtoSS2022:      renderSS2022SingBox,
	wire.ProtoShadowsocks: renderShadowsocksSingBox,
	wire.ProtoVLESS:       renderVLESSSingBox,
	wire.ProtoTrojan:      renderTrojanSingBox,
	wire.ProtoVMess:       renderVMessSingBox,
	wire.ProtoAnyTLS:      renderAnyTLSSingBox,
	wire.ProtoHysteria2:   renderHysteria2SingBox,
	wire.ProtoSnell:       renderSnellSingBox,
}

func renderSingBox(target Target, nodes []Node) string {
	nodeOutbounds := make([]map[string]any, 0, len(nodes))
	tags := make([]string, 0, len(nodes))
	for _, n := range nodes {
		fn, ok := singboxRenderers[n.Protocol]
		if !ok {
			continue
		}
		if ob, ok := fn(target, n); ok && len(ob) > 0 {
			nodeOutbounds = append(nodeOutbounds, ob)
			tags = append(tags, n.Name)
		}
	}

	outbounds := make([]map[string]any, 0, len(nodeOutbounds)+3)
	if len(tags) > 0 {
		selectorMembers := make([]string, 0, len(tags)+1)
		selectorMembers = append(selectorMembers, "auto")
		selectorMembers = append(selectorMembers, tags...)
		outbounds = append(outbounds, map[string]any{
			"type":      "selector",
			"tag":       "proxy",
			"outbounds": selectorMembers,
		})
		outbounds = append(outbounds, map[string]any{
			"type":      "urltest",
			"tag":       "auto",
			"outbounds": tags,
			"url":       "https://www.gstatic.com/generate_204",
			"interval":  "5m",
		})
		outbounds = append(outbounds, nodeOutbounds...)
	} else {
		outbounds = append(outbounds, map[string]any{
			"type":      "selector",
			"tag":       "proxy",
			"outbounds": []string{"direct"},
		})
	}
	outbounds = append(outbounds, map[string]any{
		"type": "direct",
		"tag":  "direct",
	})

	doc := map[string]any{
		"outbounds": outbounds,
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return string(b) + "\n"
}

func buildSingBoxTLS(n Node) map[string]any {
	tlsCfg := map[string]any{
		"enabled": true,
	}
	if n.SNI != "" {
		tlsCfg["server_name"] = n.SNI
	}
	if len(n.ALPN) > 0 {
		tlsCfg["alpn"] = n.ALPN
	} else if n.Transport == "ws" {
		// WebSocket Upgrade 仅支持 HTTP/1.1，避免与服务端默认 ALPN 协商为 h2 导致握手后被关闭。
		tlsCfg["alpn"] = []string{"http/1.1"}
	}
	if n.Security == "reality" {
		fp := n.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		tlsCfg["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": fp,
		}
		realityCfg := map[string]any{
			"enabled":    true,
			"public_key": n.PublicKey,
		}
		if n.ShortID != "" {
			realityCfg["short_id"] = n.ShortID
		}
		tlsCfg["reality"] = realityCfg
	} else if n.Insecure {
		switch {
		case n.PubKeySHA256 != "":
			tlsCfg["certificate_public_key_sha256"] = []string{n.PubKeySHA256}
		case n.CertPEM != "":
			tlsCfg["certificate"] = n.CertPEM
		default:
			tlsCfg["insecure"] = true
		}
	}
	return tlsCfg
}

func buildSingBoxTransport(n Node) map[string]any {
	switch n.Transport {
	case "ws":
		tr := map[string]any{
			"type": "ws",
		}
		if n.WSPath != "" {
			tr["path"] = n.WSPath
		}
		if n.WSHost != "" {
			tr["headers"] = map[string]any{
				"Host": n.WSHost,
			}
		}
		return tr
	case "grpc":
		tr := map[string]any{
			"type": "grpc",
		}
		if n.GRPCServiceName != "" {
			tr["service_name"] = n.GRPCServiceName
		}
		return tr
	default:
		return nil
	}
}
